/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * TrueNAS: the SMB client connections of this process, and the reset of the
 * connections of the other controller after a failover.
 *
 * Copyright (C) iXsystems, Inc. 2026
 */

/*
 * A client learns that its controller is gone only when it sends on a
 * connection again, at its next retransmission or keepalive probe. Each
 * channel of a session learns at another time. A client can fail a request
 * that it moved to a channel that dies a moment later.
 *
 * Each process sends the daemon its client connections when it adds or
 * drops one. The daemon replicates the connections of all processes to the
 * standby. It forgets the connections of a process when cleanupd reports
 * that the process exited.
 *
 * Once the parent listens after a failover, it sends each connection that
 * the other controller had a bare ACK with wrong numbers. The client answers
 * with an ACK that carries the right numbers. Because this controller has no
 * socket for the connection, its kernel answers that ACK with a reset that
 * the client accepts. This is based on the tickle ACKs that
 * ctdb_sys_send_tcp() in ctdb/common/system_socket.c sends.
 */

#include "includes.h"
#include "system/network.h"
#include "smbd/smbd.h"
#include "smbd/globals.h"
#include "lib/tsocket/tsocket.h"
#include "truenas_hastate/truenas_hastate.h"
#include "librpc/gen_ndr/ndr_smbXsrv.h"
#include "truenas_hastate/private.h"

/* An IPv4 address becomes its IPv4-mapped form. */
static bool tn_addr(const struct tsocket_address *addr,
		    uint8_t out[16],
		    uint16_t *port)
{
	struct sockaddr_storage ss;
	ssize_t len;

	len = tsocket_address_bsd_sockaddr(addr,
					   (struct sockaddr *)(void *)&ss,
					   sizeof(ss));
	if (len < 0) {
		return false;
	}
	if (ss.ss_family == AF_INET) {
		const struct sockaddr_in *sin =
			(const struct sockaddr_in *)(void *)&ss;

		memset(out, 0, 10);
		out[10] = 0xff;
		out[11] = 0xff;
		memcpy(out + 12, &sin->sin_addr, 4);
		*port = ntohs(sin->sin_port);
		return true;
	}
	if (ss.ss_family == AF_INET6) {
		const struct sockaddr_in6 *sin6 =
			(const struct sockaddr_in6 *)(void *)&ss;

		memcpy(out, &sin6->sin6_addr, 16);
		*port = ntohs(sin6->sin6_port);
		return true;
	}
	return false;
}

/* Sends the TCP connections of the client of this process to the daemon. */
void tn_send_conns(void)
{
	TALLOC_CTX *frame = NULL;
	struct smbXsrv_connection *xconn = NULL;
	struct smbhad_tcp_conn *conns = NULL;
	size_t num = 0;
	int ret;

	if ((tn_c.conn == NULL) || (tn_c.client == NULL)) {
		return;
	}
	frame = talloc_stackframe();
	for (xconn = tn_c.client->connections; xconn != NULL;
	     xconn = xconn->next) {
		num += 1;
	}
	conns = talloc_zero_array(frame, struct smbhad_tcp_conn, num);
	if ((conns == NULL) && (num != 0)) {
		TALLOC_FREE(frame);
		return;
	}
	num = 0;
	for (xconn = tn_c.client->connections; xconn != NULL;
	     xconn = xconn->next) {
		struct smbhad_tcp_conn *t = &conns[num];

		if (((xconn->transport.type != SMB_TRANSPORT_TYPE_TCP) &&
		     (xconn->transport.type != SMB_TRANSPORT_TYPE_NBT)) ||
		    !NT_STATUS_IS_OK(xconn->transport.status)) {
			continue;
		}
		if (tn_addr(xconn->local_address, t->local, &t->local_port) &&
		    tn_addr(xconn->remote_address,
			    t->remote,
			    &t->remote_port)) {
			num += 1;
		}
	}
	ret = smbhad_set_conns(tn_c.conn, conns, num);
	TALLOC_FREE(frame);
	if (ret != 0) {
		tn_failed("sending the client connections", ret);
		tn_reconnect_later();
		return;
	}
	tn_c.conns_instance = tn_c.instance;
	tn_c.last_used = time(NULL);
}

void truenas_hastate_client_conns(struct smbXsrv_client *client)
{
	if (!tn_durable_enabled()) {
		return;
	}
	tn_this_process();
	tn_c.client = client;
	tn_c.conns_instance = 0;
	if (!tn_connect(TN_WORKER)) {
		tn_reconnect_later();
		return;
	}
	tn_watch();
	/* A new connection to the daemon already sent them. */
	if (tn_c.conns_instance != tn_c.instance) {
		tn_send_conns();
	}
}

#define TN_TCP_HDR 20

static void tn_put16(uint8_t *p, uint16_t v)
{
	p[0] = v >> 8;
	p[1] = v & 0xff;
}

static uint32_t tn_sum16(uint32_t sum, const uint8_t *p, size_t len)
{
	size_t i;

	for (i = 0; i + 1 < len; i += 2) {
		sum += ((uint32_t)p[i] << 8) | p[i + 1];
	}
	if ((len % 2) != 0) {
		sum += (uint32_t)p[len - 1] << 8;
	}
	return sum;
}

static bool tn_mapped4(const uint8_t a[16])
{
	static const uint8_t prefix[12] = {
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff,
	};

	return memcmp(a, prefix, sizeof(prefix)) == 0;
}

/*
 * Builds a bare ACK from the local end of t to its remote end with sequence
 * and acknowledgment numbers of 0.
 */
static void tn_tickle_segment(const struct smbhad_tcp_conn *t,
			      bool v4,
			      uint8_t seg[TN_TCP_HDR])
{
	uint8_t pseudo[40] = { 0 };
	size_t plen;
	uint32_t sum;

	memset(seg, 0, TN_TCP_HDR);
	tn_put16(seg, t->local_port);
	tn_put16(seg + 2, t->remote_port);
	seg[12] = (TN_TCP_HDR / 4) << 4;
	seg[13] = 0x10;	/* ACK */
	tn_put16(seg + 14, 1234);
	if (v4) {
		memcpy(pseudo, t->local + 12, 4);
		memcpy(pseudo + 4, t->remote + 12, 4);
		pseudo[9] = IPPROTO_TCP;
		tn_put16(pseudo + 10, TN_TCP_HDR);
		plen = 12;
	} else {
		memcpy(pseudo, t->local, 16);
		memcpy(pseudo + 16, t->remote, 16);
		tn_put16(pseudo + 34, TN_TCP_HDR);
		pseudo[39] = IPPROTO_TCP;
		plen = 40;
	}
	sum = tn_sum16(0, pseudo, plen);
	sum = tn_sum16(sum, seg, TN_TCP_HDR);
	while ((sum >> 16) != 0) {
		sum = (sum & 0xffff) + (sum >> 16);
	}
	tn_put16(seg + 16, ~sum & 0xffff);
}

struct tn_tickle_sock {
	uint8_t addr[16];
	int fd;
};

/*
 * Returns a raw socket bound to the local address of t so that the kernel
 * builds the IP header. It returns -1 if the address is not on this
 * controller.
 */
static int tn_tickle_fd(struct tn_tickle_sock *socks,
			size_t *num_socks,
			const struct smbhad_tcp_conn *t,
			bool v4)
{
	size_t i;
	int fd, ret = -1;

	for (i = 0; i < *num_socks; i++) {
		if (memcmp(socks[i].addr, t->local, 16) == 0) {
			return socks[i].fd;
		}
	}
	if (v4) {
		struct sockaddr_in sin = { .sin_family = AF_INET };

		memcpy(&sin.sin_addr, t->local + 12, 4);
		fd = socket(AF_INET, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_TCP);
		if (fd != -1) {
			ret = bind(fd, (struct sockaddr *)&sin, sizeof(sin));
		}
	} else {
		struct sockaddr_in6 sin6 = { .sin6_family = AF_INET6 };

		memcpy(&sin6.sin6_addr, t->local, 16);
		fd = socket(AF_INET6, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_TCP);
		if (fd != -1) {
			ret = bind(fd, (struct sockaddr *)&sin6, sizeof(sin6));
		}
	}
	if ((fd != -1) && (ret == -1)) {
		DBG_NOTICE("binding a raw socket failed: %s\n",
			   strerror(errno));
		close(fd);
		fd = -1;
	}
	memcpy(socks[*num_socks].addr, t->local, 16);
	socks[*num_socks].fd = fd;
	*num_socks += 1;
	return fd;
}

/* Returns the number of connections that got a tickle. */
static size_t tn_tickle_round(const struct smbhad_conn_list *l)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct tn_tickle_sock *socks = NULL;
	size_t i, num_socks = 0, sent = 0;

	socks = talloc_array(frame, struct tn_tickle_sock, l->num_conns);
	if (socks == NULL) {
		TALLOC_FREE(frame);
		return 0;
	}
	for (i = 0; i < l->num_conns; i++) {
		const struct smbhad_tcp_conn *t = &l->conns[i];
		bool v4 = tn_mapped4(t->local);
		uint8_t seg[TN_TCP_HDR];
		ssize_t ret;
		int fd;

		if (v4 != tn_mapped4(t->remote)) {
			continue;
		}
		fd = tn_tickle_fd(socks, &num_socks, t, v4);
		if (fd == -1) {
			continue;
		}
		tn_tickle_segment(t, v4, seg);
		if (v4) {
			struct sockaddr_in sin = { .sin_family = AF_INET };

			memcpy(&sin.sin_addr, t->remote + 12, 4);
			ret = sendto(fd, seg, sizeof(seg), 0,
				     (struct sockaddr *)&sin, sizeof(sin));
		} else {
			struct sockaddr_in6 sin6 = { .sin6_family = AF_INET6 };

			memcpy(&sin6.sin6_addr, t->remote, 16);
			ret = sendto(fd, seg, sizeof(seg), 0,
				     (struct sockaddr *)&sin6, sizeof(sin6));
		}
		if (ret == sizeof(seg)) {
			sent += 1;
		}
	}
	for (i = 0; i < num_socks; i++) {
		if (socks[i].fd != -1) {
			close(socks[i].fd);
		}
	}
	TALLOC_FREE(frame);
	return sent;
}

/*
 * The later rounds cover a lost packet and a firewall that opens after smbd
 * listens.
 */
static const uint32_t tn_tickle_delay_ms[] = { 0, 1000, 1000, 2000 };

static struct smbhad_conn_list *tn_tickle_list;

void tn_tickle_keep(struct smbhad_conn_list *list)
{
	smbhad_conn_list_free(tn_tickle_list);
	tn_tickle_list = list;
}

struct tn_tickle {
	pid_t pid;
	struct smbhad_conn_list *list;
	size_t round;
};

static int tn_tickle_destructor(struct tn_tickle *tk)
{
	smbhad_conn_list_free(tk->list);
	return 0;
}

static void tn_tickle_fn(struct tevent_context *ev,
			 struct tevent_timer *te,
			 struct timeval now,
			 void *private_data);

static void tn_tickle_next(struct tevent_context *ev, struct tn_tickle *tk)
{
	size_t sent = tn_tickle_round(tk->list);

	if (tk->round == 0) {
		DBG_WARNING("sent tickle ACKs to %zu of %zu SMB client "
			    "connections of the other controller\n",
			    sent,
			    tk->list->num_conns);
	} else {
		DBG_NOTICE("round %zu: sent tickle ACKs to %zu of %zu "
			   "connections\n",
			   tk->round + 1,
			   sent,
			   tk->list->num_conns);
	}
	tk->round += 1;
	if ((tk->round == ARRAY_SIZE(tn_tickle_delay_ms)) ||
	    (tevent_add_timer(ev,
			      tk,
			      timeval_current_ofs_msec(
				      tn_tickle_delay_ms[tk->round]),
			      tn_tickle_fn,
			      tk) == NULL)) {
		TALLOC_FREE(tk);
	}
}

static void tn_tickle_fn(struct tevent_context *ev,
			 struct tevent_timer *te,
			 struct timeval now,
			 void *private_data)
{
	struct tn_tickle *tk = talloc_get_type_abort(private_data,
						     struct tn_tickle);

	if (tk->pid != tevent_cached_getpid()) {
		/* A child inherited the timer. */
		TALLOC_FREE(tk);
		return;
	}
	tn_tickle_next(ev, tk);
}

void truenas_hastate_reset_clients(struct tevent_context *ev)
{
	struct tn_tickle *tk = NULL;

	if ((tn_tickle_list == NULL) || (tn_tickle_list->num_conns == 0)) {
		tn_tickle_keep(NULL);
		return;
	}
	tk = talloc_zero(ev, struct tn_tickle);
	if (tk == NULL) {
		tn_tickle_keep(NULL);
		return;
	}
	tk->pid = tevent_cached_getpid();
	tk->list = tn_tickle_list;
	tn_tickle_list = NULL;
	talloc_set_destructor(tk, tn_tickle_destructor);
	tn_tickle_next(ev, tk);
}
