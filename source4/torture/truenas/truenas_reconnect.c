/*
   Unix SMB/CIFS implementation.

   TrueNAS durable reconnect torture tests.

   truenas.reconnect.write_race
	A client has durable handles with read and handle caching on a number
	of files. Its connection ends while a second client writes every
	second file. smbd then finds some breaks of the read caching only
	after it started the disconnect, and the first client does not get
	them. This client has old data of the written files in its cache, so
	its reconnect to a written file must fail. Its reconnect to each other
	file must succeed with the same caching.

   Copyright (C) iXsystems 2026

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License for more details.

   You should have received a copy of the GNU General Public License
   along with this program.  If not, see <http://www.gnu.org/licenses/>.
*/

#include "includes.h"
#include "libcli/smb2/smb2.h"
#include "libcli/smb2/smb2_calls.h"
#include "../libcli/smb/smbXcli_base.h"
#include "torture/torture.h"
#include "torture/smb2/proto.h"
#include "torture/truenas/proto.h"

#define RC_ROUNDS	40
/*
 * The writes of one round send a break for half of the files. These breaks
 * must fit into the socket of the smbd process of the first client, which can
 * hold as few as 10 messages (net.unix.max_dgram_qlen).
 */
#define RC_FILES	16
#define RC_LEASE	(SMB2_LEASE_READ | SMB2_LEASE_HANDLE)

struct rc_file {
	const char *name;
	struct smb2_lease ls;
	struct smb2_handle h;
	/* The second client opens only the files that it writes. */
	struct smb2_handle wh;
	struct smb2_write w;
	struct smb2_request *req;
};

static bool rc_written(size_t i)
{
	return (i % 2) == 0;
}

static bool rc_open(struct torture_context *tctx,
		    struct smb2_tree *holder,
		    struct smb2_tree *writer,
		    struct rc_file *f,
		    size_t i)
{
	struct smb2_create io;

	f->name = talloc_asprintf(tctx, "truenas_reconnect_%zu.dat", i);
	torture_assert(tctx, f->name != NULL, "talloc");
	smb2_util_unlink(writer, f->name);

	smb2_lease_create(
		&io, &f->ls, false, f->name, 0x52430000 + i, RC_LEASE);
	io.in.durable_open = true;
	torture_assert_ntstatus_ok(tctx,
				   smb2_create(holder, tctx, &io),
				   "open with a lease");
	torture_assert(tctx, io.out.durable_open, "not durable");
	torture_assert_u32_equal(tctx,
				 io.out.lease_response.lease_state,
				 RC_LEASE,
				 "lease state");
	f->h = io.out.file.handle;
	if (!rc_written(i)) {
		return true;
	}
	smb2_oplock_create_share(&io,
				 f->name,
				 smb2_util_share_access("RWD"),
				 SMB2_OPLOCK_LEVEL_NONE);
	torture_assert_ntstatus_ok(tctx,
				   smb2_create(writer, tctx, &io),
				   "open for the write");
	f->wh = io.out.file.handle;
	return true;
}

static bool rc_reconnect(struct torture_context *tctx,
			 struct smb2_tree *holder,
			 struct rc_file *f,
			 size_t i)
{
	struct smb2_create io;
	NTSTATUS status;

	ZERO_STRUCT(io);
	io.in.fname = f->name;
	io.in.durable_handle = &f->h;
	io.in.lease_request = &f->ls;
	status = smb2_create(holder, tctx, &io);
	if (rc_written(i)) {
		torture_assert_ntstatus_equal(tctx,
					      status,
					      NT_STATUS_OBJECT_NAME_NOT_FOUND,
					      "reconnect to a written file");
		return true;
	}
	torture_assert_ntstatus_ok(
		tctx, status, "reconnect to a file that is the same");
	torture_assert_u32_equal(tctx,
				 io.out.lease_response.lease_state,
				 RC_LEASE,
				 "lease state after the reconnect");
	smb2_util_close(holder, io.out.file.handle);
	return true;
}

/* The connection of the first client ends after the write of file last. */
static bool rc_write_race(struct torture_context *tctx,
			  struct smb2_tree *writer,
			  size_t last)
{
	struct smbcli_options options = writer->session->transport->options;
	struct smb2_tree *holder = NULL;
	struct rc_file f[RC_FILES] = {};
	uint64_t session_id;
	size_t i;

	options.client_guid = GUID_random();
	torture_assert(tctx,
		       torture_smb2_connection_ext(tctx, 0, &options, &holder),
		       "connect");
	session_id = smb2cli_session_current_id(holder->session->smbXcli);
	for (i = 0; i < RC_FILES; i++) {
		if (!rc_open(tctx, holder, writer, &f[i], i)) {
			return false;
		}
	}

	for (i = 0; i < RC_FILES; i++) {
		if (rc_written(i)) {
			f[i].w.in.file.handle = f[i].wh;
			f[i].w.in.data = data_blob_string_const("x");
			f[i].req = smb2_write_send(writer, &f[i].w);
			torture_assert(tctx, f[i].req != NULL, "write");
		}
		if (i == last) {
			TALLOC_FREE(holder);
		}
	}
	for (i = 0; i < RC_FILES; i++) {
		if (rc_written(i)) {
			torture_assert_ntstatus_ok(
				tctx,
				smb2_write_recv(f[i].req, &f[i].w),
				"write");
		}
	}

	/* The session setup waits for the end of the old session. */
	torture_assert(tctx,
		       torture_smb2_connection_ext(
			       tctx, session_id, &options, &holder),
		       "connect again");
	for (i = 0; i < RC_FILES; i++) {
		if (!rc_reconnect(tctx, holder, &f[i], i)) {
			return false;
		}
	}
	TALLOC_FREE(holder);
	for (i = 0; i < RC_FILES; i++) {
		if (rc_written(i)) {
			smb2_util_close(writer, f[i].wh);
		}
		smb2_util_unlink(writer, f[i].name);
	}
	return true;
}

static bool test_truenas_reconnect_write_race(struct torture_context *tctx,
					      struct smb2_tree *tree)
{
	struct smb2_transport *transport = tree->session->transport;
	size_t r;

	if (!(smb2cli_conn_server_capabilities(transport->conn) &
	      SMB2_CAP_LEASING)) {
		torture_skip(tctx, "leases are not supported");
	}
	/* Each write that waits needs a credit. */
	smb2_transport_credits_ask_num(transport, 2 * RC_FILES);

	for (r = 0; r < RC_ROUNDS; r++) {
		if (!rc_write_race(tctx, tree, r % RC_FILES)) {
			torture_comment(tctx, "round %zu failed\n", r);
			return false;
		}
	}
	return true;
}

void torture_truenas_reconnect_suite(struct torture_suite *suite)
{
	struct torture_suite *sub = torture_suite_create(suite, "reconnect");

	torture_suite_add_1smb2_test(
		sub, "write_race", test_truenas_reconnect_write_race);
	sub->description = talloc_strdup(sub, "durable reconnects");
	torture_suite_add_suite(suite, sub);
}
