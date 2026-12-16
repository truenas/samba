/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * TrueNAS: the internal interface of source3/truenas_hastate.
 *
 * Copyright (C) iXsystems, Inc. 2026
 */

#ifndef _TRUENAS_HASTATE_PRIVATE_H_
#define _TRUENAS_HASTATE_PRIVATE_H_

#include "truenas_smbhad_client.h"

#define TN_BATCH_BYTES (4 * 1024 * 1024)

/*
 * A process that cannot reach the daemon fences the standby's copy when
 * this many deletes are pending, and drops them, see tn_check_deletes().
 */
#define TN_MAX_DELETES 65536

/* The id of a marker: bit 63 and the persistent id of the handle */
#define TN_MARKER_ID (UINT64_C(1) << 63)

/*
 * The id of a break marker has bits 63 and 62, the pid at bit 32 and a count
 * of the process in the low bits. The id of a delete marker never has bit 62,
 * because a persistent id has 32 bits.
 */
#define TN_BREAK_MARKER_ID (TN_MARKER_ID | (UINT64_C(1) << 62))

/*
 * The owner of the break markers of a process is its pid with this bit. No
 * process has such a pid, so the daemon keeps these markers when it forgets
 * the process. truenas_hastate_forget_pid() deletes them later.
 */
#define TN_BREAK_MARKER_OWNER 0x80000000U

/*
 * The connection to the local truenas_smbhad
 */

struct tn_pending {
	struct tn_pending *prev, *next;
	uint64_t id;
	/* the record of fsp or of marker. Both NULL: delete the record */
	struct files_struct *fsp;
	struct tn_marker *marker;
	/* set by tn_submit(): the record was too large, smbd sent a delete */
	bool deleted;
	/* the sync tag of the flush that the entry waits for, or 0 */
	uint64_t sync_tag;
};

/*
 * A marker is a record of a file, not of a handle. flags is one of these
 * values.
 * - TRUENAS_DURABLE_DELETE_PENDING means that the file has delete on close, so
 *   the restore drops all records of the file.
 * - TRUENAS_DURABLE_LEASE_BREAK means that a change broke the lease of
 *   client_guid and lease_key, so the restore drops the records of the lease
 *   from before the break.
 */
struct tn_marker {
	struct tn_marker *prev, *next;
	uint64_t id;
	uint32_t flags;
	struct file_id file_id;
	uint32_t name_hash;
	uint64_t fsid;
	char *share;
	char *servicepath;
	char *base_name;
	struct GUID client_guid;
	struct smb2_lease_key lease_key;
	/* the epoch of the lease after the break */
	uint16_t lease_epoch;
	/* the lease no longer needed the marker at the last check */
	bool unneeded;
	/* the entry that sends the marker at the next tick, or NULL */
	struct tn_pending *pending;
};

struct tn_client {
	pid_t pid;
	struct smbhad_conn *conn;
	uint32_t role;
	/* the client connection of this process, see tn_resubmit_all() */
	struct smbd_server_connection *sconn;
	struct server_id self;
	uint64_t instance;	/* 0: none */
	char *epoch_file;
	/* this controller, from the hello reply */
	uint32_t node;
	uint64_t fenced_to;
	struct tn_pending *pending;
	/* a wait after the share mode lock, see truenas_hastate_settle() */
	bool owed;
	size_t num_deletes;
	/* tn_check_deletes() drops at this count. 0: TN_MAX_DELETES */
	size_t drop_at;
	struct tn_marker *markers;
	/* the count in the id of the last break marker */
	uint32_t break_markers;
	struct tevent_timer *marker_te;
	struct tevent_timer *tick_te;
	struct tevent_timer *idle_te;
	struct tn_conn_watch *watch;
	struct tevent_timer *reconnect_te;
	unsigned int reconnect_secs;
	time_t last_used;
	/* the scavenger, see truenas_hastate_scavenger_start() */
	bool scavenger;
	uint64_t resent_instance;	/* 0: none */
	/* tn_send_conns() sends the connections of this client */
	struct smbXsrv_client *client;
	uint64_t conns_instance;	/* 0: the daemon lacks them */
	/* true while smbd waits for the standby */
	bool keep_dirty;
	/* the last tag of truenas_hastate_flush_delegated() */
	uint64_t sync_tag;
};

_PRIVATE_ extern struct tn_client tn_c;

/* conn.c */
_PRIVATE_ void tn_this_process(void);
_PRIVATE_ void tn_disconnect(void);
_PRIVATE_ void tn_failed(const char *what, int err);
_PRIVATE_ bool tn_connect(uint32_t role);
_PRIVATE_ void tn_reconnect_later(void);
_PRIVATE_ void tn_watch(void);
_PRIVATE_ const char *tn_epoch_path(void);
_PRIVATE_ bool tn_fallback_fence(void);

/* record.c */
_PRIVATE_ bool tn_is(const struct files_struct *fsp, uint64_t flag);
_PRIVATE_ void tn_set(struct files_struct *fsp, uint64_t flag, bool on);
_PRIVATE_ bool tn_locks_survive(uint32_t lease_type,
				const struct share_params *params);
_PRIVATE_ bool tn_fsp_survives(struct files_struct *fsp);
_PRIVATE_ bool tn_recorded(const struct files_struct *fsp);
_PRIVATE_ uint64_t tn_fsid(const struct statfs *sfs);
_PRIVATE_ void tn_record_from_open(struct truenas_durable_record *r,
				   const struct smbXsrv_open_global0 *global,
				   const struct share_mode_entry *e,
				   uint64_t fsid,
				   const struct file_id *id);
_PRIVATE_ bool tn_record_locks(TALLOC_CTX *mem_ctx,
			       struct truenas_durable_record *r,
			       const struct lock_struct *locks,
			       unsigned int n,
			       uint64_t id);
_PRIVATE_ void tn_baseline(struct files_struct *fsp);
_PRIVATE_ int tn_put_record(struct smbhad_batch *b,
			    struct files_struct *fsp,
			    bool disconnected);
_PRIVATE_ int tn_put_marker(struct smbhad_batch *b,
			    const struct tn_marker *m);

/* hooks.c */
_PRIVATE_ bool tn_durable_enabled(void);
_PRIVATE_ void tn_clean_synced(struct files_struct *fsp);

/* send.c */
_PRIVATE_ void tn_unlink_pending(struct tn_pending *p);
_PRIVATE_ void tn_unmark(struct files_struct *fsp);
_PRIVATE_ void tn_mark(struct files_struct *fsp);
_PRIVATE_ void tn_mark_delete(uint64_t id);
_PRIVATE_ void tn_pending_to_delete(struct tn_pending *p);
_PRIVATE_ void tn_mark_marker(struct tn_marker *m);
_PRIVATE_ void tn_drop_marker(struct tn_marker *m);
_PRIVATE_ bool tn_submit(uint32_t sync,
			 struct files_struct *fsp,
			 bool disconnected);
_PRIVATE_ NTSTATUS tn_promise(struct files_struct *fsp);
_PRIVATE_ void tn_resubmit_all(void);
_PRIVATE_ void tn_resend_disconnected(uint64_t instance);

/* clients.c */
_PRIVATE_ void tn_send_conns(void);
_PRIVATE_ void tn_tickle_keep(struct smbhad_conn_list *list);

#endif
