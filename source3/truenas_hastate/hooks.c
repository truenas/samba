/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * TrueNAS: the HA state of durable handles. truenas_smbhad keeps it on
 * both controllers. Durable handles survive the loss of the controller
 * that granted them (an HA failover). This file has the hooks that smbd
 * calls.
 *
 * Copyright (C) iXsystems, Inc. 2026
 */

/*
 * With "truenas stateful failover", smbd sends a record of each durable
 * handle with handle caching to truenas_smbhad. The daemon keeps a copy of
 * the records in the memory of the standby controller. Each smbd process
 * connects to the local daemon on "truenas smbhad socket".
 *
 * A changed handle goes on the pending list of the process. The tick is a
 * timer that runs every 100 ms ("truenas smbhad:tick ms") while changes
 * are pending. At each tick, smbd sends the pending records and deletes.
 * smbd does not wait for a reply. smbd sends nothing for a handle that it
 * opens and closes between two ticks. A process with durable handles keeps
 * its connection. When the daemon restarts, the process sends all its
 * handles again.
 *
 * Some changes wait for the standby. smbd replies to the client only after
 * the standby has the change or after the standby's copy is fenced. These
 * changes are:
 * - the dirty flag, before the first change of the file after the open or
 *   a flush. The client can cache a change for all its handles of the
 *   file. smbd marks all handles of the file in the process. A flush
 *   clears the flag at the next tick: a failover before it drops the
 *   handle as unflushed. After a FLUSH by a reactor, the tick clears the flag
 *   only if the fsync succeeded, no reactor has a job on the file, and the
 *   file did not change after the flush.
 * - byte range lock changes (truenas_hastate_locked())
 * - a lease change that adds write caching. smbd makes lease changes
 *   under the share mode lock: the wait comes after it, see
 *   truenas_hastate_settle().
 * - the delete of the record of a handle that holds byte range locks, and
 *   of the handles of a file that gets delete on close, and the marker of
 *   the file, see tn_delete_pending()
 * - a change of a file that breaks the read caching of other leases
 *   (truenas_hastate_read_break())
 * - the end of a break that takes the handle caching of a lease or an oplock
 *   (tn_caching_ends())
 * This applies only to a handle whose record smbd sent before. If the wait
 * fails, smbd fences the standby's copy through the epoch file.
 *
 * On a dataset with sync=always, ZFS commits each change before it returns, so
 * tn_check_file() keeps a dirty handle even after this controller lost power.
 * A flush therefore does not clear the dirty flag of such a handle, and only
 * its first change waits. The grant, a rename and the end of delete on close
 * of such a handle also wait for the standby.
 *
 * A disconnect closes a handle with byte range locks and without write
 * caching. smbd deletes the record of such a handle. When a handle without
 * write caching gets a lock, the delete waits for the standby.
 *
 * When smbd starts after a failover, the parent restores the handles
 * before it accepts connections. The parent reads the whole copy from the
 * daemon in pages. It drops the records of a file that disagree, see
 * tn_check_file(). It writes each restored handle to the volatile
 * databases as a disconnected handle. It sends the records of the restored
 * handles to the daemon. Then it ends the rehydration. The daemon then
 * replaces the copy with the records that it received after the first
 * page.
 *
 * A planned failover keeps the dirty handles. Before it resets this
 * controller, middleware blocks SMB traffic both ways, syncs the pools
 * and runs "truenas_smbhad mark-synced", which marks the standby's copy
 * as synced. tn_check_file() then keeps the dirty records. Any change to
 * the copy after the mark voids it.
 *
 * truenas_rust/smbhad/client has the protocol, the record format, the durable
 * cookie of vfs_zfs_core and the fence through the epoch file.
 *
 * The daemon sends the origin of the copy and the node (A or B) that wrote
 * it. Only a copy of the other node, after a failover, is restored. After
 * a restart of smbd or of this node, smbd restores nothing and clears the
 * copy, see tn_restore_case(). A restart is how an administrator clears
 * the state of the handles.
 */

#include "includes.h"
#include "smbd/smbd.h"
#include "smbd/globals.h"
#include "truenas_hastate/truenas_hastate.h"
#include "locking/share_mode_lock.h"
#include "locking/leases_db.h"
#include "librpc/gen_ndr/ndr_open_files.h"
#include "librpc/gen_ndr/ndr_smbXsrv.h"
#include "lib/util/server_id.h"
#include "lib/global_contexts.h"
#include "messages.h"
#include "truenas_hastate/private.h"

bool tn_durable_enabled(void)
{
	return lp_truenas_stateful_failover() && !lp_clustering();
}

/*
 * The hooks
 */

/* The next change of the file of fsp marks its handles dirty again. */
static void tn_file_clean(struct files_struct *fsp)
{
	struct files_struct *s = NULL;

	for (s = file_find_di_first(fsp->conn->sconn, fsp->file_id, true);
	     s != NULL;
	     s = file_find_di_next(s, true)) {
		tn_set(s, TRUENAS_FSP_HA_FILE_DIRTY, false);
	}
}

/* smbd granted or reconnected a durable handle. */
NTSTATUS truenas_hastate_open(struct files_struct *fsp,
			      bool reconnect)
{
	const DATA_BLOB *cookie = NULL;
	struct smbhad_cookie zc;
	struct statfs sfs;
	NTSTATUS status;

	if (!tn_durable_enabled() || !tn_fsp_survives(fsp)) {
		return NT_STATUS_OK;
	}
	/* zc points into the cookie, and smbd reads only its flags here. */
	cookie = &fsp->op->global->backend_cookie;
	if (!smbhad_cookie_decode(cookie->data, cookie->length, &zc)) {
		DBG_INFO("%s: not recorded, the share has no zfs_core\n",
			 fsp_str_dbg(fsp));
		return NT_STATUS_OK;
	}
	status = vfs_stat_fsp(fsp);
	if (!NT_STATUS_IS_OK(status)) {
		return status;
	}
	if (fstatfs(fsp_get_pathref_fd(fsp), &sfs) != 0) {
		return map_nt_error_from_unix(errno);
	}
	fsp->hastate_fsid = tn_fsid(&sfs);
	if (reconnect && (zc.flags & TRUENAS_ZFS_DURABLE_DIRTY)) {
		/* unflushed changes before the disconnect */
		tn_set(fsp, TRUENAS_FSP_HA_DIRTY, true);
	}
	/* With sync=disabled, a flush does not write the data to disk. */
	tn_set(fsp,
	       TRUENAS_FSP_HA_NO_SYNC,
	       (zc.flags & TRUENAS_ZFS_DURABLE_NO_SYNC) != 0);
	/* With sync=always, each change that returned survives a power loss. */
	tn_set(fsp,
	       TRUENAS_FSP_HA_SYNC_ALWAYS,
	       (zc.flags & TRUENAS_ZFS_DURABLE_SYNC_ALWAYS) != 0);
	tn_baseline(fsp);
	tn_set(fsp, TRUENAS_FSP_HA_RECORDED, true);
	if (!tn_is(fsp, TRUENAS_FSP_HA_DIRTY)) {
		tn_file_clean(fsp);
	}
	tn_this_process();
	tn_c.sconn = fsp->conn->sconn;
	tn_watch();
	/* The daemon has the record of a reconnected handle. */
	tn_set(fsp, TRUENAS_FSP_HA_SENT, reconnect);
	/* smbd does not know if that record is dirty. */
	tn_set(fsp,
	       TRUENAS_FSP_HA_STANDBY_DIRTY | TRUENAS_FSP_HA_PUT_DIRTY,
	       false);
	tn_mark(fsp);
	if (!reconnect && tn_is(fsp, TRUENAS_FSP_HA_SYNC_ALWAYS)) {
		/* The standby must have the handle before the client does. */
		status = tn_promise(NULL);
		if (!NT_STATUS_IS_OK(status)) {
			/*
			 * The caller makes the open non-durable, so delete a
			 * record that reached the daemon anyway.
			 */
			tn_unmark(fsp);
			tn_set(fsp, TRUENAS_FSP_HA_RECORDED, false);
			tn_mark_delete(fsp->op->global->open_persistent_id);
		}
		return status;
	}
	return NT_STATUS_OK;
}

/*
 * Deletes the record of fsp because smbd closes fsp, now or at a disconnect. A
 * later change can record fsp again. Returns true if the standby has the
 * record, so that the caller can wait for the delete.
 */
static bool tn_unrecord(struct files_struct *fsp)
{
	bool sent = tn_is(fsp, TRUENAS_FSP_HA_SENT);

	tn_unmark(fsp);
	if (sent) {
		tn_mark_delete(fsp->op->global->open_persistent_id);
	}
	tn_set(fsp, TRUENAS_FSP_HA_SENT | TRUENAS_FSP_HA_STANDBY_DIRTY, false);
	return sent;
}

/*
 * The client disconnected and smbd kept the handle, see close_normal_file().
 * smbd waits until the local daemon applies the record (TN_SYNC_LOCAL).
 */
void truenas_hastate_disconnect(struct files_struct *fsp)
{
	struct files_struct *rec = fsp;

	if (!tn_recorded(fsp)) {
		return;
	}
	/* vfs_default_durable_disconnect() updated fsp->fsp_name->st. */
	tn_baseline(fsp);
	tn_unmark(fsp);
	if (!tn_fsp_survives(fsp)) {
		/* smbd keeps fsp, but the file has delete on close */
		(void)tn_unrecord(fsp);
		rec = NULL;
	}
	if (!tn_connect(TN_WORKER) || !tn_submit(TN_SYNC_LOCAL, rec, true)) {
		DBG_WARNING("%s: disconnect not recorded\n", fsp_str_dbg(fsp));
	}
}

/*
 * Markers. smbd does not replicate the delete token of a file. Before smbd
 * sets the token, it breaks the handle caching of the other clients. Their
 * processes then delete the records of their handles at their next tick.
 * A failover before that tick can restore these handles. So the process
 * that sets the token also sends a marker of the file and waits for the
 * standby. The restore drops all records of a file with a marker. Each
 * second, the process deletes its markers whose file has no delete token
 * for their name. A marker has no owner: it stays when the process exits,
 * until the copy is cleared.
 */

struct tn_others_state {
	struct server_id self;
	bool found;
};

static bool tn_others_fn(struct share_mode_entry *e,
			 bool *modified,
			 void *private_data)
{
	struct tn_others_state *state = private_data;

	state->found = !server_id_equal(&e->pid, &state->self);
	return state->found;
}

/* True if another process has the file of fsp open, also disconnected */
static bool tn_others_open(struct files_struct *fsp)
{
	struct tn_others_state state = {
		.self = messaging_server_id(fsp->conn->sconn->msg_ctx),
	};
	size_t own = fsp->fsp_flags.no_share_mode_entry ? 0 : 1;
	struct share_mode_lock *lck = NULL;
	size_t n = 0;
	NTSTATUS status;
	bool ok;

	/* Most often fsp is the only open. That needs no lock. */
	status = share_mode_count_entries(fsp->file_id, &n);
	if (NT_STATUS_EQUAL(status, NT_STATUS_NOT_FOUND) ||
	    (NT_STATUS_IS_OK(status) && (n <= own))) {
		return false;
	}
	lck = get_existing_share_mode_lock(talloc_tos(), fsp->file_id);
	if (lck == NULL) {
		return false;
	}
	ok = share_mode_forall_entries(lck, tn_others_fn, &state);
	TALLOC_FREE(lck);
	return !ok || state.found;
}

static void tn_marker_fn(struct tevent_context *ev,
			 struct tevent_timer *te,
			 struct timeval current_time,
			 void *private_data);

static void tn_arm_marker_check(void)
{
	if (tn_c.marker_te != NULL) {
		return;
	}
	tn_c.marker_te = tevent_add_timer(global_event_context(),
					  NULL,
					  timeval_current_ofs(1, 0),
					  tn_marker_fn,
					  NULL);
}

/*
 * Returns true if the standby can have a record of the lease of break marker m
 * from before the break. This is so while the break runs or the lease has
 * handle caching, unless the epoch of the lease is later than the break.
 * tn_caching_ends() waits until the standby deleted these records.
 */
static bool tn_break_needed(const struct tn_marker *m)
{
	uint32_t state = 0;
	bool breaking = false;
	uint16_t epoch = 0;
	NTSTATUS status;

	status = leases_db_get(&m->client_guid,
			       &m->lease_key,
			       &m->file_id,
			       &state,
			       &breaking,
			       NULL,
			       NULL,
			       NULL,
			       &epoch);
	if (NT_STATUS_EQUAL(status, NT_STATUS_NOT_FOUND)) {
		/* The lease has no open handle of the file. */
		return false;
	}
	if (!NT_STATUS_IS_OK(status)) {
		return true;
	}
	if ((int16_t)(epoch - m->lease_epoch) > 0) {
		return false;
	}
	return breaking || (state & SMB2_LEASE_HANDLE);
}

static void tn_marker_fn(struct tevent_context *ev,
			 struct tevent_timer *te,
			 struct timeval current_time,
			 void *private_data)
{
	struct tn_marker *m = NULL, *next = NULL;

	tn_c.marker_te = NULL;
	for (m = tn_c.markers; m != NULL; m = next) {
		uint32_t access_mask, share_mode, lease_type;
		bool delete_on_close = false;
		NTSTATUS status;

		next = m->next;
		if (m->flags == TRUENAS_DURABLE_LEASE_BREAK) {
			/*
			 * A close deletes the records of its handles at the
			 * next tick, so the marker must be unneeded at two
			 * checks in a row.
			 */
			if (tn_break_needed(m)) {
				m->unneeded = false;
			} else if (m->unneeded) {
				tn_drop_marker(m);
			} else {
				m->unneeded = true;
			}
			continue;
		}
		status = share_mode_peek_unlocked(m->file_id,
						  m->name_hash,
						  &access_mask,
						  &share_mode,
						  &lease_type,
						  &delete_on_close);
		if (NT_STATUS_IS_OK(status) && !delete_on_close) {
			tn_drop_marker(m);
		} else if (NT_STATUS_EQUAL(status, NT_STATUS_NOT_FOUND)) {
			/* The file has no open handle. */
			tn_drop_marker(m);
		}
	}
	if (tn_c.markers != NULL) {
		tn_arm_marker_check();
	}
}

/*
 * Makes a marker with id and flags for the file and the name of fsp, which the
 * next tick sends. Returns NULL on failure.
 */
static struct tn_marker *tn_new_marker(struct files_struct *fsp,
				       uint64_t id,
				       uint32_t flags)
{
	const struct loadparm_substitution *lp_sub =
		loadparm_s3_global_substitution();
	struct tn_marker *m = NULL;
	struct statfs sfs;

	if (fstatfs(fsp_get_pathref_fd(fsp), &sfs) != 0) {
		DBG_ERR("%s: no marker: %s\n", fsp_str_dbg(fsp), strerror(errno));
		return NULL;
	}
	m = talloc_zero(NULL, struct tn_marker);
	if (m == NULL) {
		DBG_ERR("%s: no marker\n", fsp_str_dbg(fsp));
		return NULL;
	}
	*m = (struct tn_marker) {
		.id = id,
		.flags = flags,
		.file_id = fsp->file_id,
		.name_hash = fsp->name_hash,
		.fsid = tn_fsid(&sfs),
		.share = lp_servicename(m, lp_sub, SNUM(fsp->conn)),
		.servicepath = talloc_strdup(m, fsp->conn->connectpath),
		.base_name = talloc_strdup(m, fsp->fsp_name->base_name),
	};
	if ((m->share == NULL) || (m->servicepath == NULL) ||
	    (m->base_name == NULL)) {
		DBG_ERR("%s: no marker\n", fsp_str_dbg(fsp));
		TALLOC_FREE(m);
		return NULL;
	}
	DLIST_ADD(tn_c.markers, m);
	tn_mark_marker(m);
	tn_arm_marker_check();
	return m;
}

/*
 * Makes a delete marker for the file and the name of fsp if another process
 * has the file open. Returns true if smbd must wait for the standby.
 */
static bool tn_add_marker(struct files_struct *fsp)
{
	struct tn_marker *m = NULL;

	tn_this_process();
	if ((fsp->op == NULL) || !tn_others_open(fsp)) {
		return false;
	}
	for (m = tn_c.markers; m != NULL; m = m->next) {
		if ((m->flags == TRUENAS_DURABLE_DELETE_PENDING) &&
		    file_id_equal(&m->file_id, &fsp->file_id) &&
		    (m->name_hash == fsp->name_hash)) {
			return false;
		}
	}
	m = tn_new_marker(fsp,
			  TN_MARKER_ID | fsp->op->global->open_persistent_id,
			  TRUENAS_DURABLE_DELETE_PENDING);
	return m != NULL;
}

/*
 * Break markers. A change of a file breaks the read caching of the other
 * leases in contend_level2_oplocks_begin(), and it does not wait for the end
 * of the break. A failover before that end would restore the read caching, and
 * the client would read data from its cache that the change made stale. The
 * cookie check of the restore does not find this for a dirty record.
 *
 * The process that changes the file therefore sends a marker of each lease
 * that the change breaks, and waits until the standby has it before the
 * change. The restore then drops the records of the lease from before the
 * break. The end of the break deletes these records in tn_caching_ends(), and
 * the process deletes its marker when tn_break_needed() returns false.
 * truenas_hastate_forget_pid() deletes the markers of a process that exited.
 *
 * After a restart of the daemon, nobody sends the markers of a process that
 * exited. A record that smbd sends during the break therefore has the flag of
 * the marker. A disconnect during the break closes the handle, and
 * tn_resend_one() sends no handle whose file changed after the disconnect.
 */

/*
 * A change through fsp breaks the lease of client_guid and lease_key to none.
 * state is the lease state before the break, and epoch is the lease epoch
 * after it. smbd holds the share mode lock here, so it waits for the standby
 * later in truenas_hastate_settle().
 */
void truenas_hastate_read_break(struct files_struct *fsp,
				const struct GUID *client_guid,
				const struct smb2_lease_key *lease_key,
				uint32_t state,
				uint16_t epoch)
{
	struct tn_marker *m = NULL;

	/* A lease without handle caching has no records. */
	if (!(state & SMB2_LEASE_HANDLE) || !tn_durable_enabled()) {
		return;
	}
	tn_this_process();
	for (m = tn_c.markers; m != NULL; m = m->next) {
		if ((m->flags == TRUENAS_DURABLE_LEASE_BREAK) &&
		    file_id_equal(&m->file_id, &fsp->file_id) &&
		    smb2_lease_equal(&m->client_guid,
				     &m->lease_key,
				     client_guid,
				     lease_key)) {
			break;
		}
	}
	if ((m != NULL) && ((int16_t)(epoch - m->lease_epoch) <= 0)) {
		/*
		 * Another change made this marker, so smbd waits only if it
		 * did not send the marker yet.
		 */
		tn_c.owed |= (m->pending != NULL);
		return;
	}
	if (m != NULL) {
		m->lease_epoch = epoch;
		m->unneeded = false;
		tn_mark_marker(m);
		tn_c.owed = true;
		return;
	}
	tn_c.break_markers += 1;
	m = tn_new_marker(fsp,
			  TN_BREAK_MARKER_ID |
				  ((uint64_t)(tn_c.pid & 0x3fffffff) << 32) |
				  tn_c.break_markers,
			  TRUENAS_DURABLE_LEASE_BREAK);
	if (m == NULL) {
		return;
	}
	m->client_guid = *client_guid;
	m->lease_key = *lease_key;
	m->lease_epoch = epoch;
	tn_c.owed = true;
}

/*
 * Delete on close is set on the file of fsp, or the close of fsp sets it.
 * smbd must not restore the handles of the file. The deletes and the
 * marker wait for the standby.
 */
static void tn_delete_pending(struct files_struct *fsp)
{
	struct files_struct *s = NULL;
	bool promise = false;

	for (s = file_find_di_first(fsp->conn->sconn, fsp->file_id, true);
	     s != NULL;
	     s = file_find_di_next(s, true)) {
		tn_set(s, TRUENAS_FSP_HA_DELETE_PENDING, true);
		if (tn_recorded(s)) {
			promise |= tn_unrecord(s);
		}
	}
	promise |= tn_add_marker(fsp);
	if (!promise) {
		return;
	}
	if (share_mode_lock_held()) {
		/* An SMB2 set info holds the lock and waits in its cleanup. */
		tn_c.owed = true;
		return;
	}
	if (!NT_STATUS_IS_OK(tn_promise(NULL))) {
		DBG_ERR("%s: delete not replicated and not fenced\n",
			fsp_str_dbg(fsp));
	}
}

/* smbd closes the handle. No client can reconnect it. */
void truenas_hastate_close(struct files_struct *fsp)
{
	if (fsp->fsp_flags.initial_delete_on_close && tn_durable_enabled()) {
		/* The close sets delete on close if other handles stay open. */
		tn_delete_pending(fsp);
	}
	if (!tn_recorded(fsp)) {
		return;
	}
	tn_set(fsp, TRUENAS_FSP_HA_RECORDED | TRUENAS_FSP_HA_DIRTY, false);
	/* Another client can take the byte range locks after the close. */
	if (tn_unrecord(fsp) && (fsp->current_lock_count != 0) &&
	    !NT_STATUS_IS_OK(tn_promise(NULL))) {
		DBG_ERR("%s: delete not replicated and not fenced\n",
			fsp_str_dbg(fsp));
	}
}

/* smbd frees fsp. Remove the pointer to fsp from the pending list. */
void truenas_hastate_fsp_freed(struct files_struct *fsp)
{
	struct tn_pending *p = fsp->hastate_pending;

	if (p == NULL) {
		return;
	}
	if (tn_is(fsp, TRUENAS_FSP_HA_SENT) && (fsp->op != NULL)) {
		/* The close hook did not run. */
		tn_pending_to_delete(p);
		return;
	}
	tn_unlink_pending(p);
}

/*
 * smbd calls this before it changes the file of fsp, and again before the
 * reply. A crash before the next flush can lose the change, and the client can
 * cache the change for all its handles of the file, so this marks the recorded
 * handles of the file in this process dirty. If the standby can have a clean
 * record of one of them, smbd waits until the standby has the dirty records.
 * Returns an error only if the standby does not get the dirty flag and smbd
 * cannot fence the standby's copy.
 */
NTSTATUS truenas_hastate_dirty(struct files_struct *fsp)
{
	struct files_struct *s = NULL;
	struct files_struct **marked = NULL;
	size_t i, n = 0;
	bool promise = false;
	bool standby_dirty = false;
	NTSTATUS status = NT_STATUS_OK;

	if (!tn_durable_enabled() || tn_is(fsp, TRUENAS_FSP_HA_FILE_DIRTY)) {
		return NT_STATUS_OK;
	}
	for (s = file_find_di_first(fsp->conn->sconn, fsp->file_id, true);
	     s != NULL;
	     s = file_find_di_next(s, true)) {
		if (s->hastate_pending != NULL) {
			/* The flush of a reactor does not include this change. */
			s->hastate_pending->sync_tag = 0;
		}
		if (!tn_recorded(s) || tn_is(s, TRUENAS_FSP_HA_DIRTY)) {
			continue;
		}
		marked = talloc_realloc(talloc_tos(),
					marked,
					struct files_struct *,
					n + 1);
		if (marked == NULL) {
			return NT_STATUS_NO_MEMORY;
		}
		marked[n++] = s;
		tn_set(s, TRUENAS_FSP_HA_DIRTY, true);
		promise |= tn_is(s, TRUENAS_FSP_HA_SENT) &&
			   !tn_is(s, TRUENAS_FSP_HA_STANDBY_DIRTY);
		standby_dirty |= tn_is(s, TRUENAS_FSP_HA_STANDBY_DIRTY);
		tn_mark(s);
	}
	/*
	 * tn_watch() closes the connection when the daemon restarts, so
	 * without a connection the standby can have lost the dirty records.
	 * The wait then sends the records again or fences the standby's copy.
	 */
	if (standby_dirty && !promise && (tn_c.conn == NULL)) {
		promise = true;
	}
	if (promise) {
		status = tn_promise(NULL);
	}
	if (NT_STATUS_IS_OK(status)) {
		tn_set(fsp, TRUENAS_FSP_HA_FILE_DIRTY, true);
	} else {
		/* The request fails. A retry waits for the standby again. */
		for (i = 0; i < n; i++) {
			tn_set(marked[i], TRUENAS_FSP_HA_DIRTY, false);
		}
	}
	TALLOC_FREE(marked);
	return status;
}

/*
 * Returns true if a flush clears the dirty flag of fsp. With sync=disabled, a
 * flush does not write the data to disk. With sync=always, the restore keeps a
 * dirty record anyway, and a clean record would only make the next change wait
 * for the standby again.
 */
static bool tn_flush_cleans(struct files_struct *fsp)
{
	return tn_recorded(fsp) && tn_is(fsp, TRUENAS_FSP_HA_DIRTY) &&
	       !tn_is(fsp,
		      TRUENAS_FSP_HA_NO_SYNC | TRUENAS_FSP_HA_SYNC_ALWAYS);
}

/* Returns true if a flush clears the dirty flag of a handle of the file. */
static bool tn_file_unflushed(struct files_struct *fsp)
{
	struct files_struct *s = NULL;

	for (s = file_find_di_first(fsp->conn->sconn, fsp->file_id, true);
	     s != NULL;
	     s = file_find_di_next(s, true)) {
		if (tn_flush_cleans(s)) {
			return true;
		}
	}
	return false;
}

/*
 * Returns true if a reactor has a job on a handle of the file of fsp. smbd
 * does not see when a write of a reactor ends, so it cannot mark the handles
 * dirty again after tn_clean_file(). It therefore does not mark them clean
 * during a job.
 */
static bool tn_file_jobs(struct files_struct *fsp)
{
	struct files_struct *s = NULL;

	for (s = file_find_di_first(fsp->conn->sconn, fsp->file_id, true);
	     s != NULL;
	     s = file_find_di_next(s, true)) {
		if (smbd_smb2_ros_file_jobs(s, false, NULL)) {
			return true;
		}
	}
	return false;
}

/*
 * A flush wrote the data of the file of fsp to disk. Clear the dirty flag
 * of the recorded handles of the file in this process. The change cookie
 * of a record includes a change that ended before the stat. A change that
 * ends after the stat marks the handles dirty again before its reply.
 */
static void tn_clean_file(struct files_struct *fsp)
{
	struct files_struct *s = NULL;
	bool cleaned = false;

	for (s = file_find_di_first(fsp->conn->sconn, fsp->file_id, true);
	     s != NULL;
	     s = file_find_di_next(s, true)) {
		if (!tn_flush_cleans(s)) {
			continue;
		}
		if (!NT_STATUS_IS_OK(vfs_stat_fsp(s))) {
			continue;
		}
		tn_baseline(s);
		tn_set(s, TRUENAS_FSP_HA_DIRTY, false);
		tn_mark(s);
		cleaned = true;
	}
	if (cleaned) {
		tn_file_clean(fsp);
	}
}

/* smbd flushed the file of fsp itself. */
void truenas_hastate_flushed(struct files_struct *fsp)
{
	if (!tn_durable_enabled() || tn_file_jobs(fsp)) {
		return;
	}
	tn_clean_file(fsp);
}

/*
 * Returns true if a reactor can run a FLUSH of fsp. If the flush can clean
 * handles, fsp must be a recorded handle that a disconnect keeps, because its
 * pending entry holds the sync tag of the flush.
 */
bool truenas_hastate_flush_delegable(struct files_struct *fsp)
{
	if (!tn_durable_enabled() || !tn_file_unflushed(fsp)) {
		return true;
	}
	return tn_recorded(fsp) && tn_fsp_survives(fsp);
}

/*
 * Returns the sync tag for the FLUSH of fsp that a reactor runs, or 0. The
 * reactor raises the sync tag of its file when the fsync succeeds, and
 * tn_clean_synced() marks the handles clean at a later tick. A change of the
 * file before that tick ends the wait.
 */
uint64_t truenas_hastate_flush_delegated(struct files_struct *fsp)
{
	if (!tn_durable_enabled() || !tn_file_unflushed(fsp)) {
		return 0;
	}
	tn_mark(fsp);
	if (fsp->hastate_pending == NULL) {
		return 0;
	}
	/* truenas_hastate_dirty() then ends the wait at the next change. */
	tn_file_clean(fsp);
	tn_c.sync_tag += 1;
	fsp->hastate_pending->sync_tag = tn_c.sync_tag;
	return tn_c.sync_tag;
}

/*
 * Ends the wait of the pending entry of fsp for the flush of a reactor if no
 * reactor has a job on the file. Marks the handles of the file clean if the
 * flush succeeded.
 */
void tn_clean_synced(struct files_struct *fsp)
{
	struct tn_pending *p = fsp->hastate_pending;
	uint64_t synced = 0;

	if ((p == NULL) || (p->sync_tag == 0) || tn_file_jobs(fsp)) {
		return;
	}
	(void)smbd_smb2_ros_file_jobs(fsp, false, &synced);
	if (synced >= p->sync_tag) {
		tn_clean_file(fsp);
	}
	p->sync_tag = 0;
}

/*
 * smbd calls this when it starts to close or disconnect fsp. The close frees
 * the sync tag of the reactors, so a wait for a flush ends now. If a reactor
 * still has a job on the file, the handles stay dirty.
 */
void truenas_hastate_closing(struct files_struct *fsp)
{
	if (fsp->hastate_pending == NULL) {
		return;
	}
	tn_clean_synced(fsp);
	fsp->hastate_pending->sync_tag = 0;
}

/*
 * smbd changed and stored the byte range locks of fsp. The lock sequence
 * array has the value of the request. Return an error only if the standby
 * can restore fsp without the change and smbd cannot fence the standby's
 * copy.
 */
NTSTATUS truenas_hastate_locked(struct files_struct *fsp)
{
	NTSTATUS status;

	if (!tn_recorded(fsp) || !lp_locking(fsp->conn->params)) {
		return NT_STATUS_OK;
	}
	if (!tn_fsp_survives(fsp)) {
		/* The standby must not restore the handle without its lock. */
		status = tn_unrecord(fsp) ? tn_promise(NULL) : NT_STATUS_OK;
		goto done;
	}
	if (!tn_is(fsp, TRUENAS_FSP_HA_SENT)) {
		/* The standby has no record of this handle. */
		tn_mark(fsp);
		return NT_STATUS_OK;
	}
	tn_unmark(fsp);
	status = tn_promise(fsp);
done:
	if (!NT_STATUS_IS_OK(status)) {
		DBG_ERR("%s: lock change not replicated and not fenced\n",
			fsp_str_dbg(fsp));
	}
	return status;
}

/*
 * Delete the record of fsp, which no longer survives a disconnect. Returns
 * true if the delete must wait for the standby: fsp holds byte range locks
 * that the standby has.
 */
static bool tn_unrecord_locks(struct files_struct *fsp)
{
	return tn_unrecord(fsp) && (fsp->current_lock_count != 0);
}

/* Records fsp again after a change of its state, or deletes its record. */
static void tn_update(struct files_struct *fsp)
{
	if (!tn_recorded(fsp)) {
		return;
	}
	if (!tn_fsp_survives(fsp)) {
		if (tn_unrecord_locks(fsp) &&
		    !NT_STATUS_IS_OK(tn_promise(NULL))) {
			DBG_ERR("%s: delete not replicated and not fenced\n",
				fsp_str_dbg(fsp));
		}
		return;
	}
	tn_mark(fsp);
}

/*
 * The lease of fsp changed from old_state. The handles of a lease in this
 * process share fsp->lease. A restored lease with less caching than the
 * client has is not safe: a change that adds write caching waits for the
 * standby. So does the delete of the record of a handle with byte range
 * locks that no longer survives. smbd holds the share mode lock here: the
 * wait comes after it, see truenas_hastate_settle(). The restore merges the
 * records of a lease, see tn_check_file().
 */
void truenas_hastate_lease(struct files_struct *fsp,
			   uint32_t old_state)
{
	struct files_struct *s = NULL;
	uint32_t new_state = fsp->lease->lease.lease_state;

	if (!tn_durable_enabled()) {
		return;
	}
	tn_this_process();
	for (s = file_find_di_first(fsp->conn->sconn, fsp->file_id, true);
	     s != NULL;
	     s = file_find_di_next(s, true)) {
		if ((s->lease != fsp->lease) || !tn_recorded(s)) {
			continue;
		}
		if (!tn_fsp_survives(s)) {
			tn_c.owed |= tn_unrecord_locks(s);
			continue;
		}
		tn_c.owed |= tn_is(s, TRUENAS_FSP_HA_SENT) &&
			     (new_state & SMB2_LEASE_WRITE) &&
			     !(old_state & SMB2_LEASE_WRITE);
		tn_mark(s);
	}
}

/*
 * Waits for the standby if a lease change, a rename or a break of read caching
 * needs it. smbd makes these changes under the share mode lock and must not
 * wait there, so each path that releases the lock calls this before the reply
 * or the write. The tick also calls this. While smbd holds a share mode lock,
 * this function does nothing.
 */
void truenas_hastate_settle(void)
{
	tn_this_process();
	if (!tn_c.owed || share_mode_lock_held()) {
		return;
	}
	tn_c.owed = false;
	if (!NT_STATUS_IS_OK(tn_promise(NULL))) {
		DBG_ERR("change not replicated and not fenced\n");
	}
}

/*
 * The end of a break takes the handle caching away from fsp. Once smbd stores
 * the new state, another client can change the file without a break, and a
 * failover could then restore the old read caching from the record. smbd
 * therefore deletes the record and waits for the standby before it stores the
 * state.
 */
static void tn_caching_ends(struct files_struct *fsp, bool *promise)
{
	if (!tn_recorded(fsp)) {
		return;
	}
	*promise |= tn_is(fsp, TRUENAS_FSP_HA_SENT);
	(void)tn_unrecord(fsp);
}

static void tn_caching_ended(bool promise)
{
	if (promise && !NT_STATUS_IS_OK(tn_promise(NULL))) {
		DBG_ERR("end of handle caching not replicated and not "
			"fenced\n");
	}
}

/*
 * The client acknowledged the break of the lease key to new_state, or the
 * break timed out. smbd calls this before downgrade_lease() and without the
 * share mode lock.
 */
void truenas_hastate_lease_break_done(struct smbd_server_connection *sconn,
				      uint32_t num_file_ids,
				      const struct file_id *ids,
				      const struct smb2_lease_key *key,
				      uint32_t new_state)
{
	struct files_struct *s = NULL;
	bool promise = false;
	uint32_t i;

	if ((new_state & SMB2_LEASE_HANDLE) || !tn_durable_enabled()) {
		return;
	}
	tn_this_process();
	for (i = 0; i < num_file_ids; i++) {
		for (s = file_find_di_first(sconn, ids[i], true);
		     s != NULL;
		     s = file_find_di_next(s, true)) {
			if ((s->oplock_type == LEASE_OPLOCK) &&
			    (s->lease != NULL) &&
			    smb2_lease_key_equal(&s->lease->lease.lease_key,
						 key)) {
				tn_caching_ends(s, &promise);
			}
		}
	}
	tn_caching_ended(promise);
}

/*
 * The client acknowledged the oplock break of fsp, or the break timed out. An
 * oplock has no handle caching after a break. smbd calls this before it stores
 * the oplock and without the share mode lock.
 */
void truenas_hastate_oplock_break_done(struct files_struct *fsp)
{
	bool promise = false;

	if (!tn_durable_enabled()) {
		return;
	}
	tn_this_process();
	tn_caching_ends(fsp, &promise);
	tn_caching_ended(promise);
}

/*
 * Delete on close of a name of the file was cancelled. A handle of a name
 * without a delete token survives a disconnect again, so it gets a record at
 * the next tick. Returns true if such a handle has sync=always.
 */
static bool tn_delete_cancelled(struct files_struct *fsp)
{
	struct share_mode_lock *lck = NULL;
	struct files_struct *s = NULL;
	struct files_struct **update = NULL;
	size_t i, n = 0;
	bool always = false;

	lck = get_existing_share_mode_lock(talloc_tos(), fsp->file_id);
	if (lck == NULL) {
		return false;
	}
	for (s = file_find_di_first(fsp->conn->sconn, fsp->file_id, true);
	     s != NULL;
	     s = file_find_di_next(s, true)) {
		struct files_struct **tmp = NULL;

		if (!tn_is(s, TRUENAS_FSP_HA_DELETE_PENDING) ||
		    is_delete_on_close_set(lck, s->name_hash)) {
			continue;
		}
		tn_set(s, TRUENAS_FSP_HA_DELETE_PENDING, false);
		always |= tn_is(s, TRUENAS_FSP_HA_SYNC_ALWAYS);
		if (s == fsp) {
			continue;
		}
		tmp = talloc_realloc(talloc_tos(),
				     update,
				     struct files_struct *,
				     n + 1);
		if (tmp == NULL) {
			/* recorded again at their next change */
			continue;
		}
		update = tmp;
		update[n++] = s;
	}
	TALLOC_FREE(lck);
	/* An update can wait for the standby: not under the lock. */
	for (i = 0; i < n; i++) {
		tn_update(update[i]);
	}
	TALLOC_FREE(update);
	return always;
}

/* Delete on close of fsp changed, see smb_set_file_disposition_info(). */
void truenas_hastate_delete_on_close(struct files_struct *fsp,
				     bool delete_on_close)
{
	bool always;

	if (!tn_durable_enabled()) {
		return;
	}
	if (delete_on_close) {
		tn_delete_pending(fsp);
		return;
	}
	always = tn_delete_cancelled(fsp);
	tn_update(fsp);
	if (always) {
		/* The standby must have the handles again before the reply. */
		(void)tn_promise(NULL);
	}
}

/*
 * fsp_set_smb_fname() gave fsp a new name. The restore finds the file at that
 * name and checks the change cookie, which a rename also changes.
 */
void truenas_hastate_renamed(struct files_struct *fsp)
{
	SMB_STRUCT_STAT sbuf;

	if (!tn_recorded(fsp)) {
		return;
	}
	if (SMB_VFS_FSTAT(fsp, &sbuf) == 0) {
		fsp->hastate_change_cookie = sbuf.st_ex_change_cookie;
	}
	tn_mark(fsp);
	if (tn_is(fsp, TRUENAS_FSP_HA_SYNC_ALWAYS)) {
		/*
		 * ZFS committed the rename, so the standby needs the new name
		 * before the reply. truenas_hastate_settle() waits after the
		 * share mode lock.
		 */
		tn_c.owed = true;
	}
}

/*
 * The scavenger tracks the disconnected durable handles. It keeps a
 * connection to the daemon and sends the disconnected handles to each new
 * instance of the daemon, see tn_resend_disconnected().
 */
void truenas_hastate_scavenger_start(void)
{
	if (!tn_durable_enabled()) {
		return;
	}
	tn_this_process();
	tn_c.scavenger = true;
	if (!tn_connect(TN_WORKER)) {
		tn_reconnect_later();
	}
}

/* The scavenger, a purge or a failed reconnect removed a handle. */
void truenas_hastate_forget(uint64_t open_persistent_id)
{
	if (!tn_durable_enabled()) {
		return;
	}
	tn_mark_delete(open_persistent_id);
}

/* Tells the daemon to delete the records of owner. */
static void tn_forget_owner(uint32_t owner)
{
	int ret;

	if (!tn_connect(TN_CLEANUPD)) {
		return;
	}
	/* unique_id 0: the processes with this pid that exited */
	ret = smbhad_forget(tn_c.conn, owner);
	if (ret != 0) {
		tn_failed("forgetting a process", ret);
		return;
	}
	tn_c.last_used = time(NULL);
}

static void tn_forget_markers_fn(struct tevent_context *ev,
				 struct tevent_timer *te,
				 struct timeval current_time,
				 void *private_data)
{
	uint32_t pid = (uintptr_t)private_data;

	tn_forget_owner(TN_BREAK_MARKER_OWNER | pid);
}

/*
 * An smbd child exited. cleanupd knows only its pid. A child that exited
 * uncleanly did not disconnect its durable handles, so no client can reconnect
 * them.
 *
 * The standby needs a break marker of the child until the handles of the
 * broken lease have no records. A connected client ends the break within
 * OPLOCK_BREAK_TIMEOUT seconds. The scavenger removes a disconnected handle
 * after at most 16 minutes, so the break markers stay for 20 minutes by
 * default.
 */
void truenas_hastate_forget_pid(pid_t pid)
{
	int secs = lp_parm_int(-1, "truenas smbhad", "marker secs", 1200);

	if (!tn_durable_enabled()) {
		return;
	}
	tn_forget_owner((uint32_t)pid);
	(void)tevent_add_timer(global_event_context(),
			       NULL,
			       timeval_current_ofs(secs, 0),
			       tn_forget_markers_fn,
			       (void *)(uintptr_t)pid);
}

/*
 * The process exits after it closed or disconnected its handles. Send the
 * pending records and deletes.
 */
void truenas_hastate_exit(void)
{
	tn_this_process();
	/* The daemon forgets the connections when cleanupd reports the exit. */
	tn_c.client = NULL;
	if (tn_c.pending == NULL) {
		return;
	}
	if (!tn_connect(TN_WORKER) ||
	    !tn_submit(TN_SYNC_LOCAL, NULL, false)) {
		DBG_WARNING("durable handle changes not sent at exit\n");
	}
}
