/*
   Unix SMB/CIFS implementation.
   Directory handling routines
   Copyright (C) Andrew Tridgell 1992-1998
   Copyright (C) Jeremy Allison 2007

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
#include "system/filesys.h"
#include "locking/share_mode_lock.h"
#include "smbd/smbd.h"
#include "smbd/globals.h"
#include "libcli/security/security.h"
#include "lib/util/bitmap.h"
#include "../lib/util/memcache.h"
#include "../librpc/gen_ndr/open_files.h"
#include "lib/util/string_wrappers.h"
#include "libcli/smb/reparse.h"
#include "source3/smbd/dir.h"
#include "source3/include/serverid.h"
#include "smbd/truenas_mdcache.h"

/*
   This module implements directory related functions for Samba.
*/

/* "Special" directory offsets. */
#define END_OF_DIRECTORY_OFFSET ((long)-1)
#define START_OF_DIRECTORY_OFFSET ((long)0)
#define DOT_DOT_DIRECTORY_OFFSET ((long)0x80000000)

/* Make directory handle internals available. */

/*
 * A window of names read ahead of a listing and stat'ed in one batch
 * for dirent_from_cache(); the next window's batch runs while this one
 * goes out.
 */
struct dir_prefetch_window {
	char **names;
	struct vfs_attr_entry *ents;	/* names[i] and its stat */
	struct file_id *ids;		/* of the stat'ed entries */
	size_t count;
	size_t next;
	uint64_t epoch;			/* mdcache_epoch() of the stats */
};

struct dir_stat_prefetch {
	size_t batch;		/* window size, 0 off */
	bool enabled;		/* the listing is on the cache path */
	struct dir_prefetch_window win[2];
	uint8_t cur;		/* win[cur] goes out, win[!cur] is read ahead */
	const SMB_STRUCT_STAT *cur_st;	/* of the last name returned */
	const struct file_id *cur_id;
};

struct smb_Dir {
	connection_struct *conn;
	DIR *dir;
	struct smb_filename *dir_smb_fname;
	unsigned int file_number;
	bool case_sensitive;
	files_struct *fsp; /* Back pointer to containing fsp, only
			      set from OpenDir_fsp(). */
	struct dir_stat_prefetch prefetch;
	struct files_struct *entry_fsp;	/* dir_entry_fsp() */
	size_t entry_name_at;		/* name's offset in its path */
};

static void dir_prefetch_reset(struct smb_Dir *dir_hnd);

/* the batch in flight, one per smbd */
static struct {
	struct smb_Dir *hnd;
	struct dir_prefetch_window *win;
} dir_prefetch_inflight;

struct dptr_struct {
	struct dptr_struct *next, *prev;
	int dnum;
	struct smb_Dir *dir_hnd;
	char *wcard;
	uint32_t attr;
	bool has_wild; /* Set to true if the wcard entry has MS wildcard characters in it. */
	bool did_stat; /* Optimisation for non-wcard searches. */
	SMB_STRUCT_STAT wcard_st; /* lstat of a non-wcard search */
	bool priv;     /* Directory handle opened with privilege. */

	char *last_name_sent;	/* for name-based trans2 resume */

	unsigned int cache_misses; /* in a row, see DIRENT_CACHE_MISSES */

	struct {
		char *fname;
		struct smb_filename *smb_fname;
		uint32_t mode;
		struct readdir_attr_data *rdattr;
	} overflow;
};

static NTSTATUS OpenDir_fsp(
	TALLOC_CTX *mem_ctx,
	connection_struct *conn,
	files_struct *fsp,
	const char *mask,
	uint32_t attr,
	bool open_stream,
	struct smb_Dir **_dir_hnd);

static int smb_Dir_destructor(struct smb_Dir *dir_hnd);

#define INVALID_DPTR_KEY (-3)

/****************************************************************************
 Initialise the dir bitmap.
****************************************************************************/

bool init_dptrs(struct smbd_server_connection *sconn)
{
	if (sconn->searches.dptr_bmap) {
		return true;
	}

	sconn->searches.dptr_bmap = bitmap_talloc(
		sconn, MAX_DIRECTORY_HANDLES);

	if (sconn->searches.dptr_bmap == NULL) {
		return false;
	}

	return true;
}

/****************************************************************************
 Get the struct dptr_struct for a dir index.
****************************************************************************/

static struct dptr_struct *dptr_get(struct smbd_server_connection *sconn,
				    int key)
{
	struct dptr_struct *dptr;

	for (dptr = sconn->searches.dirptrs; dptr != NULL; dptr = dptr->next) {
		if(dptr->dnum != key) {
			continue;
		}
		DLIST_PROMOTE(sconn->searches.dirptrs, dptr);
		return dptr;
	}
	return(NULL);
}

/****************************************************************************
 Get the dir path for a dir index.
****************************************************************************/

const char *dptr_path(struct smbd_server_connection *sconn, int key)
{
	struct dptr_struct *dptr = dptr_get(sconn, key);
	if (dptr)
		return(dptr->dir_hnd->dir_smb_fname->base_name);
	return(NULL);
}

/****************************************************************************
 Get the dir wcard for a dir index.
****************************************************************************/

const char *dptr_wcard(struct smbd_server_connection *sconn, int key)
{
	struct dptr_struct *dptr = dptr_get(sconn, key);
	if (dptr)
		return(dptr->wcard);
	return(NULL);
}

/****************************************************************************
 Get the dir attrib for a dir index.
****************************************************************************/

uint16_t dptr_attr(struct smbd_server_connection *sconn, int key)
{
	struct dptr_struct *dptr = dptr_get(sconn, key);
	if (dptr)
		return(dptr->attr);
	return(0);
}

/****************************************************************************
 Close all dptrs for a cnum.
****************************************************************************/

void dptr_closecnum(connection_struct *conn)
{
	struct dptr_struct *dptr, *next;
	struct smbd_server_connection *sconn = conn->sconn;

	if (sconn == NULL) {
		return;
	}

	for(dptr = sconn->searches.dirptrs; dptr; dptr = next) {
		next = dptr->next;
		if (dptr->dir_hnd->conn == conn) {
			/*
			 * Need to make a copy, "dptr" will be gone
			 * after close_file_free() returns
			 */
			struct files_struct *fsp = dptr->dir_hnd->fsp;
			close_file_free(NULL, &fsp, NORMAL_CLOSE);
		}
	}
}

/****************************************************************************
 Create a new dir ptr. If the flag old_handle is true then we must allocate
 from the bitmap range 0 - 255 as old SMBsearch directory handles are only
 one byte long. If old_handle is false we allocate from the range
 256 - MAX_DIRECTORY_HANDLES. We bias the number we return by 1 to ensure
 a directory handle is never zero.
 wcard must not be zero.
****************************************************************************/

NTSTATUS dptr_create(connection_struct *conn,
		struct smb_request *req,
		files_struct *fsp,
		bool old_handle,
		const char *wcard,
		uint32_t attr,
		struct dptr_struct **dptr_ret)
{
	struct smbd_server_connection *sconn = conn->sconn;
	struct dptr_struct *dptr = NULL;
	struct smb_Dir *dir_hnd = NULL;
	bool has_wild;
	NTSTATUS status;

	DBG_INFO("dir=%s\n", fsp_str_dbg(fsp));

	if (sconn == NULL) {
		DBG_ERR("called with fake connection_struct\n");
		return NT_STATUS_INTERNAL_ERROR;
	}

	if (!wcard) {
		return NT_STATUS_INVALID_PARAMETER;
	}

	status = check_any_access_fsp(fsp, SEC_DIR_LIST);
	if (!NT_STATUS_IS_OK(status)) {
		DBG_INFO("directory %s not open for LIST access\n",
			 fsp_str_dbg(fsp));
		return status;
	}

	if ((req != NULL && req->posix_pathnames) || ISDOT(wcard)) {
		has_wild = true;
	} else {
		has_wild = ms_has_wild(wcard);
	}

	/* A search without wildcards stats the name and never reads */
	status = OpenDir_fsp(NULL, conn, fsp, wcard, attr, has_wild, &dir_hnd);
	if (!NT_STATUS_IS_OK(status)) {
		return status;
	}

	dptr = talloc_zero(NULL, struct dptr_struct);
	if(!dptr) {
		DBG_ERR("talloc failed\n");
		TALLOC_FREE(dir_hnd);
		return NT_STATUS_NO_MEMORY;
	}

	dptr->dir_hnd = dir_hnd;
	dptr->wcard = talloc_strdup(dptr, wcard);
	if (!dptr->wcard) {
		TALLOC_FREE(dptr);
		TALLOC_FREE(dir_hnd);
		return NT_STATUS_NO_MEMORY;
	}
	dptr->has_wild = has_wild;
	if (has_wild) {
		/* a window is stat'ed before the one before it has gone out */
		int batch = lp_parm_int(SNUM(conn), "smbd", "dir prefetch", 32);

		dir_hnd->prefetch.batch = (batch > 0) ? batch : 0;
	}

	dptr->attr = attr;

	if (conn_using_smb2(sconn)) {
		goto done;
	}

	if(old_handle) {

		/*
		 * This is an old-style SMBsearch request. Ensure the
		 * value we return will fit in the range 1-255.
		 */

		dptr->dnum = bitmap_find(sconn->searches.dptr_bmap, 0);

		if(dptr->dnum == -1 || dptr->dnum > 254) {
			DBG_ERR("returned %d: Error - all old "
				"dirptrs in use ?\n",
				dptr->dnum);
			TALLOC_FREE(dptr);
			TALLOC_FREE(dir_hnd);
			return NT_STATUS_TOO_MANY_OPENED_FILES;
		}
	} else {

		/*
		 * This is a new-style trans2 request. Allocate from
		 * a range that will return 256 - MAX_DIRECTORY_HANDLES.
		 */

		dptr->dnum = bitmap_find(sconn->searches.dptr_bmap, 255);

		if(dptr->dnum == -1 || dptr->dnum < 255) {
			DBG_ERR("returned %d: Error - all new "
				"dirptrs in use ?\n",
				dptr->dnum);
			TALLOC_FREE(dptr);
			TALLOC_FREE(dir_hnd);
			return NT_STATUS_TOO_MANY_OPENED_FILES;
		}
	}

	bitmap_set(sconn->searches.dptr_bmap, dptr->dnum);

	dptr->dnum += 1; /* Always bias the dnum by one - no zero dnums allowed. */

	DLIST_ADD(sconn->searches.dirptrs, dptr);

done:
	DBG_INFO("creating new dirptr [%d] for path [%s]\n",
		 dptr->dnum, fsp_str_dbg(fsp));

	*dptr_ret = dptr;

	return NT_STATUS_OK;
}


/****************************************************************************
 Wrapper functions to access the lower level directory handles.
****************************************************************************/

void dptr_CloseDir(files_struct *fsp)
{
	struct smbd_server_connection *sconn = NULL;

	if (fsp->dptr == NULL) {
		return;
	}
	sconn = fsp->conn->sconn;

	/*
	 * The destructor for the struct smb_Dir (fsp->dptr->dir_hnd)
	 * now handles all resource deallocation.
	 */

	DBG_INFO("closing dptr key %d\n", fsp->dptr->dnum);

	if (sconn != NULL && !conn_using_smb2(sconn)) {
		DLIST_REMOVE(sconn->searches.dirptrs, fsp->dptr);

		/*
		 * Free the dnum in the bitmap. Remember the dnum value is
		 * always biased by one with respect to the bitmap.
		 */

		if (!bitmap_query(sconn->searches.dptr_bmap,
				  fsp->dptr->dnum - 1))
		{
			DBG_ERR("closing dnum = %d and bitmap not set !\n",
				fsp->dptr->dnum);
		}

		bitmap_clear(sconn->searches.dptr_bmap, fsp->dptr->dnum - 1);
	}

	TALLOC_FREE(fsp->dptr->dir_hnd);
	TALLOC_FREE(fsp->dptr);
}

void dptr_RewindDir(struct dptr_struct *dptr)
{
	RewindDir(dptr->dir_hnd);
	dptr->did_stat = false;
	dptr->cache_misses = 0;
	TALLOC_FREE(dptr->overflow.fname);
	TALLOC_FREE(dptr->overflow.smb_fname);
	TALLOC_FREE(dptr->overflow.rdattr);
}

unsigned int dptr_FileNumber(struct dptr_struct *dptr)
{
	return dptr->dir_hnd->file_number;
}

bool dptr_has_wild(struct dptr_struct *dptr)
{
	return dptr->has_wild;
}

int dptr_dnum(struct dptr_struct *dptr)
{
	return dptr->dnum;
}

bool dptr_get_priv(struct dptr_struct *dptr)
{
	return dptr->priv;
}

void dptr_set_priv(struct dptr_struct *dptr)
{
	dptr->priv = true;
}

bool dptr_case_sensitive(struct dptr_struct *dptr)
{
	return dptr->dir_hnd->case_sensitive;
}

/****************************************************************************
 Return the next visible file name, skipping veto'd and invisible files.
****************************************************************************/

char *dptr_ReadDirName(TALLOC_CTX *ctx, struct dptr_struct *dptr)
{
	struct stat_ex st = {
		.st_ex_nlink = 0,
	};
	struct smb_Dir *dir_hnd = dptr->dir_hnd;
	struct files_struct *dir_fsp = dir_hnd->fsp;
	struct smb_filename *dir_name = dir_fsp->fsp_name;
	struct smb_filename smb_fname_base;
	bool retry_scanning = false;
	int ret;

	if (dptr->has_wild) {
		const char *name_temp = NULL;
		char *talloced = NULL;
		name_temp = ReadDirName(dir_hnd, &talloced);
		if (name_temp == NULL) {
			return NULL;
		}
		if (talloced != NULL) {
			return talloc_move(ctx, &talloced);
		}
		return talloc_strdup(ctx, name_temp);
	}

	dir_hnd->prefetch.cur_st = NULL;
	dir_hnd->prefetch.cur_id = NULL;

	if (dptr->did_stat) {
		/*
		 * No wildcard, this is not a real directory traverse
		 * but a "stat" call behind a query_directory. We've
		 * been here, nothing else to look at.
		 */
		return NULL;
	}
	dptr->did_stat = true;

	/* Create an smb_filename with stream_name == NULL. */
	smb_fname_base = (struct smb_filename){
		.base_name = dptr->wcard,
		.flags = dir_name->flags,
		.twrp = dir_name->twrp,
	};

	/*
	 * The lstat goes to smbd_dirptr_get_entry() with the name. A
	 * symlink exists only if its target exists, except for POSIX.
	 */
	ret = SMB_VFS_FSTATAT(dir_hnd->conn,
			      dir_fsp,
			      &smb_fname_base,
			      &st,
			      AT_SYMLINK_NOFOLLOW);
	if ((ret == 0) && S_ISLNK(st.st_ex_mode) &&
	    !(dir_name->flags & SMB_FILENAME_POSIX_PATH))
	{
		struct stat_ex target = {
			.st_ex_nlink = 0,
		};

		ret = SMB_VFS_FSTATAT(
			dir_hnd->conn, dir_fsp, &smb_fname_base, &target, 0);
	}
	if (ret == 0) {
		dptr->wcard_st = st;
		dir_hnd->prefetch.cur_st = &dptr->wcard_st;
		return talloc_strdup(ctx, dptr->wcard);
	}

	/*
	 * If we get any other error than ENOENT or ENOTDIR
	 * then the file exists, we just can't stat it.
	 */
	if (errno != ENOENT && errno != ENOTDIR) {
		return talloc_strdup(ctx, dptr->wcard);
	}

	/*
	 * A scan will find the long version of a mangled name as
	 * wildcard.
	 */
	retry_scanning |= mangle_is_mangled(dptr->wcard,
					    dir_hnd->conn->params);

	/*
	 * Also retry scanning if the client requested case
	 * insensitive semantics and the file system does not provide
	 * it.
	 */
	retry_scanning |= (!dir_hnd->case_sensitive &&
			   (dir_hnd->conn->fs_capabilities &
			    FILE_CASE_SENSITIVE_SEARCH));

	if (retry_scanning) {
		char *found_name = NULL;
		NTSTATUS status;

		status = get_real_filename_at(dir_fsp,
					      dptr->wcard,
					      ctx,
					      &found_name);
		if (NT_STATUS_IS_OK(status)) {
			return found_name;
		}
	}

	return NULL;
}

struct files_struct *dir_hnd_fetch_fsp(struct smb_Dir *dir_hnd)
{
	return dir_hnd->fsp;
}

/****************************************************************************
 Fetch the fsp associated with the dptr_num.
****************************************************************************/

files_struct *dptr_fetch_lanman2_fsp(struct smbd_server_connection *sconn,
				       int dptr_num)
{
	struct dptr_struct *dptr  = dptr_get(sconn, dptr_num);
	if (dptr == NULL) {
		return NULL;
	}
	DBG_NOTICE("fetching dirptr %d for path %s\n",
		   dptr_num,
		   dptr->dir_hnd->dir_smb_fname->base_name);
	return dptr->dir_hnd->fsp;
}

/* Whether listing an entry without opening it can give the same answer */
static bool dirent_cache_usable(connection_struct *conn,
				const struct smb_filename *dir_fname,
				bool get_dosmode)
{
	int snum = SNUM(conn);

	return get_dosmode && lp_kernel_dosmodes(snum) &&
	       !(dir_fname->flags & SMB_FILENAME_POSIX_PATH) &&
	       (dir_fname->twrp == 0) && !lp_ea_support(snum) &&
	       !(conn->fs_capabilities & FILE_FILE_COMPRESSION) &&
	       !lp_hide_unreadable(snum) && !lp_hide_unwriteable_files(snum) &&
	       !lp_hide_special_files(snum) &&
	       (lp_hide_new_files_timeout(snum) == 0);
}

/* TrueNAS ABE lists a file if the user could open it read-only */
static void dirent_abe_remember(struct files_struct *fsp)
{
	const SMB_STRUCT_STAT *st = &fsp->fsp_name->st;
	uint64_t cookie = st->st_ex_change_cookie;
	struct mdcache_inode *slot = NULL;

	if (!S_ISREG(st->st_ex_mode) && !S_ISDIR(st->st_ex_mode)) {
		return;
	}

	/* fetch, not peek: a hidden entry gets no later chance at a slot */
	slot = mdcache_inode_fetch(fsp);
	if ((slot == NULL) || (slot->cookie != cookie)) {
		return;
	}
	mdcache_abe_put(fsp->conn, slot,
			!(fsp_get_status_flags(fsp) & O_PATH));
}

/*
 * The handle's fd-less fsp, re-pointed at an entry: the directory's
 * path with the entry's name after it. A module's fsp extensions are
 * dropped first.
 */
static struct files_struct *dir_entry_fsp(struct smb_Dir *dir_hnd,
					  const struct smb_filename *smb_fname,
					  const struct file_id *id)
{
	struct files_struct *fsp = dir_hnd->entry_fsp;
	struct smb_filename *name = NULL;
	size_t len = strlen(smb_fname->base_name);
	size_t need;

	if (fsp == NULL) {
		fsp = fsp_new_fdless(dir_hnd->fsp, smb_fname);
		if (fsp == NULL) {
			return NULL;
		}
		dir_hnd->entry_fsp = fsp;
		dir_hnd->entry_name_at =
			strlen(fsp->fsp_name->base_name) - len;
		return fsp;
	}
	vfs_remove_all_fsp_extensions(fsp);
	name = fsp->fsp_name;
	need = dir_hnd->entry_name_at + len + 1;
	if (talloc_get_size(name->base_name) < need) {
		char *grown = talloc_realloc(name, name->base_name, char, need);

		if (grown == NULL) {
			return NULL;
		}
		name->base_name = grown;
	}
	memcpy(name->base_name + dir_hnd->entry_name_at,
	       smb_fname->base_name,
	       len + 1);
	name->twrp = smb_fname->twrp;
	name->flags = smb_fname->flags;
	name->st = smb_fname->st;
	name->st.cached_dos_attributes = FILE_ATTRIBUTE_INVALID;
	fsp->fsp_flags.is_directory = S_ISDIR(name->st.st_ex_mode);
	fsp->file_id = *id;
	return fsp;
}

enum dirent_cached { DIRENT_OPEN, DIRENT_HIDDEN, DIRENT_LISTED };

/* A listing stops trying the cache after this many entries in a row miss */
#define DIRENT_CACHE_MISSES 32

/*
 * List smb_fname without opening it. With kernel dosmodes the stat by name
 * gives the DOS attributes. ABE answers and what modules cached come from
 * the metadata cache for the version of the file that stat finds.
 * DIRENT_OPEN means it has to be opened after all.
 */
static enum dirent_cached dirent_from_cache(TALLOC_CTX *ctx,
					    struct smb_Dir *dir_hnd,
					    struct smb_filename *smb_fname,
					    uint32_t *_mode,
					    struct readdir_attr_data **_rdattr)
{
	connection_struct *conn = dir_hnd->conn;
	const SMB_STRUCT_STAT *st = &smb_fname->st;
	struct files_struct *fsp = NULL;
	struct mdcache_inode *slot = NULL;
	struct file_id id;
	uint32_t mode;
	NTSTATUS status;
	int rc;

	if (VALID_STAT(smb_fname->st)) {
		rc = 0;
	} else {
		rc = SMB_VFS_FSTATAT(conn,
				     dir_hnd->fsp,
				     smb_fname,
				     &smb_fname->st,
				     AT_SYMLINK_NOFOLLOW);
	}
	if ((rc != 0) ||
	    (!S_ISREG(st->st_ex_mode) && !S_ISDIR(st->st_ex_mode)) ||
	    ((conn->internal_tcon_flags & TCON_FLAG_NOXDEV) &&
	     (st->st_ex_dev != dir_hnd->dir_smb_fname->st.st_ex_dev))) {
		return DIRENT_OPEN;
	}

	if (dir_hnd->prefetch.cur_id != NULL) {
		id = *dir_hnd->prefetch.cur_id;
	} else {
		id = vfs_file_id_from_sbuf(conn, st);
	}

	/* ABE first: a hidden entry needs nothing else */
	if ((conn->internal_tcon_flags & TCON_FLAG_TRUENAS_ABE) &&
	    !ISDOT(smb_fname->base_name) && !ISDOTDOT(smb_fname->base_name)) {
		bool visible;

		slot = mdcache_inode_peek(&id, st->st_ex_change_cookie);
		if ((slot == NULL) || !mdcache_abe_get(conn, slot, &visible)) {
			return DIRENT_OPEN;
		}
		if (!visible) {
			return DIRENT_HIDDEN;
		}
	}

	fsp = dir_entry_fsp(dir_hnd, smb_fname, &id);
	if (fsp == NULL) {
		return DIRENT_OPEN;
	}

	status = fdos_mode_vfs(fsp, &mode);
	if (!NT_STATUS_IS_OK(status) ||
	    (mode & FILE_ATTRIBUTE_REPARSE_POINT)) {
		return DIRENT_OPEN;
	}

	if (_rdattr != NULL) {
		status = SMB_VFS_FREADDIR_ATTR(fsp, ctx, _rdattr);
		if (!NT_STATUS_IS_OK(status) &&
		    !NT_STATUS_EQUAL(status, NT_STATUS_NOT_SUPPORTED)) {
			TALLOC_FREE(*_rdattr);
			return DIRENT_OPEN;
		}
	}

	smb_fname->st = fsp->fsp_name->st;
	*_mode = mode;
	return DIRENT_LISTED;
}

bool smbd_dirptr_get_entry(TALLOC_CTX *ctx,
			   struct dptr_struct *dirptr,
			   const char *mask,
			   uint32_t dirtype,
			   bool dont_descend,
			   bool get_dosmode_in,
			   bool (*match_fn)(TALLOC_CTX *ctx,
					    void *private_data,
					    const char *dname,
					    const char *mask,
					    char **_fname),
			   void *private_data,
			   char **_fname,
			   struct smb_filename **_smb_fname,
			   uint32_t *_mode,
			   struct readdir_attr_data **_rdattr)
{
	struct smb_Dir *dir_hnd = dirptr->dir_hnd;
	connection_struct *conn = dir_hnd->conn;
	struct smb_filename *dir_fname = dir_hnd->dir_smb_fname;
	bool posix = (dir_fname->flags & SMB_FILENAME_POSIX_PATH);
	const bool toplevel = ISDOT(dir_fname->base_name);
	const bool try_cache = dirent_cache_usable(conn,
						   dir_fname,
						   get_dosmode_in);
	NTSTATUS status;

	*_smb_fname = NULL;
	*_mode = 0;
	if (_rdattr != NULL) {
		*_rdattr = NULL;
	}

	if (dirptr->overflow.smb_fname != NULL) {
		*_fname = talloc_move(ctx, &dirptr->overflow.fname);
		*_smb_fname = talloc_move(ctx, &dirptr->overflow.smb_fname);
		*_mode = dirptr->overflow.mode;
		if (_rdattr != NULL) {
			*_rdattr = talloc_move(ctx, &dirptr->overflow.rdattr);
		}
		TALLOC_FREE(dirptr->overflow.rdattr);
		return true;
	}

	if (dont_descend && (dptr_FileNumber(dirptr) >= 2)) {
		/*
		 * . and .. were returned first, we're done showing
		 * the directory as empty.
		 */
		return false;
	}

	while (true) {
		char *dname = NULL;
		char *fname = NULL;
		struct smb_filename *smb_fname = NULL;
		struct readdir_attr_data *rdattr = NULL;
		uint32_t mode = 0;
		bool get_dosmode = get_dosmode_in;
		bool toplevel_dotdot;
		bool visible;
		bool ok;
		const bool use_cache =
			try_cache &&
			(dirptr->cache_misses < DIRENT_CACHE_MISSES);

		dir_hnd->prefetch.enabled =
			use_cache && (dir_hnd->prefetch.batch != 0);

		dname = dptr_ReadDirName(ctx, dirptr);

		DBG_DEBUG("dir [%s] dirptr [%p] offset [%u] => "
			  "dname [%s]\n",
			  smb_fname_str_dbg(dir_fname),
			  dirptr,
			  dir_hnd->file_number,
			  dname ? dname : "(finished)");

		if (dname == NULL) {
			return false;
		}

		if (IS_VETO_PATH(conn, dname)) {
			TALLOC_FREE(dname);
			continue;
		}

		/*
		 * fname may get mangled, dname is never mangled.
		 * Whenever we're accessing the filesystem we use
		 * pathreal which is composed from dname.
		 */

		ok = match_fn(ctx, private_data, dname, mask, &fname);
		if (!ok) {
			TALLOC_FREE(dname);
			continue;
		}

		toplevel_dotdot = toplevel && ISDOTDOT(dname);

		smb_fname = synthetic_smb_fname(talloc_tos(),
						toplevel_dotdot ? "." : dname,
						NULL,
						dir_hnd->prefetch.cur_st,
						dir_fname->twrp,
						dir_fname->flags);
		if (smb_fname == NULL) {
			TALLOC_FREE(dname);
			return false;
		}

		if (use_cache) {
			switch (dirent_from_cache(ctx,
						  dir_hnd,
						  smb_fname,
						  &mode,
						  (_rdattr != NULL) ? &rdattr
								    : NULL)) {
			case DIRENT_HIDDEN:
				dirptr->cache_misses = 0;
				TALLOC_FREE(smb_fname);
				TALLOC_FREE(fname);
				TALLOC_FREE(dname);
				continue;
			case DIRENT_LISTED:
				dirptr->cache_misses = 0;
				goto listed;
			case DIRENT_OPEN:
				dirptr->cache_misses++;
				break;
			}
		}

		/*
		 * UCF_POSIX_PATHNAMES to avoid the readdir fallback
		 * if we get raced between readdir and unlink.
		 */
		status = openat_pathref_fsp_lcomp(dir_hnd->fsp,
						  smb_fname,
						  UCF_POSIX_PATHNAMES);
		if (!NT_STATUS_IS_OK(status)) {
			DBG_DEBUG("Could not open %s: %s\n",
				  dname,
				  nt_errstr(status));
			TALLOC_FREE(smb_fname);
			TALLOC_FREE(fname);
			TALLOC_FREE(dname);
			continue;
		}

		visible = is_visible_fsp(smb_fname->fsp);
		if (try_cache &&
		    (conn->internal_tcon_flags & TCON_FLAG_TRUENAS_ABE)) {
			dirent_abe_remember(smb_fname->fsp);
		}
		if (!visible) {
			TALLOC_FREE(smb_fname);
			TALLOC_FREE(fname);
			TALLOC_FREE(dname);
			continue;
		}

		/*
		 * If Share is configured not to step into child datasets,
		 * prevent their mountpoints from appearing in directory listings
		 * as well. NOTE that actual prevention of traversal is handled
		 * by RESOLVE_NO_XDEV flag in openat2. This part is merely
		 * cosmetic
		 */
		if (conn->internal_tcon_flags & TCON_FLAG_NOXDEV) {
			if (smb_fname->st.st_ex_dev != dir_fname->st.st_ex_dev) {
				TALLOC_FREE(smb_fname);
				TALLOC_FREE(fname);
				TALLOC_FREE(dname);
				continue;
			}
		}

		if (!S_ISLNK(smb_fname->st.st_ex_mode)) {
			goto done;
		}

		if (lp_host_msdfs() && lp_msdfs_root(SNUM(conn)) &&
		    is_msdfs_link(dir_hnd->fsp, smb_fname))
		{
			DBG_INFO("Masquerading msdfs link %s as a directory\n",
				 smb_fname->base_name);

			smb_fname->st.st_ex_mode = (smb_fname->st.st_ex_mode &
						    ~S_IFMT) |
						   S_IFDIR;
			smb_fname->fsp->fsp_name->st.st_ex_mode =
				smb_fname->st.st_ex_mode;

			mode = dos_mode_msdfs(conn, dname, &smb_fname->st);
			get_dosmode = false;
			goto done;
		}

		if (posix) {
			/*
			 * Posix always wants to see symlinks.
			 */
			goto done;
		}

		if (!lp_follow_symlinks(SNUM(conn))) {
			/*
			 * Hide symlinks not followed
			 */
			TALLOC_FREE(smb_fname);
			TALLOC_FREE(fname);
			TALLOC_FREE(dname);
			continue;
		}

		/*
		 * We have to find out if it's a dangling
		 * symlink. Use the fat logic behind
		 * openat_pathref_fsp().
		 */

		{
			struct files_struct *fsp = smb_fname->fsp;
			smb_fname_fsp_unlink(smb_fname);
			fd_close(fsp);
			file_free(NULL, fsp);
		}

		status = openat_pathref_fsp(dir_hnd->fsp, smb_fname);

		if (!NT_STATUS_IS_OK(status)) {
			/*
			 * Dangling symlink. Hide.
			 */
			TALLOC_FREE(smb_fname);
			TALLOC_FREE(fname);
			TALLOC_FREE(dname);
			continue;
		}

done:
		if (get_dosmode) {
			mode = fdos_mode(smb_fname->fsp);
			smb_fname->st = smb_fname->fsp->fsp_name->st;
		}

listed:
		if (!dir_check_ftype(mode, dirtype)) {
			DBG_INFO("[%s] attribs 0x%" PRIx32 " didn't match "
				 "0x%" PRIx32 "\n",
				 fname,
				 mode,
				 dirtype);
			TALLOC_FREE(rdattr);
			TALLOC_FREE(smb_fname);
			TALLOC_FREE(dname);
			TALLOC_FREE(fname);
			continue;
		}

		if (toplevel_dotdot) {
			/*
			 * Ensure posix fileid and sids are hidden
			 */
			smb_fname->st.st_ex_ino = 0;
			smb_fname->st.st_ex_dev = 0;
			smb_fname->st.st_ex_uid = -1;
			smb_fname->st.st_ex_gid = -1;
		}

		DBG_NOTICE("mask=[%s] found %s fname=%s (%s)\n",
			   mask,
			   smb_fname_str_dbg(smb_fname),
			   dname,
			   fname);

		TALLOC_FREE(dname);

		*_smb_fname = talloc_move(ctx, &smb_fname);
		*_fname = fname;
		*_mode = mode;
		if (_rdattr != NULL) {
			*_rdattr = rdattr;
		}

		return true;
	}

	return false;
}

void smbd_dirptr_push_overflow(struct dptr_struct *dirptr,
			       char **_fname,
			       struct smb_filename **_smb_fname,
			       uint32_t mode,
			       struct readdir_attr_data **_rdattr)
{
	SMB_ASSERT(dirptr->overflow.fname == NULL);
	SMB_ASSERT(dirptr->overflow.smb_fname == NULL);

	dirptr->overflow.fname = talloc_move(dirptr, _fname);
	dirptr->overflow.smb_fname = talloc_move(dirptr, _smb_fname);
	dirptr->overflow.mode = mode;
	dirptr->overflow.rdattr = talloc_move(dirptr, _rdattr);
}

void smbd_dirptr_set_last_name_sent(struct dptr_struct *dirptr,
				    char **_fname)
{
	TALLOC_FREE(dirptr->last_name_sent);
	dirptr->last_name_sent = talloc_move(dirptr, _fname);
}

char *smbd_dirptr_get_last_name_sent(struct dptr_struct *dirptr)
{
	return dirptr->last_name_sent;
}

/*******************************************************************
 Check to see if a user can read an fsp . This is only approximate,
 it is used as part of the "hide unreadable" option. Don't
 use it for anything security sensitive.
********************************************************************/

static bool user_can_read_fsp(struct files_struct *fsp)
{
	NTSTATUS status;
	uint32_t rejected_share_access = 0;
	uint32_t rejected_mask = 0;
	struct security_descriptor *sd = NULL;
	uint32_t access_mask = FILE_READ_DATA|
				FILE_READ_EA|
				FILE_READ_ATTRIBUTES|
				SEC_STD_READ_CONTROL;

	/*
	 * Never hide files from the root user.
	 * We use (uid_t)0 here not sec_initial_uid()
	 * as make test uses a single user context.
	 */

	if (get_current_uid(fsp->conn) == (uid_t)0) {
		return true;
	}

	/*
	 * We can't directly use smbd_check_access_rights_fsp()
	 * here, as this implicitly grants FILE_READ_ATTRIBUTES
	 * which the Windows access-based-enumeration code
	 * explicitly checks for on the file security descriptor.
	 * See bug:
	 *
	 * https://bugzilla.samba.org/show_bug.cgi?id=10252
	 *
	 * and the smb2.acl2.ACCESSBASED test for details.
	 */

	rejected_share_access = access_mask & ~(fsp->conn->share_access);
	if (rejected_share_access) {
		DBG_DEBUG("rejected share access 0x%x "
			"on %s (0x%x)\n",
			(unsigned int)access_mask,
			fsp_str_dbg(fsp),
			(unsigned int)rejected_share_access);
		return false;
        }

	status = SMB_VFS_FGET_NT_ACL(metadata_fsp(fsp),
			(SECINFO_OWNER |
			 SECINFO_GROUP |
			 SECINFO_DACL),
			talloc_tos(),
			&sd);

	if (!NT_STATUS_IS_OK(status)) {
		DBG_DEBUG("Could not get acl "
			"on %s: %s\n",
			fsp_str_dbg(fsp),
			nt_errstr(status));
		return false;
	}

	status = se_file_access_check(sd,
				get_current_nttok(fsp->conn),
				false,
				access_mask,
				&rejected_mask);

	TALLOC_FREE(sd);

	if (NT_STATUS_EQUAL(status, NT_STATUS_ACCESS_DENIED)) {
		DBG_DEBUG("rejected bits 0x%x read access for %s\n",
			(unsigned int)rejected_mask,
			fsp_str_dbg(fsp));
		return false;
        }
	return true;
}

/*******************************************************************
 Check to see if a user can write to an fsp.
 Always return true for directories.
 This is only approximate,
 it is used as part of the "hide unwriteable" option. Don't
 use it for anything security sensitive.
********************************************************************/

static bool user_can_write_fsp(struct files_struct *fsp)
{
	/*
	 * Never hide files from the root user.
	 * We use (uid_t)0 here not sec_initial_uid()
	 * as make test uses a single user context.
	 */

	if (get_current_uid(fsp->conn) == (uid_t)0) {
		return true;
	}

	if (fsp->fsp_flags.is_directory) {
		return true;
	}

	return can_write_to_fsp(fsp);
}

/*******************************************************************
  Is a file a "special" type ?
********************************************************************/

static bool file_is_special(connection_struct *conn,
			    const struct smb_filename *smb_fname)
{
	/*
	 * Never hide files from the root user.
	 * We use (uid_t)0 here not sec_initial_uid()
	 * as make test uses a single user context.
	 */

	if (get_current_uid(conn) == (uid_t)0) {
		return False;
	}

	SMB_ASSERT(VALID_STAT(smb_fname->st));

	if (S_ISREG(smb_fname->st.st_ex_mode) ||
	    S_ISDIR(smb_fname->st.st_ex_mode) ||
	    S_ISLNK(smb_fname->st.st_ex_mode))
		return False;

	return True;
}

/*******************************************************************
 Should the file be seen by the client?
********************************************************************/

bool is_visible_fsp(struct files_struct *fsp)
{
	bool hide_unreadable = false;
	bool hide_unwriteable = false;
	bool hide_special = false;
	int hide_new_files_timeout = 0;
	const char *last_component = NULL;

	hide_unreadable = lp_hide_unreadable(SNUM(fsp->conn));
	hide_unwriteable = lp_hide_unwriteable_files(SNUM(fsp->conn));
	hide_special = lp_hide_special_files(SNUM(fsp->conn));
	hide_new_files_timeout = lp_hide_new_files_timeout(SNUM(fsp->conn));

	if (!hide_unreadable &&
	    !hide_unwriteable &&
	    !hide_special &&
	    (fsp->conn->internal_tcon_flags & TCON_FLAG_TRUENAS_ABE) == 0 &&
	    (hide_new_files_timeout == 0))
	{
		return true;
	}

	fsp = metadata_fsp(fsp);

	/* Get the last component of the base name. */
	last_component = strrchr_m(fsp->fsp_name->base_name, '/');
	if (!last_component) {
		last_component = fsp->fsp_name->base_name;
	} else {
		last_component++; /* Go past '/' */
	}

	if (ISDOT(last_component) || ISDOTDOT(last_component)) {
		return true; /* . and .. are always visible. */
	}

	if (fsp_get_pathref_fd(fsp) == -1) {
		/*
		 * Symlink in POSIX mode or MS-DFS.
		 * We've checked veto files so the
		 * only thing we can check is the
		 * hide_new_files_timeout.
		 */
		if ((hide_new_files_timeout != 0) &&
		    !S_ISDIR(fsp->fsp_name->st.st_ex_mode)) {
			double age = timespec_elapsed(
				&fsp->fsp_name->st.st_ex_mtime);

			if (age < (double)hide_new_files_timeout) {
				return false;
			}
		}
		return true;
	}

	/* Honour _hide unreadable_ option */
	if (hide_unreadable && !user_can_read_fsp(fsp)) {
		DBG_DEBUG("file %s is unreadable.\n", fsp_str_dbg(fsp));
		return false;
	}

	/* Honour _hide unwriteable_ option */
	if (hide_unwriteable && !user_can_write_fsp(fsp)) {
		DBG_DEBUG("file %s is unwritable.\n", fsp_str_dbg(fsp));
		return false;
	}

	/* Honour _hide_special_ option */
	if (hide_special && file_is_special(fsp->conn, fsp->fsp_name)) {
		DBG_DEBUG("file %s is special.\n", fsp_str_dbg(fsp));
		return false;
	}

	if ((hide_new_files_timeout != 0) &&
	    !S_ISDIR(fsp->fsp_name->st.st_ex_mode)) {
		double age = timespec_elapsed(&fsp->fsp_name->st.st_ex_mtime);

		if (age < (double)hide_new_files_timeout) {
			return false;
		}
	}

	if (fsp->conn->internal_tcon_flags & TCON_FLAG_TRUENAS_ABE) {
		/*
		 * The SMB share connection has the TrueNAS ABE flag
		 * set. This means we try to do access-based enumeration
		 * on the filesystem (determined by whether the current
		 * credentials could open the specified file without
		 * resorting to O_PATH). If O_PATH was required then
		 * use lacks read access, and thus file should not be
		 * visible.
		 */
		int status_flags = fsp_get_status_flags(fsp);
		/* Only O_PATH opens a symlink, whoever can read it */
		if ((status_flags & O_PATH) &&
		    !S_ISLNK(fsp->fsp_name->st.st_ex_mode)) {
			return false;
		}
	}

	return true;
}

static int smb_Dir_destructor(struct smb_Dir *dir_hnd)
{
	files_struct *fsp = dir_hnd->fsp;

	if (dir_hnd->entry_fsp != NULL) {
		file_free(NULL, dir_hnd->entry_fsp);
		dir_hnd->entry_fsp = NULL;
	}
	dir_prefetch_reset(dir_hnd);
	if (dir_hnd->dir != NULL) {
		SMB_VFS_CLOSEDIR(dir_hnd->conn, dir_hnd->dir);
	} else if (fsp_get_pathref_fd(fsp) != -1) {
		/*
		 * Close the fd as closedir() would have. SMB_VFS_CLOSE() would
		 * log an audit CLOSE that searches with a stream don't get.
		 */
		close(fsp_get_pathref_fd(fsp));
	}
	fsp_set_fd(fsp, -1);
	if (fsp->dptr != NULL) {
		SMB_ASSERT(fsp->dptr->dir_hnd == dir_hnd);
		fsp->dptr->dir_hnd = NULL;
	}
	dir_hnd->fsp = NULL;
	return 0;
}

/*******************************************************************
 Open a directory.
********************************************************************/

static int smb_Dir_OpenDir_destructor(struct smb_Dir *dir_hnd)
{
	files_struct *fsp = dir_hnd->fsp;

	smb_Dir_destructor(dir_hnd);
	file_free(NULL, fsp);
	return 0;
}

NTSTATUS OpenDir(TALLOC_CTX *mem_ctx,
		 connection_struct *conn,
		 const struct smb_filename *smb_dname,
		 const char *mask,
		 uint32_t attr,
		 struct smb_Dir **_dir_hnd)
{
	struct files_struct *fsp = NULL;
	struct smb_Dir *dir_hnd = NULL;
	NTSTATUS status;

	status = open_internal_dirfsp(conn,
				      smb_dname,
				      O_RDONLY,
				      &fsp);
	if (!NT_STATUS_IS_OK(status)) {
		return status;
	}

	status = OpenDir_fsp(mem_ctx, conn, fsp, mask, attr, true, &dir_hnd);
	if (!NT_STATUS_IS_OK(status)) {
		return status;
	}

	/*
	 * This overwrites the destructor set by OpenDir_fsp() but
	 * smb_Dir_OpenDir_destructor() calls the OpenDir_fsp()
	 * destructor.
	 */
	talloc_set_destructor(dir_hnd, smb_Dir_OpenDir_destructor);

	*_dir_hnd = dir_hnd;
	return NT_STATUS_OK;
}

NTSTATUS OpenDir_from_pathref(TALLOC_CTX *mem_ctx,
			      struct files_struct *dirfsp,
			      const char *mask,
			      uint32_t attr,
			      struct smb_Dir **_dir_hnd)
{
	struct connection_struct *conn = dirfsp->conn;
	struct files_struct *new_fsp = NULL;
	struct smb_Dir *dir_hnd = NULL;
	const struct vfs_open_how how = {.flags = O_RDONLY | O_DIRECTORY};
	int old_fd;
	NTSTATUS status;

	status = create_internal_dirfsp(conn, dirfsp->fsp_name, &new_fsp);
	if (!NT_STATUS_IS_OK(status)) {
		return status;
	}

	if (dirfsp->fsp_flags.have_proc_fds &&
	    ((old_fd = fsp_get_pathref_fd(dirfsp)) != -1))
	{
		struct sys_proc_fd_path_buf buf;
		struct smb_filename proc_fname = {
			.base_name = sys_proc_fd_path(old_fd, &buf),
		};
		int new_fd;

		new_fd = SMB_VFS_OPENAT(
			conn, conn->cwd_fsp, &proc_fname, new_fsp, &how);
		if (new_fd == -1) {
			status = map_nt_error_from_unix(errno);
			DBG_DEBUG("SMB_VFS_OPENAT(%s) returned %s\n",
				  proc_fname.base_name, strerror(errno));
			file_free(NULL, new_fsp);
			return status;
		}
		fsp_set_fd(new_fsp, new_fd);
	} else {
		status = fd_openat(conn->cwd_fsp,
				   dirfsp->fsp_name,
				   new_fsp,
				   &how);
		if (!NT_STATUS_IS_OK(status)) {
			DBG_DEBUG("fd_openat(%s) returned %s\n",
				  fsp_str_dbg(dirfsp),
				  nt_errstr(status));
			file_free(NULL, new_fsp);
			return status;
		}
	}

	status = OpenDir_fsp(mem_ctx, conn, new_fsp, mask, attr, true, &dir_hnd);
	if (!NT_STATUS_IS_OK(status)) {
		fd_close(new_fsp);
		file_free(NULL, new_fsp);
		return status;
	}

	/*
	 * This overwrites the destructor set by OpenDir_fsp() but
	 * smb_Dir_OpenDir_destructor() calls the OpenDir_fsp()
	 * destructor.
	 */
	talloc_set_destructor(dir_hnd, smb_Dir_OpenDir_destructor);

	*_dir_hnd = dir_hnd;
	return NT_STATUS_OK;
}

/*******************************************************************
 Open a directory from an fsp.
********************************************************************/

static NTSTATUS OpenDir_fsp(
	TALLOC_CTX *mem_ctx,
	connection_struct *conn,
	files_struct *fsp,
	const char *mask,
	uint32_t attr,
	bool open_stream,
	struct smb_Dir **_dir_hnd)
{
	struct smb_Dir *dir_hnd = talloc_zero(mem_ctx, struct smb_Dir);
	NTSTATUS status;

	if (!dir_hnd) {
		return NT_STATUS_NO_MEMORY;
	}

	if (!fsp->fsp_flags.is_directory) {
		status = NT_STATUS_INVALID_HANDLE;
		goto fail;
	}

	if (fsp_get_io_fd(fsp) == -1) {
		status = NT_STATUS_INVALID_HANDLE;
		goto fail;
	}

	dir_hnd->conn = conn;

	dir_hnd->dir_smb_fname = cp_smb_filename(dir_hnd, fsp->fsp_name);
	if (!dir_hnd->dir_smb_fname) {
		status = NT_STATUS_NO_MEMORY;
		goto fail;
	}

	if (open_stream) {
		dir_hnd->dir = SMB_VFS_FDOPENDIR(fsp, mask, attr);
		if (dir_hnd->dir == NULL) {
			status = map_nt_error_from_unix(errno);
			goto fail;
		}
	}
	dir_hnd->fsp = fsp;
	if (fsp->fsp_name->flags & SMB_FILENAME_POSIX_PATH) {
		dir_hnd->case_sensitive = true;
	} else {
		dir_hnd->case_sensitive = conn->case_sensitive;
	}

	talloc_set_destructor(dir_hnd, smb_Dir_destructor);

	*_dir_hnd = dir_hnd;
	return NT_STATUS_OK;

  fail:
	TALLOC_FREE(dir_hnd);
	return status;
}


/* The next name from the VFS; "." and ".." come from ReadDirName() */
static const char *dir_read_next(struct smb_Dir *dir_hnd, char **ptalloced)
{
	const char *n;
	char *talloced = NULL;
	connection_struct *conn = dir_hnd->conn;

	while ((n = vfs_readdirname(conn,
				    dir_hnd->fsp,
				    dir_hnd->dir,
				    &talloced))) {
		int unlink_flags = INT_MAX;
		/* Ignore . and .. - we've already returned them. */
		if (ISDOT(n) || ISDOTDOT(n)) {
			TALLOC_FREE(talloced);
			continue;
		}
		/*
		 * ignore tmp directories, see mkdir_internal()
		 */
		if (IS_SMBD_TMPNAME(n, &unlink_flags)) {
			struct files_struct *dirfsp = dir_hnd->fsp;
			const char *dirname = dirfsp->fsp_name->base_name;
			struct smb_filename *atname = NULL;
			int ret;

			atname = cp_smb_basename(talloc_tos(), n);
			if (atname == NULL) {
				TALLOC_FREE(talloced);
				continue;
			}

			if (unlink_flags == INT_MAX) {
				DBG_NOTICE("ignoring %s/%s\n", dirname, n);
				TALLOC_FREE(atname);
				TALLOC_FREE(talloced);
				continue;
			}

			/*
			 * We remove the stale tmpname
			 * as root and ignore any errors
			 */
			DBG_NOTICE("unlink stale %s/%s\n", dirname, n);
			become_root();
			ret = SMB_VFS_UNLINKAT(conn,
					       dirfsp,
					       atname,
					       unlink_flags);
			unbecome_root();
			if (ret == 0) {
				DBG_NOTICE("unlinked stale %s/%s\n",
					   dirname,
					   n);
			} else {
				DBG_WARNING(
					"failed to unlink stale %s/%s: %s\n",
					dirname,
					n,
					strerror(errno));
			}
			TALLOC_FREE(atname);
			TALLOC_FREE(talloced);
			continue;
		}
		*ptalloced = talloced;
		return n;
	}
	*ptalloced = NULL;
	return NULL;
}

/* The window's batch; its entries' cache slots are pulled in meanwhile */
static void dir_prefetch_wait(struct smb_Dir *dir_hnd,
			      struct dir_prefetch_window *w)
{
	size_t i;
	int ret;

	if (dir_prefetch_inflight.win != w) {
		return;
	}
	ZERO_STRUCT(dir_prefetch_inflight);
	ret = SMB_VFS_BATCH_ATTR_WAIT(dir_hnd->conn,
				      dir_hnd->fsp,
				      w->ents,
				      w->count);
	if (ret == -1) {
		DBG_NOTICE("waiting for %zu stats of %s failed: %s\n",
			   w->count,
			   fsp_str_dbg(dir_hnd->fsp),
			   strerror(errno));
	}
	for (i = 0; i < w->count; i++) {
		if (!(w->ents[i].got & VFS_ATTR_STAT)) {
			continue;
		}
		w->ids[i] = vfs_file_id_from_sbuf(dir_hnd->conn,
						  &w->ents[i].st);
		mdcache_inode_prefetch(&w->ids[i]);
	}
}

static void dir_prefetch_drain(struct smb_Dir *dir_hnd,
			       struct dir_prefetch_window *w)
{
	size_t i;

	dir_prefetch_wait(dir_hnd, w);
	for (i = w->next; i < w->count; i++) {
		TALLOC_FREE(w->names[i]);
	}
	w->count = 0;
	w->next = 0;
}

static void dir_prefetch_reset(struct smb_Dir *dir_hnd)
{
	struct dir_stat_prefetch *p = &dir_hnd->prefetch;
	size_t i;

	for (i = 0; i < ARRAY_SIZE(p->win); i++) {
		dir_prefetch_drain(dir_hnd, &p->win[i]);
		TALLOC_FREE(p->win[i].names);
		TALLOC_FREE(p->win[i].ents);
		TALLOC_FREE(p->win[i].ids);
	}
	p->cur_st = NULL;
	p->cur_id = NULL;
}

static bool dir_prefetch_fill(struct smb_Dir *dir_hnd,
			      struct dir_prefetch_window *w)
{
	struct dir_stat_prefetch *p = &dir_hnd->prefetch;
	size_t n = 0;

	if (p->batch == 0) {
		return false;
	}
	if (w->names == NULL) {
		w->names = talloc_zero_array(dir_hnd, char *, p->batch);
		w->ents = talloc_zero_array(dir_hnd,
					    struct vfs_attr_entry,
					    p->batch);
		w->ids = talloc_zero_array(dir_hnd, struct file_id, p->batch);
		if ((w->names == NULL) || (w->ents == NULL) ||
		    (w->ids == NULL)) {
			dir_prefetch_reset(dir_hnd);
			return false;
		}
	}

	while (n < p->batch) {
		char *talloced = NULL;
		const char *name = dir_read_next(dir_hnd, &talloced);

		if (name == NULL) {
			break;
		}
		if (talloced != NULL) {
			w->names[n] = talloc_steal(w->names, talloced);
		} else {
			w->names[n] = talloc_strdup(w->names, name);
		}
		if (w->names[n] == NULL) {
			DBG_ERR("out of memory reading %s ahead\n",
				fsp_str_dbg(dir_hnd->fsp));
			break;
		}
		w->ents[n] = (struct vfs_attr_entry) { .name = w->names[n] };
		n++;
	}
	w->count = n;
	w->next = 0;
	return true;
}

/* One batch in flight per smbd: another handle's is waited for first */
static void dir_prefetch_stat(struct smb_Dir *dir_hnd,
			      struct dir_prefetch_window *w)
{
	int ret;

	if (w->count == 0) {
		return;
	}
	if (dir_prefetch_inflight.win != NULL) {
		dir_prefetch_wait(dir_prefetch_inflight.hnd,
				  dir_prefetch_inflight.win);
	}
	ret = SMB_VFS_BATCH_ATTR_SUBMIT(dir_hnd->conn,
					dir_hnd->fsp,
					w->ents,
					w->count,
					VFS_ATTR_STAT);
	if (ret == -1) {
		dir_hnd->prefetch.batch = 0;
		return;
	}
	w->epoch = mdcache_epoch(dir_hnd->conn);
	dir_prefetch_inflight.hnd = dir_hnd;
	dir_prefetch_inflight.win = w;
}

/*
 * The stats of w are from an earlier request, so stat the entries that
 * did not go out yet again. An entry without a stat gets one by name.
 */
static void dir_prefetch_restat(struct smb_Dir *dir_hnd,
				struct dir_prefetch_window *w)
{
	struct vfs_attr_entry *ents = &w->ents[w->next];
	size_t count = w->count - w->next;
	size_t i;
	int ret;

	if (dir_prefetch_inflight.win != NULL) {
		dir_prefetch_wait(dir_prefetch_inflight.hnd,
				  dir_prefetch_inflight.win);
	}
	for (i = 0; i < count; i++) {
		ents[i].got = 0;
	}
	w->epoch = mdcache_epoch(dir_hnd->conn);
	ret = SMB_VFS_BATCH_ATTR_SUBMIT(dir_hnd->conn,
					dir_hnd->fsp,
					ents,
					count,
					VFS_ATTR_STAT);
	if (ret == 0) {
		ret = SMB_VFS_BATCH_ATTR_WAIT(dir_hnd->conn,
					      dir_hnd->fsp,
					      ents,
					      count);
	}
	if (ret == -1) {
		DBG_NOTICE("stating %zu entries of %s again failed: %s\n",
			   count,
			   fsp_str_dbg(dir_hnd->fsp),
			   strerror(errno));
	}
	for (i = w->next; i < w->count; i++) {
		if (!(w->ents[i].got & VFS_ATTR_STAT)) {
			continue;
		}
		w->ids[i] = vfs_file_id_from_sbuf(dir_hnd->conn,
						  &w->ents[i].st);
		mdcache_inode_prefetch(&w->ids[i]);
	}
}

/*
 * Make the window read ahead current, or fill and stat one now; then
 * read ahead and submit the next. False when this handle gets none.
 */
static bool dir_prefetch_advance(struct smb_Dir *dir_hnd)
{
	struct dir_stat_prefetch *p = &dir_hnd->prefetch;
	struct dir_prefetch_window *cur = &p->win[p->cur];
	struct dir_prefetch_window *nxt = &p->win[!p->cur];

	dir_prefetch_drain(dir_hnd, cur);

	if (nxt->count > 0) {
		dir_prefetch_wait(dir_hnd, nxt);
		p->cur = !p->cur;
		cur = nxt;
		nxt = &p->win[!p->cur];
	} else if (p->enabled && dir_prefetch_fill(dir_hnd, cur)) {
		if (cur->count == 0) {
			dir_prefetch_reset(dir_hnd);
			return false;
		}
		if (cur->count < p->batch) {
			/* the directory ends within a window: no batch */
			p->batch = 0;
			return true;
		}
		dir_prefetch_stat(dir_hnd, cur);
		dir_prefetch_wait(dir_hnd, cur);
	} else {
		return false;
	}
	if (p->enabled && dir_prefetch_fill(dir_hnd, nxt)) {
		dir_prefetch_stat(dir_hnd, nxt);
	}
	return true;
}

static const char *dir_prefetch_pop(struct smb_Dir *dir_hnd,
				    char **ptalloced)
{
	struct dir_stat_prefetch *p = &dir_hnd->prefetch;
	struct dir_prefetch_window *w = &p->win[p->cur];
	size_t i;

	if ((p->batch != 0) &&
	    (w->epoch != mdcache_epoch(dir_hnd->conn))) {
		dir_prefetch_restat(dir_hnd, w);
	}
	i = w->next++;

	p->cur_st = (w->ents[i].got & VFS_ATTR_STAT) ? &w->ents[i].st : NULL;
	p->cur_id = (w->ents[i].got & VFS_ATTR_STAT) ? &w->ids[i] : NULL;
	*ptalloced = w->names[i];
	w->names[i] = NULL;
	return *ptalloced;
}

/*******************************************************************
 Read from a directory.
 Return directory entry, current offset, and optional stat information.
 Don't check for veto or invisible files.
********************************************************************/

const char *ReadDirName(struct smb_Dir *dir_hnd, char **ptalloced)
{
	struct dir_stat_prefetch *p = &dir_hnd->prefetch;
	struct dir_prefetch_window *cur = &p->win[p->cur];
	const char *n;
	char *talloced = NULL;

	p->cur_st = NULL;
	p->cur_id = NULL;

	if (dir_hnd->file_number < 2) {
		if (dir_hnd->file_number == 0) {
			n = ".";
		} else {
			n = "..";
		}
		dir_hnd->file_number++;
		*ptalloced = NULL;
		return n;
	}

	if (cur->next < cur->count) {
		n = dir_prefetch_pop(dir_hnd, &talloced);
	} else if ((p->enabled || (p->win[!p->cur].count > 0)) &&
		   dir_prefetch_advance(dir_hnd)) {
		n = dir_prefetch_pop(dir_hnd, &talloced);
	} else {
		n = dir_read_next(dir_hnd, &talloced);
	}
	if (n == NULL) {
		*ptalloced = NULL;
		return NULL;
	}
	*ptalloced = talloced;
	dir_hnd->file_number++;
	return n;
}

/*******************************************************************
 Rewind to the start.
********************************************************************/

void RewindDir(struct smb_Dir *dir_hnd)
{
	if (dir_hnd->dir != NULL) {
		SMB_VFS_REWINDDIR(dir_hnd->conn, dir_hnd->dir);
	}
	dir_hnd->file_number = 0;
	dir_prefetch_reset(dir_hnd);
}

struct have_file_open_below_state {
	bool dirfsp_is_posix;
	bool found_one;
};

static int have_file_open_below_fn(const struct share_mode_data *data,
				   const struct share_mode_entry *e,
				   void *private_data)
{
	struct have_file_open_below_state *state = private_data;
	bool exists;

	if (e->stale) {
		return 0;
	}

	if (state->dirfsp_is_posix &&
	    e->flags & SHARE_ENTRY_FLAG_POSIX_OPEN)
	{
		/* Ignore POSIX opens */
		return 0;
	}

	exists = serverid_exists(&e->pid);
	if (!exists) {
		return 0;
	}

	state->found_one = true;
	return -1;
}

bool have_file_open_below(struct files_struct *fsp)
{
	struct have_file_open_below_state state = {
		.dirfsp_is_posix = fsp->fsp_flags.posix_open,
	};
	int ret;

	if (!lp_strict_rename(SNUM(fsp->conn))) {
		if (file_find_subpath(fsp)) {
			return true;
		}
		return false;
	}

	if (!VALID_STAT(fsp->fsp_name->st)) {
		return false;
	}
	if (!S_ISDIR(fsp->fsp_name->st.st_ex_mode)) {
		return false;
	}

	ret = opens_below_forall_read(fsp->conn,
				      fsp->fsp_name,
				      have_file_open_below_fn,
				      &state);
	if (ret == -1) {
		return false;
	}

	return state.found_one;
}

struct opens_below_forall_read_state {
	char *dirpath;
	ssize_t dirpath_len;
	int (*fn)(const struct share_mode_data *data,
		  const struct share_mode_entry *e,
		  void *private_data);
	void *private_data;
};

static int opens_below_forall_read_fn(struct file_id fid,
				      const struct share_mode_data *data,
				      const struct share_mode_entry *entry,
				      void *private_data)
{
	struct opens_below_forall_read_state *state = private_data;
	char tmpbuf[PATH_MAX];
	char *fullpath = NULL;
	char *to_free = NULL;
	ssize_t len;

	len = full_path_tos(data->servicepath,
			    data->base_name,
			    tmpbuf,
			    sizeof(tmpbuf),
			    &fullpath,
			    &to_free);
	if (len == -1) {
		return -1;
	}
	if (state->dirpath_len >= len) {
		/*
		 * Filter files above dirpath
		 */
		goto out;
	}
	if (fullpath[state->dirpath_len] != '/') {
		/*
		 * Filter file that don't have a path separator at the end of
		 * dirpath's length
		 */
		goto out;
	}

	if (memcmp(state->dirpath, fullpath, state->dirpath_len) != 0) {
		/*
		 * Not a parent
		 */
		goto out;
	}

	TALLOC_FREE(to_free);
	return state->fn(data, entry, state->private_data);

out:
	TALLOC_FREE(to_free);
	return 1;
}

bool opens_below_forall_read(struct connection_struct *conn,
			     const struct smb_filename *dir_name,
			     int (*fn)(const struct share_mode_data *data,
				       const struct share_mode_entry *e,
				       void *private_data),
			     void *private_data)
{
	struct opens_below_forall_read_state state = {
		.fn = fn,
		.private_data = private_data,
	};
	int ret;
	char tmpbuf[PATH_MAX];
	char *to_free = NULL;

	state.dirpath_len = full_path_tos(conn->connectpath,
					  dir_name->base_name,
					  tmpbuf,
					  sizeof(tmpbuf),
					  &state.dirpath,
					  &to_free);
	if (state.dirpath_len == -1) {
		return false;
	}

	ret = share_entry_forall_read(opens_below_forall_read_fn, &state);
	TALLOC_FREE(to_free);
	if (ret == -1) {
		return false;
	}
	return true;
}

struct opens_below_forall_state {
	char *dirpath;
	ssize_t dirpath_len;
	int (*fn)(struct share_mode_data *data,
		  struct share_mode_entry *e,
		  void *private_data);
	void *private_data;
};

static int opens_below_forall_fn(struct file_id fid,
				 struct share_mode_data *data,
				 struct share_mode_entry *entry,
				 void *private_data)
{
	struct opens_below_forall_state *state = private_data;
	char tmpbuf[PATH_MAX];
	char *fullpath = NULL;
	char *to_free = NULL;
	ssize_t len;

	len = full_path_tos(data->servicepath,
			    data->base_name,
			    tmpbuf,
			    sizeof(tmpbuf),
			    &fullpath,
			    &to_free);
	if (len == -1) {
		return -1;
	}
	if (state->dirpath_len >= len) {
		/*
		 * Filter files above dirpath
		 */
		goto out;
	}
	if (fullpath[state->dirpath_len] != '/') {
		/*
		 * Filter file that don't have a path separator at the end of
		 * dirpath's length
		 */
		goto out;
	}

	if (memcmp(state->dirpath, fullpath, state->dirpath_len) != 0) {
		/*
		 * Not a parent
		 */
		goto out;
	}

	TALLOC_FREE(to_free);
	return state->fn(data, entry, state->private_data);

out:
	TALLOC_FREE(to_free);
	return 1;
}

bool opens_below_forall(struct connection_struct *conn,
			const struct smb_filename *dir_name,
			int (*fn)(struct share_mode_data *data,
				  struct share_mode_entry *e,
				  void *private_data),
			void *private_data)
{
	struct opens_below_forall_state state = {
		.fn = fn,
		.private_data = private_data,
	};
	int ret;
	char tmpbuf[PATH_MAX];
	char *to_free = NULL;

	state.dirpath_len = full_path_tos(conn->connectpath,
					  dir_name->base_name,
					  tmpbuf,
					  sizeof(tmpbuf),
					  &state.dirpath,
					  &to_free);
	if (state.dirpath_len == -1) {
		return false;
	}

	ret = share_entry_forall(opens_below_forall_fn, &state);
	TALLOC_FREE(to_free);
	if (ret == -1) {
		return false;
	}
	return true;
}

/*****************************************************************
 Is this directory empty ?
*****************************************************************/

NTSTATUS can_delete_directory_hnd(struct smb_Dir *dir_hnd)
{
	NTSTATUS status = NT_STATUS_OK;
	const char *dname = NULL;
	char *talloced = NULL;
	struct files_struct *dirfsp = dir_hnd_fetch_fsp(dir_hnd);
	struct connection_struct *conn = dirfsp->conn;
	bool delete_veto = lp_delete_veto_files(SNUM(conn));

	while ((dname = ReadDirName(dir_hnd, &talloced))) {
		struct smb_filename *direntry_fname = NULL;

		if (ISDOT(dname) || (ISDOTDOT(dname))) {
			TALLOC_FREE(talloced);
			continue;
		}
		if (delete_veto && IS_VETO_PATH(conn, dname)) {
			TALLOC_FREE(talloced);
			continue;
		}

		direntry_fname = synthetic_smb_fname(talloc_tos(),
						     dname,
						     NULL,
						     NULL,
						     dirfsp->fsp_name->twrp,
						     dirfsp->fsp_name->flags);
		TALLOC_FREE(talloced);
		dname = NULL;

		if (direntry_fname == NULL) {
			status = NT_STATUS_NO_MEMORY;
			break;
		}

		status = openat_pathref_fsp_lcomp(
			dirfsp,
			direntry_fname,
			UCF_POSIX_PATHNAMES /* no ci fallback */);

		if (!NT_STATUS_IS_OK(status)) {
			DBG_DEBUG("Could not open %s: %s\n",
				  direntry_fname->base_name,
				  nt_errstr(status));

			TALLOC_FREE(direntry_fname);

			if (NT_STATUS_EQUAL(status,
					    NT_STATUS_OBJECT_NAME_NOT_FOUND)) {
				/* race between readdir and unlink */
				continue;
			}
			status = NT_STATUS_DIRECTORY_NOT_EMPTY;
			break;
		}

		if (S_ISLNK(direntry_fname->st.st_ex_mode)) {
			int ret;

			if (lp_host_msdfs() && lp_msdfs_root(SNUM(conn)) &&
			    is_msdfs_link(dirfsp, direntry_fname))
			{

				DBG_DEBUG("got msdfs link name %s "
					  "- can't delete directory %s\n",
					  direntry_fname->base_name,
					  fsp_str_dbg(dirfsp));

				status = NT_STATUS_DIRECTORY_NOT_EMPTY;

				TALLOC_FREE(direntry_fname);
				break;
			}

			/* Not a DFS link - could it be a dangling symlink ? */
			ret = SMB_VFS_FSTATAT(conn,
					      dirfsp,
					      direntry_fname,
					      &direntry_fname->st,
					      0 /* 0 means follow symlink */);
			if (ret == -1 && (errno == ENOENT || errno == ELOOP)) {
				/*
				 * Dangling symlink.
				 * Allow if "delete veto files = yes"
				 */
				if (lp_delete_veto_files(SNUM(conn))) {
					TALLOC_FREE(direntry_fname);
					continue;
				}
			}
		}

		if (!is_visible_fsp(direntry_fname->fsp)) {
			/*
			 * Hidden file.
			 * Allow if "delete veto files = yes"
			 */
			if (lp_delete_veto_files(SNUM(conn))) {
				TALLOC_FREE(direntry_fname);
				continue;
			}
		}

		DBG_DEBUG("got name %s - can't delete\n",
			  direntry_fname->base_name);
		TALLOC_FREE(direntry_fname);

		status = NT_STATUS_DIRECTORY_NOT_EMPTY;
		break;
	}

	if (!NT_STATUS_IS_OK(status)) {
		return status;
	}

	if (have_file_open_below(dirfsp)) {
		return NT_STATUS_ACCESS_DENIED;
	}

	return NT_STATUS_OK;
}

NTSTATUS can_delete_directory_fsp(files_struct *fsp)
{
	struct smb_Dir *dir_hnd = NULL;
	NTSTATUS status;

	status = OpenDir_from_pathref(talloc_tos(), fsp, NULL, 0, &dir_hnd);
	if (!NT_STATUS_IS_OK(status)) {
		return status;
	}
	status = can_delete_directory_hnd(dir_hnd);
	TALLOC_FREE(dir_hnd);
	return status;
}
