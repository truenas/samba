/*
 *  Unix SMB/CIFS implementation.
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation; either version 3 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program; if not, see <http://www.gnu.org/licenses/>.
 */
#include "includes.h"
#include "smbd/globals.h"
#include "smbd/smbd.h"
#include "libcli/security/security.h"
#include "auth.h"
#include "privileges.h"
#include "system/filesys.h"

#include "lib/util/tevent_ntstatus.h"
#include "source3/lib/substitute.h"
#include "source3/lib/truenas_mount.h"
#include "vfs_zfs_core.h"
#include "zfs_core_file_id.h"

static int vfs_zfs_core_debug_level = DBGC_VFS;

#undef DBGC_CLASS
#define DBGC_CLASS vfs_zfs_core_debug_level

static uint32_t zfs_core_fs_capabilities(struct vfs_handle_struct *handle,
					 enum timestamp_set_resolution *p_ts_res)
{
	struct zfs_core_config_data *config = NULL;
	uint32_t fscaps;

	fscaps = SMB_VFS_NEXT_FS_CAPABILITIES(handle, p_ts_res);

	SMB_VFS_HANDLE_GET_DATA(handle, config,
				struct zfs_core_config_data,
				smb_panic(__location__));

	if (!config->zfs_quota_enabled) {
		fscaps &= ~FILE_VOLUME_QUOTAS;
	}

	if (config->zfs_integrity_streams_enabled) {
		fscaps |= FILE_SUPPORT_INTEGRITY_STREAMS;
	}

	SMB_ASSERT(config->offload_ops != NULL);
	SMB_ASSERT((config->offload_ops->opmap_type == ZC_OFFLOAD_GENERIC) ||
		   (config->offload_ops->opmap_type == ZC_OFFLOAD_CLONE));

	if (config->offload_ops->opmap_type == ZC_OFFLOAD_CLONE) {
		fscaps |= FILE_SUPPORTS_BLOCK_REFCOUNTING;
	}

	return fscaps;
}

static uint64_t zfs_core_disk_free(vfs_handle_struct *handle,
				const struct smb_filename *smb_fname,
				uint64_t *bsize,
				uint64_t *dfree,
				uint64_t *dsize)
{
	uint64_t res;
	struct zfs_core_config_data *config = NULL;
	const struct zfs_dataset *ds = NULL;
	SMB_VFS_HANDLE_GET_DATA(handle, config,
				struct zfs_core_config_data,
				return -1);

	if (!config->zfs_space_enabled) {
		return SMB_VFS_NEXT_DISK_FREE(handle, smb_fname, bsize, dfree, dsize);
	}

	ds = smbfname_to_ds(handle->conn, config, smb_fname);
	if (ds == NULL) {
		DBG_ERR("Failed to retrive ZFS dataset handle on %s: %s\n",
			smb_fname_str_dbg(smb_fname), strerror(errno));
		return -1;
	}

	res = smb_zfs_disk_free(ds->mnt_id, bsize, dfree, dsize);
	if (res == -1) {
		res = SMB_VFS_NEXT_DISK_FREE(handle, smb_fname, bsize, dfree, dsize);
	}
	return res;
}

static int zfs_core_get_quota(struct vfs_handle_struct *handle,
			      const struct smb_filename *smb_fname,
			      enum SMB_QUOTA_TYPE qtype,
			      unid_t id,
			      SMB_DISK_QUOTA *qt)

{
	int ret;
	struct zfs_core_config_data *config = NULL;
	const struct zfs_dataset *ds = NULL;
	struct zfs_quota zfs_qt;
	uint64_t hardlimit = 0, xid;

	SMB_VFS_HANDLE_GET_DATA(handle, config,
				struct zfs_core_config_data,
				return -1);

	if (!config->zfs_quota_enabled) {
		DBG_DEBUG("Quotas disabled in zfs_core configuration.\n");
		errno = ENOSYS;
		return -1;
	}

	ds = smbfname_to_ds(handle->conn, config, smb_fname);
	if (ds == NULL) {
		DBG_ERR("Failed to retrive ZFS dataset handle on %s: %s\n",
			smb_fname_str_dbg(smb_fname), strerror(errno));
		return -1;
	}
	ZERO_STRUCT(zfs_qt);
	switch (qtype) {
	case SMB_USER_QUOTA_TYPE:
	case SMB_USER_FS_QUOTA_TYPE:
		xid = id.uid == -1?(uint64_t)geteuid():(uint64_t)id.uid;
		become_root();
		ret = smb_zfs_get_quota(ds->mnt_id,
					xid,
					SMBZFS_USER_QUOTA,
					&zfs_qt);
		unbecome_root();
		break;
	case SMB_GROUP_QUOTA_TYPE:
	case SMB_GROUP_FS_QUOTA_TYPE:
		xid = id.gid == -1?(uint64_t)getegid():(uint64_t)id.gid;
		become_root();
		ret = smb_zfs_get_quota(ds->mnt_id,
					xid,
					SMBZFS_GROUP_QUOTA,
					&zfs_qt);
		unbecome_root();
		break;
	default:
		DBG_ERR("Unrecognized quota type.\n");
		ret = -1;
		break;
	}

	ZERO_STRUCTP(qt);
	qt->bsize = 1024;
	qt->hardlimit = zfs_qt.bytes;
	qt->softlimit = zfs_qt.bytes;
	qt->curblocks = zfs_qt.bytes_used;
	qt->ihardlimit = 0;
	qt->isoftlimit = 0;
	qt->curinodes = 0;
	qt->qtype = qtype;
	qt->qflags = QUOTAS_DENY_DISK|QUOTAS_ENABLED;

	DBG_INFO("zfs_core_get_quota: hardlimit: (%lu), usedspace: (%lu)\n",
		 qt->hardlimit, qt->curblocks);

	return ret;
}

static int zfs_core_set_quota(struct vfs_handle_struct *handle,
			enum SMB_QUOTA_TYPE qtype, unid_t id,
			SMB_DISK_QUOTA *qt)
{
	struct zfs_core_config_data *config = NULL;
	int ret;
	bool is_disk_op = false;
	uint64_t xid;
	struct zfs_quota zq;
	SMB_VFS_HANDLE_GET_DATA(handle, config,
				struct zfs_core_config_data,
				return -1);

	if (!config->zfs_quota_enabled) {
		DBG_DEBUG("Quotas disabled in zfs_core configuration.\n");
		errno = ENOSYS;
		return -1;
	}

	is_disk_op = security_token_has_privilege(
			handle->conn->session_info->security_token,
			SEC_PRIV_DISK_OPERATOR);

	if (!is_disk_op) {
		errno = EPERM;
		return -1;
	}

	zq.bytes = qt->hardlimit * qt->bsize;

	switch (qtype) {
	case SMB_USER_QUOTA_TYPE:
	case SMB_USER_FS_QUOTA_TYPE:
		DBG_INFO("zfs_core_set_quota: quota type: (%d), "
			 "id: (%d), h-limit: (%lu), s-limit: (%lu)\n",
			 SMBZFS_USER_QUOTA, id.uid, qt->hardlimit, qt->softlimit);
		xid = id.uid == -1?(uint64_t)geteuid():(uint64_t)id.uid;
		zq.quota_type = SMBZFS_USER_QUOTA;
		become_root();
		ret = smb_zfs_set_quota(config->ds->mnt_id, xid, zq);
		unbecome_root();
		break;
	case SMB_GROUP_QUOTA_TYPE:
	case SMB_GROUP_FS_QUOTA_TYPE:
		DBG_INFO("zfs_core_set_quota: quota type: (%d), "
			 "id: (%d), h-limit: (%lu), s-limit: (%lu)\n",
			 SMBZFS_GROUP_QUOTA, id.gid, qt->hardlimit, qt->softlimit);
		xid = id.gid == -1?(uint64_t)getegid():(uint64_t)id.gid;
		zq.quota_type = SMBZFS_GROUP_QUOTA;
		become_root();
		ret = smb_zfs_set_quota(config->ds->mnt_id, xid, zq);
		unbecome_root();
		break;
	default:
		DBG_ERR("Received unknown quota type.\n");
		ret = -1;
		break;
	}

	return ret;
}

static bool get_synthetic_fsp(vfs_handle_struct *handle,
			      const char *fname_in,
			      files_struct **out)
{
	NTSTATUS status;
	files_struct *tmp_fsp = NULL;
	struct smb_filename *tmp_fname = NULL;
	mode_t unix_mode;
	int fd;

	tmp_fname = synthetic_smb_fname(talloc_tos(),
					fname_in,
					NULL,
					NULL,
					0,
					0);
	if (tmp_fname == NULL) {
		errno = ENOMEM;
		return false;
	}

	status = create_internal_fsp(handle->conn, tmp_fname, &tmp_fsp);
	if (!NT_STATUS_IS_OK(status)) {
		DBG_ERR("Failed to create internal FSP for %s: %s\n",
			smb_fname_str_dbg(tmp_fname), nt_errstr(status));
		return false;
	}
	TALLOC_FREE(tmp_fname);

	unix_mode = (0777 & lp_directory_mask(SNUM(handle->conn)));

	fd = open(fname_in, O_DIRECTORY, unix_mode);
	if (fd == -1) {
		DBG_ERR("Failed to open %s, mode: 0o%o: %s\n",
			fname_in, unix_mode,
			strerror(errno));
		file_free(NULL, tmp_fsp);
		return false;
	}

	tmp_fsp->fsp_flags.is_directory = true;

	fsp_set_fd(tmp_fsp, fd);

	*out = tmp_fsp;
	return true;
}

static bool zfs_inherit_acls(vfs_handle_struct *handle,
			     struct zfs_core_config_data *config)
{
	size_t root_len;
	struct stat st;
	int error;
	struct files_struct *pathref = NULL;
	bool ok;
	size_t idx = config->ncreated -1;

	root_len = strlen(config->created[idx]->mountpoint) + 1;

	error = stat(handle->conn->connectpath, &st);
	if (error) {
		DBG_ERR("%s: stat() failed: %s\n",
			handle->conn->connectpath,
			strerror(errno));
		return false;
	}

	error = chdir(config->created[idx]->mountpoint);
	if (error != 0) {
		DBG_ERR("failed to chdir into [%s]: %s\n",
			config->created[idx]->mountpoint, strerror(errno));
		return false;
	}

	ok = get_synthetic_fsp(handle, ".", &pathref);
	if (!ok) {
		DBG_ERR("get_syntehntic_fsp() failed: %s\n", strerror(errno));
		return false;
	}

	while (idx > 0) {
		const struct zfs_dataset *ds = NULL;
		struct files_struct *c_fsp = NULL;
		NTSTATUS status;

		idx--;
		ds = config->created[idx];

		ok = get_synthetic_fsp(handle, ds->mountpoint + root_len, &c_fsp);
		if (!ok) {
			fd_close(pathref);
			file_free(NULL, pathref);
			return false;
		}

		/*
		 * Populate a valid stat on our synthetic FSP using its
		 * own open fd. This runs during the connection's first
		 * chdir, before conn->cwd_fsp has a usable fd, so a
		 * path-based SMB_VFS_STAT() that resolves relative to
		 * cwd_fsp (as vfs_fruit does) would fail with EBADF.
		 */
		status = vfs_stat_fsp(c_fsp);
		if (!NT_STATUS_IS_OK(status)) {
			DBG_ERR("%s: stat() failed: %s\n",
				fsp_str_dbg(c_fsp), nt_errstr(status));
			fd_close(c_fsp);
			file_free(NULL, c_fsp);
			fd_close(pathref);
			file_free(NULL, pathref);
			return false;
		}

		status = inherit_new_acl(pathref, c_fsp);
		if (!NT_STATUS_IS_OK(status)) {
			DBG_ERR("fail: %s: %s\n", ds->mountpoint, nt_errstr(status));
		}

		fd_close(pathref);
		file_free(NULL, pathref);
		pathref = c_fsp;
	}

	if (pathref) {
		fd_close(pathref);
		file_free(NULL, pathref);
		pathref = NULL;
	}

	error = chdir(handle->conn->connectpath);
	if (error != 0) {
		DBG_ERR("failed to chdir into [%s]: %s\n",
			handle->conn->connectpath, strerror(errno));
		return false;
	}

	/*
	 * Restore owner after inheriting ACL from parent dataset.
	 */
	error = chown(handle->conn->connectpath, st.st_uid, st.st_gid);
	if (error) {
		DBG_ERR("%s: failed to restore ownership after "
			"forced ACL inheritance: %s\n",
			handle->conn->connectpath, strerror(errno));
	}

	return true;
}

static int create_zfs_connectpath(vfs_handle_struct *handle,
				  struct zfs_core_config_data *config,
				  const char *user,
				  const char *path_template)
{
	bool do_chown;
	int rv;

	/*
	 * A missing connectpath means a user without a dataset only if the
	 * dataset of the share is mounted. Without its name that cannot be
	 * told from a share whose dataset is not mounted, where a dataset
	 * would be created in whatever is mounted above the path.
	 */
	if (config->share_dataset == NULL) {
		if (access(handle->conn->connectpath, F_OK) == 0) {
			return 0;
		}
		DBG_ERR("%s: zfs_core:share_dataset is not set, so the "
			"dataset of the share is not known. Not creating a "
			"dataset.\n",
			handle->conn->connectpath);
		errno = ENOENT;
		return -1;
	}

	/*
	 * A path without a macro such as %U is the same for every user. It is
	 * never removed.
	 */
	if (strchr(path_template, '%') == NULL) {
		if (access(handle->conn->connectpath, F_OK) == 0) {
			DBG_INFO("Connectpath for %s already exists. "
				 "skipping dataset creation\n",
				 handle->conn->connectpath);
			return 0;
		}
	} else if (rmdir(handle->conn->connectpath) != 0) {
		/*
		 * rmdir() removes only an empty directory and not a symlink. A
		 * directory with files is never the mountpoint of a dataset.
		 * It is served read-only so that the user can copy the files
		 * out.
		 */
		switch (errno) {
		case ENOENT:
			break;
		case ENOTDIR:
			DBG_ERR("%s: unexpected file type. "
				"Refusing the connection.\n",
				handle->conn->connectpath);
			errno = ENODEV;
			return -1;
		case ENOTEMPTY:
			DBG_WARNING("%s: the path is a directory with files, "
				    "not a dataset. Serving it read-only.\n",
				    handle->conn->connectpath);
			handle->conn->internal_tcon_flags |=
				TCON_FLAG_READ_ONLY;
			return 0;
		default:
			DBG_INFO("Connectpath for %s already exists. "
				 "skipping dataset creation\n",
				 handle->conn->connectpath);
			return 0;
		}
	}

	DBG_ERR("preparing to create: %s\n", handle->conn->connectpath);
	rv = smb_zfs_create_dataset(handle->conn,
				    handle->conn->connectpath,
				    config->share_dataset,
				    config->dataset_auto_quota,
				    &config->created,
				    &config->ncreated, true);
	if (rv !=0) {
		return -1;
	}

	do_chown = lp_parm_bool(SNUM(handle->conn), "zfs_core",
			        "chown_homedir", true);
	if (do_chown) {
		struct passwd *current_user = Get_Pwnam_alloc(handle->conn, user);
		if ( !current_user ) {
			DBG_ERR("Get_Pwnam_alloc failed for (%s).\n", user);
			return -1;
		}
		rv = chown(handle->conn->connectpath,
			   current_user->pw_uid,
			   current_user->pw_gid);
		if (rv < 0) {
			DBG_ERR("Failed to chown (%s) to (%u:%u)\n",
				handle->conn->connectpath,
				current_user->pw_uid, getegid() );
		}
		TALLOC_FREE(current_user);
	}
	return rv;
}

/*
 * Fake the presence of a base quota. Check if user quota already exists.
 * If it exists, then we assume that the base quota has either already been set
 * or it has been modified by the admin. In either case, do nothing.
 */
static int set_base_user_quota(vfs_handle_struct *handle,
			       struct zfs_core_config_data *config,
			       const char *user)
{
	int ret;
	uint64_t base_quota;
	uid_t current_user = nametouid(user);
	struct zfs_quota zq = {0};

	if (current_user == -1) {
		DBG_ERR("Failed to convert (%s) to uid.\n", user);
		return -1;
	}
	else if (current_user == 0) {
		DBG_INFO("Refusing to set user quota on uid 0.\n");
		return -1;
	}

	ret = smb_zfs_get_quota(config->ds->mnt_id,
					  current_user,
					  SMBZFS_USER_QUOTA,
					  &zq);
	if (ret != 0) {
		DBG_ERR("Failed to get base quota uid: (%u), path (%s)\n",
			current_user, handle->conn->connectpath );
		return -1;
	}

	DBG_INFO("set_base_user_quote: uid (%u), quota (%lu)\n",
		 current_user, base_quota);

	if (zq.bytes == 0) {
		zq.bytes = config->base_user_quota;
		ret = smb_zfs_set_quota(config->ds->mnt_id,
				        current_user, zq);
		if (ret != 0) {
			DBG_ERR("Failed to set base quota uid: (%u), "
				"path (%s), value (%lu)\n", current_user,
				handle->conn->connectpath, base_quota );
		}
	}
	return ret;
}

static int zfs_core_chdir(vfs_handle_struct *handle,
			  const struct smb_filename *smb_fname)
{
	struct zfs_core_config_data *config = NULL;

	SMB_VFS_HANDLE_GET_DATA(handle, config,
				struct zfs_core_config_data,
				return -1);

	if (!config->checked && (config->created != NULL)) {
		DBG_ERR("preparing to inherit\n");
		bool ok;
		int inherit_owner;
		bool force_acl_user;
		const char *owner = NULL;

		inherit_owner = lp_inherit_owner(SNUM(handle->conn));
		force_acl_user = lp_force_unknown_acl_user(SNUM(handle->conn));

		lp_do_parameter(
			SNUM(handle->conn),
			"inherit owner", "yes"
		);

		lp_do_parameter(
			SNUM(handle->conn),
			"force unknown acl user", "true"
		);

		SMB_ASSERT(config->ncreated > 0);

		become_root();
		ok = zfs_inherit_acls(handle, config);
		unbecome_root();

		switch (inherit_owner) {
		case INHERIT_OWNER_NO:
			lp_do_parameter(
				SNUM(handle->conn),
				"inherit owner", "no"
			);
			break;
		case INHERIT_OWNER_WINDOWS_AND_UNIX:
			lp_do_parameter(
				SNUM(handle->conn),
				"inherit owner", "yes"
			);
			break;
		case INHERIT_OWNER_UNIX_ONLY:
			lp_do_parameter(
				SNUM(handle->conn),
				"inherit owner", "unix only"
			);
			break;
		default:
			smb_panic("unexpected value for inherit acls");
		}

		lp_do_parameter(
			SNUM(handle->conn),
			"force unknown acl user",
			force_acl_user ? "true" : "false"
		);

		if (!ok) {
			return -1;
		}
	}

	config->checked = true;

	return SMB_VFS_NEXT_CHDIR(handle, smb_fname);
}

/*
 * Windows clients return NT_STATUS_OBJECT_NAME_COLLISION in case of
 * rename in case of rename in case insensitive dataset. MacOS does
 * attempts the rename. rename() in FreeBSD in this returns success, but
 * does not actually rename the file. Add new logic to rename(). If
 * a case_insensitive string comparison of the filenames returns 0, then
 * perform two renames so that the returned filename matches client
 * expectations. First rename appends a unique id generated from
 * inode and generation number to the file's name. This makes the
 * rename deterministic, while minimizing risk of name collisions.
 */
static int zfs_core_renameat(vfs_handle_struct *handle,
			     files_struct *srcfsp,
			     const struct smb_filename *smb_fname_src,
			     files_struct *dstfsp,
			     const struct smb_filename *smb_fname_dst,
			     const struct vfs_rename_how *rhow)
{
	int result = 1;
	struct zfs_core_config_data *config = NULL;
	char *tmp_base_name = NULL;
	uint64_t srcid, dstid;

	SMB_VFS_HANDLE_GET_DATA(handle, config,
				struct zfs_core_config_data,
				return -1);

	if ((config->ds->properties->casesens != SMBZFS_INSENSITIVE) || rhow->flags) {
		return SMB_VFS_NEXT_RENAMEAT(handle,
					     srcfsp,
					     smb_fname_src,
					     dstfsp,
					     smb_fname_dst,
					     rhow);
	}

	if (is_named_stream(smb_fname_src) || is_named_stream(smb_fname_dst)) {
		errno = ENOENT;
		return -1;
	}

	srcid = SMB_VFS_FS_FILE_ID(handle->conn, &srcfsp->fsp_name->st);
	dstid = SMB_VFS_FS_FILE_ID(handle->conn, &dstfsp->fsp_name->st);

	if (srcid == dstid) {
		result = strcasecmp_m(smb_fname_src->base_name,
				      smb_fname_dst->base_name);
	}
	if (result != 0) {
		return SMB_VFS_NEXT_RENAMEAT(handle,
					     srcfsp,
					     smb_fname_src,
					     dstfsp,
					     smb_fname_dst,
					     rhow);
	}

	dstid = SMB_VFS_FS_FILE_ID(handle->conn, &smb_fname_src->st);
	tmp_base_name = talloc_asprintf(talloc_tos(), "%s_%lu",
					smb_fname_src->base_name, dstid);
	if (tmp_base_name == NULL) {
		errno = ENOMEM;
		return -1;
	}
	result = renameat(
		fsp_get_pathref_fd(srcfsp), smb_fname_src->base_name,
		fsp_get_pathref_fd(dstfsp), tmp_base_name
        );
	if (result != 0) {
		DBG_ERR("Failed to rename %s to intermediate name %s\n",
			smb_fname_src->base_name, tmp_base_name);
		TALLOC_FREE(tmp_base_name);
		return result;
	}
	result = renameat(
		fsp_get_pathref_fd(dstfsp), tmp_base_name,
		fsp_get_pathref_fd(srcfsp), smb_fname_dst->base_name
        );
	TALLOC_FREE(tmp_base_name);
	return result;
}

/**
 * When a client authenticates with UPN format (e.g. bob@domain.com),
 * sanitized_username has '@' mangled to '_', causing %U in the share path
 * template to expand incorrectly (e.g. "bob_domain.com" instead of "bob").
 * Re-expand the configured path template using the SAM account_name so the
 * ZFS dataset is created at the right path.  No-op if account_name matches
 * sanitized_username, or if the template contains no %U.
 *
 * Returns true on success or if no fix is needed, false on error.
 */
static bool zfs_fix_connectpath_for_upn(vfs_handle_struct *handle,
					const char *path_template)
{
	const char *sanitized =
		handle->conn->session_info->unix_info->sanitized_username;
	/*
	 * account_name is the SAM account name (e.g. "bob") returned by the
	 * DC in netr_SamBaseInfo.  It is the short-form sAMAccountName, not
	 * the UPN (bob@domain.com) or a DOMAIN\user string — it is
	 * server-resolved, not client-supplied.  sanitized_username is
	 * derived from the client-provided name and is explicitly "potentially
	 * untrusted" (see auth_util.c).  When a client authenticates with a
	 * UPN, the '@' is mangled to '_' during sanitization, so the two
	 * fields differ.
	 */
	const char *account =
		handle->conn->session_info->info->account_name;
	char *lower_account = NULL;
	char *corrected = NULL;

	/*
	 * %U is made from these names. An empty one can leave a path that all
	 * users share.
	 */
	if ((account == NULL) || (sanitized == NULL) ||
	    (account[0] == '\0') || (sanitized[0] == '\0')) {
		DBG_ERR("Missing account info for %s: account_name=%s "
			"sanitized_username=%s\n",
			handle->conn->connectpath,
			account ? account : "<null>",
			sanitized ? sanitized : "<null>");
		errno = EINVAL;
		return false;
	}
	if (strcasecmp_m(account, sanitized) == 0) {
		return true;
	}
	if (strstr(path_template, "%U") == NULL) {
		return true;
	}

	lower_account = strlower_talloc(talloc_tos(), account);
	if (lower_account == NULL) {
		DBG_ERR("strlower_talloc failed for account %s\n", account);
		return false;
	}
	corrected = talloc_sub_specified(
		talloc_tos(),
		path_template,
		lower_account, /* DC-resolved SAM account name — used for %U */
		NULL,
		handle->conn->session_info->info->domain_name,
		handle->conn->session_info->unix_token->uid,
		handle->conn->session_info->unix_token->gid);
	TALLOC_FREE(lower_account);
	if (corrected == NULL) {
		DBG_ERR("talloc_sub_specified failed for %s\n",
			handle->conn->connectpath);
		return false;
	}

	DBG_NOTICE("UPN login detected: correcting connectpath "
		   "from '%s' to '%s'\n",
		   handle->conn->connectpath, corrected);

	if (!set_conn_connectpath(handle->conn, corrected)) {
		DBG_ERR("set_conn_connectpath failed for %s\n", corrected);
		TALLOC_FREE(corrected);
		return false;
	}
	TALLOC_FREE(corrected);
	return true;
}

/*
 * zfs_core:share_dataset is the name of the dataset the path of the share
 * is in. The connectpath has to be in that dataset or in one below it. If
 * it is in another one, the dataset of the share is not mounted: the path
 * leads to a directory of the dataset mounted above it, or of the pool of
 * the root file system if the whole pool is not mounted. Files written
 * there are not in the share, and are covered once the dataset is mounted.
 *
 * Returns false with errno set if the connection has to be refused.
 */
static bool zfs_core_ds_in_share(vfs_handle_struct *handle,
				 const struct zfs_core_config_data *config)
{
	const char *connectpath = handle->conn->connectpath;
	const char *dsname = "not ZFS";

	if (config->share_dataset == NULL) {
		return true;
	}

	if (config->ds != NULL) {
		dsname = config->ds->dataset_name;
		if (smb_zfs_dataset_within(dsname, config->share_dataset)) {
			return true;
		}
	}

	/*
	 * conn_zfs_init() gives the dataset of the nearest existing ancestor
	 * for a connectpath that does not exist. smbd refuses the missing
	 * path itself, with NT_STATUS_BAD_NETWORK_NAME.
	 */
	if (access(connectpath, F_OK) != 0) {
		return true;
	}

	DBG_ERR("%s: the path is in the dataset [%s], not in the dataset of "
		"the share [%s] or below it. Is [%s] mounted? Refusing the "
		"connection.\n",
		connectpath, dsname,
		config->share_dataset, config->share_dataset);
	errno = EXDEV;
	return false;
}

/*
 * The connectpath of a share with zfs_auto_create is the mountpoint of the
 * dataset of the user. If that dataset is not mounted, the connectpath is
 * the empty directory it is mounted on, in the dataset above. It passes
 * zfs_core_ds_in_share(), and the client would see an empty share.
 *
 * The mount table does not tell that directory from one that never had a
 * dataset, so a connectpath that is not the root of a mount is refused.
 * The exception is a directory with files. create_zfs_connectpath() makes
 * its connection read-only.
 *
 * Returns false with errno set if the connection has to be refused.
 */
static bool zfs_core_user_ds_mounted(vfs_handle_struct *handle,
				     const struct zfs_core_config_data *config)
{
	const char *connectpath = handle->conn->connectpath;
	bool is_root = false;
	int ret;

	if (!config->zfs_auto_create) {
		return true;
	}

	ret = tn_mount_path_is_root(connectpath, &is_root);
	if (ret != 0) {
		DBG_ERR("%s: failed to look up the path: %s\n",
			connectpath, strerror(errno));
		return false;
	}
	if (!is_root &&
	    !(handle->conn->internal_tcon_flags & TCON_FLAG_READ_ONLY)) {
		DBG_ERR("%s: the path is not the mountpoint of a dataset: "
			"its dataset is not mounted, or it is a directory "
			"without a dataset. Refusing the connection.\n",
			connectpath);
		errno = ENODEV;
		return false;
	}

	return true;
}

static int zfs_core_connect(struct vfs_handle_struct *handle,
			    const char *service, const char *user)
{
	struct zfs_core_config_data *config = NULL;
	const char *path_template = NULL;
	int ret;
	int saved_errno;
	const char *base_quota_str = NULL;

	ret = SMB_VFS_NEXT_CONNECT(handle, service, user);
	if (ret < 0) {
		return ret;
	}

	config = talloc_zero(handle->conn, struct zfs_core_config_data);
	if (!config) {
		DEBUG(0, ("talloc_zero() failed\n"));
		errno = ENOMEM;
		goto disconnect_out;
	}

	/*
	 * Check if we need to automatically create a new ZFS dataset
	 * before falling through to SMB_VFS_NEXT_CONNECT.
	 */
	config->zfs_auto_create = lp_parm_bool(SNUM(handle->conn),
			"zfs_core", "zfs_auto_create", false);

	config->dataset_auto_quota = lp_parm_const_string(SNUM(handle->conn),
			"zfs_core", "dataset_auto_quota", NULL);

	config->share_dataset = lp_parm_const_string(SNUM(handle->conn),
			"zfs_core", "share_dataset", NULL);
	if ((config->share_dataset != NULL) &&
	    (config->share_dataset[0] == '\0')) {
		config->share_dataset = NULL;
	}

	if (config->zfs_auto_create) {
		/*
		 * The path of the share before its macros are expanded. The
		 * global substitution would expand them for the current user.
		 */
		path_template = lp_path(talloc_tos(), lpcfg_noop_substitution(),
					SNUM(handle->conn));
		if (path_template == NULL) {
			errno = ENOMEM;
			goto disconnect_out;
		}
		if (!zfs_fix_connectpath_for_upn(handle, path_template)) {
			goto disconnect_out;
		}
		ret = create_zfs_connectpath(handle, config, user,
					     path_template);
		if (ret < 0) {
			goto disconnect_out;
		}
	}

	ret = conn_zfs_init(handle->conn->connectpath, &config->ds);
	if (ret != 0) {
		DBG_ERR("Failed to initialize ZFS data: %s\n",
			strerror(errno));
		goto disconnect_out;
	}

	if (!zfs_core_ds_in_share(handle, config) ||
	    !zfs_core_user_ds_mounted(handle, config)) {
		goto disconnect_out;
	}

	// We need to initialize the optable regardless of whether this
	// is a ZFS dataset
	zfs_core_set_offload_ops(handle, config, config->ds);

	if (config->ds == NULL) {
		DBG_ERR("%s: failed to discover dataset settings for connectpath: %s\n",
			handle->conn->connectpath, strerror(errno));

	} else {
		if (config->ds->properties->casesens == SMBZFS_INSENSITIVE) {
			handle->conn->internal_tcon_flags |= TCON_FLAG_CASE_INSENSTIVE_FS;
		}

		base_quota_str = lp_parm_const_string(SNUM(handle->conn),
			"zfs_core", "base_user_quota", NULL);

		if (base_quota_str != NULL) {
			config->base_user_quota = conv_str_size(base_quota_str);
			set_base_user_quota(handle, config, user);
		}

		config->zfs_space_enabled = lp_parm_bool(SNUM(handle->conn),
			"zfs_core", "zfs_space_enabled", false);

		config->zfs_quota_enabled = lp_parm_bool(SNUM(handle->conn),
				"zfs_core", "zfs_quota_enabled", true);

		config->zfs_integrity_streams_enabled = lp_parm_bool(SNUM(handle->conn),
				"zfs_core", "zfs_integrity_streams", false);
	}

	SMB_VFS_HANDLE_SET_DATA(handle, config,
				NULL, struct zfs_core_config_data,
				return -1);

	return 0;

disconnect_out:
	/* smbd logs the reason of a failed connect from errno */
	saved_errno = errno;
	TALLOC_FREE(config);
	SMB_VFS_NEXT_DISCONNECT(handle);
	errno = saved_errno;
	return -1;
}

/* Return true if the datasets a and b are in one pool */
static bool zfs_core_same_pool(const char *a, const char *b)
{
	size_t alen = strcspn(a, "/");
	size_t blen = strcspn(b, "/");

	return (alen == blen) && (memcmp(a, b, alen) == 0);
}

/*
 * Return the high 24 bits of the file ids of the child dataset ds
 * (zfs_core_file_id.h), or 0 for the default file ids.
 */
static uint64_t zfs_core_child_set(struct zfs_core_config_data *config,
				   const struct zfs_dataset *ds,
				   const struct zfs_dataset_prop *props)
{
	struct statfs sfs;
	uint64_t fsid;
	uint64_t set;
	int ret;
	int err;

	if ((config->ds != NULL) &&
	    zfs_core_same_pool(ds->dataset_name, config->ds->dataset_name)) {
		set = zc_child_set_same_pool(props->objsetid);
		if (set == 0) {
			DBG_WARNING("%s: objsetid %" PRIu64 " is 0 or above "
				    "2^%d: default file ids, which can change "
				    "at a failover\n",
				    ds->dataset_name,
				    props->objsetid,
				    ZC_FILE_ID_CHILD_BITS);
		}
		return set;
	}

	/* An objsetid is unique only in its pool. Take the fsid. */
	become_root();
	ret = statfs(ds->mountpoint, &sfs);
	err = errno;
	unbecome_root();
	if (ret != 0) {
		DBG_WARNING("%s: statfs of [%s]: %s: default file ids, which "
			    "can change at a failover\n",
			    ds->dataset_name,
			    ds->mountpoint,
			    strerror(err));
		return 0;
	}
	fsid = ((uint64_t)(uint32_t)sfs.f_fsid.__val[1] << 32) |
	       (uint32_t)sfs.f_fsid.__val[0];
	return zc_child_set_other_pool(fsid);
}

/* zfs_core_file_id.h has the layout */
static uint64_t zfs_core_fs_file_id(struct vfs_handle_struct *handle,
				    const SMB_STRUCT_STAT *psbuf)
{
	struct zfs_core_config_data *config = NULL;
	const struct zfs_dataset *ds = NULL;
	const struct zfs_dataset_prop *props = NULL;

	/* smbd sets the inode of ".." in the share root to 0 to hide it */
	if ((psbuf->st_ex_ino == 0) ||
	    !(psbuf->st_ex_iflags & ST_EX_IFLAG_HAS_GEN) ||
	    !zc_file_id_fits(psbuf->st_ex_ino)) {
		return SMB_VFS_NEXT_FS_FILE_ID(handle, psbuf);
	}
	if (psbuf->st_ex_dev == handle->conn->base_share_dev) {
		return zc_share_file_id(psbuf->st_ex_ino, psbuf->st_ex_gen);
	}
	if (psbuf->st_ex_mnt_id == 0) {
		return SMB_VFS_NEXT_FS_FILE_ID(handle, psbuf);
	}
	SMB_VFS_HANDLE_GET_DATA(handle,
				config,
				struct zfs_core_config_data,
				return SMB_VFS_NEXT_FS_FILE_ID(handle, psbuf));
	/*
	 * The entries of a directory are mostly in one dataset. A failed
	 * lookup is not kept: the next stat looks up again.
	 */
	if (psbuf->st_ex_mnt_id != config->fid_mnt_id) {
		ds = smb_zfs_lookup_dataset(psbuf->st_ex_mnt_id);
		if (ds != NULL) {
			props = smb_zfs_dataset_props(ds);
		}
		if (props == NULL) {
			return SMB_VFS_NEXT_FS_FILE_ID(handle, psbuf);
		}
		config->fid_mnt_id = psbuf->st_ex_mnt_id;
		config->fid_set = zfs_core_child_set(config, ds, props);
	}
	if (config->fid_set == 0) {
		return SMB_VFS_NEXT_FS_FILE_ID(handle, psbuf);
	}

	return zc_child_file_id(config->fid_set, psbuf->st_ex_ino);
}

static struct vfs_fn_pointers zfs_core_fns = {
	.fs_capabilities_fn = zfs_core_fs_capabilities,
	.chdir_fn = zfs_core_chdir,
	.connect_fn = zfs_core_connect,
	.renameat_fn = zfs_core_renameat,
	.fsctl_fn = zfs_core_fsctl,
	.offload_read_send_fn = zfs_core_offload_read_send,
	.offload_read_recv_fn = zfs_core_offload_read_recv,
	.offload_write_send_fn = zfs_core_offload_write_send,
	.offload_write_recv_fn = zfs_core_offload_write_recv,
	.get_quota_fn = zfs_core_get_quota,
	.set_quota_fn = zfs_core_set_quota,
	.disk_free_fn = zfs_core_disk_free,
	.fs_file_id_fn = zfs_core_fs_file_id,
	.durable_cookie_fn = zfs_core_durable_cookie,
	.durable_disconnect_fn = zfs_core_durable_disconnect,
	.durable_reconnect_fn = zfs_core_durable_reconnect
};

static_decl_vfs
NTSTATUS vfs_zfs_core_init(TALLOC_CTX *ctx)
{
	NTSTATUS ret = smb_register_vfs(SMB_VFS_INTERFACE_VERSION, "zfs_core",
					&zfs_core_fns);
	if (!NT_STATUS_IS_OK(ret)) {
		return ret;
	}

	vfs_zfs_core_debug_level = debug_add_class("zfs_core");

	if (vfs_zfs_core_debug_level == -1) {
		vfs_zfs_core_debug_level = DBGC_VFS;
		DBG_ERR("%s: Couldn't register custom debugging class!\n",
			"vfs_zfs_core_init");
	} else {
		DBG_DEBUG("%s: Debug class number of '%s': %d\n",
		"vfs_zfs_core_init","zfs_core",vfs_zfs_core_debug_level);
	}
	return ret;
}
