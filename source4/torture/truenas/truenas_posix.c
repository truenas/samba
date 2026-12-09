/*
   Unix SMB/CIFS implementation.

   TrueNAS SMB3 POSIX extensions torture tests (truenas.posix).

   A client that negotiates the SMB3 POSIX extensions and opens with a
   POSIX create context sees symlinks and special files. smbd reports
   them as reparse points: FILE_ATTRIBUTE_REPARSE_POINT with
   IO_REPARSE_TAG_SYMLINK or IO_REPARSE_TAG_NFS.
   smb3_file_posix_information_init() asserts that attribute for all that
   is not a regular file or a directory, so a module that loses it aborts
   the smbd of the client (NAS-145702).

   The tests make symlinks and special files on the server's file system
   below torture:posix_path, the local path of the share, so smbtorture
   has to run on the server, as root for the character device.
   truenas.posix.stress changes a directory from a child process while
   other children list and query it.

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
#include <ftw.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/sysmacros.h>
#include <poll.h>
#include <signal.h>
#include "system/filesys.h"
#include "lib/util/sys_rw.h"
#include "libcli/smb2/smb2.h"
#include "libcli/smb2/smb2_calls.h"
#include "libcli/smb/smbXcli_base.h"
#include "libcli/smb/smb_constants.h"
#include "libcli/smb/smb2_create_blob.h"
#include "libcli/smb/smb2_posix.h"
#include "libcli/smb/smb_util.h"
#include "libcli/smb/reparse.h"
#include "librpc/gen_ndr/ndr_smb3posix.h"
#include "param/param.h"
#include "torture/torture.h"
#include "torture/util.h"
#include "torture/smb2/proto.h"
#include "torture/truenas/proto.h"

/* Info classes that source4 has no names for */
#define TP_INFO_BASIC		4	/* FileBasicInformation */
#define TP_INFO_ATTRIBUTE_TAG	35	/* FileAttributeTagInformation */
#define TP_INFO_POSIX		100	/* FilePosixInformation */

/* The Proton prefix link of NAS-145702 */
#define TP_PROTON_NAME		"My Documents"
#define TP_PROTON_TARGET	"/home/steam"

struct tp_entry {
	char *name;
	struct smb3_file_posix_information info;
};

struct tp_state {
	struct torture_context *tctx;
	struct smb2_tree *wtree;	/* without POSIX */
	struct smb2_tree *ptree;	/* with POSIX */
	const char *dir;		/* the test directory in the share */
	const char *ldir;		/* the same directory on the server */
};

static uint32_t tp_type(uint32_t posix_mode)
{
	return (posix_mode & UNIX_FILETYPE_MASK) >> UNIX_FILETYPE_SHIFT;
}

static const char *tp_type_str(uint32_t type)
{
	switch (type) {
	case UNIX_TYPE_FILE:
		return "file";
	case UNIX_TYPE_DIR:
		return "directory";
	case UNIX_TYPE_SYMLINK:
		return "symlink";
	case UNIX_TYPE_CHARDEV:
		return "character device";
	case UNIX_TYPE_BLKDEV:
		return "block device";
	case UNIX_TYPE_FIFO:
		return "fifo";
	case UNIX_TYPE_SOCKET:
		return "socket";
	}
	return "unknown type";
}

/*
 * Whether a connection is gone, usually because its smbd aborted. Other
 * errors are answers.
 */
static bool tp_conn_lost(NTSTATUS status)
{
	return NT_STATUS_EQUAL(status, NT_STATUS_CONNECTION_DISCONNECTED) ||
	       NT_STATUS_EQUAL(status, NT_STATUS_CONNECTION_RESET) ||
	       NT_STATUS_EQUAL(status, NT_STATUS_CONNECTION_ABORTED) ||
	       NT_STATUS_EQUAL(status, NT_STATUS_LOCAL_DISCONNECT) ||
	       NT_STATUS_EQUAL(status, NT_STATUS_REMOTE_DISCONNECT) ||
	       NT_STATUS_EQUAL(status, NT_STATUS_IO_TIMEOUT) ||
	       NT_STATUS_EQUAL(status, NT_STATUS_INVALID_NETWORK_RESPONSE);
}

/*
 * NULL if the POSIX information of name is consistent, else what is
 * wrong. The type comes from the POSIX mode, which smbd takes from the
 * reparse point of a regular file that has one.
 */
static const char *tp_check(TALLOC_CTX *mem_ctx,
			    const char *name,
			    const struct smb3_file_posix_information *i)
{
	uint32_t type = tp_type(i->cc.posix_mode);
	uint32_t attr = i->file_attributes;
	bool rp = (attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0;

	switch (type) {
	case UNIX_TYPE_DIR:
		if (!(attr & FILE_ATTRIBUTE_DIRECTORY)) {
			return talloc_asprintf(
				mem_ctx,
				"[%s] directory without "
				"FILE_ATTRIBUTE_DIRECTORY (0x%" PRIx32 ")",
				name, attr);
		}
		break;
	case UNIX_TYPE_FILE:
		if (attr & FILE_ATTRIBUTE_DIRECTORY) {
			return talloc_asprintf(
				mem_ctx,
				"[%s] file with FILE_ATTRIBUTE_DIRECTORY "
				"(0x%" PRIx32 ")",
				name, attr);
		}
		if (rp && (i->cc.reparse_tag == 0)) {
			return talloc_asprintf(
				mem_ctx,
				"[%s] reparse point without a tag "
				"(0x%" PRIx32 ")",
				name, attr);
		}
		break;
	case UNIX_TYPE_SYMLINK:
		if (!rp || (i->cc.reparse_tag != IO_REPARSE_TAG_SYMLINK)) {
			return talloc_asprintf(
				mem_ctx,
				"[%s] symlink with attributes 0x%" PRIx32
				" and reparse tag 0x%" PRIx32,
				name, attr, i->cc.reparse_tag);
		}
		break;
	case UNIX_TYPE_CHARDEV:
	case UNIX_TYPE_BLKDEV:
	case UNIX_TYPE_FIFO:
	case UNIX_TYPE_SOCKET:
		if (!rp || (i->cc.reparse_tag != IO_REPARSE_TAG_NFS)) {
			return talloc_asprintf(
				mem_ctx,
				"[%s] %s with attributes 0x%" PRIx32
				" and reparse tag 0x%" PRIx32,
				name, tp_type_str(type), attr,
				i->cc.reparse_tag);
		}
		break;
	default:
		return talloc_asprintf(mem_ctx,
				       "[%s] unknown type in mode 0%" PRIo32,
				       name, i->cc.posix_mode);
	}
	return NULL;
}

static int tp_rm_cb(const char *path,
		    const struct stat *st,
		    int flag,
		    struct FTW *ftw)
{
	if ((flag == FTW_DP) || (flag == FTW_DNR)) {
		(void)rmdir(path);
	} else {
		(void)unlink(path);
	}
	return 0;
}

static void tp_rmtree(const char *path)
{
	(void)nftw(path, tp_rm_cb, 16, FTW_DEPTH | FTW_PHYS);
}

static bool tp_connect_posix(struct torture_context *tctx,
			     struct smb2_tree **tree)
{
	struct smbcli_options options;

	lpcfg_smbcli_options(tctx->lp_ctx, &options);
	options.request_posix = true;

	torture_assert(tctx,
		       torture_smb2_connection_ext(tctx, 0, &options, tree),
		       "POSIX connection");
	torture_assert(tctx,
		       smbXcli_conn_have_posix((*tree)->session->transport->conn),
		       "the server did not negotiate the SMB3 POSIX "
		       "extensions");
	return true;
}

/* An open with a POSIX create context; cc, if given, is its reply */
static NTSTATUS tp_create(struct smb2_tree *tree,
			  TALLOC_CTX *mem_ctx,
			  const char *fname,
			  mode_t mode,
			  uint32_t access,
			  uint32_t disposition,
			  uint32_t options,
			  struct smb2_handle *h,
			  struct smb3_posix_cc_info *cc)
{
	struct smb2_create_blobs *crb = NULL;
	struct smb2_create_blob *blob = NULL;
	struct smb2_create c = {
		.in.desired_access = access,
		.in.share_access = NTCREATEX_SHARE_ACCESS_MASK,
		.in.create_disposition = disposition,
		.in.create_options = options,
		.in.impersonation_level = SMB2_IMPERSONATION_IMPERSONATION,
		.in.fname = fname,
	};
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	status = make_smb2_posix_create_ctx(mem_ctx, &crb, mode);
	if (!NT_STATUS_IS_OK(status)) {
		return status;
	}
	c.in.blobs = *crb;

	status = smb2_create(tree, mem_ctx, &c);
	if (!NT_STATUS_IS_OK(status)) {
		return status;
	}
	*h = c.out.file.handle;
	if (cc == NULL) {
		return NT_STATUS_OK;
	}

	blob = smb2_create_blob_find(&c.out.blobs, SMB2_CREATE_TAG_POSIX);
	if (blob == NULL) {
		smb2_util_close(tree, *h);
		return NT_STATUS_INVALID_NETWORK_RESPONSE;
	}
	ndr_err = ndr_pull_struct_blob(
		&blob->data, mem_ctx, cc,
		(ndr_pull_flags_fn_t)ndr_pull_smb3_posix_cc_info);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		smb2_util_close(tree, *h);
		return ndr_map_error2ntstatus(ndr_err);
	}
	return NT_STATUS_OK;
}

/*
 * A POSIX open of fname itself, also if it is a symlink or a special
 * file, as the Linux client opens for a stat. Without
 * FILE_OPEN_REPARSE_POINT smbd answers NT_STATUS_STOPPED_ON_SYMLINK or
 * NT_STATUS_IO_REPARSE_TAG_NOT_HANDLED.
 */
static NTSTATUS tp_open(struct smb2_tree *tree,
			TALLOC_CTX *mem_ctx,
			const char *fname,
			uint32_t access,
			struct smb2_handle *h,
			struct smb3_posix_cc_info *cc)
{
	return tp_create(tree, mem_ctx, fname, 0, access,
			 NTCREATEX_DISP_OPEN, NTCREATEX_OPTIONS_REPARSE_POINT,
			 h, cc);
}

static NTSTATUS tp_open_dir(struct smb2_tree *tree,
			    TALLOC_CTX *mem_ctx,
			    const char *dname,
			    struct smb2_handle *h)
{
	return tp_create(tree, mem_ctx, dname, 0,
			 SEC_DIR_LIST | SEC_FILE_READ_ATTRIBUTE,
			 NTCREATEX_DISP_OPEN,
			 NTCREATEX_OPTIONS_DIRECTORY, h, NULL);
}

/* A Windows open, of the reparse point itself if reparse */
static NTSTATUS tp_wopen(struct smb2_tree *tree,
			 TALLOC_CTX *mem_ctx,
			 const char *fname,
			 uint32_t access,
			 bool reparse,
			 struct smb2_handle *h)
{
	struct smb2_create c = {
		.in.desired_access = access,
		.in.share_access = NTCREATEX_SHARE_ACCESS_MASK,
		.in.create_disposition = NTCREATEX_DISP_OPEN,
		.in.create_options =
			reparse ? NTCREATEX_OPTIONS_REPARSE_POINT : 0,
		.in.impersonation_level = SMB2_IMPERSONATION_IMPERSONATION,
		.in.fname = fname,
	};
	NTSTATUS status;

	status = smb2_create(tree, mem_ctx, &c);
	if (NT_STATUS_IS_OK(status)) {
		*h = c.out.file.handle;
	}
	return status;
}

/* A listing in FilePosixInformation, max_response bytes at a time */
static NTSTATUS tp_list(struct smb2_tree *tree,
			TALLOC_CTX *mem_ctx,
			struct smb2_handle dh,
			uint32_t max_response,
			struct tp_entry **_ents,
			size_t *_num)
{
	struct tp_entry *ents = talloc_array(mem_ctx, struct tp_entry, 0);
	uint8_t continue_flags = SMB2_CONTINUE_FLAG_RESTART;
	size_t num = 0;
	NTSTATUS status;

	if (ents == NULL) {
		return NT_STATUS_NO_MEMORY;
	}

	while (true) {
		struct smb2_find f = {
			.in.file.handle = dh,
			.in.level = SMB2_FIND_POSIX_INFORMATION,
			.in.continue_flags = continue_flags,
			.in.max_response_size = max_response,
			.in.pattern = "*",
		};
		size_t ofs = 0;

		continue_flags = 0;
		status = smb2_find(tree, mem_ctx, &f);
		if (NT_STATUS_EQUAL(status, STATUS_NO_MORE_FILES)) {
			break;
		}
		if (!NT_STATUS_IS_OK(status)) {
			TALLOC_FREE(ents);
			return status;
		}

		while (ofs < f.out.blob.length) {
			const uint8_t *p = f.out.blob.data + ofs;
			size_t left = f.out.blob.length - ofs;
			size_t len, name_ofs;
			uint32_t next, namelen;
			struct ndr_pull *ndr = NULL;
			enum ndr_err_code ndr_err;
			struct tp_entry *e = NULL;
			DATA_BLOB b;
			bool ok;

			if (left < 8) {
				goto bad;
			}
			next = IVAL(p, 0);
			if ((next != 0) && ((next < 8) || (next > left))) {
				goto bad;
			}
			len = (next != 0) ? next : left;

			ents = talloc_realloc(mem_ctx, ents, struct tp_entry,
					      num + 1);
			if (ents == NULL) {
				return NT_STATUS_NO_MEMORY;
			}
			e = &ents[num];
			*e = (struct tp_entry) { .name = NULL };

			b = data_blob_const(p + 8, len - 8);
			ndr = ndr_pull_init_blob(&b, ents);
			if (ndr == NULL) {
				TALLOC_FREE(ents);
				return NT_STATUS_NO_MEMORY;
			}
			ndr_err = ndr_pull_smb3_file_posix_information(
				ndr, NDR_SCALARS | NDR_BUFFERS, &e->info);
			name_ofs = 8 + ndr->offset;
			TALLOC_FREE(ndr);
			if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err) ||
			    (name_ofs + 4 > len)) {
				goto bad;
			}
			namelen = IVAL(p, name_ofs);
			if (name_ofs + 4 + namelen > len) {
				goto bad;
			}
			ok = convert_string_talloc(ents, CH_UTF16LE, CH_UNIX,
						   p + name_ofs + 4, namelen,
						   &e->name, NULL);
			if (!ok) {
				goto bad;
			}
			num++;
			if (next == 0) {
				break;
			}
			ofs += next;
		}
	}

	*_ents = ents;
	*_num = num;
	return NT_STATUS_OK;
bad:
	TALLOC_FREE(ents);
	return NT_STATUS_INVALID_NETWORK_RESPONSE;
}

static const struct tp_entry *tp_find(const struct tp_entry *ents,
				      size_t num,
				      const char *name)
{
	size_t i;

	for (i = 0; i < num; i++) {
		if (strcmp(ents[i].name, name) == 0) {
			return &ents[i];
		}
	}
	return NULL;
}

static NTSTATUS tp_getinfo(struct smb2_tree *tree,
			   TALLOC_CTX *mem_ctx,
			   struct smb2_handle h,
			   uint8_t info_class,
			   DATA_BLOB *out)
{
	struct smb2_getinfo io = {
		.in.info_type = SMB2_0_INFO_FILE,
		.in.info_class = info_class,
		.in.output_buffer_length = 0x1000,
		.in.file.handle = h,
	};
	NTSTATUS status;

	status = smb2_getinfo(tree, mem_ctx, &io);
	if (NT_STATUS_IS_OK(status)) {
		*out = io.out.blob;
	}
	return status;
}

static NTSTATUS tp_getinfo_posix(struct smb2_tree *tree,
				 TALLOC_CTX *mem_ctx,
				 struct smb2_handle h,
				 struct smb3_file_posix_information *info)
{
	enum ndr_err_code ndr_err;
	DATA_BLOB b;
	NTSTATUS status;

	status = tp_getinfo(tree, mem_ctx, h, TP_INFO_POSIX, &b);
	if (!NT_STATUS_IS_OK(status)) {
		return status;
	}
	ndr_err = ndr_pull_struct_blob(
		&b, mem_ctx, info,
		(ndr_pull_flags_fn_t)ndr_pull_smb3_file_posix_information);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		return ndr_map_error2ntstatus(ndr_err);
	}
	return NT_STATUS_OK;
}

/* FileAttributeTagInformation */
static NTSTATUS tp_getinfo_tag(struct smb2_tree *tree,
			       TALLOC_CTX *mem_ctx,
			       struct smb2_handle h,
			       uint32_t *attr,
			       uint32_t *tag)
{
	DATA_BLOB b;
	NTSTATUS status;

	status = tp_getinfo(tree, mem_ctx, h, TP_INFO_ATTRIBUTE_TAG, &b);
	if (!NT_STATUS_IS_OK(status)) {
		return status;
	}
	if (b.length < 8) {
		return NT_STATUS_INVALID_NETWORK_RESPONSE;
	}
	*attr = IVAL(b.data, 0);
	*tag = IVAL(b.data, 4);
	return NT_STATUS_OK;
}

/* FileBasicInformation */
static NTSTATUS tp_getinfo_basic(struct smb2_tree *tree,
				 TALLOC_CTX *mem_ctx,
				 struct smb2_handle h,
				 uint32_t *attr)
{
	DATA_BLOB b;
	NTSTATUS status;

	status = tp_getinfo(tree, mem_ctx, h, TP_INFO_BASIC, &b);
	if (!NT_STATUS_IS_OK(status)) {
		return status;
	}
	if (b.length < 36) {
		return NT_STATUS_INVALID_NETWORK_RESPONSE;
	}
	*attr = IVAL(b.data, 32);
	return NT_STATUS_OK;
}

static NTSTATUS tp_fsctl(struct smb2_tree *tree,
			 TALLOC_CTX *mem_ctx,
			 struct smb2_handle h,
			 uint32_t function,
			 DATA_BLOB in,
			 DATA_BLOB *out)
{
	union smb_ioctl io = {
		.smb2.level = RAW_IOCTL_SMB2,
		.smb2.in.file.handle = h,
		.smb2.in.function = function,
		.smb2.in.max_output_response = (out != NULL) ? 0x4000 : 0,
		.smb2.in.flags = SMB2_IOCTL_FLAG_IS_FSCTL,
		.smb2.in.out = in,
	};
	NTSTATUS status;

	status = smb2_ioctl(tree, mem_ctx, &io.smb2);
	if (NT_STATUS_IS_OK(status) && (out != NULL)) {
		*out = io.smb2.out.out;
	}
	return status;
}

static NTSTATUS tp_get_reparse(struct smb2_tree *tree,
			       TALLOC_CTX *mem_ctx,
			       struct smb2_handle h,
			       struct reparse_data_buffer **_r,
			       DATA_BLOB *_raw)
{
	struct reparse_data_buffer *r = NULL;
	DATA_BLOB raw;
	NTSTATUS status;

	status = tp_fsctl(tree, mem_ctx, h, FSCTL_GET_REPARSE_POINT,
			  data_blob_null, &raw);
	if (!NT_STATUS_IS_OK(status)) {
		return status;
	}
	r = talloc_zero(mem_ctx, struct reparse_data_buffer);
	if (r == NULL) {
		return NT_STATUS_NO_MEMORY;
	}
	status = reparse_data_buffer_parse(r, r, raw.data, raw.length);
	if (!NT_STATUS_IS_OK(status)) {
		TALLOC_FREE(r);
		return status;
	}
	*_r = r;
	if (_raw != NULL) {
		*_raw = raw;
	}
	return NT_STATUS_OK;
}

/*
 * A test directory with nothing in it, made over SMB with POSIX, and
 * removed on the server first in case a run before failed half way.
 */
static bool tp_setup(struct torture_context *tctx,
		     struct smb2_tree *wtree,
		     const char *name,
		     struct tp_state **_s)
{
	const char *base = torture_setting_string(tctx, "posix_path", NULL);
	struct tp_state *s = NULL;
	struct smb2_handle h = {{0}};
	NTSTATUS status;

	if (base == NULL) {
		torture_skip(tctx, "torture:posix_path, the local path of the "
			     "share, is not set\n");
	}

	s = talloc_zero(tctx, struct tp_state);
	torture_assert(tctx, s != NULL, "talloc");
	s->tctx = tctx;
	s->wtree = wtree;
	s->dir = talloc_asprintf(s, "tn_posix_%s", name);
	s->ldir = talloc_asprintf(s, "%s/%s", base, s->dir);
	torture_assert(tctx, (s->dir != NULL) && (s->ldir != NULL), "talloc");

	tp_rmtree(s->ldir);
	if (!tp_connect_posix(tctx, &s->ptree)) {
		return false;
	}
	status = tp_create(s->ptree, s, s->dir, 0777, SEC_RIGHTS_DIR_ALL,
			   NTCREATEX_DISP_CREATE, NTCREATEX_OPTIONS_DIRECTORY,
			   &h, NULL);
	torture_assert_ntstatus_ok(tctx, status, "POSIX mkdir");
	smb2_util_close(s->ptree, h);

	*_s = s;
	return true;
}

static void tp_teardown(struct tp_state *s)
{
	if ((s != NULL) && (s->ldir != NULL)) {
		tp_rmtree(s->ldir);
	}
}

static char *tp_lpath(struct tp_state *s, const char *name)
{
	return talloc_asprintf(s, "%s/%s", s->ldir, name);
}

static char *tp_spath(struct tp_state *s, const char *name)
{
	return talloc_asprintf(s, "%s/%s", s->dir, name);
}

static bool tp_mkdir_l(struct tp_state *s, const char *name)
{
	char *p = tp_lpath(s, name);

	torture_assert(s->tctx, p != NULL, "talloc");
	torture_assert(s->tctx, mkdir(p, 0777) == 0,
		       talloc_asprintf(s, "mkdir %s: %s", p, strerror(errno)));
	return true;
}

static bool tp_file_l(struct tp_state *s, const char *name)
{
	char *p = tp_lpath(s, name);
	int fd;

	torture_assert(s->tctx, p != NULL, "talloc");
	fd = open(p, O_CREAT | O_WRONLY | O_TRUNC | O_NOFOLLOW, 0666);
	torture_assert(s->tctx, fd != -1,
		       talloc_asprintf(s, "create %s: %s", p, strerror(errno)));
	torture_assert(s->tctx, write(fd, "data", 4) == 4, "write");
	close(fd);
	return true;
}

static bool tp_symlink_l(struct tp_state *s,
			 const char *target,
			 const char *name)
{
	char *p = tp_lpath(s, name);

	torture_assert(s->tctx, p != NULL, "talloc");
	torture_assert(s->tctx, symlink(target, p) == 0,
		       talloc_asprintf(s, "symlink %s -> %s: %s", p, target,
				       strerror(errno)));
	return true;
}

static bool tp_fifo_l(struct tp_state *s, const char *name)
{
	char *p = tp_lpath(s, name);

	torture_assert(s->tctx, p != NULL, "talloc");
	torture_assert(s->tctx, mkfifo(p, 0666) == 0,
		       talloc_asprintf(s, "mkfifo %s: %s", p, strerror(errno)));
	return true;
}

static bool tp_socket_l(struct tp_state *s, const char *name)
{
	struct sockaddr_un sun = { .sun_family = AF_UNIX };
	char *p = tp_lpath(s, name);
	int fd, ret;

	torture_assert(s->tctx, p != NULL, "talloc");
	torture_assert(s->tctx, strlen(p) < sizeof(sun.sun_path),
		       "socket path too long");
	strlcpy(sun.sun_path, p, sizeof(sun.sun_path));
	fd = socket(AF_UNIX, SOCK_STREAM, 0);
	torture_assert(s->tctx, fd != -1, "socket");
	ret = bind(fd, (struct sockaddr *)&sun, sizeof(sun));
	close(fd);
	torture_assert(s->tctx, ret == 0,
		       talloc_asprintf(s, "bind %s: %s", p, strerror(errno)));
	return true;
}

/* A character device like /dev/null, false if not allowed to */
static bool tp_chrdev_l(struct tp_state *s, const char *name)
{
	char *p = tp_lpath(s, name);

	if ((p == NULL) || (mknod(p, S_IFCHR | 0666, makedev(1, 3)) != 0)) {
		torture_comment(s->tctx, "mknod %s: %s, no device tested\n",
				name, strerror(errno));
		return false;
	}
	return true;
}

/*
 * The symlinks and the directory of the Proton prefix of NAS-145702, a
 * relative link to a link, and a link to itself
 */
static const struct {
	const char *name;
	const char *target;
} tp_links[] = {
	{ TP_PROTON_NAME, TP_PROTON_TARGET },
	{ "Docs", "Favorites" },
	{ "chain", "Docs" },
	{ "self", "self" },
};

static bool tp_make_links(struct tp_state *s)
{
	size_t i;

	if (!tp_mkdir_l(s, "Favorites")) {
		return false;
	}
	for (i = 0; i < ARRAY_SIZE(tp_links); i++) {
		if (!tp_symlink_l(s, tp_links[i].target, tp_links[i].name)) {
			return false;
		}
	}
	return true;
}

/*
 * NAS-145702: a POSIX listing of a directory with symlinks. The smbd of
 * the client aborted on the first symlink.
 */
static bool test_tp_symlink_listing(struct torture_context *tctx,
				    struct smb2_tree *wtree)
{
	struct tp_state *s = NULL;
	struct smb2_handle dh = {{0}};
	struct tp_entry *ents = NULL;
	const struct tp_entry *e = NULL;
	const char *why = NULL;
	size_t num = 0, i;
	NTSTATUS status;
	bool ret = true;

	if (!tp_setup(tctx, wtree, "symlink_listing", &s)) {
		return false;
	}
	torture_assert_goto(tctx, tp_make_links(s), ret, done, "links");

	status = tp_open_dir(s->ptree, tctx, s->dir, &dh);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done, "open dir");

	status = tp_list(s->ptree, tctx, dh, 0x10000, &ents, &num);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"POSIX listing of symlinks");

	for (i = 0; i < ARRAY_SIZE(tp_links); i++) {
		e = tp_find(ents, num, tp_links[i].name);
		torture_assert_goto(tctx, e != NULL, ret, done,
				    talloc_asprintf(tctx, "[%s] not listed",
						    tp_links[i].name));
		why = tp_check(tctx, e->name, &e->info);
		torture_assert_goto(tctx, why == NULL, ret, done, why);
		torture_assert_int_equal_goto(
			tctx, tp_type(e->info.cc.posix_mode),
			UNIX_TYPE_SYMLINK, ret, done, e->name);
		torture_assert_u64_equal_goto(
			tctx, e->info.end_of_file,
			strlen(tp_links[i].target), ret, done,
			"size of a symlink");
	}
	e = tp_find(ents, num, "Favorites");
	torture_assert_goto(tctx, e != NULL, ret, done, "[Favorites] listed");
	torture_assert_int_equal_goto(tctx, tp_type(e->info.cc.posix_mode),
				      UNIX_TYPE_DIR, ret, done, "Favorites");
	torture_assert_goto(
		tctx,
		(e->info.file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0,
		ret, done, "a directory is no reparse point");

	/* The smbd of the client is still there */
	status = tp_list(s->ptree, tctx, dh, 0x10000, &ents, &num);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"second listing");
done:
	if (!smb2_util_handle_empty(dh)) {
		smb2_util_close(s->ptree, dh);
	}
	tp_teardown(s);
	return ret;
}

/*
 * NAS-145702: QUERY_INFO of FilePosixInformation reached the same
 * assert. Also the Windows information classes and the reparse point of
 * a symlink opened over POSIX.
 */
static bool test_tp_symlink_getinfo(struct torture_context *tctx,
				    struct smb2_tree *wtree)
{
	struct tp_state *s = NULL;
	size_t i;
	bool ret = true;

	if (!tp_setup(tctx, wtree, "symlink_getinfo", &s)) {
		return false;
	}
	torture_assert_goto(tctx, tp_make_links(s), ret, done, "links");

	for (i = 0; i < ARRAY_SIZE(tp_links); i++) {
		const char *name = tp_links[i].name;
		struct smb3_posix_cc_info cc = {};
		struct smb3_file_posix_information info = {};
		struct reparse_data_buffer *r = NULL;
		struct smb2_handle h = {{0}};
		uint32_t attr = 0, tag = 0;
		const char *why = NULL;
		NTSTATUS status;
		char *subst = NULL;

		status = tp_open(s->ptree, tctx, tp_spath(s, name),
				 SEC_FILE_READ_ATTRIBUTE, &h, &cc);
		torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
						"POSIX open of a symlink");
		torture_assert_int_equal_goto(tctx, tp_type(cc.posix_mode),
					      UNIX_TYPE_SYMLINK, ret, close,
					      "create context type");
		torture_assert_int_equal_goto(tctx, cc.reparse_tag,
					      IO_REPARSE_TAG_SYMLINK, ret,
					      close, "create context tag");

		status = tp_getinfo_posix(s->ptree, tctx, h, &info);
		torture_assert_ntstatus_ok_goto(tctx, status, ret, close,
						"FilePosixInformation");
		why = tp_check(tctx, name, &info);
		torture_assert_goto(tctx, why == NULL, ret, close, why);

		status = tp_getinfo_tag(s->ptree, tctx, h, &attr, &tag);
		torture_assert_ntstatus_ok_goto(tctx, status, ret, close,
						"FileAttributeTagInformation");
		torture_assert_goto(tctx,
				    attr & FILE_ATTRIBUTE_REPARSE_POINT,
				    ret, close, "attribute tag: attributes");
		torture_assert_int_equal_goto(tctx, tag,
					      IO_REPARSE_TAG_SYMLINK, ret,
					      close, "attribute tag: tag");

		status = tp_getinfo_basic(s->ptree, tctx, h, &attr);
		torture_assert_ntstatus_ok_goto(tctx, status, ret, close,
						"FileBasicInformation");
		torture_assert_goto(tctx,
				    attr & FILE_ATTRIBUTE_REPARSE_POINT,
				    ret, close, "basic information attributes");

		status = tp_get_reparse(s->ptree, tctx, h, &r, NULL);
		torture_assert_ntstatus_ok_goto(tctx, status, ret, close,
						"FSCTL_GET_REPARSE_POINT");
		torture_assert_int_equal_goto(tctx, r->tag,
					      IO_REPARSE_TAG_SYMLINK, ret,
					      close, "reparse point tag");
		subst = talloc_strdup(tctx, r->parsed.lnk.substitute_name);
		torture_assert_goto(tctx, subst != NULL, ret, close, "talloc");
		string_replace(subst, '\\', '/');
		torture_assert_str_equal_goto(tctx, subst, tp_links[i].target,
					      ret, close,
					      "the target of a symlink");
close:
		smb2_util_close(s->ptree, h);
		if (!ret) {
			goto done;
		}
	}
done:
	tp_teardown(s);
	return ret;
}

/*
 * A fifo, a socket and a character device, which smbd reports as NFS
 * reparse points. fdos_mode() returns before asking the VFS for them.
 */
static bool test_tp_special_files(struct torture_context *tctx,
				  struct smb2_tree *wtree)
{
	static const struct {
		const char *name;
		uint32_t type;
		uint64_t nfs_type;
	} specials[] = {
		{ "fifo", UNIX_TYPE_FIFO, NFS_SPECFILE_FIFO },
		{ "sock", UNIX_TYPE_SOCKET, NFS_SPECFILE_SOCK },
		{ "null", UNIX_TYPE_CHARDEV, NFS_SPECFILE_CHR },
	};
	struct tp_state *s = NULL;
	struct smb2_handle dh = {{0}};
	struct tp_entry *ents = NULL;
	size_t num = 0, i;
	bool have_dev;
	NTSTATUS status;
	bool ret = true;

	if (!tp_setup(tctx, wtree, "special_files", &s)) {
		return false;
	}
	torture_assert_goto(tctx, tp_fifo_l(s, "fifo") &&
			    tp_socket_l(s, "sock"), ret, done, "specials");
	have_dev = tp_chrdev_l(s, "null");

	status = tp_open_dir(s->ptree, tctx, s->dir, &dh);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done, "open dir");
	status = tp_list(s->ptree, tctx, dh, 0x10000, &ents, &num);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"POSIX listing of special files");

	for (i = 0; i < ARRAY_SIZE(specials); i++) {
		const char *name = specials[i].name;
		const struct tp_entry *e = tp_find(ents, num, name);
		struct smb3_file_posix_information info = {};
		struct reparse_data_buffer *r = NULL;
		struct smb2_handle h = {{0}};
		const char *why = NULL;

		if ((specials[i].type == UNIX_TYPE_CHARDEV) && !have_dev) {
			continue;
		}
		torture_assert_goto(tctx, e != NULL, ret, done,
				    talloc_asprintf(tctx, "[%s] not listed",
						    name));
		why = tp_check(tctx, name, &e->info);
		torture_assert_goto(tctx, why == NULL, ret, done, why);
		torture_assert_int_equal_goto(tctx,
					      tp_type(e->info.cc.posix_mode),
					      specials[i].type, ret, done,
					      "listed type");

		/* Only the attributes: data access could block on a fifo */
		status = tp_open(s->ptree, tctx, tp_spath(s, name),
				 SEC_FILE_READ_ATTRIBUTE, &h, NULL);
		torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
						"POSIX open of a special file");
		status = tp_getinfo_posix(s->ptree, tctx, h, &info);
		if (NT_STATUS_IS_OK(status)) {
			why = tp_check(tctx, name, &info);
		}
		if (NT_STATUS_IS_OK(status) && (why == NULL)) {
			status = tp_get_reparse(s->ptree, tctx, h, &r, NULL);
		}
		smb2_util_close(s->ptree, h);
		torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
						"FilePosixInformation and "
						"FSCTL_GET_REPARSE_POINT");
		torture_assert_goto(tctx, why == NULL, ret, done, why);
		torture_assert_int_equal_goto(tctx, r->tag,
					      IO_REPARSE_TAG_NFS, ret, done,
					      "reparse tag");
		torture_assert_u64_equal_goto(tctx, r->parsed.nfs.type,
					      specials[i].nfs_type, ret, done,
					      "NFS reparse type");
		if (specials[i].type == UNIX_TYPE_CHARDEV) {
			torture_assert_int_equal_goto(
				tctx, r->parsed.nfs.data.dev.major, 1, ret,
				done, "major");
			torture_assert_int_equal_goto(
				tctx, r->parsed.nfs.data.dev.minor, 3, ret,
				done, "minor");
		}
	}
done:
	if (!smb2_util_handle_empty(dh)) {
		smb2_util_close(s->ptree, dh);
	}
	tp_teardown(s);
	return ret;
}

struct tp_wentry {
	const char *name;
	uint32_t attrib;
	uint32_t ea_size;
	bool has_attrib;
	bool has_ea_size;
};

/* The name, attributes and EA size of a Windows listing entry */
static struct tp_wentry tp_wentry(uint8_t level,
				  const union smb_search_data *d)
{
	switch (level) {
	case SMB2_FIND_DIRECTORY_INFO:
		return (struct tp_wentry) {
			.name = d->directory_info.name.s,
			.attrib = d->directory_info.attrib,
			.has_attrib = true,
		};
	case SMB2_FIND_FULL_DIRECTORY_INFO:
		return (struct tp_wentry) {
			.name = d->full_directory_info.name.s,
			.attrib = d->full_directory_info.attrib,
			.ea_size = d->full_directory_info.ea_size,
			.has_attrib = true,
			.has_ea_size = true,
		};
	case SMB2_FIND_BOTH_DIRECTORY_INFO:
		return (struct tp_wentry) {
			.name = d->both_directory_info.name.s,
			.attrib = d->both_directory_info.attrib,
			.ea_size = d->both_directory_info.ea_size,
			.has_attrib = true,
			.has_ea_size = true,
		};
	case SMB2_FIND_ID_FULL_DIRECTORY_INFO:
		return (struct tp_wentry) {
			.name = d->id_full_directory_info.name.s,
			.attrib = d->id_full_directory_info.attrib,
			.ea_size = d->id_full_directory_info.ea_size,
			.has_attrib = true,
			.has_ea_size = true,
		};
	case SMB2_FIND_ID_BOTH_DIRECTORY_INFO:
		return (struct tp_wentry) {
			.name = d->id_both_directory_info.name.s,
			.attrib = d->id_both_directory_info.attrib,
			.ea_size = d->id_both_directory_info.ea_size,
			.has_attrib = true,
			.has_ea_size = true,
		};
	case SMB2_FIND_NAME_INFO:
		return (struct tp_wentry) {
			.name = d->name_info.name.s,
		};
	}
	return (struct tp_wentry) { .name = NULL };
}

/* A listing in a Windows information class */
static NTSTATUS tp_wlist(struct smb2_tree *tree,
			 TALLOC_CTX *mem_ctx,
			 struct smb2_handle dh,
			 uint8_t level,
			 uint32_t max_response,
			 struct tp_wentry **_ents,
			 size_t *_num)
{
	struct tp_wentry *ents = talloc_array(mem_ctx, struct tp_wentry, 0);
	struct smb2_find f = {
		.in.file.handle = dh,
		.in.level = level,
		.in.continue_flags = SMB2_CONTINUE_FLAG_RESTART,
		.in.max_response_size = max_response,
		.in.pattern = "*",
	};
	size_t num = 0;
	NTSTATUS status;

	if (ents == NULL) {
		return NT_STATUS_NO_MEMORY;
	}
	while (true) {
		union smb_search_data *d = NULL;
		unsigned int count = 0, i;

		status = smb2_find_level(tree, ents, &f, &count, &d);
		if (NT_STATUS_EQUAL(status, STATUS_NO_MORE_FILES)) {
			break;
		}
		if (!NT_STATUS_IS_OK(status)) {
			TALLOC_FREE(ents);
			return status;
		}
		ents = talloc_realloc(mem_ctx, ents, struct tp_wentry,
				      num + count);
		if (ents == NULL) {
			return NT_STATUS_NO_MEMORY;
		}
		for (i = 0; i < count; i++) {
			ents[num++] = tp_wentry(level, &d[i]);
		}
		f.in.continue_flags = 0;
	}
	*_ents = ents;
	*_num = num;
	return NT_STATUS_OK;
}

static const struct tp_wentry *tp_wfind(const struct tp_wentry *ents,
					size_t num,
					const char *name)
{
	size_t i;

	for (i = 0; i < num; i++) {
		if ((ents[i].name != NULL) &&
		    (strcmp(ents[i].name, name) == 0)) {
			return &ents[i];
		}
	}
	return NULL;
}

/*
 * Windows information classes on a POSIX directory handle show the
 * reparse points with their tag as the EA size. Without POSIX, a
 * dangling symlink is hidden and the others are followed.
 */
static bool test_tp_other_levels(struct torture_context *tctx,
				 struct smb2_tree *wtree)
{
	static const uint8_t levels[] = {
		SMB2_FIND_DIRECTORY_INFO,
		SMB2_FIND_FULL_DIRECTORY_INFO,
		SMB2_FIND_BOTH_DIRECTORY_INFO,
		SMB2_FIND_ID_FULL_DIRECTORY_INFO,
		SMB2_FIND_ID_BOTH_DIRECTORY_INFO,
		SMB2_FIND_NAME_INFO,
	};
	static const struct {
		const char *name;
		uint32_t tag;
	} rps[] = {
		{ TP_PROTON_NAME, IO_REPARSE_TAG_SYMLINK },
		{ "Docs", IO_REPARSE_TAG_SYMLINK },
		{ "chain", IO_REPARSE_TAG_SYMLINK },
		{ "self", IO_REPARSE_TAG_SYMLINK },
		{ "fifo", IO_REPARSE_TAG_NFS },
	};
	struct tp_state *s = NULL;
	struct smb2_handle dh = {{0}};
	struct smb2_handle wdh = {{0}};
	struct tp_wentry *ents = NULL;
	const struct tp_wentry *e = NULL;
	size_t num = 0, i, l;
	NTSTATUS status;
	bool ret = true;

	if (!tp_setup(tctx, wtree, "other_levels", &s)) {
		return false;
	}
	torture_assert_goto(tctx, tp_make_links(s) && tp_fifo_l(s, "fifo") &&
			    tp_file_l(s, "plain.txt"), ret, done, "setup");

	status = tp_open_dir(s->ptree, tctx, s->dir, &dh);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done, "open dir");

	for (l = 0; l < ARRAY_SIZE(levels); l++) {
		status = tp_wlist(s->ptree, tctx, dh, levels[l], 0x10000,
				  &ents, &num);
		torture_assert_ntstatus_ok_goto(
			tctx, status, ret, done,
			talloc_asprintf(tctx, "level 0x%x on a POSIX handle",
					levels[l]));
		for (i = 0; i < ARRAY_SIZE(rps); i++) {
			e = tp_wfind(ents, num, rps[i].name);
			torture_assert_goto(
				tctx, e != NULL, ret, done,
				talloc_asprintf(tctx, "[%s] not listed in "
						"level 0x%x", rps[i].name,
						levels[l]));
			if (e->has_attrib) {
				torture_assert_goto(
					tctx,
					e->attrib & FILE_ATTRIBUTE_REPARSE_POINT,
					ret, done,
					talloc_asprintf(
						tctx, "[%s] level 0x%x: "
						"attributes 0x%x",
						e->name, levels[l],
						e->attrib));
			}
			if (e->has_ea_size) {
				torture_assert_int_equal_goto(
					tctx, e->ea_size, rps[i].tag, ret,
					done, talloc_asprintf(
						tctx, "[%s] level 0x%x: "
						"reparse tag as EA size",
						e->name, levels[l]));
			}
		}
	}

	/* Without POSIX */
	status = tp_wopen(wtree, tctx, s->dir,
			  SEC_DIR_LIST | SEC_FILE_READ_ATTRIBUTE, false, &wdh);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"Windows open of the directory");
	status = tp_wlist(wtree, tctx, wdh, SMB2_FIND_ID_BOTH_DIRECTORY_INFO,
			  0x10000, &ents, &num);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"Windows listing");
	torture_assert_goto(tctx, tp_wfind(ents, num, TP_PROTON_NAME) == NULL,
			    ret, done, "a dangling symlink is hidden");
	e = tp_wfind(ents, num, "Docs");
	torture_assert_goto(tctx, e != NULL, ret, done, "[Docs] listed");
	torture_assert_goto(tctx,
			    (e->attrib & (FILE_ATTRIBUTE_DIRECTORY |
					  FILE_ATTRIBUTE_REPARSE_POINT)) ==
			    FILE_ATTRIBUTE_DIRECTORY,
			    ret, done, "a followed symlink to a directory");
done:
	if (!smb2_util_handle_empty(dh)) {
		smb2_util_close(s->ptree, dh);
	}
	if (!smb2_util_handle_empty(wdh)) {
		smb2_util_close(wtree, wdh);
	}
	tp_teardown(s);
	return ret;
}

/*
 * Many entries of all types, listed in small responses, so that symlinks
 * go through the overflow of a full response.
 */
#define TP_OVERFLOW_NUM 48

static bool test_tp_overflow(struct torture_context *tctx,
			     struct smb2_tree *wtree)
{
	static const uint32_t sizes[] = { 0x10000, 1024, 512, 300 };
	struct tp_state *s = NULL;
	struct smb2_handle dh = {{0}};
	struct smb2_handle wdh = {{0}};
	char *names[TP_OVERFLOW_NUM];
	struct tp_entry *ents = NULL;
	struct tp_wentry *wents = NULL;
	size_t num = 0, wnum = 0, i, j, k;
	NTSTATUS status;
	bool ret = true;

	if (!tp_setup(tctx, wtree, "overflow", &s)) {
		return false;
	}
	for (i = 0; i < TP_OVERFLOW_NUM; i++) {
		bool ok = false;

		names[i] = talloc_asprintf(tctx, "e%02zu_%.*s", i, (int)(i % 7),
					   "xxxxxxx");
		torture_assert_goto(tctx, names[i] != NULL, ret, done,
				    "talloc");
		switch (i % 6) {
		case 0:
			ok = tp_file_l(s, names[i]);
			break;
		case 1:
			ok = tp_mkdir_l(s, names[i]);
			break;
		case 2:
			ok = tp_symlink_l(s, names[0], names[i]);
			break;
		case 3:
			ok = tp_symlink_l(s, "/nonexistent/target", names[i]);
			break;
		case 4:
			ok = tp_fifo_l(s, names[i]);
			break;
		case 5:
			ok = tp_symlink_l(s, names[1], names[i]);
			break;
		}
		torture_assert_goto(tctx, ok, ret, done, "setup");
	}

	status = tp_open_dir(s->ptree, tctx, s->dir, &dh);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done, "open dir");

	for (k = 0; k < ARRAY_SIZE(sizes); k++) {
		status = tp_list(s->ptree, tctx, dh, sizes[k], &ents, &num);
		torture_assert_ntstatus_ok_goto(
			tctx, status, ret, done,
			talloc_asprintf(tctx, "POSIX listing in %" PRIu32
					" byte responses", sizes[k]));
		torture_assert_int_equal_goto(tctx, num, TP_OVERFLOW_NUM + 2,
					      ret, done, "number of entries");
		for (i = 0; i < num; i++) {
			const char *why = tp_check(tctx, ents[i].name,
						   &ents[i].info);

			torture_assert_goto(tctx, why == NULL, ret, done,
					    why);
			for (j = i + 1; j < num; j++) {
				torture_assert_goto(
					tctx,
					strcmp(ents[i].name,
					       ents[j].name) != 0,
					ret, done,
					talloc_asprintf(tctx, "[%s] listed "
							"twice", ents[i].name));
			}
		}
	}

	/* Without POSIX the dangling symlinks are hidden */
	status = tp_wopen(wtree, tctx, s->dir,
			  SEC_DIR_LIST | SEC_FILE_READ_ATTRIBUTE, false, &wdh);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"Windows open of the directory");
	status = tp_wlist(wtree, tctx, wdh, SMB2_FIND_ID_BOTH_DIRECTORY_INFO,
			  400, &wents, &wnum);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"Windows listing in small responses");
	torture_assert_int_equal_goto(tctx, wnum,
				      TP_OVERFLOW_NUM + 2 - TP_OVERFLOW_NUM / 6,
				      ret, done, "Windows entries");
done:
	if (!smb2_util_handle_empty(dh)) {
		smb2_util_close(s->ptree, dh);
	}
	if (!smb2_util_handle_empty(wdh)) {
		smb2_util_close(wtree, wdh);
	}
	tp_teardown(s);
	return ret;
}

/*
 * A reparse point that a client sets on a regular file, as a Linux client
 * does for a fifo with "reparse=nfs" or Windows for a symlink. Samba
 * keeps the data in an xattr and FILE_ATTRIBUTE_REPARSE_POINT in the DOS
 * attributes; both have to be there after the handle is closed.
 */
static bool test_tp_reparse_attr(struct torture_context *tctx,
				 struct smb2_tree *wtree)
{
	struct reparse_data_buffer fifo = {
		.tag = IO_REPARSE_TAG_NFS,
		.parsed.nfs.type = NFS_SPECFILE_FIFO,
	};
	static const uint8_t other[] = {
		0x25, 0x00, 0x00, 0x80,	/* tag 0x80000025 */
		0x04, 0x00, 0x00, 0x00,	/* length 4 */
		'a', 's', 'd', 'f',
	};
	struct {
		const char *name;
		uint32_t tag;
		uint32_t type;
		DATA_BLOB set;
	} rps[] = {
		{ "rp_fifo", IO_REPARSE_TAG_NFS, UNIX_TYPE_FIFO },
		{ "rp_other", 0x80000025, UNIX_TYPE_FILE,
		  data_blob_const(other, sizeof(other)) },
	};
	struct tp_state *s = NULL;
	struct smb2_tree *ptree2 = NULL;
	struct smb2_handle dh = {{0}};
	struct tp_entry *ents = NULL;
	size_t num = 0, i;
	ssize_t len;
	NTSTATUS status;
	bool ret = true;

	if (!tp_setup(tctx, wtree, "reparse_attr", &s)) {
		return false;
	}

	len = reparse_data_buffer_marshall(&fifo, NULL, 0);
	torture_assert_goto(tctx, len > 0, ret, done, "marshall");
	rps[0].set = data_blob_talloc(tctx, NULL, len);
	torture_assert_goto(tctx, rps[0].set.data != NULL, ret, done, "talloc");
	reparse_data_buffer_marshall(&fifo, rps[0].set.data, len);

	for (i = 0; i < ARRAY_SIZE(rps); i++) {
		struct smb2_handle h = {{0}};

		status = tp_create(s->ptree, tctx, tp_spath(s, rps[i].name),
				   0644,
				   SEC_FILE_WRITE_DATA |
				   SEC_FILE_WRITE_ATTRIBUTE |
				   SEC_FILE_READ_ATTRIBUTE,
				   NTCREATEX_DISP_CREATE, 0, &h, NULL);
		torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
						"POSIX create");
		status = tp_fsctl(s->ptree, tctx, h, FSCTL_SET_REPARSE_POINT,
				  rps[i].set, NULL);
		smb2_util_close(s->ptree, h);
		torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
						"FSCTL_SET_REPARSE_POINT");
	}

	/* A new smbd, without the attributes of the handles cached */
	torture_assert_goto(tctx, tp_connect_posix(tctx, &ptree2), ret, done,
			    "second POSIX connection");
	status = tp_open_dir(ptree2, tctx, s->dir, &dh);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done, "open dir");
	status = tp_list(ptree2, tctx, dh, 0x10000, &ents, &num);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"POSIX listing");

	for (i = 0; i < ARRAY_SIZE(rps); i++) {
		const struct tp_entry *e = tp_find(ents, num, rps[i].name);
		struct smb3_file_posix_information info = {};
		struct smb2_handle h = {{0}};
		uint32_t attr = 0, tag = 0;
		DATA_BLOB got;
		struct reparse_data_buffer *r = NULL;

		torture_assert_goto(tctx, e != NULL, ret, done, "listed");
		torture_assert_goto(
			tctx,
			e->info.file_attributes & FILE_ATTRIBUTE_REPARSE_POINT,
			ret, done,
			talloc_asprintf(tctx, "[%s] listed without "
					"FILE_ATTRIBUTE_REPARSE_POINT "
					"(attributes 0x%" PRIx32 ")",
					e->name, e->info.file_attributes));
		torture_assert_int_equal_goto(tctx, e->info.cc.reparse_tag,
					      rps[i].tag, ret, done,
					      "listed reparse tag");
		torture_assert_int_equal_goto(tctx,
					      tp_type(e->info.cc.posix_mode),
					      rps[i].type, ret, done,
					      "listed type");

		status = tp_open(ptree2, tctx, tp_spath(s, rps[i].name),
				 SEC_FILE_READ_ATTRIBUTE, &h, NULL);
		torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
						"POSIX open");
		status = tp_getinfo_posix(ptree2, tctx, h, &info);
		if (NT_STATUS_IS_OK(status)) {
			status = tp_get_reparse(ptree2, tctx, h, &r, &got);
		}
		smb2_util_close(ptree2, h);
		torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
						"FilePosixInformation and "
						"FSCTL_GET_REPARSE_POINT");
		torture_assert_int_equal_goto(tctx, info.cc.reparse_tag,
					      rps[i].tag, ret, done,
					      "FilePosixInformation tag");
		torture_assert_goto(tctx, data_blob_cmp(&got, &rps[i].set) == 0,
				    ret, done, "the reparse data set");

		status = tp_wopen(wtree, tctx,
				  talloc_asprintf(tctx, "%s\\%s", s->dir,
						  rps[i].name),
				  SEC_FILE_READ_ATTRIBUTE, true, &h);
		torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
						"Windows open of the reparse "
						"point");
		status = tp_getinfo_tag(wtree, tctx, h, &attr, &tag);
		smb2_util_close(wtree, h);
		torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
						"FileAttributeTagInformation");
		torture_assert_goto(tctx, attr & FILE_ATTRIBUTE_REPARSE_POINT,
				    ret, done, "Windows attributes");
		torture_assert_int_equal_goto(tctx, tag, rps[i].tag, ret, done,
					      "Windows reparse tag");
	}
done:
	if (!smb2_util_handle_empty(dh)) {
		smb2_util_close(ptree2, dh);
	}
	tp_teardown(s);
	return ret;
}

/*
 * A reparse point that a client set stays one when a client changes
 * something else. Only FSCTL_DELETE_REPARSE_POINT removes it, and only
 * FSCTL_SET_REPARSE_POINT makes one.
 */
static bool test_tp_reparse_keep(struct torture_context *tctx,
				 struct smb2_tree *wtree)
{
	static const uint8_t rp[] = {
		0x25, 0x00, 0x00, 0x80,	/* tag 0x80000025 */
		0x04, 0x00, 0x00, 0x00,	/* length 4 */
		'a', 's', 'd', 'f',
	};
	static const struct {
		const char *what;
		uint32_t attrib;	/* to set, 0 for none */
		bool write_time, create_time, write, rename;
		bool plain;		/* not a reparse point */
	} t[] = {
		{ .what = "set the write time", .write_time = true },
		{ .what = "set the create time", .create_time = true },
		{ .what = "set HIDDEN", .attrib = FILE_ATTRIBUTE_HIDDEN },
		{ .what = "set HIDDEN and REPARSE_POINT",
		  .attrib = FILE_ATTRIBUTE_HIDDEN |
			    FILE_ATTRIBUTE_REPARSE_POINT },
		{ .what = "set NORMAL", .attrib = FILE_ATTRIBUTE_NORMAL },
		{ .what = "write", .write = true },
		{ .what = "write without ARCHIVE",
		  .attrib = FILE_ATTRIBUTE_NORMAL, .write = true },
		{ .what = "rename", .rename = true },
		{ .what = "set REPARSE_POINT on a plain file",
		  .attrib = FILE_ATTRIBUTE_HIDDEN |
			    FILE_ATTRIBUTE_REPARSE_POINT, .plain = true },
	};
	DATA_BLOB set = data_blob_const(rp, sizeof(rp));
	struct tp_state *s = NULL;
	size_t i, j;
	bool ret = true;

	if (!tp_setup(tctx, wtree, "reparse_keep", &s)) {
		return false;
	}
	for (i = 0; i < ARRAY_SIZE(t); i++) {
		uint32_t hidden = t[i].attrib & FILE_ATTRIBUTE_HIDDEN;
		const char *n = talloc_asprintf(s, "f%zu", i);
		struct smb2_tree *tree2 = NULL;
		struct smb2_handle h = {{0}}, h2 = {{0}};
		union smb_setfileinfo sf;
		NTSTATUS status;

		status = tp_create(s->ptree, tctx, tp_spath(s, n), 0644,
				   SEC_FILE_WRITE_DATA |
				   SEC_FILE_WRITE_ATTRIBUTE,
				   NTCREATEX_DISP_CREATE, 0, &h, NULL);
		torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
						"create");
		if (!t[i].plain) {
			status = tp_fsctl(s->ptree, tctx, h,
					  FSCTL_SET_REPARSE_POINT, set, NULL);
		}
		smb2_util_close(s->ptree, h);
		torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
						"FSCTL_SET_REPARSE_POINT");

		status = tp_wopen(wtree, tctx,
				  talloc_asprintf(s, "%s\\%s", s->dir, n),
				  SEC_STD_DELETE | SEC_FILE_WRITE_DATA |
				  SEC_FILE_WRITE_ATTRIBUTE |
				  SEC_FILE_READ_ATTRIBUTE, true, &h);
		torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
						"Windows open");
		if ((t[i].attrib != 0) || t[i].write_time ||
		    t[i].create_time) {
			ZERO_STRUCT(sf);
			sf.basic_info.level = RAW_SFILEINFO_BASIC_INFORMATION;
			sf.basic_info.in.file.handle = h;
			sf.basic_info.in.attrib = t[i].attrib;
			if (t[i].write_time) {
				sf.basic_info.in.write_time =
					126256467067000000ULL;
			}
			if (t[i].create_time) {
				sf.basic_info.in.create_time =
					126256467067000000ULL;
			}
			status = smb2_setinfo_file(wtree, &sf);
		}
		if (NT_STATUS_IS_OK(status) && t[i].write) {
			status = smb2_util_write(wtree, h, "x", 0, 1);
		}
		if (NT_STATUS_IS_OK(status) && t[i].rename) {
			n = talloc_asprintf(s, "g%zu", i);
			ZERO_STRUCT(sf);
			sf.rename_information.level =
				RAW_SFILEINFO_RENAME_INFORMATION;
			sf.rename_information.in.file.handle = h;
			sf.rename_information.in.new_name =
				talloc_asprintf(s, "%s\\%s", s->dir, n);
			status = smb2_setinfo_file(wtree, &sf);
		}
		if (!NT_STATUS_IS_OK(status)) {
			smb2_util_close(wtree, h);
		}
		torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
						t[i].what);

		/* The handle that made the change, then a new smbd */
		for (j = 0; j < 2; j++) {
			struct smb2_tree *tr = wtree;
			uint32_t attr = 0, tag = 0;
			DATA_BLOB got = data_blob_null;

			if (j == 1) {
				smb2_util_close(wtree, h);
				torture_assert_goto(
					tctx, tp_connect_posix(tctx, &tree2),
					ret, done, "second connection");
				tr = tree2;
				status = tp_open(tr, tctx, tp_spath(s, n),
						 SEC_FILE_READ_ATTRIBUTE, &h2,
						 NULL);
				torture_assert_ntstatus_ok_goto(
					tctx, status, ret, done, "reopen");
				h = h2;
			}
			status = tp_getinfo_tag(tr, tctx, h, &attr, &tag);
			if (NT_STATUS_IS_OK(status) && !t[i].plain) {
				status = tp_fsctl(tr, tctx, h,
						  FSCTL_GET_REPARSE_POINT,
						  data_blob_null, &got);
			}
			torture_assert_goto(
				tctx,
				NT_STATUS_IS_OK(status) &&
				(tag == (t[i].plain ? 0 : 0x80000025)) &&
				(((attr & FILE_ATTRIBUTE_REPARSE_POINT) == 0) ==
				 t[i].plain) &&
				(t[i].plain || data_blob_cmp(&got, &set) == 0) &&
				((attr & FILE_ATTRIBUTE_HIDDEN) == hidden),
				ret, done,
				talloc_asprintf(tctx, "%s, %s: %s, attributes "
						"0x%" PRIx32 ", tag 0x%" PRIx32,
						t[i].what, (j == 0) ?
						"same handle" : "new connection",
						nt_errstr(status), attr, tag));
		}
		smb2_util_close(tree2, h2);
		TALLOC_FREE(tree2);
	}
done:
	tp_teardown(s);
	return ret;
}

/*
 * Rename, set the times of and delete a symlink over POSIX. None of it
 * may touch the target.
 */
static bool test_tp_symlink_ops(struct torture_context *tctx,
				struct smb2_tree *wtree)
{
	struct tp_state *s = NULL;
	struct smb2_handle h = {{0}};
	union smb_setfileinfo sfinfo = {};
	struct stat before, after, lst;
	char target[64];
	ssize_t tlen;
	NTSTATUS status;
	bool ret = true;

	if (!tp_setup(tctx, wtree, "symlink_ops", &s)) {
		return false;
	}
	torture_assert_goto(tctx, tp_mkdir_l(s, "Favorites") &&
			    tp_symlink_l(s, "Favorites", "Docs"),
			    ret, done, "setup");
	/* Both the client's, who could change the target in its own right */
	torture_assert_goto(tctx,
			    (stat(s->ldir, &lst) == 0) &&
			    (chown(tp_lpath(s, "Favorites"), lst.st_uid,
				   lst.st_gid) == 0) &&
			    (lchown(tp_lpath(s, "Docs"), lst.st_uid,
				    lst.st_gid) == 0),
			    ret, done, "chown");
	torture_assert_goto(tctx,
			    stat(tp_lpath(s, "Favorites"), &before) == 0,
			    ret, done, "stat target");

	status = tp_open(s->ptree, tctx, tp_spath(s, "Docs"),
			 SEC_STD_DELETE | SEC_FILE_READ_ATTRIBUTE |
			 SEC_FILE_WRITE_ATTRIBUTE, &h, NULL);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"POSIX open of a symlink to rename");
	sfinfo.rename_information.level = RAW_SFILEINFO_RENAME_INFORMATION;
	sfinfo.rename_information.in.file.handle = h;
	sfinfo.rename_information.in.new_name = tp_spath(s, "Docs2");
	status = smb2_setinfo_file(s->ptree, &sfinfo);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, close,
					"rename of a symlink");

	ZERO_STRUCT(sfinfo);
	sfinfo.basic_info.level = RAW_SFILEINFO_BASIC_INFORMATION;
	sfinfo.basic_info.in.file.handle = h;
	unix_to_nt_time(&sfinfo.basic_info.in.write_time, 981173106);
	status = smb2_setinfo_file(s->ptree, &sfinfo);
	torture_comment(tctx, "setting the times of a symlink: %s\n",
			nt_errstr(status));
	torture_assert_goto(tctx, !tp_conn_lost(status), ret, close,
			    "connection lost setting the times of a symlink");
close:
	smb2_util_close(s->ptree, h);
	if (!ret) {
		goto done;
	}

	tlen = readlink(tp_lpath(s, "Docs2"), target, sizeof(target) - 1);
	torture_assert_goto(tctx, tlen == strlen("Favorites"), ret, done,
			    "the renamed symlink");
	target[tlen] = '\0';
	torture_assert_str_equal_goto(tctx, target, "Favorites", ret, done,
				      "target after rename");
	torture_assert_goto(tctx,
			    stat(tp_lpath(s, "Favorites"), &after) == 0,
			    ret, done, "stat target");
	torture_assert_goto(tctx,
			    (after.st_mtime == before.st_mtime) &&
			    (after.st_mtim.tv_nsec == before.st_mtim.tv_nsec),
			    ret, done,
			    "setting the times of a symlink changed the target");

	status = tp_create(s->ptree, tctx, tp_spath(s, "Docs2"), 0,
			   SEC_STD_DELETE | SEC_FILE_READ_ATTRIBUTE,
			   NTCREATEX_DISP_OPEN,
			   NTCREATEX_OPTIONS_DELETE_ON_CLOSE |
			   NTCREATEX_OPTIONS_REPARSE_POINT, &h, NULL);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"POSIX delete-on-close of a symlink");
	smb2_util_close(s->ptree, h);
	torture_assert_goto(tctx,
			    (lstat(tp_lpath(s, "Docs2"), &lst) == -1) &&
			    (errno == ENOENT),
			    ret, done, "the symlink is gone");
	torture_assert_goto(tctx,
			    (stat(tp_lpath(s, "Favorites"), &lst) == 0) &&
			    S_ISDIR(lst.st_mode),
			    ret, done, "the target is still there");
done:
	tp_teardown(s);
	return ret;
}

/*
 * Setting the times on the handle of a symlink must not set them on the
 * target. Both targets are outside the share: one of the client, which
 * the client could change in its own right, and one of root, which it
 * could not. A POSIX open and a Windows open with FILE_OPEN_REPARSE_POINT
 * both give the handle of the symlink. The links are the client's, as
 * ones made over NFS on a multiprotocol share.
 */
static bool test_tp_symlink_times_escape(struct torture_context *tctx,
					 struct smb2_tree *wtree)
{
	const char *base = torture_setting_string(tctx, "posix_path", NULL);
	static const char *const victims[] = { "client", "root" };
	struct tp_state *s = NULL;
	char *outside = NULL;
	struct stat dirst;
	size_t v, i;
	bool ret = true;

	if (!tp_setup(tctx, wtree, "symlink_times_escape", &s)) {
		return false;
	}
	/* The client made the directory, so it has the client's owner */
	torture_assert_goto(tctx, stat(s->ldir, &dirst) == 0, ret, done,
			    "stat test directory");
	outside = talloc_asprintf(tctx, "%s/../tn_posix_outside", base);
	torture_assert_goto(tctx, outside != NULL, ret, done, "talloc");
	tp_rmtree(outside);
	torture_assert_goto(tctx, mkdir(outside, 0755) == 0, ret, done,
			    "mkdir outside the share");

	for (v = 0; v < ARRAY_SIZE(victims); v++) {
		bool clients = (v == 0);
		char *victim = talloc_asprintf(tctx, "%s/%s", outside,
					       victims[v]);
		char *link = talloc_asprintf(tctx, "link_%s", victims[v]);
		char *real = NULL;
		struct stat before, after;
		bool linked;
		int fd;

		torture_assert_goto(tctx, (victim != NULL) && (link != NULL),
				    ret, done, "talloc");
		fd = open(victim, O_CREAT | O_WRONLY | O_TRUNC | O_NOFOLLOW,
			  0644);
		torture_assert_goto(tctx, fd != -1, ret, done,
				    "create victim");
		close(fd);
		if (clients) {
			torture_assert_goto(tctx,
					    chown(victim, dirst.st_uid,
						  dirst.st_gid) == 0,
					    ret, done, "chown victim");
		}
		real = realpath(victim, NULL);
		torture_assert_goto(tctx, real != NULL, ret, done, "realpath");
		linked = tp_symlink_l(s, real, link);
		free(real);
		torture_assert_goto(tctx, linked, ret, done,
				    "symlink out of the share");
		torture_assert_goto(tctx,
				    lchown(tp_lpath(s, link), dirst.st_uid,
					   dirst.st_gid) == 0,
				    ret, done, "lchown symlink");
		torture_assert_goto(tctx, stat(victim, &before) == 0, ret,
				    done, "stat victim");

		for (i = 0; i < 2; i++) {
			bool posix = (i == 0);
			struct smb2_tree *tree = posix ? s->ptree : wtree;
			union smb_setfileinfo sfinfo = {
				.basic_info.level =
					RAW_SFILEINFO_BASIC_INFORMATION,
			};
			struct smb2_handle h = {{0}};
			NTSTATUS status;

			if (posix) {
				status = tp_open(tree, tctx,
						 tp_spath(s, link),
						 SEC_FILE_READ_ATTRIBUTE |
						 SEC_FILE_WRITE_ATTRIBUTE,
						 &h, NULL);
			} else {
				status = tp_wopen(tree, tctx,
						  talloc_asprintf(
							  tctx, "%s\\%s",
							  s->dir, link),
						  SEC_FILE_READ_ATTRIBUTE |
						  SEC_FILE_WRITE_ATTRIBUTE,
						  true, &h);
			}
			torture_assert_ntstatus_ok_goto(
				tctx, status, ret, done,
				"open of the symlink");
			sfinfo.basic_info.in.file.handle = h;
			unix_to_nt_time(&sfinfo.basic_info.in.write_time,
					981173106 + i);
			unix_to_nt_time(&sfinfo.basic_info.in.access_time,
					981173106 + i);
			status = smb2_setinfo_file(tree, &sfinfo);
			smb2_util_close(tree, h);
			torture_comment(tctx, "%s: times of a symlink to %s's "
					"file outside the share: %s\n",
					posix ? "POSIX" : "Windows",
					victims[v], nt_errstr(status));

			torture_assert_goto(tctx, stat(victim, &after) == 0,
					    ret, done, "stat victim");
			torture_assert_goto(
				tctx,
				(after.st_mtim.tv_sec ==
				 before.st_mtim.tv_sec) &&
				(after.st_mtim.tv_nsec ==
				 before.st_mtim.tv_nsec) &&
				(after.st_atim.tv_sec ==
				 before.st_atim.tv_sec),
				ret, done,
				talloc_asprintf(tctx, "%s: the times of %s's "
						"file outside the share "
						"changed through a symlink",
						posix ? "POSIX" : "Windows",
						victims[v]));
		}
	}
done:
	if (outside != NULL) {
		tp_rmtree(outside);
	}
	tp_teardown(s);
	return ret;
}

/*
 * Symlinks out of the share and loops: no open may follow them, and
 * listing them is fine.
 */
static bool test_tp_symlink_escape(struct torture_context *tctx,
				   struct smb2_tree *wtree)
{
	static const char *const ppaths[] = {
		"out/passwd", "outrel/passwd", "loop1/x", "loop1",
	};
	static const char *const wpaths[] = {
		"out\\passwd", "outrel\\passwd", "loop1\\x", "loop1",
	};
	static const char *const links[] = {
		"out", "outrel", "loop1", "loop2",
	};
	struct tp_state *s = NULL;
	struct smb2_handle dh = {{0}};
	struct tp_entry *ents = NULL;
	size_t num = 0, i;
	NTSTATUS status;
	bool ret = true;

	if (!tp_setup(tctx, wtree, "symlink_escape", &s)) {
		return false;
	}
	torture_assert_goto(tctx,
			    tp_symlink_l(s, "/etc", "out") &&
			    tp_symlink_l(s, "../../../../../../../../../etc",
					 "outrel") &&
			    tp_symlink_l(s, "loop2", "loop1") &&
			    tp_symlink_l(s, "loop1", "loop2"),
			    ret, done, "setup");

	for (i = 0; i < ARRAY_SIZE(ppaths); i++) {
		struct smb2_handle h = {{0}};
		bool lcomp = (strchr(ppaths[i], '/') == NULL);

		status = tp_open(s->ptree, tctx, tp_spath(s, ppaths[i]),
				 SEC_FILE_READ_DATA | SEC_FILE_READ_ATTRIBUTE,
				 &h, NULL);
		torture_comment(tctx, "POSIX open of %s: %s\n", ppaths[i],
				nt_errstr(status));
		if (NT_STATUS_IS_OK(status)) {
			smb2_util_close(s->ptree, h);
		}
		torture_assert_goto(tctx, !tp_conn_lost(status), ret, done,
				    "connection lost");
		/* A POSIX open of a symlink opens the link itself */
		torture_assert_goto(tctx, lcomp || !NT_STATUS_IS_OK(status),
				    ret, done,
				    talloc_asprintf(tctx, "POSIX open through "
						    "%s", ppaths[i]));

		status = tp_wopen(wtree, tctx,
				  talloc_asprintf(tctx, "%s\\%s", s->dir,
						  wpaths[i]),
				  SEC_FILE_READ_DATA, false, &h);
		torture_comment(tctx, "Windows open of %s: %s\n", wpaths[i],
				nt_errstr(status));
		if (NT_STATUS_IS_OK(status)) {
			smb2_util_close(wtree, h);
		}
		torture_assert_goto(tctx, !NT_STATUS_IS_OK(status), ret, done,
				    talloc_asprintf(tctx, "Windows open "
						    "through %s", wpaths[i]));
	}

	status = tp_open_dir(s->ptree, tctx, s->dir, &dh);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done, "open dir");
	status = tp_list(s->ptree, tctx, dh, 0x10000, &ents, &num);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"POSIX listing");
	for (i = 0; i < ARRAY_SIZE(links); i++) {
		const struct tp_entry *e = tp_find(ents, num, links[i]);
		const char *why = NULL;

		torture_assert_goto(tctx, e != NULL, ret, done, "listed");
		why = tp_check(tctx, e->name, &e->info);
		torture_assert_goto(tctx, why == NULL, ret, done, why);
	}
done:
	if (!smb2_util_handle_empty(dh)) {
		smb2_util_close(s->ptree, dh);
	}
	tp_teardown(s);
	return ret;
}

/*
 * An open of a fifo for data must not block the smbd of the client until
 * someone opens the other end.
 */
#define TP_FIFO_TIMEOUT 10

static bool test_tp_fifo_open(struct torture_context *tctx,
			      struct smb2_tree *wtree)
{
	static const uint32_t access[] = {
		SEC_FILE_READ_DATA, SEC_FILE_WRITE_DATA,
	};
	struct tp_state *s = NULL;
	char *fifo = NULL;
	size_t i;
	bool ret = true;

	if (!tp_setup(tctx, wtree, "fifo_open", &s)) {
		return false;
	}
	torture_assert_goto(tctx, tp_fifo_l(s, "fifo"), ret, done, "setup");
	fifo = tp_lpath(s, "fifo");
	s->ptree->session->transport->options.request_timeout =
		TP_FIFO_TIMEOUT;
	wtree->session->transport->options.request_timeout = TP_FIFO_TIMEOUT;

	/* POSIX and Windows, with and without FILE_OPEN_REPARSE_POINT */
	for (i = 0; i < ARRAY_SIZE(access) * 4; i++) {
		bool posix = (i < ARRAY_SIZE(access) * 2);
		bool reparse = ((i / ARRAY_SIZE(access)) % 2) == 1;
		uint32_t a = access[i % ARRAY_SIZE(access)];
		struct smb2_handle h = {{0}};
		struct timeval start = timeval_current();
		NTSTATUS status;
		double secs;

		if (posix) {
			status = tp_create(s->ptree, tctx,
					   tp_spath(s, "fifo"), 0, a,
					   NTCREATEX_DISP_OPEN,
					   reparse ?
					   NTCREATEX_OPTIONS_REPARSE_POINT : 0,
					   &h, NULL);
		} else {
			status = tp_wopen(wtree, tctx,
					  talloc_asprintf(tctx, "%s\\fifo",
							  s->dir),
					  a, reparse, &h);
		}
		secs = timeval_elapsed(&start);
		torture_comment(tctx, "%s open%s of a fifo for 0x%" PRIx32
				": %s in %.1fs\n", posix ? "POSIX" : "Windows",
				reparse ? " of the reparse point" : "", a,
				nt_errstr(status), secs);
		if (NT_STATUS_IS_OK(status)) {
			smb2_util_close(posix ? s->ptree : wtree, h);
		}
		if (tp_conn_lost(status)) {
			/* Release an smbd blocked in open(2) */
			int fd = open(fifo, O_RDWR | O_NONBLOCK);

			if (fd != -1) {
				close(fd);
			}
		}
		torture_assert_goto(tctx, !tp_conn_lost(status), ret, done,
				    "the smbd blocked opening a fifo");
		torture_assert_goto(tctx, secs < TP_FIFO_TIMEOUT / 2, ret,
				    done, "slow open of a fifo");
	}
done:
	tp_teardown(s);
	return ret;
}

#define TP_RACE_SECS 5

/* Make a fifo at path and remove whatever is there, over and over */
static pid_t tp_toggle(const char *path, struct timeval start)
{
	pid_t pid = fork();

	if (pid != 0) {
		return pid;
	}
	umask(0);
	while (timeval_elapsed(&start) < TP_RACE_SECS * 2) {
		(void)mkfifo(path, 0666);
		(void)unlink(path);
		(void)rmdir(path);
	}
	_exit(0);
}

/*
 * A fifo that appears after smbd looked up the name and found nothing is
 * refused too. A read from its handle could wait forever.
 */
static bool test_tp_fifo_race(struct torture_context *tctx,
			      struct smb2_tree *wtree)
{
	struct tp_state *s = NULL;
	struct timeval start;
	const char *path = NULL;
	size_t opens = 0;
	pid_t pid = -1;
	bool ret = true;

	if (!tp_setup(tctx, wtree, "fifo_race", &s)) {
		return false;
	}
	path = tp_lpath(s, "fifo");
	torture_assert_goto(tctx, path != NULL, ret, done, "talloc");

	start = timeval_current();
	pid = tp_toggle(path, start);
	torture_assert_goto(tctx, pid != -1, ret, done, "fork");

	while (timeval_elapsed(&start) < TP_RACE_SECS) {
		TALLOC_CTX *frame = talloc_new(tctx);
		struct smb3_posix_cc_info cc = {};
		struct smb2_handle h = {{0}};
		uint32_t type;
		NTSTATUS status;

		status = tp_create(s->ptree, frame, tp_spath(s, "fifo"), 0666,
				   SEC_FILE_READ_DATA | SEC_FILE_WRITE_DATA,
				   NTCREATEX_DISP_OPEN_IF,
				   NTCREATEX_OPTIONS_REPARSE_POINT, &h, &cc);
		type = tp_type(cc.posix_mode);
		TALLOC_FREE(frame);
		torture_assert_goto(tctx, !tp_conn_lost(status), ret, done,
				    "lost the connection");
		if (!NT_STATUS_IS_OK(status)) {
			continue;
		}
		smb2_util_close(s->ptree, h);
		opens += 1;
		torture_assert_goto(tctx, type == UNIX_TYPE_FILE, ret, done,
				    talloc_asprintf(tctx, "open %zu is a data "
						    "handle on a %s", opens,
						    tp_type_str(type)));
	}
	torture_comment(tctx, "%zu opens\n", opens);
	torture_assert_goto(tctx, opens > 0, ret, done, "no open succeeded");

done:
	if (pid > 0) {
		kill(pid, SIGKILL);
		(void)waitpid(pid, NULL, 0);
	}
	tp_teardown(s);
	return ret;
}

/*
 * QUERY_INFO of FilePosixInformation on a handle whose object went away
 * after the open. The stat of the handle then has no links, so
 * fdos_mode() returns 0, and smb3_file_posix_information_init() asserts
 * FILE_ATTRIBUTE_REPARSE_POINT for a symlink or special file.
 */
static bool test_tp_deleted_open(struct torture_context *tctx,
				 struct smb2_tree *wtree)
{
	static const char *const kinds[] = {
		"file", "dir", "symlink", "fifo", "socket", "chrdev",
	};
	struct tp_state *s = NULL;
	size_t i;
	bool ret = true;

	if (!tp_setup(tctx, wtree, "deleted_open", &s)) {
		return false;
	}

	for (i = 0; i < ARRAY_SIZE(kinds); i++) {
		const char *k = kinds[i];
		struct smb2_tree *tree = NULL;
		struct smb3_file_posix_information info = {};
		struct smb2_handle h = {{0}};
		const char *why = NULL;
		char *lpath = tp_lpath(s, k);
		bool is_dir = (strcmp(k, "dir") == 0);
		bool made, gone;
		NTSTATUS status;

		if (strcmp(k, "file") == 0) {
			made = tp_file_l(s, k);
		} else if (is_dir) {
			made = tp_mkdir_l(s, k);
		} else if (strcmp(k, "symlink") == 0) {
			made = tp_symlink_l(s, "target", k);
		} else if (strcmp(k, "fifo") == 0) {
			made = tp_fifo_l(s, k);
		} else if (strcmp(k, "socket") == 0) {
			made = tp_socket_l(s, k);
		} else {
			made = tp_chrdev_l(s, k);
			if (!made) {
				continue;
			}
		}
		torture_assert_goto(tctx, made, ret, done, "setup");

		/* A connection of its own: a lost one shows which type */
		torture_assert_goto(tctx, tp_connect_posix(tctx, &tree), ret,
				    done, "POSIX connection");
		status = tp_open(tree, tctx, tp_spath(s, k),
				 SEC_FILE_READ_ATTRIBUTE, &h, NULL);
		torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
						"POSIX open");

		gone = is_dir ? (rmdir(lpath) == 0) : (unlink(lpath) == 0);
		torture_assert_goto(tctx, gone, ret, done,
				    "delete on the server");

		status = tp_getinfo_posix(tree, tctx, h, &info);
		torture_comment(tctx, "%s deleted after the open: %s, "
				"attributes 0x%" PRIx32 ", mode 0%" PRIo32 "\n",
				k, nt_errstr(status), info.file_attributes,
				info.cc.posix_mode);
		torture_assert_goto(tctx, !tp_conn_lost(status), ret, done,
				    talloc_asprintf(tctx, "the smbd aborted on "
						    "FilePosixInformation of "
						    "a deleted %s", k));
		smb2_util_close(tree, h);
		TALLOC_FREE(tree);
		if (NT_STATUS_IS_OK(status)) {
			why = tp_check(tctx, k, &info);
			torture_assert_goto(tctx, why == NULL, ret, done, why);
		}
	}
done:
	tp_teardown(s);
	return ret;
}

/*
 * Delete-on-close on two names of one file, as hard links or a rename
 * leave, and then set again on the second: smbd aborted when it replaced
 * that name's delete token.
 */
static bool test_tp_delete_links(struct torture_context *tctx,
				 struct smb2_tree *wtree)
{
	const char *names[] = { "a", "b" };
	struct tp_state *s = NULL;
	struct smb2_handle h[2] = {{{0}}};
	union smb_setfileinfo sf = {
		.disposition_info.level = RAW_SFILEINFO_DISPOSITION_INFORMATION,
		.disposition_info.in.delete_on_close = true,
	};
	NTSTATUS status;
	size_t i;
	bool ret = true;

	if (!tp_setup(tctx, wtree, "delete_links", &s)) {
		return false;
	}
	torture_assert_goto(tctx, tp_file_l(s, names[0]), ret, done, "file");
	torture_assert_goto(tctx,
			    link(tp_lpath(s, names[0]),
				 tp_lpath(s, names[1])) == 0,
			    ret, done, "link");

	for (i = 0; i < 2; i++) {
		status = tp_wopen(wtree, tctx,
				  talloc_asprintf(s, "%s\\%s", s->dir, names[i]),
				  SEC_STD_DELETE | SEC_FILE_READ_ATTRIBUTE,
				  false, &h[i]);
		torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
						"open a name");
	}
	for (i = 0; i < 3; i++) {
		sf.generic.in.file.handle = h[MIN(i, 1)];
		status = smb2_setinfo_file(wtree, &sf);
		torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
						"set delete-on-close");
	}
done:
	for (i = 0; i < 2; i++) {
		if (!smb2_util_handle_empty(h[i])) {
			smb2_util_close(wtree, h[i]);
		}
	}
	tp_teardown(s);
	return ret;
}

/*
 * Create a directory while something else with its name comes and goes.
 * The open asks for DELETE, so smbd looks for streams of what it found at
 * the lookup, and sees that it is gone. smbd aborted when it then made the
 * directory.
 */
static bool test_tp_mkdir_vanish(struct torture_context *tctx,
				 struct smb2_tree *wtree)
{
	struct tp_state *s = NULL;
	struct timeval start;
	const char *path = NULL;
	size_t made = 0;
	pid_t pid = -1;
	bool ret = true;

	if (!tp_setup(tctx, wtree, "mkdir_vanish", &s)) {
		return false;
	}
	path = tp_lpath(s, "d");
	torture_assert_goto(tctx, path != NULL, ret, done, "talloc");

	start = timeval_current();
	pid = tp_toggle(path, start);
	torture_assert_goto(tctx, pid != -1, ret, done, "fork");

	while (timeval_elapsed(&start) < TP_RACE_SECS) {
		TALLOC_CTX *frame = talloc_new(tctx);
		struct smb2_handle h = {{0}};
		NTSTATUS status;

		status = tp_create(s->ptree, frame, tp_spath(s, "d"), 0777,
				   SEC_STD_DELETE | SEC_FILE_READ_ATTRIBUTE,
				   NTCREATEX_DISP_CREATE,
				   NTCREATEX_OPTIONS_DIRECTORY |
				   NTCREATEX_OPTIONS_REPARSE_POINT,
				   &h, NULL);
		TALLOC_FREE(frame);
		torture_assert_goto(tctx, !tp_conn_lost(status), ret, done,
				    "lost the connection");
		if (NT_STATUS_IS_OK(status)) {
			smb2_util_close(s->ptree, h);
			made += 1;
		}
	}
	torture_comment(tctx, "%zu directories\n", made);
	torture_assert_goto(tctx, made > 0, ret, done, "no create succeeded");

done:
	if (pid > 0) {
		kill(pid, SIGKILL);
		(void)waitpid(pid, NULL, 0);
	}
	tp_teardown(s);
	return ret;
}

#define TP_MKDIR_RACES 500

/*
 * Two clients create the same directory at once with FILE_OPEN_IF. Samba
 * makes it under a temporary name and renames it. The one that comes
 * second removes its own and opens the other's, and must not get a handle
 * on the directory it removed.
 */
static bool test_tp_mkdir_race(struct torture_context *tctx,
			       struct smb2_tree *wtree)
{
	struct tp_state *s = NULL;
	struct smb2_tree *trees[2] = { NULL, };
	TALLOC_CTX *frame = NULL;
	size_t i, j;
	NTSTATUS status;
	bool ret = true;

	if (!tp_setup(tctx, wtree, "mkdir_race", &s)) {
		return false;
	}
	trees[0] = s->ptree;
	torture_assert_goto(tctx, tp_connect_posix(tctx, &trees[1]), ret, done,
			    "second POSIX connection");

	for (i = 0; i < TP_MKDIR_RACES; i++) {
		struct smb2_create io[2] = {};
		struct smb2_request *reqs[2] = { NULL, };
		char *name = NULL;

		TALLOC_FREE(frame);
		frame = talloc_new(tctx);
		name = talloc_asprintf(frame, "%s/d%zu", s->dir, i);

		for (j = 0; j < 2; j++) {
			struct smb2_create_blobs *crb = NULL;

			status = make_smb2_posix_create_ctx(frame, &crb, 0755);
			torture_assert_ntstatus_ok_goto(tctx, status, ret,
							done, "POSIX context");
			/* smbd opens the directory again to list it */
			io[j] = (struct smb2_create) {
				.in.desired_access = SEC_FILE_READ_ATTRIBUTE |
					((i % 2) ? SEC_DIR_LIST : 0),
				.in.share_access = NTCREATEX_SHARE_ACCESS_MASK,
				.in.create_disposition = NTCREATEX_DISP_OPEN_IF,
				.in.create_options = NTCREATEX_OPTIONS_DIRECTORY,
				.in.impersonation_level =
					SMB2_IMPERSONATION_IMPERSONATION,
				.in.fname = name,
				.in.blobs = *crb,
			};
			reqs[j] = smb2_create_send(trees[j], &io[j]);
			torture_assert_goto(tctx, reqs[j] != NULL, ret, done,
					    "smb2_create_send");
		}
		for (j = 0; j < 2; j++) {
			struct smb3_file_posix_information info = {};

			status = smb2_create_recv(reqs[j], frame, &io[j]);
			torture_assert_ntstatus_ok_goto(tctx, status, ret,
							done, "create");
			status = tp_getinfo_posix(trees[j], frame,
						  io[j].out.file.handle,
						  &info);
			smb2_util_close(trees[j], io[j].out.file.handle);
			torture_assert_ntstatus_ok_goto(tctx, status, ret,
							done,
							"FilePosixInformation");
			torture_assert_goto(
				tctx, info.cc.nlinks != 0, ret, done,
				talloc_asprintf(tctx, "race %zu: client %zu has "
						"a handle on a deleted "
						"directory", i, j));
		}
	}

done:
	TALLOC_FREE(frame);
	tp_teardown(s);
	return ret;
}

/*
 * The mode that a POSIX create reports is the mode on disk, and smbd
 * never grants more than the client asked for.
 */
static bool test_tp_create_modes(struct torture_context *tctx,
				 struct smb2_tree *wtree)
{
	static const struct {
		mode_t mode;
		bool dir;
	} modes[] = {
		{ 0600, false }, { 0640, false }, { 0644, false },
		{ 0755, false }, { 0777, false }, { 04755, false },
		{ 02755, false }, { 0700, true }, { 0755, true },
		{ 01777, true }, { 02775, true },
	};
	struct tp_state *s = NULL;
	size_t i;
	bool ret = true;

	if (!tp_setup(tctx, wtree, "create_modes", &s)) {
		return false;
	}

	for (i = 0; i < ARRAY_SIZE(modes); i++) {
		struct smb3_posix_cc_info cc = {};
		struct smb3_file_posix_information info = {};
		struct smb2_handle h = {{0}};
		char *name = talloc_asprintf(tctx, "%s%04o",
					     modes[i].dir ? "d" : "f",
					     (unsigned int)modes[i].mode);
		mode_t got, ondisk, getinfo;
		struct stat st;
		NTSTATUS status;

		torture_assert_goto(tctx, name != NULL, ret, done, "talloc");
		status = tp_create(s->ptree, tctx, tp_spath(s, name),
				   modes[i].mode,
				   modes[i].dir ? SEC_RIGHTS_DIR_ALL :
				   SEC_RIGHTS_FILE_ALL,
				   NTCREATEX_DISP_CREATE,
				   modes[i].dir ? NTCREATEX_OPTIONS_DIRECTORY :
				   NTCREATEX_OPTIONS_NON_DIRECTORY_FILE,
				   &h, &cc);
		torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
						talloc_asprintf(
							tctx,
							"POSIX create of %s",
							name));
		status = tp_getinfo_posix(s->ptree, tctx, h, &info);
		smb2_util_close(s->ptree, h);
		torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
						"FilePosixInformation");
		torture_assert_goto(tctx, lstat(tp_lpath(s, name), &st) == 0,
				    ret, done, "lstat");

		got = wire_perms_to_unix(cc.posix_mode);
		getinfo = wire_perms_to_unix(info.cc.posix_mode);
		ondisk = st.st_mode & 07777;
		torture_comment(tctx, "%s: asked 0%04o, create context 0%04o, "
				"FilePosixInformation 0%04o, on disk 0%04o\n",
				name, (unsigned int)modes[i].mode,
				(unsigned int)got, (unsigned int)getinfo,
				(unsigned int)ondisk);
		torture_assert_int_equal_goto(
			tctx, tp_type(cc.posix_mode),
			modes[i].dir ? UNIX_TYPE_DIR : UNIX_TYPE_FILE,
			ret, done, "type");
		torture_assert_int_equal_goto(tctx, got, ondisk, ret, done,
					      "the create context mode is "
					      "the mode on disk");
		torture_assert_int_equal_goto(tctx, getinfo, ondisk, ret, done,
					      "FilePosixInformation mode is "
					      "the mode on disk");
		torture_assert_goto(tctx, (ondisk & ~modes[i].mode) == 0, ret,
				    done, "more than asked for");
	}
done:
	tp_teardown(s);
	return ret;
}

/*
 * Stress: a child changes the types of the entries of a directory while
 * POSIX and Windows children list it and query its entries. No smbd may
 * abort, and each POSIX entry has to be consistent.
 */
#define TP_STRESS_NAMES 40
/* Seconds after the deadline that a child may take to finish */
#define TP_STRESS_GRACE 120

struct tp_child {
	pid_t pid;
	int fd;
	const char *what;
};

static void tp_report(int fd, const char *fmt, ...) PRINTF_ATTRIBUTE(2, 3);
static void tp_report(int fd, const char *fmt, ...)
{
	char buf[1024];
	va_list ap;
	int len;

	va_start(ap, fmt);
	len = vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	if (len > 0) {
		(void)sys_write(fd, buf, MIN((size_t)len, sizeof(buf) - 1));
	}
}

static const char *tp_stress_name(TALLOC_CTX *mem_ctx, unsigned int i)
{
	return talloc_asprintf(mem_ctx, "s%02u", i % TP_STRESS_NAMES);
}

/* In a child: change the entries of ldir until the deadline */
static int tp_mutate(const char *ldir, time_t deadline, int fd)
{
	TALLOC_CTX *frame = talloc_stackframe();
	unsigned long ops = 0;

	while (time(NULL) < deadline) {
		TALLOC_CTX *mem_ctx = talloc_new(frame);
		const char *a = talloc_asprintf(
			mem_ctx, "%s/%s", ldir,
			tp_stress_name(mem_ctx, random()));
		const char *b = talloc_asprintf(
			mem_ctx, "%s/%s", ldir,
			tp_stress_name(mem_ctx, random()));
		const char *t = tp_stress_name(mem_ctx, random());
		const char *tmp = talloc_asprintf(mem_ctx, "%s/.tmp%d", ldir,
						  (int)getpid());
		int f;

		switch (random() % 10) {
		case 0:
			/* not through a symlink, not waiting on a fifo */
			f = open(a, O_CREAT | O_WRONLY | O_TRUNC |
				 O_NOFOLLOW | O_NONBLOCK, 0666);
			if (f != -1) {
				(void)sys_write(f, "x", 1);
				close(f);
			}
			break;
		case 1:
			(void)mkdir(a, 0777);
			break;
		case 2:
			(void)rmdir(a);
			break;
		case 3:
			(void)symlink(t, a);
			break;
		case 4:
			(void)symlink("/etc", a);
			break;
		case 5:
			(void)mkfifo(a, 0666);
			break;
		case 6:
		case 7:
			(void)unlink(a);
			break;
		case 8:
			(void)rename(a, b);
			break;
		case 9:
			/* swap the type of a name at once */
			(void)unlink(tmp);
			if (random() % 2) {
				(void)symlink(t, tmp);
			} else {
				(void)mkfifo(tmp, 0666);
			}
			(void)rename(tmp, a);
			break;
		}
		ops++;
		TALLOC_FREE(mem_ctx);
	}
	tp_report(fd, "mutator: %lu changes\n", ops);
	TALLOC_FREE(frame);
	return 0;
}

/* In a child: list and query dir until the deadline */
static int tp_stress_worker(struct torture_context *tctx,
			    const char *dir,
			    bool posix,
			    bool getinfo,
			    time_t deadline,
			    int fd)
{
	struct smb2_tree *tree = NULL;
	struct smb2_handle dh = {{0}};
	unsigned long lists = 0, entries = 0, opens = 0, answers = 0;
	NTSTATUS status;
	bool ok;

	tctx->ev = tevent_context_init(tctx);
	if (tctx->ev == NULL) {
		tp_report(fd, "no event context\n");
		return 1;
	}
	if (posix) {
		struct smbcli_options options;

		lpcfg_smbcli_options(tctx->lp_ctx, &options);
		options.request_posix = true;
		ok = torture_smb2_connection_ext(tctx, 0, &options, &tree) &&
		     smbXcli_conn_have_posix(tree->session->transport->conn);
	} else {
		ok = torture_smb2_connection(tctx, &tree);
	}
	if (!ok) {
		tp_report(fd, "%s worker could not connect\n",
			  posix ? "POSIX" : "Windows");
		return 1;
	}

	while (time(NULL) < deadline) {
		TALLOC_CTX *mem_ctx = talloc_new(tctx);
		uint32_t size = 300 + (random() % 4) * 4000;
		struct smb2_handle h = {{0}};
		const char *name = talloc_asprintf(
			mem_ctx, posix ? "%s/%s" : "%s\\%s", dir,
			tp_stress_name(mem_ctx, random()));

		if (posix) {
			status = tp_open_dir(tree, mem_ctx, dir, &dh);
		} else {
			status = tp_wopen(tree, mem_ctx, dir,
					  SEC_DIR_LIST |
					  SEC_FILE_READ_ATTRIBUTE,
					  false, &dh);
		}
		if (NT_STATUS_IS_OK(status) && posix) {
			struct tp_entry *ents = NULL;
			size_t num = 0, i;

			status = tp_list(tree, mem_ctx, dh, size, &ents, &num);
			for (i = 0; NT_STATUS_IS_OK(status) && (i < num);
			     i++) {
				const char *why = tp_check(mem_ctx,
							   ents[i].name,
							   &ents[i].info);

				if (why != NULL) {
					tp_report(fd, "inconsistent: %s\n",
						  why);
					return 1;
				}
			}
			entries += num;
		} else if (NT_STATUS_IS_OK(status)) {
			struct tp_wentry *ents = NULL;
			size_t num = 0;

			status = tp_wlist(tree, mem_ctx, dh,
					  SMB2_FIND_ID_BOTH_DIRECTORY_INFO,
					  size, &ents, &num);
			entries += num;
		}
		if (!smb2_util_handle_empty(dh)) {
			smb2_util_close(tree, dh);
			ZERO_STRUCT(dh);
		}
		lists++;
		if (tp_conn_lost(status)) {
			tp_report(fd, "%s worker lost its connection "
				  "listing: %s\n", posix ? "POSIX" : "Windows",
				  nt_errstr(status));
			return 1;
		}

		if (!getinfo) {
			status = NT_STATUS_OK;
		} else if (posix) {
			struct smb3_file_posix_information info = {};

			status = tp_open(tree, mem_ctx, name,
					 SEC_FILE_READ_ATTRIBUTE, &h, NULL);
			if (NT_STATUS_IS_OK(status)) {
				struct reparse_data_buffer *r = NULL;

				status = tp_getinfo_posix(tree, mem_ctx, h,
							  &info);
				if (NT_STATUS_IS_OK(status)) {
					const char *why = tp_check(
						mem_ctx, name, &info);

					if (why != NULL) {
						tp_report(fd, "inconsistent: "
							  "%s\n", why);
						return 1;
					}
					status = tp_get_reparse(
						tree, mem_ctx, h, &r, NULL);
				}
				smb2_util_close(tree, h);
				answers++;
			}
		} else {
			uint32_t attr, tag;

			status = tp_wopen(tree, mem_ctx, name,
					  SEC_FILE_READ_ATTRIBUTE,
					  (random() % 2) == 0, &h);
			if (NT_STATUS_IS_OK(status)) {
				status = tp_getinfo_tag(tree, mem_ctx, h,
							&attr, &tag);
				smb2_util_close(tree, h);
				answers++;
			}
		}
		opens++;
		if (tp_conn_lost(status)) {
			tp_report(fd, "%s worker lost its connection on "
				  "%s: %s\n", posix ? "POSIX" : "Windows",
				  name, nt_errstr(status));
			return 1;
		}
		TALLOC_FREE(mem_ctx);
	}
	tp_report(fd, "%s worker: %lu listings (%lu entries), %lu opens "
		  "(%lu answered)\n", posix ? "POSIX" : "Windows", lists,
		  entries, opens, answers);
	return 0;
}

/* Wait for the children and show what they report. False if one failed */
static bool tp_reap(struct torture_context *tctx,
		    struct tp_child *children,
		    int num,
		    time_t deadline)
{
	bool ret = true;
	int c;

	for (c = 0; c < num; c++) {
		char buf[2048];
		ssize_t len;
		int wstatus = 0;
		bool hung = false;

		if (children[c].pid <= 0) {
			continue;
		}
		/* A child that hangs fails the test instead of the run */
		while (waitpid(children[c].pid, &wstatus, WNOHANG) == 0) {
			if (time(NULL) > deadline + TP_STRESS_GRACE) {
				kill(children[c].pid, SIGKILL);
				(void)waitpid(children[c].pid, &wstatus, 0);
				hung = true;
				break;
			}
			poll(NULL, 0, 100);
		}
		len = sys_read(children[c].fd, buf, sizeof(buf) - 1);
		buf[MAX(len, 0)] = '\0';
		close(children[c].fd);
		torture_comment(tctx, "%s", buf);
		if (hung) {
			torture_comment(tctx, "%s %d hung, killed\n",
					children[c].what,
					(int)children[c].pid);
			ret = false;
		} else if (!WIFEXITED(wstatus) ||
			   (WEXITSTATUS(wstatus) != 0)) {
			torture_comment(tctx, "%s %d failed (status 0x%x)\n",
					children[c].what, (int)children[c].pid,
					wstatus);
			ret = false;
		}
	}
	return ret;
}

static bool test_tp_stress(struct torture_context *tctx,
			   struct smb2_tree *wtree)
{
	int secs = torture_setting_int(tctx, "posix_stress_secs", 15);
	int nposix = torture_setting_int(tctx, "posix_stress_posix", 4);
	int nwin = torture_setting_int(tctx, "posix_stress_windows", 2);
	int seed = torture_setting_int(tctx, "posix_stress_seed",
				       (int)time(NULL));
	bool getinfo = torture_setting_bool(tctx, "posix_stress_getinfo",
					    true);
	struct tp_state *s = NULL;
	struct tp_child *children = NULL;
	int nchildren = 1 + nposix + nwin;
	struct smb2_handle dh = {{0}};
	struct tp_entry *ents = NULL;
	size_t num = 0;
	time_t deadline;
	unsigned int i;
	int c;
	NTSTATUS status;
	bool ret = true;

	if (!tp_setup(tctx, wtree, "stress", &s)) {
		return false;
	}
	torture_comment(tctx, "%d seconds, %d POSIX and %d Windows clients, "
			"seed %d, %s\n", secs, nposix, nwin, seed,
			getinfo ? "listings and opens" : "listings only");
	for (i = 0; i < TP_STRESS_NAMES; i++) {
		const char *n = tp_stress_name(tctx, i);
		bool ok = false;

		switch (i % 5) {
		case 0:
			ok = tp_file_l(s, n);
			break;
		case 1:
			ok = tp_mkdir_l(s, n);
			break;
		case 2:
			ok = tp_symlink_l(s, tp_stress_name(tctx, i + 1), n);
			break;
		case 3:
			ok = tp_symlink_l(s, "/nonexistent/steam", n);
			break;
		case 4:
			ok = tp_fifo_l(s, n);
			break;
		}
		torture_assert_goto(tctx, ok, ret, done, "setup");
	}

	children = talloc_zero_array(tctx, struct tp_child, nchildren);
	torture_assert_goto(tctx, children != NULL, ret, done, "talloc");
	deadline = time(NULL) + secs;

	for (c = 0; c < nchildren; c++) {
		int fds[2];

		torture_assert_goto(tctx, pipe(fds) == 0, ret, reap, "pipe");
		children[c].fd = fds[0];
		children[c].what = (c == 0) ? "mutator" :
				   (c <= nposix) ? "POSIX worker" :
				   "Windows worker";
		children[c].pid = fork();
		if (children[c].pid == 0) {
			int rc;

			close(fds[0]);
			srandom(seed + c);
			if (c == 0) {
				rc = tp_mutate(s->ldir, deadline, fds[1]);
			} else {
				rc = tp_stress_worker(tctx, s->dir,
						      c <= nposix, getinfo,
						      deadline, fds[1]);
			}
			_exit(rc);
		}
		close(fds[1]);
		torture_assert_goto(tctx, children[c].pid != -1, ret, reap,
				    "fork");
	}
reap:
	ret &= tp_reap(tctx, children, nchildren, deadline);
	torture_assert_goto(tctx, ret, ret, done, "stress children");

	/* Whatever is left lists fine */
	status = tp_open_dir(s->ptree, tctx, s->dir, &dh);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done, "open dir");
	status = tp_list(s->ptree, tctx, dh, 0x10000, &ents, &num);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"POSIX listing after the stress");
	for (i = 0; i < num; i++) {
		const char *why = tp_check(tctx, ents[i].name, &ents[i].info);

		torture_assert_goto(tctx, why == NULL, ret, done, why);
	}
done:
	if (!smb2_util_handle_empty(dh)) {
		smb2_util_close(s->ptree, dh);
	}
	tp_teardown(s);
	return ret;
}

#define TP_RP_FILES	8	/* of each client */
#define TP_RP_LEN	8000	/* of the data, at most */
#define TP_RP_TAG	0x80000025
#define TP_RP_WAIT	30	/* seconds for the old smbd to close a file */

struct tp_rp_file {
	const char *name;
	bool hidden;
	DATA_BLOB data;		/* its reparse point, empty if it has none */
	DATA_BLOB sent;		/* what a request without a reply asked for */
	bool unsure;		/* data or sent */
};

/* A reparse point with random data: a device as NFS has it, or another tag */
static DATA_BLOB tp_rp_random(TALLOC_CTX *mem_ctx, bool nfs)
{
	size_t len = nfs ? 16 : 1 + random() % TP_RP_LEN;
	DATA_BLOB b = data_blob_talloc_zero(mem_ctx, 8 + len);
	size_t i;

	if (b.data == NULL) {
		return b;
	}
	SIVAL(b.data, 0, nfs ? IO_REPARSE_TAG_NFS : TP_RP_TAG);
	SSVAL(b.data, 4, len);
	for (i = 8; i < b.length; i++) {
		b.data[i] = random();
	}
	if (nfs) {
		SBVAL(b.data, 8, NFS_SPECFILE_CHR);
	}
	return b;
}

/* The reparse point that the handle gives, empty if there is none */
static NTSTATUS tp_rp_get(struct smb2_tree *tree,
			  TALLOC_CTX *mem_ctx,
			  struct smb2_handle h,
			  DATA_BLOB *data)
{
	NTSTATUS status = tp_fsctl(tree, mem_ctx, h, FSCTL_GET_REPARSE_POINT,
				   data_blob_null, data);

	if (NT_STATUS_EQUAL(status, NT_STATUS_NOT_A_REPARSE_POINT)) {
		*data = data_blob_null;
		return NT_STATUS_OK;
	}
	return status;
}

/*
 * The connection dropped before the reply to a request for f. Its smbd may
 * still work on that. It is done when f can be opened without sharing.
 */
static const char *tp_rp_settle(struct smb2_tree *tree,
				TALLOC_CTX *mem_ctx,
				const char *dir,
				struct tp_rp_file *f,
				unsigned long *applied)
{
	time_t end = time(NULL) + TP_RP_WAIT;
	struct smb2_create c = {
		.in.desired_access = SEC_FILE_READ_DATA,
		.in.share_access = NTCREATEX_SHARE_ACCESS_NONE,
		.in.create_disposition = NTCREATEX_DISP_OPEN,
		.in.create_options = NTCREATEX_OPTIONS_REPARSE_POINT,
		.in.impersonation_level = SMB2_IMPERSONATION_IMPERSONATION,
		.in.fname = talloc_asprintf(mem_ctx, "%s\\%s", dir, f->name),
	};
	DATA_BLOB got = data_blob_null;
	NTSTATUS status;

	do {
		status = smb2_create(tree, mem_ctx, &c);
	} while (NT_STATUS_EQUAL(status, NT_STATUS_SHARING_VIOLATION) &&
		 (time(NULL) < end));
	if (NT_STATUS_IS_OK(status)) {
		status = tp_rp_get(tree, mem_ctx, c.out.file.handle, &got);
		smb2_util_close(tree, c.out.file.handle);
	}
	if (!NT_STATUS_IS_OK(status)) {
		return talloc_asprintf(mem_ctx, "%s after a lost reply: %s",
				       f->name, nt_errstr(status));
	}
	if (data_blob_cmp(&got, &f->sent) == 0) {
		f->data = f->sent;
		*applied += 1;
	} else if (data_blob_cmp(&got, &f->data) != 0) {
		return talloc_asprintf(mem_ctx, "%s after a lost reply: "
				       "neither the old nor the new data",
				       f->name);
	}
	f->unsure = false;
	return NULL;
}

/* Rename f or change its attributes, which keep the reparse point */
static NTSTATUS tp_rp_other(struct smb2_tree *tree,
			    TALLOC_CTX *mem_ctx,
			    const char *dir,
			    struct tp_rp_file *f,
			    struct smb2_handle h)
{
	union smb_setfileinfo sf = {};
	const char *name = f->name;
	bool hidden = f->hidden;
	NTSTATUS status;

	if (random() % 2) {
		name = talloc_asprintf(talloc_parent(f->name), "%.*s.%ld",
				       (int)strcspn(f->name, "."), f->name,
				       random());
		sf.rename_information.level = RAW_SFILEINFO_RENAME_INFORMATION;
		sf.rename_information.in.file.handle = h;
		sf.rename_information.in.new_name =
			talloc_asprintf(mem_ctx, "%s/%s", dir, name);
	} else {
		hidden = !hidden;
		sf.basic_info.level = RAW_SFILEINFO_BASIC_INFORMATION;
		sf.basic_info.in.file.handle = h;
		sf.basic_info.in.attrib = hidden ? FILE_ATTRIBUTE_HIDDEN :
						   FILE_ATTRIBUTE_NORMAL;
	}
	status = smb2_setinfo_file(tree, &sf);
	if (NT_STATUS_IS_OK(status)) {
		f->name = name;
		f->hidden = hidden;
	}
	return status;
}

/* NULL if a listing and a handle give f the reparse point it has */
static const char *tp_rp_check(struct smb2_tree *tree,
			       TALLOC_CTX *mem_ctx,
			       const char *dir,
			       const struct tp_rp_file *f,
			       const struct tp_entry *e)
{
	uint32_t want = (f->data.length != 0) ? IVAL(f->data.data, 0) : 0;
	uint32_t attr = 0, tag = 0;
	struct smb2_handle h = {{0}};
	DATA_BLOB got = data_blob_null;
	NTSTATUS status;

	if (e == NULL) {
		return talloc_asprintf(mem_ctx, "%s is not listed", f->name);
	}
	if (((e->info.file_attributes & FILE_ATTRIBUTE_HIDDEN) != 0) !=
	    f->hidden) {
		return talloc_asprintf(mem_ctx, "%s is %shidden", f->name,
				       f->hidden ? "not " : "");
	}
	if ((e->info.cc.reparse_tag != want) ||
	    (((e->info.file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) !=
	     (want != 0))) {
		return talloc_asprintf(mem_ctx, "%s listed with attributes "
				       "0x%" PRIx32 " and tag 0x%" PRIx32
				       " instead of tag 0x%" PRIx32, f->name,
				       e->info.file_attributes,
				       e->info.cc.reparse_tag, want);
	}

	status = tp_open(tree, mem_ctx,
			 talloc_asprintf(mem_ctx, "%s/%s", dir, f->name),
			 SEC_FILE_READ_ATTRIBUTE, &h, NULL);
	if (NT_STATUS_IS_OK(status)) {
		status = tp_getinfo_tag(tree, mem_ctx, h, &attr, &tag);
		if (NT_STATUS_IS_OK(status)) {
			status = tp_rp_get(tree, mem_ctx, h, &got);
		}
		smb2_util_close(tree, h);
	}
	if (!NT_STATUS_IS_OK(status)) {
		return talloc_asprintf(mem_ctx, "%s: %s", f->name,
				       nt_errstr(status));
	}
	if ((tag != want) ||
	    (((attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0) != (want != 0))) {
		return talloc_asprintf(mem_ctx, "%s has attributes 0x%" PRIx32
				       " and tag 0x%" PRIx32 " instead of tag "
				       "0x%" PRIx32, f->name, attr, tag, want);
	}
	if (data_blob_cmp(&got, &f->data) != 0) {
		return talloc_asprintf(mem_ctx, "%s has other reparse data "
				       "(%zu bytes instead of %zu)", f->name,
				       got.length, f->data.length);
	}
	return NULL;
}

/*
 * Change reparse points, and other things of files that have one. End the
 * connection with a logoff, without closing the handles, or without the
 * reply to the last change. Then check all of them on a new connection, so
 * with a new smbd.
 */
static int tp_reparse_worker(struct torture_context *tctx,
			     const char *dir,
			     int id,
			     time_t deadline,
			     int fd)
{
	struct tp_rp_file files[TP_RP_FILES] = {};
	unsigned long conns = 0, changes = 0, drops = 0, lost = 0, applied = 0;
	unsigned long others = 0;
	struct smbcli_options options;
	size_t i;

	tctx->ev = tevent_context_init(tctx);
	if (tctx->ev == NULL) {
		tp_report(fd, "no event context\n");
		return 1;
	}
	lpcfg_smbcli_options(tctx->lp_ctx, &options);
	options.request_posix = true;

	while (true) {
		TALLOC_CTX *mem_ctx = talloc_new(tctx);
		bool last = (time(NULL) >= deadline);
		struct smb2_tree *tree = NULL;
		struct smb2_handle dh = {{0}};
		struct tp_entry *ents = NULL;
		const char *why = NULL;
		size_t num = 0, n;
		bool drop = (random() % 2) == 0;
		NTSTATUS status;

		if (!torture_smb2_connection_ext(tctx, 0, &options, &tree)) {
			tp_report(fd, "client %d could not connect\n", id);
			return 1;
		}
		for (i = 0; (conns == 0) && (i < TP_RP_FILES); i++) {
			struct smb2_handle h = {{0}};

			files[i].name = talloc_asprintf(tctx, "c%d_%zu", id, i);
			status = tp_create(tree, mem_ctx,
					   talloc_asprintf(mem_ctx, "%s/%s",
							   dir, files[i].name),
					   0644, SEC_FILE_WRITE_DATA,
					   NTCREATEX_DISP_CREATE, 0, &h, NULL);
			if (!NT_STATUS_IS_OK(status)) {
				tp_report(fd, "client %d: create: %s\n", id,
					  nt_errstr(status));
				return 1;
			}
			smb2_util_close(tree, h);
		}
		conns += 1;

		for (i = 0; (why == NULL) && (i < TP_RP_FILES); i++) {
			if (files[i].unsure) {
				why = tp_rp_settle(tree, mem_ctx, dir,
						   &files[i], &applied);
			}
		}
		status = tp_open_dir(tree, mem_ctx, dir, &dh);
		if (NT_STATUS_IS_OK(status)) {
			status = tp_list(tree, mem_ctx, dh, 0x10000, &ents,
					 &num);
			smb2_util_close(tree, dh);
		}
		if ((why == NULL) && !NT_STATUS_IS_OK(status)) {
			why = talloc_asprintf(mem_ctx, "listing: %s",
					      nt_errstr(status));
		}
		for (i = 0; (why == NULL) && (i < TP_RP_FILES); i++) {
			why = tp_rp_check(tree, mem_ctx, dir, &files[i],
					  tp_find(ents, num, files[i].name));
		}
		if (why != NULL) {
			tp_report(fd, "client %d, connection %lu: %s\n", id,
				  conns, why);
			return 1;
		}
		if (last) {
			break;
		}

		for (n = 1 + random() % TP_RP_FILES; n > 0; n--) {
			struct tp_rp_file *f = &files[random() % TP_RP_FILES];
			bool set = (f->data.length == 0) || (random() % 3 != 0);
			struct smb2_handle h = {{0}};
			DATA_BLOB new_data = data_blob_null;
			uint8_t del[8] = { 0 };
			DATA_BLOB in = data_blob_const(del, sizeof(del));
			uint32_t func = set ? FSCTL_SET_REPARSE_POINT :
					      FSCTL_DELETE_REPARSE_POINT;

			if (set) {
				new_data = tp_rp_random(tctx,
							(f - files) % 2 == 0);
				in = new_data;
			} else {
				SIVAL(del, 0, IVAL(f->data.data, 0));
			}
			status = tp_create(tree, mem_ctx,
					   talloc_asprintf(mem_ctx, "%s/%s",
							   dir, f->name),
					   0, SEC_FILE_WRITE_DATA |
					   SEC_FILE_WRITE_ATTRIBUTE |
					   SEC_STD_DELETE,
					   NTCREATEX_DISP_OPEN,
					   NTCREATEX_OPTIONS_REPARSE_POINT,
					   &h, NULL);
			if (NT_STATUS_IS_OK(status) && (random() % 3 == 0)) {
				status = tp_rp_other(tree, mem_ctx, dir, f, h);
				others += 1;
			}
			if (NT_STATUS_IS_OK(status) && (random() % 16 == 0)) {
				union smb_ioctl io = {
					.smb2.level = RAW_IOCTL_SMB2,
					.smb2.in.file.handle = h,
					.smb2.in.function = func,
					.smb2.in.flags =
						SMB2_IOCTL_FLAG_IS_FSCTL,
					.smb2.in.out = in,
				};

				(void)smb2_ioctl_send(tree, &io.smb2);
				for (i = random() % 3; i > 0; i--) {
					(void)tevent_loop_once(tctx->ev);
				}
				f->sent = new_data;
				f->unsure = true;
				drop = true;
				lost += 1;
				break;
			}
			if (NT_STATUS_IS_OK(status)) {
				status = tp_fsctl(tree, mem_ctx, h, func, in,
						  NULL);
			}
			if (!NT_STATUS_IS_OK(status)) {
				tp_report(fd, "client %d: %s reparse point of "
					  "%s: %s\n", id,
					  set ? "set" : "delete", f->name,
					  nt_errstr(status));
				return 1;
			}
			data_blob_free(&f->data);
			f->data = new_data;
			changes += 1;
			if (!drop || (random() % 2 == 0)) {
				smb2_util_close(tree, h);
			}
		}

		if (drop) {
			smbXcli_conn_disconnect(tree->session->transport->conn,
						NT_STATUS_LOCAL_DISCONNECT);
			drops += 1;
		} else {
			(void)smb2_tdis(tree);
			(void)smb2_logoff(tree->session);
		}
		TALLOC_FREE(tree);
		TALLOC_FREE(mem_ctx);
	}
	tp_report(fd, "client %d: %lu connections (%lu dropped), %lu changes, "
		  "%lu without a reply (%lu of them made), %lu renames and "
		  "attribute changes\n", id, conns, drops, changes + lost, lost,
		  applied, others);
	return 0;
}

/* Reparse points that clients set survive the end of the connection */
static bool test_tp_reparse_stress(struct torture_context *tctx,
				   struct smb2_tree *wtree)
{
	int secs = torture_setting_int(tctx, "posix_reparse_secs", 10);
	int num = torture_setting_int(tctx, "posix_reparse_clients", 4);
	int seed = torture_setting_int(tctx, "posix_stress_seed",
				       (int)time(NULL));
	struct tp_state *s = NULL;
	struct tp_child *children = NULL;
	time_t deadline;
	bool ret = true;
	int c;

	if (!tp_setup(tctx, wtree, "reparse_stress", &s)) {
		return false;
	}
	torture_comment(tctx, "%d seconds, %d clients, seed %d\n", secs, num,
			seed);
	children = talloc_zero_array(tctx, struct tp_child, num);
	torture_assert_goto(tctx, children != NULL, ret, done, "talloc");
	deadline = time(NULL) + secs;

	for (c = 0; c < num; c++) {
		int fds[2];

		torture_assert_goto(tctx, pipe(fds) == 0, ret, reap, "pipe");
		children[c].fd = fds[0];
		children[c].what = "client";
		children[c].pid = fork();
		if (children[c].pid == 0) {
			close(fds[0]);
			srandom(seed + c);
			_exit(tp_reparse_worker(tctx, s->dir, c, deadline,
						fds[1]));
		}
		close(fds[1]);
		torture_assert_goto(tctx, children[c].pid != -1, ret, reap,
				    "fork");
	}
reap:
	ret &= tp_reap(tctx, children, num, deadline);
	torture_assert_goto(tctx, ret, ret, done, "clients");
done:
	tp_teardown(s);
	return ret;
}

void torture_truenas_posix_suite(struct torture_suite *suite)
{
	struct torture_suite *posix = torture_suite_create(suite, "posix");

	torture_suite_add_1smb2_test(posix, "symlink_listing",
				     test_tp_symlink_listing);
	torture_suite_add_1smb2_test(posix, "symlink_getinfo",
				     test_tp_symlink_getinfo);
	torture_suite_add_1smb2_test(posix, "special_files",
				     test_tp_special_files);
	torture_suite_add_1smb2_test(posix, "other_levels",
				     test_tp_other_levels);
	torture_suite_add_1smb2_test(posix, "overflow", test_tp_overflow);
	torture_suite_add_1smb2_test(posix, "reparse_attr",
				     test_tp_reparse_attr);
	torture_suite_add_1smb2_test(posix, "reparse_keep",
				     test_tp_reparse_keep);
	torture_suite_add_1smb2_test(posix, "symlink_ops",
				     test_tp_symlink_ops);
	torture_suite_add_1smb2_test(posix, "symlink_escape",
				     test_tp_symlink_escape);
	torture_suite_add_1smb2_test(posix, "symlink_times_escape",
				     test_tp_symlink_times_escape);
	torture_suite_add_1smb2_test(posix, "fifo_open", test_tp_fifo_open);
	torture_suite_add_1smb2_test(posix, "fifo_race",
				     test_tp_fifo_race);
	torture_suite_add_1smb2_test(posix, "deleted_open",
				     test_tp_deleted_open);
	torture_suite_add_1smb2_test(posix, "delete_links",
				     test_tp_delete_links);
	torture_suite_add_1smb2_test(posix, "mkdir_vanish",
				     test_tp_mkdir_vanish);
	torture_suite_add_1smb2_test(posix, "mkdir_race",
				     test_tp_mkdir_race);
	torture_suite_add_1smb2_test(posix, "create_modes",
				     test_tp_create_modes);
	torture_suite_add_1smb2_test(posix, "reparse_stress",
				     test_tp_reparse_stress);
	torture_suite_add_1smb2_test(posix, "stress", test_tp_stress);

	torture_suite_add_suite(suite, posix);
}
