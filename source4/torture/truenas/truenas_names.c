/*
   Unix SMB/CIFS implementation.

   TrueNAS tests of the names that clients send to smbd.

   truenas.names.stream_rename_target
	A client renames an open of a file and an open of a directory to a
	stream name. smbd must refuse each rename with OBJECT_NAME_INVALID
	and stay up. The file and the directory must keep their names.

   truenas.names.posix_colon_rename_target
	A POSIX client renames a file to a name in the share root that starts
	with ':'. In a POSIX name ':' is a plain character. smbd must rename
	the file to that name and stay up. Run this test on a share with the
	SMB3 POSIX extensions.

   truenas.names.posix_alt_name
	A POSIX client asks for the 8.3 name of a file. A POSIX name has no
	8.3 name, so smbd must answer OBJECT_NAME_NOT_FOUND. A Windows open
	of the file on the same connection must get an 8.3 name. Run this
	test on a share with the SMB3 POSIX extensions.

   truenas.names.posix_short_name_create
	A Windows open gets the 8.3 name of a file. Then a POSIX open on the
	same connection creates a file with that name. smbd must create a
	new file with that exact name and keep the other file as it is. Run
	this test on a share with the SMB3 POSIX extensions.

   truenas.names.posix_short_name_search
	A POSIX client searches a directory for the 8.3 name of a file. smbd
	must not find the file by its 8.3 name. A POSIX listing must give no
	8.3 names, also with "mangled names = yes". Run this test on a share
	with the SMB3 POSIX extensions.

   truenas.names.nomangle_short_form_open
	On a share with "mangled names = no" a client opens a name of 8.3
	form that does not exist. Another file in the directory starts with
	the same 12 characters. smbd must answer OBJECT_NAME_NOT_FOUND and
	create the name as a new file. Run this test on a case insensitive
	dataset.

   truenas.names.short_name_no_search
	A client gets the 8.3 name of a file. A second connection, with its
	own smbd process, opens the file by that 8.3 name over SMB2. On a
	case insensitive dataset a failed SMB2 open is final. smbd must not
	search the directory for the name, because a search reads the whole
	directory for each open. The open must fail with
	OBJECT_NAME_NOT_FOUND. Run this test on a case insensitive dataset.

   truenas.names.smb1_short_name_delete
	An SMB1 client deletes a file by its 8.3 name. smbd must delete the
	file and stay up. Run this test on a case insensitive dataset, with
	SMB1 on.

   truenas.names.smb1_short_name_delete_case_sensitive
	An SMB1 client deletes a file by its 8.3 name on a share with "case
	sensitive = yes". smbd does not look up 8.3 names there. The delete
	must fail with OBJECT_NAME_NOT_FOUND, and smbd must stay up and keep
	the file. Run this test with SMB1 on.

   truenas.names.smb1_nomangle_short_form_open
	On a share with "mangled names = no" an SMB1 client opens a name of
	8.3 form that does not exist. Another file in the directory starts
	with the same 12 characters. smbd must answer OBJECT_NAME_NOT_FOUND.
	Run this test on a case insensitive dataset, with SMB1 on.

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
#include "system/filesys.h"
#include "libcli/libcli.h"
#include "libcli/smb2/smb2.h"
#include "libcli/smb2/smb2_calls.h"
#include "libcli/smb/smbXcli_base.h"
#include "libcli/smb/smb2_create_blob.h"
#include "libcli/smb/smb2_posix.h"
#include "param/param.h"
#include "torture/torture.h"
#include "torture/util.h"
#include "torture/smb2/proto.h"
#include "torture/truenas/proto.h"

#define TN_RENAME_DIR "tn_names_rename"
#define TN_SHORT_DIR "\\tn_names_short"
#define TN_SHORT_CS_DIR "\\tn_names_short_cs"
#define TN_NOMANGLE_DIR "tn_names_nomangle"
#define TN_NOSEARCH_DIR "tn_names_nosearch"
#define TN_NOMANGLE1_DIR "\\tn_names_nomangle1"
#define TN_POSIX_SRC "tn_names_posix_src"
#define TN_POSIX_DST ":tn_names_posix"
#define TN_P83_DIR "tn_names_posix83"
/* No extension, so the long name of its 8.3 name is exact on any dataset */
#define TN_P83_LONG "tn names long name"
#define TN_P83_DATA "12345"

static NTSTATUS tn_open(struct smb2_tree *tree,
			const char *name,
			bool dir,
			uint32_t disposition,
			struct smb2_handle *h)
{
	struct smb2_create c = {
		.in.desired_access = SEC_RIGHTS_FILE_ALL,
		.in.share_access = NTCREATEX_SHARE_ACCESS_MASK,
		.in.create_disposition = disposition,
		.in.create_options = dir ? NTCREATEX_OPTIONS_DIRECTORY :
					   NTCREATEX_OPTIONS_NON_DIRECTORY_FILE,
		.in.fname = name,
	};
	NTSTATUS status;

	status = smb2_create(tree, tree, &c);
	if (NT_STATUS_IS_OK(status)) {
		*h = c.out.file.handle;
	}
	return status;
}

/*
 * Renames the open of name to newname. smbd must refuse the rename with
 * OBJECT_NAME_INVALID, and name must stay. The second open of name also
 * shows that the connection is still up.
 */
static bool tn_rename_to_stream(struct torture_context *tctx,
				struct smb2_tree *tree,
				const char *name,
				bool dir,
				const char *newname,
				bool overwrite)
{
	union smb_setfileinfo sinfo = {
		.rename_information.level = RAW_SFILEINFO_RENAME_INFORMATION,
	};
	struct smb2_handle h = {{0}};
	struct smb2_handle h2 = {{0}};
	NTSTATUS status;

	status = tn_open(tree, name, dir, NTCREATEX_DISP_OPEN, &h);
	torture_assert_ntstatus_ok(tctx, status, name);

	sinfo.rename_information.in.file.handle = h;
	sinfo.rename_information.in.overwrite = overwrite;
	sinfo.rename_information.in.new_name = newname;
	status = smb2_setinfo_file(tree, &sinfo);
	smb2_util_close(tree, h);
	torture_assert_ntstatus_equal(tctx, status,
		NT_STATUS_OBJECT_NAME_INVALID,
		talloc_asprintf(tctx, "rename of %s to %s, overwrite %d",
				name, newname, overwrite));

	status = tn_open(tree, name, dir, NTCREATEX_DISP_OPEN, &h2);
	torture_assert_ntstatus_ok(tctx, status,
		talloc_asprintf(tctx, "open of %s after the rename to %s",
				name, newname));
	smb2_util_close(tree, h2);
	return true;
}

static bool test_truenas_names_stream_rename_target(
	struct torture_context *tctx,
	struct smb2_tree *tree)
{
	static const struct {
		const char *name;
		bool overwrite;
	} targets[] = {
		{ ":tn_stream", false },
		{ ":tn_stream:$DATA", true },
		{ "::$DATA", false },
	};
	const char *file = TN_RENAME_DIR "\\file.txt";
	const char *dir = TN_RENAME_DIR "\\dir";
	struct smb2_handle h = {{0}};
	NTSTATUS status;
	bool ret = true;
	size_t i;

	smb2_deltree(tree, TN_RENAME_DIR);
	status = torture_smb2_testdir(tree, TN_RENAME_DIR, &h);
	torture_assert_ntstatus_ok(tctx, status, "test directory");
	smb2_util_close(tree, h);

	status = tn_open(tree, file, false, NTCREATEX_DISP_CREATE, &h);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done, file);
	smb2_util_close(tree, h);
	status = tn_open(tree, dir, true, NTCREATEX_DISP_CREATE, &h);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done, dir);
	smb2_util_close(tree, h);

	for (i = 0; ret && (i < ARRAY_SIZE(targets)); i++) {
		ret = tn_rename_to_stream(tctx, tree, file, false,
					  targets[i].name,
					  targets[i].overwrite) &&
		      tn_rename_to_stream(tctx, tree, dir, true,
					  targets[i].name,
					  targets[i].overwrite);
	}
done:
	smb2_deltree(tree, TN_RENAME_DIR);
	return ret;
}

static bool tn_connect_posix(struct torture_context *tctx,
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

/*
 * An open with a POSIX create context. An open of an existing file asks
 * only for the access that the test needs, because a file whose ACL comes
 * from its mode does not give all rights.
 */
static NTSTATUS tn_posix_open(struct smb2_tree *tree,
			      const char *name,
			      uint32_t access,
			      uint32_t disposition,
			      uint32_t options,
			      struct smb2_handle *h)
{
	struct smb2_create_blobs *crb = NULL;
	struct smb2_create c = {
		.in.desired_access = access,
		.in.share_access = NTCREATEX_SHARE_ACCESS_MASK,
		.in.create_disposition = disposition,
		.in.create_options = options,
		.in.impersonation_level = SMB2_IMPERSONATION_IMPERSONATION,
		.in.fname = name,
	};
	NTSTATUS status;

	status = make_smb2_posix_create_ctx(tree, &crb, 0644);
	if (!NT_STATUS_IS_OK(status)) {
		return status;
	}
	c.in.blobs = *crb;
	status = smb2_create(tree, tree, &c);
	TALLOC_FREE(crb);
	if (NT_STATUS_IS_OK(status)) {
		*h = c.out.file.handle;
	}
	return status;
}

static void tn_posix_unlink(struct smb2_tree *tree, const char *name)
{
	struct smb2_handle h = {{0}};
	NTSTATUS status;

	status = tn_posix_open(tree, name, SEC_STD_DELETE, NTCREATEX_DISP_OPEN,
			       NTCREATEX_OPTIONS_DELETE_ON_CLOSE, &h);
	if (NT_STATUS_IS_OK(status)) {
		smb2_util_close(tree, h);
	}
}

static NTSTATUS tn_rename(struct smb2_tree *tree,
			  struct smb2_handle h,
			  const char *newname,
			  bool overwrite)
{
	union smb_setfileinfo sinfo = {
		.rename_information.level = RAW_SFILEINFO_RENAME_INFORMATION,
	};

	sinfo.rename_information.in.file.handle = h;
	sinfo.rename_information.in.overwrite = overwrite;
	sinfo.rename_information.in.new_name = newname;
	return smb2_setinfo_file(tree, &sinfo);
}

static bool test_truenas_names_posix_colon_rename_target(
	struct torture_context *tctx)
{
	struct smb2_tree *tree = NULL;
	struct smb2_handle h = {{0}};
	NTSTATUS status;
	bool ret = true;

	torture_assert(tctx, tn_connect_posix(tctx, &tree),
		       "POSIX connection");
	tn_posix_unlink(tree, TN_POSIX_DST);
	tn_posix_unlink(tree, TN_POSIX_SRC);

	status = tn_posix_open(tree, TN_POSIX_SRC, SEC_RIGHTS_FILE_ALL,
			       NTCREATEX_DISP_CREATE, 0, &h);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"create of " TN_POSIX_SRC);
	status = tn_rename(tree, h, TN_POSIX_DST, false);
	smb2_util_close(tree, h);
	ZERO_STRUCT(h);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"rename to " TN_POSIX_DST);

	status = tn_posix_open(tree, TN_POSIX_SRC, SEC_RIGHTS_FILE_ALL,
			       NTCREATEX_DISP_CREATE, 0, &h);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"second create of " TN_POSIX_SRC);
	status = tn_rename(tree, h, TN_POSIX_DST, false);
	torture_assert_ntstatus_equal_goto(tctx, status,
		NT_STATUS_OBJECT_NAME_COLLISION, ret, done,
		"rename to the existing " TN_POSIX_DST);
	status = tn_rename(tree, h, TN_POSIX_DST, true);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"rename over " TN_POSIX_DST);
	smb2_util_close(tree, h);
	ZERO_STRUCT(h);

	status = tn_posix_open(tree, TN_POSIX_DST, SEC_FILE_READ_ATTRIBUTE,
			       NTCREATEX_DISP_OPEN, 0, &h);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"open of " TN_POSIX_DST);
	smb2_util_close(tree, h);
	ZERO_STRUCT(h);
	status = tn_posix_open(tree, TN_POSIX_SRC, SEC_FILE_READ_ATTRIBUTE,
			       NTCREATEX_DISP_OPEN, 0, &h);
	torture_assert_ntstatus_equal_goto(tctx, status,
		NT_STATUS_OBJECT_NAME_NOT_FOUND, ret, done,
		"open of " TN_POSIX_SRC " after the renames");
done:
	if (!smb2_util_handle_empty(h)) {
		smb2_util_close(tree, h);
	}
	tn_posix_unlink(tree, TN_POSIX_DST);
	tn_posix_unlink(tree, TN_POSIX_SRC);
	TALLOC_FREE(tree);
	return ret;
}

/*
 * Create TN_P83_DIR with the file TN_P83_LONG through Windows opens, and
 * get the 8.3 name of the file. smbd keeps each 8.3 name that it gives
 * out for the whole process.
 */
static bool tn_posix83_setup(struct torture_context *tctx,
			     struct smb2_tree *tree,
			     const char **alt)
{
	union smb_fileinfo finfo = {
		.alt_name_info.level = RAW_FILEINFO_SMB2_ALT_NAME_INFORMATION,
	};
	struct smb2_handle h = {{0}};
	NTSTATUS status;
	bool ret = true;

	smb2_deltree(tree, TN_P83_DIR);
	status = torture_smb2_testdir(tree, TN_P83_DIR, &h);
	torture_assert_ntstatus_ok(tctx, status, "test directory");
	smb2_util_close(tree, h);

	status = tn_open(tree, TN_P83_DIR "\\" TN_P83_LONG, false,
			 NTCREATEX_DISP_CREATE, &h);
	torture_assert_ntstatus_ok(tctx, status, "create of " TN_P83_LONG);
	status = smb2_util_write(tree, h, TN_P83_DATA, 0,
				 strlen(TN_P83_DATA));
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"write to " TN_P83_LONG);
	finfo.alt_name_info.in.file.handle = h;
	status = smb2_getinfo_file(tree, tctx, &finfo);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"query of the 8.3 name");
	*alt = finfo.alt_name_info.out.fname.s;
	torture_assert_goto(tctx,
			    (*alt != NULL) && (strchr(*alt, '~') != NULL),
			    ret, done, "the share must give 8.3 names");
done:
	smb2_util_close(tree, h);
	return ret;
}

static bool test_truenas_names_posix_alt_name(struct torture_context *tctx)
{
	union smb_fileinfo finfo = {
		.alt_name_info.level = RAW_FILEINFO_SMB2_ALT_NAME_INFORMATION,
	};
	struct smb2_tree *tree = NULL;
	struct smb2_handle h = {{0}};
	const char *alt = NULL;
	NTSTATUS status;
	bool ret = true;

	torture_assert(tctx, tn_connect_posix(tctx, &tree),
		       "POSIX connection");
	if (!tn_posix83_setup(tctx, tree, &alt)) {
		ret = false;
		goto done;
	}

	status = tn_posix_open(tree, TN_P83_DIR "/" TN_P83_LONG,
			       SEC_FILE_READ_ATTRIBUTE, NTCREATEX_DISP_OPEN, 0,
			       &h);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"POSIX open of " TN_P83_LONG);
	finfo.alt_name_info.in.file.handle = h;
	status = smb2_getinfo_file(tree, tctx, &finfo);
	torture_assert_ntstatus_equal_goto(tctx, status,
		NT_STATUS_OBJECT_NAME_NOT_FOUND, ret, done,
		"query of the 8.3 name of a POSIX open");
done:
	if (!smb2_util_handle_empty(h)) {
		smb2_util_close(tree, h);
	}
	smb2_deltree(tree, TN_P83_DIR);
	TALLOC_FREE(tree);
	return ret;
}

static bool test_truenas_names_posix_short_name_create(
	struct torture_context *tctx)
{
	union smb_fileinfo finfo = {
		.standard_info.level = RAW_FILEINFO_STANDARD_INFORMATION,
	};
	struct smb2_tree *tree = NULL;
	struct smb2_handle h = {{0}};
	const char *alt = NULL;
	char *sname = NULL;
	NTSTATUS status;
	bool ret = true;

	torture_assert(tctx, tn_connect_posix(tctx, &tree),
		       "POSIX connection");
	if (!tn_posix83_setup(tctx, tree, &alt)) {
		ret = false;
		goto done;
	}
	sname = talloc_asprintf(tctx, "%s/%s", TN_P83_DIR, alt);
	torture_assert_goto(tctx, sname != NULL, ret, done, "talloc");

	status = tn_posix_open(tree, sname, SEC_RIGHTS_FILE_ALL,
			       NTCREATEX_DISP_OVERWRITE_IF, 0, &h);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
		talloc_asprintf(tctx, "POSIX create of %s", sname));
	smb2_util_close(tree, h);
	ZERO_STRUCT(h);

	status = tn_posix_open(tree, TN_P83_DIR "/" TN_P83_LONG,
			       SEC_FILE_READ_ATTRIBUTE, NTCREATEX_DISP_OPEN, 0,
			       &h);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"POSIX open of " TN_P83_LONG);
	finfo.standard_info.in.file.handle = h;
	status = smb2_getinfo_file(tree, tctx, &finfo);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"size query of " TN_P83_LONG);
	torture_assert_u64_equal_goto(tctx, finfo.standard_info.out.size,
				      strlen(TN_P83_DATA), ret, done,
		"size of " TN_P83_LONG " after the POSIX create");
	smb2_util_close(tree, h);
	ZERO_STRUCT(h);

	status = tn_posix_open(tree, sname, SEC_FILE_READ_ATTRIBUTE,
			       NTCREATEX_DISP_OPEN, 0, &h);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
		talloc_asprintf(tctx, "POSIX open of %s", sname));
done:
	if (!smb2_util_handle_empty(h)) {
		smb2_util_close(tree, h);
	}
	smb2_deltree(tree, TN_P83_DIR);
	TALLOC_FREE(tree);
	return ret;
}

static bool test_truenas_names_posix_short_name_search(
	struct torture_context *tctx)
{
	struct smb2_find f = {
		.in.max_response_size = 0x10000,
		.in.level = SMB2_FIND_ID_BOTH_DIRECTORY_INFO,
	};
	union smb_search_data *d = NULL;
	struct smb2_tree *tree = NULL;
	struct smb2_handle dh = {{0}};
	const char *alt = NULL;
	unsigned int count = 0;
	unsigned int i;
	bool listed = false;
	NTSTATUS status;
	bool ret = true;

	torture_assert(tctx, tn_connect_posix(tctx, &tree),
		       "POSIX connection");
	if (!tn_posix83_setup(tctx, tree, &alt)) {
		ret = false;
		goto done;
	}

	/* Only "mangled names = yes" fills the 8.3 names of a listing */
	status = tn_posix_open(tree, TN_P83_DIR, SEC_DIR_LIST,
			       NTCREATEX_DISP_OPEN, NTCREATEX_OPTIONS_DIRECTORY,
			       &dh);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"POSIX open of " TN_P83_DIR);
	f.in.file.handle = dh;
	f.in.pattern = "*";
	status = smb2_find_level(tree, tctx, &f, &count, &d);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"POSIX listing of " TN_P83_DIR);
	for (i = 0; i < count; i++) {
		const char *name = d[i].id_both_directory_info.name.s;
		const char *sname = d[i].id_both_directory_info.short_name.s;

		if ((name != NULL) && (strcmp(name, TN_P83_LONG) == 0)) {
			listed = true;
		}
		torture_assert_goto(tctx,
				    (sname == NULL) || (sname[0] == '\0'),
				    ret, done,
				    talloc_asprintf(tctx, "8.3 name %s of %s "
						    "in a POSIX listing",
						    sname, name));
	}
	torture_assert_goto(tctx, listed, ret, done,
			    "the POSIX listing has no " TN_P83_LONG);
	smb2_util_close(tree, dh);
	ZERO_STRUCT(dh);

	/* A new handle, because a search keeps its first pattern */
	status = tn_posix_open(tree, TN_P83_DIR, SEC_DIR_LIST,
			       NTCREATEX_DISP_OPEN, NTCREATEX_OPTIONS_DIRECTORY,
			       &dh);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"second POSIX open of " TN_P83_DIR);
	f.in.file.handle = dh;
	f.in.pattern = alt;
	status = smb2_find_level(tree, tctx, &f, &count, &d);
	torture_assert_ntstatus_equal_goto(tctx, status,
		NT_STATUS_NO_SUCH_FILE, ret, done,
		talloc_asprintf(tctx, "POSIX search for %s", alt));
done:
	if (!smb2_util_handle_empty(dh)) {
		smb2_util_close(tree, dh);
	}
	smb2_deltree(tree, TN_P83_DIR);
	TALLOC_FREE(tree);
	return ret;
}

static bool test_truenas_names_nomangle_short_form_open(
	struct torture_context *tctx,
	struct smb2_tree *tree)
{
	const char *other = TN_NOMANGLE_DIR "\\IMG001~1.JPG.xmp";
	const char *name = TN_NOMANGLE_DIR "\\IMG001~1.JPG";
	union smb_fileinfo finfo = {
		.alt_name_info.level = RAW_FILEINFO_SMB2_ALT_NAME_INFORMATION,
	};
	struct smb2_handle h = {{0}};
	NTSTATUS status;
	bool ret = true;

	smb2_deltree(tree, TN_NOMANGLE_DIR);
	status = torture_smb2_testdir(tree, TN_NOMANGLE_DIR, &h);
	torture_assert_ntstatus_ok(tctx, status, "test directory");
	smb2_util_close(tree, h);

	status = tn_open(tree, other, false, NTCREATEX_DISP_CREATE, &h);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done, other);
	finfo.alt_name_info.in.file.handle = h;
	status = smb2_getinfo_file(tree, tctx, &finfo);
	smb2_util_close(tree, h);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"query of the 8.3 name");
	/* Without 8.3 names smbd gives the first 12 characters */
	torture_assert_str_equal_goto(tctx, finfo.alt_name_info.out.fname.s,
				      "IMG001~1.JPG", ret, done,
				      "the share must have mangled names = no");

	status = tn_open(tree, name, false, NTCREATEX_DISP_OPEN, &h);
	if (NT_STATUS_IS_OK(status)) {
		smb2_util_close(tree, h);
	}
	torture_assert_ntstatus_equal_goto(tctx, status,
		NT_STATUS_OBJECT_NAME_NOT_FOUND, ret, done,
		"open of the missing name");

	status = tn_open(tree, name, false, NTCREATEX_DISP_CREATE, &h);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"create of the missing name");
	smb2_util_close(tree, h);
done:
	smb2_deltree(tree, TN_NOMANGLE_DIR);
	return ret;
}

/*
 * The smbd process of the second connection did not give out the 8.3
 * name, so only a search of the directory can find the file.
 */
static bool test_truenas_names_short_name_no_search(
	struct torture_context *tctx,
	struct smb2_tree *tree)
{
	const char *fname = TN_NOSEARCH_DIR "\\a long file name.txt";
	union smb_fileinfo finfo = {
		.alt_name_info.level = RAW_FILEINFO_SMB2_ALT_NAME_INFORMATION,
	};
	struct smb2_tree *tree2 = NULL;
	struct smb2_handle h = {{0}};
	const char *alt = NULL;
	char *sname = NULL;
	NTSTATUS status;
	bool ret = true;

	smb2_deltree(tree, TN_NOSEARCH_DIR);
	status = torture_smb2_testdir(tree, TN_NOSEARCH_DIR, &h);
	torture_assert_ntstatus_ok(tctx, status, "test directory");
	smb2_util_close(tree, h);

	status = tn_open(tree, fname, false, NTCREATEX_DISP_CREATE, &h);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done, fname);
	finfo.alt_name_info.in.file.handle = h;
	status = smb2_getinfo_file(tree, tctx, &finfo);
	smb2_util_close(tree, h);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"query of the 8.3 name");
	alt = finfo.alt_name_info.out.fname.s;
	torture_assert_goto(tctx, (alt != NULL) && (strchr(alt, '~') != NULL),
			    ret, done, "the share must give 8.3 names");
	sname = talloc_asprintf(tctx, "%s\\%s", TN_NOSEARCH_DIR, alt);
	torture_assert_goto(tctx, sname != NULL, ret, done, "talloc");

	torture_assert_goto(tctx, torture_smb2_connection(tctx, &tree2),
			    ret, done, "second connection");
	status = tn_open(tree2, sname, false, NTCREATEX_DISP_OPEN, &h);
	if (NT_STATUS_IS_OK(status)) {
		smb2_util_close(tree2, h);
	}
	torture_assert_ntstatus_equal_goto(tctx, status,
		NT_STATUS_OBJECT_NAME_NOT_FOUND, ret, done,
		talloc_asprintf(tctx, "open of %s on the second connection",
				sname));
done:
	TALLOC_FREE(tree2);
	smb2_deltree(tree, TN_NOSEARCH_DIR);
	return ret;
}

static bool test_truenas_names_smb1_short_name_delete(
	struct torture_context *tctx,
	struct smbcli_state *cli)
{
	const char *fname = TN_SHORT_DIR "\\a long file name.txt";
	const char *alt = NULL;
	char *sname = NULL;
	NTSTATUS status;
	bool ret = true;
	int fnum;

	torture_assert(tctx, torture_setup_dir(cli, TN_SHORT_DIR),
		       "test directory");

	fnum = smbcli_open(cli->tree, fname, O_RDWR|O_CREAT|O_EXCL,
			   DENY_NONE);
	torture_assert_goto(tctx, fnum != -1, ret, done,
			    smbcli_errstr(cli->tree));
	smbcli_close(cli->tree, fnum);

	status = smbcli_qpathinfo_alt_name(cli->tree, fname, &alt);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"query of the 8.3 name");
	torture_assert_goto(tctx, strchr(alt, '~') != NULL, ret, done,
			    talloc_asprintf(tctx, "8.3 name %s is not mangled",
					    alt));
	sname = talloc_asprintf(tctx, "%s\\%s", TN_SHORT_DIR, alt);
	torture_assert_goto(tctx, sname != NULL, ret, done, "talloc");

	status = smbcli_unlink(cli->tree, sname);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
		talloc_asprintf(tctx, "delete by the 8.3 name %s", sname));

	status = smbcli_getatr(cli->tree, fname, NULL, NULL, NULL);
	torture_assert_ntstatus_equal_goto(tctx, status,
					   NT_STATUS_OBJECT_NAME_NOT_FOUND,
					   ret, done,
					   "the file is still there");
done:
	smbcli_deltree(cli->tree, TN_SHORT_DIR);
	return ret;
}

/*
 * The 8.3 name of a name without a dot has no extension, so smbd turns it
 * back into the exact long name. smbd then reaches the delete without an
 * open of the file on any filesystem.
 */
static bool test_truenas_names_smb1_short_name_delete_case_sensitive(
	struct torture_context *tctx,
	struct smbcli_state *cli)
{
	const char *fname = TN_SHORT_CS_DIR "\\a long file name";
	const char *alt = NULL;
	char *sname = NULL;
	NTSTATUS status;
	bool ret = true;
	int fnum;

	torture_assert(tctx, torture_setup_dir(cli, TN_SHORT_CS_DIR),
		       "test directory");

	fnum = smbcli_open(cli->tree, fname, O_RDWR|O_CREAT|O_EXCL,
			   DENY_NONE);
	torture_assert_goto(tctx, fnum != -1, ret, done,
			    smbcli_errstr(cli->tree));
	smbcli_close(cli->tree, fnum);

	status = smbcli_qpathinfo_alt_name(cli->tree, fname, &alt);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"query of the 8.3 name");
	torture_assert_goto(tctx, strchr(alt, '~') != NULL, ret, done,
			    talloc_asprintf(tctx, "8.3 name %s is not mangled",
					    alt));
	sname = talloc_asprintf(tctx, "%s\\%s", TN_SHORT_CS_DIR, alt);
	torture_assert_goto(tctx, sname != NULL, ret, done, "talloc");

	status = smbcli_unlink(cli->tree, sname);
	torture_assert_ntstatus_equal_goto(tctx, status,
		NT_STATUS_OBJECT_NAME_NOT_FOUND, ret, done,
		talloc_asprintf(tctx, "delete by the 8.3 name %s", sname));

	status = smbcli_getatr(cli->tree, fname, NULL, NULL, NULL);
	torture_assert_ntstatus_ok_goto(tctx, status, ret, done,
					"the delete removed the file");
done:
	free(discard_const_p(char, alt));
	smbcli_deltree(cli->tree, TN_SHORT_CS_DIR);
	return ret;
}

static bool test_truenas_names_smb1_nomangle_short_form_open(
	struct torture_context *tctx,
	struct smbcli_state *cli)
{
	const char *other = TN_NOMANGLE1_DIR "\\IMG001~1.JPG.xmp";
	const char *name = TN_NOMANGLE1_DIR "\\IMG001~1.JPG";
	NTSTATUS status;
	bool ret = true;
	int fnum;

	torture_assert(tctx, torture_setup_dir(cli, TN_NOMANGLE1_DIR),
		       "test directory");

	fnum = smbcli_open(cli->tree, other, O_RDWR|O_CREAT|O_EXCL,
			   DENY_NONE);
	torture_assert_goto(tctx, fnum != -1, ret, done,
			    smbcli_errstr(cli->tree));
	smbcli_close(cli->tree, fnum);

	fnum = smbcli_open(cli->tree, name, O_RDWR, DENY_NONE);
	status = smbcli_nt_error(cli->tree);
	if (fnum != -1) {
		smbcli_close(cli->tree, fnum);
		status = NT_STATUS_OK;
	}
	torture_assert_ntstatus_equal_goto(tctx, status,
		NT_STATUS_OBJECT_NAME_NOT_FOUND, ret, done,
		"open of the missing name");
done:
	smbcli_deltree(cli->tree, TN_NOMANGLE1_DIR);
	return ret;
}

void torture_truenas_names_suite(struct torture_suite *suite)
{
	struct torture_suite *sub = torture_suite_create(suite, "names");

	torture_suite_add_1smb2_test(sub, "stream_rename_target",
				     test_truenas_names_stream_rename_target);
	torture_suite_add_simple_test(
		sub, "posix_colon_rename_target",
		test_truenas_names_posix_colon_rename_target);
	torture_suite_add_simple_test(sub, "posix_alt_name",
				      test_truenas_names_posix_alt_name);
	torture_suite_add_simple_test(
		sub, "posix_short_name_create",
		test_truenas_names_posix_short_name_create);
	torture_suite_add_simple_test(
		sub, "posix_short_name_search",
		test_truenas_names_posix_short_name_search);
	torture_suite_add_1smb2_test(
		sub, "nomangle_short_form_open",
		test_truenas_names_nomangle_short_form_open);
	torture_suite_add_1smb2_test(
		sub, "short_name_no_search",
		test_truenas_names_short_name_no_search);
	torture_suite_add_1smb_test(sub, "smb1_short_name_delete",
				    test_truenas_names_smb1_short_name_delete);
	torture_suite_add_1smb_test(
		sub, "smb1_short_name_delete_case_sensitive",
		test_truenas_names_smb1_short_name_delete_case_sensitive);
	torture_suite_add_1smb_test(
		sub, "smb1_nomangle_short_form_open",
		test_truenas_names_smb1_nomangle_short_form_open);
	sub->description = talloc_strdup(sub,
		"names that clients send to smbd");
	torture_suite_add_suite(suite, sub);
}
