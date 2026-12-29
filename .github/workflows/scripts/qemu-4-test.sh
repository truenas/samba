#!/usr/bin/env bash

######################################################################
# Smoke-test the freshly-built TrueNAS Samba against a real ZFS dataset,
# running on the TrueNAS kernel the VM was rebooted into:
#   * confirm the TrueNAS kernel is what booted
#   * load the ZFS kmod
#   * run the local.truenas_mount / local.smb_libzfs torture suites against
#     dedicated datasets (statmount wrapping, listmount batch boundary,
#     casesensitivity via mnt_opts, mountpoint=legacy, spaces in dataset
#     names, snapshot-automount resolution) entirely outside smbd
#   * create a (case-insensitive) ZFS dataset
#   * serve it with `vfs objects = truenas_streams_xattr zfs_core`
#   * exercise basic I/O, a case-only rename (zfs_core_renameat) and an
#     alternate data stream (truenas_streams_xattr) over SMB
#   * run the `truenas` smbtorture suite (rename, streams cap/offset,
#     shadow_copy browse/readonly/listdir) against the share
#   * names that clients send (truenas.names): a rename to a stream name,
#     a POSIX rename to a name that starts with ':', 8.3 names for POSIX
#     clients, a name of 8.3 form on a share without 8.3 names, an SMB2
#     open by an 8.3 name of another smbd process, and SMB1 deletes and
#     opens by 8.3 name while a reload turns SMB1 on
#   * verify per-user ZFS dataset auto-creation (zfs_core:zfs_auto_create),
#     including on-disk ownership
#   * verify that zfs_core creates no dataset and refuses the connection
#     while the dataset of the share, its pool, or the dataset of the user
#     is not mounted (zfs_core:share_dataset)
#   * verify per-user auto-creation with vfs_fruit + ixnas in the stack
#     inherits the parent dataset's NFSv4 ACL into the new dataset -- the
#     regression where zfs_inherit_acls' connect-time stat routed through
#     fruit's cwd_fsp-relative stat and failed EBADF -> ACCESS_DENIED
#   * snapshot browsing via shadow_copy_zfs and Time Machine auto-snapshot
#     via tmprotect
#   * ACL<->Security-Descriptor mapping via ixnas on an NFSv4-ACL dataset
#   * the smbd metadata cache filling, idling out and refilling
#     (truenas.mdcache)
#   * the MS-FSA tests ported from the Microsoft File Server suite
#     (truenas.msfsa), signed and encrypted, on a share with the
#     settings that middleware writes for the default purpose
#   * a curated set of upstream smb2.* protocol regression suites against a
#     case-sensitive vanilla share
#   * block cloning, also between two shares of one dataset
#   * the vfs_io_uring read/write path, which is linked against the pinned
#     upstream liburing (debian/build-liburing.sh) rather than Debian's
#   * SMB auditing (truenas_audit): the truenas.audit suite, the syslog
#     backend, upstream smb2.* suites with and without truenas_audit, and
#     the well-formedness of every record in the audit log
#   * the ctdb Python bindings (ctdb/pyclient) against a two-node ctdb
#     cluster run inside the VM
######################################################################

set -eu

echo "Running Samba smoke test..."

source /tmp/vm-info.sh

ssh debian@$VM_IP 'sudo bash -s' <<'REMOTE_SCRIPT'
set -eu

echo "=========================================="
echo "Confirm the VM booted the TrueNAS kernel"
echo "=========================================="
# The prebuilt OpenZFS kmod only loads under the kernel it was built against,
# and Samba was compiled against that kernel's UAPI headers. If the reboot in
# qemu-3.5-restart.sh landed on anything else, say so here rather than let it
# surface as a confusing modprobe failure.
KREL="$(uname -r)"
echo "Running kernel: $KREL"
case "$KREL" in
  *truenas*) echo "TrueNAS kernel confirmed" ;;
  *) echo "ERROR: expected a TrueNAS kernel, booted $KREL"; exit 1 ;;
esac

echo "=========================================="
echo "Load ZFS kernel module"
echo "=========================================="
modprobe zfs || { echo "ERROR: modprobe zfs failed"; dmesg | tail -30; exit 1; }
lsmod | grep -q zfs || { echo "ERROR: zfs not in lsmod"; exit 1; }
echo "ZFS module loaded:"; lsmod | grep zfs

echo "=========================================="
echo "Verify TrueNAS VFS modules are installed"
echo "=========================================="
VFS_DIR="$(dirname "$(find /usr/lib -path '*/samba/vfs/zfs_core.so' -print -quit)")"
echo "VFS dir: $VFS_DIR"
for m in zfs_core truenas_streams_xattr truenas_recycle io_uring; do
  test -e "$VFS_DIR/$m.so" && echo "  ok $m.so" || { echo "  MISSING $m.so"; exit 1; }
done
# io_uring.so is linked against the pinned upstream liburing, statically
# (debian/build-liburing.sh), so it must not have picked up a DT_NEEDED on
# Debian's older liburing.so.2 -- that would mean the module is running
# against 2.9 regardless of what it was compiled against.
if ldd "$VFS_DIR/io_uring.so" | grep -i liburing; then
  echo "ERROR: io_uring.so links a shared liburing (expected static)"; exit 1
fi
echo "  ok io_uring.so has no external liburing dependency"
SMBD="$(command -v smbd || echo /usr/sbin/smbd)"
echo "smbd: $SMBD"; "$SMBD" -b | grep -i 'WITH_LIBZFS\|HAVE_LIBZFS' || echo "(libzfs build flag not shown)"

echo "=========================================="
echo "Create a case-insensitive ZFS dataset"
echo "=========================================="
truncate -s 8G /var/tmp/zpool.img
zpool create -f tank /var/tmp/zpool.img
# casesensitivity is a create-time property; insensitive is the TrueNAS SMB default
zfs create -o casesensitivity=insensitive -o atime=off tank/share
SHARE=/tank/share
chmod 0777 "$SHARE"
# Separate dataset for the tmprotect (Time Machine) snapshot test.
zfs create -o atime=off tank/tm
chmod 0777 /tank/tm
# NFSv4-ACL dataset for the ixnas ACL<->Security-Descriptor mapping tests. The
# system.nfs4_acl_xdr xattr ixnas reads/writes is provided by the TrueNAS ZFS
# module (built here), so the mapping is testable. aclmode=passthrough lets the
# client install arbitrary ACLs; aclinherit=passthrough matches the TrueNAS SMB
# default so inherited ACEs keep WRITE_ACL/WRITE_OWNER and no mode-derived
# owner@/group@ is synthesised -- a child of an everyone@:full dir inherits the
# full set (as production does), not the restricted-default stripped form.
zfs create -o acltype=nfsv4 -o aclmode=passthrough -o aclinherit=passthrough \
           -o casesensitivity=insensitive -o atime=off tank/acl
chmod 0777 /tank/acl
# NFSv4-ACL dataset for the per-user auto-creation + ACL-inheritance test
# ([zhome]). Same NFSv4/passthrough setup as tank/acl so an inheritable ACL
# seeded here propagates into the dataset zfs_core auto-creates on connect.
zfs create -o acltype=nfsv4 -o aclmode=passthrough -o aclinherit=passthrough \
           -o casesensitivity=insensitive -o atime=off tank/home
chmod 0777 /tank/home
# A pool of its own for the shares [zguard*], mounted on a directory of the
# dataset tank/guardmnt -- as a TrueNAS pool is mounted on a directory of
# /mnt, which is a dataset of the boot pool. While the pool guard is not
# mounted, the share paths lead into tank/guardmnt.
zfs create -o atime=off tank/guardmnt
truncate -s 1G /var/tmp/zpool-guard.img
zpool create -f -m /tank/guardmnt/guard guard /var/tmp/zpool-guard.img
zfs create -o atime=off guard/tm
zfs create -o atime=off guard/plain
chmod 0777 /tank/guardmnt/guard/tm /tank/guardmnt/guard/plain
# Case-SENSITIVE plain dataset for upstream smb2.* protocol regression, so the
# generic suites aren't tripped by ZFS case-insensitivity.
zfs create -o casesensitivity=sensitive -o atime=off tank/vanilla
chmod 0777 /tank/vanilla
# Dedicated dataset for the vfs_io_uring read/write path, kept apart from
# tank/vanilla so the smb2.* suites and the io_uring round-trip cannot see
# each other's files.
zfs create -o atime=off tank/uring
chmod 0777 /tank/uring
# truenas_streams_xattr with xattr_compat = yes ([ztest_compat]).
zfs create -o casesensitivity=insensitive -o atime=off tank/compat
chmod 0777 /tank/compat
# vfs_fruit over truenas_streams_xattr, as middleware configures AAPL shares,
# for the truenas.fruit tests.
zfs create -o casesensitivity=insensitive -o atime=off tank/fruit
chmod 0777 /tank/fruit
# Two shares in one dataset for the block cloning tests.
zfs create -o casesensitivity=insensitive -o atime=off tank/clone
mkdir /tank/clone/a /tank/clone/b
chmod 0777 /tank/clone/a /tank/clone/b
# Per-user recycle bin (vfs_truenas_recycle) validation datasets, one per ACL
# flavour. The NFSv4 one is aclmode=restricted on purpose: that is the case
# where a chmod of an inherited ACL fails EPERM, so recycle must set the bin
# descriptor via an ACL set. aclinherit=passthrough matches the SMB default.
zfs create -o acltype=posix -o casesensitivity=insensitive -o atime=off tank/recp
chmod 0777 /tank/recp
zfs create -o acltype=nfsv4 -o aclmode=restricted -o aclinherit=passthrough \
           -o casesensitivity=insensitive -o atime=off tank/recn
chmod 0777 /tank/recn
# Nested child dataset mounted inside the [zrecn] share: proves a delete on a
# child dataset recycles into that dataset's own bin (same mount, no EXDEV purge).
zfs create -o acltype=nfsv4 -o aclmode=restricted -o aclinherit=passthrough \
           -o casesensitivity=insensitive -o atime=off tank/recn/child
chmod 0777 /tank/recn/child
# POSIX dataset for the AD-layout recycle test (recycle:repository=.recycle/%D/%U),
# exercising the two-level shared parent chain (.recycle and .recycle/<domain>).
zfs create -o acltype=posix -o casesensitivity=insensitive -o atime=off tank/recad
chmod 0777 /tank/recad
# A case-sensitive dataset for [smb3_posix_share] and [tmp].
zfs create -o acltype=nfsv4 -o aclmode=passthrough -o aclinherit=passthrough \
           -o casesensitivity=sensitive -o atime=off tank/unix
chmod 0777 /tank/unix
# SMB auditing datasets: audited shares and the unaudited reference share.
for ds in audit auditref; do
  zfs create -o acltype=nfsv4 -o aclmode=passthrough -o aclinherit=passthrough \
             -o casesensitivity=insensitive -o atime=off "tank/$ds"
  chmod 0777 "/tank/$ds"
done
mkdir -m 0777 /tank/audit/ignored /tank/audit/watched /tank/audit/syslog
# Create the dataset of truenas.msfsa as TrueNAS creates one for SMB.
zfs create -o acltype=nfsv4 -o aclmode=passthrough -o aclinherit=passthrough \
           -o casesensitivity=insensitive -o atime=off tank/msfsa
chmod 0777 /tank/msfsa
echo "Dataset:"; zfs get casesensitivity tank/share

echo "=========================================="
echo "Provision datasets for the library test suites"
echo "=========================================="
# Datasets for the local.truenas_mount / local.smb_libzfs torture suites
# (run further down, once smbtorture is available with a config in place).
# Dedicated so the SMB shares below never see them:
#   tank/libtest         case-sensitive, snapshotted (automount resolution)
#   tank/libtest/ci      case-insensitive (mnt_opts casesensitivity token)
#   tank/libtest/legacy  mountpoint=legacy (mount table is the only source
#                        of the mountpoint -- the old mountinfo-parser case)
#   tank/libtest/with space
#                        ZFS permits spaces in dataset names and escapes
#                        them as \040 for /proc/self/mounts; statmount
#                        unescapes, so sb_source must arrive intact and be
#                        usable by zfs_open()
#   tank/libtest/nest/inner
#                        mounted below a plain directory (nest has
#                        canmount=off): the stale-mountpoint test renames
#                        that directory
# The auto-creation test additionally creates and destroys tn_ac_* datasets
# below tank/libtest as it runs.
zfs create -o casesensitivity=sensitive -o atime=off tank/libtest
zfs create -o casesensitivity=insensitive -o atime=off tank/libtest/ci
zfs create -o mountpoint=legacy tank/libtest/legacy
zfs create -o casesensitivity=sensitive -o atime=off 'tank/libtest/with space'
zfs create -o canmount=off tank/libtest/nest
zfs create -o atime=off tank/libtest/nest/inner
mkdir -p /mnt/libtest-legacy
mount -t zfs tank/libtest/legacy /mnt/libtest-legacy
zfs snapshot tank/libtest@libtest-snap
# a path walk into the snapdir triggers the snapshot automount
ls /tank/libtest/.zfs/snapshot/libtest-snap >/dev/null

echo "=========================================="
echo "Write smb.conf and start smbd"
echo "=========================================="
mkdir -p /etc/samba /var/log/samba4 /run/samba \
         /var/lib/truenas-samba/private /var/run/samba-lock /var/run/samba-cache
# Write to the build's default config path (/etc/smb4.conf) so the client
# tools (smbclient/smbpasswd/smbtorture) load it without an explicit -s; some,
# like smbpasswd, treat a missing default config as a fatal error.
cat > /etc/smb4.conf <<CONF
[global]
    workgroup = WORKGROUP
    # Without this the source4 smbtorture client gets a NULL workstation name,
    # which surfaces as a (misleading) NT_STATUS_NO_MEMORY at connect time.
    netbios name = SMBCITEST
    security = user
    map to guest = Bad User
    guest account = nobody
    passdb backend = tdbsam
    load printers = no
    printing = bsd
    disable spoolss = yes
    smbd: backgroundqueue = no
    # truenas.mdcache shortens the metadata cache's idle timeout through a
    # test-only FSCTL.
    smbd:FSCTL_SMBTORTURE = yes
    # Cap per-stream xattr size below the stock 64KiB kernel limit so the
    # truenas.streams.cap_and_offset test hits the module's cap deterministically
    # (matches --option=torture:streams_cap=32768).
    smbd max xattr size = 32768
    # As middleware sets it. vfs_fruit reads it from [global] only.
    fruit:nfs_aces = no
    # truenas.audit reads the debug backend's records from this file, unrotated.
    log level = 1 truenas_audit:1@/var/log/samba4/truenas_audit.log
    max log size = 0
    log file = /var/log/samba4/smbd.log

[ztest]
    path = $SHARE
    read only = no
    guest ok = yes
    vfs objects = truenas_streams_xattr zfs_core
    # Read under the streams_xattr: prefix whatever the module is called.
    streams_xattr:xattr_compat = no

[ztest_compat]
    # The other on-disk stream layout (no trailing byte), for truenas.streams.
    path = /tank/compat
    read only = no
    vfs objects = truenas_streams_xattr zfs_core
    streams_xattr:xattr_compat = yes

[ztest_nomangle]
    # [ztest] without 8.3 names, as middleware writes it for Apple-style
    # character encoding, for truenas.names.
    copy = ztest
    mangled names = no

[ztest_cs]
    # [ztest] with case sensitive names, for truenas.names.
    copy = ztest
    case sensitive = yes

[zauto]
    # zfs_core auto-creates the per-user %U dataset via libzfs on connect.
    # It creates datasets only below zfs_core:share_dataset, the dataset of
    # the share path without %U (middleware sets it from the share entry).
    path = $SHARE/%U
    read only = no
    vfs objects = zfs_core
    zfs_core:zfs_auto_create = yes
    zfs_core:share_dataset = tank/share
    zfs_core:dataset_auto_quota = 1G

[zguard]
    # Auto-creation in the pool guard, for the tests with the pool, the
    # dataset of the share or the dataset of the user not mounted.
    path = /tank/guardmnt/guard/tm/%U
    read only = no
    vfs objects = zfs_core
    zfs_core:zfs_auto_create = yes
    zfs_core:share_dataset = guard/tm

[zguardnods]
    # The same share without zfs_core:share_dataset: no dataset is created.
    path = /tank/guardmnt/guard/tm/%U
    read only = no
    vfs objects = zfs_core
    zfs_core:zfs_auto_create = yes

[zguardfixed]
    # The same share with a path without a macro.
    path = /tank/guardmnt/guard/tm/fixed
    read only = no
    vfs objects = zfs_core
    zfs_core:zfs_auto_create = yes
    zfs_core:share_dataset = guard/tm

[zguardanon]
    # The same share for guests.
    path = /tank/guardmnt/guard/tm/%U
    guest ok = yes
    read only = no
    vfs objects = zfs_core
    zfs_core:zfs_auto_create = yes
    zfs_core:share_dataset = guard/tm

[zguardguestonly]
    # The same share for guests only.
    path = /tank/guardmnt/guard/tm/%U
    guest ok = yes
    guest only = yes
    read only = no
    vfs objects = zfs_core
    zfs_core:zfs_auto_create = yes
    zfs_core:share_dataset = guard/tm

[zguardplain]
    # A share without auto-creation whose dataset is named.
    path = /tank/guardmnt/guard/plain
    read only = no
    vfs objects = zfs_core
    zfs_core:share_dataset = guard/plain

[zsc]
    # snapshot browsing via shadow_copy_zfs (@GMT- previous versions)
    path = $SHARE
    read only = no
    vfs objects = shadow_copy_zfs zfs_core

[zscnx]
    # zsc that does not step into child datasets, live or in snapshots
    path = $SHARE
    read only = no
    vfs objects = shadow_copy_zfs zfs_core
    shadow:no_dataset_traversal = yes

[zscsub]
    # zsc rooted in a plain directory of its dataset, with a dataset
    # mounted below it (tank/share/sc_nest has canmount=off)
    path = $SHARE/sc_nest
    read only = no
    vfs objects = shadow_copy_zfs zfs_core

[ztm]
    # Time Machine auto-snapshot via tmprotect (triggered by the history plist)
    path = /tank/tm
    read only = no
    vfs objects = zfs_core tmprotect
    tmprotect:deferred_seconds = 1

[zacl]
    # ACL<->Security-Descriptor mapping via ixnas on an NFSv4-ACL dataset.
    # Object order follows middleware util_smbconf.py (streams, ixnas, then
    # zfs_core).
    path = /tank/acl
    read only = no
    vfs objects = truenas_streams_xattr ixnas zfs_core
    ixnas:dosattrib_create_time = yes
    nfs4:mode = simple
    nfs4:acedup = merge

[zaclfruit]
    # [zacl] behind vfs_fruit, which middleware loads on every share: fruit
    # must pass NULL/empty DACLs and DACL-less requests from other clients
    # through, and ignore empty DACLs from clients that negotiated AAPL.
    path = /tank/acl
    read only = no
    vfs objects = fruit truenas_streams_xattr ixnas zfs_core
    fruit:metadata = stream
    fruit:resource = stream
    ixnas:dosattrib_create_time = yes
    nfs4:mode = simple
    nfs4:acedup = merge

[zmdcache]
    # [zacl] with "ea support = no", as middleware sets it. Only then does
    # a listing use the metadata cache (truenas.mdcache).
    path = /tank/acl
    read only = no
    vfs objects = ixnas zfs_core
    ea support = no
    nfs4:mode = simple
    nfs4:acedup = merge

[zhome]
    # Per-user dataset auto-creation with the *full* production-shaped stack:
    # vfs_fruit (whose cwd_fsp-relative stat triggered the regression) + the
    # ixnas ACL mapping, so zfs_core's connect-time ACL inheritance runs and is
    # observable on disk. Object order follows middleware util_smbconf.py
    # (fruit, streams, ixnas, then zfs_core). fruit:nfs_aces=no keeps fruit out
    # of the ACL it would otherwise synthesise, leaving the ixnas/ZFS view clean.
    path = /tank/home/%U
    read only = no
    vfs objects = fruit truenas_streams_xattr ixnas zfs_core
    zfs_core:zfs_auto_create = yes
    zfs_core:share_dataset = tank/home
    zfs_core:dataset_auto_quota = 1G
    fruit:nfs_aces = no
    nfs4:mode = simple
    nfs4:acedup = merge

[zvanilla]
    # Case-sensitive plain share (no fork VFS objects) for upstream smb2.*
    # protocol regression -- isolates protocol semantics from module quirks.
    path = /tank/vanilla
    read only = no

[zuring]
    # Read/write routed through io_uring by vfs_io_uring, which is linked
    # against the pinned upstream liburing (debian/build-liburing.sh). Placed
    # last in the object list, as upstream's own selftest io_uring share does.
    path = /tank/uring
    read only = no
    guest ok = yes
    vfs objects = io_uring

[zkdos]
    # [zacl] where a listing gives entries from the stat: "ea support = no",
    # no ABE and no create time from an older DOSATTRIB (truenas.dosmode).
    path = /tank/acl
    read only = no
    vfs objects = truenas_streams_xattr ixnas zfs_core
    ea support = no
    ixnas:truenas_abe = no
    nfs4:mode = simple
    nfs4:acedup = merge

[zworm]
    # [zacl] with worm below ixnas, in middleware's order, and a grace
    # period of one second (truenas.worm).
    path = /tank/acl
    read only = no
    vfs objects = ixnas zfs_core worm
    worm:grace_period = 1
    nfs4:mode = simple
    nfs4:acedup = merge

[zmsfsa]
    # The MS-FSA tests of the Microsoft File Server suite (truenas.msfsa)
    # use the settings that middleware writes for the default purpose.
    path = /tank/msfsa
    read only = no
    vfs objects = truenas_streams_xattr shadow_copy_zfs ixnas zfs_core io_uring
    smbd max xattr size = 2097152
    ea support = no
    posix locking = no
    smb3 unix extensions = no
    nfs4:mode = simple
    nfs4:acedup = merge

[zposix]
    # A Multi-Protocol share as middleware writes it: the stack of the
    # default purpose with the SMB3 POSIX extensions, for truenas.posix.
    # smbtorture makes symlinks and special files below the path, which
    # it gets as torture:posix_path.
    path = /tank/acl
    read only = no
    vfs objects = fruit truenas_streams_xattr shadow_copy_zfs ixnas zfs_core io_uring
    smbd max xattr size = 2097152
    ea support = no
    posix locking = no
    oplocks = no
    level2 oplocks = no
    smb3 unix extensions = yes
    fruit:metadata = stream
    fruit:resource = stream
    fruit:convert_adouble = no
    nfs4:mode = simple
    nfs4:acedup = merge

[smb3_posix_share]
    # [zposix] for upstream's tests. samba.tests.smb3unix has the names of
    # its two shares, and expects case-sensitive names and all mode bits.
    copy = zposix
    path = /tank/unix
    create mask = 07777
    directory mask = 07777
    mangled names = no

[tmp]
    copy = smb3_posix_share

[zfruit]
    # Stream-backed metadata and resource forks, in middleware's object
    # order, for truenas.fruit.
    path = /tank/fruit
    read only = no
    vfs objects = fruit truenas_streams_xattr zfs_core
    fruit:metadata = stream
    fruit:resource = stream

[zclone]
    path = /tank/clone/a
    read only = no
    vfs objects = truenas_streams_xattr zfs_core
    zfs_core:zfs_block_cloning = yes

[zclone2]
    # Other VFS modules than [zclone], for clones between the two shares.
    path = /tank/clone/b
    read only = no
    vfs objects = fruit truenas_streams_xattr zfs_core
    fruit:metadata = stream
    fruit:resource = stream
    zfs_core:zfs_block_cloning = yes

[zrecp]
    # Per-user recycle bin on a POSIX-ACL dataset.
    path = /tank/recp
    read only = no
    vfs objects = truenas_recycle zfs_core
    recycle:repository = .recycle/%U
    recycle:keeptree = yes
    recycle:subdir_mode = 0700

[zrecn]
    # Per-user recycle bin on an NFSv4-ACL dataset (aclmode=restricted). Object
    # order follows middleware util_smbconf.py: ixnas, recycle, zfs_core.
    path = /tank/recn
    read only = no
    vfs objects = ixnas truenas_recycle zfs_core
    nfs4:mode = simple
    nfs4:acedup = merge
    recycle:repository = .recycle/%U
    recycle:keeptree = yes
    recycle:subdir_mode = 0700

[zrecad]
    # AD repository layout: two shared parents (.recycle and .recycle/%D) above
    # the per-user leaf. %D resolves to the workgroup for the standalone user.
    path = /tank/recad
    read only = no
    vfs objects = truenas_recycle zfs_core
    recycle:repository = .recycle/%D/%U
    recycle:keeptree = yes
    recycle:subdir_mode = 0700

[zaudit]
    # The stack middleware builds, minus io_uring (kernel.io_uring_disabled).
    path = /tank/audit
    read only = no
    vfs objects = truenas_audit fruit truenas_streams_xattr shadow_copy_zfs ixnas zfs_core
    truenas_audit:backend = debug
    ea support = no
    fruit:metadata = stream
    fruit:resource = stream
    fruit:convert_adouble = no
    nfs4:mode = simple
    nfs4:acedup = merge

[zaudit_ref]
    # [zaudit] without truenas_audit.
    path = /tank/auditref
    read only = no
    vfs objects = fruit truenas_streams_xattr shadow_copy_zfs ixnas zfs_core
    ea support = no
    fruit:metadata = stream
    fruit:resource = stream
    fruit:convert_adouble = no
    nfs4:mode = simple
    nfs4:acedup = merge

[zaudit_ignored]
    # S-1-5-11 is in every token: nothing is audited.
    path = /tank/audit/ignored
    read only = no
    vfs objects = truenas_audit fruit truenas_streams_xattr shadow_copy_zfs ixnas zfs_core
    truenas_audit:backend = debug
    truenas_audit:ignore_list = S-1-5-11
    ea support = no
    fruit:metadata = stream
    fruit:resource = stream
    fruit:convert_adouble = no
    nfs4:mode = simple
    nfs4:acedup = merge

[zaudit_watched]
    # The watch list wins: everything is audited.
    path = /tank/audit/watched
    read only = no
    vfs objects = truenas_audit fruit truenas_streams_xattr shadow_copy_zfs ixnas zfs_core
    truenas_audit:backend = debug
    truenas_audit:watch_list = S-1-5-11
    truenas_audit:ignore_list = S-1-5-11
    ea support = no
    fruit:metadata = stream
    fruit:resource = stream
    fruit:convert_adouble = no
    nfs4:mode = simple
    nfs4:acedup = merge

[zaudit_syslog]
    path = /tank/audit/syslog
    read only = no
    vfs objects = truenas_audit fruit truenas_streams_xattr shadow_copy_zfs ixnas zfs_core
    ea support = no
    fruit:metadata = stream
    fruit:resource = stream
    fruit:convert_adouble = no
    nfs4:mode = simple
    nfs4:acedup = merge
CONF

testparm -s /etc/smb4.conf >/dev/null && echo "testparm: OK"

# Run at the config's "log level = 1": at d10 the per-connection root-user
# sec-ctx spam buries the actual smbtorture failures in the on-error log tails
# (and is unmanageable across the full suite set). Raise -d selectively if a
# specific VFS path needs tracing again.
"$SMBD" -D -s /etc/smb4.conf
sleep 3
pgrep -x smbd >/dev/null && echo "smbd is running" || { echo "ERROR: smbd not running"; tail -50 /var/log/samba4/smbd.log; exit 1; }

SMBCLIENT="smbclient //127.0.0.1/ztest -N"

echo "=========================================="
echo "Basic I/O through the VFS stack"
echo "=========================================="
head -c 4096 /dev/urandom > /tmp/payload.bin
$SMBCLIENT -c "put /tmp/payload.bin foo" || { echo "ERROR: put failed"; tail -60 /var/log/samba4/smbd.log; exit 1; }
$SMBCLIENT -c "get foo /tmp/payload.out"
cmp /tmp/payload.bin /tmp/payload.out && echo "round-trip I/O OK"
test -e "$SHARE/foo" && echo "file present on dataset"

echo "=========================================="
echo "Case-only rename (exercises zfs_core_renameat)"
echo "=========================================="
$SMBCLIENT -c "rename foo FOO" || { echo "ERROR: case rename failed"; tail -60 /var/log/samba4/smbd.log; exit 1; }
# On a case-insensitive dataset the on-disk name must actually become FOO.
if ls "$SHARE" | grep -qx 'FOO'; then
  echo "case-only rename took effect on disk: FOO"
else
  echo "ERROR: on-disk name did not change to FOO"; ls -l "$SHARE"; exit 1
fi

echo "=========================================="
echo "Alternate data stream (exercises truenas_streams_xattr)"
echo "=========================================="
echo "hello-ads" > /tmp/ads.txt
# Smoke check only -- the gating stream coverage is the truenas.streams torture
# test. Keep it non-fatal so an smbclient/allinfo quirk can't abort the run, and
# print what allinfo returns for diagnosis.
if $SMBCLIENT -c 'put /tmp/ads.txt FOO:adstream'; then
  ads_info="$($SMBCLIENT -c 'allinfo FOO' 2>&1 || true)"
  echo "$ads_info"
  if echo "$ads_info" | grep -qi 'adstream'; then
    echo "ADS visible via SMB"
    if $SMBCLIENT -c 'get FOO:adstream /tmp/ads.out' && cmp -s /tmp/ads.txt /tmp/ads.out; then
      echo "ADS round-trip OK"
    else
      echo "WARN: ADS read-back failed/mismatch; continuing"
    fi
  else
    echo "WARN: adstream not listed by allinfo; continuing"
  fi
else
  echo "WARN: ADS write via smbclient failed; continuing"
fi

echo "=========================================="
echo "io_uring read/write path (vfs_io_uring + upstream liburing)"
echo "=========================================="
# vfs_io_uring routes pread/pwrite/fsync through io_uring, so this is the
# runtime proof that the statically-linked liburing 2.15 actually drives the
# TrueNAS kernel's io_uring. A non-zero kernel.io_uring_disabled restricts or
# forbids io_uring_setup (1 = unprivileged processes denied, 2 = everyone),
# which would fail the tree connect for reasons that have nothing to do with
# this build -- report that rather than call it a pass. Both Debian and the
# TrueNAS kernel default to 0, so this is a safety valve, not the usual path.
uring_disabled="$(cat /proc/sys/kernel/io_uring_disabled 2>/dev/null || echo 0)"
if [ "$uring_disabled" != "0" ]; then
  echo "SKIP: kernel.io_uring_disabled=$uring_disabled (io_uring restricted)"
else
  # 4 MiB so the transfer spans many SMB2 reads/writes, i.e. a stream of
  # submitted io_uring ops rather than a single one.
  head -c 4194304 /dev/urandom > /tmp/uring.bin
  smbclient //127.0.0.1/zuring -N -c "put /tmp/uring.bin big.bin" \
    || { echo "ERROR: io_uring put failed"; tail -60 /var/log/samba4/smbd.log; exit 1; }
  smbclient //127.0.0.1/zuring -N -c "get big.bin /tmp/uring.out" \
    || { echo "ERROR: io_uring get failed"; tail -60 /var/log/samba4/smbd.log; exit 1; }
  cmp /tmp/uring.bin /tmp/uring.out \
    || { echo "ERROR: io_uring round-trip data mismatch"; exit 1; }
  echo "4 MiB round-trip through vfs_io_uring OK"
fi

echo "=========================================="
echo "Run the truenas smbtorture suite"
echo "=========================================="
# smbtorture needs an authenticated user (the smbclient checks above used guest).
useradd -M -s /usr/sbin/nologin smbtest 2>/dev/null || true
printf 'testpass123\ntestpass123\n' | smbpasswd -a -s smbtest
# A second group of smbtest: truenas.acl.group_only moves a file to it with a
# group-only Set-ACL, which the file owner may do without privileges.
groupadd smbtestalt 2>/dev/null || true
usermod -aG smbtestalt smbtest
# Grant SeDiskOperatorPrivilege: smbd/fake_file.c gates the $Extend\$Quota fake
# file (and quota get/set) on SEC_PRIV_DISK_OPERATOR, so without it the upstream
# quota tests fail with ACCESS_DENIED. net writes it to the local tdbsam; smbd
# picks it up at session setup.
net sam rights grant smbtest SeDiskOperatorPrivilege \
  && echo "granted SeDiskOperatorPrivilege to smbtest" \
  || echo "WARN: could not grant SeDiskOperatorPrivilege (quota tests may ACCESS_DENIED)"
SMBTORTURE="$(command -v smbtorture || echo /usr/bin/smbtorture)"
test -x "$SMBTORTURE" || { echo "ERROR: smbtorture not found (expected in truenas-samba)"; exit 1; }
echo "smbtorture: $SMBTORTURE"
# smbtorture for the truenas tests. Each truenas test runs only on a share
# that has what it needs, so a skipped test fails the run.
tn_torture() {
  local log rc=0
  log="$(mktemp)"
  "$SMBTORTURE" "$@" >"$log" 2>&1 || rc=$?
  cat "$log"
  if [ "$rc" -eq 0 ] && grep -q '^skip:' "$log"; then
    echo "ERROR: skipped tests:"; grep -A2 '^skip:' "$log"
    rc=1
  fi
  rm -f "$log"
  return "$rc"
}

echo "=========================================="
echo "Run the local library test suites"
echo "=========================================="
# Library-level coverage of statmount wrapping and path->dataset resolution
# against the tank/libtest datasets provisioned earlier -- local
# (non-protocol) torture suites, no smbd involvement. smb_libzfs runs
# first: the truenas_mount batch-boundary test unshares the process's
# mount namespace as its final act. tn_mount_require_all turns every
# environmental skip into a failure: on this kernel, as root, with the
# datasets above, an all-skip green run would mean the tests never
# touched ZFS -- so require that they did.
if "$SMBTORTURE" ncalrpc:localhost -U% \
     --option='torture:tn_mount_require_all=yes' \
     --option='torture:tn_mount_ds=tank/libtest' \
     --option='torture:tn_mount_mp=/tank/libtest' \
     --option='torture:tn_mount_ci_mp=/tank/libtest/ci' \
     --option='torture:tn_mount_legacy_ds=tank/libtest/legacy' \
     --option='torture:tn_mount_legacy_mp=/mnt/libtest-legacy' \
     --option='torture:tn_mount_space_ds=tank/libtest/with space' \
     --option='torture:tn_mount_space_mp=/tank/libtest/with space' \
     --option='torture:tn_mount_snap_name=libtest-snap' \
     --option='torture:tn_mount_snap_path=/tank/libtest/.zfs/snapshot/libtest-snap' \
     --option='torture:tn_mount_nest_mp=/tank/libtest/nest/inner' \
     local.smb_libzfs local.truenas_mount; then
  echo "local library test suites PASSED"
else
  echo "ERROR: local library test suites FAILED"; exit 1
fi
# ztest is casesensitivity=insensitive with zfs_core + truenas_streams_xattr:
# truenas.rename and truenas.streams run here. The other truenas suites run
# below on the shares that have what they need, truenas.durable in the
# durable job.
# The streams cap matches the global "smbd max xattr size"; now that CI runs on
# the TrueNAS kernel, both could be raised to exercise multi-MiB streams.
if tn_torture //127.0.0.1/ztest -U 'smbtest%testpass123' \
     --option='torture:streams_cap=32768' truenas.rename truenas.streams; then
  echo "truenas.rename and truenas.streams PASSED"
else
  echo "ERROR: truenas.rename or truenas.streams FAILED"; tail -80 /var/log/samba4/smbd.log; exit 1
fi
# A rename of an open of a file or a directory to a stream name.
if tn_torture //127.0.0.1/ztest -U 'smbtest%testpass123' \
     truenas.names.stream_rename_target; then
  echo "truenas.names.stream_rename_target PASSED"
else
  echo "ERROR: truenas.names.stream_rename_target FAILED"; tail -80 /var/log/samba4/smbd.log; exit 1
fi
# A name of 8.3 form on a share without 8.3 names.
if tn_torture //127.0.0.1/ztest_nomangle -U 'smbtest%testpass123' \
     truenas.names.nomangle_short_form_open; then
  echo "truenas.names.nomangle_short_form_open PASSED"
else
  echo "ERROR: truenas.names.nomangle_short_form_open FAILED"; tail -80 /var/log/samba4/smbd.log; exit 1
fi
# An SMB2 open by an 8.3 name that another smbd process gave out. A search
# of the directory for the name reads the whole directory for each open.
if tn_torture //127.0.0.1/ztest -U 'smbtest%testpass123' \
     truenas.names.short_name_no_search; then
  echo "truenas.names.short_name_no_search PASSED"
else
  echo "ERROR: truenas.names.short_name_no_search FAILED"; tail -80 /var/log/samba4/smbd.log; exit 1
fi
# The SMB1 tests need SMB1 on. TrueNAS turns it on with "server min
# protocol = NT1" and a reload. smbd reloads after smbcontrol returns, so
# wait until an SMB1 connection works. Then turn SMB1 off again.
SMBCONTROL="$(command -v smbcontrol || echo /usr/bin/smbcontrol)"
SMBCLIENT="$(command -v smbclient || echo /usr/bin/smbclient)"
sed -i '/^\[global\]$/a\    server min protocol = NT1' /etc/smb4.conf
"$SMBCONTROL" smbd reload-config
smb1_on=no
for i in $(seq 1 50); do
  if "$SMBCLIENT" //127.0.0.1/ztest -U 'smbtest%testpass123' \
       --option=clientminprotocol=NT1 --option=clientmaxprotocol=NT1 \
       -c 'ls' >/dev/null 2>&1; then
    smb1_on=yes; break
  fi
  sleep 0.2
done
[ "$smb1_on" = yes ] || { echo "ERROR: SMB1 did not turn on"; exit 1; }
# Deletes by 8.3 name on the case insensitive dataset. smbd crashed here.
if tn_torture //127.0.0.1/ztest -U 'smbtest%testpass123' \
     --option=clientminprotocol=NT1 truenas.names.smb1_short_name_delete; then
  echo "truenas.names.smb1_short_name_delete PASSED"
else
  echo "ERROR: truenas.names.smb1_short_name_delete FAILED"; tail -80 /var/log/samba4/smbd.log; exit 1
fi
# The same where smbd does not look up 8.3 names. smbd crashed here too.
if tn_torture //127.0.0.1/ztest_cs -U 'smbtest%testpass123' \
     --option=clientminprotocol=NT1 \
     truenas.names.smb1_short_name_delete_case_sensitive; then
  echo "truenas.names.smb1_short_name_delete_case_sensitive PASSED"
else
  echo "ERROR: truenas.names.smb1_short_name_delete_case_sensitive FAILED"; tail -80 /var/log/samba4/smbd.log; exit 1
fi
# An SMB1 open of a name of 8.3 form on a share without 8.3 names.
if tn_torture //127.0.0.1/ztest_nomangle -U 'smbtest%testpass123' \
     --option=clientminprotocol=NT1 \
     truenas.names.smb1_nomangle_short_form_open; then
  echo "truenas.names.smb1_nomangle_short_form_open PASSED"
else
  echo "ERROR: truenas.names.smb1_nomangle_short_form_open FAILED"; tail -80 /var/log/samba4/smbd.log; exit 1
fi
sed -i '/^    server min protocol = NT1$/d' /etc/smb4.conf
"$SMBCONTROL" smbd reload-config
# truenas.fruit runs where vfs_fruit is.
if tn_torture //127.0.0.1/zfruit -U 'smbtest%testpass123' truenas.fruit; then
  echo "truenas.fruit suite PASSED"
else
  echo "ERROR: truenas.fruit suite FAILED"; tail -80 /var/log/samba4/smbd.log; exit 1
fi
# Same stream tests on the xattr_compat = yes layout.
if tn_torture //127.0.0.1/ztest_compat -U 'smbtest%testpass123' \
     --option='torture:streams_cap=32768' truenas.streams; then
  echo "truenas.streams (xattr_compat = yes) PASSED"
else
  echo "ERROR: truenas.streams (xattr_compat = yes) FAILED"; tail -80 /var/log/samba4/smbd.log; exit 1
fi
if tn_torture //127.0.0.1/zclone -U 'smbtest%testpass123' \
     --option='torture:share2=zclone2' smb2.getinfo.volume_identity \
     smb2.ioctl.dup_extents_partial_cluster \
     smb2.ioctl.dup_extents_partial_cluster_long_dest \
     smb2.ioctl.dup_extents_len_beyond_src \
     smb2.ioctl.dup_extents_across_shares \
     smb2.ioctl.dup_extents_other_session \
     smb2.ioctl.dup_extents_read_lease \
     smb2.ioctl.copy_chunk_read_lease; then
  echo "block cloning PASSED"
else
  echo "ERROR: block cloning FAILED"; tail -80 /var/log/samba4/smbd.log; exit 1
fi

echo "=========================================="
echo "Per-user dataset auto-creation (zfs_core:zfs_auto_create)"
echo "=========================================="
# Connecting to the %U share makes zfs_core create tank/share/smbtest via
# libzfs during connect (no middleware). The assertion is ZFS-level, so it is
# verified here rather than in client-side smbtorture.
zfs destroy -r tank/share/smbtest 2>/dev/null || true
smbclient //127.0.0.1/zauto -U 'smbtest%testpass123' -c 'ls' \
  || { echo "ERROR: connect to auto-create share failed"; tail -60 /var/log/samba4/smbd.log; exit 1; }
if zfs list -H -o name tank/share/smbtest >/dev/null 2>&1; then
  echo "zfs_core auto-created dataset: tank/share/smbtest"
  zfs list -j tank/share/smbtest 2>/dev/null || zfs list -o name,used,mountpoint tank/share/smbtest
else
  echo "ERROR: zfs_core did not create tank/share/smbtest"; zfs list -r tank; exit 1
fi
# zfs_core chowns the auto-created dataset to the connecting user (chown_homedir,
# default on). Assert the on-disk owner is smbtest, not root.
auto_owner="$(stat -c %U /tank/share/smbtest 2>/dev/null || echo '?')"
if [ "$auto_owner" = "smbtest" ]; then
  echo "auto-created dataset owned by connecting user: smbtest"
else
  echo "ERROR: tank/share/smbtest owner is [$auto_owner], expected smbtest"; exit 1
fi

echo "=========================================="
echo "Auto-creation while a dataset of the share is not mounted"
echo "=========================================="
# zfs_core finds where to create the dataset of a user from the nearest
# directory of the share path that exists. While the pool of the share is
# not mounted, that directory is in the dataset the pool is mounted on:
# tank/guardmnt here, /mnt of the boot pool on TrueNAS, where the datasets
# of the share path were then created and mounted. zfs_core:share_dataset
# names the dataset of the share. Nothing is created outside it, and a share
# path that leads into another dataset is refused.
GUARD=/tank/guardmnt/guard
tcon_ok() {       # share, state
  smbclient "//127.0.0.1/$1" -U 'smbtest%testpass123' -c 'ls' >/tmp/tcon.out 2>&1 \
    || { echo "ERROR: connect to [$1] failed: $2"; cat /tmp/tcon.out; tail -40 /var/log/samba4/smbd.log; exit 1; }
  echo "  [$1] connected: $2"
}
tcon_refused() {  # share, state
  if smbclient "//127.0.0.1/$1" -U 'smbtest%testpass123' -c 'ls' >/tmp/tcon.out 2>&1; then
    echo "ERROR: connect to [$1] was not refused: $2"; cat /tmp/tcon.out; tail -40 /var/log/samba4/smbd.log; exit 1
  fi
  echo "  [$1] refused: $2"
}
ds_exists() { zfs list -H -o name "$1" >/dev/null 2>&1; }
ds_mounted() { [ "$(zfs get -H -o value mounted "$1")" = yes ]; }
zmount() { local d; for d in "$@"; do ds_mounted "$d" || zfs mount "$d"; done; }
# `zfs unmount` also unmounts the datasets below. The smbd of the previous
# connection may still be exiting in one of them.
zunmount() {
  local i
  for i in 1 2 3 4 5 6 7 8 9 10; do
    ds_mounted "$1" || return 0
    zfs unmount "$1" 2>/dev/null && return 0
    sleep 0.5
  done
  echo "ERROR: cannot unmount $1"; zfs unmount "$1"; exit 1
}
no_strays() {
  if zfs list -H -o name -r tank/guardmnt | grep -qv '^tank/guardmnt$'; then
    echo "ERROR: datasets were created in tank/guardmnt ($1):"; zfs list -r tank/guardmnt; exit 1
  fi
}

echo "--- everything mounted ---"
zfs destroy -r guard/tm/smbtest 2>/dev/null || true
tcon_refused zguardnods "new user, zfs_core:share_dataset is not set"
if ds_exists guard/tm/smbtest; then
  echo "ERROR: guard/tm/smbtest was created without zfs_core:share_dataset"; exit 1
fi
tcon_ok zguard "new user"
ds_exists guard/tm/smbtest || { echo "ERROR: zfs_core did not create guard/tm/smbtest"; zfs list -r guard; exit 1; }
tcon_ok zguard "the dataset of the user exists"
tcon_ok zguardnods "the dataset of the user exists"
tcon_ok zguardplain "share without auto-creation"

echo "--- the pool of the share is not mounted ---"
zunmount guard
[ -d "$GUARD" ] && [ ! -e "$GUARD/tm" ] || { echo "ERROR: $GUARD is not the empty mountpoint"; ls -la "$GUARD"; exit 1; }
tcon_refused zguard "pool not mounted"
no_strays "pool not mounted"
tcon_refused zguardnods "pool not mounted, zfs_core:share_dataset is not set"
no_strays "pool not mounted, zfs_core:share_dataset is not set"
tcon_refused zguardplain "pool not mounted, share path does not exist"

echo "--- datasets of another pool on the share path ---"
# What was created there before zfs_core:share_dataset. These have the
# mountpoint of tank/guardmnt, so they are mounted on the share path.
zfs create -p tank/guardmnt/guard/tm/smbtest
zfs create -p tank/guardmnt/guard/plain
[ -d "$GUARD/tm/smbtest" ] && [ -d "$GUARD/plain" ] || { echo "ERROR: the datasets of tank are not on the share path"; exit 1; }
tcon_refused zguard "share path in a dataset of another pool"
tcon_refused zguardplain "share path in a dataset of another pool"
zfs destroy -r tank/guardmnt/guard
no_strays "after the cleanup"
zmount guard guard/tm guard/tm/smbtest guard/plain
tcon_ok zguard "pool mounted again"
tcon_ok zguardplain "pool mounted again"

echo "--- the dataset of the share is not mounted ---"
zunmount guard/tm
tcon_refused zguard "dataset of the share not mounted, the dataset of the user exists"
zfs destroy guard/tm/smbtest
tcon_refused zguard "dataset of the share not mounted, new user"
if ds_exists guard/tm/smbtest; then
  echo "ERROR: guard/tm/smbtest was created with guard/tm not mounted"; zfs list -r guard; exit 1
fi
zunmount guard/plain
tcon_refused zguardplain "dataset of the share not mounted"
zmount guard/tm guard/plain
# The empty directory that zfs destroy left behind is replaced by the dataset.
mkdir -p "$GUARD/tm/smbtest"
tcon_ok zguard "dataset of the share mounted again, empty directory"
ds_exists guard/tm/smbtest || { echo "ERROR: zfs_core did not create guard/tm/smbtest"; zfs list -r guard; exit 1; }
tcon_ok zguardplain "dataset of the share mounted again"

echo "--- a directory with files where the dataset of the user goes ---"
# The user owns the directory so that only the read-only share can refuse the
# write.
zunmount guard/tm/smbtest
zfs destroy guard/tm/smbtest
mkdir -p "$GUARD/tm/smbtest"
echo data > "$GUARD/tm/smbtest/file"
chown -R smbtest "$GUARD/tm/smbtest"
tcon_ok zguard "directory with files"
smbclient //127.0.0.1/zguard -U 'smbtest%testpass123' -c 'mkdir new' >/tmp/tcon.out 2>&1
if ! grep -q -e NT_STATUS_ACCESS_DENIED -e NT_STATUS_MEDIA_WRITE_PROTECTED /tmp/tcon.out \
    || [ -e "$GUARD/tm/smbtest/new" ]; then
  echo "ERROR: [zguard] is writable: directory with files"; cat /tmp/tcon.out; exit 1
fi
echo "  [zguard] read-only: directory with files"
if ds_exists guard/tm/smbtest; then
  echo "ERROR: guard/tm/smbtest was created over a directory with files"; zfs list -r guard; exit 1
fi
rm -rf "$GUARD/tm/smbtest"
tcon_ok zguard "the directory with files is gone"
ds_exists guard/tm/smbtest || { echo "ERROR: zfs_core did not create guard/tm/smbtest"; zfs list -r guard; exit 1; }

echo "--- a symlink where the dataset of the user goes ---"
# Nothing is created or mounted through a symlink.
zunmount guard/tm/smbtest
zfs destroy guard/tm/smbtest
rmdir "$GUARD/tm/smbtest" 2>/dev/null || true
mkdir -p "$GUARD/tm/target"
ln -s "$GUARD/tm/target" "$GUARD/tm/smbtest"
tcon_refused zguard "symlink to an empty directory"
echo data > "$GUARD/tm/target/file"
tcon_refused zguard "symlink to a directory with files"
zfs create guard/tm/other
chmod 0777 "$GUARD/tm/other"
ln -sfn "$GUARD/tm/other" "$GUARD/tm/smbtest"
tcon_refused zguard "symlink to a mounted dataset"
zfs destroy guard/tm/other
if ds_exists guard/tm/smbtest; then
  echo "ERROR: guard/tm/smbtest was created through a symlink"; zfs list -r guard; exit 1
fi
rm -rf "$GUARD/tm/target" "$GUARD/tm/smbtest"
tcon_ok zguard "the symlink is gone"
ds_exists guard/tm/smbtest || { echo "ERROR: zfs_core did not create guard/tm/smbtest"; zfs list -r guard; exit 1; }

echo "--- an empty directory on a path without a macro ---"
# zfs_core removes only a path that a macro made.
mkdir "$GUARD/tm/fixed"
tcon_refused zguardfixed "empty directory on a path without a macro"
[ -d "$GUARD/tm/fixed" ] || { echo "ERROR: zfs_core removed $GUARD/tm/fixed"; exit 1; }
rmdir "$GUARD/tm/fixed"

echo "--- guest and anonymous users ---"
# smbd refuses them on a share with auto-creation, even with "guest ok" or
# "guest only". With "map to guest", -N alone logs on as the guest account.
# -U% logs on anonymously.
for c in "zguardanon|-N" "zguardanon|-U% -N" "zguardguestonly|-U smbtest%testpass123"; do
  share=${c%%|*}; auth=${c#*|}
  if smbclient "//127.0.0.1/$share" $auth -c ls >/tmp/tcon.out 2>&1 \
      || ! grep -q NT_STATUS_ACCESS_DENIED /tmp/tcon.out; then
    echo "ERROR: [$share] did not deny access: smbclient $auth"; cat /tmp/tcon.out; exit 1
  fi
  echo "  [$share] access denied: smbclient $auth"
done
if zfs list -H -o name -r guard/tm | grep -qv -e '^guard/tm$' -e '^guard/tm/smbtest$'; then
  echo "ERROR: a dataset was created for a guest or anonymous user"; zfs list -r guard; exit 1
fi

echo "--- the dataset of the user is not mounted ---"
zunmount guard/tm/smbtest
[ -d "$GUARD/tm/smbtest" ] || { echo "ERROR: the mountpoint of guard/tm/smbtest is gone"; exit 1; }
# Middleware makes the mountpoint of a locked dataset immutable.
chattr +i "$GUARD/tm/smbtest"
tcon_refused zguard "dataset of the user locked"
chattr -i "$GUARD/tm/smbtest"
tcon_refused zguard "dataset of the user not mounted"
zmount guard/tm/smbtest
tcon_ok zguard "dataset of the user mounted again"
echo "zfs_core refuses a share whose datasets are not mounted"

echo "=========================================="
echo "Snapshot browsing via shadow_copy_zfs"
echo "=========================================="
# Write old content, snapshot, then overwrite the live file. The test
# enumerates the snapshot over SMB (FSCTL_SRV_ENUM_SNAPS) and opens the file at
# the server's own @GMT- label, so nothing is computed here. The listing cache
# tests (cache_change, same_version, ...) take and destroy their own snapshots
# of the share dataset through smb_libzfs: sc_mp names its mountpoint, and
# sc_child a child dataset for child_dataset, created after sc1 so that the
# other tests see no change in it. sc_nest/inner is mounted below a plain
# directory: stale_mountpoint renames that directory, and it is the root of
# zscsub, which truenas.shadow_copy_subdir runs on.
printf 'snapshot-version' > "$SHARE/sc_canary"
zfs snapshot tank/share@sc1
zfs create tank/share/sc_child
zfs create -o canmount=off tank/share/sc_nest
zfs create tank/share/sc_nest/inner
chmod 0777 "$SHARE/sc_nest" "$SHARE/sc_nest/inner"
printf 'live-version' > "$SHARE/sc_canary"
# Probe the snapshot at the FS level first -- this isolates a ZFS snapshot
# automount problem (.zfs/snapshot/<snap> not accessible) from an SMB-layer
# bug. shadow_copy_zfs resolves to /tank/share/.zfs/snapshot/sc1/<file>.
echo "--- FS-level snapshot access ---"
ls -la /tank/share/.zfs/snapshot/ 2>&1 || echo "  (.zfs/snapshot listing failed)"
if out=$(cat /tank/share/.zfs/snapshot/sc1/sc_canary 2>&1); then
  echo "  FS-level snapshot read OK: [$out]"
else
  echo "  FS-level snapshot read FAILED ($out) -> ZFS automount issue, not SMB"
fi
if tn_torture //127.0.0.1/zsc -U 'smbtest%testpass123' \
     --option='torture:sc_file=sc_canary' \
     --option='torture:sc_expect=snapshot-version' \
     --option="torture:sc_mp=$SHARE" \
     --option='torture:sc_child=sc_child' \
     --option='torture:sc_nest=sc_nest/inner' \
     truenas.shadow_copy; then
  echo "shadow_copy browse PASSED"
else
  echo "ERROR: shadow_copy browse FAILED"
  echo "--- smbd debug: shadow_copy open path ---"
  grep -iE "shadowzfs|get_snapshot_path|do_convert|\.zfs/snapshot|sc_canary|snapdir|open_snapdir|openat.*zfs|No such|OBJECT_PATH|EXDEV|NOT_SAME" /var/log/samba4/smbd.log | tail -50
  exit 1
fi
if tn_torture //127.0.0.1/zscnx -U 'smbtest%testpass123' \
     --option="torture:sc_mp=$SHARE" \
     --option='torture:sc_child=sc_child' \
     --option='torture:sc_noxdev=yes' \
     truenas.shadow_copy.child_dataset; then
  echo "shadow_copy no_dataset_traversal PASSED"
else
  echo "ERROR: shadow_copy no_dataset_traversal FAILED"
  exit 1
fi
if tn_torture //127.0.0.1/zscsub -U 'smbtest%testpass123' \
     --option="torture:sc_mp=$SHARE" \
     --option='torture:sc_subdir=sc_nest' \
     truenas.shadow_copy_subdir; then
  echo "shadow_copy subdirectory share PASSED"
else
  echo "ERROR: shadow_copy subdirectory share FAILED"
  exit 1
fi
zfs destroy -r tank/share/sc_child
zfs destroy -r tank/share/sc_nest
rmdir "$SHARE/sc_nest" 2>/dev/null || true

echo "=========================================="
echo "Time Machine auto-snapshot via tmprotect"
echo "=========================================="
# Writing the TM SnapshotHistory.plist (with a backup-completion date) then
# disconnecting makes tmprotect take a zfs snapshot (aapltm-*) inline via its
# disconnect-time fallback -- no need to wait on the deferred timer.
TM_TS="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
cat > /tmp/tmhist.plist <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>Snapshots</key>
  <array>
    <dict>
      <key>com.apple.backupd.SnapshotCompletionDate</key>
      <date>$TM_TS</date>
      <key>com.apple.backupd.SnapshotName</key>
      <string>ci.backup</string>
    </dict>
  </array>
</dict>
</plist>
PLIST
smbclient //127.0.0.1/ztm -U 'smbtest%testpass123' \
  -c 'put /tmp/tmhist.plist com.apple.TimeMachine.SnapshotHistory.plist' \
  || { echo "ERROR: TM plist put failed"; tail -60 /var/log/samba4/smbd.log; exit 1; }
sleep 3
if zfs list -t snapshot -H -o name | grep -q '^tank/tm@aapltm-'; then
  echo "tmprotect created a snapshot:"; zfs list -t snapshot -H -o name | grep '^tank/tm@'
else
  echo "ERROR: tmprotect did not create a snapshot"; zfs list -t snapshot -r tank/tm; exit 1
fi

echo "=========================================="
echo "ACL <-> Security-Descriptor mapping (ixnas)"
echo "=========================================="
# ixnas maps the ZFS NFSv4 ACL to a Windows SD over SMB. Gate on the ZFS module
# actually exposing system.nfs4_acl_xdr -- a stock OpenZFS build would lack it
# and ixnas self-disables. Mapping only; kernel access-check edge cases (delete,
# ABE) need the patched base kernel and are not asserted here.
if python3 -c "import os; os.getxattr('/tank/acl', 'system.nfs4_acl_xdr')" 2>/dev/null; then
  # Unix group SID of smbtest's second group, for truenas.acl.group_only.
  ACL_ALT_GROUP="S-1-22-2-$(getent group smbtestalt | cut -d: -f3)"
  # truenas.acl.fixture_scope needs the fixture below.
  if tn_torture //127.0.0.1/zacl -U 'smbtest%testpass123' \
       --option='torture:acl_nfs4=yes' --option="torture:acl_alt_group=$ACL_ALT_GROUP" \
       truenas.acl.get_sd_nfs4 truenas.acl.perm_bits truenas.acl.null_dacl \
       truenas.acl.empty_dacl truenas.acl.group_only truenas.acl.special_advertise \
       truenas.acl.create_ctx_open_everyone truenas.acl.owner_full_escalate; then
    echo "truenas.acl mapping suite PASSED"
  else
    echo "ERROR: truenas.acl mapping suite FAILED"; tail -80 /var/log/samba4/smbd.log; exit 1
  fi

  # The same requests through vfs_fruit, plus an empty DACL from a Mac.
  if tn_torture //127.0.0.1/zaclfruit -U 'smbtest%testpass123' \
       --option='torture:acl_nfs4=yes' --option="torture:acl_alt_group=$ACL_ALT_GROUP" \
       truenas.acl.null_dacl truenas.acl.empty_dacl truenas.acl.group_only \
       truenas.acl.aapl_empty_dacl; then
    echo "truenas.acl with vfs_fruit PASSED"
  else
    echo "ERROR: truenas.acl with vfs_fruit FAILED"; tail -80 /var/log/samba4/smbd.log; exit 1
  fi

  # smbtest may not read the ACL of this fixture: root owns it, and its ACL
  # is owner@ with full control only.
  MFIX=/tank/acl/mxacfix
  : > "$MFIX"; chown root:root "$MFIX"
  python3 -c 'import os, struct, sys; os.setxattr(sys.argv[1], "system.nfs4_acl_xdr", struct.pack(">7I", 0, 1, 0, 0, 1, 0x1f01ff, 1))' "$MFIX"
  if tn_torture //127.0.0.1/zacl -U 'smbtest%testpass123' \
       --option='torture:acl_nfs4=yes' --option='torture:acl_mxac_fixture=mxacfix' \
       truenas.acl.mxac_no_read_acl; then
    echo "truenas.acl.mxac_no_read_acl PASSED"
  else
    echo "ERROR: truenas.acl.mxac_no_read_acl FAILED"; tail -80 /var/log/samba4/smbd.log; exit 1
  fi
  rm -f "$MFIX"

  # ---- On-disk fixtures (truenas_pyos). ixnas reports WRITE_ACL/WRITE_OWNER as
  # stored on owner@, group@, everyone@ and named entries: truenas_setfacl lays
  # down a fixture carrying them on disk; truenas.acl.fixture_scope checks the
  # SMB view; and truenas_getfacl before/after proves the GET never rewrote the
  # stored ACL.
  # Best-effort: truenas_pyos builds a C extension (needs gcc + libbsd-dev), so
  # skip without failing the run if it cannot be installed.
  echo "--- ixnas ACL fixtures: on-disk ACL untouched, WRITE_ACL via group@ (truenas_pyos) ---"
  # truenas_pyos builds a C extension and is pip-installed from git, so it needs
  # pip + Python headers + libbsd-dev (gcc/git are already present from the
  # ZFS/Samba build). Trixie ships no pip by default -- without python3-pip the
  # install fails "No module named pip" and fixture_scope silently self-skips.
  apt-get install -y --no-install-recommends \
    python3-pip python3-dev libbsd-dev >/dev/null 2>&1 || true
  if python3 -m pip install --break-system-packages --quiet \
       "git+https://github.com/truenas/truenas_pyos" >/tmp/pyos-install.log 2>&1 \
     && command -v truenas_setfacl >/dev/null 2>&1; then
    assert_ondisk_owner_full() {
      truenas_getfacl -j -n "$1" | python3 -c '
import sys, json
acl = json.loads(sys.stdin.read())
o = next((set(e["perms"]) for e in acl["aces"] if e["who"] == "owner@"), None)
assert o is not None, "no owner@ entry on disk"
assert "WRITE_ACL" in o and "WRITE_OWNER" in o, \
    "owner@ lacks WRITE_ACL/WRITE_OWNER on disk"
'
    }
    FIX=/tank/acl/pyfix
    : > "$FIX"; chown smbtest:smbtest "$FIX"
    # owner@/group@/everyone@ + a named user (root) all Full Control, so the
    # stored ACL carries WRITE_ACL(C)+WRITE_OWNER(o) on every entry.
    truenas_setfacl -m 'owner@:full_set::allow,group@:full_set::allow,everyone@:full_set::allow,user:0:full_set::allow' "$FIX"
    echo "on-disk ACL (before SMB GET):"; truenas_getfacl -n "$FIX" || true
    assert_ondisk_owner_full "$FIX" \
      || { echo "ERROR: fixture setup -- owner@ lacks WRITE_ACL/WRITE_OWNER on disk"; exit 1; }
    if tn_torture //127.0.0.1/zacl -U 'smbtest%testpass123' \
         --option='torture:acl_nfs4=yes' --option='torture:acl_fixture=pyfix' \
         truenas.acl.fixture_scope; then
      echo "truenas.acl.fixture_scope PASSED (SMB keeps WRITE_DAC/WRITE_OWNER on owner@/group@/everyone@/named)"
    else
      echo "ERROR: truenas.acl.fixture_scope FAILED"; tail -80 /var/log/samba4/smbd.log; exit 1
    fi
    assert_ondisk_owner_full "$FIX" \
      || { echo "ERROR: SMB GET mutated the on-disk ACL (owner@ lost WRITE_ACL/WRITE_OWNER)"; exit 1; }
    echo "on-disk ACL unchanged by SMB GET -- advertisement-only confirmed"
    rm -f "$FIX"

    # smbtest is in group smbtest but does not own this fixture (root does).
    # group@ gets everything but WRITE_OWNER: WRITE_ACL without full control.
    GFIX=/tank/acl/grpfix
    : > "$GFIX"; chown root:smbtest "$GFIX"
    truenas_setfacl -m 'owner@:full_set::allow,group@:rwxpDdaARWcCs::allow,everyone@:read_set::allow' "$GFIX"
    echo "on-disk ACL (WRITE_ACL via group@ fixture):"; truenas_getfacl -n "$GFIX" || true
    if tn_torture //127.0.0.1/zacl -U 'smbtest%testpass123' \
         --option='torture:acl_nfs4=yes' --option='torture:acl_group_fixture=grpfix' \
         truenas.acl.group_write_acl_escalate; then
      echo "truenas.acl.group_write_acl_escalate PASSED (owning-group member rewrote the ACL via group@)"
    else
      echo "ERROR: truenas.acl.group_write_acl_escalate FAILED"; tail -80 /var/log/samba4/smbd.log; exit 1
    fi
    rm -f "$GFIX"
  else
    echo "WARN: truenas_pyos unavailable; skipping on-disk ACL fixture checks (fixture_scope, group_write_acl_escalate)"
    tail -3 /tmp/pyos-install.log 2>/dev/null || true
  fi
else
  echo "WARN: ZFS does not expose system.nfs4_acl_xdr on /tank/acl; skipping ACL suite"
fi

echo "=========================================="
echo "smbd metadata cache (truenas.mdcache)"
echo "=========================================="
# ixnas fills the cache on [zmdcache].
if tn_torture //127.0.0.1/zmdcache -U 'smbtest%testpass123' truenas.mdcache; then
  echo "truenas.mdcache suite PASSED"
else
  echo "ERROR: truenas.mdcache suite FAILED"; tail -80 /var/log/samba4/smbd.log; exit 1
fi

echo "=========================================="
echo "Kernel dosmodes (truenas.dosmode)"
echo "=========================================="
# [zacl] opens each listed entry, [zkdos] lists from the stat.
for share in zacl zkdos; do
  if tn_torture //127.0.0.1/$share -U 'smbtest%testpass123' truenas.dosmode; then
    echo "truenas.dosmode suite PASSED on [$share]"
  else
    echo "ERROR: truenas.dosmode suite FAILED on [$share]"
    tail -80 /var/log/samba4/smbd.log; exit 1
  fi
done

echo "=========================================="
echo "SMB3 POSIX extensions (truenas.posix)"
echo "=========================================="
# smbtorture makes the symlinks and special files on the server, below the
# path of [zposix]. The listing of a symlink aborted smbd (NAS-145702).
POSIX_TESTS=""
for t in symlink_listing symlink_getinfo special_files other_levels \
         overflow reparse_attr reparse_keep symlink_ops symlink_escape \
         symlink_times_escape fifo_open fifo_race deleted_open \
         delete_links mkdir_vanish mkdir_race create_modes \
         reparse_stress stress; do
  POSIX_TESTS="$POSIX_TESTS truenas.posix.$t"
done
# shellcheck disable=SC2086 # one argument per test
if tn_torture //127.0.0.1/zposix -U 'smbtest%testpass123' \
     --option=torture:posix_path=/tank/acl $POSIX_TESTS; then
  echo "truenas.posix suite PASSED"
else
  echo "ERROR: truenas.posix suite FAILED"; tail -80 /var/log/samba4/smbd.log; exit 1
fi
# A POSIX rename to a name in the share root that starts with ':'.
if tn_torture //127.0.0.1/zposix -U 'smbtest%testpass123' \
     truenas.names.posix_colon_rename_target; then
  echo "truenas.names.posix_colon_rename_target PASSED"
else
  echo "ERROR: truenas.names.posix_colon_rename_target FAILED"; tail -80 /var/log/samba4/smbd.log; exit 1
fi
# A POSIX name has no 8.3 name. A POSIX create overwrote another file here.
if tn_torture //127.0.0.1/zposix -U 'smbtest%testpass123' \
     truenas.names.posix_alt_name truenas.names.posix_short_name_create \
     truenas.names.posix_short_name_search; then
  echo "truenas.names 8.3 name tests for POSIX clients PASSED"
else
  echo "ERROR: truenas.names 8.3 name tests for POSIX clients FAILED"; tail -80 /var/log/samba4/smbd.log; exit 1
fi

echo "=========================================="
echo "SMB3 POSIX extensions and reparse points (upstream's python tests)"
echo "=========================================="
# The package has samba.tests. smb3unix expects the RID 1000 for the user,
# which the first user of the passdb has.
if SERVER=127.0.0.1 SERVER_IP=127.0.0.1 DOMAIN=WORKGROUP \
   USERNAME=smbtest PASSWORD=testpass123 \
   SAMSID="$(net getlocalsid | awk '{ print $NF }')" \
   SMB_CONF_PATH=/etc/smb4.conf SERVERCONFFILE=/etc/smb4.conf PREFIX=/tank/unix \
   python3 - samba.tests.smb3unix samba.tests.reparsepoints <<'PY'
import sys
import unittest

SKIP = {
    # Samba sets no reparse point on a directory (selftest/knownfail.d/reparse)
    "test_create_reparse_directory",
    "test_create_reparse_nonempty_directory",
    # These make the fifo and the socket with SMB1
    "test_fifo_reparse",
    "test_sock_reparse",
    # It expects an allocation size of 4096 bytes
    "test_posix_perm_files",
}


def name(test):
    return test.id().rpartition(".")[2]


def tests_of(suite):
    for t in suite:
        if isinstance(t, unittest.TestSuite):
            yield from tests_of(t)
        else:
            yield t


tests = list(tests_of(
    unittest.defaultTestLoader.loadTestsFromNames(sys.argv[1:])))
gone = SKIP - {name(t) for t in tests}
if gone:
    sys.exit(f"not in the tests any more: {sorted(gone)}")
result = unittest.TextTestRunner(stream=sys.stdout, verbosity=2).run(
    unittest.TestSuite(t for t in tests if name(t) not in SKIP))
sys.exit(not result.wasSuccessful() or bool(result.skipped))
PY
then
  echo "samba.tests PASSED"
else
  echo "ERROR: samba.tests FAILED"; tail -80 /var/log/samba4/smbd.log; exit 1
fi

echo "=========================================="
echo "vfs_worm (truenas.worm)"
echo "=========================================="
if tn_torture //127.0.0.1/zworm -U 'smbtest%testpass123' \
     --option='torture:worm_grace=1' truenas.worm; then
  echo "truenas.worm suite PASSED"
else
  echo "ERROR: truenas.worm suite FAILED"; tail -80 /var/log/samba4/smbd.log; exit 1
fi

echo "=========================================="
echo "MS-FSA tests of the Microsoft File Server suite (truenas.msfsa)"
echo "=========================================="
# Run the suite signed, then encrypted.
for opt in clientsigning=required clientsmbencrypt=required; do
  if tn_torture //127.0.0.1/zmsfsa -U 'smbtest%testpass123' \
       --option="$opt" truenas.msfsa; then
    echo "truenas.msfsa suite PASSED ($opt)"
  else
    echo "ERROR: truenas.msfsa suite FAILED ($opt)"; tail -80 /var/log/samba4/smbd.log; exit 1
  fi
done

echo "=========================================="
echo "Per-user dataset auto-creation + ACL inheritance (fruit + ixnas stack)"
echo "=========================================="
# Regression guard for zfs_core's connect-time ACL inheritance with vfs_fruit in
# the stack. Connecting to [zhome] makes zfs_core create tank/home/smbtest via
# libzfs and run zfs_inherit_acls(parent=tank/home, child=smbtest). That helper
# stats the just-created child; with fruit's cwd_fsp-relative stat and the
# connection's not-yet-valid cwd_fsp that failed EBADF -> ACCESS_DENIED, so a
# successful connect + dataset creation here already gates the fix.
zfs destroy -r tank/home/smbtest 2>/dev/null || true

# Seed the parent dataset with a DISTINCTIVE inheritable ACE (named user root,
# file+dir inherit) so the inheritance check proves the child got *this* entry,
# not merely that it has some non-trivial ACL. owner@/group@/everyone@ are made
# inheritable too so the auto-created child stays traversable by its owner.
# truenas_setfacl/getfacl come from truenas_pyos, installed best-effort by the
# ixnas section above; if absent, the connect+create assertions still run.
MARKER_SET=0
if command -v truenas_setfacl >/dev/null 2>&1; then
  if truenas_setfacl -m 'owner@:full_set:fd:allow,group@:modify_set:fd:allow,everyone@:modify_set:fd:allow,user:0:modify_set:fd:allow' /tank/home; then
    MARKER_SET=1
    echo "seeded inheritable ACL on /tank/home:"; truenas_getfacl -n /tank/home || true
  else
    echo "WARN: could not seed inheritable ACL on /tank/home"
  fi
fi

smbclient //127.0.0.1/zhome -U 'smbtest%testpass123' -c 'ls' \
  || { echo "ERROR: connect to [zhome] failed -- zfs_inherit_acls EBADF regression under fruit?"; tail -80 /var/log/samba4/smbd.log; exit 1; }

if zfs list -H -o name tank/home/smbtest >/dev/null 2>&1; then
  echo "zfs_core auto-created tank/home/smbtest (fruit + ixnas in stack)"
else
  echo "ERROR: zfs_core did not create tank/home/smbtest"; zfs list -r tank/home; exit 1
fi
home_owner="$(stat -c %U /tank/home/smbtest 2>/dev/null || echo '?')"
if [ "$home_owner" = "smbtest" ]; then
  echo "auto-created dataset owned by connecting user: smbtest"
else
  echo "ERROR: tank/home/smbtest owner is [$home_owner], expected smbtest"; exit 1
fi

# Explicit ACL inheritance check: the auto-created child dataset must carry the
# parent's distinctive inheritable named ACE (user:0). truenas_getfacl -j emits
# per-ACE {who, perms[], flags[], type} using truenas_os NFS4Flag names, so we
# look for who=user:0 still flagged inheritable (FILE_INHERIT/DIRECTORY_INHERIT).
# A freshly created ZFS dataset has only a trivial owner@/group@/everyone@ ACL,
# so a named user:0 entry can only be there because it was inherited from the
# parent -- that presence is the proof of inheritance. We deliberately do NOT
# require the per-ACE INHERITED flag: the ixnas backend maps the parent ACL into
# a security descriptor without SEC_DESC_DACL_AUTO_INHERITED, so Samba's
# se_create_child_secdesc() never stamps SEC_ACE_FLAG_INHERITED_ACE onto the
# propagated ACEs (that round-trip lives only in the nfs4acl_xattr backend).
if [ "$MARKER_SET" = 1 ]; then
  echo "on-disk ACL of auto-created dataset:"; truenas_getfacl -n /tank/home/smbtest || true
  if truenas_getfacl -j -n /tank/home/smbtest | python3 -c '
import sys, json
acl = json.loads(sys.stdin.read())
inh = [a for a in acl["aces"] if a["who"] == "user:0"
       and ({"FILE_INHERIT", "DIRECTORY_INHERIT"} & set(a["flags"]))]
assert not acl["trivial"], "child dataset ACL is trivial; nothing was inherited"
assert inh, "parent inheritable ACE absent on child: " + json.dumps(acl["aces"])
print("inherited ACE present on child:", inh[0])
'; then
    echo "explicit ACL inheritance verified on auto-created dataset"
  else
    echo "ERROR: auto-created dataset did not inherit parent ACL"; tail -80 /var/log/samba4/smbd.log; exit 1
  fi
else
  echo "WARN: truenas_pyos/truenas_setfacl unavailable; skipped explicit ACL-inheritance assertion (connect+create still gated above)"
fi

echo "=========================================="
echo "Per-user recycle bin (truenas_recycle): POSIX + NFSv4"
echo "=========================================="
# Delete a file over SMB and prove truenas_recycle moved it into the per-user
# bin <share>/.recycle/<user>/; that the bin was created (under become_root)
# owned by the connecting user while the shared .recycle parent stays root-owned;
# and that recycle:keeptree preserved the sub-path. Run on both ACL flavours.
# The NFSv4 dataset is aclmode=restricted, where a chmod of the inherited ACL
# would EPERM -- a correctly ACL'd bin there proves recycle set the descriptor
# via an ACL set, not a chmod.
recycle_smoke() {
  local share="$1" root="$2" flavour="$3"
  local bin="$root/.recycle/smbtest"
  echo "--- [$share] $flavour ($root) ---"
  rm -rf "$root/.recycle" "$root/sub" 2>/dev/null || true

  echo "recycle-me" > /tmp/rec.txt
  smbclient "//127.0.0.1/$share" -U 'smbtest%testpass123' \
    -c 'put /tmp/rec.txt top.txt; rm top.txt' \
    || { echo "ERROR: [$share] top-level put/rm failed"; tail -60 /var/log/samba4/smbd.log; exit 1; }
  test -f "$bin/top.txt" \
    || { echo "ERROR: [$share] top.txt not recycled to $bin/"; ls -laR "$root/.recycle" 2>/dev/null; tail -40 /var/log/samba4/smbd.log; exit 1; }

  smbclient "//127.0.0.1/$share" -U 'smbtest%testpass123' \
    -c 'mkdir sub; put /tmp/rec.txt sub\deep.txt; rm sub\deep.txt' \
    || { echo "ERROR: [$share] keeptree put/rm failed"; exit 1; }
  test -f "$bin/sub/deep.txt" \
    || { echo "ERROR: [$share] keeptree file not recycled to $bin/sub/"; ls -laR "$root/.recycle"; exit 1; }

  local bin_owner parent_owner
  bin_owner="$(stat -c %U "$bin")"
  parent_owner="$(stat -c %U "$root/.recycle")"
  [ "$bin_owner" = "smbtest" ] \
    || { echo "ERROR: [$share] bin owner [$bin_owner] != smbtest"; exit 1; }
  [ "$parent_owner" = "root" ] \
    || { echo "ERROR: [$share] .recycle parent owner [$parent_owner] != root"; exit 1; }
  echo "  [$share] recycled top-level + keeptree; bin owned by smbtest, parent by root"
}

recycle_smoke zrecp /tank/recp POSIX

# Seed the NFSv4 share root with a distinctive inheritable ACL so the shared
# .recycle parent inherits it (recycle no longer hardcodes a grant). everyone@
# is made inheritable so the connecting user can traverse to its bin; user:0 is
# the distinctive marker asserted on .recycle afterwards. Best-effort:
# truenas_setfacl comes from truenas_pyos (installed by the ixnas section).
REC_INHERIT=0
if command -v truenas_setfacl >/dev/null 2>&1; then
  if truenas_setfacl -m 'owner@:full_set:fd:allow,group@:modify_set:fd:allow,everyone@:modify_set:fd:allow,user:0:modify_set:fd:allow' /tank/recn; then
    REC_INHERIT=1
    echo "seeded inheritable ACL on /tank/recn:"; truenas_getfacl -n /tank/recn || true
  fi
fi

recycle_smoke zrecn /tank/recn NFSv4-restricted

# The shared .recycle parent must carry the share root's inherited ACL (proof
# recycle inherits rather than granting world): look for the distinctive user:0
# marker still flagged inheritable on .recycle itself.
if [ "$REC_INHERIT" = 1 ]; then
  echo "--- [zrecn] .recycle inherited from share root ---"
  truenas_getfacl -n /tank/recn/.recycle || true
  if truenas_getfacl -j -n /tank/recn/.recycle | python3 -c '
import sys, json
acl = json.loads(sys.stdin.read())
inh = [a for a in acl["aces"] if a["who"] == "user:0"
       and ({"FILE_INHERIT", "DIRECTORY_INHERIT"} & set(a["flags"]))]
assert inh, "shared .recycle did not inherit share-root ACE: " + json.dumps(acl["aces"])
# A: the seed put everyone@/group@/user:0 :modify (write) here; the parent
# lockdown must have stripped every non-owner ALLOW ACE to read+traverse.
WRITE = {"WRITE_DATA", "APPEND_DATA", "WRITE_NAMED_ATTRS", "WRITE_ATTRIBUTES",
         "DELETE_CHILD", "WRITE_ACL", "WRITE_OWNER"}
writable = [a for a in acl["aces"]
            if a["type"] == "allow" and a["who"] != "owner@"
            and (WRITE & set(a["perms"]))]
assert not writable, "shared .recycle grants write to a non-owner: " + json.dumps(writable)
print("inherited ACE on .recycle:", inh[0]["who"], "| non-owner write stripped: ok")
'; then
    echo "  [zrecn] .recycle inherited the share-root ACL"
  else
    echo "ERROR: [zrecn] .recycle did not inherit the share-root ACL"; exit 1
  fi
fi

# NFSv4: the per-user bin must carry an inheritable ALLOW entry for the user
# (best-effort; truenas_getfacl comes from truenas_pyos, installed by the ixnas
# section). A non-trivial ACL with an inheritable user ACE proves the descriptor
# was set through the stack under aclmode=restricted.
if command -v truenas_getfacl >/dev/null 2>&1; then
  echo "--- [zrecn] per-user bin ACL (NFSv4) ---"
  truenas_getfacl -n /tank/recn/.recycle/smbtest || true
  if truenas_getfacl -j -n /tank/recn/.recycle/smbtest | python3 -c '
import sys, json
acl = json.loads(sys.stdin.read())
assert not acl["trivial"], "bin ACL is trivial; ACL set did not take"
uinh = [a for a in acl["aces"]
        if (a["who"] == "owner@" or a["who"].startswith("user:"))
        and a["type"] == "allow"
        and {"FILE_INHERIT", "DIRECTORY_INHERIT"} <= set(a["flags"])]
assert uinh, "no inheritable user ALLOW ACE on bin: " + json.dumps(acl["aces"])
ginh = [a for a in acl["aces"] if a["who"].startswith("group:")
        and a["type"] == "allow"
        and {"FILE_INHERIT", "DIRECTORY_INHERIT"} <= set(a["flags"])]
print("inheritable user ACE:", uinh[0]["who"],
      "| inheritable group (admins) ACE:", ginh[0]["who"] if ginh else "(none)")
'; then
    echo "  [zrecn] bin ACL verified under aclmode=restricted"
  else
    echo "ERROR: [zrecn] bin ACL missing inheritable user entry"; exit 1
  fi
else
  echo "WARN: truenas_getfacl unavailable; skipped NFSv4 bin-ACL assertion (recycle behaviour still gated above)"
fi

# Nested child dataset: a delete on tank/recn/child is on a *different mount*
# than the share root, so a single share-root bin would EXDEV-purge it. It must
# instead recycle into the child dataset's own bin, and must not touch the
# child dataset root (the mountpoint) itself.
echo "--- [zrecn] nested child dataset (cross-dataset recycle) ---"
rm -rf /tank/recn/child/.recycle 2>/dev/null || true
echo recycle-me > /tmp/rec.txt
smbclient //127.0.0.1/zrecn -U 'smbtest%testpass123' \
  -c 'put /tmp/rec.txt child\nested.txt; rm child\nested.txt' \
  || { echo "ERROR: [zrecn] child-dataset put/rm failed"; tail -40 /var/log/samba4/smbd.log; exit 1; }
test -f /tank/recn/child/.recycle/smbtest/nested.txt \
  || { echo "ERROR: [zrecn] child-dataset file not recycled to its own bin (EXDEV purge?)"; ls -laR /tank/recn/child/.recycle 2>/dev/null; ls -la /tank/recn/child; exit 1; }
test ! -e /tank/recn/.recycle/smbtest/nested.txt \
  || { echo "ERROR: [zrecn] child-dataset file wrongly targeted the share-root bin"; exit 1; }
# the child dataset root (mountpoint) must be left untouched, not relocked read-only
cm="$(stat -c %A /tank/recn/child)"
[ "${cm:8:1}" = "w" ] \
  || { echo "ERROR: [zrecn] child dataset root relocked read-only ($cm) -- recycle touched the mountpoint!"; exit 1; }
echo "  [zrecn] child-dataset file recycled to /tank/recn/child/.recycle/smbtest/ (own mount); mountpoint untouched"

# POSIX: the bin should carry a default (inheritable) ACL, so keeptree subdirs
# and the files moved in inherit the owner's access.
echo "--- [zrecp] per-user bin ACL (POSIX) ---"
getfacl -p /tank/recp/.recycle/smbtest 2>/dev/null || true
if getfacl -p /tank/recp/.recycle/smbtest 2>/dev/null | grep -qE '^default:'; then
  echo "  [zrecp] bin has an inheritable (default) POSIX ACL"
else
  echo "ERROR: [zrecp] bin lacks a default (inheritable) POSIX ACL"; exit 1
fi

# AD layout (.recycle/%D/%U): two shared parents above the per-user leaf. On a
# POSIX share root with nothing to inherit, both shared parents must land at the
# read-only floor (no group/other write) and stay root-owned, while the leaf is
# owned by the connecting user. %D resolves to the workgroup, so discover the
# recycled path by search rather than hardcoding it.
echo "--- [zrecad] AD layout (.recycle/%D/%U), POSIX ---"
rm -rf /tank/recad/.recycle 2>/dev/null || true
echo recycle-me > /tmp/rec.txt
smbclient //127.0.0.1/zrecad -U 'smbtest%testpass123' \
  -c 'put /tmp/rec.txt top.txt; rm top.txt' \
  || { echo "ERROR: [zrecad] put/rm failed"; tail -60 /var/log/samba4/smbd.log; exit 1; }
found="$(find /tank/recad/.recycle -type f -name top.txt 2>/dev/null | head -1)"
[ -n "$found" ] \
  || { echo "ERROR: [zrecad] file not recycled under .recycle/<domain>/<user>/"; ls -laR /tank/recad/.recycle 2>/dev/null; exit 1; }
leaf_dir="$(dirname "$found")"           # .recycle/<dom>/smbtest
dom_dir="$(dirname "$leaf_dir")"         # .recycle/<dom>
rec_dir="$(dirname "$dom_dir")"          # .recycle
[ "$rec_dir" = /tank/recad/.recycle ] \
  || { echo "ERROR: [zrecad] unexpected recycle depth for $found"; exit 1; }
for d in "$rec_dir" "$dom_dir"; do
  m="$(stat -c %A "$d")"; o="$(stat -c %U "$d")"
  # "other" (index 8 of e.g. "drwxrwxr-x") is the class regular users fall into
  # for a root:root dir, so no other-write == no regular user can write the
  # shared parent. The group bits (index 5) are the POSIX ACL *mask*, not the
  # real group perm, so they are not a reliable signal here -- the NFSv4 test
  # checks the full ACL for non-owner writes.
  [ "${m:8:1}" = "-" ] || { echo "ERROR: [zrecad] shared parent $d is other-writable ($m)"; exit 1; }
  [ "$o" = root ] || { echo "ERROR: [zrecad] shared parent $d not root-owned ($o)"; exit 1; }
done
[ "$(stat -c %U "$leaf_dir")" = smbtest ] \
  || { echo "ERROR: [zrecad] leaf $leaf_dir not owned by smbtest"; exit 1; }
echo "  [zrecad] recycled to $found; both shared parents read-only+root, leaf owned by smbtest"

echo "=========================================="
echo "Upstream SMB2 protocol regression"
echo "=========================================="
# Upstream suites that pass cleanly, on the plain ZFS share [zvanilla] or on the
# production stack of [smb3_posix_share], which has streams and an ACL backend.
# The broader smb2.* set (create/rename/dir/lock/read/rw/getinfo/setinfo/
# compound_async/notify/fileid/name-mangling/charset) is deferred: those assume
# Samba's selftest reference share and an extensive per-test knownfail list,
# which is out of scope for this smoke test.
# Each suite runs independently; the step fails if any regress.
SMB2_SUITES="smb2.compound_find smb2.sharemode smb2.deny \
smb2.ioctl.copy_chunk_simple smb2.ioctl.copy_chunk_multi smb2.ioctl.copy_chunk_tiny \
smb2.lease.breaking-compound-logoff smb2.multichannel.leases.closed_channel"
SMB2_STACK_SUITES="smb2.compound smb2.delete-on-close-perms smb2.mkdir \
smb2.openattr smb2.tcon"
smb2_fail=0
smb2_suite() {
  # suite $2 on share $1
  if "$SMBTORTURE" "//127.0.0.1/$1" -U 'smbtest%testpass123' "$2" \
       >"/tmp/tort-$2.log" 2>&1; then
    echo "  PASS $2 on [$1]"
  else
    echo "  FAIL $2 on [$1]"; smb2_fail=$((smb2_fail + 1))
    # Surface every failing subtest (a blind tail misses failures that scroll
    # off when later subtests in the same suite pass).
    grep -A2 -E '^(failure|error):' "/tmp/tort-$2.log" | head -60
  fi
}
set +e
for s in $SMB2_SUITES; do smb2_suite zvanilla "$s"; done
for s in $SMB2_STACK_SUITES; do smb2_suite smb3_posix_share "$s"; done
# These need leases, which [smb3_posix_share] does not grant.
for s in open2 reopen-rh reopen-rwh; do
  smb2_suite zmsfsa "smb2.durable-open.$s-lease-breaking"
done
set -e
if [ "$smb2_fail" -ne 0 ]; then
  echo "ERROR: $smb2_fail upstream smb2 suite(s) failed"; exit 1
fi
echo "all upstream smb2 suites passed"

echo "=========================================="
echo "SMB auditing (truenas_audit)"
echo "=========================================="
AUDIT_LOG=/var/log/samba4/truenas_audit.log
if tn_torture //127.0.0.1/zaudit -U 'smbtest%testpass123' \
     --option=torture:audit_log="$AUDIT_LOG" \
     --option=torture:audit_ignored_share=zaudit_ignored \
     --option=torture:audit_watched_share=zaudit_watched \
     truenas.audit; then
  echo "truenas.audit suite PASSED"
else
  echo "ERROR: truenas.audit suite FAILED"; tail -80 /var/log/samba4/smbd.log; exit 1
fi

# The default (syslog) backend's records reach the journal.
if command -v journalctl >/dev/null 2>&1; then
  since="$(date '+%Y-%m-%d %H:%M:%S')"
  sleep 1
  echo audit-syslog > /tmp/audit-syslog.txt
  smbclient //127.0.0.1/zaudit_syslog -U 'smbtest%testpass123' \
    -c 'put /tmp/audit-syslog.txt syslog.txt; rm syslog.txt' \
    || { echo "ERROR: put/rm on [zaudit_syslog] failed"; tail -40 /var/log/samba4/smbd.log; exit 1; }
  sleep 2
  journalctl -t TNAUDIT_SMB --since "$since" -o cat --no-pager \
    >/tmp/audit-syslog.log 2>&1 || true
  if python3 - /tmp/audit-syslog.log <<'PY'
import json, sys
events = set()
for line in open(sys.argv[1]):
    if not line.startswith('@cee:'):
        continue
    rec = json.loads(line[len('@cee:'):])['TNAUDIT']
    if json.loads(rec['svc_data'])['service'] == 'zaudit_syslog':
        events.add(rec['event'])
missing = {'CONNECT', 'CREATE', 'WRITE', 'CLOSE', 'UNLINK'} - events
assert not missing, 'not in the journal: %s (found %s)' % (sorted(missing),
                                                         sorted(events))
print('syslog backend records in the journal:', ' '.join(sorted(events)))
PY
  then
    echo "syslog backend PASSED"
  else
    echo "ERROR: syslog backend records missing from the journal"
    tail -20 /tmp/audit-syslog.log; exit 1
  fi
else
  echo "WARN: no journalctl; skipping the syslog backend check"
fi

# Upstream smb2.* subtests that pass on [zaudit_ref] must pass on [zaudit].
# A differing suite is rerun once to rule out flakes.
AUDIT_DIFF_SUITES="smb2.compound smb2.compound_async smb2.compound_find \
smb2.create smb2.rename smb2.streams smb2.delete-on-close-perms smb2.setinfo \
smb2.dosmode smb2.getinfo smb2.rw smb2.ioctl smb2.sharemode smb2.timestamps \
smb2.maximum_allowed smb2.durable-open"
audit_passed() {
  # the subtests of suite $2 that pass on share $1
  "$SMBTORTURE" "//127.0.0.1/$1" -U 'smbtest%testpass123' "$2" \
    >"/tmp/tort-$1-$2.log" 2>&1
  sed -n -E 's/^success: ([^ ]+).*/\1/p' "/tmp/tort-$1-$2.log" | sort -u
}
audit_diff_fail=0
audit_ref_passed=0
set +e
for s in $AUDIT_DIFF_SUITES; do
  ref="$(audit_passed zaudit_ref "$s")"
  if [ -z "$ref" ]; then
    echo "  skip $s: nothing passes on [zaudit_ref]"
    continue
  fi
  audit_ref_passed=$((audit_ref_passed + $(echo "$ref" | grep -c .)))
  aud="$(audit_passed zaudit "$s")"
  lost="$(comm -23 <(echo "$ref") <(echo "$aud"))"
  if [ -n "$lost" ]; then
    aud="$(audit_passed zaudit "$s")"
    lost="$(comm -23 <(echo "$ref") <(echo "$aud"))"
  fi
  if [ -n "$lost" ]; then
    echo "  FAIL $s: passes without truenas_audit, fails with it:"
    echo "$lost" | sed 's/^/    /'
    grep -A3 -E '^(failure|error):' "/tmp/tort-zaudit-$s.log" | head -40
    audit_diff_fail=$((audit_diff_fail + 1))
  else
    echo "  same $s ($(echo "$aud" | grep -c .) passed)"
  fi
done
set -e
if [ "$audit_ref_passed" -eq 0 ]; then
  echo "ERROR: no upstream smb2 subtest passes on [zaudit_ref]"; exit 1
fi
if [ "$audit_diff_fail" -ne 0 ]; then
  echo "ERROR: truenas_audit changed the results of $audit_diff_fail suite(s)"; exit 1
fi
echo "upstream smb2 suites behave the same with truenas_audit ($audit_ref_passed subtests compared)"

# Every record is well-formed, none names an smbd temporary name, and every
# event but SET_QUOTA occurs.
python3 - "$AUDIT_LOG" <<'PY' || { echo "ERROR: bad records in $AUDIT_LOG"; exit 1; }
import collections, json, sys
EVENTS = {'CONNECT', 'DISCONNECT', 'CREATE', 'CLOSE', 'READ', 'WRITE',
          'OFFLOAD_READ', 'OFFLOAD_WRITE', 'SET_ACL', 'RENAME', 'UNLINK',
          'FSCTL', 'SET_ATTR', 'SET_QUOTA'}
KEYS = {'aid', 'vers', 'time', 'addr', 'user', 'sess', 'svc', 'event',
        'success', 'svc_data', 'event_data'}
counts = collections.Counter()
for n, line in enumerate(open(sys.argv[1]), 1):
    line = line.strip()
    if not line.startswith('{'):
        continue
    rec = json.loads(line)
    assert KEYS <= rec.keys(), 'line %d lacks %s' % (n, sorted(KEYS - rec.keys()))
    assert rec['event'] in EVENTS, 'line %d: unknown event %s' % (n, rec['event'])
    json.loads(rec['svc_data'])
    json.loads(rec['event_data'])
    assert '.::TMPNAME:' not in rec['event_data'], 'line %d: %s' % (n, line)
    counts[rec['event']] += 1
missing = (EVENTS - {'SET_QUOTA'}) - counts.keys()
assert not missing, 'no %s records' % sorted(missing)
print('records in the audit log:', dict(sorted(counts.items())))
PY
echo "audit log records OK"

echo "=========================================="
echo "ctdb Python bindings (pyctdb) on a local ctdb cluster"
echo "=========================================="
# The tests start their own cluster: two ctdbd daemons on loopback addresses
# in ctdb's test mode, which keeps all of their files in one directory. That
# takes no ZFS and no smbd, and leaves /etc/ctdb and /run/ctdb alone. Two
# nodes rather than one, so that there is a node that is not the leader, the
# leader can change, and a recovery has somewhere to copy records to;
# PYCTDB_TEST_NODES=1 runs the tests that can do without. The tests are not
# installed, so they come from the source tree that qemu-3-install.sh copied in.
PYCTDB_TESTS=/home/debian/samba/ctdb/pyclient/tests
PYCTDB_TEST_DIR=/var/tmp/pyctdb-test
test -f "$PYCTDB_TESTS/test_pyctdb.py" \
  || { echo "ERROR: pyctdb tests not found in $PYCTDB_TESTS"; exit 1; }
if PYCTDB_TEST_NODES=2 PYCTDB_TEST_DIR="$PYCTDB_TEST_DIR" \
     python3 "$PYCTDB_TESTS/test_pyctdb.py" -v </dev/null; then
  echo "pyctdb tests PASSED"
else
  echo "ERROR: pyctdb tests FAILED"
  tail -n 60 "$PYCTDB_TEST_DIR"/node.*/log.ctdb 2>/dev/null || true
  exit 1
fi

echo "=========================================="
echo "Check smbd log for module-load errors"
echo "=========================================="
if grep -Ei 'error loading module|failed to load|PANIC|smb_panic' /var/log/samba4/smbd.log; then
  echo "ERROR: smbd reported module/load failures"; exit 1
fi
grep -i 'vfs' /var/log/samba4/smbd.log | tail -20 || true

echo "=========================================="
echo "Samba smoke test PASSED"
echo "=========================================="
REMOTE_SCRIPT

TEST_EXIT_CODE=$?
echo "$TEST_EXIT_CODE" > /tmp/test-exitcode.txt
if [ "$TEST_EXIT_CODE" -eq 0 ]; then
  echo "All smoke tests passed!"
else
  echo "Smoke tests failed with exit code: $TEST_EXIT_CODE"
  exit "$TEST_EXIT_CODE"
fi
