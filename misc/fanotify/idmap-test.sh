#!/usr/bin/env bash
# idmapped mounts over the fanotify path, done the way containerd applies the `uidmap=`/`gidmap=`
# options the snapshotter returns under `remap_ids` (core/mount/mount_linux.go): an overlay's
# lowers are rewritten through a read-only, recursive, idmapped clone of their common directory,
# and the upper is a plain directory owned by the container's mapped root.
#
#   1. The daemon's EROFS mount, cloned through its parent dir (`daemons/<slug>/` in the
#      snapshotter), shows shifted owners and the same bytes, and reads through the clone still
#      raise pre-content events (the sparse cache fills).
#   2. An overlay with that lower and a chowned upper: a file the container's root creates is
#      owned by the mapped root on the host.
#   3. Plain ext4 layers: an idmapped clone of `snapshots/` serves the canonical lowers, while
#      the relative `l/<hash>` short links fail through a clone of `l/`, which is why idmapped
#      chains keep the long paths.
#
# Requirements: Linux >= 6.14, root, python3, nsenter, and
# ROOT on ext4 (not tmpfs). NYDUS_IMAGE and NYDUSD as in runtime-test.sh.
set -u
NI="${NYDUS_IMAGE:-$(command -v nydus-image || echo ./target/release/nydus-image)}"
ND="${NYDUSD:-$(command -v nydusd || echo ./target/release/nydusd)}"
ROOT="${ROOT:-/var/tmp/fan-idmap}"
LOG=$ROOT/nydusd.log
DAEMON="[s]ingleton --config $ROOT/config.json"
HOST_UID=100000
HOST_GID=200000

step() { echo; echo "### $* ###"; }
fail() { echo "FAIL: $*"; finish 1; }
HOLDER=""
finish() {
  step "cleanup"
  for m in "$ROOT/ovl" "$ROOT/plain-ovl" "$ROOT/clone" "$ROOT/snap-clone" "$ROOT/l-clone" "$ROOT/daemon/mnt"; do
    sudo umount "$m" 2>/dev/null
  done
  [ -n "$HOLDER" ] && kill "$HOLDER" 2>/dev/null
  sudo pkill -f "$DAEMON" 2>/dev/null
  sleep 1
  exit "${1:-0}"
}

# idmap_clone <source> <target> <userns pid>: open_tree(OPEN_TREE_CLONE | AT_RECURSIVE),
# mount_setattr(MOUNT_ATTR_IDMAP | MOUNT_ATTR_RDONLY, AT_RECURSIVE), move_mount, as containerd's
# IDMapMountWithAttrs does. The syscall numbers are the same on every architecture.
idmap_clone() {
  python3 -I - "$@" <<'EOF'
import ctypes, os, sys
src, dst, pid = sys.argv[1], sys.argv[2], sys.argv[3]
libc = ctypes.CDLL(None, use_errno=True)
OPEN_TREE_CLONE, OPEN_TREE_CLOEXEC, AT_RECURSIVE, AT_EMPTY_PATH = 1, 0o2000000, 0x8000, 0x1000
MOUNT_ATTR_RDONLY, MOUNT_ATTR_IDMAP, MS_PRIVATE = 0x1, 0x100000, 1 << 18
MOVE_MOUNT_F_EMPTY_PATH = 0x4
class Attr(ctypes.Structure):
    _fields_ = [("set", ctypes.c_uint64), ("clr", ctypes.c_uint64),
                ("propagation", ctypes.c_uint64), ("userns_fd", ctypes.c_uint64)]
def check(rc, what):
    if rc < 0:
        e = ctypes.get_errno(); sys.exit(f"{what}: {os.strerror(e)}")
    return rc
userns = os.open(f"/proc/{pid}/ns/user", os.O_RDONLY)
fd = check(libc.syscall(428, -100, src.encode(), OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_RECURSIVE), "open_tree")
attr = Attr(MOUNT_ATTR_IDMAP | MOUNT_ATTR_RDONLY, 0, MS_PRIVATE, userns)
check(libc.syscall(442, fd, b"", AT_EMPTY_PATH | AT_RECURSIVE, ctypes.byref(attr), ctypes.sizeof(attr)), "mount_setattr")
check(libc.syscall(429, fd, b"", -100, dst.encode(), MOVE_MOUNT_F_EMPTY_PATH), "move_mount")
EOF
}

owner() { stat -c '%u:%g' "$1"; }

step "reset"
for m in "$ROOT/ovl" "$ROOT/plain-ovl" "$ROOT/clone" "$ROOT/snap-clone" "$ROOT/l-clone" "$ROOT/daemon/mnt"; do
  sudo umount "$m" 2>/dev/null
done
sudo pkill -f "$DAEMON" 2>/dev/null
sleep 1
rm -rf "$ROOT"
mkdir -p "$ROOT"/{src/user,out,backend,stage,daemon/mnt,clone,upper,work,ovl}
command -v python3 >/dev/null || fail "python3 is required"

step "user namespace holder (0:$HOST_UID:65536 / 0:$HOST_GID:65536)"
# ctypes rather than `unshare --map-users`, whose syntax differs between util-linux releases.
python3 -I -c 'import ctypes, time; ctypes.CDLL(None).unshare(0x10000000); time.sleep(1e9)' &
HOLDER=$!
for _ in $(seq 50); do
  [ "$(readlink "/proc/$HOLDER/ns/user")" != "$(readlink /proc/self/ns/user)" ] && break; sleep 0.1
done
echo "0 $HOST_UID 65536" > "/proc/$HOLDER/uid_map" && echo "0 $HOST_GID 65536" > "/proc/$HOLDER/gid_map" \
  || fail "cannot map the holder's user namespace"
cat "/proc/$HOLDER/uid_map"

step "image with root-, user- and setuid-owned files"
yes IDMAP_FETCH_OK_0123456789 | head -n 8192 | tr -d '\n' > "$ROOT/src/root.txt"   # ~200 KiB
head -c 262144 /dev/urandom > "$ROOT/src/user/data.bin"
chown -R 1000:1000 "$ROOT/src/user"
printf '#!/bin/sh\n' > "$ROOT/src/suid"; chmod 4755 "$ROOT/src/suid"
SRC_ROOT=$(sha256sum "$ROOT/src/root.txt" | awk '{print $1}')
SRC_USER=$(sha256sum "$ROOT/src/user/data.bin" | awk '{print $1}')
"$NI" create --fs-version 6 --compressor none -B "$ROOT/out/bootstrap" -D "$ROOT/out" "$ROOT/src" \
  >/dev/null || fail "nydus-image create"
BLOB=$(ls "$ROOT/out" | grep -vE '^bootstrap' | head -1)
cp "$ROOT/out/$BLOB" "$ROOT/backend/$BLOB"
cp "$ROOT/out/bootstrap" "$ROOT/stage/bootstrap"
cat > "$ROOT/config.json" <<EOF
{ "blobs": [ {
  "type": "bootstrap", "id": "bootstrap1", "domain_id": "d1",
  "config": {
    "id": "factory1",
    "backend_type": "localfs",
    "backend_config": { "dir": "$ROOT/backend" },
    "cache_type": "fanotify",
    "cache_config": { "work_dir": "$ROOT/stage" },
    "metadata_path": "$ROOT/stage/bootstrap"
  } } ] }
EOF

step "serve it through the fanotify path at daemon/mnt"
sudo "$ND" singleton --config "$ROOT/config.json" \
  --fanotify "$ROOT/stage" --fanotify-mountpoint "$ROOT/daemon/mnt" --fanotify-threads 2 \
  --log-level info > "$LOG" 2>&1 &
for _ in $(seq 120); do grep -q " $ROOT/daemon/mnt erofs " /proc/mounts && break; sleep 1; done
grep -q " $ROOT/daemon/mnt erofs " /proc/mounts || { tail -20 "$LOG"; fail "EROFS not mounted"; }
BLOCKS_BEFORE=$(stat -c %b "$ROOT/stage/$BLOB.blob.data")

step "1. idmapped clone of daemon/ (containerd's overlay lower)"
idmap_clone "$ROOT/daemon" "$ROOT/clone" "$HOLDER" || fail "idmapped clone of the EROFS mount"
PASS=1
check() { if [ "$2" = "$3" ]; then echo "ok   $1: $2"; else echo "FAIL $1: got $2, want $3"; PASS=0; fi; }
check "root.txt owner" "$(owner "$ROOT/clone/mnt/root.txt")" "$HOST_UID:$HOST_GID"
check "user/data.bin owner" "$(owner "$ROOT/clone/mnt/user/data.bin")" "$((HOST_UID + 1000)):$((HOST_GID + 1000))"
check "suid mode" "$(stat -c %a "$ROOT/clone/mnt/suid")" "4755"
check "unmapped view owner" "$(owner "$ROOT/daemon/mnt/root.txt")" "0:0"
check "root.txt bytes" "$(sha256sum "$ROOT/clone/mnt/root.txt" | awk '{print $1}')" "$SRC_ROOT"
check "user/data.bin bytes" "$(sha256sum "$ROOT/clone/mnt/user/data.bin" | awk '{print $1}')" "$SRC_USER"
BLOCKS_AFTER=$(stat -c %b "$ROOT/stage/$BLOB.blob.data")
echo "cache blocks before=$BLOCKS_BEFORE after=$BLOCKS_AFTER"
[ "$BLOCKS_AFTER" -gt "$BLOCKS_BEFORE" ] || { echo "FAIL reads through the clone filled nothing"; PASS=0; }

step "2. overlay: idmapped lower + upper owned by the mapped root"
chown "$HOST_UID:$HOST_GID" "$ROOT/upper"
mount -t overlay overlay -o "lowerdir=$ROOT/clone/mnt,upperdir=$ROOT/upper,workdir=$ROOT/work" "$ROOT/ovl" \
  || fail "overlay over the idmapped EROFS clone"
nsenter --user="/proc/$HOLDER/ns/user" sh -c "id -u > '$ROOT/ovl/created' && id -u > '$ROOT/ovl/user/created'" \
  || { echo "FAIL container root cannot write"; PASS=0; }
check "file created by container root" "$(owner "$ROOT/upper/created")" "$HOST_UID:$HOST_GID"
check "container sees its root" "$(nsenter --user="/proc/$HOLDER/ns/user" stat -c %u:%g "$ROOT/ovl/root.txt")" "0:0"
umount "$ROOT/ovl"

step "3. plain layers: canonical lowers work, l/ short links do not"
mkdir -p "$ROOT"/plain/{snapshots/aaaa/fs,snapshots/bbbb/fs,l,upper,work,mnt} "$ROOT"/{snap-clone,l-clone,plain-ovl}
echo lower-a > "$ROOT/plain/snapshots/aaaa/fs/a"; echo lower-b > "$ROOT/plain/snapshots/bbbb/fs/b"
ln -s ../snapshots/aaaa/fs "$ROOT/plain/l/A"; ln -s ../snapshots/bbbb/fs "$ROOT/plain/l/B"
chown "$HOST_UID:$HOST_GID" "$ROOT/plain/upper"
idmap_clone "$ROOT/plain/snapshots" "$ROOT/snap-clone" "$HOLDER" || fail "idmapped clone of snapshots/"
if mount -t overlay overlay -o "lowerdir=$ROOT/snap-clone/aaaa/fs:$ROOT/snap-clone/bbbb/fs,upperdir=$ROOT/plain/upper,workdir=$ROOT/plain/work" "$ROOT/plain-ovl"; then
  check "canonical lower owner" "$(owner "$ROOT/plain-ovl/a")" "$HOST_UID:$HOST_GID"
  check "canonical lower bytes" "$(cat "$ROOT/plain-ovl/b")" "lower-b"
  umount "$ROOT/plain-ovl"
else
  echo "FAIL overlay over idmapped canonical lowers"; PASS=0
fi
idmap_clone "$ROOT/plain/l" "$ROOT/l-clone" "$HOLDER" || fail "idmapped clone of l/"
if mount -t overlay overlay -o "lowerdir=$ROOT/l-clone/A:$ROOT/l-clone/B,upperdir=$ROOT/plain/upper,workdir=$ROOT/plain/work" "$ROOT/plain-ovl" 2>/dev/null; then
  echo "FAIL overlay through cloned l/ links mounted; the canonical-lowers rule is stale"; PASS=0
  umount "$ROOT/plain-ovl"
else
  echo "ok   overlay through cloned l/ links fails, as expected"
fi

echo
if [ "$PASS" = 1 ]; then echo "==== IDMAPPED MOUNTS: PASS ===="; else echo "==== IDMAPPED MOUNTS: FAIL ===="; fi
finish $([ "$PASS" = 1 ] && echo 0 || echo 1)
