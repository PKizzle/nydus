#!/usr/bin/env bash
# A nydus bootstrap layer that was just committed survives a power cut: runs the root-only
# `commit_a_bootstrap_layer` test on an ext4 of its own, shuts that file system down without
# flushing anything, mounts it again and compares the bootstrap.
#
# Needs root, loop devices, python3 and cargo.
set -u
. "$(dirname "$0")/lib.sh"
CARGO="${CARGO:-cargo}"
ROOT="${ROOT:-/var/tmp/power-cut}"

fail(){ echo "FAIL: $*"; exit 1; }

umount "$ROOT/fs" 2>/dev/null
rm -rf "$ROOT"; mkdir -p "$ROOT/fs"
truncate -s 256M "$ROOT/img"; mkfs.ext4 -q -F "$ROOT/img" || fail "mkfs.ext4"
mount -o loop "$ROOT/img" "$ROOT/fs" || fail "mount"
head -c 1048576 /dev/urandom > "$ROOT/bootstrap"

NYDUS_E2E_ROOT="$ROOT" run_one_test "commit" \
  "$CARGO" test -p nydus-snapshotter --lib overlay::tests::commit_a_bootstrap_layer -- --ignored --exact --nocapture
# EXT4_IOC_SHUTDOWN with EXT4_GOING_FLAGS_NOLOGFLUSH: what is not on the disk by now is lost.
python3 - "$ROOT/fs" <<'EOF' || fail "shut down $ROOT/fs"
import fcntl, os, struct, sys
fcntl.ioctl(os.open(sys.argv[1], os.O_RDONLY), 0x8004587D, struct.pack("I", 2))
EOF
umount "$ROOT/fs" || fail "umount"
mount -o loop "$ROOT/img" "$ROOT/fs" || fail "mount after the cut"
BOOT=$(find "$ROOT/fs/snapshots" -name image.boot)
cmp "$ROOT/bootstrap" "$BOOT" || fail "the committed bootstrap is damaged"
umount "$ROOT/fs"
echo "==== POWER CUT: PASS ===="
