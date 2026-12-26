#!/usr/bin/env bash
# Block-device export verification.
# Builds a RAFS v6 image at BLOCK_SIZE, exports it with `nydus-image export --block` into a raw
# EROFS disk image, loop-mounts that image with the kernel EROFS driver and compares every file
# with its source. The kernel follows only block addresses and the device table here, so this
# catches layout errors that FUSE reads (chunk-table offsets) do not, and confirms that
# `nydus-image check` agrees with the kernel.
# It then mounts the image through the snapshotter's blockdev mount and checks ro,nosuid,nodev.
set -u
. "$(dirname "$0")/lib.sh"

# Requirements: Linux with EROFS, cargo, run as root (mount(2), loop devices). The kernel mounts block
# sizes up to its page size, so BLOCK_SIZE above the page size fails at mount time.
# Override via env, e.g. NYDUS_IMAGE=... ROOT=... BLOCK_SIZE=16384
NI="${NYDUS_IMAGE:-$(command -v nydus-image || echo ./target/release/nydus-image)}"
CARGO="${CARGO:-cargo}"
ROOT="${ROOT:-/var/tmp/export-block}"
BLOCK_SIZE="${BLOCK_SIZE:-4096}"
BATCH_SIZE="${BATCH_SIZE:-0}"      # pack small chunks into frames of up to this size; 0 packs none

step() { echo; echo "### $* ###"; }
cleanup() { sudo umount "$ROOT/mnt" 2>/dev/null; }
fail() { echo "FAIL: $*"; cleanup; exit 1; }

step "reset dirs"
cleanup
rm -rf "$ROOT"
mkdir -p "$ROOT"/{src/sub,out,mnt}

step "build source rootfs"
# A small file ahead of a large one: with block sizes above 4 KiB the large file's chunk starts
# behind block padding, which a 4 KiB-only layout misplaces.
head -c 5000 /dev/urandom > "$ROOT/src/a-small.bin"
head -c 200000 /dev/urandom > "$ROOT/src/b-large.bin"
yes EXPORT_BLOCK_OK_0123456789ABCDEF | tr -d '\n' | head -c $((32 * 4096)) > "$ROOT/src/hello.txt"
echo "subdir-small-file-marker" > "$ROOT/src/sub/small.txt"
# Enough dirents to fill several directory blocks at every block size, so name offsets reach
# past 4096 within a block.
mkdir -p "$ROOT/src/many"
for i in $(seq 1 1400); do : > "$ROOT/src/many/$(printf '%040d' "$i")"; done

step "nydus-image create (RAFS v6, compressor none, block-size $BLOCK_SIZE, batch-size $BATCH_SIZE)"
"$NI" create --fs-version 6 --compressor none --block-size "$BLOCK_SIZE" --batch-size "$BATCH_SIZE" \
  -B "$ROOT/out/bootstrap" -D "$ROOT/out" "$ROOT/src" || fail "nydus-image create"
"$NI" check -B "$ROOT/out/bootstrap" --blob-dir "$ROOT/out" >/dev/null || fail "nydus-image check"

step "nydus-image export --block"
"$NI" export --block --bootstrap "$ROOT/out/bootstrap" --localfs-dir "$ROOT/out" \
  --output "$ROOT/disk.img" || fail "nydus-image export --block"
ls -la "$ROOT/disk.img"
# Padded so a file-backed mount of it never ends inside a page (partial-folio EROFS bug).
[ $(( $(stat -c %s "$ROOT/disk.img") % 65536 )) -eq 0 ] || fail "export is not a 64 KiB multiple"

step "loop-mount the exported image"
sudo mount -t erofs -o loop,ro "$ROOT/disk.img" "$ROOT/mnt" || fail "EROFS loop mount"
mount | grep -F "$ROOT/mnt type erofs"

step "compare file contents"
SRC_SUMS=$(cd "$ROOT/src" && find . -type f | sort | xargs sha256sum)
MNT_SUMS=$(cd "$ROOT/mnt" && find . -type f | sort | xargs sha256sum 2>&1)
echo "$MNT_SUMS"
if [ "$SRC_SUMS" = "$MNT_SUMS" ]; then
  cleanup
  step "snapshotter blockdev mount flags (ro,nosuid,nodev)"
  NYDUS_E2E_ROOT="$ROOT" run_one_test "blockdev EROFS mount flags" \
    "$CARGO" test -p nydus-snapshotter --lib daemon::tests::blockdev_erofs_mount_is_nosuid_nodev -- --ignored --exact --nocapture
  echo; echo "==== EXPORT BLOCK ($BLOCK_SIZE): PASS (reads match source) ===="
  exit 0
fi
diff <(echo "$SRC_SUMS") <(echo "$MNT_SUMS")
echo; echo "==== EXPORT BLOCK ($BLOCK_SIZE): FAIL ===="
cleanup; exit 1
