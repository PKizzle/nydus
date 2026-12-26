#!/usr/bin/env bash
# Images rebuilt by `nydus-image optimize` (`nydusify convert --prefetch-patterns`) read back.
# Optimizes a RAFS v6 image for a list that names a file, a directory, a file below it and a path
# the image lacks, and compares every file with its source through each driver: fanotify, FUSE and
# a block device exported by `nydus-image export --block`. A list without any data is refused.
set -u

# Requirements: Linux >= 6.14 with CONFIG_FANOTIFY_ACCESS_PERMISSIONS=y, FUSE, run as root, and
# ROOT on a fs that supports fanotify pre-content (ext4 works; tmpfs returns ENOTSUP).
# Override via env, e.g. NYDUS_IMAGE=... NYDUSD=... ROOT=...
NI="${NYDUS_IMAGE:-$(command -v nydus-image || echo ./target/release/nydus-image)}"
ND="${NYDUSD:-$(command -v nydusd || echo ./target/release/nydusd)}"
ROOT="${ROOT:-/var/tmp/prefetch-optimize}"   # must NOT be tmpfs

FAILURES=0
NYDUSD_PID=
step() { echo; echo "### $* ###"; }
unmount() {
  umount "$ROOT/mnt" 2>/dev/null
  if [ -n "$NYDUSD_PID" ]; then kill "$NYDUSD_PID" 2>/dev/null; wait "$NYDUSD_PID" 2>/dev/null; fi
  NYDUSD_PID=
}
fail() { echo "FAIL: $*"; tail -20 "$ROOT/nydusd.log" 2>/dev/null; unmount; exit 1; }
mounted() { # <driver>: waits for the mount, compares it with the source and unmounts
  local _
  for _ in $(seq 120); do mountpoint -q "$ROOT/mnt" && break; sleep 0.5; done
  if mountpoint -q "$ROOT/mnt" && diff -r "$ROOT/src" "$ROOT/mnt"; then
    echo "  ok: $1 reads match the source"
  else
    echo "  !! FAIL: $1"; tail -20 "$ROOT/nydusd.log" 2>/dev/null
    FAILURES=$((FAILURES + 1))
  fi
  unmount
}
optimize() { # <list>
  rm -rf "$ROOT/prefetch"; mkdir "$ROOT/prefetch"
  "$NI" optimize --bootstrap "$ROOT/bootstrap" --prefetch-files "$1" --blob-dir "$ROOT/blobs" \
    --output-bootstrap "$ROOT/optimized" --output-blob-dir "$ROOT/prefetch" > "$ROOT/optimize.log" 2>&1
}

step "build and optimize the image"
umount "$ROOT/mnt" 2>/dev/null
rm -rf "$ROOT"
mkdir -p "$ROOT"/{src/lib/deep,blobs,cache,stage,mnt}
head -c 3000000 /dev/urandom > "$ROOT/src/large"   # several chunks
yes PREFETCH_OK | head -c 200000 > "$ROOT/src/text"
head -c 70000 /dev/urandom > "$ROOT/src/lib/deep/lib.so"
echo small > "$ROOT/src/lib/small"
ln "$ROOT/src/lib/small" "$ROOT/src/hardlink"
echo unlisted > "$ROOT/src/unlisted"
"$NI" create --fs-version 6 --compressor zstd -B "$ROOT/bootstrap" -D "$ROOT/blobs" \
  "$ROOT/src" > /dev/null 2>&1 || fail "nydus-image create"

echo '{"version":"v1","files":[{"path":"/missing"}]}' > "$ROOT/empty.json"
optimize "$ROOT/empty.json" && fail "optimize accepted a list without data"
echo '{"version":"v1","files":[{"path":"/large"},{"path":"/lib"},{"path":"/lib/small"},{"path":"/missing"}]}' \
  > "$ROOT/list.json"
optimize "$ROOT/list.json" || { cat "$ROOT/optimize.log"; fail "nydus-image optimize"; }
cp "$ROOT"/prefetch/* "$ROOT/blobs/"
"$NI" check -B "$ROOT/optimized" --blob-dir "$ROOT/blobs" || fail "nydus-image check"
# large (3 chunks), lib.so and small
[ "$("$NI" check -B "$ROOT/optimized" 2>/dev/null | grep -c "$(basename "$ROOT"/prefetch/*).*chunk count: 5,")" = 1 ] \
  || fail "the prefetch blob does not hold the 5 chunks of the listed files"

step "fanotify"
cp "$ROOT/optimized" "$ROOT/stage/bootstrap"
cat > "$ROOT/fanotify.json" <<EOF
{ "blobs": [ { "type": "bootstrap", "id": "bootstrap1", "domain_id": "d1", "config": {
  "id": "factory1", "backend_type": "localfs", "backend_config": { "dir": "$ROOT/blobs" },
  "cache_type": "fanotify", "cache_config": { "work_dir": "$ROOT/stage" },
  "metadata_path": "$ROOT/stage/bootstrap" } } ] }
EOF
"$ND" singleton --config "$ROOT/fanotify.json" --fanotify "$ROOT/stage" \
  --fanotify-mountpoint "$ROOT/mnt" --fanotify-threads 2 > "$ROOT/nydusd.log" 2>&1 &
NYDUSD_PID=$!
mounted fanotify

step "FUSE"
cat > "$ROOT/fuse.json" <<EOF
{ "version": 2, "id": "fuse", "backend": { "type": "localfs", "localfs": { "dir": "$ROOT/blobs" } },
  "cache": { "type": "filecache", "filecache": { "work_dir": "$ROOT/cache" } },
  "rafs": { "mode": "direct" } }
EOF
"$ND" fuse --mountpoint "$ROOT/mnt" --bootstrap "$ROOT/optimized" --config "$ROOT/fuse.json" \
  > "$ROOT/nydusd.log" 2>&1 &
NYDUSD_PID=$!
mounted FUSE

step "block device"
if "$NI" export --block --bootstrap "$ROOT/optimized" --localfs-dir "$ROOT/blobs" \
  --output "$ROOT/disk.img" > "$ROOT/nydusd.log" 2>&1; then
  mount -t erofs -o loop,ro "$ROOT/disk.img" "$ROOT/mnt"
fi
mounted "block device"

echo
if [ "$FAILURES" -gt 0 ]; then echo "==== PREFETCH OPTIMIZE: FAIL ($FAILURES) ===="; exit 1; fi
echo "==== PREFETCH OPTIMIZE: PASS ===="
