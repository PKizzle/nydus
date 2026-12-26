#!/usr/bin/env bash
# Releasing an image stops its prefetch when an in-process FUSE daemon serves it. Builds a
# RAFS v6 image and runs the root-only `fusedev_release_stops_prefetch` test, whose registry
# holds the prefetch reads back while the image is released.
#
# Needs root, FUSE and cargo. No pre-content marks are involved, so any ROOT works.
# misc/fusedev/prefetch-umount.sh covers the same for a standalone nydusd.
set -u
. "$(dirname "$0")/lib.sh"
NI="${NYDUS_IMAGE:-./target/release/nydus-image}"
CARGO="${CARGO:-cargo}"
ROOT="${ROOT:-/var/tmp/release-prefetch}"

fail(){ echo "FAIL: $*"; exit 1; }

grep " $ROOT/" /proc/self/mounts | awk '{print $2}' | xargs -r -n1 umount -l
rm -rf "$ROOT"; mkdir -p "$ROOT"/{src/data,blobs}
for i in $(seq 24); do head -c 1048576 /dev/urandom > "$ROOT/src/data/f$i"; done
OUT=$("$NI" create --fs-version 6 --compressor none -B "$ROOT/bootstrap" -D "$ROOT/blobs" \
  "$ROOT/src" 2>&1) || fail "nydus-image create: $OUT"

NYDUS_E2E_ROOT="$ROOT" run_one_test "prefetch outlived the release" \
  "$CARGO" test -p nydus-snapshotter --lib daemon::e2e_tests::fusedev_release_stops_prefetch -- --ignored --exact --nocapture
echo "==== RELEASE STOPS PREFETCH: PASS ===="
