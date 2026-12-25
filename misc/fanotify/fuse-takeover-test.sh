#!/usr/bin/env bash
# Snapshotter restart over the FUSE path: a file read its predecessor took from /dev/fuse and died
# without answering is answered by the successor. Builds a RAFS v6 image and runs the root-only
# `fusedev_takeover_answers_a_read_in_flight` test.
#
# Needs root, FUSE, Linux >= 6.9 (FUSE_NOTIFY_RESEND) and cargo. No pre-content marks are
# involved, so any ROOT works.
set -u
. "$(dirname "$0")/lib.sh"
NI="${NYDUS_IMAGE:-./target/release/nydus-image}"
CARGO="${CARGO:-cargo}"
ROOT="${ROOT:-/var/tmp/fuse-takeover}"

fail(){ echo "FAIL: $*"; exit 1; }

grep " $ROOT/" /proc/self/mounts | awk '{print $2}' | xargs -r -n1 umount -l
rm -rf "$ROOT"; mkdir -p "$ROOT"/{src/data,blobs}
head -c 1048576 /dev/urandom > "$ROOT/src/data/f1"
OUT=$("$NI" create --fs-version 6 --compressor none -B "$ROOT/bootstrap" -D "$ROOT/blobs" \
  "$ROOT/src" 2>&1) || fail "nydus-image create: $OUT"

NYDUS_E2E_ROOT="$ROOT" run_one_test "the read in flight was not answered" \
  "$CARGO" test -p nydus-snapshotter --lib daemon::e2e_tests::fusedev_takeover_answers_a_read_in_flight -- --ignored --exact --nocapture
echo "==== FUSE TAKEOVER: PASS ===="
