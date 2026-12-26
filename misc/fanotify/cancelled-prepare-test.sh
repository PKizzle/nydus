#!/usr/bin/env bash
# A client that cancels its `Prepare` over the gRPC socket stops no work halfway: builds a RAFS v6
# image and runs the root-only `a_prepare_cancelled_*` tests, which cancel one while its daemon
# starts and one while it heals a failed daemon in place. Either daemon must end up tracked, serve
# every file, and be unmounted once its snapshots are removed.
#
# Needs root, Linux >= 6.14, cargo, and ROOT on ext4 (tmpfs has no pre-content marks).
set -u
. "$(dirname "$0")/lib.sh"
NI="${NYDUS_IMAGE:-./target/release/nydus-image}"
CARGO="${CARGO:-cargo}"
ROOT="${ROOT:-/var/tmp/cancelled-prepare}"

fail(){ echo "FAIL: $*"; exit 1; }

grep " $ROOT/" /proc/self/mounts | awk '{print $2}' | xargs -r -n1 umount -l
rm -rf "$ROOT"; mkdir -p "$ROOT"/{src/sub,blobs}
head -c 300000 /dev/urandom > "$ROOT/src/random.bin"
echo "cancelled-prepare-marker" > "$ROOT/src/sub/small.txt"

OUT=$("$NI" create --fs-version 6 --compressor none --block-size 4096 \
  -B "$ROOT/bootstrap" -D "$ROOT/blobs" "$ROOT/src" 2>&1) || fail "nydus-image create: $OUT"

for test in a_prepare_cancelled_while_its_daemon_starts_keeps_the_daemon_tracked \
  a_prepare_cancelled_while_it_heals_a_daemon_finishes_the_heal; do
  NYDUS_E2E_ROOT="$ROOT" run_one_test "$test" \
    "$CARGO" test -p nydus-snapshotter --lib "daemon::e2e_tests::$test" -- --ignored --exact --nocapture
done
echo "==== CANCELLED PREPARE: PASS ===="
