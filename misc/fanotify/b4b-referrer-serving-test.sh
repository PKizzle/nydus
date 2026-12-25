#!/usr/bin/env bash
# B4b: serve a nydus image whose bootstrap came from an OCI referrer artifact (the nydusify /
# Go-snapshotter model) the way the snapshotter's Prepare path does: through
# `DaemonSupervisor::ensure_instance` with the fanotify driver selected: mounted as EROFS, its
# data blob fetched on demand from a registry. Builds the image, then runs the root-only
# `referrer_daemon_serves_every_file` test, which serves the blob from a local HTTP registry and
# compares every file of the mount with the source. Detection, the cosign trust policy and
# bootstrap materialization are covered by `misc/referrer/trust-e2e.sh`. It then releases the
# image and starts it again from the same daemon dir, which mounts the staged node view as it is
# and fetches nothing (`released_stage_starts_warm`), and with a bootstrap naming the same blob's
# chunks by another digest algorithm, which empties the stage first
# (`a_bootstrap_with_another_chunk_digest_starts_over_a_released_stage`). The image is mounted
# through its node view, so BLOCK_SIZE may exceed the page size (the view uses 4 KiB blocks).
#
# Needs root, Linux >= 6.14, cargo, and ROOT on ext4 (tmpfs has no pre-content marks).
set -u
. "$(dirname "$0")/lib.sh"
NI=$(realpath "${NYDUS_IMAGE:-./target/release/nydus-image}")
BLOCK_SIZE="${BLOCK_SIZE:-4096}"
CARGO="${CARGO:-cargo}"
ROOT="${ROOT:-/var/tmp/b4b-rt}"

fail(){ echo "FAIL: $*"; exit 1; }

grep " $ROOT/" /proc/self/mounts | awk '{print $2}' | xargs -r -n1 umount -l
rm -rf "$ROOT"; mkdir -p "$ROOT"/{src/sub,blobs,rehashed.d}
perl -e 'print "B4B_REFERRER_SERVING_OK_0123456789AB" x 4096' > "$ROOT/src/hello.txt"
head -c 180000 /dev/urandom > "$ROOT/src/random.bin"
echo "b4b-subdir-marker" > "$ROOT/src/sub/small.txt"

OUT=$("$NI" create --fs-version 6 --compressor none --block-size "$BLOCK_SIZE" \
  -B "$ROOT/bootstrap" -D "$ROOT/blobs" "$ROOT/src" 2>&1) || fail "nydus-image create: $OUT"
BLOB=$(ls "$ROOT/blobs")
[ -n "$BLOB" ] || fail "no data blob"
# The same image over the same blob, its chunks named by another digest algorithm.
OUT=$("$NI" create --fs-version 6 --compressor none --block-size "$BLOCK_SIZE" --digester sha256 \
  --blob-id "$BLOB" -B "$ROOT/rehashed" -D "$ROOT/rehashed.d" "$ROOT/src" 2>&1) ||
  fail "nydus-image create --digester sha256: $OUT"
cmp "$ROOT/rehashed.d/$BLOB" "$ROOT/blobs/$BLOB" || fail "the digest algorithm changed the blob"

NYDUS_IMAGE="$NI" run_one_test "the node view was not staged" "$CARGO" test -p nydus-snapshotter --lib \
  daemon::tests::stage_mount_source_stages_a_real_view -- --ignored --exact
NYDUS_IMAGE="$NI" NYDUS_E2E_ROOT="$ROOT" run_one_test "the referrer daemon did not serve every file" \
  "$CARGO" test -p nydus-snapshotter --lib daemon::e2e_tests::referrer_daemon_serves_every_file -- --ignored --exact --nocapture
NYDUS_IMAGE="$NI" NYDUS_E2E_ROOT="$ROOT" run_one_test "a released stage did not start warm" \
  "$CARGO" test -p nydus-snapshotter --lib daemon::e2e_tests::released_stage_starts_warm -- --ignored --exact --nocapture
NYDUS_IMAGE="$NI" NYDUS_E2E_ROOT="$ROOT" run_one_test "a rebuilt bootstrap did not start over the old stage" \
  "$CARGO" test -p nydus-snapshotter --lib \
  daemon::e2e_tests::a_bootstrap_with_another_chunk_digest_starts_over_a_released_stage -- --ignored --exact --nocapture
if grep -q " $ROOT/" /proc/self/mounts; then
  grep " $ROOT/" /proc/self/mounts
  fail "mount still present under $ROOT"
fi
echo "==== B4b REFERRER SERVING: PASS ===="
