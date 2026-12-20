#!/usr/bin/env bash
# Profile-guided warm-up ([snapshotter.daemon] warm_up): the root-only nydus-service tests that
# plan a warm-up from a file list, fill a mounted blob with it ahead of every read (the blob then
# reads the same and drops its mark), and fill nothing once the handler stopped. Run from
# SERVICE_TEST_BIN, the `cargo test -p nydus-service --lib --no-run` binary, or through cargo
# when unset.
#
# Needs root, Linux >= 6.14, cargo, and ROOT on ext4 (tmpfs has no pre-content marks).
set -u
ROOT="${ROOT:-/var/tmp/warmup-rt}"

fail(){ echo "FAIL: $*"; exit 1; }

grep " $ROOT/" /proc/self/mounts | awk '{print $2}' | xargs -r -n1 umount -l
rm -rf "$ROOT"; mkdir -p "$ROOT"

if [ -n "${SERVICE_TEST_BIN:-}" ]; then TEST=("$SERVICE_TEST_BIN"); else TEST=(cargo test -q -p nydus-service --lib --); fi
for t in the_warm_up_plan_covers_the_profiled_chunks_by_offset \
         a_warm_up_of_every_file_completes_the_blob \
         a_stopped_handler_s_warm_up_fills_nothing; do
  OUT=$(NYDUS_FANOTIFY_TEST_DIR="$ROOT" "${TEST[@]}" "fanotify::tests::$t" --exact --nocapture 2>&1)
  echo "$OUT" | grep -E "panicked" -A4
  echo "$OUT" | tail -2
  # The tests print SKIP and pass when they cannot run; here they must run.
  echo "$OUT" | grep -q SKIP && fail "$t did not run"
  echo "$OUT" | grep -q "test result: ok. 1 passed" || fail "$t failed"
done
echo "==== FANOTIFY WARM-UP: PASS ===="
