#!/usr/bin/env bash
# The access tracer records what a process reads inside its own mount namespace, as the NRI
# optimizer plugin has it do for a starting container. Needs root, unshare, pivot_root and cargo.
set -u
. "$(dirname "$0")/lib.sh"
CARGO="${CARGO:-cargo}"
test=access_tracer::tests::attach_container_records_reads_inside_its_mount_namespace
run_one_test "$test" "$CARGO" test -p nydus-snapshotter --lib "$test" -- --ignored --exact --nocapture
echo "==== CONTAINER TRACE: PASS ===="
