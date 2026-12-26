#!/usr/bin/env bash
# A registry that starts to fail in the middle of a read: error statuses (500, 503, 429), a
# connection cut after half of the body, a body shorter than asked for, and a body that stalls.
# For each, a daemon of its own serves a file whose first half arrives and whose second half
# does not. The reader must
#   R1  get the right bytes up to the failure and then an error: never zeros, never other bytes;
#   R2  get that error within the time the documented retries allow;
#   R3  read the whole file correctly, from the same daemon, once the registry works again.
#
# DRIVER=fanotify (default) needs Linux >= 6.14, root and ROOT on ext4 (not tmpfs);
# DRIVER=fusedev (misc/fusedev/registry-faults.sh) needs root and FUSE. Both need python3.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
DRIVER="${DRIVER:-fanotify}"
NI="${NYDUS_IMAGE:-$(command -v nydus-image || echo ./target/release/nydus-image)}"
ND="${NYDUSD:-$(command -v nydusd || echo ./target/release/nydusd)}"
ROOT="${ROOT:-/var/tmp/registry-faults-$DRIVER}"
FAULTS="500 503 429 cut short stall"

SIZE=$((8 * 1048576))
# The daemons' request timeout, in seconds; it ends a stalled body.
TIMEOUT=1
# One fetch: 4 attempts, each ended by TIMEOUT at the latest, and waits of up to 7 s between them
# ("Retry Strategy" in docs/nydus-dragonfly.md).
FETCH=$((4 * TIMEOUT + 7))
# A failing read(2) makes the kernel ask twice, for its readahead and then for the page itself.
# Each time the daemon may first wait for a failing fetch of the same chunk by another thread.
LIMIT=$((2 * 2 * FETCH))

PIDS=()
cleanup() {
  exec 2>/dev/null
  # A reader stuck in the kernel ignores every signal; it ends when its daemon does.
  [ ${#PIDS[@]} -eq 0 ] || kill -9 "${PIDS[@]}"
  for fault in $FAULTS; do umount -l "$ROOT/$fault/mnt"; done
  wait
}
trap cleanup EXIT
FAILURES=0
fail() { echo "  !! FAIL: $*"; FAILURES=$((FAILURES + 1)); }
die() { echo "FAIL: $*"; exit 1; }

for fault in $FAULTS; do umount "$ROOT/$fault/mnt" 2>/dev/null; done
rm -rf "$ROOT"; mkdir -p "$ROOT"/{src,blobs}
# Random, so a hole or a misplaced byte cannot pass for data.
head -c $SIZE /dev/urandom > "$ROOT/src/data.bin"
"$NI" create --fs-version 6 --compressor none -B "$ROOT/bootstrap" -D "$ROOT/blobs" \
  "$ROOT/src" > "$ROOT/create.log" 2>&1 || { cat "$ROOT/create.log"; die "nydus-image create"; }

# The file's data comes first in the blob; the blob metadata behind it stays available.
python3 "$HERE/faulty-registry.py" "$ROOT/blobs" $((SIZE / 2)) $SIZE > "$ROOT/registry.log" & PIDS+=($!)
for _ in $(seq 100); do [ -s "$ROOT/registry.log" ] && break; sleep 0.1; done
PORT=$(head -1 "$ROOT/registry.log")
[ -n "$PORT" ] || die "the registry did not start"

for fault in $FAULTS; do
  D=$ROOT/$fault; mkdir -p "$D"/{stage,mnt}
  cp "$ROOT/bootstrap" "$D/stage/bootstrap"
  REGISTRY="{ \"scheme\": \"http\", \"host\": \"127.0.0.1:$PORT\", \"repo\": \"$fault\", \"timeout\": $TIMEOUT }"
  if [ "$DRIVER" = fanotify ]; then
    cat > "$D/config.json" <<EOF
{ "blobs": [ { "type": "bootstrap", "id": "b1", "domain_id": "d1", "config": {
  "id": "f1", "backend_type": "registry", "backend_config": $REGISTRY,
  "cache_type": "fanotify", "cache_config": { "work_dir": "$D/stage" },
  "metadata_path": "$D/stage/bootstrap" } } ] }
EOF
    "$ND" singleton --config "$D/config.json" --fanotify "$D/stage" --fanotify-mountpoint "$D/mnt" \
      --fanotify-threads 2 --log-level info > "$D/nydusd.log" 2>&1 & PIDS+=($!)
  else
    cat > "$D/config.json" <<EOF
{ "version": 2, "backend": { "type": "registry", "registry": $REGISTRY },
  "cache": { "type": "filecache", "filecache": { "work_dir": "$D/stage" } },
  "rafs": { "mode": "direct" } }
EOF
    "$ND" fuse --config "$D/config.json" --bootstrap "$D/stage/bootstrap" --mountpoint "$D/mnt" \
      --fuse-threads 2 --log-level info > "$D/nydusd.log" 2>&1 & PIDS+=($!)
  fi
done
for fault in $FAULTS; do
  for _ in $(seq 60); do grep -q " $ROOT/$fault/mnt " /proc/mounts && break; sleep 1; done
  grep -q " $ROOT/$fault/mnt " /proc/mounts || { tail -20 "$ROOT/$fault/nydusd.log"; die "$fault: not mounted"; }
done

# Reads the file of every daemon at once into $ROOT/<fault>/out, for LIMIT seconds at most. A read
# that ended leaves its exit status and duration in $ROOT/<fault>/result, a stuck one leaves none.
read_everywhere() {
  local fault deadline=$((SECONDS + LIMIT)) waiting
  rm -f "$ROOT"/*/result
  for fault in $FAULTS; do
    ( start=$SECONDS; cat "$ROOT/$fault/mnt/data.bin" > "$ROOT/$fault/out" 2> "$ROOT/$fault/err"
      echo "$? $((SECONDS - start))" > "$ROOT/$fault/result" ) &
  done
  while :; do
    waiting=
    for fault in $FAULTS; do [ -s "$ROOT/$fault/result" ] || waiting=1; done
    [ -n "$waiting" ] && [ $SECONDS -le $deadline ] || return 0
    sleep 0.2
  done
}
# result <fault>: sets rc and seconds; a stuck read counts as a failure and returns 1.
result() {
  rc='' seconds=''
  read -r rc seconds 2>/dev/null < "$ROOT/$1/result" && return
  fail "$1: the read did not end within ${LIMIT}s"
  return 1
}

echo "### the registry fails (limit ${LIMIT}s) ###"
touch "$ROOT/blobs/faults-on"
read_everywhere
for fault in $FAULTS; do
  result "$fault" || continue
  got=$(stat -c%s "$ROOT/$fault/out")
  attempts=$(grep -cx "fault $fault" "$ROOT/registry.log")
  echo "  - $fault: exit $rc after ${seconds}s, $got bytes, $attempts failed requests"
  [ "$rc" != 0 ] || fail "$fault: the read succeeded"
  # Without these the read failed before the fault, or the daemon gave up without a retry.
  [ "$got" -gt 0 ] || fail "$fault: the read failed before the registry did"
  [ "$attempts" -ge 4 ] || fail "$fault: fewer requests than one fetch makes"
  cmp -n "$got" "$ROOT/src/data.bin" "$ROOT/$fault/out" || fail "$fault: the reader got wrong data"
done

echo "### the registry works again ###"
rm "$ROOT/blobs/faults-on"
read_everywhere
for fault in $FAULTS; do
  result "$fault" || continue
  echo "  - $fault: exit $rc after ${seconds}s"
  [ "$rc" = 0 ] || fail "$fault: the read still fails: $(cat "$ROOT/$fault/err")"
  cmp "$ROOT/src/data.bin" "$ROOT/$fault/out" || fail "$fault: wrong data after the recovery"
done

if [ "$FAILURES" != 0 ]; then
  for fault in $FAULTS; do echo "--- $fault/nydusd.log ---"; tail -15 "$ROOT/$fault/nydusd.log"; done
  echo "==== REGISTRY FAULTS ($DRIVER): FAIL ($FAILURES) ===="; exit 1
fi
echo "==== REGISTRY FAULTS ($DRIVER): PASS ===="
