#!/usr/bin/env bash
# Unmounting an image stops its prefetch.
#
# A nydusd without a bootstrap mounts images through its API and prefetches a listed directory
# from a registry that holds the reads back (slow-registry.py), so every case unmounts while
# prefetch is provably in the middle of its list, without relying on timing:
#
#   U1  unmounting returns while the registry answers nothing;
#   U2  once the registry answers again, no read follows the ones in flight at the unmount;
#   U3  the image's cache files are closed and its prefetch threads are gone;
#   U4  a second mount sharing the blob keeps prefetching, to the last file;
#   U5  an image mounted again right after the unmount prefetches everything and reads right;
#   U6  U1-U3 for `stream_prefetch`, which reads whole blobs in one request;
#   U7  a file read hanging in the registry during the unmount does not keep prefetch going.
#
# Requirements: root (mount(2)), FUSE, python3 and curl.
# Override the binaries via env, e.g. NYDUS_IMAGE=... NYDUSD=... ROOT=...
set -u

HERE=$(cd "$(dirname "$0")" && pwd)
NI="${NYDUS_IMAGE:-$(command -v nydus-image || echo ./target/release/nydus-image)}"
ND="${NYDUSD:-$(command -v nydusd || echo ./target/release/nydusd)}"
ROOT="${ROOT:-/var/tmp/fusedev-prefetch-umount}"
FILES=24

FAILURES=0
NYDUSD_PID=
REGISTRY_PID=
step() { echo; echo "### $* ###"; }
case_fail() { echo "  !! FAIL: $*"; FAILURES=$((FAILURES + 1)); }
case_pass() { echo "  ok: $*"; }
finish() {
  umount -l "$ROOT/mnt" 2>/dev/null
  [ -n "$NYDUSD_PID" ] && kill -9 "$NYDUSD_PID" 2>/dev/null
  [ -n "$REGISTRY_PID" ] && kill "$REGISTRY_PID" 2>/dev/null
  exit "${1:-0}"
}
trap 'finish 1' INT TERM
abort() { echo "$*"; tail -30 "$ROOT/nydusd.log" 2>/dev/null; finish 1; }

# Polls until "$@" succeeds, 30 s at most.
eventually() {
  local _
  for _ in $(seq 300); do "$@" && return 0; sleep 0.1; done
  return 1
}

registry() { curl -sf --max-time 10 "http://127.0.0.1:$PORT/$1"; }
reads() { registry stats | cut -d' ' -f1; }
reads_pending() { registry stats | cut -d' ' -f2; }
none_pending() { [ "$(reads_pending)" = 0 ]; }
some_pending() { [ "$(reads_pending)" -gt 0 ]; }
small_pending() { [ "$(registry stats | cut -d' ' -f3)" -gt 0 ]; }
cache_fds() { find "/proc/$NYDUSD_PID/fd" -lname "$ROOT/cache-$1/*" 2>/dev/null | wc -l; }
cache_closed() { [ "$(cache_fds "$1")" = 0 ]; }
prefetch_threads() { cat "/proc/$NYDUSD_PID"/task/*/comm 2>/dev/null | grep -cE '^(nydus_storage|blob-p)'; }
no_prefetch_threads() { [ "$(prefetch_threads)" = 0 ]; }
fully_cached() { [ "$(du -k "$ROOT/cache-$1/$BLOB.blob.data" | cut -f1)" -ge $((FILES * 1024)) ]; }

# Mounts the image at Vfs path /$1 with cache dir $2; a non-empty $3 selects stream_prefetch.
api_mount() {
  mkdir -p "$ROOT/cache-$2"
  python3 - "$ROOT" "$PORT" "$2" "${3:-}" <<'PY' |
import json, sys
root, port, cache, stream = sys.argv[1:]
prefetch = {"enable": True, "threads": 2, "batch_size": 1 << 20, "stream_prefetch": bool(stream)}
config = {
    "version": 2,
    "id": cache,
    "backend": {"type": "registry", "registry": {
        "scheme": "http", "host": f"127.0.0.1:{port}", "repo": "test/image", "timeout": 60}},
    "cache": {"type": "filecache", "filecache": {"work_dir": f"{root}/cache-{cache}"},
              "prefetch": prefetch},
    "rafs": {"mode": "direct", "batch_size": 0, "prefetch": prefetch},
}
print(json.dumps({"source": f"{root}/out/bootstrap", "fs_type": "rafs",
                  "config": json.dumps(config), "prefetch_files": ["/data"]}))
PY
    curl -sf --unix-socket "$ROOT/api.sock" -X POST -H 'Content-Type: application/json' \
      --data-binary @- "http://localhost/api/v1/mount?mountpoint=/$1" >/dev/null
}
# The registry holds every read, so an unmount waiting for one runs into --max-time.
api_umount() {
  curl -sf --max-time 4 --unix-socket "$ROOT/api.sock" -X DELETE \
    "http://localhost/api/v1/mount?mountpoint=/$1" >/dev/null
}
# Mounts $1 with cache dir $2 and waits until its prefetch hangs in the registry.
mount_held() {
  registry hold
  api_mount "$@" || abort "cannot mount /$1"
  eventually some_pending || abort "/$1 never started to prefetch"
}
same_files() { diff -r "$ROOT/src" "$ROOT/mnt/$1" >/dev/null; }

step "build the image"
umount -l "$ROOT/mnt" 2>/dev/null
rm -rf "$ROOT"
mkdir -p "$ROOT"/{src/data,blobs,out,mnt}
for i in $(seq "$FILES"); do head -c 1048576 /dev/urandom > "$ROOT/src/data/f$i"; done
head -c 65536 /dev/urandom > "$ROOT/src/unlisted"
"$NI" create --fs-version 6 --compressor none -B "$ROOT/out/bootstrap" -D "$ROOT/blobs" \
  "$ROOT/src" >/dev/null 2>&1 || abort "nydus-image create failed"
BLOB=$(ls "$ROOT/blobs")

step "start the registry and nydusd"
python3 "$HERE/slow-registry.py" "$ROOT/blobs" "$ROOT/port" &
REGISTRY_PID=$!
eventually test -s "$ROOT/port" || abort "the registry did not start"
PORT=$(cat "$ROOT/port")
"$ND" fuse --mountpoint "$ROOT/mnt" --apisock "$ROOT/api.sock" --log-level info \
  > "$ROOT/nydusd.log" 2>&1 &
NYDUSD_PID=$!
eventually test -S "$ROOT/api.sock" || abort "nydusd did not start"
eventually mountpoint -q "$ROOT/mnt" || abort "FUSE not mounted"

# U1-U3 for cache dir $1; $2 as in api_mount.
unmount_stops_prefetch() {
  mount_held img "$1" "${2:-}"
  if api_umount img; then
    case_pass "U1: unmounted while the registry holds $(reads_pending) reads"
  else
    case_fail "U1: the unmount did not return"
  fi
  local before after
  before=$(reads)
  registry release
  # Closed cache files and no prefetch thread mean that nothing is left to send a read.
  if eventually cache_closed "$1" && eventually no_prefetch_threads; then
    case_pass "U3: cache files closed, prefetch threads gone"
  else
    case_fail "U3: $(cache_fds "$1") cache files open and $(prefetch_threads) prefetch threads left"
  fi
  eventually none_pending
  after=$(reads)
  if [ "$after" = "$before" ]; then
    case_pass "U2: no read after the $before in flight"
  else
    case_fail "U2: $((after - before)) more reads after the unmount"
  fi
}

step "U1-U3: unmount during prefetch"
unmount_stops_prefetch plain

step "U4: another mount shares the blob"
mount_held one shared
api_mount two shared || abort "cannot mount /two"
api_umount one || case_fail "U4: the unmount did not return"
registry release
if eventually fully_cached shared; then
  case_pass "U4: the remaining mount prefetched all $FILES files"
else
  case_fail "U4: the remaining mount's prefetch stopped early"
fi
if same_files two; then case_pass "U4: it reads right"; else case_fail "U4: it reads wrong"; fi
api_umount two
eventually cache_closed shared || case_fail "U4: cache files open after the last unmount"

step "U5: mount again right after the unmount"
mount_held img again
api_umount img || case_fail "U5: the unmount did not return"
api_mount img again || abort "U5: cannot mount again"
registry release
if eventually fully_cached again; then
  case_pass "U5: the new mount prefetched all $FILES files"
else
  case_fail "U5: the new mount's prefetch stopped early"
fi
if same_files img; then case_pass "U5: it reads right"; else case_fail "U5: it reads wrong"; fi
api_umount img
eventually cache_closed again || case_fail "U5: cache files open after the unmount"

step "U6: unmount during stream_prefetch"
unmount_stops_prefetch stream 1

step "U7: unmount while a file read hangs"
mount_held img reader
registry hold-small
cat "$ROOT/mnt/img/unlisted" > /dev/null 2>&1 &
eventually small_pending || abort "U7: the file read never reached the registry"
before=$(reads)
# nydusd finishes this unmount only after the file read: the kernel's invalidation waits for the
# pages being read. curl gives up on it, by which time prefetch must have been stopped.
api_umount img
registry release
eventually none_pending
sleep 2 # long enough for a running prefetch to send its next reads
after=$(reads)
if [ "$after" = "$before" ]; then
  case_pass "U7: no read after the $before in flight"
else
  case_fail "U7: $((after - before)) more reads while the file read hung"
fi
registry release-small
eventually cache_closed reader || case_fail "U7: cache files open after the hung read ended"

echo
if [ "$FAILURES" = 0 ]; then
  echo "==== FUSEDEV PREFETCH UNMOUNT: PASS ===="
  finish 0
else
  echo "==== FUSEDEV PREFETCH UNMOUNT: FAIL ($FAILURES failing check(s)) ===="
  finish 1
fi
