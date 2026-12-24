#!/usr/bin/env bash
# Runs the fanotify/EROFS integration scripts one after another on a loop-mounted ext4 and
# fails unless each one printed its PASS line and skipped no case. Used by the fanotify-vm CI
# workflow inside a virtme-ng guest; works the same on any root shell of a >= 6.14 host.
#
#   NYDUS_IMAGE, NYDUSD    release builds
#   SNAPSHOTTER_TEST_BIN   `cargo test -p nydus-snapshotter --lib --no-run` binary; unset runs
#                          the snapshotter tests through cargo instead
#   SERVICE_TEST_BIN       `cargo test -p nydus-service --lib --no-run` binary; unset runs the
#                          service tests through cargo instead
#   STORAGE_TEST_BIN       likewise for nydus-storage
#   IMG                    ext4 image file to create (must not live on tmpfs in a small VM)
#   MMAP_CAT               optional static build of mmap-cat.c, for dead-chunk-test's mmap reads
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
: "${NYDUS_IMAGE:?}" "${NYDUSD:?}"
IMG="${IMG:-/var/tmp/fanotify-ci.img}"
FS=/var/tmp/fanotify-ci

echo "kernel $(uname -r)"
umount "$FS" 2>/dev/null
rm -f "$IMG"; truncate -s 4G "$IMG"; mkfs.ext4 -q -F "$IMG" || exit 1
mkdir -p "$FS"; mount -o loop "$IMG" "$FS" || exit 1

# Every `timeout` below and in the scripts dumps the stuck tasks before it ends a command; fd 9
# gets the dump past the scripts' own redirections.
mkdir -p "$FS/bin"; ln -s "$HERE/hang-timeout.sh" "$FS/bin/timeout"
export PATH="$FS/bin:$PATH"
exec 9>&2
# The scripts call sudo; a guest without a usable one gets a pass-through, since this is root.
if ! sudo -n true 2>/dev/null; then
  printf '#!/bin/sh\nexec "$@"\n' > "$FS/bin/sudo"; chmod +x "$FS/bin/sudo"
fi
# The snapshotter scripts run `$CARGO test -p nydus-snapshotter --lib <test> -- <args>`.
if [ -n "${SNAPSHOTTER_TEST_BIN:-}" ]; then
  cat > "$FS/cargo-prebuilt" <<'EOF'
#!/bin/sh
while [ "$1" != "--lib" ]; do shift; done
test=$2; shift 3
exec "$SNAPSHOTTER_TEST_BIN" "$test" "$@"
EOF
  chmod +x "$FS/cargo-prebuilt"; export CARGO="$FS/cargo-prebuilt"
fi

FAILED=""
# Per script. The slowest one takes 82s in CI, and stalls of 60s that end by themselves occur.
LIMIT=300
run() { # <script> <PASS line> [<whole-suite SKIP line the kernel may legitimately print>]
  echo; echo "======== $1 ========"
  ROOT="$FS/$1" timeout "$LIMIT" bash "$HERE/$1.sh" 2>&1 | tee "$FS/$1.log"
  if [ "${PIPESTATUS[0]}" = 124 ]; then
    # Later scripts would run beside stuck tasks, and more hangs would exceed the CI job's limit.
    echo "==== FAILED:$FAILED $1 (hung; the scripts after it did not run) ===="; exit 1
  fi
  if [ -n "${3:-}" ] && grep -qF "$3" "$FS/$1.log"; then return; fi
  if ! grep -qF "$2" "$FS/$1.log" || grep -q "SKIP" "$FS/$1.log"; then FAILED="$FAILED $1"; fi
}
run runtime-test "==== FANOTIFY FETCH PATH: PASS"
run corrupt-data-test "==== FANOTIFY FILL VALIDATION: PASS ===="
run zran-multilayer-test "==== MULTI-LAYER ZRAN: PASS ===="
run dead-chunk-test "==== DEAD CHUNKS: PASS"
run reuse-test "==== CACHE REUSE: PASS ===="
run many-devices-test "==== MANY DEVICES: PASS ===="
run ref-layer-formats-test "==== REF LAYER FORMATS: PASS ===="
run b4b-referrer-serving-test "==== B4b REFERRER SERVING: PASS ===="
run borrow-test "==== CACHE BORROWING: PASS ===="
run registry-auth-test "==== REGISTRY AUTH: PASS ===="
run cancelled-prepare-test "==== CANCELLED PREPARE: PASS ===="
run release-unmount-test "==== RELEASE-UNMOUNT: PASS ===="
run auto-accel-restart-test "==== AUTO-ACCEL RESTART: PASS ===="
run takeover-test "==== FANOTIFY TAKEOVER: PASS ===="
run mount-health-probe-test "==== MOUNT-HEALTH PROBE: PASS ===="
run precontent-cases "==== FANOTIFY PRE-CONTENT CASES: PASS ===="
run export-block-test "==== EXPORT BLOCK (4096): PASS"
run overlay-upper-reuse-test "==== OVERLAY UPPER REUSE: PASS ===="
run throughput-smoke "==== THROUGHPUT SMOKE: PASS ===="
# Skips only before 7.0. A 7.0+ kernel built without CONFIG_EROFS_FS_PAGE_CACHE_SHARE fails here:
# the Ubuntu mainline builds CI boots enable it, and a skip would hide that they stopped.
run inode-share-test "==== INODE SHARE: PASS ====" \
  "==== INODE SHARE: SKIP (kernel $(uname -r) has no EROFS inode_share; needs 7.0+) ===="

umount -l "$FS"
echo
[ -z "$FAILED" ] && echo "==== ALL FANOTIFY SUITES: PASS ====" && exit 0
echo "==== FAILED:$FAILED ===="; exit 1
