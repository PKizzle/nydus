#!/usr/bin/env bash
# Boots an arm64 kernel in QEMU and runs the file-backed EROFS partial-folio self-test
# (`nydus_service::erofs_folio`) and the page-cache-sharing self-test (`nydus_service::erofs_ishare`)
# in it, on a loop-mounted ext4 like the snapshotter's work dir.
# Use it to check how a kernel build classifies, e.g. an unpatched 7.3 against one carrying the
# upstream fix 52dceb88082b. Needs qemu-system-aarch64, a static busybox, mkfs.ext4 and cpio;
# no root on the host.
#
#   KERNEL       arm64 kernel Image, or an EFI zboot vmlinuz (gzip or zstd payload, as in Ubuntu's
#                kernel packages)
#   PROBE        static aarch64 build of the probe:
#                  cargo build --release -p nydus-service --example erofs_folio_probe \
#                    --target aarch64-unknown-linux-musl
#   MODULES_TAR  optional tarball holding .../kernel/fs/erofs/erofs.ko[.xz|.zst] (modular EROFS),
#                e.g. `dpkg-deb --fsys-tarfile linux-modules-*.deb`
#   DEMO_IMAGE   optional EROFS image to mount as is and padded, e.g. from `demo-image.sh`
#   EXPECT       optional affected|unaffected; the script fails unless the probe says so and,
#                with DEMO_IMAGE, the image reads as `expect.sh` requires
#   EXPECT_ISHARE  optional unsupported|fix_absent|fix_present|inconclusive, likewise
#   BUSYBOX      static busybox (default: the one on PATH)
#   FANOTIFY_TESTS  optional misc/fanotify scripts to run in the guest after the probes, e.g.
#                "dead-chunk-test runtime-test zran-multilayer-test"; the script fails unless each
#                prints its PASS line. Needs NYDUSD and NYDUS_IMAGE (static aarch64 builds),
#                BASH_STATIC (e.g. Debian's bash-static) and optionally MMAP_CAT (a static
#                build of misc/fanotify/mmap-cat.c)
#   STORAGE_TEST_BIN, SERVICE_TEST_BIN, SNAPSHOTTER_TEST_BIN
#                optional static aarch64 builds of the nydus-storage, nydus-service and
#                nydus-snapshotter lib test binaries, for borrow-test in FANOTIFY_TESTS
#                (`cargo test --release --target aarch64-unknown-linux-musl -p <crate> --lib
#                --no-run`); the service tests' fixtures are copied to the path of this checkout,
#                which must be the one the binaries were built in
#   HOST_TOOLS   optional host programs the FANOTIFY_TESTS scripts need beyond busybox, e.g.
#                "strace mkfs.ext4 dd timeout"; copied with their shared libraries, so the host
#                must have the guest's architecture; FANOTIFY_TESTS needs at least "timeout"
#   BLOCK_SIZE   optional EROFS block size for the FANOTIFY_TESTS scripts that take one
#                (default 4096); at most the guest's page size
#   PSI_TEST     optional; with FANOTIFY_TESTS and SNAPSHOTTER_TEST_BIN, also runs the memory
#                pressure watch's real-kernel test (`a_psi_trigger_fires_under_memory_pressure`) in a
#                cgroup whose memory.high is far below what the test's child allocates
#   EXPECT_PAGE_SIZE  optional page size in KiB the guest kernel must use
#   QEMU_CPU     QEMU CPU model (default neoverse-n1); a 16K-page kernel needs one with the 16K
#                granule, e.g. cortex-a76
#   EXPECT_CPU_PART  optional `CPU part` the guest's /proc/cpuinfo must report, e.g. 0xd0b
#                (Cortex-A76)
#   QEMU_TIMEOUT seconds the guest may run (default 300)
#
# Prints the guest console and ends with "==== EROFS FOLIO PROBE: <status> ====" and
# "==== EROFS ISHARE PROBE: <status> ====".
set -euo pipefail
: "${KERNEL:?}" "${PROBE:?}"
BUSYBOX="${BUSYBOX:-$(command -v busybox)}"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

ROOT="$WORK/root"
mkdir -p "$ROOT"/{bin,sbin,usr/bin,usr/sbin,proc,sys,dev,ext}
cp "$BUSYBOX" "$ROOT/bin/busybox"
for applet in sh mount umount insmod mkdir cat echo dmesg grep poweroff sync; do
  ln -s busybox "$ROOT/bin/$applet"
done
cp "$PROBE" "$ROOT/probe"
if [ -n "${FANOTIFY_TESTS:-}" ]; then
  : "${NYDUSD:?}" "${NYDUS_IMAGE:?}" "${BASH_STATIC:?}"
  mkdir -p "$ROOT"/{tests,var/tmp}
  cp "$NYDUSD" "$ROOT/bin/nydusd"
  cp "$NYDUS_IMAGE" "$ROOT/bin/nydus-image"
  cp "$BASH_STATIC" "$ROOT/bin/bash"
  [ -z "${MMAP_CAT:-}" ] || cp "$MMAP_CAT" "$ROOT/bin/mmap-cat"
  # The guest runs as root; the scripts' `sudo` is a pass-through.
  printf '#!/bin/sh\nexec "$@"\n' > "$ROOT/bin/sudo"
  chmod +x "$ROOT/bin/sudo"
  for t in $FANOTIFY_TESTS lib; do cp "$(dirname "$0")/../fanotify/$t.sh" "$ROOT/tests/"; done
  [ -z "${STORAGE_TEST_BIN:-}" ] || cp "$STORAGE_TEST_BIN" "$ROOT/bin/storage-tests"
  if [ -n "${SERVICE_TEST_BIN:-}" ]; then
    cp "$SERVICE_TEST_BIN" "$ROOT/bin/service-tests"
    # The tests find their fixtures by the crate path they were built at.
    repo=$(cd "$(dirname "$0")/../.." && pwd)
    mkdir -p "$ROOT$repo/service" "$ROOT$repo/tests/texture/blobs" "$ROOT$repo/tests/texture/bootstrap"
    cp "$repo/tests/texture/bootstrap/rafs-v6-2.2.boot" "$ROOT$repo/tests/texture/bootstrap/"
    cp "$repo/tests/texture/blobs/be7d77eeb719f70884758d1aa800ed0fb09d701aaec469964e9d54325f0d5fef" \
      "$ROOT$repo/tests/texture/blobs/"
  fi
  if [ -n "${SNAPSHOTTER_TEST_BIN:-}" ]; then
    cp "$SNAPSHOTTER_TEST_BIN" "$ROOT/bin/snapshotter-tests"
    # The registry backend builds its TLS client from the system roots and its resolver from
    # resolv.conf even for a plain-HTTP registry on loopback; without either every fetch fails.
    mkdir -p "$ROOT/etc/ssl/certs"
    cp /etc/ssl/certs/ca-certificates.crt "$ROOT/etc/ssl/certs/"
    echo 'nameserver 127.0.0.1' > "$ROOT/etc/resolv.conf"
    # The scripts run `$CARGO test -p nydus-snapshotter --lib <test> -- <args>`.
    printf '#!/bin/sh\nwhile [ "$1" != "--lib" ]; do shift; done\ntest=$2; shift 3\nexec /bin/snapshotter-tests "$test" "$@"\n' \
      > "$ROOT/bin/cargo-prebuilt"
    chmod +x "$ROOT/bin/cargo-prebuilt"
  fi
  for tool in ${HOST_TOOLS:-}; do
    bin=$(command -v "$tool")
    mkdir -p "$ROOT/usr/local/bin"; cp -L "$bin" "$ROOT/usr/local/bin/$tool"
    for lib in $(ldd "$bin" | grep -oE '/[^ ]+'); do cp -L --parents "$lib" "$ROOT"; done
  done
  # Every `timeout` in the scripts dumps the stuck tasks before it ends a command.
  mv "$ROOT/usr/local/bin/timeout" "$ROOT/usr/bin/timeout"
  cp "$(dirname "$0")/../fanotify/hang-timeout.sh" "$ROOT/usr/local/bin/timeout"
  echo "$FANOTIFY_TESTS" > "$ROOT/tests/list"
  echo "${BLOCK_SIZE:-4096}" > "$ROOT/tests/block_size"
  if [ -n "${PSI_TEST:-}" ]; then : "${SNAPSHOTTER_TEST_BIN:?}"; touch "$ROOT/tests/psi"; fi
fi
if [ -n "${MODULES_TAR:-}" ]; then
  ko=$(tar tf "$MODULES_TAR" | grep '/kernel/fs/erofs/erofs\.ko')
  ko=${ko%%$'\n'*}
  tar xOf "$MODULES_TAR" "$ko" > "$WORK/erofs.ko.raw"
  case "$ko" in
    *.xz) xz -dc "$WORK/erofs.ko.raw" > "$ROOT/erofs.ko" ;;
    *.zst) zstd -dc "$WORK/erofs.ko.raw" > "$ROOT/erofs.ko" ;;
    *) cp "$WORK/erofs.ko.raw" "$ROOT/erofs.ko" ;;
  esac
fi
# QEMU's -kernel loader does not unpack zboot payloads compressed with zstd.
if [ "$(dd if="$KERNEL" bs=1 skip=4 count=4 2>/dev/null)" = zimg ]; then
  off=$(($(od -An -tu4 -j8 -N4 "$KERNEL"))) size=$(($(od -An -tu4 -j12 -N4 "$KERNEL")))
  comp=$(dd if="$KERNEL" bs=1 skip=24 count=32 2>/dev/null | tr -d '\0')
  case "$comp" in gzip | zstd) ;; *) echo "unsupported zboot compression: $comp" >&2; exit 1 ;; esac
  dd if="$KERNEL" iflag=skip_bytes,count_bytes skip="$off" count="$size" status=none |
    "$comp" -dc > "$WORK/Image"
  KERNEL="$WORK/Image"
fi
[ -n "${DEMO_IMAGE:-}" ] && cp "$DEMO_IMAGE" "$ROOT/demo.erofs"
truncate -s "$([ -n "${FANOTIFY_TESTS:-}" ] && echo 512M || echo 16M)" "$ROOT/ext4.img"
mkfs.ext4 -q -F "$ROOT/ext4.img"

cat > "$ROOT/init" <<'INIT'
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
/bin/busybox --install -s
[ -f /erofs.ko ] && insmod /erofs.ko
mount -o loop /ext4.img /ext
mkdir -p /tmp /run
# Loopback, for the local registry of the snapshotter tests.
ifconfig lo 127.0.0.1 up
echo "==== kernel $(cat /proc/sys/kernel/osrelease)"
if [ -f /demo.erofs ]; then /probe /ext /demo.erofs; else /probe /ext; fi
echo "==== probe exit $?"
echo "==== page size $(sed -n 's/^KernelPageSize: *\([0-9]*\) kB/\1/p' /proc/self/smaps | head -1) KiB"
echo "==== cpu part $(sed -n 's/^CPU part[[:space:]]*: *//p' /proc/cpuinfo | head -1)"
if [ -f /tests/psi ]; then
  # memory.max keeps the guest alive; memory.high far below it makes the kernel throttle the
  # test's child, which PSI counts as a memory stall.
  mount -t cgroup2 none /sys/fs/cgroup
  echo +memory > /sys/fs/cgroup/cgroup.subtree_control
  mkdir /sys/fs/cgroup/psi-test
  echo 16M > /sys/fs/cgroup/psi-test/memory.high
  echo 256M > /sys/fs/cgroup/psi-test/memory.max
  NYDUS_TEST_PRESSURE_CGROUP=/sys/fs/cgroup/psi-test /bin/snapshotter-tests --ignored --exact \
    memory_pressure::tests::a_psi_trigger_fires_under_memory_pressure > /ext/psi.log 2>&1
  cat /ext/psi.log
  # Exactly one test: a filter that matches nothing also exits 0.
  if grep -q '^test result: ok\. 1 passed; 0 failed' /ext/psi.log; then r=PASS; else r=FAIL; fi
  echo "==== PSI TRIGGER: $r ===="
fi
for t in $(cat /tests/list 2>/dev/null); do
  case $t in
    dead-chunk-test) pass="==== DEAD CHUNKS: PASS" ;;
    reuse-test) pass="==== CACHE REUSE: PASS ====" ;;
    runtime-test) pass="==== FANOTIFY FETCH PATH: PASS" ;;
    zran-multilayer-test) pass="==== MULTI-LAYER ZRAN: PASS ====" ;;
    borrow-test) pass="==== CACHE BORROWING: PASS ====" ;;
    precontent-cases) pass="==== FANOTIFY PRE-CONTENT CASES: PASS ====" ;;
    many-devices-test) pass="==== MANY DEVICES: PASS ====" ;;
    export-block-test) pass="==== EXPORT BLOCK ($(cat /tests/block_size)): PASS" ;;
    *) pass="unknown test $t" ;;
  esac
  PATH=/usr/local/bin:$PATH ROOT=/ext/$t NYDUSD=/bin/nydusd NYDUS_IMAGE=/bin/nydus-image BLOCK_SIZE=$(cat /tests/block_size) \
    MMAP_CAT=$([ -x /bin/mmap-cat ] && echo /bin/mmap-cat) \
    STORAGE_TEST_BIN=$([ -x /bin/storage-tests ] && echo /bin/storage-tests) \
    SERVICE_TEST_BIN=$([ -x /bin/service-tests ] && echo /bin/service-tests) \
    CARGO=$([ -x /bin/cargo-prebuilt ] && echo /bin/cargo-prebuilt) \
    /usr/local/bin/timeout 300 bash /tests/$t.sh 9>&2 > /ext/$t.log 2>&1
  rc=$?
  cat /ext/$t.log
  if grep -qF "$pass" /ext/$t.log && ! grep -q SKIP /ext/$t.log; then r=PASS; else r=FAIL; fi
  echo "==== FANOTIFY $t: $r ===="
  # After a hang (limit as in run-all.sh) later scripts would run beside stuck tasks.
  [ "$rc" != 124 ] || break
done
dmesg | grep -m5 'erofs.*failed' || true
sync
poweroff -f
INIT
chmod +x "$ROOT/init"
(cd "$ROOT" && find . | cpio -o -H newc --quiet) | gzip > "$WORK/initrd.gz"

# Neoverse-N1 has the 4K, 16K and 64K granules; QEMU 8.2 (Ubuntu 24.04) hangs booting Ubuntu's
# 7.3/7.4 arm64 kernels with `-cpu max`.
timeout "${QEMU_TIMEOUT:-300}" qemu-system-aarch64 -machine virt -cpu "${QEMU_CPU:-neoverse-n1}" -smp 2 -m 2048 -nographic -no-reboot \
  -kernel "$KERNEL" -initrd "$WORK/initrd.gz" \
  -append "console=ttyAMA0 rdinit=/init panic=-1 quiet" </dev/null | tee "$WORK/console.log"

ishare=$(sed -n 's/.*erofs-ishare-probe: status=\([a-z_]*\).*/\1/p' "$WORK/console.log" | tr -d '\r')
rc=0
bash "$(dirname "$0")/expect.sh" "$WORK/console.log" "${EXPECT:-}" "${DEMO_IMAGE:+image}" || rc=$?
echo "==== EROFS ISHARE PROBE: ${ishare:-none} ===="
[ "$rc" = 0 ]
[ -z "${EXPECT_ISHARE:-}" ] || [ "$ishare" = "$EXPECT_ISHARE" ]
page=$(sed -n 's/^==== page size \([0-9]*\) KiB.*/\1/p' "$WORK/console.log" | tr -d '\r')
[ -z "${EXPECT_PAGE_SIZE:-}" ] || [ "$page" = "$EXPECT_PAGE_SIZE" ] ||
  { echo "::error::guest page size '${page:-none}' KiB, expected $EXPECT_PAGE_SIZE"; exit 1; }
cpu=$(sed -n 's/^==== cpu part \(.*\)/\1/p' "$WORK/console.log" | tr -d '\r')
[ -z "${EXPECT_CPU_PART:-}" ] || [ "$cpu" = "$EXPECT_CPU_PART" ] ||
  { echo "::error::guest CPU part '${cpu:-none}', expected $EXPECT_CPU_PART"; exit 1; }
[ -z "${PSI_TEST:-}" ] || grep -q '==== PSI TRIGGER: PASS ====' "$WORK/console.log" ||
  { echo "::error::the PSI trigger test did not pass in the guest"; rc=1; }
for t in ${FANOTIFY_TESTS:-}; do
  grep -q "==== FANOTIFY $t: PASS ====" "$WORK/console.log" ||
    { echo "::error::fanotify $t did not pass in the guest"; rc=1; }
done
[ "$rc" = 0 ]
