#!/usr/bin/env bash
# Boots fresh VMs in a loop for BUDGET seconds, each running the containerd e2e or all fanotify
# suites, and prints one RESULT line per VM. Logs of runs that did not pass, or in which a task was
# blocked for more than 10 s, are kept.
#   KIND=e2e|suites  LEG=<name>  VMLINUZ  RUNNER_TEMP  E=<dir with bin/, registry/, tests/>
#   VARIANTS="9p tmpfs disk": where the image, the logs and the registry live; the variants take
#   turns, so that they share hosts and time:
#     9p     a vng --rwdir
#     tmpfs  the guest's /var/tmp
#     disk   an ext4 on a virtio-blk disk, a sparse file on the runner
#   and, with 9p, one change each to find the lost notification:
#     noioeventfd  kicks reach QEMU synchronously in the vCPU thread, not through an eventfd
#     noeventidx   no notification suppression by index
#     pci          a q35 machine: PCI devices with MSI-X instead of virtio-mmio on the IOAPIC
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
OUT="$RUNNER_TEMP/out"; W="$RUNNER_TEMP/w"; mkdir -p "$OUT" "$W"
case $KIND in
  e2e) guest=480 host=600 pass='==== CONTAINERD E2E: PASS ====' ;;
  suites) guest=800 host=900 pass='==== ALL FANOTIFY SUITES: PASS ====' ;;
  *) echo "unknown KIND $KIND"; exit 1 ;;
esac
# $1 is the variant, $2 a 9p directory of this VM. The file itself is read through virtiofs.
cat > "$HERE/hang-guest.sh" <<EOF
echo "guest up, \$(uname -r), cpus \$(nproc)"
modprobe erofs
case \$1 in
  9p | noioeventfd | noeventidx | pci) D=\$2
    # The latency of the share itself, before the test loads it.
    for bs in 4k 512k; do
      dd if=/dev/zero of=\$D/probe bs=\$bs count=500 conv=notrunc 2>&1 | sed -n "s/^.*copied/9P PROBE \$bs x 500/p"
    done ;;
  tmpfs) D=/var/tmp ;;
  disk) D=/run/disk; mkdir \$D; mkfs.ext4 -q -F /dev/vda; mount /dev/vda \$D ;;
esac
# uptime, loop0: reads, sectors read, writes, sectors written, in flight, ms busy; MemAvailable kB
( while sleep 5; do
    echo "\$(cut -d' ' -f1 /proc/uptime) \$(awk '\$3=="loop0"{print \$4,\$6,\$8,\$10,\$12,\$13}' /proc/diskstats) \$(awk '/^MemAvail/{print \$2}' /proc/meminfo)"
  done > /run/samples ) &
export IMG=\$D/ext4.img
mkdir -p /run/systemd/resolve
[ -e /etc/resolv.conf ] || echo 'nameserver 127.0.0.1' > /run/systemd/resolve/stub-resolv.conf
cd '$HERE/../..'
if [ '$KIND' = e2e ]; then
  cp -R '$E/registry' \$D/registry
  BIN_DIR='$E/bin' REGISTRY_DIR=\$D/registry bash misc/fanotify/containerd-e2e.sh
else
  T='$E/tests'
  NYDUS_IMAGE='$E/bin/nydus-image' NYDUSD=\$T/nydusd SNAPSHOTTER_TEST_BIN=\$T/snapshotter-tests \
  SERVICE_TEST_BIN=\$T/service-tests STORAGE_TEST_BIN=\$T/storage-tests MMAP_CAT=\$T/mmap-cat \
    bash misc/fanotify/run-all.sh
fi
echo "PEAK image_mib=\$(du -m \$IMG | cut -f1) tmpfs_mib=\$(df -m --output=used /var/tmp | tail -1 | tr -d ' ') min_available_mib=\$(awk 'NR==1||\$8<m{m=\$8}END{print int(m/1024)}' /run/samples)"
echo "== samples"; cat /run/samples
echo "== kernel warnings"
dmesg | grep -iE 'detected stall|blocked .*more than|failed to respond|oom-kill|Out of memory' | head -40
EOF
psi() { awk -F'total=' '/^some/{print $2}' "/proc/pressure/$1"; }
steal() { awk '/^cpu /{print $9}' /proc/stat; }
i=0; bad=0; read -ra variants <<<"$VARIANTS"; end=$((SECONDS + BUDGET))
while [ $SECONDS -lt $end ]; do
  i=$((i + 1)); t=$SECONDS; log="$W/current.log"; : > "$log"; mkdir -p "$W/tmp-$i" "$W/d-$i"
  v=${variants[$(((i - 1) % ${#variants[@]}))]}; args=()
  export RWDIR='' QEMU_OPTS=''
  case $v in
    9p) RWDIR="$RUNNER_TEMP" ;;
    noioeventfd) RWDIR="$RUNNER_TEMP" QEMU_OPTS="-global virtio-mmio.ioeventfd=off" ;;
    noeventidx) RWDIR="$RUNNER_TEMP" QEMU_OPTS="-global virtio-9p-device.event_idx=off" ;;
    pci) RWDIR="$RUNNER_TEMP" args=(--disable-microvm) ;;
    disk) truncate -s 8G "$W/tmp-$i/disk.img"; args=(--disk "$W/tmp-$i/disk.img") ;;
  esac
  c0=$(psi cpu) d0=$(psi io) s0=$(steal)
  "$HERE/hang-queues.sh" "$W/tmp-$i" > "$W/tmp-$i.queues" 2>&1 & watcher=$!
  # A pipe, because QEMU opens stdout and stderr by path and the two would overwrite each other.
  TMPDIR="$W/tmp-$i" "$HERE/vm-run.sh" $host --cpus 4 --memory 6G "${args[@]}" \
    --append log_buf_len=4M --append sysctl.kernel.hung_task_timeout_secs=10 \
    --append sysctl.fs.fanotify.watchdog_timeout=10 \
    --exec "env HANG_STRESS=1 bash $HERE/hang-timeout.sh $guest bash $HERE/hang-guest.sh $v $W/d-$i" \
    < /dev/null 2>&1 | cat >> "$log"
  rc=${PIPESTATUS[0]}; r=FAIL
  hung=$(grep -a -m1 '^==== HANG: no end' "$log" | cut -c1-150)
  kill $watcher 2>/dev/null; wait $watcher 2>/dev/null
  if [ -n "$hung" ]; then r=HANG; elif grep -aqF "$pass" "$log"; then r=pass; fi
  blocked=$(sed -n '/^== kernel warnings/,$p' "$log" | grep -acE 'more than|stall|respond|emory|oom')
  echo "RESULT leg=$LEG kind=$KIND v=$v i=$i $r rc=$rc secs=$((SECONDS - t)) blocked=$blocked quiet_s=$(sed -n 's/.*RESUMED after \([0-9]*\) s.*/\1/p' "$W/tmp-$i.queues" | sort -n | tail -1)" \
    "psi_cpu_ms=$((($(psi cpu) - c0) / 1000)) psi_io_ms=$((($(psi io) - d0) / 1000)) steal=$(($(steal) - s0))" \
    "$(grep -a -m1 '^PEAK' "$log" | tr -d '\r') $(grep -a '^9P PROBE' "$log" | tr -d '\r' | tr '\n' ' ') $hung"
  cp "$log" "$OUT/$LEG-$i-$v-$r.log"
  cp "$W/tmp-$i.queues" "$OUT/$LEG-$i-$v-$r.queues"
  # Return this VM's disk space and page cache; a full runner disk would look like a slow one.
  truncate -c -s 0 "$W/d-$i/ext4.img" "$W/tmp-$i/disk.img" 2>/dev/null
  # A broken harness fails every time: stop early instead of using up the budget.
  [ $r = pass ] || bad=$((bad + 1))
  if [ $i = $((2 * ${#variants[@]})) ] && [ $bad = $i ]; then echo "nothing passes"; exit 1; fi
done
echo "SUMMARY leg=$LEG vms=$i"
