#!/usr/bin/env bash
# Boots fresh VMs in a loop for BUDGET seconds, each running one of the steps that hung in CI, and
# keeps the log of every run that did not pass. Prints one RESULT line per VM.
#   KIND=e2e|unmount|folio|control  E=<dir with bin/, registry/, tests/>  VMLINUZ  RUNNER_TEMP
#   LEG=<name>  VM_ARGS=<more vng args>  STORAGE=virtiofs|local  OLD_STUB=1  CPUS=4
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
OUT="$RUNNER_TEMP/out"; W="$RUNNER_TEMP/w"; mkdir -p "$OUT" "$W/d"
HT="$HERE/hang-timeout.sh"
case $KIND in
  e2e) guest=300 host=420 mem=6G cpus=4 pass='==== CONTAINERD E2E: PASS ====' ;;
  unmount) guest=45 host=130 mem=6G cpus=4 pass='==== RELEASE-UNMOUNT: PASS ====' ;;
  folio) guest=30 host=110 mem=1G cpus=2 pass='live source padded in place' ;;
  control) guest=45 host=130 mem=6G cpus=4 pass='==== CONTROL: PASS ====' ;;
  *) echo "unknown KIND $KIND"; exit 1 ;;
esac
cpus=${CPUS:-$cpus}
# $1 is the registry storage of this VM.
cat > "$W/guest.sh" <<EOF
echo "guest up, \$(uname -r), clocksource \$(cat /sys/devices/system/clocksource/clocksource0/current_clocksource), cpus \$(nproc)"
grep -H . /proc/sys/fs/fanotify/*watchdog* /proc/sys/kernel/hung_task_timeout_secs 2>/dev/null
modprobe erofs
D='$W/d'
if [ '$STORAGE' = local ]; then D=/run/hang-local; mkdir -p \$D; mount -t tmpfs -o size=5G none \$D; fi
export HANG_MAX=45 RECON_PASS_SECONDS=1 OLD_STUB='${OLD_STUB:-}' IMG=\$D/ext4.img
cd '$HERE/../..'
if [ '$KIND' = e2e ]; then
  BIN_DIR='$E/bin' REGISTRY_DIR="\$1" LOGS=\$D/logs bash misc/fanotify/containerd-e2e.sh
else
  truncate -s 0 \$IMG; truncate -s 4G \$IMG; mkfs.ext4 -q -F \$IMG
  mkdir -p /var/tmp/m; mount -o loop \$IMG /var/tmp/m
  case '$KIND' in
    folio) '$E/tests/erofs_folio_probe' /var/tmp/m '$E/tests/demo.erofs' ;;
    unmount)
      printf '%s\n' '#!/bin/sh' 'while [ "\$1" != "--lib" ]; do shift; done; test=\$2; shift 3' \
        'exec $E/tests/snapshotter-tests "\$test" "\$@"' > /var/tmp/m/cargo
      chmod +x /var/tmp/m/cargo
      CARGO=/var/tmp/m/cargo NYDUS_IMAGE='$E/bin/nydus-image' ROOT=/var/tmp/m/r \
        bash misc/fanotify/release-unmount-test.sh ;;
    control) python3 misc/fanotify/hang-control.py /var/tmp/m ;;
  esac
fi
echo "== kernel warnings"
dmesg | grep -iE 'stall|blocked for more|hung|watchdog|clocksource|unstable|lost|respond|WARNING|BUG' |
  grep -viE 'NMI watchdog|Command line' | head -40
EOF
steal() { awk '/^cpu /{print $9}' /proc/stat; }
s0=$(steal); i=0; end=$((SECONDS + BUDGET))
while [ $SECONDS -lt $end ]; do
  i=$((i + 1)); t=$SECONDS; log="$W/current.log"; registry="$W/registry-$i"
  [ "$KIND" != e2e ] || cp -R "$E/registry" "$registry"
  # shellcheck disable=SC2086
  "$HERE/vm-run.sh" $host --cpus "$cpus" --memory $mem ${VM_ARGS:-} \
    --append log_buf_len=4M --append sysctl.kernel.hung_task_timeout_secs=20 \
    --append rcupdate.rcu_cpu_stall_timeout=15 --append sysctl.fs.fanotify.watchdog_timeout=10 \
    --exec "bash $HT $guest bash $W/guest.sh $registry" < /dev/null > "$log" 2>&1
  rc=$?; r=FAIL
  if grep -q '^==== HANG: no end' "$log"; then r=HANG; elif grep -qF "$pass" "$log"; then r=pass; fi
  warn=$(sed -n '/^== kernel warnings/,$p' "$log" | grep -ciE 'stall|blocked for more|respond')
  echo "RESULT leg=$LEG kind=$KIND i=$i $r rc=$rc secs=$((SECONDS - t)) warnings=$warn"
  # The first log is kept as a sample of a passing run.
  if [ $r != pass ] || [ "$warn" != 0 ] || [ $i = 1 ]; then cp "$log" "$OUT/$LEG-$i-$r.log"; fi
done
echo "SUMMARY leg=$LEG vms=$i steal_ticks=$(($(steal) - s0))"
