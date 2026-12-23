#!/usr/bin/env bash
# Boots fresh VMs in a loop for BUDGET seconds, each running one of the steps that hung in CI, and
# keeps the log of every run that did not pass. Prints one RESULT line per VM.
#   KIND=e2e|copy  E=<dir with bin/, bin-<version>/, registry/>  LEG=<name>  VMLINUZ  RUNNER_TEMP
#   VARIANTS="base v3.6.4 ...": takes turns between them, so that they share hosts and time:
#     base     this branch's build, image and binaries on 9p, 4 vCPUs, as in CI
#     v<x>     the binaries of that release in E/bin-v<x>
#     no9p     image on a guest tmpfs, binaries read through the root virtiofs
#     cpu1, idlepoll, force9p   one vCPU; idle=poll; the root file system on 9p as well
# KIND=copy uses no nydus: it makes and mounts the loop image and copies the binaries, five times.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
OUT="$RUNNER_TEMP/out"; W="$RUNNER_TEMP/w"; mkdir -p "$OUT" "$W/d"
case $KIND in
  e2e) guest=180 host=310 pass='==== CONTAINERD E2E: PASS ====' ;;
  copy) guest=60 host=170 pass='==== COPY: PASS ====' ;;
  *) echo "unknown KIND $KIND"; exit 1 ;;
esac
# $1 is the variant, $2 the registry storage of this VM, $3 the binaries. Kept off the 9p share.
cat > "$HERE/hang-guest.sh" <<EOF
echo "guest up, \$(uname -r), clocksource \$(cat /sys/devices/system/clocksource/clocksource0/current_clocksource), cpus \$(nproc)"
modprobe erofs
D='$W/d' BIN=\$3
if [ "\$1" = no9p ]; then
  D=/run/hang-local; mkdir -p \$D /run/root; mount -t tmpfs -o size=5G none \$D
  mount --bind / /run/root; BIN=/run/root\$3
fi
echo "image on \$(stat -f -c %T \$D), binaries on \$(stat -f -c %T \$BIN)"
export HANG_MAX=45 IMG=\$D/ext4.img
cd '$HERE/../..'
if [ '$KIND' = e2e ]; then
  BIN_DIR="\$BIN" REGISTRY_DIR="\$2" LOGS=\$D/logs bash misc/fanotify/containerd-e2e.sh
else
  mkdir -p /run/m /run/bin
  for round in 1 2 3 4 5; do
    truncate -s 0 \$IMG; truncate -s 4G \$IMG; mkfs.ext4 -q -F \$IMG; mount -o loop \$IMG /run/m
    echo "round \$round mounted at \$(cut -d' ' -f1 /proc/uptime)"
    for b in containerd-nydus nydus-image nydusify containerd containerd-shim-runc-v2 ctr nerdctl registry; do
      install -m 755 "\$BIN/\$b" /run/bin/ && install -m 755 "\$BIN/\$b" /run/m/ || exit 1
    done
    sync -f /run/m; umount /run/m
    echo "round \$round done at \$(cut -d' ' -f1 /proc/uptime)"
  done && echo '==== COPY: PASS ===='
fi
echo "== kernel warnings"
dmesg | grep -iE 'detected stall|blocked for more|failed to respond|read timed out|unstable' | head -40
EOF
i=0; read -ra variants <<<"$VARIANTS"; end=$((SECONDS + BUDGET))
while [ $SECONDS -lt $end ]; do
  i=$((i + 1)); t=$SECONDS; log="$W/current.log"; registry="$W/registry-$i"; : > "$log"
  v=${variants[$(((i - 1) % ${#variants[@]}))]}; bin="$E/bin"; cpus=4 args=()
  case $v in
    v*) bin="$E/bin-$v" ;;
    cpu1) cpus=1 ;;
    idlepoll) args=(--append idle=poll) ;;
    force9p) args=(--force-9p) ;;
  esac
  [ "$KIND" != e2e ] || cp -R "$E/registry" "$registry"
  mkdir -p "$W/tmp-$i"
  "$HERE/hang-queues.sh" "$log" "$W/tmp-$i" > "$W/tmp-$i.queues" 2>&1 & watcher=$!
  # A pipe, because QEMU opens stdout and stderr by path and the two would overwrite each other.
  TMPDIR="$W/tmp-$i" "$HERE/vm-run.sh" $host --cpus $cpus --memory 6G "${args[@]}" \
    --append log_buf_len=4M --append sysctl.kernel.hung_task_timeout_secs=20 \
    --append rcupdate.rcu_cpu_stall_timeout=15 --append sysctl.fs.fanotify.watchdog_timeout=10 \
    --exec "env HANG_STRESS=1 bash $HERE/hang-timeout.sh $guest bash $HERE/hang-guest.sh $v $registry $bin" \
    < /dev/null 2>&1 | cat >> "$log"
  rc=${PIPESTATUS[0]}; r=FAIL
  hung=$(grep -a -m1 '^==== HANG: no end' "$log" | cut -c1-150)
  if [ -n "$hung" ]; then r=HANG; wait $watcher; else kill $watcher; grep -aqF "$pass" "$log" && r=pass; fi
  warn=$(sed -n '/^== kernel warnings/,$p' "$log" | grep -acE 'stall|blocked|respond')
  clock=$(sed -n '/^== kernel warnings/,$p' "$log" | grep -ac 'read timed out')
  echo "RESULT leg=$LEG kind=$KIND v=$v i=$i $r rc=$rc secs=$((SECONDS - t)) warnings=$warn clock=$clock $hung"
  # The first log of each variant is kept as a sample of a passing run.
  if [ $r != pass ] || [ "$warn" != 0 ] || [ $i -le ${#variants[@]} ]; then
    cp "$log" "$OUT/$LEG-$i-$v-$r.log"
    [ $r != HANG ] || cp "$W/tmp-$i.queues" "$OUT/$LEG-$i-$v-$r.queues"
  fi
done
echo "SUMMARY leg=$LEG vms=$i"
