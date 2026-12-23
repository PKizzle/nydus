#!/usr/bin/env bash
# Host side of a stress VM: waits until its log ($1) reports a hang, then prints QEMU's view of the
# 9p and virtiofs queues and what QEMU's threads wait in. $2 is the VM's TMPDIR, where vm-run.sh
# keeps the monitor. Reading the result: last_avail_idx behind the guest's avail index means the
# kick never reached QEMU; inuse > 0 means QEMU still owes a reply; both equal and inuse 0 means
# QEMU replied and the guest missed the interrupt.
set -u
until grep -q '^==== HANG: no end' "$1" 2>/dev/null; do sleep 0.5; done
mon=$(echo "$2"/*/mon.in); [ -p "$mon" ] || exit 0
timeout 20 cat "${mon%in}out" > "$2/monitor.log" &
ask() { timeout 3 sh -c 'echo "$1" > "$0"' "$mon" "$1"; sleep 0.4; }
ask "info virtio"
paths=$(tr -d '\r' < "$2/monitor.log" | sed -nE 's/.*(\/machine[^ ]*) \[(virtio-9p|vhost-user-fs).*/\1/p' | sort -u)
for round in 1 2; do
  echo "== round $round $(date +%T.%N)"
  for p in $paths; do ask "info virtio-queue-status $p 0"; ask "info virtio-queue-element $p 0"; done
  for t in /proc/"$(pgrep -n qemu-system)"/task/*; do
    echo "-- $(cat "$t/comm") $(sudo cat "$t/wchan") $(sudo cat "$t/syscall")"
  done
  sleep 1
done
wait
echo "== monitor"; tr -d '\r' < "$2/monitor.log" | sed 's/\x1b\[[0-9;]*[A-Za-z]//g' | grep -v '^(qemu)'
