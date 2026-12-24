#!/usr/bin/env bash
# Host side of a stress VM: notices when QEMU stops moving data, from /proc/<qemu>/io so that
# watching wakes nothing, and only then asks QEMU's monitor for the state of the 9p device.
# $1 is the VM's TMPDIR, where vm-run.sh keeps the monitor. Prints one STALL block per pause of
# 10 s or more; an idle guest causes those too, so compare with the guest's own report.
#   ring avail idx > last_avail_idx   the guest's kick never reached QEMU
#   last_avail_idx > used_idx         QEMU still owes a reply
#   all equal                         QEMU replied; isr != 0 or an IOAPIC pin with irr set means
#                                     that the guest has not taken the interrupt
set -u
until mon=$(echo "$1"/*/mon.in); [ -p "$mon" ]; do sleep 0.5; done
until qemu=$(pgrep -n qemu-system); do sleep 0.5; done
cat "${mon%in}out" > "$1/monitor.log" & reader=$!
trap 'kill $reader 2>/dev/null' EXIT
io() { sudo cat "/proc/$qemu/io" 2>/dev/null | awk '/^(syscr|syscw)/{s+=$2}END{print s+0}'; }
ask() { timeout 3 sh -c 'echo "$1" > "$0"' "$mon" "$1"; sleep 0.3; }
report() {
  local from t; from=$(stat -c %s "$1/monitor.log")
  if [ -z "${paths:-}" ]; then
    ask "info virtio"
    paths=$(tr -d '\r' < "$1/monitor.log" | sed -nE 's/.*(\/machine[^ ]*) \[virtio-9p.*/\1/p' | sort -u)
  fi
  for p in $paths; do ask "info virtio-queue-status $p 0"; ask "info virtio-queue-element $p 0"; ask "info virtio-status $p"; done
  ask "info pic"
  tail -c "+$((from + 1))" "$1/monitor.log" | tr -d '\r' | sed 's/\x1b\[[0-9;]*[A-Za-z]//g' | grep -vE '^\(qemu\)|Header|_F_|^ *$'
  for t in /proc/"$qemu"/task/*; do
    echo "-- $(cat "$t/comm") $(sudo cat "$t/wchan") $(sudo cat "$t/syscall" | cut -d' ' -f1-4)"
  done
}
last=$(io) quiet=0
while sleep 2; do
  now=$(io); [ "$now" != 0 ] || exit 0
  if [ $((now - last)) -lt 20 ]; then
    quiet=$((quiet + 2))
    if [ $quiet = 10 ]; then
      echo "==== STALL quiet for 10 s at $(date +%T.%N)"; report "$1"; a=$(io); sleep 3
      echo "== 3 s after the queries: $(($(io) - a)) more syscalls"; report "$1"
    fi
  else
    [ $quiet -lt 10 ] || echo "==== RESUMED after $quiet s at $(date +%T.%N)"
    quiet=0
  fi
  last=$now
done
