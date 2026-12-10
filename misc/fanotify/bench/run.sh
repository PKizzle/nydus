#!/usr/bin/env bash
# usage: run.sh <images> <threads> <readers> <idle_secs> <localfs|http>
# Prints fanbench's summary lines. Run from the repo root, as root, with /bench on ext4.
set -u
bash misc/fanotify/bench/setup.sh /bench "$1" "$5" >/dev/null 2>&1 || { echo setup failed; exit 1; }
sync; echo 3 > /proc/sys/vm/drop_caches
./target/release/examples/fanbench /bench "$1" "$2" "$3" "$4" 2>&1 \
  | grep -E "METRIC|READ|panic|ERROR" | sed "s/^/[n=$1 t=$2 r=$3 $5] /"
for m in /bench/img*/mnt; do umount -l "$m" 2>/dev/null; done
