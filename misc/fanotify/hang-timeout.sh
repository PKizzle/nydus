#!/usr/bin/env bash
# `timeout <seconds> <command...>` that explains a hang: when the limit passes it dumps the state
# of the stuck tasks first, then lets timeout(1) end the command (exit status 124). Prints nothing
# otherwise. run-all.sh and containerd-e2e.sh put it on PATH as `timeout`, so every `timeout` in
# the scripts they run dumps too. Needs root and GNU timeout at /usr/bin/timeout.
#
# The dump goes to stderr, or to fd 9 when that is open: callers silence the command's stderr.
#
#   HANG_VM   set by vm-run.sh, which runs this on the host around a whole guest: the directory
#             with the pipes of QEMU's monitor and the guest's emergency console
set -u

# /proc/<pid>/cmdline and `ps` take the mmap lock a stuck task may hold, so neither is used here.
dump_tasks() {
  local p t fd comm stat all
  echo "== threads of every process, and kernel threads that are in D state or serve ext4 and loop"
  for p in /proc/[0-9]*; do
    { comm=$(<"$p/comm"); } 2>/dev/null || continue
    # Kernel threads have no executable; most of them idle.
    all=$(readlink "$p/exe"); case $comm in jbd2* | *loop*) all=1 ;; esac
    for fd in "$p"/fd/*; do
      [ "$(readlink "$fd")" = "anon_inode:[fanotify]" ] || continue
      echo "-- fdinfo of fanotify group ${p#/proc/}/${fd##*/} ($comm)"; head -n 60 "$p/fdinfo/${fd##*/}"
    done
    for t in "$p"/task/[0-9]*; do
      { stat=$(<"$t/stat"); } 2>/dev/null || continue
      stat=${stat##*) }; stat=${stat%% *}
      [ -n "$all" ] || [ "$stat" = D ] || continue
      echo "-- ${p#/proc/}/${t##*/} $(<"$t/comm") state=$stat wchan=$(<"$t/wchan") syscall=$(<"$t/syscall")"
      cat "$t/stack"
    done
  done 2>/dev/null
  echo "== /proc/locks"; cat /proc/locks
}

dump() {
  echo "==== HANG: no end after ${limit}s: ${cmdline:0:300} ===="
  if [ -n "${HANG_VM:-}" ]; then
    # The NMI makes the guest panic with panic_print, see vm-run.sh; QEMU then exits.
    /usr/bin/timeout 5 sh -c 'echo nmi > "$0/mon.in"' "$HANG_VM"
    for _ in {1..30}; do kill -0 "$cmd" 2>/dev/null || break; sleep 1; done
    tail -n 1500 "$HANG_VM/console"
  else
    # hang-queues.sh reads QEMU's queues on the host meanwhile; the dump's own I/O may end the stall.
    [ -z "${HANG_STRESS:-}" ] || { cat /proc/interrupts; sleep 10; }
    dump_tasks
    echo "== end of dmesg, with sysrq-w (blocked tasks) and sysrq-l (CPU backtraces)"
    echo w > /proc/sysrq-trigger; echo l > /proc/sysrq-trigger; sleep 1
    dmesg | tail -n 500
  fi
  if [ -n "${HANG_STRESS:-}" ]; then echo "== again, after the dump"; cat /proc/interrupts; dump_tasks; echo "== samples"; cat /run/samples; fi
  echo "==== HANG: end of dump ===="
}

limit=$1; shift
[ "$limit" -le "${HANG_MAX:-$limit}" ] || limit=$HANG_MAX
cmdline=$*
# The 60s on top only bound a dump that hangs itself.
/usr/bin/timeout $((limit + 60)) "$@" <&0 & cmd=$!
sleep "$limit" >/dev/null 2>&1 & timer=$!
wait -n
if kill -0 "$cmd" 2>/dev/null; then
  if { : >&9; } 2>/dev/null; then dump >&9 2>&1; else dump >&2; fi
  # On SIGALRM timeout(1) acts as if its own limit had passed.
  kill -ALRM "$cmd" 2>/dev/null
  wait "$cmd"
  exit 124
fi
kill "$timer" 2>/dev/null
wait "$cmd"
