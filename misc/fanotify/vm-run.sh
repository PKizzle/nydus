#!/usr/bin/env bash
# Runs `vng --run "$VMLINUZ" <args...>` for at most <seconds>. hang-timeout.sh inside the guest
# reports a stuck test; this one covers a guest too frozen to report, or stuck before or after the
# tests. It injects an NMI through QEMU's monitor, on which the guest kernel panics and prints its
# log, the blocked tasks and every CPU's backtrace to an extra serial port, shown only then. That
# port is an earlycon because Linux drives one 8250 console at most, and vng claims ttyS0.
#
#   vm-run.sh <seconds> <vng args...>     needs VMLINUZ and RUNNER_TEMP (shared read-write)
set -euo pipefail
limit=$1; shift
HANG_VM=$(mktemp -d); export HANG_VM
trap 'rm -rf "$HANG_VM"' EXIT
mkfifo "$HANG_VM/mon.in" "$HANG_VM/mon.out"
# panic_print: 0x20 replays the kernel log, 0x40 all CPUs' backtraces, 0x80 blocked tasks.
"$(dirname "$0")/hang-timeout.sh" "$limit" \
  vng --run "$VMLINUZ" --user root ${RWDIR:+--rwdir "$RWDIR"} \
  --append earlycon=uart8250,io,0x2f8,115200 --append keep_bootcon --append panic_print=0xe0 \
  --append unknown_nmi_panic --append sysctl.kernel.panic_on_unrecovered_nmi=1 "$@" \
  --qemu-opts="-chardev file,id=hang,path=$HANG_VM/console -device isa-serial,index=1,chardev=hang -chardev pipe,id=mon,path=$HANG_VM/mon -mon chardev=mon ${QEMU_OPTS:-}"
