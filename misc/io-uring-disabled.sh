#!/usr/bin/env bash
# Fails unless io_uring is unavailable to this process, as on a host with
# kernel.io_uring_disabled=2: io_uring_setup(2) must fail with EPERM. A CI leg that sets the
# sysctl checks this, so it cannot pass on io_uring when the setting did not take.
set -euo pipefail
echo "kernel.io_uring_disabled = $(cat /proc/sys/kernel/io_uring_disabled)"
python3 - <<'PY'
import ctypes, errno, sys
libc = ctypes.CDLL(None, use_errno=True)
params = ctypes.create_string_buffer(120)  # struct io_uring_params
fd = libc.syscall(425, 1, params)  # __NR_io_uring_setup on x86_64 and arm64
err = ctypes.get_errno()
if fd >= 0 or err != errno.EPERM:
    print(f"FAIL: io_uring_setup returned {fd} ({errno.errorcode.get(err, err)}), expected EPERM")
    sys.exit(1)
print("io_uring_setup: EPERM, io_uring is off")
PY
