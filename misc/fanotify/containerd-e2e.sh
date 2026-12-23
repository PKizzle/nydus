#!/usr/bin/env bash
# The production path end to end: containerd -> Prepare -> in-process fanotify daemon ->
# container reads, and the auto-accel lifecycle (Prepare enqueues the node-local conversion,
# the sidecar lands in the content store, the next container runs on its daemon mount).
# Starts a registry, the snapshotter (fanotify driver only, auto_zran on) and containerd
# without systemd or docker, then runs misc/snapshotter-e2e.sh against them. The fanotify-vm
# workflow runs it as root inside a virtme-ng guest.
#
#   BIN_DIR       containerd-nydus, nydus-image, nydusify, containerd, containerd-shim-runc-v2, ctr,
#                 nerdctl and the registry:2 `registry` binary; runc must be on PATH
#   REGISTRY_DIR  registry storage already holding localhost:5077/alpine:3.20 and
#                 $AUTO_ACCEL_FIXTURE, both with gzip layers
#   IMG           ext4 image file to create for /var/lib/containerd (tmpfs and overlayfs have
#                 no pre-content marks)
set -euo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd)
: "${BIN_DIR:?}" "${REGISTRY_DIR:?}" "${IMG:?}"
export AUTO_ACCEL_FIXTURE=${AUTO_ACCEL_FIXTURE:-localhost:5077/busybox:1.36}
LOGS=${LOGS:-$(dirname "$IMG")/containerd-e2e-logs}
STATE=/var/lib/containerd
pids=()

cleanup() {
  status=$?
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
  if [ "$status" != 0 ]; then
    for log in snapshotter containerd registry; do
      echo "==== last lines of $log.log ===="; tail -n 80 "$LOGS/$log.log" || true
    done
  fi
  { grep " $STATE" /proc/self/mounts || true; } | awk '{print $2}' | sort -r | xargs -r -n1 umount -l || true
  echo "==== CONTAINERD E2E: $([ "$status" = 0 ] && echo PASS || echo FAIL) ===="
}
trap cleanup EXIT

mkdir -p "$LOGS" "$STATE" /usr/local/bin /etc/nydus /etc/containerd /run/containerd-nydus
rm -f "$IMG"; truncate -s 4G "$IMG"; mkfs.ext4 -q -F "$IMG"; mount -o loop "$IMG" "$STATE"
[ -e /sys/fs/cgroup/cgroup.controllers ] || mount -t cgroup2 none /sys/fs/cgroup
ip link set lo up
# A runner's resolv.conf links into /run, empty in a guest; nydusify's resolver needs one.
mkdir -p /run/systemd/resolve
[ -e /etc/resolv.conf ] || echo 'nameserver 127.0.0.1' > /run/systemd/resolve/stub-resolv.conf
command -v runc
# snapshotter-e2e.sh and the auto_zran default expect these under /usr/local/bin.
for bin in containerd-nydus nydus-image nydusify containerd containerd-shim-runc-v2 ctr nerdctl registry; do
  install -m 755 "$BIN_DIR/$bin" /usr/local/bin/
done
# Every `timeout` below and in snapshotter-e2e.sh dumps the stuck tasks before it ends a command.
mkdir -p "$LOGS/bin"; ln -sf "$HERE/fanotify/hang-timeout.sh" "$LOGS/bin/timeout"
export PATH=$LOGS/bin:/usr/local/bin:$PATH

cat > "$LOGS/registry.yml" <<EOF
version: 0.1
storage:
  filesystem:
    rootdirectory: $REGISTRY_DIR
http:
  addr: 127.0.0.1:5077
EOF
registry serve "$LOGS/registry.yml" > "$LOGS/registry.log" 2>&1 & pids+=($!)

cat > /etc/nydus/config.toml <<EOF
[snapshotter]
profile = "containerd"
root = "$STATE/io.containerd.snapshotter.v1.nydus"
address = "/run/containerd-nydus/containerd-nydus-grpc.sock"
fs_driver_policy = "auto"

[snapshotter.daemon]
recover_policy = "restart"
log_level = "info"

[snapshotter.cache]
work_dir = "$STATE/io.containerd.snapshotter.v1.nydus/cache"
# The slow pass runs the sidecar sweep and pin; snapshotter-e2e.sh waits for both.
gc_period = "5s"

[snapshotter.recon]
period = "5s"

[snapshotter.sysctl]
enable = true
address = "/run/containerd-nydus/system.sock"

[snapshotter.features]
referrer_detect = false
dual_index_detect = false
prefetch = false

# The only candidate: a fallback to fusedev would pass every check but the mount type.
[[snapshotter.fs_drivers]]
type = "fanotify"

[snapshotter.auto_zran]
enable = true
work_dir = "$STATE/nydus-auto-zran"
# No peer mirror here: convert at once.
peer_sidecar_wait = "0s"

[backends.registry]
plain_http = true
skip_verify = true
EOF
# fanotify is selected only when a systemd fd store would keep its group across a crash. The
# guest has no systemd: FDSTORE tells the probe a store exists, and this stands in for it (nothing
# restarts the snapshotter here). Like systemd it keeps every fd under its FDNAME and closes
# them on FDSTOREREMOVE: a stopped daemon's group left open here would block every later read of
# its cache files.
stub='
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); s.bind(sys.argv[1])
while True: socket.recv_fds(s, 4096, 1024)
'
[ -n "${OLD_STUB:-}" ] || stub='
import os, socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); s.bind(sys.argv[1])
store = {}
while True:
    msg, fds, _, _ = socket.recv_fds(s, 4096, 1024)
    tags = msg.decode().splitlines()
    name = next((t[7:] for t in tags if t.startswith("FDNAME=")), "stored")
    if "FDSTOREREMOVE=1" in tags: fds += store.pop(name, [])
    elif "FDSTORE=1" in tags: store.setdefault(name, []).extend(fds); continue
    for fd in fds: os.close(fd)
'
python3 -c "$stub" /run/containerd-nydus/notify.sock > "$LOGS/notify.log" 2>&1 & pids+=($!)
timeout 10 sh -c 'until [ -S /run/containerd-nydus/notify.sock ]; do sleep 0.2; done'
NOTIFY_SOCKET=/run/containerd-nydus/notify.sock FDSTORE=512 RUST_BACKTRACE=1 \
  containerd-nydus --config /etc/nydus/config.toml > "$LOGS/snapshotter.log" 2>&1 &
pids+=($!); export SNAPSHOTTER_PID=$!
timeout 60 sh -c 'until [ -S /run/containerd-nydus/containerd-nydus-grpc.sock ]; do sleep 1; done'

install -m 644 "$HERE/performance/containerd_config.toml" /etc/containerd/config.toml
containerd --config /etc/containerd/config.toml > "$LOGS/containerd.log" 2>&1 & pids+=($!)
timeout 60 sh -c 'until ctr version >/dev/null 2>&1; do sleep 1; done'

# k8s.io, the CRI namespace: containerd's CRI plugin handles its image events, as on a node.
CONTAINERD_LOG="$LOGS/containerd.log" CONTAINERD_NAMESPACE=k8s.io FS_DRIVER=fanotify FIXTURES_STAGED=1 bash "$HERE/snapshotter-e2e.sh"
