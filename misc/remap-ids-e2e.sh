#!/usr/bin/env bash
# containerd `remap-ids` against the snapshotter: a user-namespaced container on a plain OCI image
# must see its own root as owner of its rootfs, be able to write to it, and containerd must not
# fall back to chowning a `<id>-remap` copy. Runs a real containerd and runc it downloads.
#
#   CONTAINERD_NYDUS     the containerd-nydus binary
#   CONTAINERD_VERSION   containerd release to test against (default 2.3.8)
#   RUNC_VERSION         runc release (default 1.3.3)
#   REMAP_IDS            the snapshotter's `remap_ids` (default true; false shows what happens
#                        when containerd declares the capability and the snapshotter ignores it)
#   IMAGE                default docker.io/library/busybox:1.36
#
# Needs root, network access to GitHub and the registry, and a kernel with idmapped overlay
# lowers (5.19+). The snapshotter root is a loop-mounted ext4: overlay cannot use an overlayfs
# upper, which is what a container's own root usually is. In a privileged Docker container, first
# move its processes out of the cgroup v2 root, or runc cannot place the test container:
#   mkdir -p /sys/fs/cgroup/init && xargs -rn1 < /sys/fs/cgroup/cgroup.procs > /sys/fs/cgroup/init/cgroup.procs
#   sed 's/ / +/g; s/^/+/' /sys/fs/cgroup/cgroup.controllers > /sys/fs/cgroup/cgroup.subtree_control
set -euo pipefail
: "${CONTAINERD_NYDUS:?}"
CONTAINERD_VERSION=${CONTAINERD_VERSION:-2.3.8}
RUNC_VERSION=${RUNC_VERSION:-1.3.3}
REMAP_IDS=${REMAP_IDS:-true}
IMAGE=${IMAGE:-docker.io/library/busybox:1.36}
WORK=${WORK:-/var/tmp/remap-ids-e2e}
ARCH=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
CTR="ctr --address $WORK/run/containerd.sock"

cleanup() {
  set +e
  [ -n "${CTRD_PID:-}" ] && kill "$CTRD_PID"
  [ -n "${SNAP_PID:-}" ] && kill "$SNAP_PID"
  wait 2>/dev/null
  grep -o " $WORK/[^ ]*" /proc/mounts | sort -r | xargs -r -n1 umount -l
}
trap cleanup EXIT

if ! containerd --version 2>/dev/null | grep -q " v$CONTAINERD_VERSION "; then
  curl -fsSL "https://github.com/containerd/containerd/releases/download/v$CONTAINERD_VERSION/containerd-$CONTAINERD_VERSION-linux-$ARCH.tar.gz" \
    | tar -xz -C /usr/local bin/containerd bin/ctr bin/containerd-shim-runc-v2
fi
if ! command -v runc >/dev/null; then
  curl -fsSL -o /usr/local/bin/runc "https://github.com/opencontainers/runc/releases/download/v$RUNC_VERSION/runc.$ARCH"
  chmod +x /usr/local/bin/runc
fi
containerd --version

grep -o " $WORK/[^ ]*" /proc/mounts | sort -r | xargs -r -n1 umount -l || true
rm -rf "$WORK"; mkdir -p "$WORK"/{fs,run}
truncate -s 2G "$WORK/fs.img"; mkfs.ext4 -q -F "$WORK/fs.img"; mount -o loop "$WORK/fs.img" "$WORK/fs"

cat > "$WORK/nydus.toml" <<EOF
[snapshotter]
profile = "containerd"
root = "$WORK/fs/nydus"
address = "$WORK/run/nydus.sock"
remap_ids = $REMAP_IDS
[snapshotter.cache]
work_dir = "$WORK/fs/nydus/cache"
[snapshotter.sysctl]
address = "$WORK/run/nydus-system.sock"
[snapshotter.containerd]
address = "$WORK/run/containerd.sock"
content_root = "$WORK/fs/containerd/io.containerd.content.v1.content"
[[snapshotter.fs_drivers]]
type = "fusedev"
EOF
cat > "$WORK/containerd.toml" <<EOF
version = 3
root = "$WORK/fs/containerd"
state = "$WORK/run/state"
[grpc]
  address = "$WORK/run/containerd.sock"
[proxy_plugins.nydus]
  type = "snapshot"
  address = "$WORK/run/nydus.sock"
  capabilities = ["remap-ids"]
[[plugins."io.containerd.transfer.v1.local".unpack_config]]
  platform = "linux/$ARCH"
  snapshotter = "nydus"
EOF

"$CONTAINERD_NYDUS" --config "$WORK/nydus.toml" > "$WORK/nydus.log" 2>&1 &
SNAP_PID=$!
for _ in $(seq 60); do [ -S "$WORK/run/nydus.sock" ] && break; sleep 0.5; done
[ -S "$WORK/run/nydus.sock" ] || { tail -20 "$WORK/nydus.log"; exit 1; }
containerd --config "$WORK/containerd.toml" > "$WORK/containerd.log" 2>&1 &
CTRD_PID=$!
for _ in $(seq 60); do $CTR version >/dev/null 2>&1 && break; sleep 0.5; done

$CTR images pull --snapshotter nydus "$IMAGE" >/dev/null
OUT=$($CTR run --rm --snapshotter nydus --remap-labels \
  --uidmap 0:100000:65536 --gidmap 0:200000:65536 "$IMAGE" remap-e2e \
  sh -c 'stat -c %u:%g / /bin; touch /made && stat -c %u:%g /made; cat /proc/self/uid_map' 2>&1) || true
echo "$OUT"

PASS=1
want() { if grep -qxF "$1" <<<"$2"; then echo "ok   $3"; else echo "FAIL $3 (no line '$1')"; PASS=0; fi; }
want "0:0" "$(sed -n 1p <<<"$OUT")" "rootfs is owned by the container's root"
want "0:0" "$(sed -n 2p <<<"$OUT")" "image files are owned by the container's root"
want "0:0" "$(sed -n 3p <<<"$OUT")" "the container's root can write its rootfs"
if grep -q -- '-remap' "$WORK/nydus.log"; then
  echo "FAIL containerd prepared a -remap copy (chown fallback)"; PASS=0
else
  echo "ok   no -remap copy"
fi
grep -i "error" "$WORK/containerd.log" | tail -5 || true

echo
if [ "$PASS" = 1 ]; then echo "==== REMAP-IDS E2E (containerd $CONTAINERD_VERSION): PASS ===="; exit 0; fi
echo "==== REMAP-IDS E2E (containerd $CONTAINERD_VERSION): FAIL ===="; tail -20 "$WORK/nydus.log"; exit 1
