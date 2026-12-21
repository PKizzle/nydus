#!/bin/bash
# End-to-end correctness gate for the containerd -> gRPC -> containerd-nydus
# mount loop. Assumes `misc/prepare.sh` has run: containerd with the nydus
# proxy plugin registered, the Rust snapshotter as a systemd service
# (config: misc/performance/snapshotter_config.toml — one fs driver pinned, sysctl
# socket /run/containerd-nydus/system.sock, plain-http registry backend), and
# nerdctl 1.7.x + CNI installed. FS_DRIVER names the one fs driver that config
# lists (fusedev, blockdev or tarfs; default fusedev); step 4 checks the image
# is served through it.
#
# Covered here:
#   1. proxy-plugin dial + Stat/List           (ctr snapshot ls)
#   2. readiness probe                         (containerd-nydus healthcheck --ready)
#   3. plain-OCI image: Prepare -> Commit -> Mounts -> runc, no nydus daemon
#   4. nydus image: mounted through the in-process daemon with FS_DRIVER, and
#      every file under /bin /lib /sbin /usr reads the same bytes as the OCI image
#   5. teardown: image removal leaves no active snapshots, service stays up
#
# Out of scope (kernel >= 6.14 required, so lima or the k3s canary, not GH
# runners): the fanotify/EROFS on-demand path and node-local auto-accel —
# see misc/fanotify/*.sh. Spegel/P2P is cluster-only.

set -euxo pipefail

readonly REGISTRY_PORT=5077
readonly FIXTURE_SRC=alpine:3.20
readonly FIXTURE=localhost:${REGISTRY_PORT}/alpine:3.20
readonly FIXTURE_NYDUS=localhost:${REGISTRY_PORT}/alpine:nydus-e2e
readonly SYSCTL_SOCKET=/run/containerd-nydus/system.sock
readonly WORK_DIR=$(mktemp -d /tmp/snapshotter-e2e.XXXXXX)
readonly SNAPSHOTTER_ROOT=/var/lib/containerd/io.containerd.snapshotter.v1.nydus
readonly FS_DRIVER=${FS_DRIVER:-fusedev}
case "$FS_DRIVER" in
    fusedev) FSTYPE='fuse(\.[^ ]+)?' ;;
    blockdev | tarfs) FSTYPE=erofs ;;
    *) echo "unknown FS_DRIVER $FS_DRIVER" >&2; exit 1 ;;
esac
# Checksums of every file the image ships outside /etc (which holds the
# runtime's bind mounts).
readonly CHECKSUMS='find /bin /lib /sbin /usr -type f | sort | xargs sha256sum'

CTR="ctr --address /run/containerd/containerd.sock"
NERDCTL="nerdctl --snapshotter nydus --insecure-registry"

cleanup() {
    $NERDCTL rmi -f "$FIXTURE" "$FIXTURE_NYDUS" >/dev/null 2>&1 || true
    rm -rf "$WORK_DIR"
}
trap cleanup EXIT

# --- 1. containerd reaches the snapshotter over the proxy-plugin socket ----
timeout 30 $CTR snapshot --snapshotter nydus ls

# --- 2. the snapshotter reports ready over the sysctl API ------------------
timeout 10 /usr/local/bin/containerd-nydus healthcheck --socket "$SYSCTL_SOCKET"
timeout 10 /usr/local/bin/containerd-nydus healthcheck --ready --socket "$SYSCTL_SOCKET"

# --- fixture registry + image ----------------------------------------------
# docker treats localhost registries as insecure out of the box, so it stages
# the fixture; everything after this line exercises the nydus stack instead.
# Docker Hub times out often enough on CI runners to be the single largest source
# of false failures here (exit 125 before any nydus code runs), so every pull is
# retried rather than failing the whole gate.
docker_pull_retry() {
    for attempt in 1 2 3 4 5; do
        if docker pull "$1"; then
            return 0
        fi
        echo "docker pull $1 failed (attempt $attempt/5); retrying in $((attempt * 5))s" >&2
        sleep $((attempt * 5))
    done
    echo "docker pull $1 failed after 5 attempts" >&2
    return 1
}

docker ps --format '{{.Names}}' | grep -q '^e2e-registry$' || {
    docker_pull_retry registry:2
    docker run -d --name e2e-registry -p ${REGISTRY_PORT}:5000 registry:2
}
timeout 60 sh -c "until curl -sf http://localhost:${REGISTRY_PORT}/v2/; do sleep 1; done"
docker_pull_retry "$FIXTURE_SRC"
docker tag "$FIXTURE_SRC" "$FIXTURE"
docker push "$FIXTURE"

# --- 3. plain-OCI path: Prepare/Commit/Mounts loop without any daemon ------
output=$(timeout 300 $NERDCTL run --rm --net=none "$FIXTURE" sh -c 'echo E2E_OK && cat /etc/alpine-release')
echo "$output" | grep -q "E2E_OK"
echo "$output" | grep -q "^3\.20"
timeout 300 $NERDCTL run --rm --net=none "$FIXTURE" sh -c "$CHECKSUMS" > "$WORK_DIR/oci.sha256"
test "$(wc -l < "$WORK_DIR/oci.sha256")" -gt 10

# --- 4. nydus image over the in-process daemon -----------------------------
timeout 300 nydusify convert \
    --source "$FIXTURE" \
    --target "$FIXTURE_NYDUS" \
    --plain-http \
    --nydus-image /usr/local/bin/nydus-image \
    --work-dir "$WORK_DIR"
container=$(timeout 300 $NERDCTL run -d --net=none "$FIXTURE_NYDUS" sleep 600)
# Served through the configured driver: a daemon mount of the expected type,
# which ignores setuid bits and device nodes in the image.
daemon_mounts=$(grep -E " $SNAPSHOTTER_ROOT/daemons/[^/ ]+/mnt $FSTYPE " /proc/self/mounts)
echo "$daemon_mounts"
for flag in nosuid nodev; do
    if echo "$daemon_mounts" | awk '{ print "," $4 "," }' | grep -v ",$flag,"; then
        echo "a daemon mount lacks $flag" >&2
        exit 1
    fi
done
output=$(timeout 60 $NERDCTL exec "$container" cat /etc/alpine-release)
echo "$output" | grep -q "^3\.20"
timeout 300 $NERDCTL exec "$container" sh -c "$CHECKSUMS" > "$WORK_DIR/nydus.sha256"
diff "$WORK_DIR/oci.sha256" "$WORK_DIR/nydus.sha256"
$NERDCTL rm -f "$container"

# The nydus image must have gone through a daemon mount, not the plain
# overlay path: the supervisor's records list it.
curl -sf --unix-socket "$SYSCTL_SOCKET" http://localhost/api/v1/daemons/records | grep -q "alpine"

# --- 5. teardown leaves no residue ------------------------------------------
$NERDCTL rmi -f "$FIXTURE" "$FIXTURE_NYDUS"
if $CTR snapshot --snapshotter nydus ls | grep -w Active; then
    echo "leaked active snapshots after image removal" >&2
    exit 1
fi
systemctl is-active nydus-snapshotter

echo "snapshotter-e2e: all checks passed"
