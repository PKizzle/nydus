#!/bin/bash
# End-to-end correctness gate for the containerd -> gRPC -> containerd-nydus
# mount loop. Assumes `misc/prepare.sh` has run: containerd with the nydus
# proxy plugin registered, the Rust snapshotter as a systemd service
# (config: misc/performance/snapshotter_config.toml — one fs driver pinned, sysctl
# socket /run/containerd-nydus/system.sock, plain-http registry backend), and
# nerdctl 1.7.x + CNI installed. misc/use-containerd.sh switches to another
# containerd version, with the config the Helm chart writes. FS_DRIVER names
# the one fs driver the snapshotter config lists (fusedev, blockdev, tarfs or
# fanotify; default fusedev); step 4 checks the image is served through it.
# misc/fanotify/containerd-e2e.sh runs it without systemd or docker
# (FIXTURES_STAGED, SNAPSHOTTER_PID) with the fanotify driver and auto-accel on
# (AUTO_ACCEL_FIXTURE).
#
# Covered here:
#   1. proxy-plugin dial + Stat/List           (ctr snapshot ls)
#   2. readiness probe                         (containerd-nydus healthcheck --ready)
#   3. plain-OCI image: Prepare -> Commit -> Mounts -> runc, no nydus daemon
#   4. nydus image: mounted through the in-process daemon with FS_DRIVER, and
#      every file under /bin /lib /sbin /usr reads the same bytes as the OCI image.
#      With NERDCTL_CONVERT (a nerdctl v2 binary) set, the same for an image that
#      `nerdctl image convert --nydus` built with our nydus-image
#   5. AUTO_ACCEL_FIXTURE set: a plain OCI image is converted node-locally;
#      the next container runs on the auto-accel daemon mount and reads the
#      same bytes as the first one, which ran on the overlay of its layers;
#      the reconciler pins the sidecar record and containerd survives it
#   6. teardown: image removal leaves no active snapshots, service stays up
#
# Spegel/P2P is cluster-only.

set -euxo pipefail

readonly REGISTRY_PORT=5077
readonly FIXTURE_SRC=alpine:3.20
readonly FIXTURE=localhost:${REGISTRY_PORT}/alpine:3.20
readonly FIXTURE_NYDUS=localhost:${REGISTRY_PORT}/alpine:nydus-e2e
readonly FIXTURE_NERDCTL=${NERDCTL_CONVERT:+localhost:${REGISTRY_PORT}/alpine:nerdctl-e2e}
readonly SYSCTL_SOCKET=/run/containerd-nydus/system.sock
readonly WORK_DIR=$(mktemp -d /tmp/snapshotter-e2e.XXXXXX)
readonly SNAPSHOTTER_ROOT=/var/lib/containerd/io.containerd.snapshotter.v1.nydus
readonly FS_DRIVER=${FS_DRIVER:-fusedev}
case "$FS_DRIVER" in
    fusedev) FSTYPE='fuse(\.[^ ]+)?' ;;
    blockdev | tarfs | fanotify) FSTYPE=erofs ;;
    *) echo "unknown FS_DRIVER $FS_DRIVER" >&2; exit 1 ;;
esac
# Checksums of every file the image ships outside /etc (which holds the
# runtime's bind mounts).
readonly CHECKSUMS='find /bin /lib /sbin /usr -type f | sort | xargs sha256sum'

# The snapshotter's auto-accel works in [snapshotter.containerd] namespace.
readonly NAMESPACE=${CONTAINERD_NAMESPACE:-default}
CTR="ctr --address /run/containerd/containerd.sock --namespace $NAMESPACE"
NERDCTL="nerdctl --namespace $NAMESPACE --snapshotter nydus --insecure-registry"

cleanup() {
    $NERDCTL rmi -f "$FIXTURE" "$FIXTURE_NYDUS" ${FIXTURE_NERDCTL:+"$FIXTURE_NERDCTL"} ${AUTO_ACCEL_FIXTURE:+"$AUTO_ACCEL_FIXTURE"} >/dev/null 2>&1 || true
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

if [ -z "${FIXTURES_STAGED:-}" ]; then
    grep -q '^e2e-registry$' <<<"$(docker ps --format '{{.Names}}')" || {
        docker_pull_retry registry:2
        docker run -d --name e2e-registry -p ${REGISTRY_PORT}:5000 registry:2
    }
    timeout 60 sh -c "until curl -sf http://localhost:${REGISTRY_PORT}/v2/; do sleep 1; done"
    docker_pull_retry "$FIXTURE_SRC"
    docker tag "$FIXTURE_SRC" "$FIXTURE"
    docker push "$FIXTURE"
fi
timeout 60 sh -c "until curl -sf http://localhost:${REGISTRY_PORT}/v2/; do sleep 1; done"

# --- 3. plain-OCI path: Prepare/Commit/Mounts loop without any daemon ------
output=$(timeout 300 $NERDCTL run --rm --net=none "$FIXTURE" sh -c 'echo E2E_OK && cat /etc/alpine-release')
# A here-string, not a pipe: `grep -q` exits at the first match, and the writer's
# SIGPIPE would fail the script under pipefail.
grep -q "E2E_OK" <<<"$output"
grep -q "^3\.20" <<<"$output"
timeout 300 $NERDCTL run --rm --net=none "$FIXTURE" sh -c "$CHECKSUMS" > "$WORK_DIR/oci.sha256"
test "$(wc -l < "$WORK_DIR/oci.sha256")" -gt 10

# --- 4. nydus image over the in-process daemon -----------------------------
timeout 300 nydusify convert \
    --source "$FIXTURE" \
    --target "$FIXTURE_NYDUS" \
    --plain-http \
    --nydus-image /usr/local/bin/nydus-image \
    --work-dir "$WORK_DIR"
if [ -n "$FIXTURE_NERDCTL" ]; then
    timeout 300 "$NERDCTL_CONVERT" --namespace "$NAMESPACE" image convert --nydus --oci \
        --nydus-builder-path /usr/local/bin/nydus-image "$FIXTURE" "$FIXTURE_NERDCTL"
    timeout 300 $NERDCTL push "$FIXTURE_NERDCTL"
    # The run below pulls the image like any other node would.
    $NERDCTL rmi -f "$FIXTURE_NERDCTL"
fi
for image in "$FIXTURE_NYDUS" ${FIXTURE_NERDCTL:+"$FIXTURE_NERDCTL"}; do
    container=$(timeout 300 $NERDCTL run -d --net=none "$image" sleep 600)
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
    # Judged by the exit status: `nerdctl exec` can lose the output of a short command.
    timeout 60 $NERDCTL exec "$container" grep -q "^3\.20" /etc/alpine-release
    timeout 300 $NERDCTL exec "$container" sh -c "$CHECKSUMS" > "$WORK_DIR/nydus.sha256"
    diff "$WORK_DIR/oci.sha256" "$WORK_DIR/nydus.sha256"
    $NERDCTL rm -f "$container"

    # The nydus image must have gone through a daemon mount, not the plain
    # overlay path: the supervisor's records list it.
    grep -qF "$image" <<<"$(curl -sf --unix-socket "$SYSCTL_SOCKET" http://localhost/api/v1/daemons/records)"
done

# --- 5. auto-accel: node-local conversion, then served by a daemon ---------
if [ -n "${AUTO_ACCEL_FIXTURE:-}" ]; then
    # No sidecar exists yet, so the first container runs on the overlay of the
    # original layers: its bytes are the reference.
    first=$(timeout 300 $NERDCTL run -d --net=none "$AUTO_ACCEL_FIXTURE" sleep 600)
    timeout 300 $NERDCTL exec "$first" sh -c "$CHECKSUMS" > "$WORK_DIR/overlay.sha256"
    test "$(wc -l < "$WORK_DIR/overlay.sha256")" -gt 10
    manifest=$($CTR images ls | awk -v ref="$AUTO_ACCEL_FIXTURE" '$1 == ref { print $3 }')
    test -n "$manifest"
    sidecar="containerd.io/gc.ref.content.subject=$manifest.*containerd.io/snapshot/nydus.auto-accel.role=manifest|containerd.io/snapshot/nydus.auto-accel.role=manifest.*containerd.io/gc.ref.content.subject=$manifest"
    timeout 300 sh -c "until $CTR content ls | grep -Eq '$sidecar'; do sleep 2; done"
    second=$(timeout 300 $NERDCTL run -d --net=none "$AUTO_ACCEL_FIXTURE" sleep 600)
    # The second container's rootfs stacks on this image's own auto-accel
    # EROFS mount. The mount is named, not counted: a daemon of an earlier
    # image may stop at any moment and hide a new mount from a count.
    pid=$($NERDCTL inspect -f '{{.State.Pid}}' "$second")
    accel_mnt=$(grep -oE "lowerdir=[^ ]*$SNAPSHOTTER_ROOT/daemons/[^/ ,:]+/mnt" "/proc/$pid/mountinfo" | grep -oE "$SNAPSHOTTER_ROOT/daemons/[^/ ,:]+/mnt$")
    test "$(wc -l <<<"$accel_mnt")" -eq 1
    grep -E " $accel_mnt erofs " /proc/self/mounts
    timeout 300 $NERDCTL exec "$second" sh -c "$CHECKSUMS" > "$WORK_DIR/accel.sha256"
    diff "$WORK_DIR/overlay.sha256" "$WORK_DIR/accel.sha256"
    $NERDCTL rm -f "$first" "$second"
    # The sidecar outlives its containers.
    grep -Eq "$sidecar" <<<"$($CTR content ls)"
    # The reconciler's sidecar sweep pins a sidecar Image record that lacks
    # CRI's pin label through containerd's Images.Update (the config sets
    # short recon periods). New records are written pinned, so the label is
    # dropped first, as on a record an older release wrote. An update
    # containerd cannot decode can crash it, so containerd must still be the
    # same process and answer after the pin and one more pass.
    record=$(grep -m1 '^nydus.auto-accel.local/sidecar:' <<<"$($CTR images ls -q)")
    test -n "$record"
    # containerd's PID and start time (stat field 22), taken before the label
    # changes, so neither a crash in between nor a reused PID goes unseen.
    containerd_pid=$(pidof containerd)
    test -n "$containerd_pid"
    containerd_start=$(awk '{ print $22 }' "/proc/$containerd_pid/stat")
    # Prints the labels its own update left; a later listing may already show the next pin.
    labels=$($CTR images label "$record" io.cri-containerd.pinned=)
    if [[ $labels == *io.cri-containerd.pinned=* ]]; then
        echo "the pin label was not stripped from $record" >&2
        exit 1
    fi
    pin_check() {
        timeout 120 sh -c "until $CTR images ls | grep -F '$record' | grep -q 'io.cri-containerd.pinned=pinned'; do sleep 2; done" &&
            sleep "${RECON_PASS_SECONDS:-15}" &&
            test "$(pidof containerd)" = "$containerd_pid" &&
            test "$(awk '{ print $22 }' "/proc/$containerd_pid/stat")" = "$containerd_start" &&
            timeout 10 $CTR version
    }
    if ! pin_check; then
        # A containerd crash shows only in its own log.
        [ -n "${CONTAINERD_LOG:-}" ] && tail -n 60 "$CONTAINERD_LOG"
        echo "containerd did not survive the sidecar pin pass" >&2
        exit 1
    fi
fi

# --- 6. teardown leaves no residue ------------------------------------------
$NERDCTL rmi -f "$FIXTURE" "$FIXTURE_NYDUS" ${FIXTURE_NERDCTL:+"$FIXTURE_NERDCTL"} ${AUTO_ACCEL_FIXTURE:+"$AUTO_ACCEL_FIXTURE"}
if $CTR snapshot --snapshotter nydus ls | grep -w Active; then
    echo "leaked active snapshots after image removal" >&2
    exit 1
fi
if [ -n "${SNAPSHOTTER_PID:-}" ]; then
    kill -0 "$SNAPSHOTTER_PID"
else
    systemctl is-active nydus-snapshotter
fi

echo "snapshotter-e2e: all checks passed"
