#!/bin/bash
# Switches this machine to containerd <version> for misc/snapshotter-e2e.sh, configured the way the
# Helm chart does it: its installer script (deploy/helm/nydus-snapshotter/files/containerd-config.sh)
# extends `containerd config default` and restarts containerd.
# Run as root after misc/prepare.sh, on a disposable machine: it replaces /etc/containerd.
set -euxo pipefail

readonly VERSION=${1:?usage: use-containerd.sh <containerd version>}
readonly CHART=$(cd "$(dirname "$0")/.." && pwd)/deploy/helm/nydus-snapshotter

systemctl stop containerd
curl -fsSL --retry 5 "https://github.com/containerd/containerd/releases/download/v$VERSION/containerd-static-$VERSION-linux-$(dpkg --print-architecture).tar.gz" |
    tar -xz -C /usr
rm -rf /etc/containerd
mkdir -p /etc/containerd /host
containerd config default > /etc/containerd/config.toml
systemctl reset-failed containerd
systemctl start containerd

# The installer runs in a pod that mounts the node's /etc at /host/etc.
ln -sfn /etc /host/etc
RUNTIME=containerd AUTO_RESTART=true \
    SNAPSHOTTER_ADDRESS=/run/containerd-nydus/containerd-nydus-grpc.sock \
    sh "$CHART/files/containerd-config.sh"
timeout 60 sh -c 'until ctr version; do sleep 1; done'
# The installer exits 0 when it refuses to write a config.
containerd config dump | grep -A 9 'proxy_plugins.*nydus' | grep 'enable_remote_snapshot_annotations = .true'
ctr version | grep -A 1 '^Server:' | grep -F "$VERSION"
