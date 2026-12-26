#!/usr/bin/env bash
# The chart on a real k3s: a k3s server runs in a privileged container, the chart's manifests deploy
# the DaemonSet with the containerd installer enabled, and pods run on the nydus snapshotter. Only
# k3s restarts, as with `systemctl restart k3s`; containers keep running.
#
#   K1  the init container's config is in effect after a k3s restart, and k3s starts with it
#   K2  a plain image, and (if the generated config imports drop-ins) a nydus image, run on nydus
#   K3  helm uninstall removes the config again and k3s starts without it
#
# MODE=global-default runs the snapshotter in a pod although the chart refuses that combination: this
# node has no systemd, and it is what `helm uninstall` meets on a release of an older chart.
#
# Requirements: docker (privileged containers, cgroup v2 host), helm, yq (mikefarah), curl.
#   K3S_IMAGE=rancher/k3s:v1.37.2-k3s1 MODE=global-default misc/helm/k3s-test.sh
# RELEASE names the nydus release whose image and nydusify are used; NYDUS_BIN=<dir> replaces the latter.
set -euo pipefail

K3S_IMAGE=${K3S_IMAGE:-rancher/k3s:v1.37.2-k3s1}
MODE=${MODE:-runtime-handler}
CHART=${CHART:-$(cd "$(dirname "$0")/../.." && pwd)/deploy/helm/nydus-snapshotter}
RELEASE=${RELEASE:-v$(yq .appVersion "$CHART/Chart.yaml")}
NAME=nydus-k3s-$$
WORK=$(mktemp -d)
CONF=/var/lib/rancher/k3s/agent/etc/containerd
PLAIN=localhost:5000/alpine:plain
NYDUS=localhost:5000/alpine:nydus
case $(uname -m) in arm64 | aarch64) ARCH=arm64 ;; *) ARCH=amd64 ;; esac

FAILURES=0
step() { echo; echo "### $* ###"; }
pass() { echo "  ok: $*"; }
fail() { echo "  !! FAIL: $*"; FAILURES=$((FAILURES + 1)); }
check() {
  local what=$1 out; shift
  if out=$("$@" 2>&1); then pass "$what"; else fail "$what"; tail -n 12 <<< "$out" | sed 's/^/      /'; fi
}
node() { docker exec -i "$NAME" "$@"; }
kube() { node kubectl "$@"; }
cleanup() {
  [ "$?" -eq 0 ] || docker logs "$NAME" 2>&1 | grep -E 'level=fatal|^E[0-9]' | tail -n 20 || true
  docker rm -fv "$NAME" "$NAME-registry" > /dev/null 2>&1 || true
  docker volume rm "$NAME-rancher" "$NAME-nydus" > /dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

ready() {
  node timeout 180 sh -c 'until kubectl get nodes 2> /dev/null | grep -q " Ready" &&
    kubectl get serviceaccount default > /dev/null 2>&1; do sleep 2; done'
}
restart_k3s() {
  # shellcheck disable=SC2016 # expands inside the node
  node timeout 60 sh -c 'pid=$(cat /run/k3s.pid); kill "$pid"; while [ "$(cat /run/k3s.pid)" = "$pid" ]; do sleep 1; done'
  ready
}
# runs_on <snapshotter> <image>: a pod reads its rootfs, and its container uses the snapshotter.
# The annotation names the handler for the image pull, which the kubelet does not do.
runs_on() {
  local pod=t-$RANDOM id got
  kube apply -f - << YAML
apiVersion: v1
kind: Pod
metadata:
  name: $pod
  annotations: {io.containerd.cri.runtime-handler: "$HANDLER"}
spec:
  ${HANDLER:+runtimeClassName: $HANDLER}
  containers:
    - {name: c, image: "$2", imagePullPolicy: Always, command: [sleep, "600"]}
YAML
  kube wait --for=condition=Ready "pod/$pod" --timeout=120s || { kube describe pod "$pod"; return 1; }
  kube exec "$pod" -- sh -c 'cat /etc/alpine-release && sha256sum /bin/busybox' || return 1
  id=$(kube get pod "$pod" -o 'jsonpath={.status.containerStatuses[0].containerID}')
  got=$(node ctr -n k8s.io containers info "${id#containerd://}" | yq -p json .Snapshotter)
  kube delete pod "$pod" --grace-period=0 --force
  [ "$got" = "$1" ] || { echo "ran on '$got'"; return 1; }
}
if [ "$MODE" = global-default ]; then HANDLER=""; else HANDLER=nydus; fi

step "start $K3S_IMAGE"
# Bidirectional mounts need a shared root mount. cgroup v2 delegates controllers only from a cgroup
# without processes; k3s arranges that itself only as PID 1.
docker run -d --name "$NAME" --platform "linux/$ARCH" --privileged --cgroupns=private --tmpfs /run --tmpfs /var/run \
  -v "$NAME-rancher:/var/lib/rancher" -v "$NAME-nydus:/var/lib/containerd-nydus" \
  --init --entrypoint sh "$K3S_IMAGE" -c '
    mount --make-rshared /
    cd /sys/fs/cgroup && mkdir -p init && for p in $(cat cgroup.procs); do echo "$p" > init/cgroup.procs; done
    sed "s/ / +/g; s/^/+/" cgroup.controllers > cgroup.subtree_control
    while :; do
      k3s server --disable=traefik,metrics-server,servicelb,local-storage,coredns &
      echo $! > /run/k3s.pid
      wait $!
      sleep 1
    done' > /dev/null
docker run -d --name "$NAME-registry" --network "container:$NAME" registry:2 > /dev/null
ready
node containerd --version
if [ -z "${NYDUS_BIN:-}" ]; then
  curl -fsSL --retry 5 "https://github.com/${GITHUB_REPOSITORY:-PKizzle/eutykos}/releases/download/$RELEASE/nydus-static-$RELEASE-linux-$ARCH.tgz" | tar xz -C "$WORK"
  NYDUS_BIN=$WORK/nydus-static
fi
for b in nydus-image nydusify; do docker cp -q "$NYDUS_BIN/$b" "$NAME:/bin/$b"; done
node nydusify copy --source docker.io/library/alpine:3.20 --target $PLAIN --target-plain-http 2>&1 | tail -n 1
node nydusify convert --source $PLAIN --target $NYDUS --plain-http --nydus-image /bin/nydus-image --work-dir /tmp 2>&1 | tail -n 1

step "K1 helm install, snapshotterMode=$MODE"
helm template nydus "$CHART" --no-hooks --set containerd.install.enable=true \
  --set image.tag="$RELEASE" --set daemonset.hostNetwork=true --set config.peerMirror.preset=none \
  --set-string config.extraToml=$'[backends.registry]\nplain_http = true' |
  MODE=$MODE yq '(select(.kind == "DaemonSet") | .spec.template.spec.initContainers[].env[] |
    select(.name == "SNAPSHOTTER_MODE") | .value) = strenv(MODE)' > "$WORK/chart.yaml"
kube apply -f - < "$WORK/chart.yaml"
check "DaemonSet rolls out" kube rollout status daemonset/nydus-nydus-snapshotter --timeout=300s
kube logs daemonset/nydus-nydus-snapshotter -c containerd-config-installer
if [ "$MODE" = global-default ] && ! node grep -q '^imports = .*toml.d' $CONF/config.toml; then
  node sh -c 'mkdir -p /etc/rancher/k3s && echo "snapshotter: nydus" > /etc/rancher/k3s/config.yaml'
fi
check "k3s starts with the new config" restart_k3s
check "DaemonSet Ready after the restart" kube rollout status daemonset/nydus-nydus-snapshotter --timeout=120s
check "nydus registered" node sh -c "containerd --config $CONF/config.toml config dump | grep -q containerd-nydus-grpc.sock"

step "K2 pods"
check "plain image" runs_on nydus $PLAIN
if node grep -q '^imports = .*toml.d' $CONF/config.toml; then
  check "nydus image" runs_on nydus $NYDUS
else
  echo "  skip: this k3s imports no drop-ins, so its config drops the labels nydus images need"
fi

step "K3 uninstall"
patch=$(helm template nydus "$CHART" --set containerd.install.enable=true |
  yq ea 'select(.kind == "Job") | .spec.template.spec.initContainers[0].args[-1]')
kube patch daemonset/nydus-nydus-snapshotter --type=strategic --patch "$patch"
check "uninstall rollout" kube rollout status daemonset/nydus-nydus-snapshotter --timeout=300s
kube logs daemonset/nydus-nydus-snapshotter -c containerd-config-installer
kube delete daemonset/nydus-nydus-snapshotter
node rm -f /etc/rancher/k3s/config.yaml
check "nothing left in $CONF" node sh -c "! grep -rl 'nydus' $CONF --include='*.tmpl*' --include='nydus*'"
check "k3s starts without it" restart_k3s
check "nydus not registered" node sh -c "! grep -q nydus $CONF/config.toml"

echo
if [ "$FAILURES" -gt 0 ]; then echo "FAILED: $FAILURES check(s)"; exit 1; fi
echo "PASSED"
