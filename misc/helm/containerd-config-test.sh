#!/usr/bin/env bash
# The chart's containerd installer (deploy/helm/nydus-snapshotter/files/containerd-config.sh) against
# a real containerd: a privileged container runs systemd as PID 1 and plays the node, containerd
# reads the config the installer wrote, and images are pulled and started through CRI.
#
#   C1  runtime-handler on `containerd config default`: overlayfs pulls keep working, and a plain
#       and a nydus image pulled for the nydus handler run on the nydus snapshotter
#   C2  a second run changes no file and does not restart containerd
#   C3  uninstall restores the original config byte for byte
#   C4  global-default on `containerd config default`
#   C5  global-default on a version 2 config that already has the CRI tables
#   C6  no config file: the installer creates one, uninstall removes it
#   C7  a config containerd rejects, before or because of the change, is left alone
#   C8  the block an older chart appended is replaced
#
# Requirements: docker (privileged containers, cgroup v2 host), helm, yq (mikefarah), curl.
#   CONTAINERD_VERSION=2.3.3 RELEASE=v3.6.6 misc/helm/containerd-config-test.sh
# RELEASE names the nydus release whose static binaries are used; NYDUS_BIN=<dir> replaces them.
set -euo pipefail

CONTAINERD_VERSION=${CONTAINERD_VERSION:-2.3.3}
CRICTL_VERSION=${CRICTL_VERSION:-v1.34.0}
CHART=${CHART:-$(cd "$(dirname "$0")/../.." && pwd)/deploy/helm/nydus-snapshotter}
RELEASE=${RELEASE:-v$(yq .appVersion "$CHART/Chart.yaml")}
NAME=nydus-containerd-config-$$
WORK=$(mktemp -d)
CONF=/etc/containerd/config.toml
PLAIN=localhost:5000/alpine:plain
NYDUS=localhost:5000/alpine:nydus
case $CONTAINERD_VERSION in 1.*) V1=yes ;; *) V1= ;; esac
case $(uname -m) in arm64 | aarch64) ARCH=arm64 ;; *) ARCH=amd64 ;; esac

FAILURES=0
step() { echo; echo "### $* ###"; }
pass() { echo "  ok: $*"; }
fail() { echo "  !! FAIL: $*"; FAILURES=$((FAILURES + 1)); }
check() {
  local what=$1 out; shift
  if out=$("$@" 2>&1); then pass "$what"; else fail "$what"; tail -n 5 <<< "$out" | sed 's/^/      /'; fi
}
node() { docker exec -i "$NAME" "$@"; }
conf_sum() { node sh -c 'find /etc/containerd -type f | sort | xargs -r sha256sum'; }
started() { node systemctl show -p InvocationID --value containerd; }

cleanup() {
  docker rm -fv "$NAME" "$NAME-registry" > /dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

# installer <mode> [NAME=value...]: runs the rendered script with the init container's own env.
installer() {
  local mode=$1; shift
  helm template t "$CHART" --set containerd.install.enable=true --set snapshotterMode="$mode" \
    --set deploymentMode=hostSystemd --set containerd.install.autoRestart=true > "$WORK/$mode.yaml"
  yq ea 'select(.metadata.name == "t-nydus-snapshotter-installer") | .data["install.sh"]' \
    "$WORK/$mode.yaml" | node sh -c 'cat > /src/install.sh'
  yq ea 'select(.kind == "DaemonSet") | .spec.template.spec.initContainers[]
    | select(.name == "containerd-config-installer") | .env[] | .name + "=" + (.value // "")' \
    "$WORK/$mode.yaml" > "$WORK/env"
  printf '%s\n' "$@" >> "$WORK/env"
  docker exec --env-file "$WORK/env" "$NAME" sh /src/install.sh
}
restart_containerd() {
  node systemctl reset-failed containerd 2> /dev/null || true
  node timeout 60 systemctl restart containerd && node timeout 60 sh -c 'until ctr version; do sleep 1; done'
}
# Empties containerd between scenarios, so every pull unpacks again.
reset_node() {
  node sh -c 'crictl rmp -af; crictl rmi -a' > /dev/null 2>&1 || true
  node sh -c 'systemctl stop containerd; rm -rf /etc/containerd; mkdir -p /etc/containerd'
  [ "${1:-}" != default ] || node sh -c "containerd config default > $CONF"
}
# run <runtime handler or ""> <image>: CRI pull, sandbox, container; prints the rootfs snapshotter.
run() {
  local pod ctr annotations=
  [ -z "$1" ] || annotations="\"io.containerd.cri.runtime-handler\":\"$1\""
  node sh -c "cat > /tmp/pod.json; echo '{\"metadata\":{\"name\":\"c\"},\"image\":{\"image\":\"$2\"},\"command\":[\"sleep\",\"600\"],\"linux\":{}}' > /tmp/ctr.json" << POD
{"metadata":{"name":"p-$RANDOM","namespace":"default","uid":"$RANDOM"},"linux":{"security_context":{"namespace_options":{"network":2}}},
 "annotations":{$annotations}}
POD
  node timeout 180 crictl pull --pod-config /tmp/pod.json "$2" >&2 || return 1
  # Pulls the pause image from the network, hence the second try.
  pod=$(node timeout 60 crictl runp ${1:+--runtime "$1"} /tmp/pod.json ||
    node timeout 60 crictl runp ${1:+--runtime "$1"} /tmp/pod.json) || return 1
  ctr=$(node timeout 180 crictl create "$pod" /tmp/ctr.json /tmp/pod.json) || return 1
  node timeout 60 crictl start "$ctr" >&2 || return 1
  node timeout 60 crictl exec "$ctr" sh -c 'cat /etc/alpine-release && sha256sum /bin/busybox' >&2 || return 1
  node ctr -n k8s.io containers info "$ctr" | yq -p json .Snapshotter
}
# runs_on <snapshotter> <handler> <image>
runs_on() { local got; got=$(run "$2" "$3") || return 1; [ "$got" = "$1" ] || { echo "ran on '$got'" >&2; return 1; }; }

step "start a systemd node with containerd $CONTAINERD_VERSION"
docker build -q -t nydus-containerd-config-node:"$CONTAINERD_VERSION" \
  --build-arg CTD="$CONTAINERD_VERSION" --build-arg CRICTL="$CRICTL_VERSION" --build-arg ARCH=$ARCH - > /dev/null << 'EOF2'
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends systemd util-linux e2fsprogs runc \
  ca-certificates curl fuse3 && rm -rf /var/lib/apt/lists/* && systemctl mask getty.target systemd-logind.service
ARG CTD CRICTL ARCH
RUN set -e; curl -fsSL --retry 5 https://github.com/containerd/containerd/releases/download/v$CTD/containerd-$CTD-linux-$ARCH.tar.gz | tar xz -C /usr/local; \
  curl -fsSL --retry 5 https://github.com/kubernetes-sigs/cri-tools/releases/download/$CRICTL/crictl-$CRICTL-linux-$ARCH.tar.gz | tar xz -C /usr/local/bin; \
  printf 'runtime-endpoint: unix:///run/containerd/containerd.sock\ntimeout: 180\n' > /etc/crictl.yaml; \
  printf '[Service]\nType=notify\nExecStart=/usr/local/bin/containerd\nDelegate=yes\nKillMode=process\nTimeoutStartSec=30\n' > /etc/systemd/system/containerd.service; \
  printf '[Service]\nType=notify\nExecStart=/usr/local/bin/containerd-nydus --config /etc/nydus/config.toml\n' > /etc/systemd/system/nydus-snapshotter.service; \
  mkdir -p /host /src /etc/nydus; ln -s /etc /host/etc
STOPSIGNAL SIGRTMIN+3
CMD ["/lib/systemd/systemd"]
EOF2
docker run -d --name "$NAME" --privileged --cgroupns=private --tmpfs /run --tmpfs /run/lock \
  nydus-containerd-config-node:"$CONTAINERD_VERSION" > /dev/null
docker run -d --name "$NAME-registry" --network "container:$NAME" registry:2 > /dev/null
# containerd's and nydus's state on ext4: overlayfs does not stack on the container's own overlayfs.
# shellcheck disable=SC2016 # expands inside the node
node sh -c 'truncate -s 3G /var/tmp/state.img && mkfs.ext4 -q /var/tmp/state.img && mkdir /state &&
  mount -o loop /var/tmp/state.img /state && for d in containerd containerd-nydus; do
  mkdir -p /state/$d /var/lib/$d && mount --bind /state/$d /var/lib/$d; done'

step "nydus binaries and images"
if [ -z "${NYDUS_BIN:-}" ]; then
  curl -fsSL --retry 5 "https://github.com/${GITHUB_REPOSITORY:-PKizzle/eutykos}/releases/download/$RELEASE/nydus-static-$RELEASE-linux-$ARCH.tgz" | tar xz -C "$WORK"
  NYDUS_BIN=$WORK/nydus-static
fi
for b in containerd-nydus nydus-image nydusify; do docker cp "$NYDUS_BIN/$b" "$NAME:/usr/local/bin/$b"; done
node timeout 60 sh -c 'until curl -sf http://localhost:5000/v2/; do sleep 1; done'
node nydusify copy --source docker.io/library/alpine:3.20 --target $PLAIN --target-plain-http 2>&1 | tail -n 3
node nydusify convert --source $PLAIN --target $NYDUS --plain-http --nydus-image /usr/local/bin/nydus-image --work-dir /tmp/convert 2>&1 | tail -n 3
helm template t "$CHART" --set config.profile=containerd --set config.peerMirror.preset=none \
  --set-string config.extraToml=$'[backends.registry]\nplain_http = true' |
  yq ea 'select(.metadata.name == "t-nydus-snapshotter-config") | .data["config.toml"]' | node sh -c 'cat > /etc/nydus/config.toml'
node systemctl start nydus-snapshotter

# pulls <handler or "">: a plain and a nydus image run on the nydus snapshotter.
pulls() {
  check "plain image" runs_on nydus "$1" $PLAIN
  check "nydus image" runs_on nydus "$1" $NYDUS
}
refused() { # <mode> <reason>
  local before out
  before=$(conf_sum)
  out=$(installer "$1") || fail "installer exited non-zero"
  check "says why" grep -q "NOT configured: .*$2" <<< "$out"
  check "prints the settings" grep -q 'enable_remote_snapshot_annotations = "true"' <<< "$out"
  check "no file changed" test "$(conf_sum)" = "$before"
}

step "C1 runtime-handler on containerd config default"
reset_node default
node systemctl start containerd
before=$(started) original=$(node sha256sum $CONF)
installer runtime-handler
check "containerd restarted" test "$(started)" != "$before"
check "containerd starts" restart_containerd
check "plain image on overlayfs" runs_on overlayfs "" $PLAIN
if [ "$V1" ]; then
  check "plain image" runs_on nydus nydus $PLAIN
else
  pulls nydus
  check "transfer service unpacks into overlayfs" node ctr -n transfer images pull --plain-http $PLAIN
  check "transfer service unpacks into nydus" node ctr -n transfer images pull --plain-http --snapshotter nydus $NYDUS
fi

step "C2 second run"
before=$(started) sums=$(conf_sum)
out=$(installer runtime-handler)
check "says so" grep -q "already up to date" <<< "$out"
check "no file changed" test "$(conf_sum)" = "$sums"
check "containerd not restarted" test "$(started)" = "$before"

step "C3 uninstall"
installer runtime-handler HOST_SYSTEMD_ACTION=uninstall
check "original config restored" test "$(conf_sum)" = "$original"
check "containerd starts" restart_containerd
check "plain image on overlayfs" runs_on overlayfs "" $PLAIN

step "C4 global-default on containerd config default"
reset_node default
if [ "$V1" ]; then
  refused global-default "containerd rejects the config with nydus added"
else
  installer global-default
  check "containerd starts" restart_containerd
  pulls ""
fi

step "C5 version 2 config with CRI tables and an imports array"
reset_node
node sh -c "cat > $CONF" << 'TOML'
version = 2
imports = [
  "/etc/containerd/other.d/*.toml",
]
[plugins."io.containerd.grpc.v1.cri".containerd]
  snapshotter = "overlayfs"
[plugins."io.containerd.grpc.v1.cri".containerd.runtimes.runc]
  runtime_type = "io.containerd.runc.v2"
[plugins."io.containerd.grpc.v1.cri".registry]
  config_path = "/etc/containerd/certs.d"
TOML
if [ "$V1" ]; then
  refused global-default "containerd rejects the config with nydus added"
else
  original=$(conf_sum)
  installer global-default
  check "original kept" test "$(node sha256sum $CONF.nydus-orig | cut -c1-64)" = "${original%% *}"
  check "containerd starts" restart_containerd
  check "registry setting kept" node sh -c "containerd config dump | grep -q /etc/containerd/certs.d"
  pulls ""
  installer global-default HOST_SYSTEMD_ACTION=uninstall
  check "original config restored" test "$(conf_sum)" = "$original"
  installer runtime-handler
  check "containerd starts" restart_containerd
  pulls nydus
fi

step "C6 no config file"
reset_node
installer global-default
check "containerd starts" restart_containerd
pulls ""
installer global-default HOST_SYSTEMD_ACTION=uninstall
check "nothing left" test -z "$(conf_sum)"

step "C7 configs that must stay as they are"
reset_node
node sh -c "printf 'version = 2\n[broken\n' > $CONF"
refused runtime-handler "containerd rejects the existing config"
node sh -c "printf 'version = 2\ndisabled_plugins = [\"io.containerd.grpc.v1.cri\"]\n' > $CONF"
refused runtime-handler "the CRI plugin is disabled"
if [ -z "$V1" ]; then
  # A drop-in that is merged after ours and selects another snapshotter.
  node sh -c "mkdir -p /etc/containerd/conf.d; printf 'version = 3\nimports = [\"/etc/containerd/conf.d/*.toml\"]\n' > $CONF
    printf 'version = 3\n[plugins.\"io.containerd.cri.v1.images\"]\nsnapshotter = \"native\"\n' > /etc/containerd/conf.d/zz.toml"
  refused global-default "another setting overrides it"
fi

step "C8 a block appended by an older chart"
reset_node default
if [ "$V1" ]; then
  # Its second CRI table stops containerd, and no working config can be written.
  node sh -c "cat >> $CONF" << 'TOML'

# BEGIN nydus-snapshotter (managed by helm)
[plugins."io.containerd.grpc.v1.cri".containerd]
  snapshotter = "nydus"
# END nydus-snapshotter (managed by helm)
TOML
  out=$(installer global-default)
  check "says why" grep -q "NOT configured" <<< "$out"
  check "containerd starts" restart_containerd
  reset_node default
fi
node sh -c "cat >> $CONF" << 'TOML'

# BEGIN nydus-snapshotter (managed by helm)
[proxy_plugins.nydus]
  type = "snapshot"
  address = "/run/containerd-nydus/containerd-nydus-grpc.sock"

[plugins.'io.containerd.cri.v1.images']
  snapshotter = "nydus"
# END nydus-snapshotter (managed by helm)
TOML
installer runtime-handler
check "containerd starts" restart_containerd
check "plain image" runs_on nydus nydus $PLAIN

echo
if [ "$FAILURES" -gt 0 ]; then echo "FAILED: $FAILURES check(s)"; exit 1; fi
echo "PASSED"
