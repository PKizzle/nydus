# nydus-snapshotter

A Helm chart that deploys the containerd remote snapshotter of Eutykos, a fork of Nydus
(`containerd-nydus`), as a privileged DaemonSet, either inside the pod or as a host systemd service
the pod installs. The snapshotter provides fanotify/EROFS on-demand image mounting, a FUSE fallback,
and node-local zran acceleration.

## Contents

1. [Overview](#overview)
2. [Prerequisites](#prerequisites)
3. [Architecture](#architecture)
4. [Installation](#installation)
   1. [Build the image](#1-build-the-image)
   2. [Integrate with containerd](#2-integrate-with-containerd)
   3. [Install the chart](#3-install-the-chart)
5. [Deployment modes](#deployment-modes)
6. [Snapshotter selection modes](#snapshotter-selection-modes)
7. [Default RuntimeClass injection](#default-runtimeclass-injection)
8. [Verification](#verification)
9. [Configuration reference](#configuration-reference)
10. [Limitations](#limitations)

## Overview

The chart deploys:

- A privileged DaemonSet that either runs `containerd-nydus` itself (with `nydus-image` bundled for
  node-local conversion) or installs it as a host systemd service; see
  [Deployment modes](#deployment-modes). Either way the snapshotter's gRPC socket and persistent
  state live on the host.
- A `nydus` RuntimeClass for opt-in workload routing (created in `runtime-handler` mode).
- Optionally, a mutating admission policy (Kyverno or OPA Gatekeeper) to apply the RuntimeClass
  cluster-wide, and an opt-in installer that integrates the snapshotter with the host containerd.

Two properties are structural rather than configurable:

- **The DaemonSet must be privileged.** The snapshotter creates EROFS/FUSE mounts that the host
  kubelet and containerd consume as container root filesystems. Propagating those mounts to the host
  requires `mountPropagation: Bidirectional`, which Kubernetes permits only for privileged
  containers. User namespaces (KEP-127, GA in Kubernetes v1.36) do not change this, and the proposal
  to allow unprivileged bidirectional propagation (kubernetes#117812) was closed without merging.

- **containerd integration requires one host-side config change per node.** containerd loads
  snapshotters (`proxy_plugins`) and runtime handlers from static configuration at startup; there is
  no runtime registration API. A small additive block must be written to the host containerd
  configuration and the runtime restarted once per node. The chart does not perform this change by
  default; it is documented below and also available as an opt-in installer.

## Prerequisites

- containerd 1.7+ (2.x recommended). k3s 1.31.6+/1.32.2+ and RKE2 ship containerd 2.x.
- Linux kernel 6.14 or newer for the fanotify path. On older kernels the capability probe falls back
  to FUSE (`/dev/fuse` required). The EROFS and FUSE kernel modules must be available.
- A cluster that permits privileged pods. Under Pod Security Admission, label the chart's namespace
  `pod-security.kubernetes.io/enforce: privileged`.
- For default RuntimeClass injection: Kyverno or OPA Gatekeeper, depending on the chosen engine.

## Architecture

containerd connects to the snapshotter over a Unix socket declared as a top-level `proxy_plugins`
entry. The snapshotter is then selected for workloads in one of two ways (see
[Snapshotter selection modes](#snapshotter-selection-modes)): per pod through a RuntimeClass, or
globally as the CRI default snapshotter.

The settings, and where they live by containerd version:

| Setting | containerd 1.7 (config version 2) | containerd 2.x (config version 3 or 4) |
| --- | --- | --- |
| Registration, with `exports.enable_remote_snapshot_annotations = "true"` | `[proxy_plugins.nydus]` | same |
| Global default snapshotter, `disable_snapshot_annotations = false` | `[plugins."io.containerd.grpc.v1.cri".containerd]` | `[plugins.'io.containerd.cri.v1.images']` |
| Per-runtime snapshotter | `[plugins."io.containerd.grpc.v1.cri".containerd.runtimes.nydus]` | `[plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes.nydus]` and `[plugins.'io.containerd.cri.v1.images'.runtime_platforms.nydus]` |
| Transfer service | not used by CRI | `[[plugins.'io.containerd.transfer.v1.local'.unpack_config]]` |

Without an `unpack_config` entry for nydus, pulls through the transfer service (the CRI default since
containerd 2.1) fail with `no unpack platforms defined`. One entry replaces the built-in overlayfs
default, so overlayfs needs an entry too. The annotations tell the snapshotter which layers are in
nydus format; `disable_snapshot_annotations = false` provides them where CRI pulls without the
transfer service, and makes containerd 2.1+ do so.

containerd 2.x also reads version 2 files. A drop-in must not have a higher `version` than the file
that imports it, and one imported by a version 2 file needs both the 1.7 and the 2.x tables.

The opt-in installer writes the right form for each node.

## Installation

### 1. Build the image

The image bundles `containerd-nydus` and `nydus-image`. Build it multi-arch (arm64 covers Raspberry
Pi and k3s-on-Pi):

```bash
docker buildx build -f deploy/docker/Dockerfile \
  -t <registry>/nydus-snapshotter:<tag> \
  --platform linux/amd64,linux/arm64 --push .
```

### 2. Integrate with containerd

This step is required once per node. It is decoupled from chart installation so it can be managed by
the operator's preferred configuration method. Three options follow.

#### Option A: native k3s / RKE2 integration (recommended for those distros)

k3s and RKE2 expose the configured snapshotter name to their containerd config template as
`.NodeConfig.AgentConfig.Snapshotter`. Setting the snapshotter to `nydus` makes the distribution use
nydus as the CRI default and lets the template register the proxy plugin conditionally.

1. Set the snapshotter in the distribution config (`/etc/rancher/k3s/config.yaml` or
   `/etc/rancher/rke2/config.yaml`):

   ```yaml
   snapshotter: nydus
   ```

2. Register the proxy plugin in a drop-in,
   `/var/lib/rancher/k3s/agent/etc/containerd/config-v3.toml.d/nydus-snapshotter.toml` (RKE2:
   `/var/lib/rancher/rke2/...`):

   ```toml
   version = 3

   [proxy_plugins.nydus]
     type = "snapshot"
     address = "/run/containerd-nydus/containerd-nydus-grpc.sock"
     [proxy_plugins.nydus.exports]
       enable_remote_snapshot_annotations = "true"

   # The generated config turns the annotations off for any snapshotter it does not know.
   [plugins.'io.containerd.cri.v1.images']
     snapshotter = "nydus"
     disable_snapshot_annotations = false

   [[plugins.'io.containerd.transfer.v1.local'.unpack_config]]
     platform = "linux"
     snapshotter = "overlayfs"
     differ = "walking"
   [[plugins.'io.containerd.transfer.v1.local'.unpack_config]]
     platform = "linux"
     snapshotter = "nydus"
     differ = "walking"
   ```

The generated `config.toml` in the same directory must have an `imports` line that names
`config-v3.toml.d`; k3s has it since v1.36. Releases without it take additions only through
`config-v3.toml.tmpl`: `{{ template "base" . }}` (mandatory, or the template replaces the generated
configuration) followed by the block above without `version` and without the
`io.containerd.cri.v1.images` table, which the base already defines. Plain images work that way;
nydus-format images do not, because the annotations stay off.

Apply by restarting the service (`systemctl restart k3s` or `k3s-agent`; `rke2-server` or
`rke2-agent`).

Setting the snapshotter globally couples this option to `global-default` mode, which needs
`deploymentMode: hostSystemd`. Review the
[bootstrap-ordering hazard](#bootstrap-ordering-with-global-default) before adopting it.

#### Option B: upstream Kubernetes (kubeadm / kops / kubespray) and vanilla containerd

This applies to standard, self-managed Kubernetes clusters whose nodes run an unmodified containerd
(installed by the distribution, a package, or the kubeadm/kops/kubespray bootstrap). Unlike k3s and
RKE2, these nodes have no config template: edit the containerd configuration file directly.

1. On containerd 2.x, write a drop-in such as `/etc/containerd/conf.d/nydus-snapshotter.toml` and
   make sure `/etc/containerd/config.toml` imports it (`imports = ["/etc/containerd/conf.d/*.toml"]`,
   above the first table). Drop-ins are merged key by key, so tables the main file already defines are
   no problem; adding a second copy of a table to the main file stops containerd from starting. For
   `runtime-handler` mode with a version 3 or 4 main file:

   ```toml
   version = 3

   [proxy_plugins.nydus]
     type = "snapshot"
     address = "/run/containerd-nydus/containerd-nydus-grpc.sock"
     [proxy_plugins.nydus.exports]
       enable_remote_snapshot_annotations = "true"

   [plugins.'io.containerd.cri.v1.images']
     disable_snapshot_annotations = false
   [plugins.'io.containerd.cri.v1.images'.runtime_platforms.nydus]
     snapshotter = "nydus"

   [plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes.nydus]
     runtime_type = "io.containerd.runc.v2"
     snapshotter = "nydus"
   [plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes.nydus.options]
     SystemdCgroup = true   # as in the node's runc runtime

   [[plugins.'io.containerd.transfer.v1.local'.unpack_config]]
     platform = "linux"
     snapshotter = "overlayfs"
     differ = "walking"
   [[plugins.'io.containerd.transfer.v1.local'.unpack_config]]
     platform = "linux"
     snapshotter = "nydus"
     differ = "walking"
   ```

   For `global-default` mode, set `snapshotter = "nydus"` next to `disable_snapshot_annotations` and
   leave out the `runtime_platforms` and `runtimes` tables. Leave out the overlayfs entry if the
   config already has `unpack_config` entries.

   containerd 1.7 replaces a plugin's whole section with the drop-in's: merge the settings into
   `config.toml` itself, using the 1.7 tables from [Architecture](#architecture) and without
   `unpack_config`.

   Check the result with `containerd config dump` before restarting.

2. Restart containerd: `systemctl restart containerd`. Running containers keep running across the
   restart; the kubelet reconnects, and only new pod-sandbox operations pause briefly. (The
   `global-default` ordering hazard described below still applies.)

3. When installing the chart on upstream Kubernetes, set the host containerd socket to the standard
   path: `--set hostPaths.containerdSock=/run/containerd/containerd.sock`.

On EKS AL2023, an in-place edit applies for the life of the node. For configuration that survives
node replacement, place the same settings under `spec.containerd.config` of a `nodeadm` NodeConfig in
the launch-template user-data (the mechanism the SOCI snapshotter documents for EKS).

#### Option C: opt-in installer

Set `containerd.install.enable=true` to run a privileged init container that detects the
distribution and containerd version, writes the settings above, and (if
`containerd.install.autoRestart=true`) restarts the runtime when something changed.
`containerd.install.runtime=auto` covers k3s, RKE2, vanilla containerd, and EKS AL2023. Bottlerocket,
GKE, and AKS managed nodes are detected as not configurable from a DaemonSet; the installer prints
the required configuration and exits successfully without modifying the node.

The installer builds the new config in a copy of the config directory and lets the node's own
containerd load it (`containerd config dump`). Only if that succeeds and nydus is in effect does it
replace files, each by rename; the first version of a file it changes stays next to it as
`<file>.nydus-orig`. Otherwise it changes nothing, prints the reason and the settings to merge by
hand, and lets the snapshotter start. Read its log on every node:

```bash
kubectl -n nydus-system logs -l app.kubernetes.io/instance=nydus -c containerd-config-installer --tail=-1
```

`helm uninstall` removes the settings again on every node, through the same pre-delete hook as in
[hostSystemd](#hostsystemd) mode, and restarts the runtime only with `autoRestart=true`; until the
restart, containerd still uses them. Setting `containerd.install.enable=false` on an upgrade leaves
them in place. If `snapshotter: nydus` is still set in the k3s or RKE2 configuration, the uninstall
does not restart the runtime and logs a warning: remove that setting first, or containerd starts no
pods.

Support matrix:

| Distribution | Mechanism | Installer |
| --- | --- | --- |
| k3s, RKE2 whose generated config imports `config-v3.toml.d` | drop-in there | Automatic |
| older k3s, RKE2 | block in `config-v3.toml.tmpl` | Automatic; plain images only |
| kubeadm / vanilla containerd 2.x | drop-in in `/etc/containerd/conf.d`, `imports` entry in `config.toml` | Automatic |
| kubeadm / vanilla containerd 1.7 | block in `/etc/containerd/config.toml` | Automatic if the file does not define the CRI `containerd` table; otherwise plain images only in `runtime-handler` mode, and refused in `global-default` mode |
| EKS AL2023 | as vanilla containerd; nodeadm NodeConfig for durability | Automatic (prints nodeadm guidance) |
| EKS Bottlerocket | settings API (overlayfs/soci only) | Not supported; prints guidance |
| GKE / AKS managed | managed containerd | Not supported; prints guidance |

In `global-default` mode the installer writes the configuration but never restarts the runtime
automatically; see the [bootstrap-ordering hazard](#bootstrap-ordering-with-global-default).

### 3. Install the chart

Every release publishes the chart as an OCI artifact and in a Helm repository:

```bash
helm install nydus oci://ghcr.io/pkizzle/eutykos/helm/nydus-snapshotter --version <version> \
  --namespace nydus-system --create-namespace

helm repo add nydus-snapshotter https://pkizzle.github.io/eutykos
```

> **Upgrading to 3.7.0:** GitHub Pages does not redirect the earlier address of the Helm repository,
> `https://pkizzle.github.io/nydus`. If you added it, set the new one once with
> `helm repo add nydus-snapshotter https://pkizzle.github.io/eutykos --force-update`, using the name
> you gave the repository. Releases, values and the OCI location `oci://ghcr.io/pkizzle/nydus/helm`
> need no change.

To install from a checkout with an image of your own:

```bash
helm install nydus deploy/helm/nydus-snapshotter \
  --namespace nydus-system --create-namespace \
  --set image.repository=<registry>/nydus-snapshotter \
  --set image.tag=<tag> \
  --set hostPaths.containerdSock=/run/k3s/containerd/containerd.sock
```

Set `hostPaths.containerdSock` to `/run/containerd/containerd.sock` for vanilla containerd.

## Deployment modes

`deploymentMode` sets where the snapshotter process runs.

| | `pod` (default) | `hostSystemd` |
| --- | --- | --- |
| Snapshotter process | in the DaemonSet pod | host unit `nydus-snapshotter.service`; the pod installs and watches it |
| fanotify/EROFS driver | never selected (no fd store); falls back to blockdev or FUSE | selected where the kernel allows (6.14+, ext4 work dir) |
| Snapshotter crash or restart | FUSE mounts of running containers fail with `ENOTCONN` until those containers restart | fanotify groups and FUSE fds survive in systemd's fd store and the next process takes them over |
| Pod replacement (chart upgrade, eviction, liveness restart) | restarts the snapshotter | does not touch the service; the unit restarts only when its binary, config or unit file changed |
| Logs | `kubectl logs` | host journal (`journalctl -u nydus-snapshotter`); the pod follows it, so `kubectl logs` shows it too |
| Resource limits | `daemonset.resources` | `hostSystemd.serviceExtra` (`MemoryMax=`, `CPUWeight=`, …); `daemonset.resources` does not apply |
| Node requirements | any node that allows privileged pods | systemd (254+ for `FileDescriptorStorePreserve=`), writable `/usr/local/bin`, `/etc/nydus` and `/etc/systemd/system` |

`pod` mode works everywhere, including immutable OSes without systemd. On those it serves images over
FUSE or a block device; fanotify needs an fd store.

### hostSystemd

Each node's pod reaches the host through PID 1's namespaces (`hostPID`, `nsenter`) and uses the
host's own `systemctl` and `journalctl`. On start it:

1. writes `/etc/systemd/system/nydus-snapshotter.service`, `/etc/nydus/config.toml` (the same TOML
   as `pod` mode) and `/usr/local/bin/{containerd-nydus,nydus-image}` from the image, each only if
   its content differs. A file is written beside its target and renamed over it, so the running
   service keeps its old binary until it restarts. A binary that does not run on the host is not
   installed;
2. runs `systemctl daemon-reload`, enables the unit, and restarts it if any file changed (with
   `FileDescriptorStorePreserve=restart` this is the fd-store takeover path), or otherwise only
   starts it if it is not running;
3. follows the unit's journal.

The probes run `containerd-nydus healthcheck` against the host unit's sysctl socket, so the pod's
readiness reflects the service. A failing probe restarts only the pod; systemd restarts the service
when it exits (`Restart=always`). The unit is ordered before containerd, k3s and RKE2
(`hostSystemd.before`), which also removes the `global-default` bootstrap-ordering hazard after a
node reboot.

The release images ship static musl binaries, which run on any Linux host of the same architecture. An image built from
`deploy/docker/Dockerfile` links glibc dynamically, and its binaries run only on hosts with a
compatible glibc; the installer refuses binaries that do not run.

The installer owns the four files above. It refuses to replace a `nydus-snapshotter.service` it did
not write (a unit without its `# Managed by the nydus-snapshotter Helm chart` line); remove such a
unit first. Hosts with a read-only `/usr/local/bin` (Flatcar, for example) cannot use this mode.

**Uninstall.** `helm uninstall` runs a pre-delete hook Job (image `hostSystemd.uninstall.image`,
`registry.k8s.io/kubectl` by default; mirror it for air-gapped clusters). The Job patches the
release's DaemonSet into removal mode on every node at once and waits up to
`hostSystemd.uninstall.timeoutSeconds` for that rollout: each node's pod stops and disables the unit
and deletes the unit, binaries and config, then reports Ready. Only then does Helm delete the
DaemonSet. A hook Job alone runs on a single node, which is why the DaemonSet does the work. If a
node cannot finish (NotReady, image pull failure), the hook times out and the uninstall fails;
`helm uninstall --no-hooks` skips the hook and leaves the units running on every node (remove them
with `systemctl disable --now nydus-snapshotter` and the four files). Snapshotter state under
`hostPaths.root` stays, as in `pod` mode, and so does containerd configuration that the opt-in
installer did not write.

Stopping the service stops the daemons that serve its images, so containers still running on
fanotify or FUSE images break, as they do when a `pod` mode release is deleted. Drain the nydus workloads
before uninstalling.

**Switching modes.** `pod` → `hostSystemd`: the rolling update stops each in-pod snapshotter before
the new pod installs the unit. `hostSystemd` → `pod`: an init container of the `pod` mode DaemonSet
stops and removes the unit before the in-pod snapshotter starts, so the two never run at once. Both
switches restart the snapshotter, and the FUSE mounts of running containers do not survive them.
Where nydus is containerd's default snapshotter, an upgrade cannot switch `pod` → `hostSystemd`; follow
[these steps](#moving-global-default-from-pod-to-hostsystemd) instead.

## Snapshotter selection modes

`snapshotterMode` controls how workloads are routed to nydus.

### runtime-handler (default)

A `nydus` containerd runtime handler is configured with `snapshotter = "nydus"`, and a matching
RuntimeClass is created. Pods opt in explicitly:

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: demo
spec:
  runtimeClassName: nydus
  containers:
    - name: app
      image: <accelerated-image>
```

Images in nydus format also need the handler as a pod annotation. The kubelet does not pass it to
containerd for a pull, so without the annotation containerd unpacks the image with its default
snapshotter, which fails for nydus layers. Plain images do not need it:

```yaml
metadata:
  annotations:
    io.containerd.cri.runtime-handler: nydus
```

The cluster default snapshotter (`overlayfs`) is unchanged. Workloads that do not request the
RuntimeClass are unaffected, and a temporary snapshotter outage affects only nydus-routed pods, which
retry once the snapshotter is available.

### global-default

nydus becomes the CRI default snapshotter for every image pull, with overlay fallback for
non-accelerated images. This is the model the SOCI snapshotter documents. No RuntimeClass is created.
It needs `deploymentMode: hostSystemd`; the chart refuses to render it with `pod`.

#### Bootstrap-ordering with global-default

In `global-default` mode, containerd routes every pull through nydus after the configuration is
applied. If the runtime is restarted before the nydus snapshotter is running and its socket is
reachable, all image and pod-sandbox operations fail, including the snapshotter's own image pull,
which produces a node-level deadlock.

So the snapshotter has to start before the runtime:

- `deploymentMode: hostSystemd` orders its unit `Before=` the runtime units, which covers node reboots.
- In `pod` mode there is no equivalent: after a node reboot, containerd cannot start any pod, the
  snapshotter's included, until nydus is taken out of its configuration. The chart therefore refuses
  `snapshotterMode: global-default` with `deploymentMode: pod`. Use `hostSystemd`, or
  `runtime-handler` mode, where the default snapshotter is unchanged and no ordering constraint
  exists.
- The chart sees only its own values. A node whose containerd, k3s or RKE2 configuration names nydus as
  the default snapshotter by other means (`snapshotter: nydus`, for example) has the same problem in
  `pod` mode, also with `snapshotterMode: runtime-handler`.
- The opt-in installer never restarts the runtime on install in `global-default` mode; restart it
  manually after confirming the snapshotter is Ready.

#### Moving global-default from pod to hostSystemd

`helm upgrade` cannot switch a release that runs `global-default` in `pod` mode: the rolling update
stops the old snapshotter, and containerd then cannot start the pod that installs the host unit. With
`maxSurge` the unit does not start, because the old snapshotter still holds the metadata store.
Uninstall and install again, in a maintenance window: from step 1 until the runtime restart in step 2, a
node starts no new pods, and containers on fanotify or FUSE images break when the snapshotter stops.

1. Remove the release. With `containerd.install.enable=true` this also takes nydus out of the containerd
   configuration:

   ```bash
   helm get values nydus -n nydus-system -o yaml > values.yaml
   helm uninstall nydus -n nydus-system
   ```

   Remove by hand what you configured by hand, such as `snapshotter: nydus` in the k3s or RKE2
   configuration. The charts up to 3.6.6 leave the installer's settings in place in `pod` mode; delete
   that block on every node, on k3s for example with:

   ```bash
   sed -i '/# BEGIN nydus-snapshotter/,/# END nydus-snapshotter/d' \
     /var/lib/rancher/k3s/agent/etc/containerd/config-v3.toml.tmpl
   ```

   For RKE2 the path has `rke2` instead of `k3s`, and for plain containerd it is
   `/etc/containerd/config.toml`.
2. Restart the runtime on every node (`systemctl restart k3s`, `k3s-agent`, `containerd`, …), unless
   `containerd.install.autoRestart=true` did it. Nodes use overlayfs again; running containers keep
   running. Images in nydus format do not start until step 4.
3. Install the chart in the new mode, and wait until every pod is Ready:

   ```bash
   helm install nydus deploy/helm/nydus-snapshotter -n nydus-system -f values.yaml \
     --set deploymentMode=hostSystemd --wait
   ```

   Configure by hand again what you removed by hand.
4. Restart the runtime on every node again. From then on nydus is the default snapshotter, and the host
   unit starts before the runtime after a reboot.

A node that already cannot start pods, after a reboot or such an upgrade, recovers when nydus leaves its
configuration: delete the installer's drop-in (`nydus-snapshotter.toml` in `config-v3.toml.d` or
`/etc/containerd/conf.d`) or its marked block, and restart the runtime. The snapshotter's pod then
starts and writes the settings back. In `pod` mode, go on with step 1 before the next reboot; in
`hostSystemd` mode, go on with step 4.

## Default RuntimeClass injection

Kubernetes has no native default RuntimeClass. To apply `runtimeClassName: nydus` without modifying
each workload, enable a mutating admission policy (relevant only in `runtime-handler` mode):

```bash
helm upgrade nydus ... \
  --set defaultRuntimeClass.enable=true \
  --set defaultRuntimeClass.engine=kyverno     # or: gatekeeper
kubectl label ns <namespace> nydus.dragonflyoss.io/accelerate=true
```

Both engines inject the RuntimeClass only into pods that do not already declare one, scoped to
namespaces carrying `defaultRuntimeClass.namespaceSelectorLabel`. Kyverno uses a `ClusterPolicy`;
Gatekeeper uses an `Assign` mutator (its mutation feature must be enabled).

## Verification

On k3s/RKE2, the containerd CLI is `k3s ctr` / `rke2 ctr`. On upstream Kubernetes use `ctr` (with
`--address /run/containerd/containerd.sock`) or `crictl`.

```bash
# Proxy plugin registered with the host runtime:
ctr plugin ls | grep nydus                          # k3s: k3s ctr plugin ls

# Snapshotter responding:
ctr -n k8s.io snapshot --snapshotter nydus ls

# CRI sees the snapshotter (upstream Kubernetes):
crictl info | grep -i snapshotter

# DaemonSet healthy (liveness/readiness exec probes run `containerd-nydus healthcheck`
# against the sysctl socket; see values `daemonset.probes`):
kubectl -n nydus-system get pods -o wide
kubectl -n nydus-system logs ds/nydus-nydus-snapshotter

# hostSystemd: the host unit, and which driver its probe selected:
systemctl status nydus-snapshotter
journalctl -u nydus-snapshotter | grep -E 'driver probe result|selected filesystem driver'

# A pod using runtimeClassName: nydus starts and its rootfs is a nydus mount on the node:
mount | grep -E 'erofs|fuse.*nydus'
```

## Configuration reference

The chart surfaces the most common knobs; anything else goes through `config.extraToml`,
appended verbatim to the generated TOML. A fully annotated standalone example of the
underlying config lives at
[misc/configs/containerd-nydus-config.toml](../../../misc/configs/containerd-nydus-config.toml).

| Key | Default | Description |
| --- | --- | --- |
| `image.repository` / `image.tag` | `…/nydus-snapshotter` / chart appVersion | Image bundling `containerd-nydus` + `nydus-image`. |
| `snapshotterMode` | `runtime-handler` | `runtime-handler` (per-pod RuntimeClass) or `global-default` (CRI default; needs `deploymentMode: hostSystemd`). |
| `config.profile` | `k3s` | Deployment profile stamped into the config TOML: `auto`, `k3s`, or `containerd`. Overridable at runtime via `NYDUS_SNAPSHOTTER_PROFILE` / `--profile`. |
| `config.peerMirror.preset` | `k3s-spegel` | Peer-mirror preset: `k3s-spegel`, `spegel`, or `none`. Canonical key `peer_mirror` (old `spegel_mirror` is a serde alias). |
| `deploymentMode` | `pod` | `pod` (snapshotter in the pod) or `hostSystemd` (host systemd unit installed by the pod); see [Deployment modes](#deployment-modes). |
| `hostSystemd.before` | containerd, k3s, k3s-agent, rke2-server, rke2-agent units | Units the host service is ordered before. |
| `hostSystemd.serviceExtra` | `""` | Extra `[Service]` lines for the host unit, such as resource limits. |
| `hostSystemd.installerResources` | 10m / 32Mi, limit 128Mi | Resources of the installer pod. |
| `hostSystemd.uninstall.image` / `.timeoutSeconds` | `registry.k8s.io/kubectl:v1.34.2` / `600` | Image and deadline of the pre-delete uninstall hook, which also runs with `containerd.install.enable`. |
| `daemonset.privileged` | `true` | Required; see [Overview](#overview). |
| `daemonset.probes.enabled` | `true` | Liveness/readiness exec probes via `containerd-nydus healthcheck` over the sysctl socket. |
| `hostPaths.containerdSock` | `/run/k3s/containerd/containerd.sock` | Host containerd socket. |
| `config.fsDrivers` | fanotify, blockdev(loop), fusedev | Ordered driver fallback chain. |
| `runtimeClass.name` / `runtimeClass.handler` | `nydus` / `nydus` | RuntimeClass and the containerd handler it maps to. |
| `defaultRuntimeClass.enable` / `.engine` | `false` / `kyverno` | Cluster-wide RuntimeClass injection via Kyverno or Gatekeeper. |
| `containerd.install.enable` | `false` | Opt-in containerd integration installer. |
| `containerd.install.runtime` | `auto` | `auto`, `k3s`, `rke2`, or `containerd`. |
| `containerd.install.autoRestart` | `false` | Restart the runtime when the config changed (never in `global-default`, except on uninstall). |

## Limitations

- The privileged requirement cannot be removed on current stable Kubernetes or k3s.
- fanotify needs `deploymentMode: hostSystemd`; `pod` mode falls back to blockdev or FUSE.
- Node-local zran acceleration: the serving path is verified end-to-end (`misc/fanotify/*.sh`) and
  the binaries are bundled, but the snapshotter `Prepare`/commit lifecycle wiring is not yet merged.
  The `config.localAccel` block is therefore emitted commented out. The chart serves pre-built
  nydus/RAFS images in the interim.
- Bottlerocket cannot run an arbitrary proxy-plugin snapshotter; it supports only `overlayfs` and the
  built-in SOCI snapshotter. nydus would require a custom OS variant.
