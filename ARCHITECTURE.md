# Eutykos Architecture

> **Version:** 3.0 (Rust snapshotter rewrite)
> **Status:** Implementation in progress

## Overview

Eutykos is a fork of [Nydus](https://github.com/dragonflyoss/nydus). It is a high-performance container image service that implements a content-addressable filesystem on the RAFS format. It enhances the OCI image specification with on-demand loading, chunk-level deduplication, and improved container startup performance.

Starting with v3.0, the **containerd remote snapshotter** (formerly a separate Go project at `containerd/nydus-snapshotter`) has been rewritten in Rust and merged into this repository as the `snapshotter/` crate. The snapshotter and nydusd daemon now ship as a **single binary** (`containerd-nydus`), with nydus-service linked in-process rather than spawned as a child process.

> To run it on a stock containerd host, see [docs/quickstart-containerd.md](./docs/quickstart-containerd.md).

## Component Diagram

```
┌──────────────────────────────────────────────────────────────────────┐
│                  containerd-nydus  (single Rust binary)              │
│                                                                      │
│  ┌────────────────────┐   ┌────────────────────────────────────────┐ │
│  │ proxy-plugin gRPC  │   │           Daemon Supervisor            │ │
│  │ (containerd-       │   │  (in-process, async)                   │ │
│  │  snapshots crate)  │   └──────────┬─────────────────────────────┘ │
│  └─────────┬──────────┘              │ spawns tasks, not processes   │
│            │                         ▼                               │
│  ┌─────────▼──────────┐   ┌────────────────────────────────────────┐ │
│  │  Snapshot Engine   │   │   nydus-service (linked library)       │ │
│  │  (overlayfs / blk) │   │  ┌────────────┐  ┌──────────────────┐  │ │
│  │  + fjall metadata  │   │  │  fusedev   │  │ fanotify backend │  │ │
│  └─────────┬──────────┘   │  │  (fallback)│  │ (default ≥6.14)  │  │ │
│            │              │  └────────────┘  └──────────────────┘  │ │
│            ▼              │  blob_cache, block_device, singleton   │ │
│  ┌────────────────────┐   └────────────────────────────────────────┘ │
│  │ Backend Negotiator │  picks fanotify → fusedev → blockdev path    │
│  └────────────────────┘  via runtime capability probe                │
│                                                                      │
│  ┌────────────────────────────────────────────────────────────────┐  │
│  │ Pluggable image sources: referrer · encryption · OCI blockdev  │  │
│  └────────────────────────────────────────────────────────────────┘  │
│                                                                      │
│  Sidecar NRI plugins (optional, separate small binaries):            │
│   - nydus-optimizer (record access traces)                           │
│   - nydus-prefetchfiles (forward prefetch annotations)               │
└──────────────────────────────────────────────────────────────────────┘
```

## Key Architectural Decisions

### 1. Single Binary, In-Process nydusd

The snapshotter links `nydus-service` as a library crate. `FsService`, `FanotifyHandler`, `FuseServer`, and `BlockDevice` are driven directly via Rust APIs — no `os/exec`, no PID tracking, no apisock juggling, no supervisor races. This eliminates the entire `pkg/daemon/command` shim from the Go snapshotter.

### 2. Backend Negotiator with Automatic Fallback

At startup, the **capability probe** (`snapshotter/src/probe/`) checks:
- Kernel version (fanotify requires ≥ 6.14)
- `FAN_CLASS_PRE_CONTENT` support (try `fanotify_init` + close)
- EROFS module availability (`/proc/filesystems`)
- FUSE module availability (`/dev/fuse`)
- Linux capabilities (`CAP_SYS_ADMIN` etc.)
- cgroup v2 delegation

The ordered `[[snapshotter.fs_drivers]]` list in the config declares the fallback chain. The first driver that passes the probe becomes the default. Per-image override is possible via the `containerd.io/snapshot/nydus-fs-driver` label.

**Fallback chain (default):**
```
fanotify (≥6.14, CAP_SYS_ADMIN) → fusedev (/dev/fuse) → blockdev (loop/NBD/uffd)
```

### 3. Async Core on compio (io_uring)

- **Snapshotter process**: the `containerd-nydus` binary runs on **compio** (`#[compio::main]`, a
  thread-per-core io_uring runtime — see `snapshotter/src/bin/containerd-nydus.rs`). mimalloc is the
  global allocator to cut compio's owned-buffer-per-op allocation overhead.
- **gRPC / HTTP server**: the containerd proxy-plugin `Snapshots` service and the standard
  `grpc.health.v1.Health` service are served by **cyper-axum** (hyper-on-compio) over a `tonic`
  `Routes` router — no tokio runtime, no second transport (`snapshotter/src/grpc/mod.rs`). The same
  hyper-on-compio server backs the sysctl UDS admin API (`snapshotter/src/sysctl.rs`).
- **gRPC client to containerd**: the Content/Images clients (`snapshotter/src/content_store.rs`)
  are tonic's generated clients on `ContainerdChannel` (`snapshotter/src/containerd_grpc.rs`), a
  tower service that speaks HTTP/2 over containerd's Unix socket with hyper's client connection on
  compio (`cyper_core::{HyperStream, CompioExecutor, CompioTimer}`). tonic contributes generated
  code and the codec only. The channel caches one connection per thread (the connection task and
  `HyperStream` are pinned to their compio thread), sets the `containerd-namespace` header, and
  replaces a closed connection on the next call without retrying the failed one. Its future is
  wrapped in `send_wrapper::SendWrapper` because containerd-snapshots' handler futures must be
  `Send`; compio never moves a task between threads.
- **In-process nydus-service (FUSE/fanotify) I/O**: has **zero tokio** (Decision 3).
  This is the `service/` crate, linked in-process. The fanotify event loop is `mio`-poll plus
  blocking libc reads on its own OS thread (`service/src/fanotify.rs`); FUSE runs synchronous
  `svc_loop` std threads (`service/src/fusedev.rs`); blob io_uring reads (`blob_cache.rs`) and the
  block-device (uffd/nbd) event loops run on **compio**, using `async-broadcast` + `futures-util`
  in place of tokio's `select!`/broadcast/time. `service/Cargo.toml` carries no tokio dependency at
  all. `nydus-storage`'s default build is likewise tokio-free — `tokio` is `optional = true`,
  gated behind the non-default `backend-dragonfly-proxy` feature (own tokio runtime for the
  Dragonfly SDK proxy path only). The snapshotter starts no tokio runtime at all: the `tokio`
  crate shows up in `cargo tree` for the `containerd-nydus` binary only because
  `h2`/`hyper`/`tonic`/`cyper-axum` pull it in for trait/type compatibility; tonic's `transport`
  feature is not built. Keep `tonic-prost-build` without its default `transport` feature: build
  dependencies share features across the graph, so enabling it anywhere makes every generated
  client, containerd-snapshots' included, name `tonic::transport::Channel`. Never start a tokio
  runtime in the snapshotter or hand one to a nydusd session thread.
- **Metadata store**: **fjall** — an embedded LSM key/value store — one serialized snapshot record
  per key (`snapshotter/src/store/mod.rs`, on-disk dir `metadata.fjall`). Replaces the Go
  snapshotter's bbolt `MetaStore`; there is no SQL/relational schema and no SQLite. The journal is
  persisted with `PersistMode::SyncAll` on every mutation, and the binary calls `persist_now()` once
  more on graceful shutdown so an in-flight batch survives a `kill -9` on the failover path.

### 4. Typed Errors and Self-Healing

Errors implement the `Recoverable` trait with four classifications:
- **Transient**: retry with exponential backoff (e.g. network timeout)
- **RecreatableMount**: re-mount on next access (e.g. stale FUSE fd)
- **NeedsFallback**: downgrade filesystem driver (e.g. fanotify → fusedev)
- **Fatal**: cannot recover automatically (e.g. corrupt bootstrap)

A **reconciler loop** (`snapshotter/src/recon/`) scans the snapshot DB periodically and repairs drift: orphan mounts, dead instances, stale sockets, partial commits.

### 5. Hot Upgrade via FD Passing

A restart of the binary (upgrade, crash, `kill -9`) keeps live mounts. A daemon's fanotify group or FUSE fd is parked in systemd's file-descriptor store, and its state is saved with the `upgrade/` crate's persist format under `<root>/daemons/<slug>/upgrade.state`; the next process takes both over without a remount. See [docs/nydus-failover-upgrade.md](./docs/nydus-failover-upgrade.md).

### 6. Unified TOML Configuration

A single `/etc/nydus/config.toml` replaces the former separate snapshotter TOML + nydusd JSON pair.
All storage backends are declared inline under `[backends.*]` sections. The fscache driver has been
**removed entirely**.

**Deployment profiles.** `[snapshotter].profile` is `auto` | `k3s` | `containerd`. Resolution is
purely **in memory** (`SnapshotterConfig::resolve_profile`, `snapshotter/src/config/mod.rs`); it
never rewrites the config file. `auto` probes the well-known containerd sockets
(`/run/k3s/containerd/containerd.sock` → k3s, `/run/containerd/containerd.sock` → stock; an
ambiguous match is an error). The resolved profile fills only the fields the operator left unset —
the containerd socket + content-store root (`[snapshotter.containerd]`) and the peer-mirror preset.
**Explicit TOML values always win.**

**Storage backends.** `[backends.registry|s3|oss|http_proxy]` are wired into the in-process daemon
config (`snapshotter/src/daemon/config_builder.rs`); s3/oss/http_proxy were previously parsed but
silently ignored. `config.validate()` now **rejects** unwired or ambiguous backend configuration
(e.g. more than one pull backend, or an orphan `[backends.localfs]`, which is reserved for the
auto-accel sidecar path) instead of ignoring it.

**Peer mirror.** `[snapshotter.peer_mirror]` (serde alias `spegel_mirror` kept for back-compat) is
mirror-agnostic. It selects a `preset` (`k3s-spegel` | `spegel` | `none`), a `query_template` for
the mirror's `?ns=<registry>` parameter, and a `peer_discovery` mode. Spegel is the *reference*
preset, not a hardcoded assumption. **`peer_discovery` defaults to `off` for every preset**,
including `k3s-spegel`: live cluster testing (k3s v1.36.2, Spegel v0.7.1-k3s1) verified native
libp2p peer routing works once Spegel is healthy (bootstrap 0.3–6s, cross-node resolves passing).
Setting `peer_discovery = "kubernetes"` re-enables the snapshotter's own Kubernetes-API node
fan-out as an explicit, **deprecated** opt-in resilience fallback (a startup `warn!` fires when
it's set) — kept only because a misconfigured or unhealthy Spegel instance (e.g. a
`registries.yaml` typo, or a Cilium XDP path degrading etcd) can silently stop advertising a node's
content, and the fan-out routed around that class of failure during the same testing. It is
scheduled for removal after a production soak of default-off.

A sidecar pull runs inside `Prepare`. The pull (`fetch_peer_sidecar` in
`snapshotter/src/auto_accel_sidecar.rs`) fetches the whole sidecar before writing anything to the
content store. The sidecar tag is synthetic, so no manifest digest is known in advance. The
manifest is bound to the image by its subject annotation and its config's
`subject_manifest_digest`, and each blob by its descriptor digest. Each request attempt (send plus
body read) gets `request_timeout`. The whole pull gets three of those across all endpoints. A body
longer than its descriptor size (4 MiB for a manifest) is rejected while it streams.

**Sidecar trust model.** These checks bind a sidecar to its image and to its blobs. They do not
re-derive the merged bootstrap from the image's layers, and that bootstrap defines the container's
whole file tree, so a sidecar is trusted as its producer built it. A sidecar is read from exactly
two places: the image record `nydus.auto-accel.local/sidecar:<subject manifest hex>`
(`auto_accel_image_name`, looked up by exact name in the snapshotter's containerd namespace, with
content labelled `containerd.io/snapshot/nydus.auto-accel.role` as the fallback), and the peer
mirror, which answers that tag from another node's record of the same name. Every node that can
write image records or content labels in that namespace, or serve on the peer mirror (for k3s's
embedded Spegel: the libp2p pre-shared key and a client certificate of the cluster CA), is
therefore trusted to produce sidecars for every image on every node that pulls from it. Workloads
are not in this set: CRI names a record after the reference it pulled (a reference carrying a
digest yields only `repo@digest`), a pull of the sidecar tag resolves only through the peer mirror
or the host `nydus.auto-accel.local` itself (DNS for that name plus a certificate containerd
trusts for it), and CRI sets no `nydus.auto-accel.role` content label. Two deployment rules keep
it that way: never configure a mirror or `hosts.toml` entry that serves `nydus.auto-accel.local`
from another registry, and set `[snapshotter.peer_mirror].enable = false` on nodes that must not
trust their peers' sidecars.

**Peer-mirror self-check.** When peer_mirror is enabled, `PeerMirrorSelfCheck`
(`snapshotter/src/peer_mirror_selfcheck.rs`) periodically probes the *local* mirror endpoint for a
digest already known to be in the *local* content store. A miss (404) means the node's embedded
registry mirror is not advertising local content — the silent-failure class that caused the
`registries.yaml` typo incident — and is surfaced two ways: a loud, actionable log naming the
concrete causes (mirror config typo, node/etcd health) and the `snapshotter_peer_mirror_selfcheck_ok`
Prometheus gauge (0/1), so it is diagnosable and alertable instead of silently degrading to
full-image pulls.

**Environment overrides.** `containerd-nydus` reads `NYDUS_SNAPSHOTTER_{CONFIG,ADDRESS,ROOT,LOG_LEVEL,PROFILE}`
so the binary is configurable in a container with no mounted config file (clap precedence: explicit
flag > env var > TOML field > default). A Helm chart exposes `profile` and `peer_mirror`.

### 7. Node-Local Acceleration (transparent, no tag change)

Standard OCI images are accelerated **on the node**, with no registry artifact and no tag change.
A gzip layer's OCI digest is exactly the nydus zran data-blob id and the containerd content-store
key, so the snapshotter converts the already-present gzip layers in place
(`snapshotter/src/local_accel.rs`: `nydus-image create --type targz-ref` per layer + `merge`),
producing only a merged bootstrap and tiny per-layer zran index blobs. The result is served through
the fanotify path with a `localfs` backend over the content store — gzip ranges are decompressed
lazily into the cache, so the container starts before the image is fully materialised. The win is
against containerd's full-layer *extraction*, not download (spegel already makes download P2P-fast).
The alternative referrer/tag-suffix approach was rejected: it changes the tag and the snapshotter
never consults referrers.

### 8. Referrer Detection and Serving (opt-in, signature-gated)

The snapshotter can detect and **serve** *published* nydus images (the OCI-referrer distribution
model nydusify / the Go snapshotter produce), gated behind `[snapshotter.features].referrer_detect`
(**default off**, `snapshotter/src/source/referrer.rs`). Resolution rides the shared
`registry-client` crate: the **native OCI 1.1 referrers API** (`GET /v2/<repo>/referrers/<digest>`)
is asked first, and the `sha256-<subject-hex>` fallback tag second (for registries without
referrers-API support) — the same two shapes `nydusify convert --with-referrer` publishes.

Anyone who can push to the image's repository can attach a referrer, and the bootstrap defines the
whole file tree (names, modes, setuid bits, owners, symlinks, range mapping), so a verified data
blob proves nothing about the filesystem served from it. A referrer is therefore served only when
all of these hold (`snapshotter/src/source/trust.rs`):

- its manifest's `subject` is the image being prepared (a referrer cannot be replayed onto
  another image through the fallback tag);
- the first `[[snapshotter.referrer_trust.rules]]` entry whose `scope` glob matches
  `<registry>/<repository>` lists a public key (ECDSA P-256 or Ed25519 PEM) that verifies a
  **cosign key-based signature** of the referrer manifest: the `sha256-<manifest-hex>.sig` tag, a
  simple-signing payload whose `critical.image.docker-manifest-digest` is the referrer manifest
  digest, signed in the `dev.cosignproject.cosign/signature` layer annotation;
- every blob in the bootstrap's blob table (and every zran index blob) is listed in the signed
  manifest.

cosign's OCI 1.1 referrer / sigstore-bundle storage, keyless (Fulcio/Rekor) and notation
signatures are not supported; a rule naming `cosign-keyless` or `notation` refuses every referrer
in its scope. Every digest that becomes a path, file name or tag must be `sha256:<64 lowercase
hex>`.

A nydus manifest published as a sibling entry of the image's **own index** (the dual image,
`nydusify --attach-oci-manifest`) is not a referrer: the image digest already names it. It is
detected under `[snapshotter.features].dual_index_detect` (default on), needs no signature, and
gets the same blob-binding check against its own manifest.

CRI sends the container-rootfs `Prepare` no image label, and an image ref in a call's labels is
never used, so the image is named from the containerd image records of the parent's namespace
that claim its chain ID, listed again on every lookup and read as containerd's Go decoder reads
image JSON. Image-specific content (the dual-image, referrer and auto-accel paths) is served only
for the chain's **sole claimant**: the targets one repository's tag records name, or a single
target that only digest records name. Otherwise the container gets the plain overlay, which always
holds the layers containerd applied (`snapshotter_ambiguous_chain_total`). The dual-image and
referrer paths look the image up by its record target (`repo@digest`), and the nydus sibling must
be listed in that index as containerd holds it, never in a tag resolved in the registry. An
auto-accel artifact is built only from layers that decompress to the diff IDs their image config
lists (`nydus-image create --diff-id`), so it holds the chain's content. An unpack `Prepare`
(containerd applying a layer) always gets the plain overlay.

On a served hit, `Prepare` downloads and digest-verifies the bootstrap (one priority selector —
the `nydus-bootstrap` annotation first, then the bootstrap media type — so a data blob can never
be mistaken for the bootstrap), then mounts it via `DaemonSupervisor::ensure_instance`, with the
registry backend serving the data blobs. Every failure, including every trust refusal, logs one
warning and falls through to a plain overlay mount, so referrer resolution never blocks a pod.
Note this is orthogonal to *transparent* node-local acceleration (Decision 7), which never
consults referrers. The push side of the loop is the Rust `nydusify convert --with-referrer` (see
"In Scope (v1.0): Rust nydusify converter" below), followed by `cosign sign --key` on the
referrer manifest digest.

### 9. Auto-Accel Timing (Two-Stage Conversion)

Node-local acceleration (Decision 7) never delays the pod that triggers it, and the window during
which peers see `NotFound` (and fall back to a plain, full-layer overlay pull) is bounded to
roughly one conversion, not one conversion *plus* a settle timer:

1. **First `prepare` for an eligible image**: `prepare()` is a linear fall-through
   (`snapshotter/src/grpc/mod.rs`) — if no sidecar exists yet, the pod gets a plain overlay mount
   immediately. The only auto-accel action is a non-blocking access-tracer attach
   (`AccessTracer::attach`). Nothing here blocks pod start.
2. **Base conversion, enqueued immediately** (`AutoZranStage::Base`): the same `prepare` call
   enqueues a base conversion job with an *empty* prefetch list (channel push only). A background
   worker thread (nice-19 / idle `SchedClass`, `snapshotter/src/auto_zran.rs`) runs
   `nydus-image create --type targz-ref` + `merge` with no access profile — `local_accel::convert`
   produces a fully servable artifact.
   As soon as this lands, the sidecar Image record is created/updated
   (`images_upsert`) and peers can fetch it — the peer-visible window shrinks to ≈ the base
   conversion's duration alone, not conversion + tracer settle.
3. **Access tracing continues in parallel**: the fanotify `FAN_CLASS_NOTIF` tracer
   (`snapshotter/src/access_tracer.rs`) records first-access file order for the running container
   (order-preserving, `settle_idle` / `settle_max` bounded). The tracer marks the image's lower
   directories, which container reads do not pass through; with the NRI optimizer plugin
   ([docs/nri-plugins.md](docs/nri-plugins.md)) it also marks the container's root mount before
   the container's command runs, and settles on `StopContainer`.
4. **Optimize stage on settle** (`AutoZranStage::Optimize`): once the tracer (or NRI) settles,
   the job ends the capture. The base sidecar is final: `nydus-image optimize` packs a prefetch
   blob by copying chunk bytes, and a zran chunk decodes only with its layer's zran index, so
   optimize refuses node-local artifacts. Without a sidecar (settle beat the base job), the stage
   uploads stage 1's artifact from its work directory or converts first.
5. **Running pods are never switched over.** There is no remount mechanism by design — the
   daemon-mounted, accelerated path only benefits the *next* pod (and peers), never the pod whose
   own access pattern produced the profile.

**Talking to containerd.** The snapshotter starts before containerd (the unit is
`Before=containerd.service` and containerd waits for its READY), so nothing at startup contacts
containerd; every call connects lazily (`snapshotter/src/containerd_grpc.rs`). Errors keep their
`tonic::Status` and its source, and `containerd_grpc::containerd_fault` classifies a failure by
that chain: **unreachable** when containerd never answered (its socket refuses connections or is
missing, or the connection broke; a missing socket directory counts too, since k3s's embedded
containerd creates it only once it starts), **misconfigured** when the socket path cannot work (no permission, not
a socket), and otherwise an answer about
the request. A status containerd itself returned is always the latter, whatever its code
(`Unavailable` from a locked ingest ref, `DeadlineExceeded` from a Transfer's registry fetch): a
status tonic builds from a transport error keeps that error as its source, one decoded from
containerd's response has none. The `snapshotter_containerd_reachable` gauge follows the same
classification. The auto-zran worker re-queues a job that hit an unreachable containerd after a
capped exponential delay (5 s doubling to 2 min) with no failure strike, so an outage never marks
an image non-convertible; a retry of either stage reuses the converted work dir, which the recon
stale-dir sweep leaves alone while the job waits. A job whose retry delays add up to an hour
is abandoned, again without a strike, and its dedupe key released, so it is enqueued afresh (a base job by
the image's next prepare, an optimize job by the recon sweep from its saved profile). A misconfigured socket fails the job with a strike instead, and the
first such failure is logged as one error naming the socket. If containerd is still unreachable
five minutes after startup, one error names the configured socket.

An upload writes every sidecar blob under **one lease**: `ContentStoreClient::begin_upload`
returns an `Upload` that owns the lease (2 h `containerd.io/gc.expire`) and is the only way to
write blobs, including ones already present (added to the lease with `Leases.AddResource`).
`Upload::finish_upsert` (auto-zran) deletes the lease once the Image record roots the blobs;
`Upload::finish_create` (peer pull, which never overwrites a record) deletes it only once a
read-back shows the record points at the uploaded manifest, and otherwise keeps it and fails. An upload that
fails leaves its lease to expire, so a retry finds the blobs still there; a failed Image-record
write fails the job. A `Write` that ends in `AlreadyExists` counts as stored once `Info` confirms
the blob, as in containerd's own client. Files stream to containerd in 1 MiB reads after one
hashing pass, never held in memory whole.

**Layer roots.** Every sidecar blob carries `containerd.io/gc.ref.content.subject` = the original
platform manifest, whose `gc.ref.content.l.<n>` labels root the gzip layers. Each zran index blob
also carries `containerd.io/gc.ref.content.layer` = its own gzip layer, written by the auto-zran
upload and by the peer pull, so a sidecar roots its layers even when the subject manifest has no
layer labels (CRI's `discard_unpacked_layers = true`). The peer pull takes that layer from the
verified sidecar config (`zran_indexes[].layer_digest`, the layer `stage()` links), never from the
manifest's layer annotation, and a non-canonical digest gets no edge. containerd's GC ignores an
edge to content it does not have. Spegel does not follow gc.ref labels, so the edge does not change
what it advertises. A sidecar created without the edge keeps its old labels until its record is
deleted and the image is converted or pulled from a peer again.

**Sidecar record lifecycle.** A sidecar Image record lives in the configured containerd namespace
(Spegel advertises only image records there), so CRI lists it as an image. No container ever uses
it, and kubelet's age-based image GC would delete it under a running subject image, after which
containerd's GC collects the zran indexes and bootstrap it roots. Every sidecar record therefore
carries CRI's pin label `io.cri-containerd.pinned=pinned`, which kubelet's image GC skips: the
auto-zran upsert and the peer pull write it, and the reconciler's sidecar sweep
(`check_orphan_sidecars`) adds it to any record without it. That sweep owns the record's lifecycle:
it deletes a sidecar record once its subject image is gone or its content is incomplete. The
subject is gone when no image record names it: neither as its target nor as a manifest of its
index, nested indexes followed and no platform matched (`containerd_lookup::manifest_digests`).
An image whose index cannot be read keeps the sidecars it may own, those whose
`nydus.auto-accel.subject-image` label names an image of its repository (the label names only the
tag that triggered the conversion, and every tag of the manifest shares the sidecar) and those
without the label (peer pulls), and the sweep goes on with the rest. The images are listed again right before each such delete, so
an image pulled during the sweep keeps its sidecar. Only kubelet's image GC honours the pin. The record roots the blobs a live mount's daemon rebuild
(restart, takeover, heal, `recover()`) reopens by their `auto-accel/<slug>/backend/` links, so
neither the sweep nor `resolve` deletes it while a mount serves or starts on that work dir. A
mount serves it when a live daemon record or in-memory instance has the bootstrap
`auto-accel/<slug>/stage/bootstrap` (`layout::accel_work_dir`, from the path alone), and starts
on it while a `Prepare` holds `DaemonSupervisor::hold_accel_work_dir`, from before staging until
its daemon is recorded live or has failed. The sweep reads that set again on the blocking pool
before each delete, holds first, and deletes nothing in a pass where a daemon record cannot be
read or decoded. A sidecar whose record lost a blob it roots is repaired by the next `Prepare` of
its image: `AutoAccelDiscovery::resolve` deletes the record (only while it still points at the
broken manifest and no live mount uses it) and resolves the sidecar again, which pulls it from a
peer or, without one, falls back to overlay and a fresh conversion. The same slow pass counts, per
(mount, blob), the links a rebuild of a live accel mount would fail to open as
`snapshotter_auto_accel_live_blobs_missing`: each data blob in the bootstrap's blob table, and each
zran index (separate meta blob) whose blob meta in `daemons/<slug>/stage/` does not load through
the meta loader (`BlobCompressionContextInfo::new`, read-only). A mount whose bootstrap cannot be
read counts in `snapshotter_auto_accel_live_mounts_unchecked` instead. After the record deletes, the sweep removes
each `auto-accel/<slug>` stage dir whose sidecar record is gone, under the same live and starting
checks, read again before each removal (`sweep_accel_dirs`). A stage dir is only a staging of its
sidecar, so a later `Prepare` stages it again; dirs whose name is not a 16-hex slug are left alone.
A daemon that has served needs none of the sidecar's own blobs to restart: the staged bootstrap is
a copy, and a zran index is only the source of the blob meta file the cache keeps next to its
layer's data file (`<blob_id>.blob.meta`). A cache entry whose meta blob the backend cannot open
serves from that file, loaded at once and checked against the bootstrap's blob table, so a
restart after containerd collected a sidecar's blobs takes over or rebuilds the daemons on the
same mounts. A daemon whose cache holds no blob meta, or whose gzip layer is gone too, cannot be
rebuilt at startup and is detached (`rebuild_from_records`): containerd is not reachable before
the snapshotter is READY, so the sidecar cannot be pulled again in time, and a marked mount
without a daemon would serve zeros.

The two-stage split means the fragile wiring point is the `AccessTracer` ↔ `AutoZranManager` link:
`AutoZranManager`'s `ConversionDeps` borrow the tracer, so the tracer is constructed first with an
empty `OnceLock`, and `AccessTracer::set_auto_zran` back-fills it once the manager exists
(`open_store_for_config`'s caller in `containerd-nydus.rs`). If that back-fill is ever skipped,
profiles still capture and persist to disk, but nothing enqueues a conversion job for them —
`flush_profile` (`access_tracer.rs`) now `warn!`s once per process when it observes this.

### 10. Observability

- **Prometheus metrics**: always served over the sysctl UDS at `GET /metrics`; `[snapshotter.metrics].listen`
  (e.g. `"127.0.0.1:9110"`) additionally binds a TCP `GET /metrics` endpoint reusing the same
  renderer (`snapshotter/src/metrics.rs`, `grpc/mod.rs`), restoring parity with the Go snapshotter.
- **Auto-zran and containerd**: `snapshotter_auto_zran_jobs_total{event}` (queued, dropped,
  skipped, started, succeeded, failed, deferred, abandoned), `snapshotter_auto_zran_jobs{state}` (queued,
  running, waiting for containerd), and `snapshotter_containerd_reachable` (0/1, outcome of the
  latest call; absent until the first one).
- **gRPC health**: the standard `grpc.health.v1.Health` service rides the same cyper-axum server as
  the `Snapshots` service, so containerd's proxy-plugin dialer and `grpc_health_probe` can check
  readiness (`snapshotter/src/grpc/mod.rs`).
- **Allocator / process-memory stats**: `GET /debug/allocator` on the sysctl UDS
  (`snapshotter/src/sysctl.rs`). See [docs/operations.md](./docs/operations.md) for the ops runbook
  (memory stats, CPU profiling with perf/samply).

### 11. Containerd Contract Fidelity

The proxy-plugin server honors the full containerd snapshotter contract: `Update` respects
field-masks, `List` respects Walk filters, and the `Cleanup` RPC is wired through `clear()` into the
reconciler (`snapshotter/src/grpc/mod.rs`).

## Crate Layout

```
nydus/
├── api/              # Nydus API types and HTTP handlers
├── builder/          # Image building and conversion
├── rafs/             # RAFS filesystem implementation
├── service/          # Daemon and service management (linked in-process)
│   ├── src/fanotify.rs     # Fanotify pre-content handler (Linux ≥ 6.14)
│   ├── src/fusedev.rs      # FUSE daemon
│   ├── src/block_device.rs # Block device (NBD/loop/uffd)
│   ├── src/blob_cache.rs   # Blob cache manager
│   └── src/singleton.rs    # Singleton daemon controller
├── snapshotter/      # ★ NEW: Containerd remote snapshotter (Rust rewrite)
│   ├── src/
│   │   ├── bin/
│   │   │   ├── containerd-nydus.rs   # Main binary
│   │   │   └── nydus-migrate.rs     # Store migration tool (manual/advanced subcommands)
│   │   ├── config/    # Unified TOML config
│   │   ├── daemon/    # In-process daemon supervisor
│   │   ├── grpc/      # containerd proxy-plugin server
│   │   ├── overlay/   # Overlay filesystem engine
│   │   ├── probe/     # Kernel capability probe
│   │   ├── recon/     # Reconciler loop
│   │   ├── source/    # Image source detection (referrer, encryption)
│   │   ├── store/     # fjall (LSM) snapshot metadata store (metadata.fjall)
│   │   └── migrate.rs # Legacy bbolt→fjall auto-migration at startup (feature "migrate")
│   └── Cargo.toml
├── nydusify/         # Rust nydusify: convert/check/copy/mount CLI (registry-publish flow)
├── registry-client/  # OCI distribution client (pull+push, bearer auth) used by nydusify
├── storage/          # Core storage subsystem
├── utils/            # Common utilities
└── upgrade/          # Hot upgrade state machine
```

## Data Flow

### Image Pull (fanotify path)

```
containerd ──gRPC──▶ NydusSnapshotter::prepare()
                          │
                    ┌─────▼──────┐
                    │ Probe      │  Is fanotify available?
                    │ (cached)   │
                    └─────┬──────┘
                          │ Yes
                    ┌─────▼──────────┐
                    │ Overlay Engine │  Create overlay dirs
                    │ + Snapshot DB  │  Record in fjall store
                    └─────┬──────────┘
                          │
                    ┌─────▼─────────────┐
                    │ Daemon Supervisor │  Ensure FanotifyHandler
                    │ (in-process)      │  for this image
                    └─────┬─────────────┘
                          │
                    ┌─────▼───────────┐
                    │ FanotifyHandler │  Mount EROFS, serve chunks
                    │ (nydus-service) │  via FAN_PRE_ACCESS
                    └─────────────────┘
```

The `FanotifyHandler` is self-contained: given a bootstrap + blob-cache config it self-stages the
EROFS device files (hardlinks to each data blob's `.blob.data` cache file, the same inode the kernel
reads), arms `FAN_PRE_ACCESS` marks **after** its workers are draining, and mounts EROFS with the
bootstrap as source and the data blobs as `device=` options. See the integration tests in
`misc/fanotify/`.

### Node-Local Acceleration (standard OCI image)

Same fanotify serving path, but the snapshotter first converts the pulled gzip layers locally
(`local_accel::convert` → bootstrap + zran index blobs) and points the `localfs` backend at the
content store. No registry push, no tag change — see *Decision 7* above.

### Image Pull (fusedev fallback)

Same flow, but `FanotifyHandler` is replaced by `FusedevDaemon` and the mount is a FUSE mount instead of EROFS.

## Daemon Instance State Machine

Each in-process daemon runs nydus-service's state machine (`daemon_state_machine` in
`service/src/daemon.rs`); the supervisor keeps no state machine of its own.

| State | Input | Next state |
| --- | --- | --- |
| Init | Mount, or Takeover (restore around a live mount after a restart) | Ready |
| Init | Stop | Die |
| Ready | Start | Running |
| Ready | Stop (unmount) or Exit | Die |
| Running | Stop | Ready |

The reported `DaemonState` (`INIT`, `READY`, `RUNNING`, `STOPPED`) follows these transitions,
except that a fanotify daemon whose handler failed reports `UNKNOWN`: it answers reads with `EIO`
until the reconciler or the next `Prepare` replaces it.

## Persistence Model (fjall)

There is **no relational schema** — the snapshot store is an embedded **fjall** LSM key/value store
(`snapshotter/src/store/mod.rs`, on-disk directory `metadata.fjall`), mirroring the bucket-shaped
model of the Go snapshotter's bbolt `MetaStore`. One serialized `SnapshotInfo` record is stored per
snapshot key in the `snapshots` keyspace; keys are iterated lexicographically for `list()`. Each
record carries the snapshot key, parent, kind (active/committed/prepared/view), fs driver, image
ref, labels, and created/updated timestamps.

Durability: opened with `manual_journal_persist(true)` and every mutating call
(create/commit/remove/update/set_image_ref/import) ends with `persist(PersistMode::SyncAll)`; the
`containerd-nydus` binary also calls `persist_now()` on graceful shutdown so an in-flight batch is
not lost if systemd `kill -9`s the successor mid-failover. `max_journaling_size` is pinned to 64 MiB
(fjall's documented minimum) to bound recovery-replay time on low-power nodes (e.g. a Pi 4).

## Security Model

- **Capabilities**: The snapshotter binary requires `CAP_SYS_ADMIN` for fanotify and mount operations. Fusedev-only mode requires only `/dev/fuse` access.
- **Credential management**: Registry auth is held in a small **in-memory runtime auth store**
  (`snapshotter/src/daemon/auth.rs::resolve_auth`), populated at runtime via the sysctl HTTP API
  (`PUT /api/v1/auth`) — typically fed by the `nydus-credential-bridge` binary wrapping a kubelet
  credential-provider plugin. The store holds only the Docker-style base64 `auth` value (never raw
  username/password) and is never written to disk. There is no `IMAGE_PULL_AUTH` env var, and no CRI
  keychain proxying (explicit non-goal). See [docs/credentials.md](./docs/credentials.md).
- **Seccomp**: The binary is compatible with the default containerd seccomp profile.
- **cgroup v2**: Resource limits are applied per-namespace when `[snapshotter.cgroup]` is enabled.

## Breaking Changes (v3.0)

1. **fscache driver removed** — All `FsDriverFscache`, `nydusd-config.fscache.json`, `--fscache*` flags, and `fscache.*` annotations are gone. Hosts must use fanotify (≥6.14) or fusedev.
2. **Binary renamed** — `containerd-nydus-grpc` → `containerd-nydus`.
3. **Config merged** — Separate `nydusd-config.*.json` eliminated; `daemon_cfg_path` removed.
4. **Metadata store** — bbolt → fjall (embedded LSM key/value store, `metadata.fjall`); migration tool (`nydus-migrate`) required.
5. **containerd v1.x dropped** — Only v2.x proxy-plugin API supported.
6. **Daemon modes simplified** — `multiple` alias removed; `none` retained for blockdev.
7. **API v2** — `/api/v1/daemons` → `/api/v2/instances`; `pid`/`apisock` fields replaced by `instance_id`/`fs_driver`/`state`.
8. **`nydus-overlayfs` removed** — Overlay logic is now a library call.
9. **EROFS mount options** — Always include `device=...` fanotify-style descriptors.

## Out of Scope (v1.0)

- stargz adaptor
- Dragonfly P2P mirror integration
- Windows/macOS support (runtime path is Linux-only; build/convert tooling compiles on macOS)

## In Scope (v1.0): Rust nydusify converter

The Rust rewrite of **nydusify** — the `nydusify/` crate — **is in scope for v1.0 and is the
converter tool going forward**, replacing the Go `nydusify`. All four subcommands are real,
working implementations, not stubs:

- **`convert`** — two modes. `--oci-ref` (zran): `nydus-image create --type targz-ref` per layer +
  `merge --original-blob-ids`, so the pushed data blobs are the *original gzip layers* (mounted
  from the source repo when target and source coincide, else re-pushed) plus tiny zran index
  blobs — the same artifact shape B4b consumes. Standard mode: `nydus-image create --type
  targz-rafs` + `merge`, producing new nydus data blobs. `--with-referrer` additionally pushes an
  OCI 1.1 referrer artifact (`subject` = the source manifest descriptor) to the source repo, by
  digest and under the `sha256-<hex>` fallback tag for registries without native referrers-API
  support. Multi-platform sources are handled by `--platform <comma-list>` / `--all-platforms`;
  converting more than one platform requires `--merge-platform`, which publishes the per-platform
  nydus manifests by digest under one OCI image index / docker manifest list at the target tag
  (one referrer per platform). `--output-json` reports Go-parity metrics
  (`SourceImageSize`/`TargetImageSize`/`ConversionElapsed`) plus a per-platform breakdown.
- **`check`** — validates manifest/media-type/annotations, referrer linkage (native OCI 1.1
  referrers API first, `sha256-<hex>` fallback tag second), downloads the bootstrap, and runs
  `nydus-image check` on it.
- **`copy`** — pulls and re-pushes an image between repositories with `HEAD`-based blob dedup and
  same-registry `mount_blob`.
- **`mount`** — pulls the bootstrap via `registry-client` and spawns a foreground `nydusd` fusedev
  process backed by a registry backend, unmounting on SIGINT/SIGTERM. Registry backend only today
  (oss/s3/localfs are validated-but-rejected, follow-up); Linux-only in practice, since `nydusd`'s
  FUSE serving path is part of the Linux-only runtime surface.

All four are built on the new `registry-client/` crate (bearer-auth OCI distribution client: pull,
push, `HEAD`/mount-blob dedup — the piece that never existed anywhere in the Rust workspace before)
and drive `nydus-image`/`nydusd` as subprocesses, mirroring the `local_accel.rs` convention. See
[docs/nydusify-rust.md](./docs/nydusify-rust.md) for usage and the ecosystem loop (`convert
--with-referrer` → the snapshotter's opt-in, signature-gated referrer serving, Decision 8). Live end-to-end
verification against a real registry is still pending.

This is the registry-side OCI→Nydus **push/convert** tool and is distinct from the node-local,
push-free acceleration path (`snapshotter/src/local_accel.rs`), which does not use nydusify; the
two serve different flows (registry-published nydus images vs. transparent node-local
acceleration).