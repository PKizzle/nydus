# CLAUDE.md — AI Agent Guide for Eutykos

> This file provides context for AI coding agents (Claude, Copilot, etc.) working on Eutykos, a fork of
> [Nydus](https://github.com/dragonflyoss/nydus).

> **Naming:** Eutykos is the project. "Nydus" stays for upstream, the image format and every
> interface: programs, crates, systemd unit, paths, sockets, settings, metrics, snapshot labels,
> media types, chart, package and download file names, and the containerd snapshotter `nydus`.
> Never rename those: existing nodes, images and scripts depend on them.

## Quick Start

```bash
# Build the entire workspace (including the new snapshotter)
cargo build --workspace

# Build only the snapshotter binary
cargo build -p nydus-snapshotter

# Run all tests
cargo test --workspace

# Run snapshotter-specific tests
cargo test -p nydus-snapshotter

# Lint
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --check

# Run the snapshotter locally (requires containerd socket)
cargo run -p nydus-snapshotter --bin containerd-nydus -- --config /etc/nydus/config.toml

# Fanotify/EROFS on-demand integration tests (Linux ≥ 6.14, root, non-tmpfs work dir)
sudo NYDUS_IMAGE=./target/release/nydus-image NYDUSD=./target/release/nydusd \
  misc/fanotify/runtime-test.sh         # plain blob fetch path
sudo misc/fanotify/zran-multilayer-test.sh   # node-local zran convert + merge + serve
sudo misc/fanotify/ref-layer-formats-test.sh # gzip + tar + multi/single-frame zstd layers, one image
sudo misc/fanotify/precontent-cases.sh       # fail-closed + strace ground truth + ENOSPC (needs strace)
sudo misc/fanotify/corrupt-data-test.sh      # corrupt backend byte -> EIO; corrupt cache -> revoked on restart
sudo misc/fanotify/borrow-test.sh            # cache borrowing: no lender events + two-image e2e
sudo misc/fanotify/inode-share-test.sh       # EROFS page cache sharing between two images (7.0+; skips below)
# Any of the image-building checks at another EROFS block size (must not exceed the page size)
sudo BLOCK_SIZE=16384 NYDUS_IMAGE=... NYDUSD=... misc/fanotify/runtime-test.sh
sudo BLOCK_SIZE=16384 NYDUS_IMAGE=... misc/fanotify/export-block-test.sh   # export --block + loop mount
# runtime-test, zran-multilayer-test and corrupt-data-test with another chunk digest algorithm
sudo DIGESTER=kangarootwelve NYDUS_IMAGE=... NYDUSD=... misc/fanotify/runtime-test.sh

# Blob cache under disk pressure on the fusedev path (root + loopback ext4 + FUSE;
# needs NO kernel >= 6.14, so this one runs anywhere FUSE does)
sudo NYDUS_IMAGE=./target/release/nydus-image NYDUSD=./target/release/nydusd \
  misc/fusedev/disk-pressure.sh
# Prefetch stops at unmount, against a registry that holds reads back (root + FUSE)
sudo NYDUS_IMAGE=./target/release/nydus-image NYDUSD=./target/release/nydusd \
  misc/fusedev/prefetch-umount.sh
```

> **The fanotify suite runs in a privileged container**, so a dedicated Linux VM is not required as
> long as the host VM's kernel is ≥ 6.14 — Docker Desktop and OrbStack qualify (`docker run --rm
> alpine uname -r` to check). Needs `--privileged` (mount(2), fanotify, loop devices) and a real ext4
> for `ROOT`: the repo bind mount is virtiofs and the container root is overlayfs, and neither
> supports pre-content marks, so `mkfs.ext4` a loopback inside the container and point `ROOT` at it.

> **Linting is Linux-only in practice.** `service/src/fanotify*.rs` and the fanotify half of
> `singleton.rs` are entirely `cfg(target_os = "linux")`, so a macOS `cargo clippy` compiles none of
> it and will pass over real errors. Run the full gate in a Linux container before pushing:
> `docker run --rm -v "$PWD":/work -w /work rust:1.96-bookworm bash -c 'apt-get update -qq &&
> apt-get install -y -qq pkg-config liblz4-dev uuid-dev cmake protobuf-compiler && rustup component
> add clippy && cargo clippy --workspace --all-targets -- -D warnings'`. Note `--all-targets`:
> without it, `#[cfg(test)]` code is not linted.

> **Platform:** the runtime path (fanotify/EROFS, snapshotter, block device) is **Linux-only** and
> needs kernel ≥ 6.14. On macOS only the build/convert tooling (`nydus-image`, `nydusify`) and FUSE
> dev compile. Develop the Linux runtime in a Linux VM/host; Windows is supported only via WSL2.

## Project Structure

```
nydus/
├── api/              # Nydus API types, HTTP handlers, config structs
├── builder/          # Image building and conversion (nydus-image)
├── clib/             # C FFI bindings
├── rafs/             # RAFS filesystem implementation (v5 + v6)
├── service/          # Daemon and service management (nydusd core)
│   ├── src/fanotify.rs     # Fanotify pre-content handler (Linux ≥ 6.14)
│   ├── src/fanotify_sys.rs # Local FFI shim for the 6.14 pre-content ABI (nix lacks it)
│   ├── src/fusedev.rs      # FUSE daemon
│   ├── src/block_device.rs # Block device (NBD/loop/uffd)
│   ├── src/blob_cache.rs   # Blob cache manager
│   └── src/singleton.rs    # Singleton daemon controller (arms fanotify marks + mounts)
├── snapshotter/      # ★ Containerd remote snapshotter (Rust, v3.0)
│   ├── src/config/      # Unified TOML config (replaces Go snapshotter config + nydusd JSON)
│   ├── src/daemon/      # In-process daemon supervisor (state machine)
│   ├── src/grpc/        # containerd proxy-plugin gRPC server
│   ├── src/local_accel.rs # Node-local zran conversion (transparent accel; see below)
│   ├── src/overlay/     # Overlay filesystem engine
│   ├── src/probe/       # Kernel capability probe (fanotify/fusedev/blockdev)
│   ├── src/recon/       # Reconciler loop (self-healing)
│   ├── src/source/      # Image source detection (referrer, encryption)
│   ├── src/store/       # fjall (LSM) snapshot metadata store (metadata.fjall)
│   ├── src/migrate.rs   # Legacy bbolt→fjall auto-migration (library core; feature "migrate")
│   └── src/bin/         # containerd-nydus, nydus-migrate, nydus-credential-bridge, NRI plugins
├── nydusify/         # Rust nydusify: convert/check/copy/mount CLI (registry-publish flow)
├── registry-client/  # OCI distribution client (pull+push, bearer auth) used by nydusify
├── storage/          # Core storage subsystem (backends, caching)
├── utils/            # Common utilities (logging, metrics, etc.)
├── upgrade/          # Hot upgrade state machine
└── misc/fanotify/    # Root-only integration tests for the on-demand path (runtime/zran/multilayer)
```

## Coding Conventions

- **Language**: Rust, **edition 2024** (workspace `resolver = "3"`), MSRV rustc ≥ 1.96, declared once in `[workspace.package]` and inherited by every member (`rust-version.workspace = true`) so clippy's MSRV-aware lints actually apply; it tracks the `rust-toolchain.toml` pin. `#![deny(warnings)]` in all binary crates — including each `snapshotter/src/bin/*.rs` target (bin targets are separate compilation units, so the lib-level attribute does not cover them).
- **Error handling**: `thiserror` enums in library crates, `anyhow` in binaries. `std::io::Error`
  survives only at external boundaries — traits we do not own (`FileSystem`, `FileReadWriteVolatile`,
  `Read`/`Write`/`Seek`, vhost, tonic) and the C ABI. Four rules, all of them load-bearing:
  - **One `Result` alias per library crate, and files never `use std::io::Result`.** A module-level
    alias named `Result` shadows `std::result::Result` for every item in the file, so a signature
    reading `Result<T>` tells you nothing about what it carries. Spell `io::Result<T>` where pinned.
  - **Capture an errno once, at the syscall, and never re-wrap it.** An `io::Error` is *either* `Os`
    (has an errno, no message) *or* `Custom` (has a message, `raw_os_error() == None`) — it cannot be
    both. So an OS error goes into the nearest variant as a raw `#[source] std::io::Error` and stays
    raw. Wrapping it into a `Custom` error to attach context destroys the errno, and the fanotify
    pre-content path answers permission events with that errno: a full disk re-wrapped as `Custom`
    is answered with a generic `EIO`, or — worse, if the event is allowed — with an unfilled sparse
    hole full of zeros. Scope, verified on Linux 7.0.11 by `misc/fanotify/precontent-cases.sh` C13:
    the errno is intact in the `FAN_DENY_ERRNO` response and reaches a process reading the blob file
    directly, but **EROFS flattens it to `EIO`** for readers coming through the mount, so today it is
    an observability property (logs, direct readers), not something containers branch on. Keep the
    discipline anyway — it is the only point at which the errno still exists to be preserved.
  - **Recover errnos with `nydus_utils::source_errno`, not `raw_os_error()`.** It walks the whole
    chain, including *through* a `Custom` `io::Error` (which `source()` alone skips — it returns the
    payload's source, not the payload). Boundaries convert with it: see
    `From<StorageError> for io::Error`, `RafsError::errno()` and `From<service::Error> for io::Error`.
  - **Protocol errnos are variants, not stringly errors.** `ENOENT` from a lookup is how the kernel
    is told to cache a negative dentry; `ENOTDIR`, `EBADF`, `EACCES`, `EOPNOTSUPP` are similar. They
    get dedicated variants and an explicit variant→errno table at the boundary (`RafsError::errno`),
    pinned by a test, so adding a variant without a row cannot silently start answering `EIO`.

  The old `einval!`/`eio!`/`eother!` macro family is **deleted** — it returned a bare errno and threw
  the message away in every non-`error-backtrace` build. `make .no-error-macros` fails the build if
  it comes back.
- **Async runtime**: split by crate, and none of it is tokio-driven. The **snapshotter** (`containerd-nydus`) runs on **compio** (io_uring, `#[compio::main]`); its gRPC/health server and sysctl HTTP API are cyper-axum (hyper-on-compio). The **`service/` crate** (in-process nydus-service: FUSE + fanotify I/O) has **zero tokio**: the fanotify loop is `mio`-poll + blocking libc reads, FUSE runs sync `svc_loop` std threads, and blob io_uring reads plus block-device (uffd/nbd) event loops run on **compio** (`async-broadcast` + `futures-util` standing in for tokio's `select!`/broadcast) — see gotcha #1. `nydus-storage`'s default build is also tokio-free; `tokio` is `optional = true`, gated behind the `backend-dragonfly-proxy` feature (non-default). **`nydusctl`** runs on `#[compio::main]` and speaks HTTP/1 to the daemon's unix socket with `compio::net::UnixStream` + `cyper_core::HyperStream` + `hyper::client::conn::http1` — copy that pattern (also used by `storage/src/backend/http_proxy.rs`) for any new unix-socket HTTP client. Do **not** reach for `hyper-util`'s legacy `Client` or `hyperlocal`: both are tokio-bound, and pulling them in reintroduces a tokio runtime by the back door (this is exactly how `nydusctl` silently acquired `#[tokio::main]` and broke musl-static, where building the bins alone removed the feature unification that had been hiding it). **The snapshotter reaches containerd without tokio**: `snapshotter/src/containerd_grpc.rs` provides `ContainerdChannel`, a tower service that speaks HTTP/2 over containerd's Unix socket with hyper's client connection on compio (`cyper_core::{HyperStream, CompioExecutor, CompioTimer}`), and tonic's generated clients run on it (`ContentClient::new(channel)`). Use that channel for any new containerd gRPC service. It caches one connection per thread, sets the `containerd-namespace` header, replaces a closed connection on the next call without retrying the failed one, and wraps its future in `SendWrapper` because containerd-snapshots' handlers need `Send` futures. Never block startup on containerd (it starts after the snapshotter and waits for its READY). Keep a containerd call's `tonic::Status` in the error chain (`content_store::rpc_error`), never stringify it: `containerd_grpc::containerd_fault` relies on the chain to tell an outage (retried without a failure strike) from a misconfigured socket and from a status containerd returned (both strike). Sidecar uploads go through `ContentStoreClient::begin_upload`, whose `Upload` writes every blob under one lease and deletes it once the Image record roots them. The tokio crate in `cargo tree` is only a type-compat dependency of `h2`/`hyper`/`tonic`/`cyper-axum`, and tonic's `transport` feature is not built. Keep `tonic-prost-build` without its default `transport` feature: build dependencies share features across the graph, so enabling it anywhere makes every generated client (containerd-snapshots' included) name `tonic::transport::Channel`. Do not start a tokio runtime anywhere in the snapshotter or nydusd.
- **Logging**: Use `tracing` macros (`info!`, `warn!`, `error!`, `debug!`, `trace!`). Never use `println!` in library code.
- **Naming**: Follow standard Rust conventions (snake_case, PascalCase).
- **Configuration**: All config types use `serde` with `Deserialize`/`Serialize`. The unified TOML config is in `snapshotter/src/config/`.
- **Testing**: Unit tests in `#[cfg(test)]` modules within source files. Integration tests in `tests/` directories.
- **Formatting**: Always run `cargo fmt` before committing. Follow `clippy` suggestions.

## Key Gotchas

1. **No tokio in `service/` or the default `storage/` build**: the FUSE/fanotify event loop is `mio`-poll + blocking libc reads on its own OS thread (`service/src/fanotify.rs`), FUSE uses sync `svc_loop` std threads (`service/src/fusedev.rs`), and block-device/blob io_uring I/O runs on **compio** (`service/src/blob_cache.rs`, `block_device.rs`) — never tokio. `service/Cargo.toml` has no tokio dependency at all; `storage/`'s tokio is `optional = true` behind the non-default `backend-dragonfly-proxy` feature. Never introduce a tokio runtime into any nydusd session thread.
2. **fscache is removed**: Do not add any fscache-related code. The `FsDriverFscache` type, `--fscache` flags, and `FscacheConfig` are gone. Use `FanotifyConfig` for the fanotify path.
3. **Fanotify requires Linux ≥ 6.14**: The `FAN_CLASS_PRE_CONTENT` / `FAN_PRE_ACCESS` API is only available in kernel 6.14+. The probe module (`snapshotter/src/probe/`) falls back to the next driver automatically, also when no systemd fd store is present (gotcha 5).
4. **Fanotify ABI constants are hand-written** (`service/src/fanotify_sys.rs`, because `nix` doesn't expose the pre-content API) — they MUST match the kernel UAPI exactly, or the path fails silently/at mount: `FAN_PRE_ACCESS = 0x0010_0000`, `FAN_EVENT_INFO_TYPE_RANGE = 6`, `FAN_DENY_ERRNO(e) = FAN_DENY | ((e & 0xFF) << 24)`. Verify any change against `/usr/include/linux/fanotify.h` on a 6.14+ host.
5. **The fanotify on-demand path has strict runtime invariants** (all verified in `misc/fanotify/`; reproducing them is non-negotiable):
   - **`cache_type: "fanotify"` uses the file cache.** `storage/src/factory.rs` maps it to `FileCacheMgr` (not `DummyCacheMgr`), and `api/src/config.rs` mirrors the fanotify `work_dir` into `file_cache` so `get_filecache_config()` works. Each blob's `<work_dir>/<blob_id>.blob.data` cache file **is** the EROFS device the kernel reads.
   - **Device file ≡ cache file (same inode).** `FanotifyHandler::new()` self-stages the EROFS device files as hardlinks to each data blob's `.blob.data` (resolved via `/proc/self/fd`, sorted by blob index for multi-device order). Callers supply only a bootstrap + blob-cache config.
   - **EROFS mount form**: the bootstrap is the mount **source**; data blobs are `device=<path>` options in device-table order. `source=NULL` ("none") fails `EINVAL`. The mount goes through the new mount API — one `fsconfig(2)` per option, then `fsmount(2)` with `MOUNT_ATTR_RDONLY | NODEV | NOSUID` (the image is untrusted) and `move_mount(2)`. Never go back to `mount(2)`: it silently truncates its option string at one page, which a deep cache dir × ~45 blobs exceeds. `fsconfig` bounds each value at 255 bytes, so an over-long device path is rejected up front.
   - **Every permission event must be answered.** An unanswered event fd leaves its reader in `D` state until the group closes. A panic while serving an event is contained per event (`nydus_utils::panic_policy::contain`) and denied, with `EventFdGuard::drop` as the backstop; a structurally corrupt event buffer denies everything still parsable before failing; shutdown drains and denies the queue *before* the unmount, and the unmount must complete before the group fd drops (`fanotify_release()` fail-opens whatever is queued). A `FAN_Q_OVERFLOW` record is **fatal** — the kernel already fail-opened the events it dropped, so continuing means knowingly serving zeros.
   - **A failed handler stops serving, never answering.** A fatal error, a contained panic or a poisoned worker lock marks the whole `FanotifyHandler` failed: every worker then denies every event with `EIO` until `stop()`, the `ServiceController` reports `UNKNOWN` from `get_state()` (transitions use `machine_state()`), and the reconciler's `recover()` (or the next `Prepare` of the image) replaces the daemon over the live mount. Release builds unwind, but every binary installs `panic_policy::abort_on_uncontained_panic`, so a panic anywhere outside `contain` still aborts the process — do not add a `contain` boundary unless the state it covers is treated as failed afterwards.
   - **A group never closes under its live mount; healing takes it over.** Closing the group allows whatever is queued (zeros), and a fresh group leaves the mount unmarked until armed. So a failed fanotify daemon is replaced *on its own group*, in process (`DaemonSupervisor::heal_fanotify_in_place`): `save()` captures a dup of the group plus the state blob, `ServiceController::suspend_fanotify_handlers` takes the old handlers out of their daemon and stops their workers WITHOUT draining (each event a worker read is answered within its batch, so nothing is answered twice or never; reads raised meanwhile wait in the queue; stopping the old daemon then finds nothing to drain), `BLOB_FACTORY.forget(id)` makes the successor build new cache managers (a panic may have left the old ones half-updated), and `adopt_fanotify_group` starts the new daemon on the group — the same path the restart takeover uses. The systemd fd store keeps the same group, so it stays current. If the takeover fails, the half-started daemon is stopped without answering anything and the old handlers resume (still failed, so denying with `EIO`); the old daemon stays for the next attempt, and no group or mount is dropped.
   - **Borrowed chunks are verified against the borrower's own digest, never trusted.** With `[snapshotter.cache] borrow`, `FileCacheEntry::borrow_chunk` reads a missed chunk from another image's cache file of the same blob (`storage/src/cache/borrow.rs`) into memory, checks it with the borrower's digest, and only then persists it through `persist_chunk_data`; it never writes a lender, never uses a lender's metadata and never uses `copy_file_range`/reflink. Nothing is borrowed before the entry's own backend served chunk data (`backend_served`), and only from cache dirs whose `borrow-identity` file (written once by the snapshotter: registry scheme + host + repository, or the content-store root) equals the borrower's own; never add a lender source that skips that check. Lender descriptors come from `nydus_utils::fanotify::open_without_events` (a lender may be another image's marked EROFS device), are shared process-wide and must be released with `nydus_storage::cache::release_lenders_under` before any stage or cache file is deleted. Details: "Borrowing" in [docs/nydus-fanotify.md](docs/nydus-fanotify.md).
   - **Fanotify is selected only with a systemd fd store.** Without one, nothing holds the group when the process dies, and the kernel then allows every queued and future read: zeros for unfetched data, where FUSE would fail with `ENOTCONN`. `probe::require_fd_store_for_fanotify` marks fanotify unavailable unless `fdstore::detect` finds a store (`$FDSTORE` > 0, or `$NOTIFY_SOCKET` plus `systemctl show -p FileDescriptorStoreMax` on the unit from `/proc/self/cgroup`), so the Helm chart's default `deploymentMode: pod` or a hand-started snapshotter serves with the next driver (`deploymentMode: hostSystemd` installs a host unit with an fd store; `misc/helm/host-systemd-test.sh` checks its installer against a real systemd). No config switch overrides it. Live fanotify mounts found at such a start are still re-armed on fanotify (`serving_driver` keeps a live fanotify mount whatever the node selects), with a warning: detaching them breaks their containers. Tests that build fanotify daemons construct `DaemonSupervisor` directly and bypass the probe; `misc/fanotify/takeover-test.sh` checks the probe's choice with and without `FDSTORE`.
   - **A dead reader's events are swept, not adopted.** An event a process read and never answered stays on the group until it closes (the fd store keeps it open), its reader blocked. At startup, before any worker reads, the successor denies them with `EIO` (`deny_stranded_events`: the kernel matches responses by fd number only, so each number below the predecessor's recorded soft `RLIMIT_NOFILE`, `<root>/fanotify-nofile`, is answered until `ENOENT`) on every parked group not listed in the `fanotify-events-answered` token. `preserve_for_failover` parks that memfd in the fd store after it has refused new starts (`shutting_down`, which `shutdown_all` sets too; checked under the start lock or the `instances` write lock), waited out those under way and joined the listed daemons' workers; the successor evicts it before serving and trusts it only if its nonce matches the predecessor's `fanotify-nofile` record and the eviction reached an fd store. Any new path that starts workers or parks a group must call `refuse_when_shutting_down` under one of those locks *before its first destructive step* and then not refuse again: a refusal after an old daemon stopped leaves the image without one. Never sweep a group a live process reads.
   - **Cache fds are always reopened without events.** `assemble` replaces each blob's cache descriptors with `open_without_events` ones (`FMODE_NONOTIFY`, through a private `FAN_OPEN_PERM` group) on every construction, fresh or taken over, so a fill write never raises a pre-content event of its own whatever marks exist. `open_without_events` gives up with the opener's errno, or `ETIMEDOUT`, rather than blocking.
   - **A cache is trusted across a reboot only if it was sealed.** Every opener's chunk map records the boot (`unsealed_boot`), flushed, before any ready bit set since its last seal; `FanotifyHandler::seal` flushes the data file and clears it — between stopping the workers and the drain (`stop_and_seal`) in `singleton.rs`, so events raised during the flush are denied, and through `ServiceController::seal_fanotify_handlers` for every instance whose group the snapshotter parks at shutdown. A fanotify open of a map another boot left unsealed, or one an older release created (no `tracked` word), forgets its ready chunks, and fills recheck the cached bytes against their digests before fetching. The seal lock is per process: two processes filling one cache concurrently are unsupported. Never seal from `Drop`, a failed handler, or a handler suspended for a heal or takeover. Every path that sets a ready bit must go through `PersistMap::set_chunk_ready`, which takes the per-file seal lock. Details: "Seal and crash recovery" in [docs/nydus-fanotify.md](docs/nydus-fanotify.md).
   - **Pulled nydus images use fanotify only when the kernel reads them as FUSE does.** On a fanotify node `start_instance` serves a registry/object-store image through `start_fanotify_instance` with its pull backend unless `kernel_mount_unfit` finds RAFS v5, a block size above the page size, or a layout `RafsSuper::check_v6_block_addrs` rejects (a read error fails the start instead), or the `daemons` dir cannot take pre-content marks; then it takes FUSE. A live fanotify mount at the mountpoint stays on fanotify whatever is requested (`serving_driver`), and FUSE never mounts over a kernel mount. The `nydus-fs-driver` label is persisted in the daemon record (`driver_override`) for restarts. Saved fanotify states carry no credentials, so takeover and heal rebuild the blob list through `fanotify_backend_for`; a fanotify mount is recognised by its staged-bootstrap source (`is_fanotify_mount`), never by its backend.
   - **Ordering**: worker threads must be draining BEFORE marks are armed (`arm()`) and BEFORE `mount()`, or the daemon deadlocks in `D` state. Mark data blobs with `FAN_PRE_ACCESS` only (never `FAN_OPEN_PERM`).
   - **Backing fs**: `work_dir` must be on a fs that supports pre-content marks — ext4 works, **tmpfs returns `ENOTSUP`**. The EROFS block size may be smaller than or equal to the host page size, never larger: 4096 is the portable default and mounts on 4K/16K/64K-page kernels; `--block-size 16384`/`65536` builds a page-sized image for those hosts. **Every file-backed EROFS image nydus mounts must be a host-page multiple**: Linux 7.3.0–7.3.4 fail file-backed EROFS metadata reads with `EIO` in a page that runs past EOF (introduced by `e587a984d332`; fixed by `52dceb88082b` in 7.4-rc1 and backported to 7.3.5 as `b4fa91e396c6`; 6.18.y never had it). This hits 4K-block images on 16K/64K pages and 512-byte tarfs images on any page. `nydus_service::erofs_folio::pad_to_page_size` adds a sparse hole: `stage_bootstrap` and `mount_blockdev_erofs` (`snapshotter/src/daemon/mod.rs`) call it, `restore_from_store` pads the sources of live EROFS mounts under `daemons/` in place before adopting them (`pad_live_erofs_sources`: the kernel retries the failed read, so no remount), `BlockDevice::export` pads `--block` output to 64 KiB, and `mount_erofs` (`service/src/fanotify.rs`) mounts a standalone caller's unaligned bootstrap through an anonymous padded copy (`page_aligned_source`: `O_TMPFILE` via `/proc/self/fd`; the caller's file is never modified, nothing is left behind). The startup self-test (`erofs_folio::detect_once`, from `probe_and_promote_driver`) only reports (`WARN` + `nydus_snapshotter_erofs_partial_folio_bug`); padding is applied on every kernel, and any new file-backed EROFS mount source must be padded too. Data reads and `device=` blobs are unaffected. Nodes on the 7.3.y line may run 7.3.0–7.3.4, so a 7.4 floor is not the retirement trigger: the padding can go only when no supported kernel lacks the fix (no 7.3.0–7.3.4), and the `erofs_folio: affected` CI legs (7.3.1) stay until then. Details: [docs/nydus-fanotify.md](docs/nydus-fanotify.md). Chunk starts are padded to the block size and each device covers its blob rounded up to whole blocks — the kernel follows only `blkaddr * block_size`, while FUSE reads chunk-table offsets and cannot catch a layout error. `nydus-image check` compares each chunk's `blkaddr * block_size` with its uncompressed offset and its device slot's block range; `misc/fanotify/runtime-test.sh`, `export-block-test.sh`, `zran-multilayer-test.sh` and `ref-layer-formats-test.sh` run that check; all but the last (which builds through `local_accel::convert` at the default block size) take `BLOCK_SIZE=` to verify the layout in the kernel as well.
6. **In-process daemon**: The snapshotter links `nydus-service` as a library. Never spawn `nydusd` as a child process. Use `FsService`, `FanotifyHandler`, `FuseServer`, `BlockDevice` directly.
7. **fjall snapshot store**: The snapshot metadata store is an embedded **fjall** LSM key/value store (`snapshotter/src/store/mod.rs`, on-disk dir `metadata.fjall`), NOT SQLite. It uses `manual_journal_persist(true)` with a `PersistMode::SyncAll` after every mutation (except `record_usage`: a lost cached usage value only costs one more directory walk) and `max_journaling_size` pinned to fjall's 64 MiB minimum. Do not reintroduce SQLite/sqlx or a relational schema **for the snapshot metadata store**. (This rule is scoped to the snapshotter store only. `rusqlite` still exists elsewhere in the workspace — the chunk-dedup CAS at `src/bin/nydus-image/deduplicate.rs` and `storage/src/cache/dedup/db.rs` behind the default `dedup` feature — which is a longstanding upstream nydus feature, unrelated to this store.) A legacy Go-snapshotter bbolt `metadata.db` is **auto-migrated at startup**: `open_store_for_config` (`snapshotter/src/grpc/mod.rs`) calls `migrate::auto_migrate_at_startup` (`snapshotter/src/migrate.rs`) whenever a `metadata.db` sits next to a *fresh/empty* fjall store — idempotent, never deletes the bbolt source, degrades to a warning on failure instead of blocking startup. This is a default feature (`migrate`) on every architecture now that `third_party/bbolt-rs` pins `aligners = { default-features = false }` unconditionally (no SIMD dependency, so ppc64le/riscv64 build cleanly too). `nydus-migrate` (the standalone binary) remains for the destructive/manual subcommands (`reconcile-snapshots`, `repair-labels`) that must never run automatically.
8. **Config format**: The unified TOML config replaces both the old snapshotter TOML and the nydusd JSON. Do not create separate config files.
9. **Plain-overlay lowerdirs are `l/<hash>` short symlinks** (Docker overlay2's trick): the 65-char
   snapshot dir names cost ~69 bytes/layer in the `lowerdir=` option even after containerd's
   common-prefix compaction, so full paths overflow the kernel's one-page mount-option limit at
   ~52 layers. `lower_dirs` (`snapshotter/src/overlay/mod.rs`) returns `<root>/l/<16-hex-fnv(key)>`
   symlinks (created lazily by `ensure_short_link` in `overlay/paths.rs`, removed with the
   snapshot), raising the ceiling to ~200 layers. Never put the long `snapshots/<name>/fs` paths
   back into overlay mount specs; consumers that need real paths must `canonicalize()` (the access
   tracer already does).
10. **Nydus blob layers bypass stream processors**: `application/vnd.oci.image.layer.nydus.blob.v1` layers are NOT routed through a containerd stream processor. On `Prepare`, the snapshotter classifies the layer via `containerd.io/snapshot/nydus-blob`, commits the target snapshot directly, and returns gRPC `AlreadyExists` so containerd's image-unpacker skips extraction. Rules: when containerd's `containerd.io/snapshot/diff-id` label is present (containerd ≥ 2.3; client-side unpackers and older containerd send none) it must derive the target chain ID with the parent, else the skip is refused; the label comes from the image's own config, so trust never rests on it; on a chain holding a data layer `OverlayEngine::validate_parent` lets an unpack add only nydus data/bootstrap layers, and anything else needs a meta layer holding a real `image/image.boot` above every data layer; a meta layer counts only if it holds a bootstrap. A serving daemon's image ref comes only from the meta layer's sole claimant in its key's namespace (`resolve_nydus_mount` refreshes the listing first; `OverlayEngine::serving_image_ref`): the stored ref while it names the claimant's repository (one bootstrap, one daemon), else the claimant's; never a call label; none is `ChainError::NoImageRef` (gRPC `FailedPrecondition`), never an overlay. Its blobs are digest-checked, so targets that could not be walked do not block it. An unpack `Prepare` always returns the plain overlay (never a daemon, never enqueue/trace). Refusals are a node-local pull denial until the claiming image is removed (`snapshotter_unapplied_chain_refused_total`). Never let a non-nydus snapshot stack on an unapplied data layer. See [snapshotter/src/source/labels.rs](snapshotter/src/source/labels.rs) and `OverlayEngine::prepare`.
11. **Layer merge emulates containerd's overlay apply path**: a directory synthesized for a missing tar
    parent is marked `IMPLICIT_DIR` (v5 inode flag; v6 nid table referenced from the extended
    superblock) and the merge keeps a lower directory's metadata under it, while an explicit directory
    entry replaces it. Per-layer `create` and `merge` must be the same `nydus-image` build. Rules and
    accepted deviations: "Layer apply model" in [docs/nydus-image.md](docs/nydus-image.md).
12. **A referrer bootstrap is untrusted input**: anyone with push access to a repository can attach
    a referrer, and its bootstrap defines the whole file tree (setuid bits included), even over
    verified data blobs. `referrer_detect` is off by default, and when on, a referrer is served only
    if its `subject` is the prepared image, a `[[snapshotter.referrer_trust.rules]]` key verifies its
    cosign key-based signature, and every blob in the bootstrap's blob table is listed in the signed
    manifest (`snapshotter/src/source/trust.rs`). Never add a serving path that skips these checks.
    A dual image's own-index nydus entry (`dual_index_detect`, default on) is covered by the image
    digest and needs no signature. Digests become paths only as `sha256:<64 lowercase hex>`.
13. **Page cache sharing trusts only node-computed fingerprints**: EROFS `inode_share` shares pages
    between files with equal fingerprints and never compares data, so every fanotify image is
    mounted through its node view (`nydus-image node-view`, `stage_mount_source` in
    `snapshotter/src/daemon/mod.rs`) whenever sharing is enabled, whose fingerprints the node
    computes from the view's chunk table; fingerprints an image ships are never read, and the
    subprocess's output is re-checked in process (`kernel_layout::check_node_view`). Only a staged view gets the
    `nydus-node-local` domain, and the handler joins it only when every cache serves verified data
    alone (`FanotifyHandler::mount`). Never pass a domain for a bootstrap the node did not build as
    a view. Trust model: "Page cache sharing" in [docs/nydus-fanotify.md](docs/nydus-fanotify.md).
14. **Fanotify/fill-path changes must pass on a large-page kernel**: with pages larger than the
    EROFS block, one pre-content event spans several chunks, including ones the image no longer
    references, which 4K-page hosts never show. The gate is the `erofs-folio-arm64` job in
    `.github/workflows/fanotify-vm.yml` (64K pages under QEMU, `misc/erofs-folio/qemu-test.sh`
    with `FANOTIFY_TESTS`); canary releases on a 16K-page host as well as a 4K one.
15. **A chain ID does not name an image**: CRI sends a container-rootfs `Prepare` no image label,
    so the snapshotter names the image from which containerd image records of the parent key's
    namespace claim the parent chain (`ContainerdLookup`, one instance shared by every consumer,
    one memo per namespace). A claimant is a **repository's tag-named targets** (its several
    targets count as one publisher, newest record first), or a single target only digest records
    name. Image-specific content (an auto-accel sidecar, a dual image's nydus entry, a referrer)
    is served only for a sole claimant (`sole_chain_claimant`); several claimants, or an
    image-ID-only record next to a named one, get the plain overlay
    (`snapshotter_ambiguous_chain_total`). Image JSON is parsed as containerd's Go decoder parses
    it (`go_json`: last duplicate key wins); JSON it rejects claims nothing. A target that cannot
    be read makes a claim it could change an error, never a smaller claimant set. Dual-index and
    referrer detection use `repo@<record target>` and read the index from the local content store,
    never a tag from the registry. Auto-accel serves only the configured namespace, and converts
    an image only if every layer decompresses to its config's diff ID (`nydus-image create
    --diff-id`, checked in the stream the build reads; `DiffIdMismatch`,
    `snapshotter_auto_zran_jobs_total{event="diff_id_mismatch"}`); `AUTO_ACCEL_MANIFEST_VERSION` 4
    marks sidecars built that way, so never lower it or serve an older one. `Mounts` reuses the
    decision `Prepare` stamped (`nydus-daemon-checked`); an unchecked stamp from an older release
    is re-checked against the claimants. Every lookup lists the image records again, so never
    answer a serving decision from a claim memo that may predate a pull.

## Node-local acceleration (transparent, no tag change)

The intended way to accelerate a **standard OCI image** is node-local and registry-free: no second
tag, no pushed artifact, `original:tag` is served faster than the original. Mechanism:

1. `original:tag` is pulled normally (P2P via spegel); its layers land in containerd's content
   store keyed by digest. **An OCI layer digest is exactly the nydus data-blob id and the
   content-store key**, so a `localfs` backend over the content store serves layers with zero
   re-download. containerd skips fetching a layer whose snapshot already exists, so a blob
   garbage-collected while its snapshot lived on stays missing; before converting, the worker
   has containerd fetch such blobs through its Transfer service (`containerd_transfer.rs`,
   credentials answered from the runtime auth store, routed via `containerd.hosts_dir`).
2. `snapshotter/src/local_accel.rs::convert()` builds a RAFS v6 + zran artifact **locally**:
   `nydus-image create --type targz-ref --fs-version 6` per layer, then `nydus-image merge
   --original-blob-ids <digests>`. The only new blobs are the merged bootstrap and tiny per-layer
   index blobs. `targz-ref` sniffs each layer: gzip gets zran contexts, uncompressed tar is
   referenced directly, and zstd gets zran-layout contexts with empty dictionaries that start at
   zstd frame boundaries (the blob records `compressor = zstd`). zstd cannot resume inside a frame,
   so a context larger than `RAFS_MAX_CHUNK_SIZE` (single-frame layers) is served by a per-blob
   forward decoding cursor (`ZstdStreamCursor`) instead of being read into memory; a read behind
   the cursor restarts at the frame start.
   Each `create` gets the layer's config diff ID (`--diff-id`) and fails unless the stream it
   indexes decompresses to exactly that tar, so the artifact holds the chain's content.
3. The artifact is served on demand through the fanotify path (compressed ranges decoded lazily into
   the cache), so the container starts before the image is fully materialised.

Status: **fully wired end-to-end.** The conversion + serving pipeline is verified (single +
multi-layer) via `misc/fanotify/`, and the snapshotter `Prepare` lifecycle integration exists: the
prepare path (`snapshotter/src/grpc/mod.rs`) resolves an existing accel sidecar
(`resolve_auto_accel_mount`), enqueues stage-1 base conversion for new images
(`AutoZranManager::try_enqueue_base`), and attaches the access tracer whose settle ends stage 2
(the base sidecar is final: `nydus-image optimize` refuses zran/tar-ref blobs) — worker logic in `snapshotter/src/auto_zran.rs`, artifact
build in `local_accel.rs`, serving via `DaemonSupervisor::ensure_instance`. Still unverified in
automation: a live containerd-GC race against a slow peer fetch mid-promotion, a multi-node
spegel sidecar-fetch soak. CI covers the fusedev, blockdev and tarfs loops via
`misc/snapshotter-e2e.sh`, and runs the fanotify path (`misc/fanotify/run-all.sh`) inside virtme-ng
VMs booting two pinned mainline kernels, the 6.18.y floor and the newest 7.3.y, independent of the
runner's own kernel: `.github/workflows/fanotify-vm.yml`.

Do NOT reintroduce the tag-suffix / referrer-push approach for transparent accel — it was
explicitly rejected because it changes the tag and the snapshotter never consults referrers. Use
`SchedClass` (`local_accel.rs`) for any OS-portable low-priority background work instead of
hard-coding `ionice` (Linux-only; macOS uses `taskpolicy`).

## PR Checklist

- [ ] `cargo fmt --check` passes
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes
- [ ] `cargo test --workspace` passes
- [ ] New config fields have `#[serde(default)]` where appropriate
- [ ] No fscache references added
- [ ] If the fanotify path changed: ABI constants still match the kernel UAPI, and `misc/fanotify/*.sh` still pass on a 6.14+ host
- [ ] Error types use `thiserror` for library code, `anyhow` for application code, and
      `make .no-error-macros` passes (the deleted `einval!` family has not come back)
- [ ] Any new OS error is captured raw at the syscall site and never re-wrapped, so
      `nydus_utils::source_errno` can still recover its errno at the fanotify/FUSE boundary
- [ ] `tracing` used instead of `log` in new code
- [ ] Documentation updated if public API changed
- [ ] A new containerd call (`ContentStoreClient` method or another gRPC service) has a test in
      `snapshotter/tests/containerd_client.rs` against a real containerd, and the fake in
      `snapshotter/src/test_containerd.rs` refuses what containerd refuses

## Architecture Decisions

See [ARCHITECTURE.md](./ARCHITECTURE.md) for the full design document.

## Related Projects

- **nydus-snapshotter (Go)**: The legacy Go snapshotter at `containerd/nydus-snapshotter`. Now in LTS mode; only critical bug fixes. All new development happens in `snapshotter/` here.
- **containerd/rust-extensions**: Provides the `containerd-snapshots` crate used for the gRPC proxy-plugin server.
- **nydusify**: registry-side OCI→Nydus conversion (push flow). The Rust `nydusify/` crate is **in scope for v1.0 and is the converter tool going forward**, replacing the Go nydusify. Every subcommand is implemented and real (not stubs): `convert` (both `--oci-ref`/zran and standard modes, `--with-referrer` artifact push, and `--source-archive`/`--target-archive` OCI-layout tar I/O), `check`, `copy` (registry-to-registry, or to/from a `file://` OCI-layout tarball), `mount`, `commit`, and `chunkdict generate` — driven by the new `registry-client/` crate (OCI pull+push, bearer auth) plus `nydus-image`/`nydusd` subprocesses. `commit` snapshots a running container's overlay `upperdir` into a new RAFS layer stacked on its base image; it inspects the container through containerd's `ctr` CLI (deliberately, so nydusify carries no containerd gRPC client; the compio `ContainerdChannel` lives in the snapshotter crate) and translates overlayfs whiteouts to OCI ones in `nydusify/src/engine/overlay_diff.rs`. `--with-path` additionally commits bind-mounted volumes, which never reach the upperdir, by tarring them from the host side through `/proc/<pid>/root` with symlink-safe `openat2` resolution (`nydusify/src/engine/volume_tar.rs`; never run the container's own binaries as host root). Archive I/O is verified end-to-end against a live registry; `commit` is covered by `smoke/tests/commit_test.go` (needs containerd + the nydus snapshotter, so CI is its only test). Separate from the node-local accel path, which uses `snapshotter/src/local_accel.rs` (no push) — nydusify is the registry-publish flow, not the transparent accel flow. See [docs/nydusify-rust.md](./docs/nydusify-rust.md) for usage.