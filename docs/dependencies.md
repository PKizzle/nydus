# Dependency maintenance: vendored patches and git pins

This document tracks the workspace's non-crates.io dependencies: local patches to
third-party crates (`third_party/`, wired via `[patch]` in the root `Cargo.toml`)
and dependencies pinned to a specific git revision instead of a crates.io version
requirement. Both categories carry maintenance debt — a patch needs an upstream
PR filed and merged before it can be dropped; a git pin needs a tagged release to
move to before it can become a normal version requirement.

This is a living checklist. Update it whenever a patch's upstream PR is filed
(record the URL), merged, or released, or when a git-pinned dependency's upstream
cuts a release that lets us switch to a version requirement.

## Vendored/patched crates (`[patch]` in root `Cargo.toml`)

### compio-executor (patches 0.1.3)

- **Upstream**: https://github.com/compio-rs/compio
- **Local copy**: `third_party/compio-executor/`
- **Patch target**: `[patch.crates-io]` in `Cargo.toml` (root)
- **Bug fixed**: `Executor::tick()` iterates the hot-task linked list *live*
  while a polled task's wakers mutate that same list (move/remove tasks),
  invalidating the iteration cursor and causing a "prev exists" panic. This
  triggers in practice when a cyper HTTP connection task tears down and wakes
  its request task. The vendored copy snapshots the hot task ids before
  running them and tolerates a stale key in `tick()`'s `take` and in
  `TaskQueue::unlink` (see the "NYDUS LOCAL PATCH" comments in
  `third_party/compio-executor/src/lib.rs` and `src/queue.rs`).
- **History**: originally patched 0.1.0. Upstream 0.1.1–0.1.3 independently
  hardened the *neighbour relinks* in `unlink`/`link_tail` (half the fix) but
  kept the live hot-list iteration and the stale-key `expect`s, so the patch
  is still required; it was rebased onto the 0.1.3 sources 2026-07. **The
  vendored `version` must track whatever compio-runtime resolves to** — when a
  `cargo update` moves compio-executor past the vendored version, cargo
  silently demotes the patch to `[[patch.unused]]` (warning only) and ships
  the unfixed registry crate. That happened with the 0.1.0→0.1.3 lock bump
  (caught 2026-07-15); after any compio update, verify
  `cargo tree -i compio-executor` shows the `third_party/` path crate and
  `Cargo.lock` has no `[[patch.unused]]` entry for it.
- **Upstream PR/issue status**: **NOT YET FILED.**
- **Drop trigger**: upstream fixes the tick() cursor invalidation and releases
  compio-executor > 0.1.3 with the fix; bump the workspace's `compio` version
  requirement past it and delete `third_party/compio-executor/` + the
  `[patch.crates-io]` entry.

### compio-runtime (patches 0.12.3)

- **Upstream**: https://github.com/compio-rs/compio
- **Local copy**: `third_party/compio-runtime/`
- **Patch target**: `[patch.crates-io]` in `Cargo.toml` (root)
- **Bug fixed**: `Runtime` is `Clone`, and `Runtime::drop` clears the executor's tasks only
  when it holds the last `Rc<Executor>`. A pending task that owns a clone (hickory's resolver,
  through cyper-hickory's `CompioRuntimeProvider`) keeps the executor, the io_uring driver and
  itself alive as a reference cycle, so every `blocking` pool thread that exits with such a task
  leaks its runtime from `storage/src/compio_rt.rs`. The vendored copy marks the runtime the
  builder returned as the owner and clears the tasks when the owner drops, as tokio does; clones
  keep the upstream behaviour (see the "NYDUS LOCAL PATCH" comments in
  `third_party/compio-runtime/src/lib.rs`). Pinned by
  `compio_rt::tests::thread_exit_drops_tasks_holding_the_runtime`.
- **Version trap**: as for compio-executor, the vendored `version` must track what `compio`
  resolves (currently 0.12.3); verify `cargo tree -i compio-runtime` shows the `third_party/`
  path crate after any compio update.
- **Upstream PR/issue status**: **NOT YET FILED.**
- **Drop trigger**: upstream clears tasks when the built runtime drops (or stops holding clones
  in spawned tasks) and releases it; bump `compio` past it and delete
  `third_party/compio-runtime/` + the `[patch.crates-io]` entry.

### bbolt-rs (patches 1.3.10)

- **Upstream**: https://github.com/ambaxter/bbolt-rs
- **Local copy**: `third_party/bbolt-rs/`
- **Patch target**: `[patch.crates-io]` in `Cargo.toml` (root)
- **Bug fixed**: upstream `Bolt::new_db` hard-errors when
  `meta.free_list() == PGID_NO_FREE_LIST`, so it cannot open any bolt file
  produced by Go's bbolt with `NoFreelistSync` set — which is the default mode
  for containerd's `meta.db`. The patch rebuilds the in-memory freelist by
  scanning the page tree at open time (matching Go bbolt's `db.freepages()`
  recovery path), skips the freelist-page commit and stamps
  `PGID_NO_FREE_LIST` in meta when a new `no_freelist_sync()` builder option is
  set, and exposes that setter on `BoltOptionsBuilder` (previously
  `setter(skip)`). `nydus-migrate reconcile-snapshots` depends on this to read
  containerd's `meta.db` in-process instead of shelling out to a Go helper.
- **Upstream PR/issue status**: **NOT YET FILED.**
- **Drop trigger**: upstream merges `NoFreelistSync` support and releases
  bbolt-rs > 1.3.10 with it; bump the `bbolt-rs` version requirement in
  `snapshotter/Cargo.toml` past it and delete `third_party/bbolt-rs/` + the
  `[patch.crates-io]` entry.

### cyper-core (patches the 0.9.0 crates.io release)

- **Upstream**: https://github.com/compio-rs/cyper
- **Local copy**: `third_party/cyper-core/`
- **Patch target**: `[patch.crates-io]` in `Cargo.toml` (root). Retargeted
  2026-07-23 when the whole cyper stack moved from the `d1c8aff` git pin to
  the crates.io 0.9.0 releases; the vendored `version` must track whatever
  cyper 0.9.x resolves (same [[patch.unused]] trap as compio-executor).
- **Bug fixed**: a large-body read throughput regression in cyper-core's
  compio<->hyper stream adapter. compio drains the socket in 8 KiB chunks
  while hyper grows its read cursor toward ~400 KiB for large bodies; the
  upstream adapter zero-filled the *entire* cursor before every short read, so
  the memset scaled with the cursor size, not the bytes actually read — a
  body-size-scaled overhead that plateaued large-body throughput ~35-40% below
  reqwest. The vendored copy reads in 256 KiB chunks and bounds the zero-fill
  window to match (`third_party/cyper-core/src/stream.rs`).
- **Upstream PR/issue status**: **NOT YET FILED.**
- **Drop trigger**: upstream fixes the zero-fill window and cyper-core
  publishes a release at/after the fix commit; bump the `cyper-core`
  requirement to it and delete `third_party/cyper-core/` + its
  `[patch.crates-io]` entry.

### fuse-backend-rs (patches 0.14.0)

- **Upstream**: https://github.com/cloud-hypervisor/fuse-backend-rs
- **Local copy**: `third_party/fuse-backend-rs/`
- **Patch target**: `[patch.crates-io]` in `Cargo.toml` (root). The vendored
  `version` must track the workspace requirement (same [[patch.unused]] trap
  as compio-executor); `cargo tree -i fuse-backend-rs` must show the
  `third_party/` path crate.
- **Bug fixed**: `Vfs::lookup` answers "." and ".." with node ids the kernel
  does not have. At the root of a file system mounted at "/" it returns the
  backend's hashed node id instead of `ROOT_ID`, and ".." in the root of a file
  system mounted below "/" is passed to the backend, which cannot know the
  mountpoint's parent. With FUSE `EXPORT_SUPPORT`, the kernel resolves a file
  handle whose dentry was evicted by looking up "." on its node id and
  reconnects a directory by looking up ".." up to the root, so every directory
  handle fails with `ESTALE`. The vendored copy ports the fix and its tests
  (`convert_lookup_entry`, `lookup_mount_root_parent`, `dot_lookup_cases`;
  see the "NYDUS LOCAL PATCH" comments in `third_party/fuse-backend-rs/src/api/vfs/`).
  Upstream master tags node ids with a per-index generation; 0.14.0 has none,
  so the port answers generation 0 throughout.
- **Also carried** (released upstream after 0.14.0, each its own "NYDUS LOCAL
  PATCH" region):
  - `Opcode::from` matches each value instead of transmuting it; an opcode in a
    hole of the enum (0, 7, 19) was undefined behaviour, reachable from a
    `trace!` on a bad request (upstream 074c06c).
  - `Vfs::forget` for a file system that was unmounted logs at debug instead
    of warn; the kernel sends one FORGET per inode it had cached below the
    mountpoint, so a shared daemon unmounting images flooded the log (upstream
    4d1bb74).
  - `Vfs` passes xattr names containing '/' to the file system instead of
    answering EINVAL; Linux allows '/' in an xattr name, so such an xattr in an
    image could not be read through nydusd (upstream 53985a0).
  - A fusedev worker ends cleanly on umount: an epoll error state on the FUSE
    device is read like readiness, so the read reports ENODEV, and ECONNABORTED
    (a read racing the connection abort) is treated like ENODEV. Unpatched,
    both end the worker as a session failure (upstream b226095, 8ead687).
- **Upstream PR/issue status**: filed,
  https://github.com/cloud-hypervisor/fuse-backend-rs/pull/376 (open).
- **Drop trigger**: upstream releases the fix (PR #376) together with the
  carried fixes above; bump the workspace's `fuse-backend-rs` requirement to
  that release and delete `third_party/fuse-backend-rs/` + the
  `[patch.crates-io]` entry.

### nydus-format (patches 3.0.1)

- **Upstream**: https://github.com/dragonflyoss/nydus (directory `nydus-format`)
- **Local copy**: `third_party/nydus-format/`
- **Patch target**: `[patch.crates-io]` in `Cargo.toml` (root). The vendored
  `version` must track the requirement in `builder/Cargo.toml` and
  `nydusify/Cargo.toml` (same [[patch.unused]] trap as compio-executor).
- **Bug fixed**: the crate does not compile on macOS. `ErofsDirent::file_type_from_mode`
  compares a file mode as `u32` with libc's `S_IF*` constants, which have the
  type `mode_t`: 32 bits on Linux, 16 bits on macOS. The vendored copy compares
  as `mode_t` (see the "NYDUS LOCAL PATCH" comment in
  `third_party/nydus-format/src/erofs/dirent.rs`).
- **Upstream PR/issue status**: https://github.com/dragonflyoss/nydus/pull/2415
- **Drop trigger**: upstream publishes a release that builds on macOS; bump the
  requirement to it and delete `third_party/nydus-format/` + the
  `[patch.crates-io]` entry.

## Git-pinned dependencies (not on crates.io versions)

### containerd-snapshots

- **Pinned in**: `snapshotter/Cargo.toml`
- **Upstream**: https://github.com/containerd/rust-extensions
- **Pinned rev**: `7c1f39a9cd0a1d7a2a61196ad3c2bddd996893b9` (an unreleased
  `main` commit, not a tag)
- **Why pinned**: the last tagged crates.io release (0.3.0) is on tonic 0.9 /
  http 0.2. The snapshotter serves the containerd `Snapshots` gRPC service over
  compio via `cyper-axum` (hyper 1.x / axum 0.8), which requires tonic 0.14 /
  http 1.0 — only available on rust-extensions `main`, not in any tagged
  release yet.
- **Trigger to move to crates.io**: watch for the next tagged
  containerd/rust-extensions release; once it ships tonic >= 0.14, switch
  `containerd-snapshots` to a normal `version = "..."` requirement.

### cyper / cyper-axum — RESOLVED (moved to crates.io 0.9, 2026-07-23)

- The former `d1c8aff` git pin is gone: cyper/cyper-axum/cyper-core 0.9.0
  (released 2026-06-01) target compio 0.19, and `d1c8aff` is itself contained
  in the v0.9.0 tag (2 release-chore commits behind it). Every cyper, cyper-axum
  and cyper-core dependency entry is a plain `version = "0.9"` requirement, so the
  `cyper-core` patch reaches all of them; `misc/check-vendored-patches.sh` fails
  on a second copy from any other source.
- `cyper-core` still carries the local zero-fill patch (see above) with its
  own independent drop trigger, and the HTTP/3 pool wedge remains unfixed
  upstream (checked 2026-07-23: no `http3.rs` changes since the pin) — h3
  stays opt-in via `backend-http3`.

## How to upstream

The rationale comments next to each `[patch]` entry in `Cargo.toml` (root) and
the "Bug fixed" sections above are written to double as PR descriptions — they
already state the bug, the root cause, and the fix. Filing the actual PR/issue
against each upstream GitHub repo is a manual maintainer action (it requires
the maintainer's own GitHub identity to open and follow up on the PR), so it
cannot be automated here. Use this doc as the checklist:

1. For each vendored crate above marked **NOT YET FILED**, open a PR (or issue,
   if a full PR isn't feasible) against the listed upstream repo, using the
   "Bug fixed" text as the description, and link to the relevant file in
   `third_party/<crate>/src/`.
2. Once filed, replace **NOT YET FILED** in this doc with the PR/issue URL and
   its state (open / merged / released).
3. Once merged upstream *and* released to crates.io, update the corresponding
   `Cargo.toml` entries (drop the `[patch]`, switch to a version requirement)
   and delete the `third_party/<crate>/` copy in the same change.
4. For the two git-pinned dependencies, periodically check the upstream repo's
   release page/tags for a release that satisfies the "why pinned" constraint
   above, then switch to a version requirement as described.
