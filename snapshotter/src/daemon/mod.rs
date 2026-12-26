// Copyright (C) 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: (Apache-2.0 AND BSD-3-Clause)

//! In-process daemon supervisor.
//!
//! Wraps `nydus-service` types as in-process tasks rather than spawned child
//! processes. Each Nydus image is mounted at a stable path under
//! `{root}/daemons/<slug>/mnt` and the returned [`MountHandle`] tracks reference
//! counts so the snapshotter can release the daemon once no more containers
//! depend on the image.

pub(crate) mod auth;
pub mod config_builder;
pub mod image_ref;

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use async_lock::{Mutex, RwLock};
use mio::{Poll, Token, Waker};
use nydus_api::{BackendConfigV2, BuildTimeInfo};
use nydus_service::Error as ServiceError;
use nydus_service::daemon::{
    DaemonState, DaemonStateMachineInput, DaemonStateMachineSubscriber, NydusDaemon,
};
use nydus_service::upgrade::FailoverPolicy;
use nydus_service::{
    FsBackendMountCmd, FsBackendType, create_daemon, create_fuse_daemon, create_vfs_backend,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::{debug, error, info, warn};

use crate::config::{FsDriverType, SnapshotterConfig};
use crate::daemon::config_builder::{
    build_backend_config, build_blob_cache_entry, build_daemon_config,
    build_fanotify_blob_cache_entry, file_cache_options, inode_share_domain, localfs_backend,
};
use crate::daemon::image_ref::{ImageRef, parse_image_ref};
use crate::local_accel::NodeViewError;
use crate::prefetch_profile::runtime_prefetch_for_image;
use nydus_storage::cache::BORROW_IDENTITY_FILE;

#[cfg(target_os = "linux")]
use nydus_service::block_device::BlockDevice;

/// Health verdict for one live daemon's mountpoint (see
/// `DaemonSupervisor::probe_mount_health`).
#[derive(Clone, Debug, Serialize)]
pub struct MountProbeResult {
    pub slug: String,
    pub image_ref: String,
    pub mountpoint: PathBuf,
    /// Filesystem type observed at the mountpoint (`None` = nothing mounted).
    pub fstype: Option<String>,
    pub healthy: bool,
    pub error: Option<String>,
    pub latency_ms: u64,
    /// Overlay mounts whose `lowerdir=` chain references this mountpoint —
    /// i.e. container rootfs instances that break if this mount is dead.
    pub affected_overlays: usize,
    pub probed_at: i64,
}

/// One reconciler mount-health pass over every live daemon instance.
#[derive(Clone, Debug, Default, Serialize)]
pub struct MountHealthReport {
    pub probed: usize,
    pub dead: usize,
    pub results: Vec<MountProbeResult>,
}

/// One refcount clamp performed by `DaemonSupervisor::reconcile_refcounts`.
#[derive(Clone, Debug, Serialize)]
pub struct RefcountCorrection {
    pub image_ref: String,
    pub slug: String,
    pub before: usize,
    pub after: usize,
    pub tracked_holders: usize,
    pub observed_holders: usize,
}

/// Outcome of one refcount reconciliation pass.
#[derive(Clone, Debug, Default, Serialize)]
pub struct RefcountReconReport {
    pub checked: usize,
    pub clamped: usize,
    /// Daemons stopped because nothing holds them any more.
    pub stopped: usize,
    pub corrections: Vec<RefcountCorrection>,
}

/// Persisted and live daemon status exposed through the system controller.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DaemonStatusRecord {
    pub image_ref: String,
    pub slug: String,
    pub mountpoint: PathBuf,
    pub bootstrap: PathBuf,
    pub refcount: usize,
    /// Number of snapshot keys currently registered as holders (ballast from
    /// restored refcounts is NOT included). `#[serde(default)]` keeps records
    /// written by older builds loadable.
    #[serde(default)]
    pub holders: usize,
    /// The holder keys themselves, so a restarted snapshotter restores the
    /// exact holder set: a `Mounts` re-acquire of a restored key then counts
    /// once instead of adding to the restored refcount. Empty in records
    /// written by older builds, whose whole refcount restores as ballast.
    #[serde(default)]
    pub holder_keys: Vec<String>,
    pub state: String,
    pub live: bool,
    pub updated_at: i64,
    /// PID to target for failover (`kill -9`) of this daemon. The Rust
    /// snapshotter runs daemons in-process, so a live daemon's PID is the
    /// snapshotter's own PID (0 when stopped). Serialized as `pid` for the
    /// system-controller API; `#[serde(default)]` keeps older on-disk records
    /// (written before this field existed) loadable.
    #[serde(default)]
    pub pid: u32,
    /// Unused, always `false`; kept so records stay readable by builds that still read it.
    #[serde(default)]
    pub built_on_node: bool,
    /// The driver the image's `containerd.io/snapshot/nydus-fs-driver` label asked for, so a
    /// restart, recovery or upgrade starts it the way `Prepare` did. `None` in records of
    /// older builds and for images without the label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver_override: Option<FsDriverType>,
    /// Whether the fanotify daemon fetched from a registry with credentials (never the
    /// credentials themselves), so a successor that finds none can say so.
    #[serde(default)]
    pub registry_auth: bool,
    /// The image's learned start gap in seconds, the idle limit of its retained stage under
    /// `retention_idle_limit = "auto"` (`crate::retention::learn_gap`). Absent until the image
    /// started again after a stop.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_gap: Option<u64>,
    /// When the last holder released the daemon (Unix seconds), in the stopped record a release
    /// writes. A stop for a replacement, an upgrade or a shutdown has none, so the next start
    /// learns no start gap from it and is not counted as a warm or cold start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub released_at: Option<i64>,
}

/// Outcome for one daemon recovery attempt.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DaemonRecoveryOutcome {
    pub image_ref: String,
    pub slug: String,
    pub status: String,
    pub before_state: String,
    pub after_state: Option<String>,
    pub error: Option<String>,
}

/// Summary returned by the reconciler-facing recovery hook.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct DaemonRecoveryReport {
    pub checked: usize,
    pub restarted: usize,
    pub failed: usize,
    pub outcomes: Vec<DaemonRecoveryOutcome>,
}

/// Options for in-process daemon replacement.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct DaemonUpgradeOptions {
    /// Restart daemons that still have active snapshot references. Disabled by
    /// default because the Rust snapshotter runs daemons in-process and a safe
    /// FD handoff requires service-layer support.
    #[serde(default)]
    pub allow_active: bool,
}

/// Outcome for one daemon upgrade/replacement attempt.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DaemonUpgradeOutcome {
    pub image_ref: String,
    pub slug: String,
    pub status: String,
    pub before_state: String,
    pub after_state: Option<String>,
    pub refcount: usize,
    pub error: Option<String>,
}

/// Summary returned by the system-controller upgrade API.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct DaemonUpgradeReport {
    pub attempted: usize,
    pub upgraded: usize,
    pub skipped: usize,
    pub failed: usize,
    pub records: Vec<DaemonStatusRecord>,
    pub outcomes: Vec<DaemonUpgradeOutcome>,
}

/// Handle returned to callers for a live mounted image.
///
/// Dropping the handle does **not** unmount - the supervisor owns the lifetime.
/// Callers must call [`DaemonSupervisor::release`] to decrement the refcount.
pub struct MountHandle {
    image_ref: String,
    mountpoint: PathBuf,
    daemon: Arc<dyn NydusDaemon>,
}

impl MountHandle {
    pub fn mountpoint(&self) -> &Path {
        &self.mountpoint
    }

    pub fn image_ref(&self) -> &str {
        &self.image_ref
    }

    pub fn state(&self) -> DaemonState {
        self.daemon.get_state()
    }
}

/// A single in-process FUSE daemon instance, one per image reference.
struct DaemonInstance {
    image_ref: String,
    mountpoint: PathBuf,
    bootstrap: PathBuf,
    daemon: Arc<dyn NydusDaemon>,
    refcount: AtomicUsize,
    /// Snapshot keys currently holding a reference on this daemon. Acquisition
    /// is idempotent per key (`acquire_holder`): repeated `Mounts` RPCs for the
    /// same snapshot must not inflate `refcount`, or the daemon becomes
    /// immortal. `refcount` can exceed `holders.len()` after a restore: the
    /// persisted record carries only a count, not the keys, so the difference
    /// is "ballast" that `release_holder` drains on releases for unknown keys
    /// (pre-restart holders being removed).
    ///
    /// Each key maps to its latest acquisition (or its restore from a record).
    /// A snapshot's row exists before the snapshot acquires, so a key that a
    /// later store listing lacks has lost its snapshot without a release (an
    /// RPC cancelled midway, say), and `reconcile_refcounts` drops it.
    holders: StdMutex<HashMap<String, Instant>>,
    /// Mio poller kept alive for the entire lifetime of the daemon - the
    /// `Waker` passed into `create_fuse_daemon` borrows its registry.
    _poll: Arc<Mutex<Poll>>,
    /// Whether this daemon's `/dev/fuse` fd was parked in systemd's store, i.e.
    /// a successor can take its mount over. When false, the mount must be
    /// unmounted on shutdown rather than left held (which would wedge in D-state).
    failover_armed: AtomicBool,
    /// See `DaemonStatusRecord::driver_override`.
    driver_override: Option<FsDriverType>,
    /// See `DaemonStatusRecord::registry_auth`.
    registry_auth: bool,
    /// The image was fetched with registry credentials, but this daemon was built without
    /// any (none in the auth store at its takeover or heal), so it fails every uncached read
    /// until `heal_daemons_missing_auth` rebuilds it once credentials arrive.
    missing_auth: bool,
    /// See `DaemonStatusRecord::start_gap`.
    start_gap: Option<u64>,
    /// When the last holder released it (Unix seconds, 0: not released); see
    /// `DaemonStatusRecord::released_at`.
    released_at: AtomicI64,
}

impl DaemonInstance {
    /// Idempotently register `holder` (a snapshot key) as a user of this
    /// daemon. Only the first acquisition per key bumps `refcount`; every one
    /// renews the key's acquisition time.
    fn acquire_holder(&self, holder: &str) {
        let mut holders = self.holders.lock().unwrap();
        if holders.insert(holder.to_string(), Instant::now()).is_none() {
            self.refcount.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// Drop `holder`'s reference and return the remaining refcount.
    ///
    /// A release for a key that never acquired is a no-op — unless `refcount`
    /// still exceeds the tracked holder count, in which case the release drains
    /// restore ballast (see the `holders` field docs) so restored daemons can
    /// still reach zero and tear down.
    fn release_holder(&self, holder: &str) -> usize {
        let mut holders = self.holders.lock().unwrap();
        let tracked = holders.remove(holder).is_some();
        let current = self.refcount.load(Ordering::SeqCst);
        if tracked || current > holders.len() {
            if current == 0 {
                return 0;
            }
            self.refcount
                .fetch_sub(1, Ordering::SeqCst)
                .saturating_sub(1)
        } else {
            current
        }
    }
}

/// Whether anything is mounted at or below `dir`.
#[cfg(target_os = "linux")]
fn mounted_under(dir: &Path) -> io::Result<bool> {
    let mounts = fs::read_to_string("/proc/self/mounts")?;
    Ok(mounts.lines().any(|line| {
        line.split_whitespace().nth(1).is_some_and(|target| {
            Path::new(&crate::recon::unescape_mount_field(target)).starts_with(dir)
        })
    }))
}

#[cfg(not(target_os = "linux"))]
fn mounted_under(_dir: &Path) -> io::Result<bool> {
    Ok(false)
}

/// Lightweight daemon facade for the host-mounted blockdev/EROFS path.
struct BlockdevDaemon {
    id: String,
    mountpoint: PathBuf,
    build_info: BuildTimeInfo,
    state: AtomicI32,
}

impl BlockdevDaemon {
    fn new(id: String, mountpoint: PathBuf, build_info: BuildTimeInfo) -> Self {
        Self {
            id,
            mountpoint,
            build_info,
            state: AtomicI32::new(DaemonState::RUNNING as i32),
        }
    }
}

impl DaemonStateMachineSubscriber for BlockdevDaemon {
    fn on_event(&self, event: DaemonStateMachineInput) -> nydus_service::Result<()> {
        match event {
            DaemonStateMachineInput::Mount => self.set_state(DaemonState::READY),
            DaemonStateMachineInput::Start => self.set_state(DaemonState::RUNNING),
            DaemonStateMachineInput::Stop | DaemonStateMachineInput::Exit => {
                self.set_state(DaemonState::STOPPED)
            }
            DaemonStateMachineInput::Takeover => self.set_state(DaemonState::READY),
        }
        Ok(())
    }
}

impl NydusDaemon for BlockdevDaemon {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn id(&self) -> Option<String> {
        Some(self.id.clone())
    }

    fn version(&self) -> BuildTimeInfo {
        self.build_info.clone()
    }

    fn get_state(&self) -> DaemonState {
        self.state.load(Ordering::Relaxed).into()
    }

    fn set_state(&self, state: DaemonState) {
        self.state.store(state as i32, Ordering::Relaxed);
    }

    fn start(&self) -> nydus_service::Result<()> {
        self.set_state(DaemonState::RUNNING);
        Ok(())
    }

    fn umount(&self) -> nydus_service::Result<()> {
        unmount_blockdev_erofs(&self.mountpoint).map_err(service_io_error)
    }

    fn stop(&self) {
        self.set_state(DaemonState::STOPPED);
    }

    fn wait(&self) -> nydus_service::Result<()> {
        Ok(())
    }

    fn supervisor(&self) -> Option<String> {
        None
    }

    fn save(&self) -> nydus_service::Result<()> {
        Ok(())
    }

    fn restore(&self) -> nydus_service::Result<()> {
        Ok(())
    }
}

/// Platform-agnostic mirror of `nydus_service::block_device::BlockDeviceVerityInfo`
/// (which is Linux-only). Kept local so the tarfs serving branch and its helpers
/// — which compile on every platform — never name the Linux-gated type; only the
/// `#[cfg(target_os = "linux")]` export path converts from it.
#[derive(Clone, Debug)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct TarfsVerityParams {
    data_block_size: u64,
    data_blocks: u32,
    hash_offset: u64,
    root_digest: String,
}

/// What was set up to back a tarfs mount, tracked so teardown can undo it in
/// the reverse order (umount → veritysetup close → losetup detach).
#[derive(Clone, Debug, Default)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct TarfsMount {
    /// Loop device the `.disk` was attached to (verity path only; the plain
    /// path lets the kernel attach the loop implicitly at mount time).
    loop_dev: Option<String>,
    /// dm-verity mapping name opened over the loop device (verity path only).
    verity_name: Option<String>,
}

/// Lightweight daemon facade for the host-mounted tarfs/EROFS(+dm-verity) path.
/// Like [`BlockdevDaemon`] it is just a lifecycle shell over a kernel mount, but
/// its `umount()` additionally tears down the dm-verity mapping and loop device.
struct TarfsDaemon {
    id: String,
    mountpoint: PathBuf,
    build_info: BuildTimeInfo,
    state: AtomicI32,
    mount: TarfsMount,
    config: crate::config::TarfsConfig,
}

impl TarfsDaemon {
    fn new(
        id: String,
        mountpoint: PathBuf,
        build_info: BuildTimeInfo,
        mount: TarfsMount,
        config: crate::config::TarfsConfig,
    ) -> Self {
        Self {
            id,
            mountpoint,
            build_info,
            state: AtomicI32::new(DaemonState::RUNNING as i32),
            mount,
            config,
        }
    }
}

impl DaemonStateMachineSubscriber for TarfsDaemon {
    fn on_event(&self, event: DaemonStateMachineInput) -> nydus_service::Result<()> {
        match event {
            DaemonStateMachineInput::Mount => self.set_state(DaemonState::READY),
            DaemonStateMachineInput::Start => self.set_state(DaemonState::RUNNING),
            DaemonStateMachineInput::Stop | DaemonStateMachineInput::Exit => {
                self.set_state(DaemonState::STOPPED)
            }
            DaemonStateMachineInput::Takeover => self.set_state(DaemonState::READY),
        }
        Ok(())
    }
}

impl NydusDaemon for TarfsDaemon {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn id(&self) -> Option<String> {
        Some(self.id.clone())
    }

    fn version(&self) -> BuildTimeInfo {
        self.build_info.clone()
    }

    fn get_state(&self) -> DaemonState {
        self.state.load(Ordering::Relaxed).into()
    }

    fn set_state(&self, state: DaemonState) {
        self.state.store(state as i32, Ordering::Relaxed);
    }

    fn start(&self) -> nydus_service::Result<()> {
        self.set_state(DaemonState::RUNNING);
        Ok(())
    }

    fn umount(&self) -> nydus_service::Result<()> {
        teardown_tarfs_mount(&self.config, &self.mount, &self.mountpoint).map_err(service_io_error)
    }

    fn stop(&self) {
        self.set_state(DaemonState::STOPPED);
    }

    fn wait(&self) -> nydus_service::Result<()> {
        Ok(())
    }

    fn supervisor(&self) -> Option<String> {
        None
    }

    fn save(&self) -> nydus_service::Result<()> {
        Ok(())
    }

    fn restore(&self) -> nydus_service::Result<()> {
        Ok(())
    }
}

/// The daemon supervisor manages all in-process nydus-service instances.
pub struct DaemonSupervisor {
    config: SnapshotterConfig,
    build_info: BuildTimeInfo,
    instances: RwLock<HashMap<String, Arc<DaemonInstance>>>,
    /// Per-image startup serialization. Daemon startup (mount syscalls plus a
    /// wait-for-RUNNING loop of up to `startup_timeout`) must never run while
    /// holding the global `instances` write lock — that would stall every other
    /// gRPC RPC behind one slow daemon. Instead, concurrent ensures of the
    /// *same* image take turns on its entry here while ensures of other images
    /// proceed untouched. Entries are never evicted; the map is bounded by the
    /// number of distinct images the node has served.
    start_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    startup_timeout: Duration,
    /// Per slug the daemon record this process last wrote and synced, `None`
    /// after a failed write. Locked while the record is written, so records of
    /// one image are written one after the other. Bounded like `start_locks`.
    synced_records: StdMutex<HashMap<String, Arc<StdMutex<Option<DaemonStatusRecord>>>>>,
    /// Slugs with a fd currently parked in systemd's store (parked at start or
    /// kept across an adoption). Purely accounting: systemd cannot tell us how
    /// full the store is, so we track our own contribution and warn as it
    /// approaches `FileDescriptorStoreMax` — past the cap, systemd silently
    /// drops FDSTORE messages and failover quietly stops arming.
    parked_slugs: StdMutex<HashSet<String>>,
    /// Most recent mount-health pass (see `probe_mount_health`), served by
    /// `GET /api/v1/mounts/health` and the metrics renderer.
    last_mount_health: StdMutex<Option<MountHealthReport>>,
    /// Per-slug hung-probe backoff: a probe thread stuck in uninterruptible
    /// I/O cannot be cancelled, so a slug is not re-probed while its last
    /// probe is still (presumed) in flight. Bounds thread leakage to one per
    /// dead mount per backoff window.
    /// A marker is cleared by its probe thread when the read returns, so a
    /// cancelled pass cannot leave one behind.
    probes_in_flight: Arc<StdMutex<HashMap<String, Instant>>>,
    /// Held while a mount-health pass runs. Passes come from the reconciler
    /// loop, the Cleanup RPC and the HTTP API; an overlapping pass would read
    /// the running pass's `probes_in_flight` markers as hung probes.
    probe_pass: async_lock::Mutex<()>,
    probe_timeouts_total: AtomicU64,
    /// Flap guard for `recover()`: a daemon recovered within this window is
    /// skipped on the next pass instead of being restarted again and again.
    recent_recoveries: StdMutex<HashMap<String, Instant>>,
    /// Image refs of unheld daemons `teardown_unheld` kept because their mount was in use;
    /// `retry_kept_daemons` tears them down once it is free.
    kept_unheld: StdMutex<HashSet<String>>,
    /// Why the daemon dirs cannot take fanotify pre-content marks (`None`: they can), probed
    /// on the first fanotify start. The driver probe tests only the cache `work_dir`.
    daemons_take_marks: Arc<std::sync::OnceLock<Option<String>>>,
    /// A pass of `heal_daemons_missing_auth` is scheduled and has not started yet; further
    /// credential updates until it starts are covered by it.
    auth_heal_pending: AtomicBool,
    /// Serializes `heal_daemons_missing_auth` passes.
    auth_heal_pass: async_lock::Mutex<()>,
    /// Daemons healed because credentials they lacked arrived.
    auth_heals: AtomicU64,
    /// Counters and gauges of stage retention (see `crate::retention`).
    retention: crate::retention::Stats,
    /// Set by `preserve_for_failover` and `shutdown_all` (`refuse_new_starts`). Every path that
    /// starts daemon workers or parks a group checks it while holding the image's start lock or
    /// the `instances` write lock, before it stops or tears down anything, and then runs to
    /// completion: both shutdowns wait for both locks, so once they have cycled through them no
    /// worker starts in this process again, and a start they waited for never leaves an image
    /// torn down without a successor daemon. `restore_from_store` and `rebuild_from_records` reach
    /// the start paths without either lock and without checking; they are safe only because
    /// `containerd-nydus` installs the signal handler that runs either shutdown after both have
    /// returned.
    shutting_down: AtomicBool,
    /// Identifies this process to its successor: recorded in `fanotify-nofile` and written into
    /// the events-answered token, so a token is trusted only by the process that read this
    /// process's record (see `take_events_answered`).
    nonce: u64,
    /// Slugs whose parked group the startup sweep could not finish. The events-answered token
    /// never lists them, so the next process sweeps them again.
    unswept: StdMutex<HashSet<String>>,
    /// Parked groups whose takeover failed, by slug, kept open and denying every event until a
    /// daemon of the slug has armed its marks on the same cache files: a closed group would let
    /// reads of its mount, live or lazily detached under a container's overlay, through to the
    /// sparse holes' zeros. See [`Self::release_denying_group`].
    #[cfg(target_os = "linux")]
    denying_groups: StdMutex<HashMap<String, DeniedGroup>>,
    /// Daemon records the last read of the records dir could not read, and could not decode.
    records_unreadable: AtomicUsize,
    records_undecodable: AtomicUsize,
    /// Slugs of the `auto-accel/<slug>` work dirs a Prepare is staging or starting a daemon on,
    /// with how many Prepares hold each (see [`Self::hold_accel_work_dir`]).
    accel_holds: Arc<StdMutex<HashMap<String, usize>>>,
}

/// Marks an `auto-accel/<slug>` work dir in use while held (see
/// [`DaemonSupervisor::hold_accel_work_dir`]).
pub struct AccelWorkDirHold {
    holds: Arc<StdMutex<HashMap<String, usize>>>,
    slug: String,
}

impl Drop for AccelWorkDirHold {
    fn drop(&mut self) {
        let mut holds = self.holds.lock().unwrap();
        if let Some(n) = holds.get_mut(&self.slug) {
            *n -= 1;
            if *n == 0 {
                holds.remove(&self.slug);
            }
        }
    }
}

/// A stopped daemon record whose stage is gone is deleted after this long idle. It outlives its
/// stage so the image's start history is not lost with it.
pub const RECORD_MAX_IDLE: Duration = Duration::from_secs(60 * 24 * 3600);
/// At most this many stopped records without a stage are kept; the oldest go first.
pub const RECORD_MAX_STOPPED: usize = 4096;

/// How long a credential update waits before its heal pass, so that a burst of updates (the
/// credential bridge stores many entries at startup) is served by one pass.
const AUTH_HEAL_DEBOUNCE: Duration = Duration::from_millis(500);

impl DaemonSupervisor {
    pub fn new(config: SnapshotterConfig) -> Self {
        // `validate` refuses an invalid value; an unvalidated one falls back to the default.
        let startup_timeout =
            config
                .snapshotter
                .daemon
                .startup_timeout()
                .unwrap_or(Duration::from_secs(
                    crate::config::DEFAULT_DAEMON_STARTUP_TIMEOUT_SECS,
                ));
        Self {
            config,
            build_info: BuildTimeInfo {
                package_ver: env!("CARGO_PKG_VERSION").to_string(),
                git_commit: String::new(),
                build_time: String::new(),
                profile: if cfg!(debug_assertions) {
                    "debug".into()
                } else {
                    "release".into()
                },
                rustc: String::new(),
            },
            instances: RwLock::new(HashMap::new()),
            start_locks: Mutex::new(HashMap::new()),
            synced_records: StdMutex::default(),
            startup_timeout,
            parked_slugs: StdMutex::new(HashSet::new()),
            last_mount_health: StdMutex::new(None),
            probes_in_flight: Arc::new(StdMutex::new(HashMap::new())),
            probe_pass: async_lock::Mutex::new(()),
            probe_timeouts_total: AtomicU64::new(0),
            recent_recoveries: StdMutex::new(HashMap::new()),
            kept_unheld: StdMutex::default(),
            daemons_take_marks: Arc::new(std::sync::OnceLock::new()),
            auth_heal_pending: AtomicBool::new(false),
            auth_heal_pass: async_lock::Mutex::new(()),
            auth_heals: AtomicU64::new(0),
            retention: crate::retention::Stats::default(),
            shutting_down: AtomicBool::new(false),
            nonce: {
                use std::hash::{BuildHasher, Hasher};
                // Seeded from the OS's random source once per process.
                std::collections::hash_map::RandomState::new()
                    .build_hasher()
                    .finish()
            },
            unswept: StdMutex::new(HashSet::new()),
            #[cfg(target_os = "linux")]
            denying_groups: StdMutex::default(),
            records_unreadable: AtomicUsize::new(0),
            records_undecodable: AtomicUsize::new(0),
            accel_holds: Arc::default(),
        }
    }

    /// Refuse to start daemon workers once the shutdown has begun (see
    /// `shutting_down`). Every path that starts workers or parks a group calls it under the
    /// image's start lock or the `instances` write lock, before its first destructive step: a
    /// refusal after an old daemon was stopped would leave the image without one.
    fn refuse_when_shutting_down(&self) -> Result<()> {
        if self.shutting_down.load(Ordering::SeqCst) {
            bail!("the snapshotter is shutting down; not starting a daemon");
        }
        Ok(())
    }

    /// The retention policy, `None` with retention off (or invalid keys, which
    /// `SnapshotterConfig::validate` rejects at startup).
    pub fn retention_policy(&self) -> Option<crate::retention::Policy> {
        crate::retention::Policy::from_config(&self.config.snapshotter.cache)
            .ok()
            .flatten()
    }

    pub fn retention_stats(&self) -> &crate::retention::Stats {
        &self.retention
    }

    /// Take the per-image startup lock for `image_ref` (see `start_locks`).
    async fn start_lock(&self, image_ref: &str) -> Arc<Mutex<()>> {
        let mut locks = self.start_locks.lock().await;
        locks.entry(image_ref.to_string()).or_default().clone()
    }

    /// Fast path shared by the `ensure_*` entry points: if a healthy daemon for
    /// `image_ref` already serves `bootstrap`, register `holder` on it and
    /// return a handle. `None` means the caller must take the slow (startup)
    /// path.
    async fn try_reuse_instance(
        &self,
        image_ref: &str,
        bootstrap: &Path,
        holder: &str,
    ) -> Option<Arc<MountHandle>> {
        self.acquire_live_instance(image_ref, Some(bootstrap), holder)
            .await
    }

    /// Register `holder` on the healthy daemon already serving `image_ref`
    /// (and `bootstrap`, when given) and return its handle; `None` when no such
    /// daemon is live. Idempotent per holder, like the `ensure_*` paths.
    pub async fn acquire_live_instance(
        &self,
        image_ref: &str,
        bootstrap: Option<&Path>,
        holder: &str,
    ) -> Option<Arc<MountHandle>> {
        let instances = self.instances.read().await;
        let inst = instances.get(image_ref)?;
        if bootstrap.is_some_and(|b| inst.bootstrap != b)
            || !matches!(
                inst.daemon.get_state(),
                DaemonState::RUNNING | DaemonState::READY
            )
        {
            return None;
        }
        inst.acquire_holder(holder);
        if let Err(e) = self.persist_instance_record(inst, true).await {
            warn!(image_ref, error = %e, "failed to persist daemon record");
        }
        Some(Arc::new(MountHandle {
            image_ref: image_ref.to_string(),
            mountpoint: inst.mountpoint.clone(),
            daemon: inst.daemon.clone(),
        }))
    }

    /// Slow-path guard shared by the `ensure_*` entry points, run under the
    /// per-image start lock: refuse to replace a *healthy* daemon that serves
    /// different content (its mount is live — replacing would leak its FUSE
    /// threads and stack a new mount over the held one), and stop + remove an
    /// unhealthy one before the caller starts a replacement. Mirrors
    /// `spawn_instance`. A healthy daemon that no snapshot holds is torn down
    /// if its mount is free; one still in use is refused like a held one, since
    /// its users would read unfilled holes. An unhealthy fanotify daemon of the
    /// same bootstrap is healed in place instead (see `heal_fanotify_in_place`),
    /// so the caller finds a healthy instance to reuse; if that fails, it stays
    /// and this fails, since a second daemon must not be started over its mount.
    async fn evict_replaceable_instance(&self, image_ref: &str, bootstrap: &Path) -> Result<()> {
        // Under the caller's start lock: the start that follows is never refused.
        self.refuse_when_shutting_down()?;
        let mut instances = self.instances.write().await;
        if let Some(inst) = instances.get(image_ref) {
            if is_healthy_state(inst.daemon.get_state()) {
                let serving = inst.bootstrap.clone();
                drop(instances);
                if self.teardown_unheld(image_ref).await {
                    return Ok(());
                }
                bail!(
                    "daemon {image_ref} is already serving bootstrap {}; refusing to replace it \
                     with {} while it is healthy and in use",
                    serving.display(),
                    bootstrap.display()
                );
            }
            if inst.bootstrap == bootstrap
                && is_fanotify_mount(&inst.mountpoint)
                && let Some(old) = instances.remove(image_ref)
            {
                // The caller's per-image start lock keeps this image's other starts out; other
                // images need not wait for the heal.
                drop(instances);
                warn!(image_ref, "healing unhealthy fanotify daemon in place");
                let healed = self.heal_fanotify_in_place(&old).await;
                let mut instances = self.instances.write().await;
                return match healed {
                    Ok(healed) => {
                        instances.insert(image_ref.to_string(), healed);
                        Ok(())
                    }
                    Err(e) => {
                        instances.insert(image_ref.to_string(), old);
                        Err(e.context(format!("failed to heal the fanotify daemon of {image_ref}")))
                    }
                };
            }
            if let Some(old) = instances.remove(image_ref) {
                warn!(image_ref, "replacing unhealthy daemon");
                if let Err(e) = stop_instance(&old) {
                    warn!(image_ref, error = %e, "failed to stop unhealthy daemon before replacement");
                }
                if let Err(e) = self.persist_instance_record(&old, false).await {
                    warn!(image_ref, error = %e, "failed to persist stopped daemon record");
                }
                self.clear_failover_state(&slug_for(image_ref));
            }
        }
        Ok(())
    }

    /// Start or retrieve a FUSE daemon serving `image_ref` from `bootstrap`.
    ///
    /// `holder` is the snapshot key requesting the mount; acquisition is
    /// idempotent per key, so repeated calls for the same snapshot (containerd
    /// re-issues `Mounts` on every container restart) do not inflate the
    /// refcount. Balance with [`release`](Self::release) using the same key.
    /// `driver_override` forces a specific fs driver for this image (from the
    /// per-image `containerd.io/snapshot/nydus-fs-driver` label); `None` uses
    /// the node's promoted default. Only honored on the fresh-start path — a
    /// reused instance keeps whatever driver it was started with.
    pub async fn ensure_instance(
        &self,
        image_ref: &str,
        bootstrap: &Path,
        holder: &str,
        driver_override: Option<FsDriverType>,
    ) -> Result<Arc<MountHandle>> {
        if image_ref.is_empty() {
            bail!("image reference must be non-empty to mount a Nydus image");
        }
        if !bootstrap.is_file() {
            bail!(
                "bootstrap {} is missing - is the meta layer extracted?",
                bootstrap.display()
            );
        }

        if let Some(handle) = self.try_reuse_instance(image_ref, bootstrap, holder).await {
            return Ok(handle);
        }

        // Startup path: serialize per image, never under the global lock.
        let start_lock = self.start_lock(image_ref).await;
        let _guard = start_lock.lock().await;

        if let Some(handle) = self.try_reuse_instance(image_ref, bootstrap, holder).await {
            return Ok(handle);
        }
        self.evict_replaceable_instance(image_ref, bootstrap)
            .await?;
        // A daemon healed in place serves its other holders too; starting another would drop them.
        if let Some(handle) = self.try_reuse_instance(image_ref, bootstrap, holder).await {
            return Ok(handle);
        }

        let instance = self
            .start_instance(image_ref, bootstrap, driver_override)
            .await
            .with_context(|| format!("failed to start nydus daemon for {image_ref}"))?;
        instance.acquire_holder(holder);
        let handle = MountHandle {
            image_ref: image_ref.to_string(),
            mountpoint: instance.mountpoint.clone(),
            daemon: instance.daemon.clone(),
        };
        let mut instances = self.instances.write().await;
        instances.insert(image_ref.to_string(), instance);
        if let Some(inst) = instances.get(image_ref)
            && let Err(e) = self.persist_instance_record(inst, true).await
        {
            warn!(image_ref, error = %e, "failed to persist daemon record");
        }
        Ok(Arc::new(handle))
    }

    /// Ensure an **auto-accel** daemon for `image_ref` is mounted, then return
    /// its mountpoint handle. This is the read side of the node-local
    /// acceleration flow: the bootstrap was produced by `local_accel::convert`
    /// and the `backend_dir` already contains symlinks to the gzip layers in
    /// containerd's content store plus the per-layer zran index blobs (and an
    /// optional packed prefetch blob).
    ///
    /// Dedup is by `image_ref`, same as `ensure_instance`. A daemon already
    /// running with a different mount source for the same image (e.g. a
    /// *registry*-backend daemon from the referrer path) is never replaced
    /// while healthy — `evict_replaceable_instance` bails and the caller falls
    /// back to the overlay path; an unhealthy one is stopped and replaced.
    /// `holder` follows the same idempotent-per-snapshot-key contract as
    /// [`ensure_instance`](Self::ensure_instance).
    pub async fn ensure_instance_local(
        &self,
        image_ref: &str,
        bootstrap: &Path,
        backend_dir: &Path,
        holder: &str,
    ) -> Result<Arc<MountHandle>> {
        if image_ref.is_empty() {
            bail!("image reference must be non-empty to mount an auto-accel sidecar");
        }
        if !bootstrap.is_file() {
            bail!(
                "auto-accel bootstrap {} is missing - was local_accel::convert run?",
                bootstrap.display()
            );
        }
        if !backend_dir.is_dir() {
            bail!(
                "auto-accel backend dir {} is missing",
                backend_dir.display()
            );
        }

        if let Some(handle) = self.try_reuse_instance(image_ref, bootstrap, holder).await {
            return Ok(handle);
        }

        let start_lock = self.start_lock(image_ref).await;
        let _guard = start_lock.lock().await;

        if let Some(handle) = self.try_reuse_instance(image_ref, bootstrap, holder).await {
            return Ok(handle);
        }
        self.evict_replaceable_instance(image_ref, bootstrap)
            .await?;
        if let Some(handle) = self.try_reuse_instance(image_ref, bootstrap, holder).await {
            return Ok(handle);
        }

        let instance = self
            .start_fanotify_instance(
                image_ref,
                bootstrap,
                localfs_backend(backend_dir),
                None,
                None,
            )
            .await
            .with_context(|| format!("failed to start auto-accel daemon for {image_ref}"))?;
        instance.acquire_holder(holder);
        let handle = MountHandle {
            image_ref: image_ref.to_string(),
            mountpoint: instance.mountpoint.clone(),
            daemon: instance.daemon.clone(),
        };
        let mut instances = self.instances.write().await;
        instances.insert(image_ref.to_string(), instance);
        if let Some(inst) = instances.get(image_ref)
            && let Err(e) = self.persist_instance_record(inst, true).await
        {
            warn!(image_ref, error = %e, "failed to persist daemon record");
        }
        Ok(Arc::new(handle))
    }

    /// Spawn an in-process fanotify daemon serving `bootstrap` with its blobs
    /// read from `backend`: an auto-accel sidecar's localfs backend dir, or the
    /// pull backend of an image published in nydus format. Mirrors the FUSE
    /// start path in `start_instance` but uses `nydus_service::create_daemon`
    /// (the fanotify-singleton flavour) instead of `create_fuse_daemon`. The
    /// resulting daemon mounts EROFS directly via fanotify; reads of uncached
    /// ranges are served on demand by `FanotifyHandler`, which fetches them
    /// (decompressing zran ranges) into the file cache. `driver_override` is
    /// only recorded, for restarts (see `DaemonStatusRecord::driver_override`).
    /// `trial_view` is the node view `start_instance` built to judge an image unfit at its own
    /// layout, staged instead of building it again.
    async fn start_fanotify_instance(
        &self,
        image_ref_str: &str,
        bootstrap: &Path,
        backend: BackendConfigV2,
        driver_override: Option<FsDriverType>,
        trial_view: Option<BuiltView>,
    ) -> Result<Arc<DaemonInstance>> {
        let slug = slug_for(image_ref_str);
        let daemon_root = self.config.snapshotter.root.join("daemons").join(&slug);
        let mountpoint = daemon_root.join("mnt");
        // The fanotify cache `work_dir` doubles as the EROFS staging dir: the
        // fanotify handler self-stages device files as hardlinks to the
        // per-layer cache files inside it. Keep it next to the daemon dir so
        // per-image cleanup is one `rm -rf`.
        let stage_dir = daemon_root.join("stage");
        fs::create_dir_all(&mountpoint).with_context(|| {
            format!(
                "failed to create daemon mountpoint {}",
                mountpoint.display()
            )
        })?;
        fs::create_dir_all(&stage_dir).with_context(|| {
            format!(
                "failed to create fanotify stage dir {}",
                stage_dir.display()
            )
        })?;
        // The mount source is staged in the stage dir under the `bootstrap` filename the
        // fanotify handler expects (see `service/src/fanotify.rs::discover_blobs`).
        let staged_bootstrap = stage_dir.join("bootstrap");
        // Only a mount of this staged bootstrap, still staged from the same source, is healed in
        // place: that file is its live source, so it is left as it is, and no other view is
        // built under it. Any other mount, such as one without data devices that answers every
        // read with EIO, is replaced, and only then is the source staged again.
        let mut heal = false;
        if let Some((source, _)) = mount_at(&mountpoint) {
            heal = Path::new(&crate::recon::unescape_mount_field(&source)) == staged_bootstrap
                && is_staged_from(bootstrap, &stage_dir).with_context(|| {
                    format!(
                        "failed to check what {} was staged from",
                        stage_dir.display()
                    )
                })?;
            if !heal {
                warn!(image_ref = %image_ref_str, source, "replacing a mount of another bootstrap");
                detach_mount_stack(&mountpoint)
                    .with_context(|| format!("failed to detach {}", mountpoint.display()))?;
            }
        }
        let previous = fs::read(self.record_path(&slug))
            .ok()
            .and_then(|bytes| serde_json::from_slice::<DaemonStatusRecord>(&bytes).ok());
        if !heal && previous.as_ref().is_none_or(|r| r.released_at.is_some()) {
            self.retention
                .record_start(staged_bootstrap.try_exists().unwrap_or(false));
        }
        if !heal {
            let viewer = self.node_viewer();
            let want_view = self.inode_share_domain().is_some();
            let (src, stage) = (bootstrap.to_path_buf(), stage_dir.clone());
            let is_view = blocking::unblock(move || {
                stage_mount_source(&viewer, &src, &stage, want_view, trial_view)
            })
            .await
            .with_context(|| {
                format!(
                    "failed to stage bootstrap {} -> {}",
                    bootstrap.display(),
                    staged_bootstrap.display()
                )
            })?;
            // The handler counts the mounts it gives a domain; these get none.
            use nydus_service::erofs_ishare::{MountOutcome, record_mount};
            match (want_view, is_view) {
                (false, _) => record_mount(MountOutcome::Disabled),
                (true, false) => record_mount(MountOutcome::NoView),
                (true, true) => {}
            }
        }

        let start_gap = start_gap_after(previous.as_ref(), unix_now());

        let threads = self.config.snapshotter.daemon.threads.max(1) as u32;
        let bti = self.build_info.clone();
        let daemon_id = slug.clone();

        let poll = Poll::new().context("failed to create mio Poll for daemon waker")?;
        let waker =
            Arc::new(Waker::new(poll.registry(), Token(1)).context("failed to create mio Waker")?);
        let poll = Arc::new(Mutex::new(poll));

        // The daemon learns its data blobs only from this blob list: without the
        // bootstrap entry the handler finds no data blob, mounts EROFS without
        // any `device=`, and every file read fails with EIO.
        let backend_type = backend.backend_type.clone();
        let registry_auth = backend.registry.as_ref().is_some_and(|r| r.auth.is_some());
        let cfg_json = self.fanotify_blob_list(&slug, backend)?;
        // The process-wide blob factory keys cache managers by config, which is
        // the same for every start of this image, so it would hand back the
        // previous daemon's cache entries; drop the idle ones, whose files the
        // stale daemon-dir sweep may already have deleted.
        nydus_storage::factory::BLOB_FACTORY.gc(None);

        let supervisor_sock = supervisor_sock_path(&slug);
        let stage_dir_str = stage_dir.display().to_string();
        let mountpoint_str = mountpoint.display().to_string();
        let threads_str = threads.to_string();
        let daemon = create_daemon(
            Some(daemon_id.clone()),
            Some(supervisor_sock.display().to_string()),
            Some(&stage_dir_str),
            Some(&mountpoint_str),
            Some(threads_str.as_str()),
            Some(cfg_json),
            bti,
            waker,
            None::<&Path>,
            false,
        )
        .map_err(|e| anyhow::anyhow!("failed to create fanotify daemon: {e}"))?;

        wait_for_running_off_reactor(daemon.clone(), self.startup_timeout)
            .await
            .with_context(|| {
                format!("fanotify daemon for {image_ref_str} never reached RUNNING")
            })?;

        info!(
            image_ref = %image_ref_str,
            mountpoint = %mountpoint.display(),
            backend = %backend_type,
            "fanotify daemon ready"
        );

        // Failover armed via fdstore — same code path the FUSE start uses;
        // the snapshot also covers the fanotify group fd
        // because the FanotifyHandler is registered in the singleton's
        // ServiceController before READY.
        let armed = self
            .park_failover_state(&slug, &daemon, &supervisor_sock, &daemon_root)
            .await;
        self.release_denying_group(&slug, armed);

        Ok(Arc::new(DaemonInstance {
            image_ref: image_ref_str.to_string(),
            mountpoint,
            bootstrap: bootstrap.to_path_buf(),
            daemon,
            refcount: AtomicUsize::new(0),
            holders: StdMutex::new(HashMap::new()),
            failover_armed: AtomicBool::new(armed),
            driver_override,
            registry_auth,
            missing_auth: false,
            start_gap,
            released_at: AtomicI64::new(0),
            _poll: poll,
        }))
    }

    /// Explicitly spawn a daemon without acquiring a snapshot reference.
    ///
    /// This is used by the system-controller API to pre-warm or recover a
    /// daemon. It is idempotent for the same `(image_ref, bootstrap)` pair and
    /// does not increment the refcount used by container lifecycle paths, so
    /// the next refcount reconciliation pass stops it unless a snapshot has
    /// acquired it by then.
    pub async fn spawn_instance(
        &self,
        image_ref: &str,
        bootstrap: &Path,
    ) -> Result<DaemonStatusRecord> {
        validate_spawn_request(image_ref, bootstrap)?;

        // Like the ensure_* paths: no eviction or teardown of this image runs meanwhile.
        let start_lock = self.start_lock(image_ref).await;
        let _guard = start_lock.lock().await;
        self.refuse_when_shutting_down()?;
        let mut instances = self.instances.write().await;
        if let Some(inst) = instances.get(image_ref) {
            if inst.bootstrap != bootstrap {
                bail!(
                    "daemon {image_ref} is already serving bootstrap {}; refusing to replace it with {}",
                    inst.bootstrap.display(),
                    bootstrap.display()
                );
            }
            if is_healthy_state(inst.daemon.get_state()) {
                if let Err(e) = self.persist_instance_record(inst, true).await {
                    warn!(image_ref, error = %e, "failed to persist daemon record");
                }
                return Ok(self.record_for_instance(inst, true));
            }
        }

        let driver_override = instances.get(image_ref).and_then(|i| i.driver_override);
        if let Some(old) = instances.remove(image_ref) {
            warn!(
                image_ref,
                "replacing unhealthy daemon during explicit spawn"
            );
            if let Err(e) = stop_instance(&old) {
                warn!(image_ref, error = %e, "failed to stop unhealthy daemon before respawn");
            }
            if let Err(e) = self.persist_instance_record(&old, false).await {
                warn!(image_ref, error = %e, "failed to persist stopped daemon record");
            }
            self.clear_failover_state(&slug_for(image_ref));
        }

        let instance = self
            .start_instance(image_ref, bootstrap, driver_override)
            .await
            .with_context(|| format!("failed to spawn nydus daemon for {image_ref}"))?;
        let record = self.record_for_instance(&instance, true);
        instances.insert(image_ref.to_string(), instance);
        if let Some(inst) = instances.get(image_ref)
            && let Err(e) = self.persist_instance_record(inst, true).await
        {
            warn!(image_ref, error = %e, "failed to persist daemon record");
        }
        Ok(record)
    }

    /// Drop `holder`'s reference on the daemon serving `image_ref` and tear the
    /// daemon down if no holders remain. A release for a key that never
    /// acquired is a no-op (modulo restore ballast — see `DaemonInstance::holders`),
    /// so double-removes cannot underflow another snapshot's reference.
    pub async fn release(&self, image_ref: &str, holder: &str) -> Result<()> {
        let should_stop = {
            let instances = self.instances.read().await;
            let Some(inst) = instances.get(image_ref) else {
                return Ok(());
            };
            let remaining = inst.release_holder(holder);
            if remaining > 0
                && let Err(e) = self.persist_instance_record(inst, true).await
            {
                warn!(image_ref, error = %e, "failed to persist daemon record");
            }
            remaining == 0
        };
        if should_stop {
            self.teardown_if_unreferenced(image_ref).await;
        }
        Ok(())
    }

    /// `teardown_unheld` under the image's start lock.
    async fn teardown_if_unreferenced(&self, image_ref: &str) -> bool {
        let start_lock = self.start_lock(image_ref).await;
        let _guard = start_lock.lock().await;
        self.teardown_unheld(image_ref).await
    }

    /// Tear down the unheld daemons kept while their mount was in use, if it is free now.
    pub async fn retry_kept_daemons(&self) {
        let kept: Vec<String> = self.kept_unheld.lock().unwrap().iter().cloned().collect();
        for image_ref in kept {
            if self.teardown_if_unreferenced(&image_ref).await {
                info!(image_ref, "stopped unheld nydus daemon; its mount is free");
            }
        }
    }

    /// Stop, unmount and persist as stopped the daemon for `image_ref` if its
    /// refcount is still zero. Returns whether it was torn down.
    ///
    /// The instance leaves the map under the write lock, so no acquire can
    /// reach it afterwards; the stop itself runs on the blocking pool with no
    /// instances lock held. The caller holds the per-image start lock
    /// throughout, so a concurrent ensure cannot start a daemon over (and
    /// adopt) the mount being torn down. The failover state is cleared only
    /// after the unmount.
    ///
    /// A fanotify daemon whose mount is still in use stays, unheld, and
    /// `retry_kept_daemons` tries again: reads through a mount nobody serves
    /// return unfilled holes. An open file makes the unmount fail; an overlay
    /// does not (it holds its own clone of the mount), so the mount table is
    /// searched for overlays first. Bind mounts of the image, as read-only
    /// views have, and lazily detached overlays are not detected.
    async fn teardown_unheld(&self, image_ref: &str) -> bool {
        let inst = {
            let mut instances = self.instances.write().await;
            match instances.get(image_ref) {
                Some(inst) if inst.refcount.load(Ordering::SeqCst) == 0 => {
                    let in_use = match overlay_refs_of(&inst.mountpoint) {
                        Ok(overlays) if overlays > 0 && is_fanotify_mount(&inst.mountpoint) => {
                            Some(format!("{overlays} overlays use it"))
                        }
                        Ok(_) => None,
                        Err(e) => Some(format!("cannot read the mount table: {e}")),
                    };
                    if let Some(reason) = in_use {
                        self.keep_unheld(image_ref, &reason);
                        return false;
                    }
                    instances.remove(image_ref)
                }
                _ => None,
            }
        };
        let Some(inst) = inst else {
            self.kept_unheld.lock().unwrap().remove(image_ref);
            return false;
        };
        let stopping = inst.clone();
        let unmounted = blocking::unblock(move || {
            unmount_free_fanotify(&stopping)?;
            let stopped = stop_instance(&stopping);
            // Close the stopped daemon's cache files: a retained stage keeps no fd open.
            nydus_storage::factory::BLOB_FACTORY.gc(None);
            Ok::<_, io::Error>(stopped)
        })
        .await;
        match unmounted {
            Ok(Ok(())) => {}
            Ok(Err(e)) => warn!(image_ref, error = %e, "failed to stop nydus daemon cleanly"),
            Err(e) => {
                self.keep_unheld(image_ref, &format!("cannot unmount it: {e}"));
                self.instances
                    .write()
                    .await
                    .insert(image_ref.to_string(), inst);
                return false;
            }
        }
        self.kept_unheld.lock().unwrap().remove(image_ref);
        inst.released_at.store(unix_now(), Ordering::SeqCst);
        if let Err(e) = self.persist_instance_record(&inst, false).await {
            warn!(image_ref, error = %e, "failed to persist stopped daemon record");
        }
        // Fully torn down: a preserved fd or state blob left behind would
        // revive a daemon nobody references on the next start.
        self.clear_failover_state(&slug_for(image_ref));
        // Dropping the daemon closes its blob caches, which waits for their worker threads.
        blocking::unblock(move || drop(inst)).await;
        true
    }

    /// Note that `teardown_unheld` kept the daemon of `image_ref`; logged once until it is gone.
    fn keep_unheld(&self, image_ref: &str, reason: &str) {
        if self
            .kept_unheld
            .lock()
            .unwrap()
            .insert(image_ref.to_string())
        {
            warn!(
                image_ref,
                reason, "keeping a nydus daemon no snapshot holds until its mount is free"
            );
        }
    }

    /// Evict the retained stage of `record`, a stopped daemon record the retention policy chose:
    /// remove `daemons/<slug>/`, keeping the record. Runs under the image's start lock and
    /// re-checks there that no daemon serves the image, that the record on disk is still `record`
    /// (not live, same `updated_at`) and that nothing is mounted under the dir, so a start that
    /// came first keeps its stage. Returns whether the dir was removed.
    pub async fn evict_retained(&self, record: &DaemonStatusRecord) -> Result<bool> {
        if record.live || slug_for(&record.image_ref) != record.slug {
            return Ok(false);
        }
        let start_lock = self.start_lock(&record.image_ref).await;
        let _guard = start_lock.lock().await;
        if self.instances.read().await.contains_key(&record.image_ref) {
            return Ok(false);
        }
        let path = self.record_path(&record.slug);
        let dir = self.daemons_root().join(&record.slug);
        let updated_at = record.updated_at;
        blocking::unblock(move || {
            let current: DaemonStatusRecord = match fs::read(&path) {
                Ok(bytes) => serde_json::from_slice(&bytes)
                    .with_context(|| format!("failed to decode {}", path.display()))?,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
                Err(e) => {
                    return Err(e).with_context(|| format!("failed to read {}", path.display()));
                }
            };
            if current.live || current.updated_at != updated_at {
                return Ok(false);
            }
            if mounted_under(&dir).context("failed to read the mount table")? {
                warn!(dir = %dir.display(), "a retained stage has a mount under it; not evicting it");
                return Ok(false);
            }
            // Close cache files a stopped daemon may still hold, or the removal frees nothing.
            nydus_storage::factory::BLOB_FACTORY.gc(None);
            nydus_storage::cache::release_lenders_under(&dir);
            let removed = fs::remove_dir_all(&dir);
            // Again, for a lender a borrower opened while the dir was being removed.
            nydus_storage::cache::release_lenders_under(&dir);
            match removed {
                Ok(()) => Ok(true),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
                Err(e) => Err(e).with_context(|| format!("failed to remove {}", dir.display())),
            }
        })
        .await
    }

    /// Of `stopped`, stopped records whose daemon dir was gone when they were read, delete those
    /// idle longer than [`RECORD_MAX_IDLE`] and the oldest beyond [`RECORD_MAX_STOPPED`], each
    /// under its image's start lock after reading it and checking its dir again. Returns how many
    /// were deleted.
    pub async fn prune_stopped_records(
        &self,
        mut stopped: Vec<DaemonStatusRecord>,
        now: i64,
    ) -> usize {
        let daemons = self.daemons_root();
        stopped.sort_by_key(|r| std::cmp::Reverse(r.updated_at));
        let cutoff = now.saturating_sub(RECORD_MAX_IDLE.as_secs() as i64);
        let mut pruned = 0;
        for (i, record) in stopped.iter().enumerate() {
            if (i < RECORD_MAX_STOPPED && record.updated_at >= cutoff)
                || slug_for(&record.image_ref) != record.slug
            {
                continue;
            }
            let start_lock = self.start_lock(&record.image_ref).await;
            let _guard = start_lock.lock().await;
            let path = self.record_path(&record.slug);
            let unchanged = fs::read(&path)
                .ok()
                .and_then(|b| serde_json::from_slice::<DaemonStatusRecord>(&b).ok())
                .is_some_and(|r| !r.live && r.updated_at == record.updated_at);
            if unchanged && !daemons.join(&record.slug).exists() {
                match fs::remove_file(&path) {
                    Ok(()) => pruned += 1,
                    Err(e) => {
                        warn!(path = %path.display(), error = %e, "failed to prune a daemon record")
                    }
                }
            }
        }
        pruned
    }

    /// Clamp daemon refcounts down to the holders that actually exist.
    ///
    /// `observed` maps image refs to the snapshot keys that would release them
    /// on `remove()` — built by the reconciler from the snapshot store with
    /// the exact resolution `remove()` uses. Restart ballast (refcounts
    /// restored from records for holders that disappeared while the
    /// snapshotter was down) otherwise inflates monotonically and pins
    /// daemons forever. Shrink-only by design: the target floors at the
    /// in-memory holder count and unhealthy daemons are skipped.
    ///
    /// `snapshots` holds every key of the store listing `observed` was built
    /// from, and `listed_at` is a time before that listing began. The only
    /// holders dropped are keys last acquired before `listed_at` that
    /// `snapshots` lacks (see `DaemonInstance::holders`). A key acquired since
    /// may belong to a snapshot the listing is too old to contain, and a listed
    /// snapshot that does not resolve to this daemon may belong to a `Prepare`
    /// that has not stamped it yet: both are kept. The caller passes a listing
    /// only when the whole of it resolved.
    ///
    /// A healthy daemon whose target is zero — no tracked and no observed
    /// holder — is torn down exactly as `release()` would have: no `remove()`
    /// will ever reach it, so it would otherwise live forever. This includes a
    /// daemon pre-warmed through `spawn_instance` that no snapshot has
    /// acquired by the next pass. The teardown re-checks the refcount under
    /// the write lock, so a daemon acquired in between is kept.
    pub async fn reconcile_refcounts(
        &self,
        observed: &HashMap<String, HashSet<String>>,
        snapshots: &HashSet<String>,
        listed_at: Instant,
    ) -> RefcountReconReport {
        let mut report = RefcountReconReport::default();
        let instances = self.instances.write().await;
        let mut unheld = Vec::new();
        for (image_ref, inst) in instances.iter() {
            report.checked += 1;
            if !is_healthy_state(inst.daemon.get_state()) {
                continue;
            }
            let tracked = {
                let mut holders = inst.holders.lock().unwrap();
                holders.retain(|key, acquired| *acquired >= listed_at || snapshots.contains(key));
                holders.len()
            };
            let observed_holders = observed.get(image_ref).map_or(0, |keys| keys.len());
            let target = tracked.max(observed_holders);
            if target == 0 {
                unheld.push(image_ref.clone());
            }
            let before = inst.refcount.load(Ordering::SeqCst);
            if before > target {
                inst.refcount.store(target, Ordering::SeqCst);
                if let Err(e) = self.persist_instance_record(inst, true).await {
                    warn!(image_ref, error = %e, "failed to persist reconciled daemon record");
                }
                warn!(
                    image_ref,
                    before,
                    after = target,
                    tracked_holders = tracked,
                    observed_holders,
                    "clamped leaked daemon refcount to the observed holder set"
                );
                report.clamped += 1;
                report.corrections.push(RefcountCorrection {
                    image_ref: image_ref.clone(),
                    slug: slug_for(image_ref),
                    before,
                    after: target,
                    tracked_holders: tracked,
                    observed_holders,
                });
            }
        }
        drop(instances);
        for image_ref in unheld {
            if self.teardown_if_unreferenced(&image_ref).await {
                info!(image_ref, "stopped nydus daemon that no snapshot holds");
                report.stopped += 1;
            }
        }
        report
    }

    /// Record that `slug` has a fd parked in systemd's store and warn when our
    /// contribution approaches the unit's `FileDescriptorStoreMax` — beyond the
    /// cap systemd silently drops FDSTORE messages and failover quietly stops
    /// arming for new daemons.
    fn note_parked_slug(&self, slug: &str) {
        let mut parked = self.parked_slugs.lock().unwrap();
        parked.insert(slug.to_string());
        let threshold = self.config.snapshotter.daemon.fdstore_warn_threshold;
        if threshold > 0 && parked.len() >= threshold {
            warn!(
                parked = parked.len(),
                threshold,
                "parked fd count is approaching the systemd FileDescriptorStoreMax; \
                 raise the unit's limit or failover will silently stop arming"
            );
        }
    }

    /// Number of fds currently parked in systemd's store (our accounting).
    pub fn parked_fd_count(&self) -> usize {
        self.parked_slugs.lock().unwrap().len()
    }

    /// Cache slugs that must never be garbage-collected: every in-memory
    /// instance plus every live persisted record. Records count because a
    /// crash-restart gap must not expose a rebuildable daemon's blobs to a
    /// concurrently-ticking GC. So does every image whose start lock is held: a
    /// daemon being (re)started opens its cache files before it is inserted or
    /// recorded live, and evicting a data file under it while its chunk map
    /// survives would serve the recreated sparse file's holes as data.
    ///
    /// The steps are ordered so a start finishing meanwhile is still caught: it
    /// inserts and records itself live before releasing its lock, and the
    /// records are read after the locks. Callers run the GC pass without
    /// awaiting after this returns, so no start begins in between on the
    /// supervisor's runtime thread.
    ///
    /// An error when the records cannot all be read: the cache file of a daemon
    /// known only by its record is its EROFS device, so a GC pass must not run
    /// without that record.
    pub async fn protected_cache_slugs(&self) -> Result<HashSet<String>> {
        let mut protected: HashSet<String> = {
            let instances = self.instances.read().await;
            instances
                .keys()
                .map(|image_ref| slug_for(image_ref))
                .collect()
        };
        for (image_ref, lock) in self.start_locks.lock().await.iter() {
            if lock.try_lock().is_none() {
                protected.insert(slug_for(image_ref));
            }
        }
        let read = self
            .try_read_persisted_records()
            .context("failed to read the daemon records")?;
        if !read.complete() {
            bail!(
                "{} daemon records cannot be read and {} cannot be decoded; \
                 the cache slugs they protect are unknown",
                read.unreadable,
                read.undecodable
            );
        }
        for record in read.records {
            if record.live {
                protected.insert(record.slug);
            }
        }
        Ok(protected)
    }

    /// Mark the `auto-accel/<slug>` work dir in use until the returned hold drops. A Prepare
    /// takes it before staging the sidecar and keeps it until its daemon is inserted and
    /// recorded live (or failed to start), so the sidecar sweep sees a daemon still starting.
    pub fn hold_accel_work_dir(&self, slug: &str) -> AccelWorkDirHold {
        *self
            .accel_holds
            .lock()
            .unwrap()
            .entry(slug.to_string())
            .or_default() += 1;
        AccelWorkDirHold {
            holds: self.accel_holds.clone(),
            slug: slug.to_string(),
        }
    }

    /// Rename the `auto-accel/<slug>` work dir `dir` to `trash` unless a Prepare holds it or an
    /// in-memory instance serves it. Decided and renamed under the holds lock, which
    /// [`Self::hold_accel_work_dir`] takes before a Prepare stages, so a Prepare either holds it
    /// first and keeps it, or stages a fresh dir after the rename. Returns whether it was renamed.
    pub fn detach_accel_work_dir(&self, slug: &str, dir: &Path, trash: &Path) -> io::Result<bool> {
        let holds = self.accel_holds.lock().unwrap();
        if holds.contains_key(slug) {
            return Ok(false);
        }
        // A start drops its hold only after inserting its instance.
        let Some(instances) = self.instances.try_read() else {
            return Ok(false);
        };
        if instances
            .values()
            .any(|i| crate::layout::accel_slug(&i.bootstrap) == Some(slug))
        {
            return Ok(false);
        }
        fs::rename(dir, trash)?;
        drop(instances);
        drop(holds);
        Ok(true)
    }

    /// Whether a mount other than `hold`'s own Prepare uses its work dir: another Prepare holds
    /// it too, or a live daemon serves it. True when the records cannot all be read.
    pub async fn accel_work_dir_used_by_others(&self, hold: &AccelWorkDirHold) -> bool {
        if self
            .accel_holds
            .lock()
            .unwrap()
            .get(&hold.slug)
            .is_some_and(|&n| n > 1)
        {
            return true;
        }
        self.live_accel_slugs(false)
            .await
            .is_none_or(|live| live.contains(&hold.slug))
    }

    /// Slugs of the `auto-accel/<slug>` work dirs a live daemon serves (an in-memory instance or
    /// a live record), plus with `starting` the held ones ([`Self::hold_accel_work_dir`]).
    /// `None` when the records cannot all be read: any of them may be such a daemon.
    ///
    /// The holds are read first, then the records and instances: a Prepare inserts and records
    /// its daemon before it drops its hold, so one that finishes meanwhile is seen.
    pub async fn live_accel_slugs(&self, starting: bool) -> Option<HashSet<String>> {
        let mut slugs: HashSet<String> = if starting {
            self.accel_holds.lock().unwrap().keys().cloned().collect()
        } else {
            HashSet::new()
        };
        let records = self.complete_daemon_records().await?;
        slugs.extend(
            records
                .iter()
                .filter(|r| r.live)
                .filter_map(|r| crate::layout::accel_slug(&r.bootstrap))
                .map(str::to_string),
        );
        Some(slugs)
    }

    /// Probe every live daemon instance's mountpoint and report which mounts
    /// are dead from a consumer's point of view.
    ///
    /// Every mount must serve one byte of file data on a dedicated thread
    /// bounded by `timeout`: a directory listing comes from the bootstrap alone
    /// and passes even when every data read fails (a FUSE daemon whose backend
    /// is unreachable, an EROFS mount whose data devices are missing). A
    /// daemonless fuse mount either errors (`ENOTCONN`) or hangs, both reported
    /// dead. Kernel (EROFS) mounts also need a healthy handler state. An
    /// instance whose mountpoint has nothing mounted at all is dead outright.
    ///
    /// The blocking waits run through `blocking::unblock`, never on the compio
    /// reactor. A probe that times out leaves its thread behind (a D-state
    /// read cannot be cancelled); its `probes_in_flight` marker stays until
    /// the read returns, and prevents re-probing that slug until then or until
    /// a full backoff window (`5 * timeout`) has passed.
    ///
    /// One pass runs at a time: a caller arriving while a pass runs waits for
    /// it and returns its report instead of probing again. An instance torn
    /// down while the pass runs is not reported dead, since its mount is gone
    /// on purpose.
    pub async fn probe_mount_health(&self, timeout: Duration) -> MountHealthReport {
        let Some(_pass) = self.probe_pass.try_lock() else {
            drop(self.probe_pass.lock().await);
            return self.last_mount_health().unwrap_or_default();
        };

        let instances: Vec<_> = {
            let map = self.instances.read().await;
            map.iter()
                .map(|(image_ref, inst)| {
                    (
                        slug_for(image_ref),
                        image_ref.clone(),
                        inst.mountpoint.clone(),
                        inst.daemon.get_state(),
                        inst.daemon.clone(),
                    )
                })
                .collect()
        };

        let mut report = MountHealthReport::default();
        for (slug, image_ref, mountpoint, state, daemon) in instances {
            let fstype = mount_fstype_at(&mountpoint);
            let started = Instant::now();
            let state_str = format!("{state:?}");
            let state_ok = is_healthy_state(state);
            let (healthy, error) = match fstype.as_deref() {
                None => (false, Some("nothing mounted at the mountpoint".to_string())),
                Some(t) if !t.contains("fuse") && !state_ok => {
                    (false, Some(format!("daemon state {state_str}")))
                }
                Some(_) => {
                    if self.probe_backoff_active(&slug, timeout) {
                        (false, Some("previous probe still hung".to_string()))
                    } else {
                        let marker = InFlightMarker::insert(&self.probes_in_flight, &slug);
                        match probe_with_timeout(
                            mountpoint.clone(),
                            timeout,
                            read_data_probe,
                            marker,
                        )
                        .await
                        {
                            ProbeOutcome::Ok => (true, None),
                            ProbeOutcome::Error(e) => (false, Some(e)),
                            ProbeOutcome::TimedOut => {
                                self.probe_timeouts_total.fetch_add(1, Ordering::Relaxed);
                                (false, Some(format!("probe timed out after {timeout:?}")))
                            }
                        }
                    }
                }
            };
            if !healthy {
                if !self.is_current_daemon(&image_ref, &daemon).await {
                    continue;
                }
                report.dead += 1;
            }
            report.results.push(MountProbeResult {
                affected_overlays: overlay_refs_of(&mountpoint).unwrap_or(0),
                slug,
                image_ref,
                mountpoint,
                fstype,
                healthy,
                error,
                latency_ms: started.elapsed().as_millis() as u64,
                probed_at: unix_now(),
            });
        }
        report.probed = report.results.len();
        *self.last_mount_health.lock().unwrap() = Some(report.clone());
        report
    }

    /// Whether `daemon` is still the instance registered for `image_ref`, i.e.
    /// it was neither released nor replaced since the caller looked it up.
    async fn is_current_daemon(&self, image_ref: &str, daemon: &Arc<dyn NydusDaemon>) -> bool {
        self.instances
            .read()
            .await
            .get(image_ref)
            .is_some_and(|inst| Arc::ptr_eq(&inst.daemon, daemon))
    }

    fn probe_backoff_active(&self, slug: &str, timeout: Duration) -> bool {
        let mut in_flight = self.probes_in_flight.lock().unwrap();
        match in_flight.get(slug) {
            Some(since) if since.elapsed() < timeout.saturating_mul(5) => true,
            Some(_) => {
                in_flight.remove(slug);
                false
            }
            None => false,
        }
    }

    /// Most recent mount-health report, if a probe pass has run.
    pub fn last_mount_health(&self) -> Option<MountHealthReport> {
        self.last_mount_health.lock().unwrap().clone()
    }

    /// Total probes that timed out since startup.
    pub fn mount_probe_timeouts_total(&self) -> u64 {
        self.probe_timeouts_total.load(Ordering::Relaxed)
    }

    /// Evict the parked fd and delete the on-disk failover state for `slug` —
    /// call whenever an instance is torn down for good (released to zero,
    /// replaced, or terminally failed) so a successor cannot adopt a stale
    /// generation. Log-only on failure; both halves are idempotent.
    fn clear_failover_state(&self, slug: &str) {
        if let Err(e) = crate::fdstore::remove_fd(slug) {
            warn!(slug, error = %e, "failed to evict preserved fd from the systemd fd store");
        }
        self.parked_slugs.lock().unwrap().remove(slug);
        let state_path = self.failover_state_path(slug);
        if let Err(e) = fs::remove_file(&state_path)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            warn!(slug, error = %e, "failed to remove failover state blob");
        }
    }

    /// With borrowing on, name the backend the caches in `dir` are filled from
    /// ([`BORROW_IDENTITY_FILE`]), once: caches borrow only from dirs naming the same one. A
    /// registry is named by scheme, host and repository, and the auto-accel content-store
    /// backend by the content store's root; other backends get no name, so their caches neither
    /// lend nor borrow. Failing to write the name only leaves borrowing off for `dir`.
    fn write_borrow_identity(&self, dir: &Path, backend: &BackendConfigV2) {
        if !self.config.snapshotter.cache.borrow {
            return;
        }
        let path = dir.join(BORROW_IDENTITY_FILE);
        if fs::symlink_metadata(&path).is_ok() {
            return;
        }
        let identity = match backend.backend_type.as_str() {
            "registry" => backend
                .registry
                .as_ref()
                .map(|r| format!("registry {}://{}/{}", r.scheme, r.host, r.repo)),
            "localfs" => fs::canonicalize(self.config.snapshotter.containerd.content_root())
                .ok()
                .map(|root| format!("content-store {}", root.display())),
            _ => None,
        };
        let Some(identity) = identity else {
            return;
        };
        let tmp = dir.join(format!("{BORROW_IDENTITY_FILE}.tmp"));
        if let Err(e) = fs::write(&tmp, identity).and_then(|()| fs::rename(&tmp, &path)) {
            warn!(dir = %dir.display(), error = %e, "cannot name the backend of a cache dir; it will not borrow");
        }
    }

    /// The blob list of the fanotify daemon `slug`: its staged bootstrap, with the blobs read
    /// from `backend`. Only a staged node view, whose fingerprints this node computed, is given
    /// the page cache sharing domain.
    fn fanotify_blob_list(
        &self,
        slug: &str,
        backend: BackendConfigV2,
    ) -> Result<serde_json::Value> {
        let daemon_root = self.daemons_root().join(slug);
        let stage_dir = daemon_root.join("stage");
        let domain = if stage_dir.join(VIEW_SOURCE_RECORD).is_file() {
            self.inode_share_domain()
        } else {
            None
        };
        self.write_borrow_identity(&stage_dir, &backend);
        let entry = build_fanotify_blob_cache_entry(
            backend,
            &stage_dir,
            &daemon_root.join("mnt"),
            slug,
            &stage_dir.join("bootstrap"),
            domain,
            file_cache_options(&self.config),
        )?;
        Ok(serde_json::json!({ "blobs": [entry] }))
    }

    /// The page cache sharing domain mounts join, when the configuration and the kernel
    /// self-test allow sharing.
    fn inode_share_domain(&self) -> Option<String> {
        inode_share_domain(
            self.config.snapshotter.features.erofs_inode_share,
            crate::probe::erofs_inode_share_fix_detected,
        )
    }

    /// Start time `rebuild_from_records` asks systemd for before rebuilding the record of
    /// `bootstrap`: the sum of the bounded waits of one start, which are the node-view build
    /// (`node_view_timeout` of the bootstrap's size), a fanotify start reopening its cache files
    /// (`reopen_timeout_secs`) and the wait for the daemon to run (`startup_timeout`). Hashing,
    /// staging and mount syscalls have no timeout of their own; they block only on the local
    /// disk.
    fn rebuild_budget(&self, bootstrap: &Path) -> Duration {
        let size = fs::metadata(bootstrap).map_or(0, |m| m.len());
        self.config.snapshotter.cache.node_view_timeout(size) + self.takeover_budget()
    }

    /// Start time `restore_from_store` asks systemd for before taking over one preserved fd: the
    /// bounded waits of a takeover, which are a fanotify takeover reopening its cache files
    /// (`reopen_timeout_secs`) and the wait for the adopted daemon to run (`startup_timeout`).
    fn takeover_budget(&self) -> Duration {
        self.reopen_budget() + self.startup_timeout
    }

    /// The cache-file reopen wait of a fanotify start; zero where fanotify does not exist.
    fn reopen_budget(&self) -> Duration {
        if !cfg!(target_os = "linux") {
            return Duration::ZERO;
        }
        // `validate` refuses an invalid value; an unvalidated one falls back to the default.
        config_builder::file_cache_options(&self.config)
            .reopen_timeout()
            .unwrap_or(Duration::from_secs(nydus_api::DEFAULT_REOPEN_TIMEOUT_SECS))
    }

    /// How this node runs `nydus-image node-view`: the auto-zran converter's binary and
    /// confinement, at normal priority since the image's first mount waits for it. `build_view`
    /// sets the writable dir.
    fn node_viewer(&self) -> NodeViewer {
        NodeViewer {
            tool: crate::local_accel::LocalAccelConfig {
                sched: crate::local_accel::SchedClass::Normal,
                ..crate::auto_zran::local_accel_config(
                    &self.config.snapshotter.auto_zran,
                    Path::new(""),
                )
            },
            cache: self.config.snapshotter.cache.clone(),
        }
    }

    /// The backend the fanotify daemon of `image_ref` reads `bootstrap`'s blobs from: an
    /// auto-accel sidecar's localfs backend dir, or else the configured pull backend with
    /// whatever credentials the runtime auth store holds for the image at this moment. Saved
    /// upgrade states carry no credentials, so every takeover and heal rebuilds the blob list
    /// through this.
    ///
    /// `had_auth` says the daemon being replaced fetched with credentials. Finding none now
    /// (an expired entry, or a store not yet repopulated after a restart) leaves every uncached
    /// read failing with EIO, so it is logged.
    fn fanotify_backend_for(
        &self,
        image_ref: &str,
        bootstrap: &Path,
        had_auth: bool,
    ) -> Result<BackendConfigV2> {
        if let Some(dir) = Self::accel_backend_for(bootstrap) {
            return Ok(localfs_backend(&dir));
        }
        let parsed = parse_image_ref(image_ref)
            .with_context(|| format!("invalid image reference '{image_ref}'"))?;
        let backend = build_backend_config(&self.config, &parsed, self.resolve_auth(&parsed))?;
        if had_auth && backend.registry.as_ref().is_some_and(|r| r.auth.is_none()) {
            warn!(
                image_ref,
                "no registry credentials for an image that was fetched with them; reads of \
                 uncached data fail until credentials for it arrive"
            );
        }
        Ok(backend)
    }

    /// The auto-accel backend dir for `bootstrap`, when the bootstrap is a
    /// stage bootstrap (`<id>/stage/bootstrap`) with the localfs backend dir
    /// beside it. `None` means a registry-shaped bootstrap. Any `<id>` is
    /// taken, not only `auto-accel/<id>`: the root-only fanotify tests lay a
    /// sidecar out elsewhere and rely on this routing.
    fn accel_backend_for(bootstrap: &Path) -> Option<PathBuf> {
        crate::layout::stage_work_dir(bootstrap)
            .map(|work_dir| work_dir.join("backend"))
            .filter(|b| b.is_dir())
    }

    /// Start (or restart) the daemon for a persisted record's identity,
    /// routing auto-accel bootstraps through the node-local content-store
    /// path and everything else through the registry path, which picks the
    /// driver again (see `start_instance`). Chunk fetches for k3s
    /// airgap-preloaded images have no upstream to fall back to, so the
    /// routing must survive restarts and recoveries alike.
    async fn start_instance_for_record(
        &self,
        image_ref: &str,
        bootstrap: &Path,
        driver_override: Option<FsDriverType>,
    ) -> Result<Arc<DaemonInstance>> {
        match Self::accel_backend_for(bootstrap) {
            Some(backend_dir) => {
                self.start_fanotify_instance(
                    image_ref,
                    bootstrap,
                    localfs_backend(&backend_dir),
                    driver_override,
                    None,
                )
                .await
            }
            None => {
                self.start_instance(image_ref, bootstrap, driver_override)
                    .await
            }
        }
    }

    /// Heal, whenever the runtime auth store receives credentials, the fanotify daemons that
    /// lack credentials their image needs (`DaemonInstance::missing_auth`). The pass runs on
    /// its own thread, after `AUTH_HEAL_DEBOUNCE`, so the store's writer (the
    /// `PUT /api/v1/auth` handler) returns at once and a burst of updates costs one pass.
    pub fn heal_on_auth_updates(self: &Arc<Self>) {
        let supervisor = Arc::downgrade(self);
        auth::on_runtime_auth_update(move || {
            let Some(supervisor) = supervisor.upgrade() else {
                return;
            };
            if supervisor.auth_heal_pending.swap(true, Ordering::AcqRel) {
                return;
            }
            let spawned = std::thread::Builder::new()
                .name("auth-heal".into())
                .spawn(move || {
                    std::thread::sleep(AUTH_HEAL_DEBOUNCE);
                    supervisor.auth_heal_pending.store(false, Ordering::Release);
                    match compio::runtime::Runtime::new() {
                        Ok(runtime) => {
                            runtime.block_on(supervisor.heal_daemons_missing_auth());
                        }
                        Err(e) => {
                            warn!(error = %e, "no runtime for healing daemons that lack credentials")
                        }
                    }
                });
            if let Err(e) = spawned {
                warn!(error = %e, "failed to start healing daemons that lack credentials");
            }
        });
    }

    /// Heal in place every fanotify daemon that lacks credentials its image needs, once the
    /// runtime auth store holds some for it. A daemon built with credentials is never touched,
    /// so refreshing them churns nothing. Returns the number healed.
    pub async fn heal_daemons_missing_auth(&self) -> usize {
        let _pass = self.auth_heal_pass.lock().await;
        let candidates: Vec<String> = self
            .instances
            .read()
            .await
            .iter()
            .filter(|(_, inst)| inst.missing_auth)
            .map(|(image_ref, _)| image_ref.clone())
            .collect();
        let mut healed = 0;
        for image_ref in candidates {
            let has_auth = parse_image_ref(&image_ref)
                .is_some_and(|parsed| self.resolve_auth(&parsed).is_some());
            if !has_auth {
                continue;
            }
            let start_lock = self.start_lock(&image_ref).await;
            let _guard = start_lock.lock().await;
            // Before the instance leaves the map: a refused heal must find it there.
            if self.refuse_when_shutting_down().is_err() {
                break;
            }
            let old = {
                let mut instances = self.instances.write().await;
                match instances.get(&image_ref) {
                    Some(inst) if inst.missing_auth && is_fanotify_mount(&inst.mountpoint) => {
                        instances.remove(&image_ref)
                    }
                    _ => None,
                }
            };
            let Some(old) = old else { continue };
            let replacement = match self.heal_fanotify_in_place(&old).await {
                Ok(new) => {
                    info!(
                        image_ref,
                        "healed a fanotify daemon with the registry credentials it lacked"
                    );
                    healed += 1;
                    self.auth_heals.fetch_add(1, Ordering::Relaxed);
                    new
                }
                Err(e) => {
                    warn!(
                        image_ref,
                        error = format!("{e:#}"),
                        "failed to heal a fanotify daemon that lacks registry credentials"
                    );
                    old
                }
            };
            if let Err(e) = self.persist_instance_record(&replacement, true).await {
                warn!(image_ref, error = %e, "failed to persist daemon record");
            }
            self.instances.write().await.insert(image_ref, replacement);
        }
        healed
    }

    /// Reconciler hook: re-check daemon health and restart failed instances.
    pub async fn recover(&self) -> Result<DaemonRecoveryReport> {
        let candidates = {
            let instances = self.instances.read().await;
            instances
                .iter()
                .filter_map(|(image_ref, inst)| {
                    let state = inst.daemon.get_state();
                    (!is_healthy_state(state)).then(|| image_ref.clone())
                })
                .collect::<Vec<_>>()
        };

        let mut report = DaemonRecoveryReport {
            checked: candidates.len(),
            ..DaemonRecoveryReport::default()
        };
        if candidates.is_empty() {
            return Ok(report);
        }

        let mut instances = self.instances.write().await;
        for image_ref in candidates {
            // No replacement could start: leave the daemon for the successor process.
            if self.shutting_down.load(Ordering::SeqCst) {
                break;
            }
            // Flap guard: a daemon we just recovered gets a full window to
            // settle before another restart is considered.
            {
                let mut recent = self.recent_recoveries.lock().unwrap();
                recent.retain(|_, at| at.elapsed() < RECOVERY_FLAP_WINDOW);
                if recent.contains_key(&image_ref) {
                    debug!(image_ref, "skipping recovery; recovered too recently");
                    continue;
                }
            }
            let Some(old) = instances.get(&image_ref) else {
                continue;
            };
            // Re-check under the write lock: the daemon may have healed
            // between candidate selection and now.
            if is_healthy_state(old.daemon.get_state()) {
                continue;
            }
            let Some(old) = instances.remove(&image_ref) else {
                continue;
            };
            let slug = slug_for(&image_ref);
            let before_state = format!("{:?}", old.daemon.get_state());
            let bootstrap = old.bootstrap.clone();
            let refcount = old.refcount.load(Ordering::SeqCst);
            let holders = old.holders.lock().unwrap().clone();
            warn!(image_ref, state = %before_state, "recovering unhealthy nydus daemon");

            // Consumer preservation depends on what is mounted:
            // - EROFS: the kernel mount is fine — only the handler died. A
            //   fanotify daemon is replaced on its own group (see
            //   `heal_fanotify_in_place`); any other one is stopped WITHOUT
            //   unmounting and restarted over the live mountpoint, so existing
            //   container overlays never notice.
            // - FUSE: an unhealthy daemon means the connection is already
            //   dead for consumers. Tear down fully (pop any stacked corpse
            //   layers) so the restart mounts fresh.
            let fstype = mount_fstype_at(&old.mountpoint);
            let is_erofs = fstype.as_deref() == Some("erofs");
            let heal = is_erofs && is_fanotify_mount(&old.mountpoint);
            let started = if heal {
                self.heal_fanotify_in_place(&old).await
            } else {
                if is_erofs {
                    stop_daemon_keep_mount(&old);
                } else {
                    if let Err(e) = stop_instance(&old) {
                        warn!(image_ref, error = %e, "failed to stop unhealthy daemon during recovery");
                    }
                    while mount_fstype_at(&old.mountpoint).is_some_and(|t| t.contains("fuse")) {
                        if let Err(e) = detach_mount_lazy(&old.mountpoint) {
                            warn!(image_ref, error = %e, "failed to detach dead fuse mount during recovery");
                            break;
                        }
                    }
                    self.clear_failover_state(&slug);
                }
                if let Err(e) = self.persist_instance_record(&old, false).await {
                    warn!(image_ref, error = %e, "failed to persist stopped daemon record");
                }
                self.start_instance_for_record(&image_ref, &bootstrap, old.driver_override)
                    .await
            };

            match started {
                Ok(instance) => {
                    instance.refcount.store(refcount, Ordering::SeqCst);
                    // Carry the holder set over: dropping it would turn every
                    // real holder into keyless ballast that release() can
                    // never drain.
                    *instance.holders.lock().unwrap() = holders;
                    let after_state = format!("{:?}", instance.daemon.get_state());
                    if let Err(e) = self.persist_instance_record(&instance, true).await {
                        warn!(image_ref, error = %e, "failed to persist recovered daemon record");
                    }
                    instances.insert(image_ref.clone(), instance);
                    self.recent_recoveries
                        .lock()
                        .unwrap()
                        .insert(image_ref.clone(), Instant::now());
                    report.restarted += 1;
                    report.outcomes.push(DaemonRecoveryOutcome {
                        image_ref,
                        slug,
                        status: "restarted".to_string(),
                        before_state,
                        after_state: Some(after_state),
                        error: None,
                    });
                }
                Err(e) => {
                    // A failed heal leaves the old daemon serving its group,
                    // denying reads, for the next pass to try again.
                    if heal {
                        instances.insert(image_ref.clone(), old.clone());
                    }
                    // Terminal for this pass: never leave a daemonless kernel
                    // mount serving unmarked sparse data — detach so consumers
                    // fail loudly and kubelet remounts via a fresh Prepare.
                    if is_erofs && !heal && is_mounted_at(&old.mountpoint) {
                        match detach_mount_stack(&old.mountpoint) {
                            Ok(layers) => {
                                info!(image_ref, layers, "detached mount after failed recovery")
                            }
                            Err(detach_err) => {
                                warn!(image_ref, error = %detach_err, "failed to detach mount after failed recovery")
                            }
                        }
                        self.clear_failover_state(&slug);
                    }
                    self.recent_recoveries
                        .lock()
                        .unwrap()
                        .insert(image_ref.clone(), Instant::now());
                    report.failed += 1;
                    report.outcomes.push(DaemonRecoveryOutcome {
                        image_ref,
                        slug,
                        status: "failed".to_string(),
                        before_state,
                        after_state: None,
                        error: Some(e.to_string()),
                    });
                }
            }
        }

        Ok(report)
    }

    /// Replace every live daemon according to the supplied upgrade options.
    pub async fn upgrade_instances(
        &self,
        options: DaemonUpgradeOptions,
    ) -> Result<DaemonUpgradeReport> {
        let targets = {
            let instances = self.instances.read().await;
            instances.keys().cloned().collect::<Vec<_>>()
        };
        self.upgrade_selected_instances(targets, options).await
    }

    /// Replace a daemon addressed by slug or exact image reference.
    pub async fn upgrade_instance(
        &self,
        id: &str,
        options: DaemonUpgradeOptions,
    ) -> Result<DaemonUpgradeReport> {
        let target = {
            let instances = self.instances.read().await;
            instances
                .iter()
                .find(|(image_ref, _inst)| image_ref.as_str() == id || slug_for(image_ref) == id)
                .map(|(image_ref, _inst)| image_ref.clone())
        };
        let Some(target) = target else {
            bail!("daemon {id} not found");
        };
        self.upgrade_selected_instances(vec![target], options).await
    }

    /// Snapshot of currently-live (image_ref → mountpoint) pairs. Used by the
    /// reconciler to distinguish active mounts from orphans.
    pub async fn active_mountpoints(&self) -> Vec<(String, PathBuf)> {
        let instances = self.instances.read().await;
        instances
            .iter()
            .map(|(image_ref, inst)| (image_ref.clone(), inst.mountpoint.clone()))
            .collect()
    }

    /// Return live and persisted daemon records. Live records take precedence
    /// over older persisted records with the same slug.
    pub async fn daemon_records(&self) -> Vec<DaemonStatusRecord> {
        self.with_live_records(self.read_persisted_records()).await
    }

    /// [`Self::daemon_records`] with the persisted records read on the blocking pool, or `None`
    /// when one of them cannot be read or decoded.
    pub(crate) async fn complete_daemon_records(&self) -> Option<Vec<DaemonStatusRecord>> {
        let dir = self.record_dir();
        let read = match blocking::unblock(move || read_record_dir(&dir)).await {
            Ok(read) => read,
            Err(e) => {
                warn!(error = %e, "failed to read daemon records directory");
                return None;
            }
        };
        self.note_record_read(&read);
        if !read.complete() {
            return None;
        }
        Some(self.with_live_records(read.records).await)
    }

    async fn with_live_records(
        &self,
        mut records: Vec<DaemonStatusRecord>,
    ) -> Vec<DaemonStatusRecord> {
        let instances = self.instances.read().await;
        for inst in instances.values() {
            let live = self.record_for_instance(inst, true);
            if let Some(existing) = records.iter_mut().find(|r| r.slug == live.slug) {
                *existing = live;
            } else {
                records.push(live);
            }
        }
        records.sort_by(|a, b| a.slug.cmp(&b.slug));
        records
    }

    /// Return one daemon record by slug or exact image reference.
    pub async fn daemon_record(&self, id: &str) -> Option<DaemonStatusRecord> {
        self.daemon_records()
            .await
            .into_iter()
            .find(|record| record.slug == id || record.image_ref == id)
    }

    /// Persist records for every live daemon. Backs the system-controller
    /// checkpoint API; failover restore pairs these records with fds preserved
    /// in systemd's store.
    pub async fn checkpoint_records(&self) -> Result<Vec<DaemonStatusRecord>> {
        let instances = self.instances.read().await;
        let mut records = Vec::with_capacity(instances.len());
        for inst in instances.values() {
            self.persist_instance_record(inst, true).await?;
            records.push(self.record_for_instance(inst, true));
        }
        Ok(records)
    }

    /// Snapshot of currently-live per-daemon directory slugs (relative to
    /// `{root}/daemons/`). Used to detect stale daemon state directories left
    /// over from prior snapshotter runs.
    pub async fn active_slugs(&self) -> std::collections::HashSet<String> {
        let instances = self.instances.read().await;
        instances.keys().map(|r| slug_for(r)).collect()
    }

    /// Root directory under which per-daemon state lives (`{root}/daemons/`).
    pub fn daemons_root(&self) -> PathBuf {
        self.config.snapshotter.root.join("daemons")
    }

    /// Name of the subdirectory of [`Self::daemons_root`] that holds persisted
    /// [`DaemonStatusRecord`] JSONs. It is not a per-image slug directory, so
    /// the reconciler's stale-daemon-dir sweep must never remove it — failover
    /// restore pairs these records with preserved fds after a crash.
    pub const RECORDS_DIRNAME: &'static str = "records";

    /// Unmount every running instance. Called on graceful shutdown without an fd store, where
    /// each fanotify group closes with this process: a mount left up reads unfilled data as zeros.
    ///
    /// Refuses new starts and waits out those under way first, as `preserve_for_failover` does,
    /// so no daemon starts after the stop. Stops every daemon at once: a busy fanotify mount is
    /// retried for about 10 s, and all of them together stay well inside a 30 s stop timeout. A
    /// mount still up afterwards keeps its record live, so the next start re-arms it.
    pub async fn shutdown_all(&self) {
        self.refuse_new_starts().await;
        let drained: Vec<_> = self.instances.write().await.drain().collect();
        let stopped = blocking::unblock(move || {
            std::thread::scope(|scope| {
                let stopping: Vec<_> = drained
                    .into_iter()
                    .map(|(image_ref, inst)| {
                        scope.spawn(move || {
                            info!(image_ref, "shutting down nydus daemon");
                            if let Err(e) = stop_unreferenced_instance(&inst) {
                                warn!(image_ref, error = %e, "shutdown_all: failed to stop daemon");
                            }
                            let mounted = is_mounted_at(&inst.mountpoint);
                            (image_ref, inst, mounted)
                        })
                    })
                    .collect();
                stopping
                    .into_iter()
                    .map(|stop| stop.join().unwrap())
                    .collect::<Vec<_>>()
            })
        })
        .await;
        for (image_ref, inst, mounted) in stopped {
            if mounted {
                error!(
                    image_ref,
                    mountpoint = %inst.mountpoint.display(),
                    "a mount outlived the shutdown of its daemon; the next start re-arms it"
                );
            }
            if let Err(e) = self.persist_instance_record(&inst, mounted).await {
                warn!(image_ref, error = %e, "failed to persist stopped daemon record");
            }
        }
    }

    /// Prepare for a failover restart: leave mounts whose fuse fd is parked in
    /// systemd's store held (the successor takes them over), but unmount any
    /// daemon that is NOT armed — leaving an unrecoverable mount held would wedge
    /// any container that touches it in uninterruptible (D) state. The caller
    /// must then exit *without* running destructors so the armed mounts survive.
    ///
    /// Parks a token ([`EVENTS_ANSWERED_FDNAME`]) naming every image whose fanotify workers it
    /// stopped: they answered every event they read, so the successor need not sweep those
    /// groups for stranded events. No worker starts afterwards (see `shutting_down`): this
    /// waits out every start, heal, recovery and upgrade already under way, each of which holds
    /// its image's start lock or the `instances` write lock, before it looks at `instances`.
    pub async fn preserve_for_failover(&self) {
        self.refuse_new_starts().await;
        let instances = self.instances.read().await;
        #[cfg(target_os = "linux")]
        let mut stopped = Vec::new();
        for (image_ref, inst) in instances.iter() {
            let armed = inst.failover_armed.load(Ordering::SeqCst);
            if armed {
                debug!(image_ref, "leaving mount held for failover takeover");
                // Its successor runs in a later process, maybe after a reboot: seal the caches
                // so a clean one keeps them trusted. Fills of the successor unseal them again.
                #[cfg(target_os = "linux")]
                {
                    let daemon = inst.daemon.clone();
                    let sealed = blocking::unblock(move || {
                        daemon
                            .as_any()
                            .downcast_ref::<nydus_service::ServiceController>()
                            .map(|controller| controller.seal_fanotify_handlers())
                            .is_some()
                    })
                    .await;
                    stopped.push((slug_for(image_ref), armed, sealed));
                }
            } else {
                info!(
                    image_ref,
                    "failover not armed for this image; unmounting to avoid a stuck mount"
                );
                if let Err(e) = stop_unreferenced_instance(inst) {
                    warn!(image_ref, error = %e, "failed to unmount un-armed daemon on shutdown");
                }
            }
        }
        #[cfg(target_os = "linux")]
        let answered = events_answered_slugs(&stopped, &self.unswept.lock().unwrap());
        #[cfg(target_os = "linux")]
        if let Err(e) = events_answered_token(self.nonce, &answered)
            .and_then(|token| crate::fdstore::replace_fd(EVENTS_ANSWERED_FDNAME, token.as_raw_fd()))
        {
            warn!(
                error = format!("{e:#}"),
                "failed to record which fanotify groups have every event answered; the successor sweeps them all"
            );
        }
    }

    /// Refuse every daemon start from now on (see `shutting_down`) and wait out the starts, heals,
    /// recoveries and upgrades already holding an image's start lock.
    async fn refuse_new_starts(&self) {
        self.shutting_down.store(true, Ordering::SeqCst);
        let start_locks: Vec<_> = self.start_locks.lock().await.values().cloned().collect();
        for start_lock in start_locks {
            drop(start_lock.lock().await);
        }
    }

    /// Where each process records its soft `RLIMIT_NOFILE` and its `nonce` for its successor's
    /// sweep for stranded fanotify events (see `restore_from_store`): `<limit> <nonce in hex>`.
    fn nofile_record(&self) -> PathBuf {
        self.config.snapshotter.root.join("fanotify-nofile")
    }

    /// Return the soft `RLIMIT_NOFILE` and nonce the predecessor recorded, if it left a
    /// well-formed record, and record this process's in its place, before any of this process's
    /// workers read an event.
    fn swap_nofile_record(&self) -> Option<PredecessorRecord> {
        let path = self.nofile_record();
        let predecessor = fs::read_to_string(&path).ok().and_then(|text| {
            let (limit, nonce) = text.trim().split_once(' ')?;
            Some(PredecessorRecord {
                nofile: limit.parse().ok()?,
                nonce: u64::from_str_radix(nonce, 16).ok()?,
            })
        });
        // The root does not exist yet on a node's first start.
        let recorded = current_nofile().and_then(|limit| {
            fs::create_dir_all(&self.config.snapshotter.root)?;
            atomic_write(&path, format!("{limit} {:016x}", self.nonce).as_bytes())
        });
        if let Err(e) = recorded {
            // A stale record could understate this process's limit; without one, the successor
            // assumes the largest limit this process raises itself to.
            warn!(path = %path.display(), error = %e, "failed to record RLIMIT_NOFILE for the successor");
            if let Err(e) = fs::remove_file(&path)
                && e.kind() != io::ErrorKind::NotFound
            {
                error!(
                    path = %path.display(),
                    error = %e,
                    "failed to remove the predecessor's RLIMIT_NOFILE record; the successor may sweep too few fd numbers and trusts no events-answered token of this process"
                );
            }
        }
        predecessor
    }

    async fn start_instance(
        &self,
        image_ref_str: &str,
        bootstrap: &Path,
        driver_override: Option<FsDriverType>,
    ) -> Result<Arc<DaemonInstance>> {
        let parsed = parse_image_ref(image_ref_str)
            .with_context(|| format!("invalid image reference '{image_ref_str}'"))?;
        let slug = slug_for(image_ref_str);

        let daemon_root = self.config.snapshotter.root.join("daemons").join(&slug);
        let mountpoint = daemon_root.join("mnt");
        let cache_dir = self.config.snapshotter.cache.work_dir.join(&slug);
        let requested = driver_override.unwrap_or_else(|| self.active_fs_driver());
        let live_fanotify = is_fanotify_mount(&mountpoint);
        let node_driver = self.active_fs_driver();
        let source = bootstrap.to_path_buf();
        let daemons = self.daemons_root();
        let daemons_take_marks = self.daemons_take_marks.clone();
        let viewer = self.node_viewer();
        let stage_dir = daemon_root.join("stage");
        let (active_driver, unfit, trial_view) = blocking::unblock(move || {
            let mut trial_view = None;
            let decision = serving_driver(requested, live_fanotify, || {
                match source_unfit(node_driver, &source, nydus_utils::host_page_size())? {
                    None => {}
                    Some(Unfit::Final(reason)) => return Ok(Some(reason)),
                    // Fit only through its node view, which is built here and staged as is.
                    Some(Unfit::Layout(reason)) => {
                        fs::create_dir_all(&stage_dir)
                            .with_context(|| format!("failed to create {}", stage_dir.display()))?;
                        // A view staged and checked before is mounted as it is.
                        let digest = source_digest(&source)
                            .with_context(|| format!("failed to read {}", source.display()))?;
                        let staged =
                            staged_view_is_current(&digest, &stage_dir).with_context(|| {
                                format!("failed to check the view in {}", stage_dir.display())
                            })?;
                        match (!staged).then(|| build_view(&viewer, &source, digest, &stage_dir)) {
                            None => {}
                            Some(Ok(view)) => trial_view = Some(view),
                            Some(Err(NodeViewError::Refused(why))) => {
                                return Ok(Some(format!(
                                    "{reason}, and it has no node view: {why}"
                                )));
                            }
                            Some(Err(NodeViewError::Failed(e))) => {
                                return Err(
                                    e.context(format!("{reason}; failed to build its node view"))
                                );
                            }
                        }
                    }
                }
                // The fanotify caches live in the daemon dirs, which the driver probe never
                // tested: a filesystem without pre-content marks there must not fail the start.
                Ok(daemons_take_marks
                    .get_or_init(|| {
                        crate::probe::try_fanotify_pre_content_mark(&daemons)
                            .err()
                            .map(|e| format!("{e:#}"))
                    })
                    .clone())
            })?;
            Ok::<_, anyhow::Error>((decision.0, decision.1, trial_view))
        })
        .await
        .with_context(|| format!("failed to check how to serve {image_ref_str}"))?;
        if live_fanotify && node_driver != FsDriverType::Fanotify {
            // Detaching it would break the containers on it; nothing else can serve it.
            warn!(image_ref = %image_ref_str, node_driver = ?node_driver, "keeping a live fanotify mount on fanotify although the node no longer selects fanotify (no systemd fd store, or not supported); should the snapshotter die, its unfetched data reads as zeros until the next start re-arms it");
        } else if live_fanotify && requested != FsDriverType::Fanotify {
            info!(image_ref = %image_ref_str, requested = ?requested, "keeping the live fanotify mount on fanotify");
        }
        if let Some(reason) = unfit {
            if driver_override == Some(FsDriverType::Fanotify) {
                warn!(image_ref = %image_ref_str, reason, "the fs-driver label asks for fanotify; serving the image over FUSE");
            } else {
                info!(image_ref = %image_ref_str, reason, "serving the image over FUSE");
            }
        }
        if active_driver == FsDriverType::Fanotify {
            let backend = self.fanotify_backend_for(image_ref_str, bootstrap, false)?;
            return self
                .start_fanotify_instance(
                    image_ref_str,
                    bootstrap,
                    backend,
                    driver_override,
                    trial_view,
                )
                .await;
        }
        fs::create_dir_all(&mountpoint).with_context(|| {
            format!(
                "failed to create daemon mountpoint {}",
                mountpoint.display()
            )
        })?;
        fs::create_dir_all(&cache_dir)
            .with_context(|| format!("failed to create blob cache dir {}", cache_dir.display()))?;
        if let Ok(backend) = build_backend_config(&self.config, &parsed, None) {
            self.write_borrow_identity(&cache_dir, &backend);
        }

        let auth = self.resolve_auth(&parsed);
        let threads = self.config.snapshotter.daemon.threads.max(1) as u32;
        let bti = self.build_info.clone();
        let daemon_id = slug.clone();

        // Keep a poller alive for consistency with daemon instance lifetime.
        // FUSE needs it for the Waker; blockdev does not actively use it.
        let poll = Poll::new().context("failed to create mio Poll for daemon waker")?;
        let waker =
            Arc::new(Waker::new(poll.registry(), Token(1)).context("failed to create mio Waker")?);
        let poll = Arc::new(Mutex::new(poll));

        if active_driver == FsDriverType::Blockdev {
            let blockdev_dir = daemon_root.join("blockdev");
            fs::create_dir_all(&blockdev_dir).with_context(|| {
                format!(
                    "failed to create blockdev directory {}",
                    blockdev_dir.display()
                )
            })?;
            let disk_image = blockdev_dir.join("image.erofs");
            let entry = build_blob_cache_entry(
                &self.config,
                &parsed,
                &cache_dir,
                auth,
                &daemon_id,
                bootstrap,
            )
            .context("failed to build blob cache entry for blockdev export")?;

            let (export_disk, source, target) = (
                disk_image.clone(),
                bootstrap.to_path_buf(),
                mountpoint.clone(),
            );
            blocking::unblock(move || {
                export_blockdev_image(entry, export_disk, source, target, threads)
            })
            .await
            .context("blockdev export failed")?;

            let mount_disk = disk_image.clone();
            let mount_target = mountpoint.clone();
            blocking::unblock(move || mount_blockdev_erofs(mount_disk, mount_target))
                .await
                .context("blockdev mount failed")?;

            let daemon: Arc<dyn NydusDaemon> =
                Arc::new(BlockdevDaemon::new(daemon_id, mountpoint.clone(), bti));

            info!(
                image_ref = %image_ref_str,
                mountpoint = %mountpoint.display(),
                disk = %disk_image.display(),
                "nydus blockdev EROFS mount ready"
            );

            return Ok(Arc::new(DaemonInstance {
                image_ref: image_ref_str.to_string(),
                mountpoint,
                bootstrap: bootstrap.to_path_buf(),
                daemon,
                refcount: AtomicUsize::new(0),
                holders: StdMutex::new(HashMap::new()),
                _poll: poll,
                // Blockdev/EROFS export has no fuse fd to preserve.
                failover_armed: AtomicBool::new(false),
                driver_override,
                registry_auth: false,
                missing_auth: false,
                start_gap: None,
                released_at: AtomicI64::new(0),
            }));
        }

        if active_driver == FsDriverType::Tarfs {
            let tarfs_cfg = self.config.snapshotter.tarfs.clone();
            let tarfs_dir = daemon_root.join("tarfs");
            fs::create_dir_all(&tarfs_dir).with_context(|| {
                format!("failed to create tarfs directory {}", tarfs_dir.display())
            })?;
            let disk_image = tarfs_dir.join("image.erofs");
            // The bootstrap must be a tarfs (TARTFS_MODE) RAFS v6 image; the
            // 512-byte block mode is auto-detected downstream from that flag, so
            // the export/mount below are byte-compatible with an upstream
            // `nydus-image export --block` artifact.
            let entry = build_blob_cache_entry(
                &self.config,
                &parsed,
                &cache_dir,
                auth,
                &daemon_id,
                bootstrap,
            )
            .context("failed to build blob cache entry for tarfs export")?;

            let (export_disk, source, target) = (
                disk_image.clone(),
                bootstrap.to_path_buf(),
                mountpoint.clone(),
            );
            let verity = tarfs_cfg.verity;
            let verity_info = blocking::unblock(move || {
                export_tarfs_image(entry, export_disk, source, target, threads, verity)
            })
            .await
            .context("tarfs export failed")?;

            let dm_name = tarfs_dm_name(&slug);
            let mount_disk = disk_image.clone();
            let mount_target = mountpoint.clone();
            let cfg_for_mount = tarfs_cfg.clone();
            let dm_for_mount = dm_name.clone();
            let verity_for_mount = verity_info.clone();
            let tarfs_mount = blocking::unblock(move || {
                setup_and_mount_tarfs(
                    &cfg_for_mount,
                    &mount_disk,
                    &mount_target,
                    &dm_for_mount,
                    verity_for_mount.as_ref(),
                )
            })
            .await
            .context("tarfs mount failed")?;

            let daemon: Arc<dyn NydusDaemon> = Arc::new(TarfsDaemon::new(
                daemon_id,
                mountpoint.clone(),
                bti,
                tarfs_mount,
                tarfs_cfg,
            ));

            info!(
                image_ref = %image_ref_str,
                mountpoint = %mountpoint.display(),
                disk = %disk_image.display(),
                verity = verity_info.is_some(),
                "nydus tarfs EROFS mount ready"
            );

            return Ok(Arc::new(DaemonInstance {
                image_ref: image_ref_str.to_string(),
                mountpoint,
                bootstrap: bootstrap.to_path_buf(),
                daemon,
                refcount: AtomicUsize::new(0),
                holders: StdMutex::new(HashMap::new()),
                _poll: poll,
                // Tarfs is a kernel mount; there is no fuse fd to preserve.
                failover_armed: AtomicBool::new(false),
                driver_override,
                registry_auth: false,
                missing_auth: false,
                start_gap: None,
                released_at: AtomicI64::new(0),
            }));
        }

        let cfg_v2 = build_daemon_config(&self.config, &parsed, &cache_dir, auth, &slug)?;
        let cfg_json =
            serde_json::to_string(&cfg_v2).context("failed to serialise ConfigV2 for nydusd")?;

        let vfs = create_vfs_backend(Some(FsBackendType::Rafs), true, false)
            .context("failed to create RAFS VFS backend")?;

        let mount_cmd = FsBackendMountCmd {
            fs_type: FsBackendType::Rafs,
            source: bootstrap.display().to_string(),
            config: cfg_json,
            // This is the *virtual* mount path inside fuse-backend-rs' VFS,
            // not the OS FUSE mount directory. Mounting the RAFS backend at
            // the physical path would expose `/var/lib/.../mnt` as directories
            // under the container root. Keep the RAFS tree rooted at `/`.
            mountpoint: "/".to_string(),
            prefetch_files: runtime_prefetch_for_image(image_ref_str),
        };

        let mountpoint_str = mountpoint.display().to_string();

        // Give the daemon a supervisor socket so its upgrade manager records
        // mount state and holds the `/dev/fuse` fd. `save()` is driven into
        // that socket right after start to snapshot the fd + state for failover.
        // A FUSE mount stacked over a kernel mount would leave every overlay that already uses
        // the kernel mount reading it unserved; that mount is detached on a terminal failure.
        if let Some(fstype) = mount_fstype_at(&mountpoint).filter(|t| !t.contains("fuse")) {
            bail!(
                "refusing to mount FUSE over the live {fstype} mount at {}",
                mountpoint.display()
            );
        }
        let supervisor_sock = supervisor_sock_path(&slug);
        let daemon = create_fuse_daemon(
            &mountpoint_str,
            vfs,
            Some(supervisor_sock.display().to_string()),
            Some(daemon_id),
            threads,
            waker,
            None::<&Path>,
            false,
            true,
            FailoverPolicy::Resend,
            Some(mount_cmd),
            bti,
        )
        .with_context(|| format!("failed to create fuse daemon at {}", mountpoint.display()))?;

        wait_for_running_off_reactor(daemon.clone(), self.startup_timeout)
            .await
            .with_context(|| format!("nydus daemon for {image_ref_str} never reached RUNNING"))?;

        info!(
            image_ref = %image_ref_str,
            mountpoint = %mountpoint.display(),
            "nydus daemon ready"
        );

        // Snapshot the daemon's fuse fd + serialized state and park them so the
        // mount survives a snapshotter restart / kill -9 (see `failover` /
        // `fdstore`). Best-effort: a failure here only disables failover for this
        // image, it must not fail the mount the container is waiting on.
        let armed = self
            .park_failover_state(&slug, &daemon, &supervisor_sock, &daemon_root)
            .await;

        Ok(Arc::new(DaemonInstance {
            image_ref: image_ref_str.to_string(),
            mountpoint,
            bootstrap: bootstrap.to_path_buf(),
            daemon,
            refcount: AtomicUsize::new(0),
            holders: StdMutex::new(HashMap::new()),
            failover_armed: AtomicBool::new(armed),
            driver_override,
            registry_auth: false,
            missing_auth: false,
            start_gap: None,
            released_at: AtomicI64::new(0),
            _poll: poll,
        }))
    }

    /// Path of the on-disk serialized upgrade state for a daemon slug.
    fn failover_state_path(&self, slug: &str) -> PathBuf {
        self.daemons_root().join(slug).join("upgrade.state")
    }

    /// Capture a daemon's `/dev/fuse` fd + serialized state (by driving `save()`
    /// into a one-shot supervisor socket) and park them in systemd's fd store +
    /// on disk, so a successor process can take the mount over. Best-effort.
    ///
    /// Returns `true` when the fd was actually parked in systemd's store (so the
    /// mount can be taken over later); `false` means failover is not armed for
    /// this image and the caller must unmount it on shutdown rather than leave a
    /// kernel mount no successor can recover.
    /// On `false` nothing stays parked for the slug: an fd left from an earlier
    /// generation would hand a successor a group nobody serves.
    async fn park_failover_state(
        &self,
        slug: &str,
        daemon: &Arc<dyn NydusDaemon>,
        supervisor_sock: &Path,
        daemon_root: &Path,
    ) -> bool {
        if let Some(parent) = supervisor_sock.parent()
            && let Err(e) = fs::create_dir_all(parent)
        {
            warn!(slug, error = %e, dir = %parent.display(), "failed to create failover socket dir; failover disabled for this image");
            self.clear_failover_state(slug);
            return false;
        }

        let daemon = daemon.clone();
        let sock = supervisor_sock.to_path_buf();
        let captured = blocking::unblock(move || {
            crate::failover::capture_on_save(&sock, || {
                daemon
                    .save()
                    .map_err(|e| anyhow::anyhow!("daemon save(): {e}"))
            })
        })
        .await;

        let (fuse_fd, state) = match captured {
            Ok(parts) => parts,
            Err(e) => {
                warn!(slug, error = %e, "failed to snapshot daemon state; failover disabled for this image");
                self.clear_failover_state(slug);
                return false;
            }
        };

        let state_path = daemon_root.join("upgrade.state");
        if let Err(e) = atomic_write(&state_path, &state) {
            warn!(slug, error = %e, "failed to persist failover state blob; failover disabled for this image");
            self.clear_failover_state(slug);
            return false;
        }
        match crate::fdstore::replace_fd(slug, fuse_fd.as_raw_fd()) {
            Ok(true) => {
                info!(slug, "parked fuse fd in systemd fd store for failover");
                self.note_parked_slug(slug);
                true
            }
            Ok(false) => {
                debug!(
                    slug,
                    "no systemd fd store (NOTIFY_SOCKET unset); failover unavailable"
                );
                let _ = fs::remove_file(&state_path);
                false
            }
            Err(e) => {
                warn!(slug, error = %e, "failed to store fuse fd in systemd fd store");
                self.clear_failover_state(slug);
                false
            }
        }
        // `fuse_fd` (the local copy) is dropped here; systemd holds its own dup.
    }

    /// Resume daemons whose `/dev/fuse` fds systemd preserved across our restart
    /// (or `kill -9`), so containers never see their mount disappear. Returns the
    /// number of daemons restored. Best-effort per daemon; call once at startup
    /// before serving gRPC.
    pub async fn restore_from_store(&self) -> usize {
        // Before anything adopts or heals a mount, so both see padded sources.
        let daemons = self.config.snapshotter.root.join("daemons");
        let (padded, scratch) = blocking::unblock(move || {
            let padded = pad_live_erofs_sources(
                &fs::read_to_string("/proc/self/mounts").unwrap_or_default(),
                &daemons,
            );
            (padded, remove_view_leftovers(&daemons))
        })
        .await;
        if scratch > 0 {
            info!(
                scratch,
                "removed node view scratch dirs left by a stopped build"
            );
        }
        if padded > 0 {
            info!(
                padded,
                "extended the sources of live EROFS mounts to the page size"
            );
        }
        let predecessor = self.swap_nofile_record();
        let mut stored = crate::fdstore::take_stored_fds();
        // Consumed whether or not anything else was parked: a token left behind would vouch for
        // a later process that never wrote one.
        let answered = take_events_answered(&mut stored, predecessor.map(|p| p.nonce));
        if stored.is_empty() {
            return 0;
        }
        let unswept = deny_stranded_events(
            groups_to_sweep(&stored, answered.as_ref()),
            sweep_fd_bound(predecessor.map(|p| p.nofile), current_nofile().unwrap_or(0)),
        )
        .await;
        self.unswept.lock().unwrap().extend(unswept);
        // A live mount whose record cannot be read looks recordless: its fd is not reclaimed.
        let (records, complete) = match self.try_read_persisted_records() {
            Ok(read) => {
                let complete = read.complete();
                (read.records, complete)
            }
            Err(e) => {
                warn!(error = %e, "failed to read daemon records directory");
                (Vec::new(), false)
            }
        };
        let by_slug: HashMap<&str, &DaemonStatusRecord> = records
            .iter()
            .filter(|r| r.live)
            .map(|r| (r.slug.as_str(), r))
            .collect();
        // Owned, so a failed takeover can take its group out of `stored`.
        let reclaim: Vec<String> =
            reclaimable_parked(stored.keys().map(String::as_str), &by_slug, complete)
                .into_iter()
                .map(str::to_string)
                .collect();

        let mut restored = 0;
        let slugs: Vec<String> = stored.keys().cloned().collect();
        for slug in &slugs {
            // Every takeover runs before READY, like the rebuilds after it.
            crate::fdstore::extend_start_timeout(self.takeover_budget());
            let Some(record) = by_slug.get(slug.as_str()) else {
                if reclaim.contains(slug) {
                    warn!(
                        slug,
                        "preserved fd has no live daemon record; reclaiming the orphaned mount"
                    );
                    self.reclaim_unadoptable_fd(slug);
                } else {
                    warn!(
                        slug,
                        "preserved fd has no readable live daemon record, and some record cannot \
                         be read or decoded; leaving it parked"
                    );
                }
                continue;
            };
            // Newest parked generation wins: stores written by builds that
            // predate replace-on-park can hold [dead, ..., live] under one name.
            let Some(fd) = stored[slug].last().map(|fd| fd.as_raw_fd()) else {
                continue;
            };
            // Route by what is actually mounted at the record's mountpoint —
            // never by the configured driver. A fanotify-configured node still
            // mounts fusedev for images a kernel EROFS mount cannot serve
            // (`kernel_mount_unfit`) or a label sends there, and their parked
            // `/dev/fuse` fds are just as adoptable: what matters is the
            // observed mount, not the node-level default.
            match adoption_route(mount_fstype_at(&record.mountpoint).as_deref()) {
                AdoptionRoute::Fanotify => {
                    match self.restore_fanotify_instance(record, fd).await {
                        Ok(()) => {
                            restored += 1;
                            info!(slug, image_ref = %record.image_ref, "took over fanotify mount from preserved group fd");
                        }
                        Err(e) => {
                            // The kernel mount itself is fine — evict the fd
                            // (systemd's dup would pin a group nobody drains)
                            // and leave the mount for the record rebuild,
                            // which re-arms fresh marks in place.
                            // The group stays in systemd's fd store too, so a crash before a
                            // daemon of this slug replaces it leaves it to the next takeover
                            // instead of closing it.
                            warn!(slug, image_ref = %record.image_ref, error = format!("{e:#}"), "fanotify takeover failed; denying its reads until the record rebuild");
                            if let Some(group) = stored.remove(slug).and_then(|mut fds| fds.pop()) {
                                self.deny_group(slug, &record.mountpoint, group);
                            }
                        }
                    }
                }
                AdoptionRoute::Fusedev => match self.restore_instance(record, fd).await {
                    Ok(()) => {
                        restored += 1;
                        info!(slug, image_ref = %record.image_ref, "took over nydus mount from preserved fuse fd");
                    }
                    Err(e) => {
                        warn!(slug, image_ref = %record.image_ref, error = format!("{e:#}"), "failed to take over mount; reclaiming it");
                        self.reclaim_unadoptable_fd(slug);
                    }
                },
                AdoptionRoute::Evict => {
                    // Nothing (or something unrecognizable) is mounted there:
                    // the fd cannot be adopted. Evict it from the store, but
                    // do NOT touch the mountpoint — the record rebuild owns
                    // any cleanup, and detaching here would make it mistake a
                    // bare mountpoint for a stale record and drop it.
                    debug!(
                        slug,
                        "preserved fd is not adoptable here; evicting it and deferring to the record rebuild"
                    );
                    if let Err(e) = crate::fdstore::remove_fd(slug) {
                        warn!(slug, error = %e, "failed to evict preserved fd from the systemd fd store");
                    }
                }
            }
        }
        restored
    }

    /// Deny every event of `group`, the parked group of `slug` whose takeover failed, until
    /// [`Self::release_denying_group`] closes it.
    fn deny_group(&self, slug: &str, mountpoint: &Path, group: std::os::fd::OwnedFd) {
        #[cfg(target_os = "linux")]
        {
            let cache_files = file_identities(&self.daemons_root().join(slug).join("stage"));
            match nydus_service::fanotify::DenyingGroup::spawn(group, mountpoint) {
                Ok(denying) => {
                    let denied = DeniedGroup {
                        _denying: denying,
                        cache_files,
                    };
                    let replaced = self
                        .denying_groups
                        .lock()
                        .unwrap()
                        .insert(slug.to_string(), denied);
                    drop(replaced);
                }
                Err(e) => {
                    error!(slug, error = %e, "cannot deny the events of a parked fanotify group")
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (slug, mountpoint, group);
    }

    /// Close the group of `slug` that `restore_from_store` kept denying, now that a daemon of
    /// the slug has armed its marks (`armed`: and parked its group in systemd's fd store), if
    /// the cache files that group marks are still those at the same paths: the new marks then
    /// serve every reader of them, through any mount. Otherwise, a stage staged anew under a
    /// still-used mount, the group keeps denying for as long as this process lives.
    fn release_denying_group(&self, slug: &str, armed: bool) {
        #[cfg(target_os = "linux")]
        {
            let released = {
                let mut groups = self.denying_groups.lock().unwrap();
                match groups.get(slug) {
                    Some(denied) if identities_unchanged(&denied.cache_files) => {
                        groups.remove(slug)
                    }
                    Some(_) => {
                        warn!(
                            slug,
                            "the cache files under a denying fanotify group changed; it keeps denying"
                        );
                        None
                    }
                    None => None,
                }
            };
            if released.is_some() && !armed {
                // A daemon that parked its own group replaced this one in the fd store.
                if let Err(e) = crate::fdstore::remove_fd(slug) {
                    warn!(slug, error = %e, "failed to evict preserved fd from the systemd fd store");
                }
            }
            drop(released);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (slug, armed);
    }

    /// Rebuild live daemon instances from their persisted records at startup.
    ///
    /// This is the fallback tier behind fd adoption (`restore_from_store`,
    /// which takes over both fanotify group fds and `/dev/fuse` fds by
    /// observed mount type). A record reaches here when its fd was never
    /// parked, was evicted, or its takeover failed. Kernel (EROFS) mounts are
    /// healed in place — re-creating the instance re-stages and re-arms marks
    /// on the same cache inodes (`start_instance` reuses a live mountpoint) —
    /// while a fuse mount that reaches here un-adopted has lost its
    /// connection for good; its dead mount stack is detached first so the
    /// rebuild mounts fresh.
    ///
    /// Call after `restore_from_store`, before serving gRPC. Returns the
    /// number of instances rebuilt.
    pub async fn rebuild_from_records(&self) -> usize {
        let records = self.read_persisted_records();
        let mut rebuilt = 0;
        for record in records.into_iter().filter(|r| r.live) {
            if self.instances.read().await.contains_key(&record.image_ref) {
                continue; // adopted from the fd store already
            }
            if !is_mounted_at(&record.mountpoint) {
                // A live record with nothing mounted is abnormal — a crash
                // before the mount landed, or a failed takeover whose reclaim
                // detached the corpse moments ago. Remount fresh: consumers
                // may exist, and a genuinely-dead identity fails the start
                // below and drops the record on the terminal path anyway.
                info!(image_ref = %record.image_ref, "live record has no mount; restarting its daemon fresh");
            }
            // A FUSE mount without its daemon is dead; evict it (the whole
            // stack — older generations stacked mounts across recoveries) so
            // start_instance gets a clean mountpoint. Kernel (erofs) mounts
            // are healed in place instead.
            while mount_fstype_at(&record.mountpoint).is_some_and(|t| t.contains("fuse")) {
                if let Err(e) = detach_mount_lazy(&record.mountpoint) {
                    warn!(slug = %record.slug, error = %e, "failed to detach dead fuse mount before rebuild");
                    break;
                }
            }
            // Every record runs before READY; without this, enough of them
            // outlast systemd's start timeout and the unit restarts forever.
            crate::fdstore::extend_start_timeout(self.rebuild_budget(&record.bootstrap));
            // Auto-accel sidecars are served from the node-local content
            // store, not a registry: their bootstrap lives in
            // `auto-accel/<id>/stage/` with the localfs backend dir beside it.
            // Rebuilding one through the registry path would point chunk
            // fetches at an upstream that may not even have the blobs (k3s
            // preloads images like pause from its airgap bundle).
            let started = self
                .start_instance_for_record(
                    &record.image_ref,
                    &record.bootstrap,
                    record.driver_override,
                )
                .await;
            match started {
                Ok(instance) => {
                    let (refcount, holders) = restored_holder_state(&record);
                    instance.refcount.store(refcount, Ordering::SeqCst);
                    *instance.holders.lock().unwrap() = holders;
                    if let Err(e) = self.persist_instance_record(&instance, true).await {
                        warn!(image_ref = %record.image_ref, error = %e, "failed to persist rebuilt daemon record");
                    }
                    self.instances
                        .write()
                        .await
                        .insert(record.image_ref.clone(), instance);
                    rebuilt += 1;
                    info!(image_ref = %record.image_ref, refcount = record.refcount, "rebuilt daemon instance from persisted record");
                }
                Err(e) => {
                    // The image may be gone entirely (removed while we were
                    // down); drop the record so startup doesn't retry forever.
                    // Detach whatever is still mounted there first: a
                    // daemonless erofs mount whose marks are gone would serve
                    // sparse zeros silently — consumers must fail loudly so
                    // kubelet restarts them onto a fresh Prepare instead.
                    warn!(image_ref = %record.image_ref, error = %e, "failed to rebuild daemon from record; detaching its mount and dropping the record");
                    if is_mounted_at(&record.mountpoint) {
                        match detach_mount_stack(&record.mountpoint) {
                            Ok(layers) => {
                                info!(slug = %record.slug, layers, "detached mount after terminal rebuild failure")
                            }
                            Err(e) => {
                                warn!(slug = %record.slug, error = %e, "failed to detach mount after terminal rebuild failure")
                            }
                        }
                    }
                    // A denying group of this slug stays: the detach is lazy, so a container's
                    // overlay may still read through the mount.
                    self.clear_failover_state(&record.slug);
                    let _ = fs::remove_file(self.record_path(&record.slug));
                }
            }
        }
        rebuilt
    }

    /// Sweep `daemons/<slug>/mnt` mountpoints that have no live instance and
    /// detach their whole mount stack.
    ///
    /// These are corpses no other startup path reaches: their fds were
    /// consumed or never parked and their records are gone. A dead FUSE mount
    /// (possibly stacked many deep by earlier daemon generations — observed 9
    /// deep in production) fails every consumer, and a fresh `Prepare` would
    /// stack yet another layer. A fanotify EROFS mount (its source is the
    /// bootstrap file) without an instance has no fanotify group behind it, so
    /// reads of chunks never fetched are not filled and return the sparse
    /// holes' zeros; it is detached when no overlay lowerdir references it. A
    /// referenced one is left for the next `Prepare`, which re-arms marks on
    /// it in place. Blockdev and tarfs EROFS mounts sit on a loop or dm device
    /// with all data present, need no userspace daemon, and are left alone.
    ///
    /// Call at startup after `restore_from_store` + `rebuild_from_records`
    /// (so every adoptable mount already has its instance) and before the gRPC
    /// server accepts a `Prepare`. Returns the number of mountpoints cleaned.
    pub async fn sweep_orphaned_mounts(&self) -> usize {
        let live_slugs: std::collections::HashSet<String> = {
            let instances = self.instances.read().await;
            instances.keys().map(|r| slug_for(r)).collect()
        };
        let entries = match fs::read_dir(self.daemons_root()) {
            Ok(entries) => entries,
            Err(_) => return 0,
        };
        let mut cleaned = 0;
        for entry in entries.flatten() {
            let slug = entry.file_name().to_string_lossy().into_owned();
            if slug == Self::RECORDS_DIRNAME || live_slugs.contains(&slug) {
                continue;
            }
            let mountpoint = entry.path().join("mnt");
            let mut popped = 0usize;
            while let Some((mount_source, fstype)) = mount_at(&mountpoint) {
                // Each layer runs before READY. Its detach is `MNT_DETACH`, which does not wait
                // for the mount's users; reading the mount table has no timeout of its own.
                crate::fdstore::extend_start_timeout(self.startup_timeout);
                let overlay_refs = match overlay_refs_of(&mountpoint) {
                    Ok(overlay_refs) => overlay_refs,
                    Err(e) => {
                        warn!(slug, error = %e, "cannot read the mount table; leaving the orphaned mount");
                        break;
                    }
                };
                if !orphan_mount_is_sweepable(&mount_source, &fstype, overlay_refs) {
                    if fstype == "erofs" && overlay_refs > 0 {
                        warn!(
                            slug,
                            overlay_refs,
                            "orphaned erofs mount is still a container lowerdir; leaving it for the next Prepare"
                        );
                    }
                    break;
                }
                if popped >= 64 {
                    warn!(slug, "orphaned mount stack deeper than 64; giving up");
                    break;
                }
                if let Err(e) = detach_mount_lazy(&mountpoint) {
                    warn!(slug, fstype, error = %e, "failed to detach orphaned mount");
                    break;
                }
                popped += 1;
            }
            if popped > 0 {
                info!(slug, layers = popped, "swept orphaned mount stack");
                cleaned += 1;
            }
        }
        cleaned
    }

    /// A preserved fd we cannot adopt (no matching record, or takeover failed)
    /// must not linger: systemd keeps its own dup of every parked fd until told
    /// otherwise, which holds the dead FUSE connection half-open — readers then
    /// hang forever instead of failing fast, and kubelet's container restarts
    /// cannot self-heal because the dead mount still occupies the mountpoint
    /// and would be reused. Evict the fd from the store and lazily detach the
    /// mountpoint so consumers get a prompt error, pods restart, and the next
    /// `Prepare` mounts fresh.
    fn reclaim_unadoptable_fd(&self, slug: &str) {
        if let Err(e) = crate::fdstore::remove_fd(slug) {
            warn!(slug, error = %e, "failed to evict preserved fd from the systemd fd store");
        }
        let mountpoint = self.daemons_root().join(slug).join("mnt");
        if is_mounted_at(&mountpoint) {
            match detach_mount_stack(&mountpoint) {
                Ok(layers) => info!(slug, layers, "detached orphaned nydus mount"),
                Err(e) => {
                    warn!(slug, error = %e, "failed to detach orphaned nydus mount")
                }
            }
        }
    }

    /// Recreate a fusedev daemon in upgrade mode and drive it through the
    /// `Takeover -> Restore -> Start` path, adopting the preserved `fuse_fd` and
    /// the on-disk state blob, so it resumes serving the still-mounted image.
    ///
    /// Runs regardless of the configured driver: the daemon stack built here is
    /// self-contained fusedev, derived entirely from the record — a per-image
    /// fusedev mount on a fanotify-configured node adopts exactly the same way.
    async fn restore_instance(
        &self,
        record: &DaemonStatusRecord,
        fuse_fd: std::os::fd::RawFd,
    ) -> Result<()> {
        let image_ref_str = record.image_ref.as_str();
        let slug = record.slug.as_str();
        let bootstrap = record.bootstrap.clone();
        if !bootstrap.is_file() {
            bail!(
                "bootstrap {} for {image_ref_str} is gone",
                bootstrap.display()
            );
        }
        let state_path = self.failover_state_path(slug);
        let state = fs::read(&state_path)
            .with_context(|| format!("read failover state {}", state_path.display()))?;

        let parsed = parse_image_ref(image_ref_str)
            .with_context(|| format!("invalid image reference '{image_ref_str}'"))?;
        let daemon_root = self.daemons_root().join(slug);
        let mountpoint = daemon_root.join("mnt");
        let cache_dir = self.config.snapshotter.cache.work_dir.join(slug);
        fs::create_dir_all(&mountpoint)?;
        fs::create_dir_all(&cache_dir)?;
        if let Ok(backend) = build_backend_config(&self.config, &parsed, None) {
            self.write_borrow_identity(&cache_dir, &backend);
        }

        let auth = self.resolve_auth(&parsed);
        let threads = self.config.snapshotter.daemon.threads.max(1) as u32;
        let bti = self.build_info.clone();

        let poll = Poll::new().context("failed to create mio Poll for daemon waker")?;
        let waker =
            Arc::new(Waker::new(poll.registry(), Token(1)).context("failed to create mio Waker")?);
        let poll = Arc::new(Mutex::new(poll));

        let cfg_v2 = build_daemon_config(&self.config, &parsed, &cache_dir, auth, slug)?;
        let cfg_json = serde_json::to_string(&cfg_v2).context("serialise ConfigV2 for nydusd")?;
        let vfs = create_vfs_backend(Some(FsBackendType::Rafs), true, false)
            .context("create RAFS VFS backend")?;
        let mount_cmd = FsBackendMountCmd {
            fs_type: FsBackendType::Rafs,
            source: bootstrap.display().to_string(),
            config: cfg_json,
            mountpoint: "/".to_string(),
            prefetch_files: runtime_prefetch_for_image(image_ref_str),
        };

        let mountpoint_str = mountpoint.display().to_string();
        // Short /run path, NOT under daemon_root: AF_UNIX caps sun_path at
        // ~108 bytes and the per-image daemon dir blows past it (the park
        // side already binds the short form — the two must match in length
        // constraints, not in exact path, since each bind is one-shot).
        let supervisor_sock = supervisor_sock_path(slug);
        // `upgrade=true` together with a `Some(api_sock)` makes create_fuse_daemon
        // skip the fresh mount and leave the daemon in INIT, ready for takeover.
        let api_sock = daemon_root.join("api.sock");
        let daemon = create_fuse_daemon(
            &mountpoint_str,
            vfs,
            Some(supervisor_sock.display().to_string()),
            Some(slug.to_string()),
            threads,
            waker,
            Some(api_sock.as_path()),
            true,
            true,
            FailoverPolicy::Resend,
            Some(mount_cmd),
            bti,
        )
        .with_context(|| format!("create upgrade fuse daemon at {}", mountpoint.display()))?;

        // Replay (fd, state) into the daemon's restore() over the supervisor
        // socket, then start it serving on the existing kernel mount.
        let daemon_for_takeover = daemon.clone();
        let state_owned = state;
        blocking::unblock(move || {
            crate::failover::serve_on_restore(&supervisor_sock, fuse_fd, state_owned, || {
                daemon_for_takeover
                    .trigger_takeover()
                    .map_err(|e| anyhow::anyhow!("trigger_takeover: {e}"))
            })
        })
        .await
        .context("replay preserved fuse fd into daemon")?;

        daemon
            .trigger_start()
            .map_err(|e| anyhow::anyhow!("trigger_start: {e}"))?;
        wait_for_running_off_reactor(daemon.clone(), self.startup_timeout)
            .await
            .with_context(|| {
                format!("restored daemon for {image_ref_str} never reached RUNNING")
            })?;

        let (refcount, holders) = restored_holder_state(record);
        let instance = Arc::new(DaemonInstance {
            image_ref: image_ref_str.to_string(),
            mountpoint,
            bootstrap,
            daemon,
            refcount: AtomicUsize::new(refcount),
            holders: StdMutex::new(holders),
            _poll: poll,
            // The fd stays in systemd's store across restarts, so this daemon is
            // still recoverable by the next successor.
            failover_armed: AtomicBool::new(true),
            driver_override: record.driver_override,
            registry_auth: record.registry_auth,
            missing_auth: false,
            start_gap: record.start_gap,
            released_at: AtomicI64::new(0),
        });
        self.note_parked_slug(slug);
        self.instances
            .write()
            .await
            .insert(image_ref_str.to_string(), instance);
        Ok(())
    }

    /// Recreate a fanotify daemon in upgrade mode and drive it through
    /// `Takeover -> Restore -> Start`, adopting the preserved fanotify group
    /// fd and the on-disk state blob.
    ///
    /// The parked fd kept the group — and therefore its `FAN_PRE_ACCESS`
    /// marks — alive across our restart, so the surviving EROFS mount was
    /// never unprotected: reads that hit unmaterialized cache ranges during
    /// the daemon gap *block* on the queued pre-content events rather than
    /// seeing sparse holes, and are answered the moment the restored
    /// handler's workers start draining. This is why adoption is strictly
    /// better than the record rebuild for fanotify: the rebuild re-arms
    /// fresh marks, leaving a brief window where a cold read could slip
    /// through unmarked. See `adopt_fanotify_group`.
    async fn restore_fanotify_instance(
        &self,
        record: &DaemonStatusRecord,
        fan_fd: std::os::fd::RawFd,
    ) -> Result<()> {
        let image_ref_str = record.image_ref.as_str();
        let slug = record.slug.as_str();
        let daemon_root = self.daemons_root().join(slug);
        let mountpoint = daemon_root.join("mnt");
        if !is_mounted_at(&mountpoint) {
            bail!(
                "no live EROFS mount at {} to take over",
                mountpoint.display()
            );
        }
        let state_path = self.failover_state_path(slug);
        let state = fs::read(&state_path)
            .with_context(|| format!("read failover state {}", state_path.display()))?;
        // The state blob of a build that did not save its blob list carries no entries, and a
        // saved list carries no credentials; the daemon is given its blob list as a fresh start
        // would build it.
        let backend =
            self.fanotify_backend_for(image_ref_str, &record.bootstrap, record.registry_auth)?;
        let has_auth = backend.registry.as_ref().is_some_and(|r| r.auth.is_some());
        let blobs = Some(self.fanotify_blob_list(slug, backend)?);
        let (daemon, poll) = self
            .adopt_fanotify_group(image_ref_str, slug, fan_fd, state, blobs, |daemon| {
                // Its workers stop without answering; the caller denies the group's events.
                #[cfg(target_os = "linux")]
                stop_without_answering(daemon);
                #[cfg(not(target_os = "linux"))]
                let _ = daemon;
            })
            .await?;

        let (refcount, holders) = restored_holder_state(record);
        let instance = Arc::new(DaemonInstance {
            image_ref: image_ref_str.to_string(),
            mountpoint,
            bootstrap: record.bootstrap.clone(),
            daemon,
            refcount: AtomicUsize::new(refcount),
            holders: StdMutex::new(holders),
            _poll: poll,
            // The fd stays in systemd's store (it holds its own dup), so this
            // daemon remains recoverable by the next successor too.
            failover_armed: AtomicBool::new(true),
            driver_override: record.driver_override,
            registry_auth: record.registry_auth,
            missing_auth: record.registry_auth && !has_auth,
            start_gap: record.start_gap,
            released_at: AtomicI64::new(0),
        });
        self.note_parked_slug(slug);
        self.instances
            .write()
            .await
            .insert(image_ref_str.to_string(), instance);
        Ok(())
    }

    /// Start a fanotify daemon around the group `fan_fd` and the state blob `state` captured by
    /// a predecessor's `save()`, through `Takeover -> Restore -> Start`.
    ///
    /// The daemon-side counterpart is `fanotify_upgrade::restore`
    /// (`service/src/upgrade.rs`): blob-cache entries are re-added from the state blob, except
    /// those `blobs` already registers, and the handler is rebuilt around the group without
    /// re-arming marks or re-mounting. Its workers answer every event already
    /// queued on the group.
    async fn adopt_fanotify_group(
        &self,
        image_ref_str: &str,
        slug: &str,
        fan_fd: std::os::fd::RawFd,
        state: Vec<u8>,
        blobs: Option<serde_json::Value>,
        on_error: impl FnOnce(&Arc<dyn NydusDaemon>) + Send + 'static,
    ) -> Result<(Arc<dyn NydusDaemon>, Arc<Mutex<Poll>>)> {
        let bti = self.build_info.clone();
        let poll = Poll::new().context("failed to create mio Poll for daemon waker")?;
        let waker =
            Arc::new(Waker::new(poll.registry(), Token(1)).context("failed to create mio Waker")?);
        let poll = Arc::new(Mutex::new(poll));

        let supervisor_sock = supervisor_sock_path(slug);
        // `upgrade=true` + `Some(api_sock)` skips handler registration and the
        // Mount/Start events, leaving the daemon in INIT ready for takeover.
        // No fanotify blob_dir/mountpoint is passed: the handler geometry comes
        // from the state blob captured at save time, and so do the blob-cache
        // entries `blobs` does not provide.
        let api_sock = self.daemons_root().join(slug).join("api.sock");
        let daemon = create_daemon(
            Some(slug.to_string()),
            Some(supervisor_sock.display().to_string()),
            None,
            None,
            None,
            blobs,
            bti,
            waker,
            Some(api_sock.as_path()),
            true,
        )
        .map_err(|e| anyhow::anyhow!("create upgrade fanotify daemon for {image_ref_str}: {e}"))?;

        // Replay (fd, state) into the daemon's restore() over the supervisor
        // socket, then start it serving on the existing kernel mount.
        let daemon_for_takeover = daemon.clone();
        let started = async {
            blocking::unblock(move || {
                crate::failover::serve_on_restore(&supervisor_sock, fan_fd, state, || {
                    daemon_for_takeover
                        .trigger_takeover()
                        .map_err(|e| anyhow::anyhow!("trigger_takeover: {e}"))
                })
            })
            .await
            .context("replay preserved fanotify fd into daemon")?;
            daemon
                .trigger_start()
                .map_err(|e| anyhow::anyhow!("trigger_start: {e}"))?;
            wait_for_running_off_reactor(daemon.clone(), self.startup_timeout)
                .await
                .with_context(|| {
                    format!("restored fanotify daemon for {image_ref_str} never reached RUNNING")
                })?;
            #[cfg(all(test, target_os = "linux"))]
            if tests::FAIL_NEXT_ADOPTION.swap(false, Ordering::AcqRel) {
                bail!("injected adoption failure");
            }
            Ok(())
        }
        .await;
        if let Err(e) = started {
            let stopping = daemon.clone();
            blocking::unblock(move || on_error(&stopping)).await;
            return Err(e);
        }
        Ok((daemon, poll))
    }

    /// Replace the failed handler of `old`, a fanotify daemon over a live EROFS mount, with a
    /// new daemon on the SAME fanotify group.
    ///
    /// The group carries the mount's marks and every event raised while no handler serves it.
    /// So it never closes while the mount is live: closing it would allow (`fanotify_release()`)
    /// whatever is queued, serving unfilled holes as zeros, and a fresh group would leave the
    /// mount unmarked until it is armed. The failed handler's workers stop first, without
    /// answering what is queued; reads meanwhile wait, and the new workers answer them. The
    /// systemd fd store keeps holding the same group, so it stays current.
    ///
    /// Nothing of the failed daemon's state is reused: the new daemon rebuilds its blob cache
    /// managers from a freshly built blob list (the saved entries carry no credentials) and
    /// reopens the cache files without events.
    ///
    /// On failure `old` is left as it was: its failed handlers serve the group again, denying
    /// every read with EIO, and the caller keeps it for a later attempt.
    async fn heal_fanotify_in_place(
        &self,
        old: &Arc<DaemonInstance>,
    ) -> Result<Arc<DaemonInstance>> {
        #[cfg(not(target_os = "linux"))]
        bail!("fanotify is Linux-only; cannot heal {}", old.image_ref);

        #[cfg(target_os = "linux")]
        {
            // Before the old workers stop: a refused heal must not resume them either.
            self.refuse_when_shutting_down()?;
            use nydus_service::ServiceController;
            fn controller(daemon: &Arc<dyn NydusDaemon>) -> Result<&ServiceController> {
                daemon
                    .as_any()
                    .downcast_ref::<ServiceController>()
                    .context("not a fanotify daemon")
            }

            let slug = slug_for(&old.image_ref);
            // The saved blob entries carry no credentials, so a registry-backed daemon needs
            // its blob list rebuilt with them.
            let backend =
                self.fanotify_backend_for(&old.image_ref, &old.bootstrap, old.registry_auth)?;
            let has_auth = backend.registry.as_ref().is_some_and(|r| r.auth.is_some());
            let blobs = self.fanotify_blob_list(&slug, backend)?;
            let daemon = old.daemon.clone();
            let sock = supervisor_sock_path(&slug);
            let (group, state, suspended) = blocking::unblock(move || {
                let controller = controller(&daemon)?;
                // A dup of the group and the state rebuilding its handler, taken before
                // the workers stop.
                let (group, state) = crate::failover::capture_on_save(&sock, || {
                    daemon
                        .save()
                        .map_err(|e| anyhow::anyhow!("daemon save(): {e}"))
                })?;
                Ok::<_, anyhow::Error>((group, state, controller.suspend_fanotify_handlers()))
            })
            .await?;
            #[cfg(test)]
            if let Some(hook) = tests::TAKEOVER_GAP_HOOK.lock().unwrap().take() {
                hook();
            }
            // A panic may have left the old managers' state half-updated.
            nydus_storage::factory::BLOB_FACTORY.forget(&slug);
            let adopted = self
                .adopt_fanotify_group(
                    &old.image_ref,
                    &slug,
                    group.as_raw_fd(),
                    state,
                    Some(blobs),
                    // Its workers stop without answering; the old ones take the queue back.
                    stop_without_answering,
                )
                .await;
            let (daemon, poll) = match adopted {
                Ok(adopted) => adopted,
                Err(e) => {
                    controller(&old.daemon)?.resume_fanotify_handlers(suspended);
                    return Err(e);
                }
            };
            drop(suspended);
            // Lets the old daemon's state machine thread, which holds the daemon, exit. With
            // its handlers taken out, stopping it answers none of the queued events.
            let stopping = old.clone();
            blocking::unblock(move || stop_daemon_keep_mount(&stopping)).await;
            Ok(Arc::new(DaemonInstance {
                image_ref: old.image_ref.clone(),
                mountpoint: old.mountpoint.clone(),
                bootstrap: old.bootstrap.clone(),
                daemon,
                refcount: AtomicUsize::new(old.refcount.load(Ordering::SeqCst)),
                holders: StdMutex::new(old.holders.lock().unwrap().clone()),
                failover_armed: AtomicBool::new(old.failover_armed.load(Ordering::SeqCst)),
                driver_override: old.driver_override,
                registry_auth: old.registry_auth,
                missing_auth: old.registry_auth && !has_auth,
                start_gap: old.start_gap,
                released_at: AtomicI64::new(0),
                _poll: poll,
            }))
        }
    }

    fn active_fs_driver(&self) -> FsDriverType {
        self.config
            .snapshotter
            .fs_drivers
            .first()
            .map(|driver| driver.driver_type)
            .unwrap_or(FsDriverType::Fusedev)
    }

    async fn upgrade_selected_instances(
        &self,
        targets: Vec<String>,
        options: DaemonUpgradeOptions,
    ) -> Result<DaemonUpgradeReport> {
        let mut report = DaemonUpgradeReport {
            attempted: targets.len(),
            ..DaemonUpgradeReport::default()
        };
        if targets.is_empty() {
            report.records = self.daemon_records().await;
            return Ok(report);
        }

        let mut instances = self.instances.write().await;
        for image_ref in targets {
            // No replacement could start: leave the daemon for the successor process.
            if self.shutting_down.load(Ordering::SeqCst) {
                break;
            }
            let Some(old) = instances.remove(&image_ref) else {
                report.skipped += 1;
                report.outcomes.push(DaemonUpgradeOutcome {
                    image_ref: image_ref.clone(),
                    slug: slug_for(&image_ref),
                    status: "missing".to_string(),
                    before_state: "UNKNOWN".to_string(),
                    after_state: None,
                    refcount: 0,
                    error: None,
                });
                continue;
            };

            let slug = slug_for(&image_ref);
            let before_state = format!("{:?}", old.daemon.get_state());
            let refcount = old.refcount.load(Ordering::SeqCst);
            if refcount > 0 && !options.allow_active {
                instances.insert(image_ref.clone(), old);
                report.skipped += 1;
                report.outcomes.push(DaemonUpgradeOutcome {
                    image_ref,
                    slug,
                    status: "skipped_active".to_string(),
                    before_state,
                    after_state: None,
                    refcount,
                    error: None,
                });
                continue;
            }

            if let Err(e) = old.daemon.save() {
                instances.insert(image_ref.clone(), old);
                report.failed += 1;
                report.outcomes.push(DaemonUpgradeOutcome {
                    image_ref,
                    slug,
                    status: "save_failed".to_string(),
                    before_state,
                    after_state: None,
                    refcount,
                    error: Some(e.to_string()),
                });
                continue;
            }

            let bootstrap = old.bootstrap.clone();
            if let Err(e) = stop_instance(&old) {
                warn!(image_ref, error = %e, "failed to stop daemon during upgrade");
            }
            if let Err(e) = self.persist_instance_record(&old, false).await {
                warn!(image_ref, error = %e, "failed to persist stopped daemon record");
            }
            self.clear_failover_state(&slug);

            match self
                .start_instance(&image_ref, &bootstrap, old.driver_override)
                .await
            {
                Ok(instance) => {
                    instance.refcount.store(refcount, Ordering::SeqCst);
                    let after_state = format!("{:?}", instance.daemon.get_state());
                    if let Err(e) = self.persist_instance_record(&instance, true).await {
                        warn!(image_ref, error = %e, "failed to persist upgraded daemon record");
                    }
                    instances.insert(image_ref.clone(), instance);
                    report.upgraded += 1;
                    report.outcomes.push(DaemonUpgradeOutcome {
                        image_ref,
                        slug,
                        status: "restarted".to_string(),
                        before_state,
                        after_state: Some(after_state),
                        refcount,
                        error: None,
                    });
                }
                Err(e) => {
                    report.failed += 1;
                    report.outcomes.push(DaemonUpgradeOutcome {
                        image_ref,
                        slug,
                        status: "start_failed".to_string(),
                        before_state,
                        after_state: None,
                        refcount,
                        error: Some(e.to_string()),
                    });
                }
            }
        }
        drop(instances);
        report.records = self.daemon_records().await;
        Ok(report)
    }

    fn resolve_auth(&self, _image_ref: &ImageRef) -> Option<String> {
        auth::resolve_auth(&self.config, _image_ref)
    }

    fn record_dir(&self) -> PathBuf {
        self.daemons_root().join(Self::RECORDS_DIRNAME)
    }

    fn record_path(&self, slug: &str) -> PathBuf {
        self.record_dir().join(format!("{slug}.json"))
    }

    fn record_for_instance(&self, inst: &DaemonInstance, live: bool) -> DaemonStatusRecord {
        DaemonStatusRecord {
            image_ref: inst.image_ref.clone(),
            slug: slug_for(&inst.image_ref),
            mountpoint: inst.mountpoint.clone(),
            bootstrap: inst.bootstrap.clone(),
            refcount: if live {
                inst.refcount.load(Ordering::SeqCst)
            } else {
                0
            },
            holders: if live {
                inst.holders.lock().unwrap().len()
            } else {
                0
            },
            holder_keys: if live {
                let mut keys: Vec<String> = inst.holders.lock().unwrap().keys().cloned().collect();
                keys.sort();
                keys
            } else {
                Vec::new()
            },
            state: if live {
                format!("{:?}", inst.daemon.get_state())
            } else {
                "STOPPED".to_string()
            },
            live,
            updated_at: unix_now(),
            // In-process daemon: failover targets the snapshotter process itself,
            // so `kill -9` restarts it and the successor takes the mount over.
            pid: if live { std::process::id() } else { 0 },
            built_on_node: false,
            driver_override: inst.driver_override,
            registry_auth: inst.registry_auth,
            start_gap: inst.start_gap,
            released_at: (!live)
                .then(|| inst.released_at.load(Ordering::SeqCst))
                .filter(|&at| at != 0),
        }
    }

    /// Write the record of `inst` and wait until it is on the disk. The record
    /// of a live daemon is left as it is if this process wrote and synced the
    /// same one, apart from `updated_at`, and the file still holds it:
    /// containerd asks for the mounts of a running container again and again.
    async fn persist_instance_record(&self, inst: &DaemonInstance, live: bool) -> Result<()> {
        // Snapshot the record on the caller's thread (so it reflects state at
        // the call point), but run the fsync-heavy atomic write on the
        // blocking pool: two fsyncs per call would otherwise stall the compio
        // reactor on every Prepare-reuse and release under pod churn. Callers
        // await the result, so durability ordering with follow-up work (the
        // fd-store push on the park path) is unchanged.
        let record = self.record_for_instance(inst, live);
        let dir = self.record_dir();
        let path = self.record_path(&record.slug);
        let synced = {
            let mut synced = self.synced_records.lock().unwrap();
            Arc::clone(synced.entry(record.slug.clone()).or_default())
        };
        blocking::unblock(move || {
            let mut synced = synced.lock().unwrap();
            if let Some(last) = synced.as_ref()
                && record.live
                && *last
                    == (DaemonStatusRecord {
                        updated_at: last.updated_at,
                        ..record.clone()
                    })
                && fs::read(&path)
                    .ok()
                    .and_then(|bytes| serde_json::from_slice::<DaemonStatusRecord>(&bytes).ok())
                    .is_some_and(|on_disk| on_disk == *last)
            {
                return Ok(());
            }
            *synced = None;
            fs::create_dir_all(&dir).with_context(|| {
                format!("failed to create daemon record directory {}", dir.display())
            })?;
            let encoded =
                serde_json::to_vec_pretty(&record).context("failed to encode daemon record")?;
            atomic_write(&path, &encoded)
                .with_context(|| format!("failed to persist daemon record {}", path.display()))?;
            *synced = Some(record);
            Ok(())
        })
        .await
    }

    /// The persisted daemon records, or none when the records dir cannot be read. Records that
    /// cannot be read or decoded are left out: callers that must not act on a partial set use
    /// [`Self::try_read_persisted_records`] and check [`PersistedRecords::complete`].
    pub(crate) fn read_persisted_records(&self) -> Vec<DaemonStatusRecord> {
        match self.try_read_persisted_records() {
            Ok(read) => read.records,
            Err(e) => {
                warn!(error = %e, "failed to read daemon records directory");
                Vec::new()
            }
        }
    }

    /// The persisted daemon records; an unreadable records dir is an error, a missing one empty.
    /// A record that cannot be read or decoded is counted and logged, and the counts of the last
    /// read feed the `nydus_snapshotter_daemon_records_{unreadable,undecodable}` gauges.
    pub(crate) fn try_read_persisted_records(&self) -> io::Result<PersistedRecords> {
        let read = read_record_dir(&self.record_dir())?;
        self.note_record_read(&read);
        Ok(read)
    }

    fn note_record_read(&self, read: &PersistedRecords) {
        self.records_unreadable
            .store(read.unreadable, Ordering::Relaxed);
        self.records_undecodable
            .store(read.undecodable, Ordering::Relaxed);
    }

    /// (unreadable, undecodable) daemon records as of the last read of the records dir.
    pub fn bad_record_counts(&self) -> (usize, usize) {
        (
            self.records_unreadable.load(Ordering::Relaxed),
            self.records_undecodable.load(Ordering::Relaxed),
        )
    }
}

/// Read every record in `dir` (see [`DaemonSupervisor::try_read_persisted_records`]).
fn read_record_dir(dir: &Path) -> io::Result<PersistedRecords> {
    let mut out = PersistedRecords::default();
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(e),
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                warn!(error = %e, errno = ?e.raw_os_error(), "failed to list a daemon record");
                out.unreadable += 1;
                continue;
            }
        };
        let path = entry.path();
        // Skip tmp files left behind by a crash inside `atomic_write`.
        if path.extension().is_some_and(|e| e == "tmp") {
            continue;
        }
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            // Removed since the listing.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                warn!(
                    path = %path.display(),
                    error = %e,
                    errno = ?e.raw_os_error(),
                    "failed to read daemon record"
                );
                out.unreadable += 1;
                continue;
            }
        };
        match serde_json::from_slice::<DaemonStatusRecord>(&bytes) {
            Ok(record) => out.records.push(record),
            Err(e) => {
                warn!(path = %path.display(), error = %e, "failed to decode daemon record");
                out.undecodable += 1;
            }
        }
    }
    Ok(out)
}

/// One read of the persisted daemon records.
#[derive(Debug, Default)]
pub(crate) struct PersistedRecords {
    pub records: Vec<DaemonStatusRecord>,
    /// Records that could not be listed or read (one removed since the listing is not counted).
    pub unreadable: usize,
    /// Records that were read but do not decode.
    pub undecodable: usize,
}

impl PersistedRecords {
    /// Whether every record was read and decoded, so that a record missing from `records` is a
    /// daemon that has none.
    pub fn complete(&self) -> bool {
        self.unreadable == 0 && self.undecodable == 0
    }
}

/// The parked slugs without a live record whose fd and mount `restore_from_store` reclaims:
/// none unless every record was read (`records_complete`), since one that was not may be theirs.
fn reclaimable_parked<'a>(
    parked: impl IntoIterator<Item = &'a str>,
    live: &HashMap<&str, &DaemonStatusRecord>,
    records_complete: bool,
) -> Vec<&'a str> {
    parked
        .into_iter()
        .filter(|slug| records_complete && !live.contains_key(slug))
        .collect()
}

/// The start gap of a daemon of the image whose record is `previous`, starting at `now`: learned
/// from the release a stopped record marks (`released_at`); kept from any other record, since a
/// heal, a replacement, an upgrade or a start after a shutdown is no new start of the image.
fn start_gap_after(previous: Option<&DaemonStatusRecord>, now: i64) -> Option<u64> {
    let previous = previous?;
    match previous.released_at {
        Some(released_at) if !previous.live => {
            crate::retention::learn_gap(previous.start_gap, released_at, now)
        }
        _ => previous.start_gap,
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

/// Crash-safe small-file write: write a unique `<name><random>.tmp` beside `path`, fsync, rename
/// over `path`,
/// then fsync the parent directory. The records written through here (daemon
/// status records, `upgrade.state`, the tarfs verity sidecar) gate mount
/// takeover after a crash, so a torn write is worse than no file at all —
/// a truncated record silently disables failover on the next start.
///
/// The tmp file lives in the same directory as the target so the rename never
/// crosses filesystems. Callers stay synchronous: these are sub-KiB writes on
/// rare state transitions, and ordering with the systemd fd-store push matters.
fn atomic_write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;

    // A unique, exclusively created tmp file per call: concurrent persists of one record
    // (several sandboxes of the same image starting at once) must not truncate or rename each
    // other's file. A failed write's tmp file is removed when `tmp` drops.
    let parent = path.parent().unwrap_or(Path::new("."));
    let mut tmp = tempfile::Builder::new()
        .prefix(path.file_name().unwrap_or_default())
        .suffix(".tmp")
        .tempfile_in(parent)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;

    // Persist the rename itself: without the directory fsync a crash can
    // still lose the new entry (or resurrect the old one).
    if let Some(parent) = path.parent() {
        fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

/// Copies `src` to `dst` and extends the copy with a sparse hole to a multiple of the host page
/// size, so kernels with the file-backed EROFS partial-folio bug can read all of its metadata
/// (see `nydus_service::erofs_folio`).
fn stage_bootstrap(src: &Path, dst: &Path) -> io::Result<()> {
    fs::copy(src, dst)?;
    nydus_service::erofs_folio::pad_to_page_size(dst)
}

/// Pads the source of every file-backed EROFS mount whose source is a regular file under
/// `daemons` (one of ours) to the page size, in place, and returns how many it changed. A live
/// mount can hold a source that is not a page multiple, which [`stage_bootstrap`] and
/// [`mount_blockdev_erofs`] only rule out for the mounts they make themselves. Growing
/// the backing file with zeros fixes the live mount: a kernel with the partial-folio bug only
/// fails the read of a page that runs past the end of the file, and retries it on the next
/// access, so containers already running on the mount need no remount.
fn pad_live_erofs_sources(mounts: &str, daemons: &Path) -> usize {
    let page = nydus_utils::host_page_size();
    let mut padded = 0;
    for line in mounts.lines() {
        let mut fields = line.split_whitespace();
        let (Some(source), Some("erofs")) = (fields.next(), fields.nth(1)) else {
            continue;
        };
        let source = PathBuf::from(crate::recon::unescape_mount_field(source));
        let unaligned = fs::symlink_metadata(&source)
            .is_ok_and(|m| m.is_file() && !m.len().is_multiple_of(page));
        if !source.starts_with(daemons) || !unaligned {
            continue;
        }
        match nydus_service::erofs_folio::pad_to_page_size(&source) {
            Ok(()) => padded += 1,
            Err(e) => {
                warn!(source = %source.display(), error = %e, "failed to pad a live EROFS source")
            }
        }
    }
    padded
}

/// Removes what [`build_view`] leaves in `daemons/<slug>/stage/` when the process dies mid-build,
/// and returns how many entries: its `view.*` scratch dirs, whose `TempDir` never dropped, and its
/// `bootstrap.view.*` copies of a view not yet persisted as `bootstrap`. Call it at startup,
/// before anything builds a view. The cache GC counts stage files as pinned, so a leftover would
/// otherwise stay forever.
fn remove_view_leftovers(daemons: &Path) -> usize {
    let mut removed = 0;
    let Ok(slugs) = fs::read_dir(daemons) else {
        return 0;
    };
    for slug in slugs.flatten() {
        let Ok(entries) = fs::read_dir(slug.path().join("stage")) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            let removal = if kind.is_dir() && name.starts_with("view.") {
                fs::remove_dir_all(entry.path())
            } else if kind.is_file() && name.starts_with("bootstrap.view.") {
                fs::remove_file(entry.path())
            } else {
                continue;
            };
            match removal {
                Ok(()) => removed += 1,
                Err(e) => {
                    warn!(path = %entry.path().display(), error = %e, "failed to remove a node view leftover")
                }
            }
        }
    }
    removed
}

/// File in a fanotify stage dir recording the source its staged `bootstrap` is the node view of:
/// the SHA-256 of the source bootstrap. Present exactly while a node view is staged.
const VIEW_SOURCE_RECORD: &str = "bootstrap.view-of";

/// File in a fanotify stage dir recording that its staged node view passed the checks of
/// [`build_view`]: the SHA-256 of the staged file, the [`NODE_VIEW_FORMAT`] and the snapshotter
/// version (see [`view_check`]). A start mounts a view without building it again only while this
/// matches, or matches but for the version and the view passes this version's checks again.
const VIEW_CHECK_RECORD: &str = "bootstrap.view-checked";

use nydus_rafs::metadata::kernel_layout::NODE_VIEW_FORMAT;

fn source_digest(src: &Path) -> io::Result<String> {
    Ok(hex::encode(Sha256::digest(fs::read(src)?)))
}

/// How this node runs `nydus-image node-view`, and how long a run may take. It blocks the
/// image's first mount, and does a few passes over metadata only: well under a second per MiB.
struct NodeViewer {
    tool: crate::local_accel::LocalAccelConfig,
    /// `[snapshotter.cache]`, whose `node_view_timeout` bounds each run.
    cache: crate::config::CacheConfig,
}

/// A node view checked in this process, in a file of the stage dir only this process wrote.
/// Dropping it removes it.
struct BuiltView {
    file: tempfile::NamedTempFile,
    /// SHA-256 of the source it was built from.
    source_digest: String,
}

impl BuiltView {
    fn path(&self) -> PathBuf {
        self.file.path().to_path_buf()
    }
}

/// Copy the regular file `output` left by a subprocess into a file this process creates in
/// `dir`. `output` is opened without following a symlink and must have no other link, so the
/// copy holds what the subprocess wrote there, and nothing it may still hold open changes it.
fn take_subprocess_output(output: &Path, dir: &Path) -> io::Result<tempfile::NamedTempFile> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let mut src = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(output)?;
    let meta = src.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} is not a regular file with one link", output.display()),
        ));
    }
    let mut copy = tempfile::Builder::new()
        .prefix("bootstrap.view.")
        .tempfile_in(dir)?;
    io::copy(&mut src, copy.as_file_mut())?;
    copy.as_file().sync_all()?;
    Ok(copy)
}

/// Classify a failure to read or check a view: an OS error says nothing about the image.
fn view_error(e: impl Into<anyhow::Error>, what: &str) -> NodeViewError {
    let e = e.into();
    if e.chain().any(|c| nydus_utils::source_errno(c).is_some()) {
        NodeViewError::Failed(e.context(what.to_string()))
    } else {
        NodeViewError::Refused(format!("{what}: {e:#}"))
    }
}

/// Bucket bounds of [`node_view_seconds`] in microseconds: 50 ms to 120 s.
const NODE_VIEW_SECONDS_BOUNDS_US: [u64; 14] = [
    50_000,
    100_000,
    250_000,
    500_000,
    1_000_000,
    2_000_000,
    5_000_000,
    10_000_000,
    20_000_000,
    30_000_000,
    45_000_000,
    60_000_000,
    90_000_000,
    120_000_000,
];
type NodeViewHistogram =
    nydus_utils::metrics::DurationHistogram<{ NODE_VIEW_SECONDS_BOUNDS_US.len() }>;
static NODE_VIEW_SECONDS: [NodeViewHistogram; 3] =
    [const { NodeViewHistogram::new(NODE_VIEW_SECONDS_BOUNDS_US) }; 3];

/// Node view builds by `result`: `built`, `refused` (the image has no view, or it failed its
/// checks) or `failed` (the node could not build one, a timeout included).
pub fn node_view_seconds() -> [(&'static str, &'static NodeViewHistogram); 3] {
    [
        ("built", &NODE_VIEW_SECONDS[0]),
        ("refused", &NODE_VIEW_SECONDS[1]),
        ("failed", &NODE_VIEW_SECONDS[2]),
    ]
}

/// [`build_checked_view`], timed into [`node_view_seconds`].
fn build_view(
    viewer: &NodeViewer,
    src: &Path,
    source_digest: String,
    stage_dir: &Path,
) -> std::result::Result<BuiltView, NodeViewError> {
    let started = Instant::now();
    let view = build_checked_view(viewer, src, source_digest, stage_dir);
    let result = match &view {
        Ok(_) => 0,
        Err(NodeViewError::Refused(_)) => 1,
        Err(NodeViewError::Failed(_)) => 2,
    };
    NODE_VIEW_SECONDS[result].observe(started.elapsed());
    view
}

/// Build the node view of `src`, whose SHA-256 is `source_digest`, with `viewer` in a scratch
/// dir of `stage_dir`, the only place the subprocess may write (never the stage dir itself,
/// which holds the caches), and check it here: the fingerprints it stores must be exactly those
/// this process computes from its chunk table, and a kernel mount must read it exactly. These
/// checks are the only ones: the subprocess is untrusted and does not check its own output.
fn build_checked_view(
    viewer: &NodeViewer,
    src: &Path,
    source_digest: String,
    stage_dir: &Path,
) -> std::result::Result<BuiltView, NodeViewError> {
    let scratch = tempfile::Builder::new()
        .prefix("view.")
        .tempdir_in(stage_dir)
        .with_context(|| format!("failed to create a scratch dir in {}", stage_dir.display()))?;
    let output = scratch.path().join("bootstrap");
    let tool = crate::local_accel::LocalAccelConfig {
        work_dir: scratch.path().to_path_buf(),
        ..viewer.tool.clone()
    };
    let size = fs::metadata(src).map(|m| m.len()).unwrap_or(0);
    crate::local_accel::node_view(&tool, src, &output, viewer.cache.node_view_timeout(size))?;
    // Everything below reads this process's own copy, never the subprocess's scratch dir.
    let file = take_subprocess_output(&output, stage_dir)
        .map_err(|e| view_error(e, "cannot take the node view"))?;
    drop(scratch);
    let view = BuiltView {
        file,
        source_digest,
    };
    let path = view.path();

    check_view(&path)?;
    Ok(view)
}

/// The checks a node view must pass in this process before it is mounted: it loads, stores
/// exactly the fingerprints its chunks give, and a kernel mount reads it exactly.
fn check_view(path: &Path) -> std::result::Result<(), NodeViewError> {
    let config = Arc::new(nydus_api::ConfigV2::default());
    crate::source::contain_parse(
        || {
            let (rs, _) = nydus_rafs::metadata::RafsSuper::load_from_file(path, config, false)
                .map_err(|e| view_error(e, "the node view does not load"))?;
            nydus_rafs::metadata::kernel_layout::check_node_view(&rs, path).map_err(|e| {
                view_error(
                    e,
                    "the node view stores other fingerprints than its chunks give",
                )
            })
        },
        || NodeViewError::Refused("the node view check panicked".to_string()),
    )?;
    match source_unfit(FsDriverType::Fanotify, path, nydus_utils::host_page_size())
        .map_err(|e| view_error(e, "cannot check the node view"))?
    {
        None => Ok(()),
        Some(Unfit::Final(r) | Unfit::Layout(r)) => Err(NodeViewError::Refused(format!(
            "the node view is unfit for a kernel mount: {r}"
        ))),
    }
}

/// Stage directories whose missing node view was already reported.
static NO_VIEW_REPORTED: StdMutex<Option<HashSet<PathBuf>>> = StdMutex::new(None);

/// Stage the EROFS mount source of a fanotify daemon as `stage_dir/bootstrap`.
///
/// The node view of `src` is staged (padded to the page size, its source recorded) when
/// `want_view` (page cache sharing is enabled) or when `src` itself is unfit for a kernel mount
/// at its own block size or alignment; `trial` is a view already built for that decision.
/// Otherwise, and when sharing alone wanted a view that cannot be built, a padded copy of `src`
/// is staged. A stage dir staged from another source is emptied first (see [`wipe_stage`]); the
/// caller has detached any mount of it. An unfit `src` without a view fails, as does any I/O error on the way. Returns
/// whether it staged a view: only a view, whose fingerprints the node computed, may join the
/// page cache sharing domain.
fn stage_mount_source(
    viewer: &NodeViewer,
    src: &Path,
    stage_dir: &Path,
    want_view: bool,
    trial: Option<BuiltView>,
) -> Result<bool> {
    let staged = stage_dir.join("bootstrap");
    let record = stage_dir.join(VIEW_SOURCE_RECORD);
    let digest = source_digest(src).with_context(|| format!("failed to read {}", src.display()))?;
    if staged_from_other(src, &digest, stage_dir)? {
        wipe_stage(stage_dir, trial.as_ref().map(BuiltView::path).as_deref())?;
    }
    let unfit = source_unfit(FsDriverType::Fanotify, src, nydus_utils::host_page_size())?;
    if let Some(Unfit::Final(reason)) = &unfit {
        bail!("cannot mount {} with EROFS: {reason}", src.display());
    }
    if !want_view && unfit.is_none() {
        remove_view_records(stage_dir)?;
        stage_copy(src, &staged)?;
        return Ok(false);
    }
    if trial.is_none() && staged_view_is_current(&digest, stage_dir)? {
        VIEW_STAGING[0].fetch_add(1, Ordering::Relaxed);
        return Ok(true);
    }
    // `bootstrap.view-of` stays while the view is rebuilt: without it an interrupted rebuild
    // would leave a stage that looks staged from another source, and the next start would wipe
    // this image's caches. A view of this source checked earlier stays staged meanwhile.
    match fs::remove_file(stage_dir.join(VIEW_CHECK_RECORD)) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    match trial.map_or_else(|| build_view(viewer, src, digest, stage_dir), Ok) {
        Ok(view) => {
            VIEW_STAGING[1].fetch_add(1, Ordering::Relaxed);
            nydus_service::erofs_folio::pad_to_page_size(&view.path())?;
            view.file.persist(&staged).map_err(|e| e.error)?;
            atomic_write(
                &stage_dir.join(VIEW_CHECK_RECORD),
                view_check(&staged)?.as_bytes(),
            )?;
            atomic_write(&record, view.source_digest.as_bytes())?;
            Ok(true)
        }
        Err(e) => {
            if let Some(Unfit::Layout(reason)) = unfit {
                return Err(anyhow::Error::new(e).context(format!(
                    "{} is unfit ({reason}) and has no node view",
                    src.display()
                )));
            }
            let first = NO_VIEW_REPORTED
                .lock()
                .unwrap()
                .get_or_insert_with(HashSet::new)
                .insert(stage_dir.to_path_buf());
            if first {
                warn!(
                    source = %src.display(),
                    error = %format!("{e:#}"),
                    "no node view; mounting the image's own bootstrap without page cache sharing"
                );
            }
            remove_view_records(stage_dir)?;
            stage_copy(src, &staged)?;
            Ok(false)
        }
    }
}

/// Stage a padded copy of `src` as `staged`, keeping one already staged (padded again to the
/// current page size).
fn stage_copy(src: &Path, staged: &Path) -> Result<()> {
    if is_staged_copy(src, staged)? {
        nydus_service::erofs_folio::pad_to_page_size(staged)?;
    } else {
        stage_bootstrap(src, staged)?;
    }
    Ok(())
}

/// Node views staged for a fanotify start: mounted again as staged (`[0]`) and built (`[1]`).
static VIEW_STAGING: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];

/// Node views staged for fanotify starts so far: (mounted again as staged, built).
pub fn view_staging_counts() -> (u64, u64) {
    (
        VIEW_STAGING[0].load(Ordering::Relaxed),
        VIEW_STAGING[1].load(Ordering::Relaxed),
    )
}

/// Remove the records of a staged node view, its source record first: without it the stage dir
/// holds no view.
fn remove_view_records(stage_dir: &Path) -> io::Result<()> {
    for name in [VIEW_SOURCE_RECORD, VIEW_CHECK_RECORD] {
        match fs::remove_file(stage_dir.join(name)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    Ok(())
}

/// What [`VIEW_CHECK_RECORD`] holds for the view file `view`: its SHA-256, the
/// [`NODE_VIEW_FORMAT`] it was built as, the version of the snapshotter whose checks it passed and
/// the host page size it was padded to. A view staged under another page size is built again, so
/// the mount source stays the staged file.
fn view_check(view: &Path) -> io::Result<String> {
    Ok(format!(
        "{} format-{NODE_VIEW_FORMAT} {} {}",
        source_digest(view)?,
        env!("CARGO_PKG_VERSION"),
        nydus_utils::host_page_size()
    ))
}

/// Releases whose check record names no view format, and whose `nydus-image node-view` writes the
/// same bytes as [`NODE_VIEW_FORMAT`] 1 for the same source. 3.6.2 and older write another EROFS
/// uuid, so their views are built again.
const FORMAT_1_RELEASES: [&str; 2] = ["3.6.3", "3.6.4"];

/// `record` with the view format a release of [`FORMAT_1_RELEASES`] built its view as, in the
/// form of [`view_check`]; any other record as it is.
fn with_view_format(record: &str) -> String {
    match record.split(' ').collect::<Vec<_>>()[..] {
        [hash, version, page] if FORMAT_1_RELEASES.contains(&version) => {
            format!("{hash} format-1 {version} {page}")
        }
        _ => record.to_string(),
    }
}

/// Whether two [`view_check`] records agree in all but the snapshotter version.
fn agree_but_in_version(a: &str, b: &str) -> bool {
    let (a, b): (Vec<_>, Vec<_>) = (a.split(' ').collect(), b.split(' ').collect());
    a.len() == 4 && b.len() == 4 && (a[0], a[1], a[3]) == (b[0], b[1], b[3])
}

/// Whether the stage dir holds a node view of the source with SHA-256 `digest` that can be mounted
/// without building it again: it was built as this [`NODE_VIEW_FORMAT`], its bytes are what they
/// were when it was checked, and that check was this version's, or this version's checks pass on
/// it now (its record is then rewritten). Anything else is built again.
fn staged_view_is_current(digest: &str, stage_dir: &Path) -> io::Result<bool> {
    let read = |name: &str| match fs::read_to_string(stage_dir.join(name)) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    };
    let (Some(source), Some(checked)) = (read(VIEW_SOURCE_RECORD)?, read(VIEW_CHECK_RECORD)?)
    else {
        return Ok(false);
    };
    if source.trim() != digest {
        return Ok(false);
    }
    let staged = stage_dir.join("bootstrap");
    let current = match view_check(&staged) {
        Ok(current) => current,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    if checked.trim() == current {
        return Ok(true);
    }
    // Another release built and checked it: its checks may have been weaker than these.
    let checked = with_view_format(checked.trim());
    if !agree_but_in_version(&checked, &current) || check_view(&staged).is_err() {
        return Ok(false);
    }
    atomic_write(&stage_dir.join(VIEW_CHECK_RECORD), current.as_bytes())?;
    Ok(true)
}

/// Whether the stage dir's `bootstrap` was staged from `src`: as its node view (by the record),
/// or, without a record, as a copy. An unreadable record is an error, never a mismatch: a
/// mismatch replaces the live mount.
fn is_staged_from(src: &Path, stage_dir: &Path) -> io::Result<bool> {
    match fs::read_to_string(stage_dir.join(VIEW_SOURCE_RECORD)) {
        Ok(recorded) => Ok(source_digest(src)? == recorded.trim()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            is_staged_copy(src, &stage_dir.join("bootstrap"))
        }
        Err(e) => Err(e),
    }
}

/// Whether the stage dir holds a `bootstrap` staged from another source than `src`, whose SHA-256
/// is `digest`: a node view of another source, or a file that is no copy of `src`.
fn staged_from_other(src: &Path, digest: &str, stage_dir: &Path) -> io::Result<bool> {
    let staged = stage_dir.join("bootstrap");
    match fs::read_to_string(stage_dir.join(VIEW_SOURCE_RECORD)) {
        Ok(recorded) => Ok(recorded.trim() != digest),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            Ok(staged.exists() && !is_staged_copy(src, &staged)?)
        }
        Err(e) => Err(e),
    }
}

/// Remove everything in a fanotify stage dir but `keep`. The stage dir is named after the image
/// ref, so after its tag moved it still holds the caches of the image it named before, which
/// nothing would read or remove. Never runs under a mount of the daemon dir.
fn wipe_stage(stage_dir: &Path, keep: Option<&Path>) -> Result<()> {
    nydus_storage::cache::release_lenders_under(stage_dir);
    let wiped = wipe_stage_files(stage_dir, keep);
    // Again, for a lender a borrower opened while the files were being removed.
    nydus_storage::cache::release_lenders_under(stage_dir);
    wiped
}

/// [`wipe_stage`] without releasing lender descriptors.
fn wipe_stage_files(stage_dir: &Path, keep: Option<&Path>) -> Result<()> {
    let mountpoint = stage_dir.with_file_name("mnt");
    if mounted_at(&mountpoint)
        .with_context(|| format!("cannot tell whether {} is mounted", mountpoint.display()))?
    {
        bail!(
            "{} is still mounted; not wiping {}",
            mountpoint.display(),
            stage_dir.display()
        );
    }
    info!(stage = %stage_dir.display(), "removing the stage of another source");
    // The source record and the staged bootstrap go last: until then an interrupted wipe still
    // looks staged from another source, and the next start finishes it.
    let (record, staged) = (
        stage_dir.join(VIEW_SOURCE_RECORD),
        stage_dir.join("bootstrap"),
    );
    for entry in fs::read_dir(stage_dir)
        .with_context(|| format!("failed to read {}", stage_dir.display()))?
    {
        let path = entry
            .with_context(|| format!("failed to read {}", stage_dir.display()))?
            .path();
        if Some(path.as_path()) == keep || path == record || path == staged {
            continue;
        }
        let removed = if fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
            fs::remove_dir_all(&path)
        } else {
            fs::remove_file(&path)
        };
        removed.with_context(|| format!("failed to remove {}", path.display()))?;
    }
    for path in [record, staged] {
        match fs::remove_file(&path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => {
                return Err(e).with_context(|| format!("failed to remove {}", path.display()));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Whether `staged` holds what [`stage_bootstrap`] makes of `src` under any page size: `src`
/// followed by zeros. A missing `staged` is no copy; any other I/O error is an error.
fn is_staged_copy(src: &Path, staged: &Path) -> io::Result<bool> {
    let staged_len = match fs::metadata(staged) {
        Ok(meta) => meta.len(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    if staged_len < fs::metadata(src)?.len() {
        return Ok(false);
    }
    let (src, staged) = (fs::read(src)?, fs::read(staged)?);
    Ok(staged.starts_with(&src) && staged[src.len()..].iter().all(|&b| b == 0))
}

fn validate_spawn_request(image_ref: &str, bootstrap: &Path) -> Result<()> {
    if image_ref.trim().is_empty() {
        bail!("image reference must be non-empty to mount a Nydus image");
    }
    if !bootstrap.is_file() {
        bail!(
            "bootstrap {} is missing - is the meta layer extracted?",
            bootstrap.display()
        );
    }
    Ok(())
}

/// Refcount and holder set a daemon rebuilt or taken over from `record`
/// starts with. The refcount is restored as persisted (a daemon nobody held
/// stays at zero, so the reconciler can reclaim it) and never below the
/// restored holder count.
fn restored_holder_state(record: &DaemonStatusRecord) -> (usize, HashMap<String, Instant>) {
    let now = Instant::now();
    let holders: HashMap<String, Instant> = record
        .holder_keys
        .iter()
        .map(|k| (k.clone(), now))
        .collect();
    (record.refcount.max(holders.len()), holders)
}

fn is_healthy_state(state: DaemonState) -> bool {
    matches!(state, DaemonState::RUNNING | DaemonState::READY)
}

fn service_io_error(error: io::Error) -> ServiceError {
    ServiceError::WaitDaemon(error)
}

/// How an exported EROFS image of a blockdev or tarfs daemon dir relates to the bootstrap a
/// start serves. The dir is named after the image ref, whose tag can move to another image.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, PartialEq, Eq)]
enum ExportState {
    /// Mounted at the daemon's mountpoint and kept: exported from this bootstrap, or before
    /// sources were recorded.
    Mounted,
    /// Exported from this bootstrap.
    Current,
    /// Missing, or exported from another bootstrap.
    Stale,
}

/// File next to an exported EROFS image recording the SHA-256 of the bootstrap it was exported
/// from. Written after the image is in place, so an image without it is exported again.
#[cfg(any(target_os = "linux", test))]
fn export_source_record(disk_image: &Path) -> PathBuf {
    let mut name = disk_image.as_os_str().to_os_string();
    name.push(".source");
    PathBuf::from(name)
}

/// Whether `disk_image` can serve `bootstrap`. A mounted image is never replaced: one recorded as
/// exported from another bootstrap fails the start instead of serving the old image.
#[cfg(any(target_os = "linux", test))]
fn export_state(disk_image: &Path, bootstrap: &Path, mountpoint: &Path) -> Result<ExportState> {
    let record = export_source_record(disk_image);
    let same = match fs::read_to_string(&record) {
        Ok(recorded) => Some(
            recorded.trim()
                == source_digest(bootstrap)
                    .with_context(|| format!("failed to read {}", bootstrap.display()))?,
        ),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e).with_context(|| format!("failed to read {}", record.display())),
    };
    if is_mounted_at(mountpoint) {
        if same == Some(false) {
            bail!(
                "{} is mounted from {}, which was exported from another bootstrap",
                mountpoint.display(),
                disk_image.display()
            );
        }
        return Ok(ExportState::Mounted);
    }
    let exported = fs::metadata(disk_image).is_ok_and(|m| m.is_file() && m.len() > 0);
    Ok(if same == Some(true) && exported {
        ExportState::Current
    } else {
        ExportState::Stale
    })
}

/// Export `bootstrap` with `export` into a new file next to `disk_image`, move it into place and
/// record its source. The export tool writes into an existing file without truncating it, and a
/// lazily detached mount may still read the old file, so the image is never rewritten in place.
#[cfg(any(target_os = "linux", test))]
fn export_replacing<T>(
    disk_image: &Path,
    bootstrap: &Path,
    export: impl FnOnce(&Path) -> Result<T>,
) -> Result<T> {
    let record = export_source_record(disk_image);
    match fs::remove_file(&record) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            return Err(e).with_context(|| format!("failed to remove {}", record.display()));
        }
        _ => {}
    }
    let digest = source_digest(bootstrap)
        .with_context(|| format!("failed to read {}", bootstrap.display()))?;
    let dir = disk_image
        .parent()
        .with_context(|| format!("{} has no parent dir", disk_image.display()))?;
    fs::create_dir_all(dir)
        .with_context(|| format!("failed to create disk image directory {}", dir.display()))?;
    // A crash mid-export leaves a full-size temporary file behind.
    let mut sidecar = disk_image.as_os_str().to_os_string();
    sidecar.push(".verity.json");
    let keep = [record.clone(), PathBuf::from(sidecar)];
    for entry in fs::read_dir(dir).with_context(|| format!("failed to read {}", dir.display()))? {
        let path = entry
            .with_context(|| format!("failed to read {}", dir.display()))?
            .path();
        let temporary = path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("image.erofs."));
        if temporary && !keep.contains(&path) {
            fs::remove_file(&path)
                .with_context(|| format!("failed to remove {}", path.display()))?;
        }
    }
    let tmp = tempfile::Builder::new()
        .prefix("image.erofs.")
        .tempfile_in(dir)
        .with_context(|| format!("failed to create a temporary file in {}", dir.display()))?
        .into_temp_path();
    let out = export(&tmp)?;
    fs::File::open(&tmp)
        .and_then(|f| f.sync_all())
        .with_context(|| format!("failed to sync {}", tmp.display()))?;
    tmp.persist(disk_image)
        .map_err(|e| e.error)
        .with_context(|| format!("failed to move the export to {}", disk_image.display()))?;
    atomic_write(&record, digest.as_bytes())
        .with_context(|| format!("failed to write {}", record.display()))?;
    Ok(out)
}

#[cfg(target_os = "linux")]
fn export_blockdev_image(
    entry: nydus_api::BlobCacheEntry,
    disk_image: PathBuf,
    bootstrap: PathBuf,
    mountpoint: PathBuf,
    threads: u32,
) -> Result<()> {
    if export_state(&disk_image, &bootstrap, &mountpoint)? != ExportState::Stale {
        return Ok(());
    }
    export_replacing(&disk_image, &bootstrap, |out| {
        BlockDevice::export(entry, Some(out.display().to_string()), None, threads, false)
            .with_context(|| {
                format!(
                    "failed to export blockdev disk image {}",
                    disk_image.display()
                )
            })
    })?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn export_blockdev_image(
    _entry: nydus_api::BlobCacheEntry,
    _disk_image: PathBuf,
    _bootstrap: PathBuf,
    _mountpoint: PathBuf,
    _threads: u32,
) -> Result<()> {
    bail!("blockdev EROFS export requires Linux")
}

#[cfg(target_os = "linux")]
fn mount_blockdev_erofs(disk_image: PathBuf, mountpoint: PathBuf) -> Result<()> {
    fs::create_dir_all(&mountpoint).with_context(|| {
        format!(
            "failed to create blockdev EROFS mountpoint {}",
            mountpoint.display()
        )
    })?;
    if is_mounted_at(&mountpoint) {
        return Ok(());
    }
    // A regular file is mounted file-backed: pad it like a staged bootstrap. A block device
    // (the dm-verity path) reads through the block layer and needs nothing.
    if disk_image.is_file() {
        nydus_service::erofs_folio::pad_to_page_size(&disk_image).with_context(|| {
            format!(
                "failed to pad EROFS image {} to the page size",
                disk_image.display()
            )
        })?;
    }
    // Use the nix wrapper around `mount(2)` directly instead of shelling
    // out to `/sbin/mount`. Avoids arg-escaping foot-guns and lifts a
    // dependency on the host's mount CLI being on PATH. Loop-back attachment
    // for the disk image happens inside the kernel for `erofs` when the source
    // is a file. The image is untrusted, so its setuid bits and device nodes
    // are not honoured on this host-side mount; container overlays stacked on
    // it apply their own mount flags.
    use nix::mount::MsFlags;
    nix::mount::mount(
        Some(disk_image.as_path()),
        &mountpoint,
        Some("erofs"),
        MsFlags::MS_RDONLY | MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
        None::<&str>,
    )
    .with_context(|| {
        format!(
            "mount -t erofs -o ro,nosuid,nodev,loop {} {} failed",
            disk_image.display(),
            mountpoint.display()
        )
    })?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn mount_blockdev_erofs(_disk_image: PathBuf, _mountpoint: PathBuf) -> Result<()> {
    bail!("blockdev EROFS mount requires Linux")
}

#[cfg(target_os = "linux")]
fn unmount_blockdev_erofs(mountpoint: &Path) -> io::Result<()> {
    if !is_mounted_at(mountpoint) {
        return Ok(());
    }
    nix::mount::umount(mountpoint).map_err(|errno| {
        io::Error::other(format!(
            "umount {} failed with {errno}",
            mountpoint.display()
        ))
    })
}

#[cfg(not(target_os = "linux"))]
fn unmount_blockdev_erofs(_mountpoint: &Path) -> io::Result<()> {
    Ok(())
}

/// dm-verity mapping name for a tarfs image (`/dev/mapper/<name>`). Slug is
/// already filesystem-safe (alnum + `.-_`) and short, so it is a valid dm name.
fn tarfs_dm_name(slug: &str) -> String {
    format!("nydus-tarfs-{slug}")
}

/// Export the tarfs RAFS v6 bootstrap to a flat EROFS `.disk`, generating the
/// dm-verity hash tree when `verity` is set. Returns the verity parameters
/// (`Some`) when verity was generated, else `None`.
///
/// Idempotent + restart-safe: the verity parameters (which include the root
/// hash) are persisted next to the disk as `<disk>.verity.json`, so a
/// snapshotter restart can re-activate an existing image's dm-verity mapping
/// without re-exporting. The export itself is byte-compatible with an upstream
/// `nydus-image export --block --verity` artifact.
#[cfg(target_os = "linux")]
fn export_tarfs_image(
    entry: nydus_api::BlobCacheEntry,
    disk_image: PathBuf,
    bootstrap: PathBuf,
    mountpoint: PathBuf,
    threads: u32,
    verity: bool,
) -> Result<Option<TarfsVerityParams>> {
    let sidecar = verity_sidecar_path(&disk_image);
    match export_state(&disk_image, &bootstrap, &mountpoint)? {
        // The live mount is kept as it is (see `setup_and_mount_tarfs`).
        ExportState::Mounted => {
            return Ok(verity.then(|| load_verity_sidecar(&sidecar)).flatten());
        }
        ExportState::Current if !verity => return Ok(None),
        ExportState::Current => {
            if let Some(info) = load_verity_sidecar(&sidecar) {
                return Ok(Some(info));
            }
            // No cached verity params: export again to regenerate them.
        }
        ExportState::Stale => {}
    }
    // The parameters of another export must never pass for this one's.
    match fs::remove_file(&sidecar) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            return Err(e).with_context(|| format!("failed to remove {}", sidecar.display()));
        }
        _ => {}
    }
    let info = export_replacing(&disk_image, &bootstrap, |out| {
        BlockDevice::export(
            entry,
            Some(out.display().to_string()),
            None,
            threads,
            verity,
        )
        .with_context(|| format!("failed to export tarfs disk image {}", disk_image.display()))
    })?
    .map(|v| TarfsVerityParams {
        data_block_size: v.data_block_size,
        data_blocks: v.data_blocks,
        hash_offset: v.hash_offset,
        root_digest: v.root_digest,
    });
    if let Some(info) = info.as_ref() {
        store_verity_sidecar(&sidecar, info);
    }
    Ok(info)
}

#[cfg(not(target_os = "linux"))]
fn export_tarfs_image(
    _entry: nydus_api::BlobCacheEntry,
    _disk_image: PathBuf,
    _bootstrap: PathBuf,
    _mountpoint: PathBuf,
    _threads: u32,
    _verity: bool,
) -> Result<Option<TarfsVerityParams>> {
    bail!("tarfs EROFS export requires Linux")
}

#[cfg(target_os = "linux")]
fn verity_sidecar_path(disk_image: &Path) -> PathBuf {
    let mut name = disk_image.as_os_str().to_os_string();
    name.push(".verity.json");
    PathBuf::from(name)
}

#[cfg(target_os = "linux")]
fn load_verity_sidecar(path: &Path) -> Option<TarfsVerityParams> {
    let bytes = fs::read(path).ok()?;
    let v: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    Some(TarfsVerityParams {
        data_block_size: v.get("data_block_size")?.as_u64()?,
        data_blocks: v.get("data_blocks")?.as_u64()? as u32,
        hash_offset: v.get("hash_offset")?.as_u64()?,
        root_digest: v.get("root_digest")?.as_str()?.to_string(),
    })
}

#[cfg(target_os = "linux")]
fn store_verity_sidecar(path: &Path, info: &TarfsVerityParams) {
    let json = serde_json::json!({
        "data_block_size": info.data_block_size,
        "data_blocks": info.data_blocks,
        "hash_offset": info.hash_offset,
        "root_digest": info.root_digest,
    });
    if let Err(e) = serde_json::to_vec(&json)
        .map_err(io::Error::other)
        .and_then(|b| atomic_write(path, &b))
    {
        warn!(path = %path.display(), error = %e, "failed to persist tarfs verity sidecar; a restart will re-export");
    }
}

/// Attach + verity-open (if `verity_info` is `Some`) and mount the tarfs EROFS
/// image read-only. On the verity path the `.disk` is attached to a loop
/// device, `veritysetup open` maps `/dev/mapper/<dm_name>` over it (using the
/// standard upstream parameters), and that dm device is mounted; the returned
/// [`TarfsMount`] records both so teardown can reverse them. On the plain path
/// the kernel attaches the loop implicitly at `mount -t erofs` time, exactly
/// like the blockdev driver.
#[cfg(target_os = "linux")]
fn setup_and_mount_tarfs(
    cfg: &crate::config::TarfsConfig,
    disk_image: &Path,
    mountpoint: &Path,
    dm_name: &str,
    verity_info: Option<&TarfsVerityParams>,
) -> Result<TarfsMount> {
    fs::create_dir_all(mountpoint).with_context(|| {
        format!(
            "failed to create tarfs EROFS mountpoint {}",
            mountpoint.display()
        )
    })?;
    if is_mounted_at(mountpoint) {
        // Already mounted (e.g. a crash-recovery re-entry). The loop/dm
        // identities can't be recovered here; teardown still umounts, and the
        // leftover loop/dm are cleaned by the reconciler / next boot.
        return Ok(TarfsMount::default());
    }

    let Some(verity) = verity_info else {
        // Plain path: kernel-loop erofs mount of the .disk, no dm-verity.
        mount_blockdev_erofs(disk_image.to_path_buf(), mountpoint.to_path_buf())?;
        return Ok(TarfsMount::default());
    };

    // 1. Attach the .disk to a loop device (veritysetup needs a block device).
    let loop_dev = losetup_attach(cfg, disk_image)?;
    let mut mount = TarfsMount {
        loop_dev: Some(loop_dev.clone()),
        verity_name: None,
    };

    // 2. veritysetup open over the loop device (hash tree is in the same file).
    if let Err(e) = veritysetup_open(cfg, &loop_dev, dm_name, verity) {
        let _ = teardown_tarfs_mount(cfg, &mount, mountpoint);
        return Err(e);
    }
    mount.verity_name = Some(dm_name.to_string());

    // 3. Mount the verified dm device read-only.
    let dm_path = PathBuf::from(format!("/dev/mapper/{dm_name}"));
    if let Err(e) = mount_blockdev_erofs(dm_path, mountpoint.to_path_buf()) {
        let _ = teardown_tarfs_mount(cfg, &mount, mountpoint);
        return Err(e);
    }
    Ok(mount)
}

#[cfg(not(target_os = "linux"))]
fn setup_and_mount_tarfs(
    _cfg: &crate::config::TarfsConfig,
    _disk_image: &Path,
    _mountpoint: &Path,
    _dm_name: &str,
    _verity_info: Option<&TarfsVerityParams>,
) -> Result<TarfsMount> {
    bail!("tarfs mount requires Linux")
}

#[cfg(target_os = "linux")]
fn losetup_attach(cfg: &crate::config::TarfsConfig, disk_image: &Path) -> Result<String> {
    let output = std::process::Command::new(&cfg.losetup_path)
        .args(["--find", "--show", "--read-only"])
        .arg(disk_image)
        .output()
        .with_context(|| format!("failed to spawn {}", cfg.losetup_path.display()))?;
    if !output.status.success() {
        bail!(
            "losetup --find --show {} failed ({}): {}",
            disk_image.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let dev = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if dev.is_empty() {
        bail!("losetup returned an empty loop device path");
    }
    Ok(dev)
}

#[cfg(target_os = "linux")]
fn veritysetup_open(
    cfg: &crate::config::TarfsConfig,
    loop_dev: &str,
    dm_name: &str,
    v: &TarfsVerityParams,
) -> Result<()> {
    // Standard upstream parameters (see docs/nydus-image.md): data device and
    // hash device are the same loop device; the hash tree lives after
    // `hash_offset` in that file. Positional args: <data_dev> <name> <hash_dev> <root>.
    let output = std::process::Command::new(&cfg.veritysetup_path)
        .args([
            "open",
            "--no-superblock",
            "--format=1",
            "-s",
            "",
            "--hash=sha256",
            &format!("--data-block-size={}", v.data_block_size),
            "--hash-block-size=4096",
            &format!("--data-blocks={}", v.data_blocks),
            &format!("--hash-offset={}", v.hash_offset),
            loop_dev,
            dm_name,
            loop_dev,
            &v.root_digest,
        ])
        .output()
        .with_context(|| format!("failed to spawn {}", cfg.veritysetup_path.display()))?;
    if !output.status.success() {
        bail!(
            "veritysetup open {dm_name} failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

/// Reverse [`setup_and_mount_tarfs`]: umount, close the dm-verity mapping, then
/// detach the loop device. Every step is best-effort and independent so a
/// failure in one still attempts the rest.
#[cfg(target_os = "linux")]
fn teardown_tarfs_mount(
    cfg: &crate::config::TarfsConfig,
    mount: &TarfsMount,
    mountpoint: &Path,
) -> io::Result<()> {
    let mut first_err: Option<io::Error> = None;
    if let Err(e) = unmount_blockdev_erofs(mountpoint) {
        warn!(mountpoint = %mountpoint.display(), error = %e, "tarfs umount failed");
        first_err.get_or_insert(e);
    }
    if let Some(name) = mount.verity_name.as_deref() {
        let out = std::process::Command::new(&cfg.veritysetup_path)
            .args(["close", name])
            .output();
        match out {
            Ok(o) if !o.status.success() => {
                warn!(
                    dm = name,
                    "veritysetup close failed: {}",
                    String::from_utf8_lossy(&o.stderr).trim()
                );
            }
            Err(e) => warn!(dm = name, error = %e, "failed to spawn veritysetup close"),
            _ => {}
        }
    }
    if let Some(dev) = mount.loop_dev.as_deref() {
        let out = std::process::Command::new(&cfg.losetup_path)
            .args(["-d", dev])
            .output();
        match out {
            Ok(o) if !o.status.success() => {
                warn!(
                    loop_dev = dev,
                    "losetup -d failed: {}",
                    String::from_utf8_lossy(&o.stderr).trim()
                );
            }
            Err(e) => warn!(loop_dev = dev, error = %e, "failed to spawn losetup -d"),
            _ => {}
        }
    }
    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

#[cfg(not(target_os = "linux"))]
fn teardown_tarfs_mount(
    _cfg: &crate::config::TarfsConfig,
    _mount: &TarfsMount,
    _mountpoint: &Path,
) -> io::Result<()> {
    Ok(())
}

/// `umount2(MNT_DETACH)`: detaches the mountpoint immediately (new lookups no
/// longer see it) while existing holders keep their references until released.
/// The right tool for evicting a dead FUSE mount that hung consumers may still
/// reference.
#[cfg(target_os = "linux")]
fn detach_mount_lazy(mountpoint: &Path) -> io::Result<()> {
    nix::mount::umount2(mountpoint, nix::mount::MntFlags::MNT_DETACH).map_err(|errno| {
        io::Error::other(format!(
            "umount2(MNT_DETACH) {} failed with {errno}",
            mountpoint.display()
        ))
    })
}

#[cfg(not(target_os = "linux"))]
fn detach_mount_lazy(_mountpoint: &Path) -> io::Result<()> {
    Ok(())
}

/// Pop **every** layer of the mount stack at `mountpoint`, not just the top.
///
/// Earlier daemon generations stacked a fresh mount over the dead one on each
/// recovery (observed 9 deep in production), so a single `MNT_DETACH` merely
/// exposes the next corpse. Bounded to keep a pathological `/proc` parse from
/// looping forever. Returns the number of layers popped.
fn detach_mount_stack(mountpoint: &Path) -> io::Result<usize> {
    const MAX_STACK: usize = 64;
    let mut popped = 0;
    while is_mounted_at(mountpoint) {
        if popped >= MAX_STACK {
            return Err(io::Error::other(format!(
                "mount stack at {} deeper than {MAX_STACK}; giving up",
                mountpoint.display()
            )));
        }
        detach_mount_lazy(mountpoint)?;
        popped += 1;
    }
    Ok(popped)
}

#[cfg(not(target_os = "linux"))]
fn is_mounted_at(_mountpoint: &Path) -> bool {
    false
}

#[cfg(not(target_os = "linux"))]
fn mounted_at(_mountpoint: &Path) -> io::Result<bool> {
    Ok(false)
}

/// How a preserved fd should be re-attached at startup, decided purely from
/// the filesystem type observed at the record's mountpoint. Deliberately
/// independent of the configured driver: a fanotify-configured node still
/// mounts some images via fusedev (see `kernel_mount_unfit`), and those
/// parked `/dev/fuse` fds are just as adoptable as the group fds of fanotify
/// daemons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AdoptionRoute {
    /// EROFS mount: adopt the armed fanotify group fd (marks stay live).
    Fanotify,
    /// FUSE mount: adopt the `/dev/fuse` connection fd.
    Fusedev,
    /// Nothing (or something foreign) mounted: evict the fd, let the record
    /// rebuild decide.
    Evict,
}

fn adoption_route(mounted_fstype: Option<&str>) -> AdoptionRoute {
    match mounted_fstype {
        Some("erofs") => AdoptionRoute::Fanotify,
        Some(t) if t.contains("fuse") => AdoptionRoute::Fusedev,
        _ => AdoptionRoute::Evict,
    }
}

/// Whether startup may detach an instance-less mount of `fstype` that
/// `overlay_refs` container overlays use as a lowerdir: a dead FUSE mount
/// always, an unguarded EROFS mount only once nothing uses it.
///
/// Only a fanotify EROFS mount is unguarded without its daemon; its source is
/// the bootstrap file. Blockdev/tarfs EROFS mounts have a `/dev/` source.
fn orphan_mount_is_sweepable(mount_source: &str, fstype: &str, overlay_refs: usize) -> bool {
    fstype.contains("fuse")
        || (fstype == "erofs" && !mount_source.starts_with("/dev/") && overlay_refs == 0)
}

/// Outcome of a bounded filesystem probe.
#[derive(Debug)]
enum ProbeOutcome {
    Ok,
    Error(String),
    TimedOut,
}

/// Run `probe` against `mountpoint` on a dedicated thread, waiting at most
/// `timeout`. The wait happens on the blocking pool, never the compio reactor.
/// On timeout the probe thread is abandoned (it may be stuck in
/// uninterruptible I/O and cannot be cancelled); callers bound re-probing.
/// A slug's `probes_in_flight` entry, removed when this value drops: at the
/// end of the probe thread, or with the thread's closure if it never started.
/// Only the entry this marker inserted is removed, never a newer probe's.
struct InFlightMarker {
    map: Arc<StdMutex<HashMap<String, Instant>>>,
    slug: String,
    since: Instant,
}

impl InFlightMarker {
    fn insert(map: &Arc<StdMutex<HashMap<String, Instant>>>, slug: &str) -> Self {
        let since = Instant::now();
        map.lock().unwrap().insert(slug.to_string(), since);
        Self {
            map: map.clone(),
            slug: slug.to_string(),
            since,
        }
    }
}

impl Drop for InFlightMarker {
    fn drop(&mut self) {
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if map.get(&self.slug) == Some(&self.since) {
            map.remove(&self.slug);
        }
    }
}

/// Run `probe` on its own thread, waiting at most `timeout`. `done` is dropped
/// by that thread once the probe returns, however long that takes.
async fn probe_with_timeout<D: Send + 'static>(
    mountpoint: PathBuf,
    timeout: Duration,
    probe: fn(&Path) -> Result<(), String>,
    done: D,
) -> ProbeOutcome {
    blocking::unblock(move || {
        let (tx, rx) = std::sync::mpsc::channel();
        let spawned = std::thread::Builder::new()
            .name("nydus-mount-probe".into())
            .spawn(move || {
                let result = probe(&mountpoint);
                drop(done);
                let _ = tx.send(result);
            });
        if let Err(e) = spawned {
            return ProbeOutcome::Error(format!("failed to spawn probe thread: {e}"));
        }
        match rx.recv_timeout(timeout) {
            Ok(Ok(())) => ProbeOutcome::Ok,
            Ok(Err(e)) => ProbeOutcome::Error(e),
            Err(_) => ProbeOutcome::TimedOut,
        }
    })
    .await
}

/// Read one byte of the first non-empty regular file found breadth-first within
/// `READ_PROBE_ENTRIES` directory entries; a mount with no such file passes.
fn read_data_probe(mountpoint: &Path) -> Result<(), String> {
    use std::io::Read;
    const READ_PROBE_ENTRIES: usize = 256;
    let failed = |path: &Path, e: std::io::Error| format!("{}: {e}", path.display());
    let mut dirs = std::collections::VecDeque::from([mountpoint.to_path_buf()]);
    let mut seen = 0;
    while let Some(dir) = dirs.pop_front() {
        for entry in fs::read_dir(&dir).map_err(|e| failed(&dir, e))? {
            seen += 1;
            if seen > READ_PROBE_ENTRIES {
                return Ok(());
            }
            let entry = entry.map_err(|e| failed(&dir, e))?;
            let path = entry.path();
            let meta = entry.metadata().map_err(|e| failed(&path, e))?;
            if meta.is_dir() {
                dirs.push_back(path);
            } else if meta.is_file() && meta.len() > 0 {
                return fs::File::open(&path)
                    .and_then(|mut f| f.read_exact(&mut [0u8; 1]))
                    .map_err(|e| failed(&path, e));
            }
        }
    }
    Ok(())
}

/// Number of overlay mounts whose `lowerdir=` chain references `mountpoint` —
/// the container rootfs instances that break when that mount dies.
#[cfg(target_os = "linux")]
fn overlay_refs_of(mountpoint: &Path) -> io::Result<usize> {
    let mounts = fs::read_to_string("/proc/self/mounts")?;
    let needle = mountpoint.display().to_string();
    Ok(mounts
        .lines()
        .filter(|line| {
            let mut fields = line.split_whitespace();
            let fstype = fields.nth(2);
            let options = fields.next();
            matches!(fstype, Some("overlay"))
                && options.is_some_and(|opts| overlay_references(opts, &needle))
        })
        .count())
}

#[cfg(not(target_os = "linux"))]
fn overlay_refs_of(_mountpoint: &Path) -> io::Result<usize> {
    Ok(0)
}

/// Does an overlay mount-options string reference `daemon_mnt` as a lowerdir
/// component? Handles the comma-separated option list and the colon-separated
/// `lowerdir=` value, matching whole path components only.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn overlay_references(options: &str, daemon_mnt: &str) -> bool {
    options
        .split(',')
        .filter_map(|opt| opt.strip_prefix("lowerdir="))
        .flat_map(|dirs| dirs.split(':'))
        .any(|dir| {
            dir == daemon_mnt
                || dir
                    .strip_prefix(daemon_mnt)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
}

/// Filesystem type of the mount at `mountpoint` (`/proc/self/mounts` field 3),
/// or `None` when nothing is mounted there.
fn mount_fstype_at(mountpoint: &Path) -> Option<String> {
    mount_at(mountpoint).map(|(_, fstype)| fstype)
}

/// Whether the mount at `mountpoint` (a daemon dir's `mnt`) is a fanotify daemon's EROFS mount.
fn is_fanotify_mount(mountpoint: &Path) -> bool {
    mount_at(mountpoint)
        .is_some_and(|(source, fstype)| is_fanotify_mount_entry(mountpoint, &source, &fstype))
}

/// Whether a `/proc/self/mounts` entry at `mountpoint` is a fanotify daemon's EROFS mount: its
/// source is the bootstrap staged in the `stage` dir beside `mountpoint`. Blockdev and tarfs
/// mount their exported disk images instead.
fn is_fanotify_mount_entry(mountpoint: &Path, source: &str, fstype: &str) -> bool {
    fstype == "erofs"
        && Path::new(&crate::recon::unescape_mount_field(source))
            == mountpoint.with_file_name("stage").join("bootstrap")
}

/// The driver `start_instance` serves an image with, and why it is not the `requested` one,
/// if it is not.
///
/// A live fanotify mount at the image's mountpoint keeps fanotify whatever is requested: it
/// was judged fit when it was mounted, containers' overlays may sit on it, and FUSE stacked on
/// top would leave them reading it unserved. Otherwise a request for fanotify takes FUSE when
/// `unfit` gives a reason. An error from `unfit` fails the start.
fn serving_driver(
    requested: FsDriverType,
    live_fanotify_mount: bool,
    unfit: impl FnOnce() -> Result<Option<String>>,
) -> Result<(FsDriverType, Option<String>)> {
    if live_fanotify_mount {
        return Ok((FsDriverType::Fanotify, None));
    }
    if requested != FsDriverType::Fanotify {
        return Ok((requested, None));
    }
    Ok(match unfit()? {
        None => (FsDriverType::Fanotify, None),
        Some(reason) => (FsDriverType::Fusedev, Some(reason)),
    })
}

/// Why a kernel EROFS mount through fanotify cannot serve a bootstrap as it is.
#[derive(Debug, PartialEq, Eq)]
enum Unfit {
    /// Nothing helps: the image takes FUSE for this reason.
    Final(String),
    /// The image's own block size, device table or chunk addresses; its node view, which is
    /// what gets mounted, may still be fit.
    Layout(String),
}

/// Why a kernel EROFS mount through fanotify cannot serve `bootstrap` as it is on a node whose
/// active driver is `node_driver` and whose pages are `page_size` bytes, or `None` when it can.
///
/// EROFS mounts only RAFS v6, and only with blocks no larger than a page. The kernel follows
/// only `blkaddr * block_size` of each chunk, so an image whose chunk addresses disagree with
/// its chunk table (16K/64K-block images built before v6 chunk starts were padded to the
/// block size) would be misread without any error.
///
/// Only a verdict on the image is a reason. A bootstrap that cannot be read or loaded is an
/// error: FUSE could not serve it either, and the start is retried.
///
/// A staged view is checked with this again by every other release, so a stricter check needs no
/// [`NODE_VIEW_FORMAT`] bump.
fn source_unfit(
    node_driver: FsDriverType,
    bootstrap: &Path,
    page_size: u64,
) -> Result<Option<Unfit>> {
    use nydus_rafs::RafsError;
    use nydus_rafs::metadata::RafsSuper;

    if node_driver != FsDriverType::Fanotify {
        return Ok(Some(Unfit::Final(format!(
            "the node serves images with {node_driver:?}"
        ))));
    }
    let config = Arc::new(nydus_api::ConfigV2::default());
    // A panic loading it is an error, not a reason: FUSE would load it the same way.
    let (sb, _) = crate::source::contain_parse(
        || RafsSuper::load_from_file(bootstrap, config, false).map_err(anyhow::Error::new),
        || anyhow::anyhow!("the bootstrap parser panicked"),
    )
    .with_context(|| format!("failed to load bootstrap {}", bootstrap.display()))?;
    if !sb.meta.is_v6() {
        return Ok(Some(Unfit::Final("RAFS v5 bootstrap".to_string())));
    }
    let block_size = 1u64 << sb.meta.blkszbits;
    if block_size > page_size {
        return Ok(Some(Unfit::Layout(format!(
            "EROFS block size {block_size} exceeds the {page_size}-byte page size"
        ))));
    }
    if sb.meta.blob_device_table_count == 0 && !sb.superblock.get_blob_infos().is_empty() {
        return Ok(Some(Unfit::Layout(
            "bootstrap has no EROFS device table".to_string(),
        )));
    }
    // A panic here is an error too: FUSE walks the same chunk tables in-process.
    match crate::source::contain_parse(|| Ok(sb.check_v6_block_addrs(bootstrap)), || ()) {
        Err(()) => Err(anyhow::anyhow!(
            "the chunk layout check of {} panicked",
            bootstrap.display()
        )),
        Ok(Ok(())) => Ok(None),
        Ok(Err(e @ RafsError::InvalidMetadata(_))) => Ok(Some(Unfit::Layout(format!(
            "chunk layout a kernel mount would misread: {e}"
        )))),
        Ok(Err(e)) => Err(anyhow::Error::new(e).context(format!(
            "failed to check the chunk layout of {}",
            bootstrap.display()
        ))),
    }
}

/// Source and filesystem type (`/proc/self/mounts` fields 1 and 3) of the
/// top mount at `mountpoint`, or `None` when nothing is mounted there.
#[cfg(target_os = "linux")]
fn mount_at(mountpoint: &Path) -> Option<(String, String)> {
    let target = mountpoint.display().to_string();
    let escaped = target.replace(' ', "\\040");
    fs::read_to_string("/proc/self/mounts")
        .ok()?
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let source = fields.next()?;
            let path = fields.next()?;
            let fstype = fields.next()?;
            (path == target || path == escaped).then(|| (source.to_string(), fstype.to_string()))
        })
        .next_back() // last entry wins: the top of any mount stack
}

#[cfg(not(target_os = "linux"))]
fn mount_at(_mountpoint: &Path) -> Option<(String, String)> {
    None
}

#[cfg(target_os = "linux")]
fn is_mounted_at(mountpoint: &Path) -> bool {
    mounted_at(mountpoint).unwrap_or(false)
}

/// Whether anything is mounted at `mountpoint`; an unreadable mount table is an error.
#[cfg(target_os = "linux")]
fn mounted_at(mountpoint: &Path) -> io::Result<bool> {
    let target = mountpoint.display().to_string();
    let escaped = target.replace(' ', "\\040");
    let mounts = fs::read_to_string("/proc/self/mounts")?;
    Ok(mounts.lines().any(|line| {
        line.split_whitespace()
            .nth(1)
            .is_some_and(|path| path == target || path == escaped)
    }))
}

/// `FDNAME` of the token `preserve_for_failover` parks in systemd's fd store: a memfd holding
/// its process's nonce and then, one per line, the slugs whose fanotify workers it stopped after
/// they answered every event they read (see `events_answered_token`). The name is never a slug,
/// which starts with 16 hex digits. Releases v3.0.1 through v3.6.0 evict a parked fd that no
/// daemon record names, so a token never outlives a process that does not consume it.
const EVENTS_ANSWERED_FDNAME: &str = "fanotify-events-answered";

/// Sweeps never go past this fd number. A reader takes the lowest free fd, so an event fd above
/// it means more than this many descriptors open at once; this process raises its own limit to at
/// most `RLIMIT_NOFILE_MAX`, and only an inherited limit (`LimitNOFILE=infinity`) goes above.
const SWEEP_FD_CAP: u64 = 1 << 20;

/// What the predecessor recorded in `fanotify-nofile` (see `DaemonSupervisor::nofile_record`).
#[derive(Clone, Copy, Debug, PartialEq)]
struct PredecessorRecord {
    nofile: u64,
    nonce: u64,
}

/// The memfd behind an [`EVENTS_ANSWERED_FDNAME`] token of the process with `nonce`: the nonce in
/// hex on the first line, then the `slugs` it vouches for.
#[cfg(target_os = "linux")]
fn events_answered_token(nonce: u64, slugs: &[String]) -> Result<std::os::fd::OwnedFd> {
    use std::io::Write;
    use std::os::fd::FromRawFd;
    // The raw syscall, not glibc's wrapper: the cross toolchains link against a glibc older than
    // 2.27, which has no `memfd_create` symbol.
    // SAFETY: the name is NUL-terminated and the flags are plain integers; the result is checked.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_memfd_create,
            c"nydus-events-answered".as_ptr(),
            libc::MFD_CLOEXEC,
        )
    } as libc::c_int;
    if fd < 0 {
        return Err(io::Error::last_os_error()).context("memfd_create");
    }
    // SAFETY: `fd` is the new memfd, owned by nothing else.
    let mut file = fs::File::from(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) });
    let mut text = format!("{nonce:016x}");
    for slug in slugs {
        text.push('\n');
        text.push_str(slug);
    }
    file.write_all(text.as_bytes())
        .context("write the events-answered token")?;
    Ok(file.into())
}

/// Take the [`EVENTS_ANSWERED_FDNAME`] token out of `stored` and out of systemd's store, and
/// return the slugs it lists. `None` when it cannot be evicted from the store (a token left there
/// would vouch for a later process that never parked one), and see [`read_events_answered`].
fn take_events_answered(
    stored: &mut HashMap<String, Vec<std::os::fd::OwnedFd>>,
    predecessor_nonce: Option<u64>,
) -> Option<HashSet<String>> {
    let tokens = stored.remove(EVENTS_ANSWERED_FDNAME)?;
    match crate::fdstore::remove_fd(EVENTS_ANSWERED_FDNAME) {
        Ok(true) => read_events_answered(tokens, predecessor_nonce),
        Ok(false) => {
            warn!(
                "no fd store to evict the fanotify events-answered token from; sweeping every parked group"
            );
            None
        }
        Err(e) => {
            warn!(
                error = format!("{e:#}"),
                "cannot evict the fanotify events-answered token; sweeping every parked group"
            );
            None
        }
    }
}

/// The slugs listed by the one token in `tokens`, if it was written by the process whose record
/// carried `predecessor_nonce`. `None` for no or several tokens, an unreadable one, or one of any
/// other process: a token an older process parked and a process in between never evicted
/// vouches for groups that process may have read since.
fn read_events_answered(
    mut tokens: Vec<std::os::fd::OwnedFd>,
    predecessor_nonce: Option<u64>,
) -> Option<HashSet<String>> {
    use std::io::{Read, Seek};
    let token = match (tokens.pop(), tokens.is_empty()) {
        (Some(token), true) => token,
        _ => {
            warn!("ignoring a malformed fanotify events-answered token");
            return None;
        }
    };
    let mut file = fs::File::from(token);
    let mut text = String::new();
    if let Err(e) = file.rewind().and_then(|()| file.read_to_string(&mut text)) {
        warn!(error = %e, "cannot read the fanotify events-answered token; sweeping every parked group");
        return None;
    }
    let mut lines = text.lines();
    let nonce = lines.next().and_then(|n| u64::from_str_radix(n, 16).ok());
    if nonce.is_none() || nonce != predecessor_nonce {
        warn!(
            "ignoring a fanotify events-answered token the predecessor did not write; sweeping every parked group"
        );
        return None;
    }
    Some(lines.map(str::to_string).collect())
}

/// The slugs an events-answered token lists, given `(slug, armed, sealed)` for each daemon
/// `preserve_for_failover` went through: every armed daemon whose workers it stopped and sealed,
/// except those whose group this process's startup sweep failed (`unswept`), since events a dead
/// predecessor read may still be stranded on it.
#[cfg(target_os = "linux")]
fn events_answered_slugs(
    stopped: &[(String, bool, bool)],
    unswept: &HashSet<String>,
) -> Vec<String> {
    stopped
        .iter()
        .filter(|(slug, armed, sealed)| *armed && *sealed && !unswept.contains(slug))
        .map(|(slug, _, _)| slug.clone())
        .collect()
}

/// The parked descriptors of every slug the predecessor did not vouch for in `answered` (all of
/// them without a token).
fn groups_to_sweep(
    stored: &HashMap<String, Vec<std::os::fd::OwnedFd>>,
    answered: Option<&HashSet<String>>,
) -> Vec<(String, std::os::fd::RawFd)> {
    stored
        .iter()
        .filter(|(slug, _)| answered.is_none_or(|answered| !answered.contains(*slug)))
        .flat_map(|(slug, fds)| fds.iter().map(|fd| (slug.clone(), fd.as_raw_fd())))
        .collect()
}

/// This process's soft `RLIMIT_NOFILE`.
fn current_nofile() -> io::Result<u64> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid, writable `rlimit`.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(limit.rlim_cur)
}

/// How many fd numbers to sweep: event fds lie below the soft limit of the dead reader, which
/// the predecessor recorded (`predecessor`) or, for a predecessor that records none, is at most
/// the larger of this process's and the limit every release raises itself to.
fn sweep_fd_bound(predecessor: Option<u64>, current: u64) -> std::os::fd::RawFd {
    predecessor
        .unwrap_or(nydus_utils::fd_limit::RLIMIT_NOFILE_MAX)
        .max(current)
        .min(SWEEP_FD_CAP) as std::os::fd::RawFd
}

/// Deny the events a dead predecessor read from `groups` and never answered
/// (`nydus_service::fanotify::deny_stranded_events`), before any worker reads them: on at most
/// one thread per CPU, one group at a time each. Descriptors that are not fanotify groups are
/// left alone. Returns the slugs of the groups whose sweep failed.
async fn deny_stranded_events(
    groups: Vec<(String, std::os::fd::RawFd)>,
    fd_limit: std::os::fd::RawFd,
) -> Vec<String> {
    #[cfg(target_os = "linux")]
    return blocking::unblock(move || {
        let next = AtomicUsize::new(0);
        let failed = StdMutex::new(Vec::new());
        let threads = std::thread::available_parallelism()
            .map_or(1, |n| n.get())
            .min(groups.len());
        std::thread::scope(|scope| {
            for _ in 0..threads {
                scope.spawn(|| {
                    while let Some((slug, fd)) = groups.get(next.fetch_add(1, Ordering::Relaxed)) {
                        match nydus_service::fanotify::deny_stranded_events(*fd, fd_limit) {
                            Ok(None | Some(0)) => {}
                            Ok(Some(denied)) => warn!(
                                slug,
                                denied, "denied fanotify events a dead predecessor never answered"
                            ),
                            Err(e) => {
                                warn!(
                                    slug,
                                    error = %e,
                                    "cannot sweep a parked fanotify group for unanswered events"
                                );
                                failed.lock().unwrap().push(slug.clone());
                            }
                        }
                    }
                });
            }
        });
        failed.into_inner().unwrap()
    })
    .await;
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (groups, fd_limit);
        Vec::new()
    }
}

/// A parked group [`DaemonSupervisor::deny_group`] keeps denying, with the identity of the
/// blob cache files of its stage dir when it began: the files it marks.
#[cfg(target_os = "linux")]
struct DeniedGroup {
    _denying: nydus_service::fanotify::DenyingGroup,
    cache_files: Vec<(PathBuf, (u64, u64))>,
}

/// The device and inode of each blob cache file (`*.blob.data`) in `dir`.
#[cfg(target_os = "linux")]
fn file_identities(dir: &Path) -> Vec<(PathBuf, (u64, u64))> {
    use std::os::unix::fs::MetadataExt;
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|entry| {
            if !entry.file_name().to_string_lossy().ends_with(".blob.data") {
                return None;
            }
            let meta = fs::symlink_metadata(entry.path()).ok()?;
            meta.is_file()
                .then(|| (entry.path(), (meta.dev(), meta.ino())))
        })
        .collect()
}

/// Whether every file of `files` is still the same file at the same path.
#[cfg(target_os = "linux")]
fn identities_unchanged(files: &[(PathBuf, (u64, u64))]) -> bool {
    use std::os::unix::fs::MetadataExt;
    files.iter().all(|(path, id)| {
        fs::symlink_metadata(path).is_ok_and(|meta| (meta.dev(), meta.ino()) == *id)
    })
}

/// Stop a fanotify daemon whose takeover failed, its workers first and without answering
/// what is queued, so whoever holds the group next answers every event exactly once.
#[cfg(target_os = "linux")]
fn stop_without_answering(daemon: &Arc<dyn NydusDaemon>) {
    if let Some(controller) = daemon
        .as_any()
        .downcast_ref::<nydus_service::ServiceController>()
    {
        drop(controller.suspend_fanotify_handlers());
    }
    let _ = daemon.trigger_stop();
    let _ = daemon.wait();
}

/// Stop a daemon's service threads WITHOUT unmounting its mountpoint or
/// removing the directory. Used when the kernel mount must survive (an EROFS
/// mount healed in place by an immediate restart) — `stop_instance`'s
/// `umount()` would tear the mount away under live container overlays.
fn stop_daemon_keep_mount(inst: &DaemonInstance) {
    debug!(image_ref = %inst.image_ref, "stopping nydus daemon (keeping its mount)");
    if let Err(e) = inst.daemon.trigger_stop() {
        warn!(image_ref = %inst.image_ref, error = %e, "trigger_stop failed");
    }
    if let Err(e) = inst.daemon.wait() {
        warn!(image_ref = %inst.image_ref, error = %e, "wait failed");
    }
}

/// Stop an instance nothing references any more and remove its kernel mount.
///
/// A fanotify daemon's `umount()` only stops its handlers and leaves the EROFS
/// mount in place (the in-place restart path relies on that), so the mount is
/// removed here first: each handler is drained and its mount unmounted while
/// the group fd is still open, because `fanotify_release()` fail-opens every
/// event still queued when the fd closes.
fn stop_unreferenced_instance(inst: &DaemonInstance) -> Result<()> {
    if let Err(e) = unmount_fanotify(inst) {
        warn!(image_ref = %inst.image_ref, error = %e, "failed to unmount fanotify EROFS mount");
    }
    stop_instance(inst)
}

/// Unmount a fanotify daemon's EROFS mount and take its handler out. If the mount is busy, the
/// daemon serves it again and this fails. Does nothing for other daemons.
fn unmount_fanotify(inst: &DaemonInstance) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    if let Some(controller) = inst
        .daemon
        .as_any()
        .downcast_ref::<nydus_service::ServiceController>()
    {
        return controller.unregister_fanotify_handlers();
    }
    #[cfg(not(target_os = "linux"))]
    let _ = inst;
    Ok(())
}

/// `unmount_fanotify`, but a busy mount fails at once, and its daemon serves it all the while.
fn unmount_free_fanotify(inst: &DaemonInstance) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    if is_fanotify_mount(&inst.mountpoint) {
        nix::mount::umount(&inst.mountpoint)?;
    }
    unmount_fanotify(inst)
}

fn stop_instance(inst: &DaemonInstance) -> Result<()> {
    debug!(image_ref = %inst.image_ref, "stopping nydus daemon");
    if let Err(e) = inst.daemon.trigger_stop() {
        warn!(image_ref = %inst.image_ref, error = %e, "trigger_stop failed");
    }
    if let Err(e) = inst.daemon.umount() {
        warn!(image_ref = %inst.image_ref, error = %e, "umount failed");
    }
    if let Err(e) = inst.daemon.wait() {
        warn!(image_ref = %inst.image_ref, error = %e, "wait failed");
    }
    if let Err(e) = fs::remove_dir(&inst.mountpoint) {
        debug!(
            image_ref = %inst.image_ref,
            error = %e,
            "could not remove daemon mountpoint (likely already gone)"
        );
    }
    Ok(())
}

/// Poll the daemon state machine until RUNNING (or failure/timeout).
///
/// This can spin for up to `timeout` (30 s) and the ensure paths run on the
/// shared compio gRPC runtime, so callers MUST go through
/// [`wait_for_running_off_reactor`] — a `thread::sleep` inline on the reactor
/// would stall every in-flight RPC behind one slow daemon start.
fn wait_for_running(daemon: &dyn NydusDaemon, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        match daemon.get_state() {
            DaemonState::RUNNING => return Ok(()),
            DaemonState::INIT | DaemonState::READY => {}
            other => bail!("nydus daemon entered unexpected state {:?}", other),
        }
        if Instant::now() >= deadline {
            bail!("nydus daemon did not reach RUNNING within {:?}", timeout);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Run [`wait_for_running`] on the blocking pool. Deliberately NOT a
/// `compio::time::sleep` loop: compio futures are `!Send`, and the ensure
/// paths must stay `Send` for the tonic `Snapshots` trait's futures.
async fn wait_for_running_off_reactor(
    daemon: Arc<dyn NydusDaemon>,
    timeout: Duration,
) -> Result<()> {
    blocking::unblock(move || wait_for_running(&*daemon, timeout)).await
}

/// A daemon recovered more recently than this is skipped by the next
/// `recover()` pass — restart loops on a deterministically-failing daemon
/// help nobody and churn consumer mounts.
const RECOVERY_FLAP_WINDOW: Duration = Duration::from_secs(600);

/// Runtime directory for failover supervisor sockets. Kept short and on a
/// tmpfs (`/run`) because AF_UNIX paths are capped at ~108 bytes — the per-image
/// daemon dir `{root}/daemons/<slug>/` already blows past that, so the socket
/// can't live there.
const FAILOVER_SOCK_DIR: &str = "/run/nydus-failover";

/// Path of a daemon's transient failover supervisor socket (used only during
/// capture-at-mount and replay-at-restore). Short by construction so the bind
/// stays under the AF_UNIX `sun_path` limit.
fn supervisor_sock_path(slug: &str) -> PathBuf {
    PathBuf::from(FAILOVER_SOCK_DIR).join(format!("{slug}.sock"))
}

/// Stable filesystem-safe slug for a per-image directory name.
pub fn slug_for(image_ref: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(image_ref.as_bytes());
    let digest = hasher.finalize();
    let hex: String = digest.iter().take(8).map(|b| format!("{b:02x}")).collect();
    let sanitized: String = image_ref
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .take(40)
        .collect();
    if sanitized.is_empty() {
        hex
    } else {
        format!("{hex}-{sanitized}")
    }
}

/// A RUNNING in-process instance backed by an inert [`BlockdevDaemon`] shell,
/// for tests that need a live daemon without any kernel mount.
#[cfg(test)]
fn test_daemon_instance(image_ref: &str, mountpoint: PathBuf) -> DaemonInstance {
    let daemon: Arc<dyn NydusDaemon> = Arc::new(test_blockdev_daemon(mountpoint.clone()));
    test_instance_with_daemon(image_ref, mountpoint, daemon)
}

#[cfg(test)]
fn test_blockdev_daemon(mountpoint: PathBuf) -> BlockdevDaemon {
    BlockdevDaemon::new(
        "holder-test".to_string(),
        mountpoint,
        BuildTimeInfo {
            package_ver: "test".to_string(),
            git_commit: String::new(),
            build_time: String::new(),
            profile: "test".to_string(),
            rustc: String::new(),
        },
    )
}

#[cfg(test)]
fn test_instance_with_daemon(
    image_ref: &str,
    mountpoint: PathBuf,
    daemon: Arc<dyn NydusDaemon>,
) -> DaemonInstance {
    DaemonInstance {
        image_ref: image_ref.into(),
        mountpoint,
        bootstrap: PathBuf::from("/tmp/bootstrap"),
        daemon,
        refcount: AtomicUsize::new(0),
        holders: StdMutex::new(HashMap::new()),
        _poll: Arc::new(Mutex::new(Poll::new().unwrap())),
        failover_armed: AtomicBool::new(false),
        driver_override: None,
        registry_auth: false,
        missing_auth: false,
        start_gap: None,
        released_at: AtomicI64::new(0),
    }
}

#[cfg(test)]
impl DaemonSupervisor {
    /// Register a live test instance for `image_ref` mounted at `mountpoint`.
    pub(crate) async fn insert_test_instance(&self, image_ref: &str, mountpoint: PathBuf) {
        self.instances.write().await.insert(
            image_ref.to_string(),
            Arc::new(test_daemon_instance(image_ref, mountpoint)),
        );
    }

    /// Register a live test instance for `image_ref` serving `bootstrap`.
    pub(crate) async fn insert_test_instance_serving(
        &self,
        image_ref: &str,
        mountpoint: PathBuf,
        bootstrap: &Path,
    ) {
        let mut instance = test_daemon_instance(image_ref, mountpoint);
        instance.bootstrap = bootstrap.to_path_buf();
        self.instances
            .write()
            .await
            .insert(image_ref.to_string(), Arc::new(instance));
    }
}

#[cfg(all(test, target_os = "linux"))]
mod e2e_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// Makes the next fanotify group adoption fail once its daemon is already serving.
    #[cfg(target_os = "linux")]
    pub(super) static FAIL_NEXT_ADOPTION: AtomicBool = AtomicBool::new(false);

    /// Run by the in-place fanotify takeover after the failed handler's workers stopped and
    /// before the new daemon starts: the window in which reads must wait, not fail.
    #[cfg(target_os = "linux")]
    pub(super) static TAKEOVER_GAP_HOOK: StdMutex<Option<Box<dyn FnOnce() + Send>>> =
        StdMutex::new(None);

    fn supervisor_with_timeouts(startup: Option<u64>, reopen: Option<u64>) -> DaemonSupervisor {
        let mut config = SnapshotterConfig::default();
        config.snapshotter.daemon.startup_timeout_secs = startup;
        config.snapshotter.cache.reopen_timeout_secs = reopen;
        config.snapshotter.cache.node_view_timeout_secs = 45;
        config.snapshotter.cache.node_view_timeout_secs_per_mib = 2;
        DaemonSupervisor::new(config)
    }

    /// The start budgets follow the configured daemon wait, reopen wait and node-view timeout.
    #[test]
    fn startup_budgets_follow_the_configured_timeouts() {
        let dir = tempfile::tempdir().unwrap();
        let bootstrap = dir.path().join("bootstrap");
        let size = 200 << 20;
        fs::File::create(&bootstrap).unwrap().set_len(size).unwrap();
        for (startup, reopen) in [(None, None), (Some(7), Some(60)), (Some(600), Some(1))] {
            let supervisor = supervisor_with_timeouts(startup, reopen);
            let configured = Duration::from_secs(
                startup.unwrap_or(crate::config::DEFAULT_DAEMON_STARTUP_TIMEOUT_SECS),
            );
            let reopen = if cfg!(target_os = "linux") {
                Duration::from_secs(reopen.unwrap_or(nydus_api::DEFAULT_REOPEN_TIMEOUT_SECS))
            } else {
                Duration::ZERO
            };
            assert_eq!(supervisor.startup_timeout, configured);
            assert_eq!(supervisor.takeover_budget(), reopen + configured);
            assert_eq!(
                supervisor.rebuild_budget(&bootstrap),
                Duration::from_secs(45 + 200 * 2) + reopen + configured
            );
            // A record whose bootstrap is gone has no view to build; its start fails fast.
            assert_eq!(
                supervisor.rebuild_budget(&dir.path().join("missing")),
                Duration::from_secs(45) + reopen + configured
            );
        }
    }

    #[test]
    fn atomic_write_survives_concurrent_writers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("record.json");
        let threads: Vec<_> = (0..8)
            .map(|t| {
                let path = path.clone();
                std::thread::spawn(move || {
                    for i in 0..50 {
                        atomic_write(&path, format!("writer {t} round {i}").as_bytes()).unwrap();
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert!(fs::read_to_string(&path).unwrap().starts_with("writer "));
        assert_eq!(
            fs::read_dir(dir.path()).unwrap().count(),
            1,
            "no tmp residue"
        );
    }

    #[test]
    fn atomic_write_round_trip_and_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("record.json");

        atomic_write(&path, b"first").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"first");

        atomic_write(&path, b"second, longer payload").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"second, longer payload");

        // No tmp residue on the success path.
        let names: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("record.json")]);
    }

    #[test]
    fn stage_bootstrap_extends_to_the_page_size_with_a_hole() {
        use std::os::unix::fs::MetadataExt;

        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        let dst = dir.path().join("bootstrap");
        let page = nydus_utils::host_page_size();
        // Never a page multiple, whatever the page size.
        let body: Vec<u8> = (0..(page * 3 + 4096 - 512)).map(|i| i as u8).collect();
        fs::write(&src, &body).unwrap();

        stage_bootstrap(&src, &dst).unwrap();
        let meta = fs::metadata(&dst).unwrap();
        assert_eq!(meta.len(), page * 4);
        let staged = fs::read(&dst).unwrap();
        assert_eq!(&staged[..body.len()], &body[..]);
        assert!(staged[body.len()..].iter().all(|&b| b == 0));
        // The extension is a hole: no more blocks than the source needs.
        assert!(meta.blocks() <= fs::metadata(&src).unwrap().blocks());

        // Already a page multiple: unchanged.
        fs::copy(&dst, &src).unwrap();
        stage_bootstrap(&src, &dst).unwrap();
        assert_eq!(fs::read(&dst).unwrap(), staged);
    }

    /// Only `view.*` dirs and `bootstrap.view.*` files directly in a stage dir go: the staged
    /// view, its records, the caches and anything outside a stage dir stay.
    #[test]
    fn remove_view_leftovers_removes_only_build_leftovers() {
        let dir = tempfile::tempdir().unwrap();
        let daemons = dir.path().join("daemons");
        let stage = daemons.join("a").join("stage");
        let scratch = stage.join("view.Ab12Cd");
        fs::create_dir_all(&scratch).unwrap();
        fs::write(scratch.join("bootstrap"), "partial view").unwrap();
        fs::write(scratch.join("node-view.stderr"), "").unwrap();
        let unpersisted = stage.join("bootstrap.view.Xy34Zw");
        fs::write(&unpersisted, "checked view").unwrap();
        fs::create_dir(stage.join("bootstrap.view.dir")).unwrap();
        let keep = [
            stage.join("bootstrap"),
            stage.join(VIEW_SOURCE_RECORD),
            stage.join(VIEW_CHECK_RECORD),
            stage.join("view.file"),
            stage.join("0123.blob.data"),
            stage.join("bootstrap.view.dir"),
        ];
        for f in keep.iter().filter(|f| !f.exists()) {
            fs::write(f, "x").unwrap();
        }
        let elsewhere = daemons.join("b").join("mnt").join("view.x");
        fs::create_dir_all(&elsewhere).unwrap();
        fs::create_dir_all(daemons.join("c")).unwrap();

        assert_eq!(remove_view_leftovers(&daemons), 2);
        assert!(!scratch.exists());
        assert!(!unpersisted.exists());
        assert!(keep.iter().all(|f| f.exists()));
        assert!(elsewhere.exists());
        // So the cache GC finds nothing of it to count as pinned.
        let mut left = Vec::new();
        for e in fs::read_dir(&stage).unwrap() {
            left.push(e.unwrap().file_name());
        }
        assert_eq!(left.len(), keep.len());
        assert_eq!(remove_view_leftovers(&dir.path().join("missing")), 0);
    }

    #[test]
    fn pad_live_erofs_sources_pads_only_our_unaligned_erofs_sources() {
        let dir = tempfile::tempdir().unwrap();
        let daemons = dir.path().join("my daemons");
        let page = nydus_utils::host_page_size();
        let stage = daemons.join("slug/stage");
        fs::create_dir_all(&stage).unwrap();
        let ours = stage.join("bootstrap");
        let aligned = stage.join("aligned");
        let foreign = dir.path().join("foreign.erofs");
        let not_erofs = stage.join("ext4.img");
        for path in [&ours, &foreign, &not_erofs] {
            fs::write(path, vec![1u8; 4096 + 512]).unwrap();
        }
        fs::write(&aligned, vec![1u8; page as usize]).unwrap();
        let line = |source: &Path, fstype: &str| {
            format!(
                "{} /mnt/x {fstype} ro,relatime 0 0\n",
                source.display().to_string().replace(' ', "\\040")
            )
        };
        let mounts = [
            line(&ours, "erofs"),
            line(&aligned, "erofs"),
            line(&foreign, "erofs"),
            line(&not_erofs, "ext4"),
            line(Path::new("/dev/mapper/verity"), "erofs"),
        ]
        .concat();

        assert_eq!(pad_live_erofs_sources(&mounts, &daemons), 1);
        assert_eq!(
            fs::metadata(&ours).unwrap().len(),
            (4096u64 + 512).next_multiple_of(page)
        );
        assert_eq!(fs::metadata(&aligned).unwrap().len(), page);
        assert_eq!(fs::metadata(&foreign).unwrap().len(), 4096 + 512);
        assert_eq!(fs::metadata(&not_erofs).unwrap().len(), 4096 + 512);
        assert_eq!(
            pad_live_erofs_sources(&mounts, &daemons),
            0,
            "already padded"
        );
    }

    /// A live mount's staged bootstrap is kept only when it is exactly what staging writes.
    #[test]
    fn is_staged_copy_matches_only_the_padded_copy() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        let dst = dir.path().join("bootstrap");
        fs::write(&src, vec![7u8; 5000]).unwrap();
        assert!(!is_staged_copy(&src, &dst).unwrap(), "nothing staged yet");
        stage_bootstrap(&src, &dst).unwrap();
        assert!(is_staged_copy(&src, &dst).unwrap());
        // A copy padded under a larger page size is still a copy.
        fs::OpenOptions::new()
            .write(true)
            .open(&dst)
            .unwrap()
            .set_len(65536)
            .unwrap();
        assert!(is_staged_copy(&src, &dst).unwrap());
        fs::write(&src, vec![8u8; 5000]).unwrap();
        assert!(!is_staged_copy(&src, &dst).unwrap(), "different content");
        fs::write(&src, vec![7u8; 5001]).unwrap();
        assert!(!is_staged_copy(&src, &dst).unwrap(), "different length");
        // A read error is an error, never "another source".
        fs::remove_file(&src).unwrap();
        fs::create_dir(&src).unwrap();
        fs::write(&dst, vec![0u8; 1 << 20]).unwrap();
        assert!(is_staged_copy(&src, &dst).is_err());
    }

    fn viewer(nydus_image: &Path) -> NodeViewer {
        NodeViewer {
            tool: crate::local_accel::LocalAccelConfig {
                nydus_image: nydus_image.to_path_buf(),
                work_dir: PathBuf::new(),
                sched: crate::local_accel::SchedClass::Normal,
                nice: 0,
                sandbox: false,
            },
            cache: Default::default(),
        }
    }

    /// The subprocess does not check what it writes, so this process must: a view whose inodes
    /// store none of the fingerprints their chunks give (here the source copied as is) is
    /// refused, and nothing of it is left in the stage dir.
    #[test]
    fn build_view_refuses_a_view_the_subprocess_did_not_fingerprint() {
        use std::os::unix::fs::PermissionsExt;

        let texture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/texture/bootstrap");
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("source");
        fs::copy(texture.join("rafs-v6-2.2.boot"), &src).unwrap();
        let stage = dir.path().join("stage");
        fs::create_dir(&stage).unwrap();
        // Called as `nydus-image node-view -B <target> <source>`.
        let tool = dir.path().join("nydus-image");
        fs::write(&tool, "#!/bin/sh\ncp \"$4\" \"$3\"\n").unwrap();
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();

        let digest = source_digest(&src).unwrap();
        match build_view(&viewer(&tool), &src, digest, &stage) {
            Err(NodeViewError::Refused(why)) => {
                assert!(why.contains("stores other fingerprints"), "{why}")
            }
            Err(NodeViewError::Failed(e)) => panic!("refused as an I/O error: {e:#}"),
            Ok(_) => panic!("an unfingerprinted view was accepted"),
        }
        assert_eq!(fs::read_dir(&stage).unwrap().count(), 0);
    }

    #[test]
    fn node_view_builds_are_timed_by_result() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let count = |i: usize| node_view_seconds()[i].1.count();
        let (refused, failed) = (count(1), count(2));
        let src = dir.path().join("bootstrap");
        // A viewer that cannot run says nothing about the image.
        let digest = || "0".repeat(64);
        let err = build_view(
            &viewer(Path::new("/nonexistent")),
            &src,
            digest(),
            dir.path(),
        )
        .err()
        .unwrap();
        assert!(matches!(err, NodeViewError::Failed(_)), "{err:?}");
        assert!(count(2) > failed);
        // Exit status 2 is the viewer's verdict that the image has no view.
        fs::write(&src, b"bootstrap").unwrap();
        let refuse = dir.path().join("refuse");
        fs::write(&refuse, "#!/bin/sh\nexit 2\n").unwrap();
        fs::set_permissions(&refuse, fs::Permissions::from_mode(0o755)).unwrap();
        let err = build_view(&viewer(&refuse), &src, digest(), dir.path())
            .err()
            .unwrap();
        assert!(matches!(err, NodeViewError::Refused(_)), "{err:?}");
        assert!(count(1) > refused);
    }

    /// With sharing off, a fit image is staged as a padded copy and no view is built; one whose
    /// view cannot be built takes a copy too, unless it is unfit itself.
    #[test]
    fn stage_mount_source_builds_a_view_only_when_needed() {
        use std::os::unix::fs::PermissionsExt;

        let texture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/texture/bootstrap");
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("source");
        fs::copy(texture.join("rafs-v6-2.2.boot"), &src).unwrap();
        let stage = dir.path().join("stage");
        fs::create_dir(&stage).unwrap();
        // Records that it ran, and fails like an image without a view.
        let ran = dir.path().join("ran");
        let tool = dir.path().join("nydus-image");
        fs::write(
            &tool,
            format!("#!/bin/sh\ntouch {}\nexit 2\n", ran.display()),
        )
        .unwrap();
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();

        assert!(!stage_mount_source(&viewer(&tool), &src, &stage, false, None).unwrap());
        assert!(!ran.exists(), "sharing is off and the image fit: no view");
        assert!(is_staged_copy(&src, &stage.join("bootstrap")).unwrap());
        assert!(is_staged_from(&src, &stage).unwrap());

        assert!(!stage_mount_source(&viewer(&tool), &src, &stage, true, None).unwrap());
        assert!(ran.exists());
        assert!(!stage.join(VIEW_SOURCE_RECORD).exists());
        assert!(is_staged_copy(&src, &stage.join("bootstrap")).unwrap());
        // No scratch dir is left behind in the stage dir.
        let left: Vec<_> = fs::read_dir(&stage)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left, vec![std::ffi::OsString::from("bootstrap")]);

        let v5 = texture.join("rafs-v5.boot");
        let err = stage_mount_source(&viewer(&tool), &v5, &stage, true, None).unwrap_err();
        assert!(format!("{err:#}").contains("v5"), "{err:#}");
    }

    /// A subprocess's output is taken only as a regular file with one link, and copied.
    #[test]
    fn subprocess_output_is_copied_only_from_a_lone_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let (out, own) = (dir.path().join("out"), dir.path().join("own"));
        fs::create_dir(&own).unwrap();
        fs::write(&out, b"view").unwrap();
        let copy = take_subprocess_output(&out, &own).unwrap();
        fs::write(&out, b"changed").unwrap();
        assert_eq!(fs::read(copy.path()).unwrap(), b"view");

        let link = dir.path().join("link");
        fs::hard_link(&out, &link).unwrap();
        assert!(take_subprocess_output(&out, &own).is_err(), "a second link");
        fs::remove_file(&link).unwrap();
        let symlink = dir.path().join("symlink");
        std::os::unix::fs::symlink(&out, &symlink).unwrap();
        assert!(take_subprocess_output(&symlink, &own).is_err(), "a symlink");
    }

    /// An unreadable view record is an error, never "staged from another source".
    #[test]
    fn is_staged_from_propagates_record_errors() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("source");
        fs::write(&src, b"bootstrap").unwrap();
        fs::create_dir(dir.path().join(VIEW_SOURCE_RECORD)).unwrap();
        assert!(is_staged_from(&src, dir.path()).is_err());
        fs::remove_dir(dir.path().join(VIEW_SOURCE_RECORD)).unwrap();
        fs::write(
            dir.path().join(VIEW_SOURCE_RECORD),
            source_digest(&src).unwrap(),
        )
        .unwrap();
        assert!(is_staged_from(&src, dir.path()).unwrap());
        fs::write(&src, b"another").unwrap();
        assert!(!is_staged_from(&src, dir.path()).unwrap());
    }

    /// After the image ref's tag moved, the stage dir of the image it named before is emptied
    /// before the new source is staged; restaging the same source keeps its caches.
    #[test]
    fn a_stage_of_another_source_is_wiped() {
        let texture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/texture/bootstrap");
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        fs::copy(texture.join("rafs-v6-2.2.boot"), &a).unwrap();
        fs::copy(texture.join("rafs-v6-small-files.boot"), &b).unwrap();
        let stage = dir.path().join("stage");
        fs::create_dir(&stage).unwrap();
        let tool = dir.path().join("no-nydus-image");

        assert!(!stage_mount_source(&viewer(&tool), &a, &stage, false, None).unwrap());
        let cache = stage.join("0123.blob.data");
        fs::write(&cache, b"data of a").unwrap();
        fs::hard_link(&cache, stage.join("blob_0")).unwrap();
        fs::create_dir(stage.join("view.scratch")).unwrap();

        assert!(!stage_mount_source(&viewer(&tool), &a, &stage, false, None).unwrap());
        assert!(cache.exists(), "the same source keeps its caches");

        assert!(!stage_mount_source(&viewer(&tool), &b, &stage, false, None).unwrap());
        let mut left: Vec<_> = fs::read_dir(&stage)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        left.sort();
        assert_eq!(left, vec![std::ffi::OsString::from("bootstrap")]);
        assert!(is_staged_copy(&b, &stage.join("bootstrap")).unwrap());

        // A view of another source counts as another source too.
        fs::write(&cache, b"data of b").unwrap();
        fs::write(stage.join(VIEW_SOURCE_RECORD), source_digest(&a).unwrap()).unwrap();
        assert!(!stage_mount_source(&viewer(&tool), &b, &stage, false, None).unwrap());
        assert!(!cache.exists());
    }

    /// A staged view checked under this view format and unchanged since is mounted again without
    /// building it, whichever snapshotter release checked it; a changed view, another view
    /// format, another page size or another source builds it.
    #[test]
    fn stage_mount_source_reuses_a_checked_view() {
        use std::os::unix::fs::PermissionsExt;

        let texture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/texture/bootstrap");
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("source");
        fs::copy(texture.join("rafs-v6-2.2.boot"), &src).unwrap();
        let stage = dir.path().join("stage");
        fs::create_dir(&stage).unwrap();
        let staged = stage.join("bootstrap");
        // Counts its runs, and fails like an image without a view.
        let runs = dir.path().join("runs");
        let tool = dir.path().join("nydus-image");
        fs::write(
            &tool,
            format!("#!/bin/sh\necho >> {}\nexit 2\n", runs.display()),
        )
        .unwrap();
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
        let runs = || fs::read_to_string(&runs).map_or(0, |s| s.lines().count());
        // What an earlier start leaves behind after staging a view it checked.
        let stage_view = |view: &[u8]| {
            fs::write(&staged, view).unwrap();
            fs::write(stage.join(VIEW_CHECK_RECORD), view_check(&staged).unwrap()).unwrap();
            fs::write(stage.join(VIEW_SOURCE_RECORD), source_digest(&src).unwrap()).unwrap();
        };
        let view = fs::read(texture.join("rafs-v6-small-files.boot")).unwrap();

        stage_view(&view);
        assert!(stage_mount_source(&viewer(&tool), &src, &stage, true, None).unwrap());
        assert_eq!(runs(), 0, "a checked view is not built again");
        assert_eq!(fs::read(&staged).unwrap(), view);

        // A view changed since its check is built again.
        let mut tampered = view.clone();
        tampered[100] ^= 1;
        stage_view(&view);
        fs::write(&staged, &tampered).unwrap();
        assert!(!stage_mount_source(&viewer(&tool), &src, &stage, true, None).unwrap());
        assert_eq!(runs(), 1);
        assert!(is_staged_copy(&src, &staged).unwrap());
        assert!(!stage.join(VIEW_CHECK_RECORD).exists());

        // One another release checked is checked again, and this one fails the checks (it
        // stores none of the fingerprints its chunks give): built again.
        stage_view(&view);
        let checked = view_check(&staged).unwrap();
        let (hash, _) = checked.split_once(' ').unwrap();
        let page = nydus_utils::host_page_size();
        let version = env!("CARGO_PKG_VERSION");
        fs::write(
            stage.join(VIEW_CHECK_RECORD),
            format!("{hash} format-{NODE_VIEW_FORMAT} 0.0.1 {page}"),
        )
        .unwrap();
        assert!(!stage_mount_source(&viewer(&tool), &src, &stage, true, None).unwrap());
        assert_eq!(runs(), 2);

        // One built as another view format is built again, as is the record of a release that
        // named the crate version only and wrote another format.
        for other in [
            format!("{hash} format-0 {version} {page}"),
            format!("{hash} 3.6.2 {page}"),
        ] {
            stage_view(&view);
            fs::write(stage.join(VIEW_CHECK_RECORD), other).unwrap();
            assert!(!stage_mount_source(&viewer(&tool), &src, &stage, true, None).unwrap());
        }
        assert_eq!(runs(), 4);

        // And one padded under another page size: reused as it is, it would be mounted through
        // an anonymous padded copy instead of the staged file.
        stage_view(&view);
        let other_page = format!("{hash} format-{NODE_VIEW_FORMAT} {version} {}", page * 4);
        fs::write(stage.join(VIEW_CHECK_RECORD), other_page).unwrap();
        assert!(!stage_mount_source(&viewer(&tool), &src, &stage, true, None).unwrap());
        assert_eq!(runs(), 5);

        // And a view of another source.
        stage_view(&view);
        fs::write(stage.join(VIEW_SOURCE_RECORD), "0".repeat(64)).unwrap();
        assert!(!stage_mount_source(&viewer(&tool), &src, &stage, true, None).unwrap());
        assert_eq!(runs(), 6);

        // Without sharing, a fit image is staged as a copy, and a copy already staged is kept.
        let before = fs::metadata(&staged).unwrap().modified().unwrap();
        assert!(!stage_mount_source(&viewer(&tool), &src, &stage, false, None).unwrap());
        assert_eq!(fs::metadata(&staged).unwrap().modified().unwrap(), before);
        stage_view(&view);
        assert!(!stage_mount_source(&viewer(&tool), &src, &stage, false, None).unwrap());
        assert!(is_staged_copy(&src, &staged).unwrap());
        assert!(!stage.join(VIEW_SOURCE_RECORD).exists());
        assert_eq!(runs(), 6);
    }

    /// A staged view of this format that another release checked is checked again by this one
    /// and mounted without building it, and its record then names this release.
    #[test]
    fn a_view_checked_by_another_release_is_checked_again() {
        use std::os::unix::fs::PermissionsExt;

        let texture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/texture/bootstrap");
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("source");
        fs::copy(texture.join("rafs-v6-2.2.boot"), &src).unwrap();
        let stage = dir.path().join("stage");
        fs::create_dir(&stage).unwrap();
        let staged = stage.join("bootstrap");
        let ran = dir.path().join("ran");
        let tool = dir.path().join("nydus-image");
        fs::write(
            &tool,
            format!("#!/bin/sh\ntouch {}\nexit 2\n", ran.display()),
        )
        .unwrap();
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();

        // The view of the source, staged as a start does, by a release whose record differs.
        fs::copy(texture.join("rafs-v6-2.2.view"), &staged).unwrap();
        nydus_service::erofs_folio::pad_to_page_size(&staged).unwrap();
        fs::write(stage.join(VIEW_SOURCE_RECORD), source_digest(&src).unwrap()).unwrap();
        let older = format!(
            "{} format-{NODE_VIEW_FORMAT} 0.0.1 {}",
            source_digest(&staged).unwrap(),
            nydus_utils::host_page_size()
        );
        fs::write(stage.join(VIEW_CHECK_RECORD), older).unwrap();

        assert!(stage_mount_source(&viewer(&tool), &src, &stage, true, None).unwrap());
        assert!(
            !ran.exists(),
            "a view passing this release's checks is not built again"
        );
        assert_eq!(
            fs::read_to_string(stage.join(VIEW_CHECK_RECORD)).unwrap(),
            view_check(&staged).unwrap()
        );
    }

    /// The record of a release before view formats names its version only. A view of a release
    /// known to write format 1 is checked again and mounted without building it; one of any other
    /// release is built again, though it is the same view.
    #[test]
    fn a_view_of_a_release_before_view_formats_is_checked_by_its_version() {
        use std::os::unix::fs::PermissionsExt;

        let texture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/texture/bootstrap");
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("source");
        fs::copy(texture.join("rafs-v6-2.2.boot"), &src).unwrap();
        let stage = dir.path().join("stage");
        fs::create_dir(&stage).unwrap();
        let staged = stage.join("bootstrap");
        let ran = dir.path().join("ran");
        let tool = dir.path().join("nydus-image");
        fs::write(
            &tool,
            format!("#!/bin/sh\ntouch {}\nexit 2\n", ran.display()),
        )
        .unwrap();
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
        let page = nydus_utils::host_page_size();

        for (version, rebuilt) in [
            ("3.6.4", false),
            ("3.6.3", false),
            ("3.6.2", true),
            ("0.0.1", true),
        ] {
            let _ = fs::remove_file(&ran);
            fs::copy(texture.join("rafs-v6-2.2.view"), &staged).unwrap();
            nydus_service::erofs_folio::pad_to_page_size(&staged).unwrap();
            fs::write(stage.join(VIEW_SOURCE_RECORD), source_digest(&src).unwrap()).unwrap();
            let hash = source_digest(&staged).unwrap();
            fs::write(
                stage.join(VIEW_CHECK_RECORD),
                format!("{hash} {version} {page}"),
            )
            .unwrap();

            let is_view = stage_mount_source(&viewer(&tool), &src, &stage, true, None).unwrap();
            assert_eq!(ran.exists(), rebuilt, "{version}");
            assert_eq!(is_view, !rebuilt, "{version}");
            if !rebuilt {
                assert_eq!(
                    fs::read_to_string(stage.join(VIEW_CHECK_RECORD)).unwrap(),
                    view_check(&staged).unwrap()
                );
            }
        }
    }

    /// A view rebuilt for a new snapshotter version keeps `bootstrap.view-of` while the tool runs,
    /// so a rebuild killed midway leaves a stage of this source and its caches survive.
    #[test]
    fn an_interrupted_view_rebuild_keeps_the_caches() {
        use std::os::unix::fs::PermissionsExt;

        let texture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/texture/bootstrap");
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("source");
        fs::copy(texture.join("rafs-v6-2.2.boot"), &src).unwrap();
        let stage = dir.path().join("stage");
        fs::create_dir(&stage).unwrap();
        let staged = stage.join("bootstrap");
        fs::copy(texture.join("rafs-v6-small-files.boot"), &staged).unwrap();
        fs::write(stage.join(VIEW_CHECK_RECORD), "checked by another version").unwrap();
        fs::write(stage.join(VIEW_SOURCE_RECORD), source_digest(&src).unwrap()).unwrap();
        let cache = stage.join("0123.blob.data");
        fs::write(&cache, b"cached").unwrap();
        // Records whether the source record was still there while it ran, and is "killed".
        let saw = dir.path().join("saw-view-of");
        let tool = dir.path().join("nydus-image");
        fs::write(
            &tool,
            format!(
                "#!/bin/sh\ntest -f {} && touch {}\nexit 2\n",
                stage.join(VIEW_SOURCE_RECORD).display(),
                saw.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();

        assert!(!stage_mount_source(&viewer(&tool), &src, &stage, true, None).unwrap());
        assert!(
            saw.exists(),
            "bootstrap.view-of was gone during the rebuild"
        );
        assert!(!staged_from_other(&src, &source_digest(&src).unwrap(), &stage).unwrap());
        assert!(cache.exists());
    }

    /// A blockdev/tarfs image is served again only for the bootstrap it was exported from:
    /// after the tag moved, the next start exports the new bootstrap into a new file.
    #[test]
    fn an_export_of_another_bootstrap_is_replaced() {
        use std::io::Write as _;

        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        fs::write(&a, b"bootstrap a").unwrap();
        fs::write(&b, b"bootstrap b").unwrap();
        let disk = dir.path().join("blockdev/image.erofs");
        let mnt = dir.path().join("mnt");
        let serve = |src: &Path| -> Result<()> {
            if export_state(&disk, src, &mnt)? == ExportState::Stale {
                // Stands in for `BlockDevice::export`, which writes without truncating.
                export_replacing(&disk, src, |out| {
                    let mut f = fs::OpenOptions::new().write(true).open(out)?;
                    f.write_all(&fs::read(src)?)?;
                    Ok(())
                })?;
            }
            Ok(())
        };

        assert_eq!(export_state(&disk, &a, &mnt).unwrap(), ExportState::Stale);
        serve(&a).unwrap();
        assert_eq!(fs::read(&disk).unwrap(), b"bootstrap a");
        assert_eq!(export_state(&disk, &a, &mnt).unwrap(), ExportState::Current);

        serve(&b).unwrap();
        assert_eq!(fs::read(&disk).unwrap(), b"bootstrap b");
        assert_eq!(export_state(&disk, &b, &mnt).unwrap(), ExportState::Current);
        assert_eq!(export_state(&disk, &a, &mnt).unwrap(), ExportState::Stale);

        // A temporary file left by a crashed export is removed by the next export; the source
        // record and verity parameters are not temporary.
        let leftover = dir.path().join("blockdev/image.erofs.Ab12Cd");
        fs::write(&leftover, b"partial export").unwrap();
        let sidecar = dir.path().join("blockdev/image.erofs.verity.json");
        fs::write(&sidecar, b"{}").unwrap();
        serve(&a).unwrap();
        assert!(!leftover.exists());
        assert!(sidecar.exists());
        fs::remove_file(&sidecar).unwrap();
        serve(&b).unwrap();

        // An image without a recorded source, such as one whose export was interrupted, is
        // exported again.
        fs::remove_file(export_source_record(&disk)).unwrap();
        assert_eq!(export_state(&disk, &b, &mnt).unwrap(), ExportState::Stale);
        // A failed export keeps neither a record nor a temporary file.
        let failed = export_replacing(&disk, &b, |_| -> Result<()> { bail!("export failed") });
        assert!(failed.is_err());
        let mut left: Vec<_> = fs::read_dir(disk.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        left.sort();
        assert_eq!(left, vec![std::ffi::OsString::from("image.erofs")]);
    }

    /// With a real `nydus-image`: the view is staged, recorded and checked, a heal keeps it
    /// while the source is unchanged, and an image unfit at its own block size is staged
    /// through its view. `NYDUS_IMAGE` is the binary; `misc/fanotify/b4b-referrer-serving-test.sh`
    /// runs this.
    #[test]
    #[ignore = "needs NYDUS_IMAGE; run misc/fanotify/b4b-referrer-serving-test.sh"]
    fn stage_mount_source_stages_a_real_view() {
        let nydus_image = PathBuf::from(std::env::var("NYDUS_IMAGE").expect("NYDUS_IMAGE unset"));
        let texture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/texture/bootstrap");
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("source");
        fs::copy(texture.join("rafs-v6-2.2.boot"), &src).unwrap();
        let stage = dir.path().join("stage");
        fs::create_dir(&stage).unwrap();

        assert!(stage_mount_source(&viewer(&nydus_image), &src, &stage, true, None).unwrap());
        assert!(is_staged_from(&src, &stage).unwrap());
        let staged = stage.join("bootstrap");
        let config = Arc::new(nydus_api::ConfigV2::default());
        let (rs, _) =
            nydus_rafs::metadata::RafsSuper::load_from_file(&staged, config, false).unwrap();
        assert_eq!(rs.meta.blkszbits, 12);
        assert!(nydus_rafs::metadata::kernel_layout::check_node_view(&rs, &staged).unwrap() > 0);
        // The next start mounts the checked view as it is: no tool runs.
        let missing = dir.path().join("no-nydus-image");
        assert!(stage_mount_source(&viewer(&missing), &src, &stage, true, None).unwrap());
        let other = dir.path().join("other");
        fs::copy(texture.join("rafs-v5.boot"), &other).unwrap();
        assert!(!is_staged_from(&other, &stage).unwrap());

        // A view built for the eligibility decision is staged as it is.
        let digest = source_digest(&src).unwrap();
        let trial = build_view(&viewer(&nydus_image), &src, digest, &stage).unwrap();
        let trial_path = trial.path();
        assert!(
            stage_mount_source(&viewer(&nydus_image), &src, &stage, true, Some(trial)).unwrap()
        );
        assert!(!trial_path.exists());
        assert!(is_staged_from(&src, &stage).unwrap());
    }

    #[test]
    fn slug_is_deterministic_and_sanitised() {
        let a = slug_for("docker.io/library/nginx:latest");
        let b = slug_for("docker.io/library/nginx:latest");
        assert_eq!(a, b);
        assert!(
            a.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        );
        assert_ne!(
            slug_for("docker.io/library/nginx:1"),
            slug_for("docker.io/library/nginx:2")
        );
    }

    fn test_instance() -> DaemonInstance {
        test_daemon_instance("img", PathBuf::from("/tmp/nydus-holder-test"))
    }

    #[test]
    fn holder_acquisition_is_idempotent_per_key() {
        // Regression guard: repeated Mounts RPCs for the same snapshot must
        // not inflate the refcount — that drift makes daemons immortal.
        let inst = test_instance();
        inst.acquire_holder("snap-a");
        inst.acquire_holder("snap-a");
        inst.acquire_holder("snap-a");
        inst.acquire_holder("snap-b");
        assert_eq!(inst.refcount.load(Ordering::SeqCst), 2);

        // Releasing an unknown key is a no-op (no ballast present).
        assert_eq!(inst.release_holder("never-acquired"), 2);
        assert_eq!(inst.release_holder("snap-a"), 1);
        // Double-release of the same key cannot underflow another key's ref.
        assert_eq!(inst.release_holder("snap-a"), 1);
        assert_eq!(inst.release_holder("snap-b"), 0);
    }

    #[test]
    fn release_drains_restore_ballast_for_unknown_keys() {
        // A restored record carries only a count; releases for pre-restart
        // keys (which are not individually known) must still drain it to zero
        // so restored daemons can tear down.
        let inst = test_instance();
        inst.refcount.store(2, Ordering::SeqCst);
        assert_eq!(inst.release_holder("old-snap-1"), 1);
        assert_eq!(inst.release_holder("old-snap-2"), 0);
        assert_eq!(inst.release_holder("old-snap-3"), 0);
    }

    #[test]
    fn supervisor_uses_promoted_fs_driver() {
        let mut config = SnapshotterConfig::default();
        config.snapshotter.fs_drivers.swap(0, 1);
        let supervisor = DaemonSupervisor::new(config);

        assert_eq!(supervisor.active_fs_driver(), FsDriverType::Blockdev);
    }

    #[test]
    fn blockdev_daemon_state_transitions_are_safe() {
        let daemon = BlockdevDaemon::new(
            "blockdev-test".to_string(),
            PathBuf::from("/tmp/nydus-blockdev-test"),
            BuildTimeInfo {
                package_ver: "test".to_string(),
                git_commit: String::new(),
                build_time: String::new(),
                profile: "test".to_string(),
                rustc: String::new(),
            },
        );

        assert_eq!(daemon.get_state(), DaemonState::RUNNING);
        daemon.on_event(DaemonStateMachineInput::Stop).unwrap();
        assert_eq!(daemon.get_state(), DaemonState::STOPPED);
        daemon.on_event(DaemonStateMachineInput::Mount).unwrap();
        assert_eq!(daemon.get_state(), DaemonState::READY);
        daemon.on_event(DaemonStateMachineInput::Start).unwrap();
        assert_eq!(daemon.get_state(), DaemonState::RUNNING);
        assert!(daemon.save().is_ok());
        assert!(daemon.restore().is_ok());
    }

    fn sample_record(bootstrap: PathBuf) -> DaemonStatusRecord {
        DaemonStatusRecord {
            image_ref: "registry.local/team/app:1".to_string(),
            slug: "abc-app".to_string(),
            mountpoint: PathBuf::from("/tmp/nydus-x/mnt"),
            bootstrap,
            refcount: 1,
            holders: 0,
            holder_keys: Vec::new(),
            state: "RUNNING".to_string(),
            live: true,
            updated_at: 0,
            pid: 0,
            built_on_node: false,
            driver_override: None,
            registry_auth: false,
            start_gap: None,
            released_at: None,
        }
    }

    /// A start learns the gap since the release its stopped record marks; any other record (a
    /// live one, or one stopped for a replacement, upgrade or shutdown) keeps the gap.
    #[test]
    fn a_start_learns_the_gap_since_the_last_release() {
        let mut record = sample_record(PathBuf::from("/b"));
        assert_eq!(start_gap_after(None, 1000), None);
        record.start_gap = Some(600);
        assert_eq!(start_gap_after(Some(&record), 1000), Some(600), "live");
        record.live = false;
        record.updated_at = 990;
        assert_eq!(
            start_gap_after(Some(&record), 1000),
            Some(600),
            "stopped without a release"
        );
        record.released_at = Some(100);
        assert_eq!(start_gap_after(Some(&record), 1000), Some(900));
        assert_eq!(
            start_gap_after(Some(&record), 50),
            Some(600),
            "clock stepped back"
        );

        let json = serde_json::to_string(&record).unwrap();
        assert!(json.contains("\"start_gap\":600"), "{json}");
        assert!(json.contains("\"released_at\":100"), "{json}");
        let decoded: DaemonStatusRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, record);
        record.start_gap = None;
        record.released_at = None;
        let json = serde_json::to_string(&record).unwrap();
        assert!(
            !json.contains("start_gap") && !json.contains("released_at"),
            "{json}"
        );
    }

    /// Only the stopped record a release writes carries `released_at`.
    #[test]
    fn only_a_released_record_carries_its_release_time() {
        let supervisor = DaemonSupervisor::new(SnapshotterConfig::default());
        let inst = test_instance();
        assert_eq!(
            supervisor.record_for_instance(&inst, false).released_at,
            None
        );
        inst.released_at.store(1234, Ordering::SeqCst);
        assert_eq!(
            supervisor.record_for_instance(&inst, false).released_at,
            Some(1234)
        );
        assert_eq!(
            supervisor.record_for_instance(&inst, true).released_at,
            None
        );
    }

    /// The unused `built_on_node` field still round-trips, and records without it load.
    #[test]
    fn record_keeps_built_on_node_and_older_records_default_it() {
        let mut record = sample_record(PathBuf::from("/tmp/bootstrap"));
        record.built_on_node = true;
        let json = serde_json::to_value(&record).unwrap();
        let back: DaemonStatusRecord = serde_json::from_value(json.clone()).unwrap();
        assert!(back.built_on_node);

        let mut older = json;
        older.as_object_mut().unwrap().remove("built_on_node");
        let back: DaemonStatusRecord = serde_json::from_value(older).unwrap();
        assert!(!back.built_on_node);
    }

    #[test]
    fn read_persisted_records_skips_atomic_write_leftovers() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = SnapshotterConfig::default();
        config.snapshotter.root = dir.path().to_path_buf();
        let supervisor = DaemonSupervisor::new(config);

        fs::create_dir_all(supervisor.record_dir()).unwrap();
        let record = sample_record(PathBuf::from("/tmp/bootstrap"));
        fs::write(
            supervisor.record_path(&record.slug),
            serde_json::to_vec(&record).unwrap(),
        )
        .unwrap();
        // A crash inside atomic_write leaves a partial tmp file behind; the
        // reader must ignore it rather than warn on (or worse, decode) it.
        fs::write(
            supervisor.record_dir().join("other-app.json.1234.0.tmp"),
            b"{\"image_ref\":\"tru",
        )
        .unwrap();

        let records = supervisor.read_persisted_records();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].slug, record.slug);
    }

    #[test]
    fn failover_state_path_is_under_daemon_slug() {
        let mut config = SnapshotterConfig::default();
        config.snapshotter.root = PathBuf::from("/var/lib/nydus");
        let supervisor = DaemonSupervisor::new(config);
        assert_eq!(
            supervisor.failover_state_path("abc-app"),
            PathBuf::from("/var/lib/nydus/daemons/abc-app/upgrade.state"),
        );
    }

    /// A panic parsing an untrusted bootstrap fails that image instead of aborting the process,
    /// in loading it and in the chunk layout check alike: FUSE would walk the same tables
    /// in-process, outside any containment, so neither may send the image to FUSE.
    #[test]
    fn a_bootstrap_parser_panic_fails_the_image_not_the_process() {
        let v6 = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../tests/texture/bootstrap/rafs-v6-2.2.boot");
        crate::source::tests::panic_at_parse(1);
        let loaded = source_unfit(FsDriverType::Fanotify, &v6, 4096);
        assert!(
            format!("{:#}", loaded.unwrap_err()).contains("panicked"),
            "a load panic is an error"
        );
        crate::source::tests::panic_at_parse(2);
        let checked = source_unfit(FsDriverType::Fanotify, &v6, 4096);
        assert!(
            checked
                .as_ref()
                .is_err_and(|e| format!("{e:#}").contains("layout check")),
            "a layout check panic is an error, not a reason to take FUSE: {checked:?}"
        );
        // Nothing is left behind: the next check of the same image is unaffected.
        assert_eq!(
            source_unfit(FsDriverType::Fanotify, &v6, 4096).unwrap(),
            None
        );
    }

    #[test]
    fn kernel_mount_serves_only_consistent_v6_images_on_fanotify_nodes() {
        let texture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/texture/bootstrap");
        let v6 = texture.join("rafs-v6-2.2.boot");
        let fanotify = FsDriverType::Fanotify;
        let unfit = |driver, bootstrap: &Path, page_size| {
            source_unfit(driver, bootstrap, page_size).unwrap()
        };
        assert_eq!(unfit(fanotify, &v6, 4096), None);

        // No node view helps another driver or a v5 image.
        for other in [FsDriverType::Fusedev, FsDriverType::Blockdev] {
            assert!(matches!(unfit(other, &v6, 4096), Some(Unfit::Final(_))));
        }
        let v5 = unfit(fanotify, &texture.join("rafs-v5.boot"), 4096);
        assert!(
            matches!(&v5, Some(Unfit::Final(r)) if r.contains("v5")),
            "{v5:?}"
        );
        // The image's own layout is unfit; its view may still be fit.
        let big_blocks = unfit(fanotify, &v6, 2048);
        assert!(
            matches!(&big_blocks, Some(Unfit::Layout(r)) if r.contains("block size")),
            "{big_blocks:?}"
        );
        // A bootstrap that cannot be read is an error, not a reason to take FUSE.
        assert!(source_unfit(fanotify, &texture.join("missing"), 4096).is_err());

        // A first device slot of one block, too short for the chunks on it.
        let dir = tempfile::tempdir().unwrap();
        let short_device = dir.path().join("bootstrap");
        let (sb, _) = nydus_rafs::metadata::RafsSuper::load_from_file(
            &v6,
            Arc::new(nydus_api::ConfigV2::default()),
            false,
        )
        .unwrap();
        let blocks_off = sb.meta.blob_device_table_offset as usize + 64;
        let mut data = fs::read(&v6).unwrap();
        data[blocks_off..blocks_off + 4].copy_from_slice(&1u32.to_le_bytes());
        fs::write(&short_device, data).unwrap();
        let misread = unfit(fanotify, &short_device, 4096);
        assert!(
            matches!(&misread, Some(Unfit::Layout(r)) if r.contains("chunk layout")),
            "{misread:?}"
        );
    }

    #[test]
    fn a_live_fanotify_mount_keeps_fanotify_whatever_is_requested() {
        let never = || -> Result<Option<String>> { panic!("a live mount is not re-judged") };
        for requested in [
            FsDriverType::Fanotify,
            FsDriverType::Fusedev,
            FsDriverType::Blockdev,
        ] {
            assert_eq!(
                serving_driver(requested, true, never).unwrap(),
                (FsDriverType::Fanotify, None)
            );
        }
        // Without one, an unfit image takes FUSE, a fit one fanotify, and an error fails.
        let reason = || Ok(Some("RAFS v5 bootstrap".to_string()));
        assert_eq!(
            serving_driver(FsDriverType::Fanotify, false, reason).unwrap(),
            (FsDriverType::Fusedev, Some("RAFS v5 bootstrap".to_string()))
        );
        assert_eq!(
            serving_driver(FsDriverType::Fanotify, false, || Ok(None)).unwrap(),
            (FsDriverType::Fanotify, None)
        );
        assert!(serving_driver(FsDriverType::Fanotify, false, || bail!("EIO")).is_err());
        assert_eq!(
            serving_driver(FsDriverType::Fusedev, false, never).unwrap(),
            (FsDriverType::Fusedev, None)
        );
    }

    #[test]
    fn fanotify_mounts_are_recognised_by_their_staged_bootstrap() {
        let mnt = Path::new("/var/lib/nydus/daemons/a b/mnt");
        let staged = "/var/lib/nydus/daemons/a\\040b/stage/bootstrap";
        assert!(is_fanotify_mount_entry(mnt, staged, "erofs"));
        assert!(!is_fanotify_mount_entry(mnt, staged, "fuse.nydus"));
        let blockdev = "/var/lib/nydus/daemons/a\\040b/blockdev/image.erofs";
        assert!(!is_fanotify_mount_entry(mnt, blockdev, "erofs"));
        assert!(!is_fanotify_mount_entry(mnt, "/dev/loop3", "erofs"));
    }

    #[test]
    fn records_keep_the_driver_label_and_read_old_records_without_it() {
        let mut record = sample_record(PathBuf::from("/b"));
        record.driver_override = Some(FsDriverType::Fusedev);
        let json = serde_json::to_string(&record).unwrap();
        let back: DaemonStatusRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(back.driver_override, Some(FsDriverType::Fusedev));

        let mut old: serde_json::Value = serde_json::to_value(&record).unwrap();
        old.as_object_mut().unwrap().remove("driver_override");
        let back: DaemonStatusRecord = serde_json::from_value(old).unwrap();
        assert_eq!(back.driver_override, None);

        let mut inst = test_daemon_instance("img", PathBuf::from("/m"));
        inst.driver_override = Some(FsDriverType::Fusedev);
        let supervisor = DaemonSupervisor::new(SnapshotterConfig::default());
        assert_eq!(
            supervisor.record_for_instance(&inst, true).driver_override,
            Some(FsDriverType::Fusedev)
        );
    }

    #[test]
    fn adoption_route_depends_only_on_mounted_fstype() {
        // The regression this pins down: routing must never consult the
        // configured driver — a fusedev mount on a fanotify node adopts too.
        assert_eq!(adoption_route(Some("erofs")), AdoptionRoute::Fanotify);
        assert_eq!(adoption_route(Some("fuse")), AdoptionRoute::Fusedev);
        assert_eq!(adoption_route(Some("fuse.nydus")), AdoptionRoute::Fusedev);
        assert_eq!(adoption_route(Some("fuseblk")), AdoptionRoute::Fusedev);
        assert_eq!(adoption_route(Some("overlay")), AdoptionRoute::Evict);
        assert_eq!(adoption_route(None), AdoptionRoute::Evict);
    }

    #[test]
    fn orphan_mount_sweep_spares_referenced_erofs_and_foreign_mounts() {
        let bootstrap = "/var/lib/nydus/auto-accel/abc/backend/bootstrap";
        assert!(orphan_mount_is_sweepable("nydusfs", "fuse.nydusfs", 3));
        assert!(orphan_mount_is_sweepable(bootstrap, "erofs", 0));
        assert!(!orphan_mount_is_sweepable(bootstrap, "erofs", 1));
        assert!(!orphan_mount_is_sweepable("/dev/sda1", "ext4", 0));
        // Blockdev and tarfs EROFS sit on a loop or dm-verity device and need
        // no userspace daemon: an idle one is healthy, not unguarded.
        assert!(!orphan_mount_is_sweepable("/dev/loop3", "erofs", 0));
        assert!(!orphan_mount_is_sweepable(
            "/dev/mapper/nydus-x",
            "erofs",
            0
        ));
    }

    /// The blockdev/tarfs EROFS mount ignores setuid bits and device nodes in
    /// the image. `NYDUS_E2E_ROOT` holds `disk.img`, an EROFS block image.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs root and an EROFS disk image; run misc/fanotify/export-block-test.sh"]
    fn blockdev_erofs_mount_is_nosuid_nodev() {
        let root = PathBuf::from(std::env::var("NYDUS_E2E_ROOT").expect("NYDUS_E2E_ROOT unset"));
        let mountpoint = root.join("blockdev-mnt");
        mount_blockdev_erofs(root.join("disk.img"), mountpoint.clone()).unwrap();
        let target = mountpoint.display().to_string();
        let options = fs::read_to_string("/proc/self/mounts")
            .unwrap()
            .lines()
            .filter_map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                (fields.get(1) == Some(&target.as_str())).then(|| fields[3].to_string())
            })
            .next_back();
        unmount_blockdev_erofs(&mountpoint).unwrap();
        let options = options.expect("blockdev EROFS mount missing from /proc/self/mounts");
        for flag in ["ro", "nosuid", "nodev"] {
            assert!(
                options.split(',').any(|o| o == flag),
                "{flag} missing from {options}"
            );
        }
    }

    /// Releasing the last holder of an auto-accel daemon removes its EROFS
    /// mount, and so does a shutdown without an fd store (`shutdown_all`): the
    /// group closes when the process exits, and a mount left up without it
    /// reads unfilled data as zeros. `NYDUS_E2E_ROOT` is an ext4 dir holding
    /// `artifact/bootstrap` and the localfs `artifact/backend/` of a zran image.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs root, Linux >= 6.14 and an ext4 work dir; run misc/fanotify/release-unmount-test.sh"]
    fn release_unmounts_fanotify_erofs() {
        let root = PathBuf::from(std::env::var("NYDUS_E2E_ROOT").expect("NYDUS_E2E_ROOT unset"));
        let bootstrap = root.join("artifact/bootstrap");
        let backend = root.join("artifact/backend");
        let mut config = SnapshotterConfig::default();
        config.snapshotter.root = root.join("snapshotter");
        let supervisor = DaemonSupervisor::new(config);
        let runtime = compio::runtime::Runtime::new().unwrap();
        let image_ref = "e2e.invalid/release/app:1";

        let handle = runtime
            .block_on(supervisor.ensure_instance_local(image_ref, &bootstrap, &backend, "k1"))
            .unwrap();
        let mountpoint = handle.mountpoint().to_path_buf();
        assert_eq!(mount_fstype_at(&mountpoint).as_deref(), Some("erofs"));
        // File data, not just the directory listing the bootstrap alone serves.
        assert!(
            fs::read_to_string(mountpoint.join("hello.txt"))
                .unwrap()
                .starts_with("RELEASE_OK_")
        );

        runtime
            .block_on(supervisor.release(image_ref, "k1"))
            .unwrap();
        assert!(
            !is_mounted_at(&mountpoint),
            "EROFS mount at {} outlived its released daemon",
            mountpoint.display()
        );

        let handle = runtime
            .block_on(supervisor.ensure_instance_local(image_ref, &bootstrap, &backend, "k2"))
            .unwrap();
        let mountpoint = handle.mountpoint().to_path_buf();
        assert_eq!(mount_fstype_at(&mountpoint).as_deref(), Some("erofs"));
        runtime.block_on(supervisor.shutdown_all());
        assert!(
            !is_mounted_at(&mountpoint),
            "EROFS mount at {} outlived the shutdown of its daemon",
            mountpoint.display()
        );
    }

    /// A daemon without holders stays while its mount is used, by an overlay or by an open file,
    /// and serves what was never fetched, also while its teardown is retried; its failover state
    /// stays too. Once the mount is free, the next reconciler tick stops it, and so does a start
    /// of other content under the same image ref, which is refused until then. `NYDUS_E2E_ROOT`
    /// as for `release_unmounts_fanotify_erofs`.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs root, Linux >= 6.14 and an ext4 work dir; run misc/fanotify/release-unmount-test.sh"]
    fn a_released_daemon_serves_its_mount_until_it_is_unused() {
        let root = PathBuf::from(std::env::var("NYDUS_E2E_ROOT").expect("NYDUS_E2E_ROOT unset"));
        let bootstrap = root.join("artifact/bootstrap");
        let backend = root.join("artifact/backend");
        let runtime = compio::runtime::Runtime::new().unwrap();
        for (by_overlay, moved_tag) in [(true, true), (true, false), (false, true), (false, false)]
        {
            let dir = root.join(format!("snapshotter-used-{by_overlay}-{moved_tag}"));
            let mut config = SnapshotterConfig::default();
            config.snapshotter.root = dir.clone();
            let store = crate::store::SnapshotStore::open(&dir.join("metadata.fjall")).unwrap();
            let supervisor = Arc::new(DaemonSupervisor::new(config.clone()));
            let reconciler =
                crate::recon::Reconciler::new(supervisor.clone(), Arc::new(store), Duration::ZERO)
                    .with_slow_interval(Duration::from_secs(3600))
                    .with_refcount_recon(Arc::new(crate::overlay::OverlayEngine::new(config)));
            // The slow pass: every later one is a fast tick.
            runtime.block_on(reconciler.run_once()).unwrap();
            let image_ref = "e2e.invalid/used/app:1";
            let new_content = dir.join("bootstrap-v2");
            fs::copy(&bootstrap, &new_content).unwrap();
            let ensure = |bootstrap: &Path, holder: &str| {
                runtime
                    .block_on(
                        supervisor.ensure_instance_local(image_ref, bootstrap, &backend, holder),
                    )
                    .map(|handle| handle.mountpoint().to_path_buf())
            };
            let mountpoint = ensure(&bootstrap, "k1").unwrap();
            let state = supervisor.failover_state_path(&slug_for(image_ref));
            fs::write(&state, b"parked").unwrap();
            let rootfs = dir.join("rootfs");
            let mut open = if by_overlay {
                let [upper, work] = ["upper", "work"].map(|d| dir.join(d));
                for d in [&upper, &work, &rootfs] {
                    fs::create_dir_all(d).unwrap();
                }
                let options = format!(
                    "lowerdir={},upperdir={},workdir={}",
                    mountpoint.display(),
                    upper.display(),
                    work.display()
                );
                nix::mount::mount(
                    Some("overlay"),
                    &rootfs,
                    Some("overlay"),
                    nix::mount::MsFlags::empty(),
                    Some(options.as_str()),
                )
                .unwrap();
                None
            } else {
                Some(fs::File::open(mountpoint.join("hello.txt")).unwrap())
            };

            runtime
                .block_on(supervisor.release(image_ref, "k1"))
                .unwrap();
            assert!(is_mounted_at(&mountpoint), "a mount in use was removed");
            assert!(state.exists(), "the state of a serving daemon was cleared");
            let used = if by_overlay { &rootfs } else { &mountpoint }.join("hello.txt");
            let reader = std::thread::spawn(move || {
                // The first retries are under way by then.
                std::thread::sleep(Duration::from_secs(1));
                fs::read_to_string(used)
            });
            while !reader.is_finished() {
                runtime.block_on(reconciler.run_once()).unwrap();
            }
            let data = reader.join().unwrap().expect("a retry failed a read");
            assert!(data.starts_with("RELEASE_OK_"), "the mount is not served");
            assert!(
                ensure(&new_content, "k2").is_err(),
                "a mount in use was replaced"
            );
            assert!(is_mounted_at(&mountpoint), "a mount in use was removed");

            if open.take().is_none() {
                nix::mount::umount(&rootfs).unwrap();
            }
            if moved_tag {
                ensure(&new_content, "k2").expect("an unused daemon blocked the new content");
                assert!(
                    fs::read_to_string(mountpoint.join("hello.txt"))
                        .unwrap()
                        .starts_with("RELEASE_OK_")
                );
                runtime
                    .block_on(supervisor.release(image_ref, "k2"))
                    .unwrap();
            } else {
                runtime.block_on(reconciler.run_once()).unwrap();
            }
            assert!(!is_mounted_at(&mountpoint), "an unused mount stayed");
            assert!(!state.exists());
            assert!(runtime.block_on(supervisor.active_slugs()).is_empty());
        }
    }

    /// A shutdown without an fd store stops busy fanotify mounts together, well inside a 30 s
    /// stop timeout, and keeps the record of each mount it could not remove live, so the next
    /// start re-arms it. `NYDUS_E2E_ROOT` is an ext4 dir holding `artifact/stage/bootstrap` and
    /// the localfs `artifact/backend/` of a zran image, laid out as an auto-accel sidecar.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs root, Linux >= 6.14 and an ext4 work dir; run misc/fanotify/release-unmount-test.sh"]
    fn shutdown_keeps_busy_fanotify_mounts_live() {
        let root = PathBuf::from(std::env::var("NYDUS_E2E_ROOT").expect("NYDUS_E2E_ROOT unset"));
        let bootstrap = root.join("artifact/stage/bootstrap");
        let backend = root.join("artifact/backend");
        let mut config = SnapshotterConfig::default();
        config.snapshotter.root = root.join("snapshotter-busy");
        let runtime = compio::runtime::Runtime::new().unwrap();
        let image_refs: Vec<String> = (0..3)
            .map(|i| format!("e2e.invalid/busy/app:{i}"))
            .collect();
        let read_hello = |mountpoint: &Path| {
            assert!(
                fs::read_to_string(mountpoint.join("hello.txt"))
                    .unwrap()
                    .starts_with("RELEASE_OK_")
            );
        };

        let supervisor = DaemonSupervisor::new(config.clone());
        let mut busy = Vec::new();
        let mut mountpoints = Vec::new();
        for image_ref in &image_refs {
            let handle = runtime
                .block_on(supervisor.ensure_instance_local(image_ref, &bootstrap, &backend, "k1"))
                .unwrap();
            let mountpoint = handle.mountpoint().to_path_buf();
            read_hello(&mountpoint);
            // An open file keeps the mount busy: `umount(2)` fails with `EBUSY`.
            busy.push(fs::File::open(mountpoint.join("hello.txt")).unwrap());
            mountpoints.push(mountpoint);
        }
        let started = Instant::now();
        runtime.block_on(supervisor.shutdown_all());
        let took = started.elapsed();
        // Each busy mount is retried for about 10 s; one after another they would take 30 s.
        assert!(took < Duration::from_secs(20), "shutdown took {took:?}");
        for mountpoint in &mountpoints {
            assert!(
                is_mounted_at(mountpoint),
                "{} went away",
                mountpoint.display()
            );
        }
        let records = supervisor.read_persisted_records();
        assert_eq!(records.len(), image_refs.len());
        assert!(
            records.iter().all(|r| r.live),
            "a busy mount's record was not kept live"
        );

        // The next start re-arms them in place.
        let successor = DaemonSupervisor::new(config);
        assert_eq!(
            runtime.block_on(successor.rebuild_from_records()),
            image_refs.len()
        );
        for mountpoint in &mountpoints {
            read_hello(mountpoint);
        }
        drop(busy);
        runtime.block_on(successor.shutdown_all());
        for mountpoint in &mountpoints {
            assert!(
                !is_mounted_at(mountpoint),
                "{} outlived the shutdown",
                mountpoint.display()
            );
        }
        assert!(successor.read_persisted_records().iter().all(|r| !r.live));
    }

    /// Read every regular file under `dir`; returns the file count and the failures.
    #[cfg(target_os = "linux")]
    fn read_every_file(dir: &Path) -> (usize, Vec<String>) {
        let mut total = 0;
        let mut failed = Vec::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            for entry in fs::read_dir(&d).unwrap() {
                let entry = entry.unwrap();
                let ft = entry.file_type().unwrap();
                if ft.is_dir() {
                    stack.push(entry.path());
                } else if ft.is_file() {
                    total += 1;
                    if let Err(e) = fs::read(entry.path()) {
                        failed.push(format!("{}: {e}", entry.path().display()));
                    }
                }
            }
        }
        (total, failed)
    }

    /// An auto-accel daemon serves file data, not just metadata, and keeps
    /// serving it when the image is released and acquired again: after the
    /// stale daemon-dir sweep deleted its cache, and over a leftover EROFS
    /// mount that has no data devices. `NYDUS_E2E_ROOT` is an ext4 dir
    /// holding `artifact/bootstrap` and the localfs `artifact/backend/` of a
    /// zran image.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs root, Linux >= 6.14 and an ext4 work dir; run misc/fanotify/auto-accel-restart-test.sh"]
    fn auto_accel_daemon_serves_file_data_across_restarts() {
        let root = PathBuf::from(std::env::var("NYDUS_E2E_ROOT").expect("NYDUS_E2E_ROOT unset"));
        let bootstrap = root.join("artifact/bootstrap");
        let backend = root.join("artifact/backend");
        let mut config = SnapshotterConfig::default();
        config.snapshotter.root = root.join("snapshotter");
        let supervisor = DaemonSupervisor::new(config);
        let runtime = compio::runtime::Runtime::new().unwrap();
        let image_ref = "e2e.invalid/restart/app:1";

        for round in [
            "first start",
            "after the dir sweep",
            "over a device-less mount",
        ] {
            let handle = runtime
                .block_on(supervisor.ensure_instance_local(image_ref, &bootstrap, &backend, round))
                .unwrap_or_else(|e| panic!("{round}: {e:#}"));
            let mountpoint = handle.mountpoint().to_path_buf();
            let (total, failed) = read_every_file(&mountpoint);
            assert!(
                total > 0,
                "{round}: no files under {}",
                mountpoint.display()
            );
            assert!(
                failed.is_empty(),
                "{round}: {} of {total} reads failed: {failed:#?}",
                failed.len()
            );
            drop(handle);
            runtime
                .block_on(supervisor.release(image_ref, round))
                .unwrap();
            assert!(
                !is_mounted_at(&mountpoint),
                "{round}: mount outlived its daemon"
            );

            let daemon_dir = mountpoint.parent().unwrap();
            match round {
                // The recon sweep removes a stopped daemon's dir, cache included.
                "first start" => fs::remove_dir_all(daemon_dir).unwrap(),
                // Mount the bootstrap the way earlier releases did: without any
                // `device=` option, so EROFS reads it as one flat device.
                "after the dir sweep" => {
                    fs::create_dir_all(&mountpoint).unwrap();
                    let status = std::process::Command::new("mount")
                        .args(["-t", "erofs", "-o", "ro"])
                        .arg(&bootstrap)
                        .arg(&mountpoint)
                        .status()
                        .unwrap();
                    assert!(status.success(), "planting a device-less mount failed");
                }
                _ => {}
            }
        }
    }

    /// A restarted snapshotter takes over a running auto-accel daemon from the
    /// fanotify group fd parked in systemd's fd store and serves file data the
    /// predecessor never fetched. The predecessor and the successor run as child
    /// processes of this test, which stands in for systemd's fd store and kills
    /// the predecessor with SIGKILL while its marks are live, and strands one event
    /// of a cold read the way a predecessor killed mid-fill does; the successor
    /// denies it before serving, so the read completes. With
    /// `NYDUS_TAKEOVER_GRACEFUL` set, the predecessor instead exits through
    /// `preserve_for_failover`, whose token vouches for the group: the successor
    /// consumes the token and leaves the group unswept, so the event stranded
    /// after the predecessor exited stays unanswered while the successor serves
    /// every other file. `NYDUS_E2E_ROOT`
    /// is an ext4 dir holding `artifact/stage/bootstrap` and the localfs
    /// `artifact/backend/` of a zran image, laid out as an auto-accel sidecar.
    /// With `NYDUS_TAKEOVER_STATE_WITHOUT_BLOB_LIST` set, the successor starts
    /// from the state as releases up to 3.3.0 saved it.
    /// With `NYDUS_TAKEOVER_CORRUPT_STATE` set, the state cannot be decoded and the
    /// takeover fails: the successor keeps the group open and denying, so reads
    /// fail rather than return zeros, until the record rebuild serves the mount.
    /// With `NYDUS_TAKEOVER_REBUILD_FAILS` set as well, the rebuild fails too (its
    /// bootstrap is gone): a reader still holding the lazily detached mount keeps
    /// getting EIO, never zeros.
    /// With `NYDUS_TAKEOVER_REMOVE_BLOB` naming a file of the backend dir (a zran
    /// index blob), the predecessor reads a file before it is killed and the
    /// file is removed before the successor starts, as containerd's garbage
    /// collector removes a sidecar's blobs: the successor serves from the blob
    /// meta the predecessor cached.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs root, Linux >= 6.14 and an ext4 work dir; run misc/fanotify/takeover-test.sh"]
    fn fanotify_takeover_serves_uncached_file_data() {
        use std::io::{BufRead, BufReader};
        use std::os::fd::{AsRawFd, FromRawFd};
        use std::os::unix::net::UnixDatagram;
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};

        const NAME: &str = "daemon::tests::fanotify_takeover_serves_uncached_file_data";
        let root = PathBuf::from(std::env::var("NYDUS_E2E_ROOT").expect("NYDUS_E2E_ROOT unset"));
        let image_ref = "e2e.invalid/takeover/app:1";
        let supervisor = || {
            let mut config = SnapshotterConfig::default();
            config.snapshotter.root = root.join("snapshotter");
            DaemonSupervisor::new(config)
        };
        let runtime = compio::runtime::Runtime::new().unwrap();

        match std::env::var("NYDUS_TAKEOVER_ROLE").as_deref() {
            Ok("predecessor") => {
                let supervisor = supervisor();
                // As at every start: records this process's nonce for the successor.
                assert_eq!(runtime.block_on(supervisor.restore_from_store()), 0);
                let handle = runtime
                    .block_on(supervisor.ensure_instance_local(
                        image_ref,
                        &root.join("artifact/stage/bootstrap"),
                        &root.join("artifact/backend"),
                        "k1",
                    ))
                    .unwrap();
                // Loads the blob meta into the cache, as any daemon that served a read has.
                if std::env::var_os("NYDUS_TAKEOVER_REMOVE_BLOB").is_some() {
                    fs::read(handle.mountpoint().join("passwd")).unwrap();
                }
                println!("PREDECESSOR_READY {}", handle.mountpoint().display());
                // Stdin closes when the test asks for a graceful exit.
                let _ = io::Read::read_to_end(&mut io::stdin(), &mut Vec::new());
                runtime.block_on(supervisor.preserve_for_failover());
                return;
            }
            Ok("successor") => {
                // SAFETY: set before anything else in this process reads the environment.
                unsafe { std::env::set_var("LISTEN_PID", std::process::id().to_string()) };
                let supervisor = supervisor();
                let mountpoint = PathBuf::from(std::env::var("NYDUS_TAKEOVER_MNT").unwrap());
                if std::env::var_os("NYDUS_TAKEOVER_CORRUPT_STATE").is_some() {
                    assert_eq!(runtime.block_on(supervisor.restore_from_store()), 0);
                    // Until the rebuild serves the mount, a read of data never fetched fails
                    // instead of returning the sparse hole's zeros.
                    let read = fs::read(mountpoint.join("passwd"));
                    assert_eq!(
                        read.as_ref().map_err(|e| e.raw_os_error()).err(),
                        Some(Some(libc::EIO)),
                        "a read before the rebuild returned {read:?}"
                    );
                    if std::env::var_os("NYDUS_TAKEOVER_REBUILD_FAILS").is_some() {
                        // A container still reading the mount when its rebuild fails: the
                        // detach is lazy, so its reads keep reaching the cache files.
                        let mut held = fs::File::open(mountpoint.join("passwd")).unwrap();
                        let source = root.join("artifact/stage/bootstrap");
                        let moved = source.with_extension("gone");
                        fs::rename(&source, &moved).unwrap();
                        let rebuilt = runtime.block_on(supervisor.rebuild_from_records());
                        fs::rename(&moved, &source).unwrap();
                        assert_eq!(rebuilt, 0, "the rebuild without its bootstrap succeeded");
                        let read = io::Read::read_to_end(&mut held, &mut Vec::new());
                        assert_eq!(
                            read.as_ref().map_err(|e| e.raw_os_error()).err(),
                            Some(Some(libc::EIO)),
                            "a read after the failed rebuild returned {read:?}"
                        );
                        println!("SUCCESSOR_READ_OK");
                        let _ = io::Read::read_to_end(&mut io::stdin(), &mut Vec::new());
                        return;
                    }
                    assert_eq!(runtime.block_on(supervisor.rebuild_from_records()), 1);
                } else {
                    assert_eq!(runtime.block_on(supervisor.restore_from_store()), 1);
                }
                // After a graceful exit the stranded read stays blocked, holding the pages a
                // read of the same file would wait for; every other file is served.
                let files: &[&str] = if std::env::var_os("NYDUS_TAKEOVER_GRACEFUL").is_some() {
                    &["passwd"]
                } else {
                    &["bin/tool", "passwd"]
                };
                for file in files {
                    assert!(
                        fs::read(mountpoint.join(file)).unwrap()
                            == fs::read(root.join("src").join(file)).unwrap(),
                        "{file} differs from its source"
                    );
                }
                println!("SUCCESSOR_READ_OK");
                // Keeps serving until the test has seen the stranded read through.
                let _ = io::Read::read_to_end(&mut io::stdin(), &mut Vec::new());
                return;
            }
            _ => {}
        }

        let notify_path = root.join("notify.sock");
        let _ = fs::remove_file(&notify_path);
        let notify = UnixDatagram::bind(&notify_path).unwrap();
        notify
            .set_read_timeout(Some(Duration::from_secs(120)))
            .unwrap();
        let graceful = std::env::var_os("NYDUS_TAKEOVER_GRACEFUL").is_some();
        let mut predecessor = Command::new(std::env::current_exe().unwrap())
            .args([NAME, "--exact", "--ignored", "--nocapture"])
            .env("NYDUS_TAKEOVER_ROLE", "predecessor")
            .env("NOTIFY_SOCKET", &notify_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();

        // The next notify message: its text and the fd it carries, as systemd would keep it.
        let next_message = || loop {
            let mut buf = [0u8; 256];
            let mut fds = [-1; 1];
            let (len, nfds) = match sendfd::RecvWithFd::recv_with_fd(&notify, &mut buf, &mut fds) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                r => r.expect("no notify message"),
            };
            let msg = String::from_utf8_lossy(&buf[..len]).into_owned();
            // SAFETY: with `nfds == 1`, `fds[0]` is a descriptor just received over
            // `SCM_RIGHTS`, owned only by this test, and wrapped exactly once.
            let fd = (nfds == 1).then(|| unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[0]) });
            break (msg, fd);
        };
        let fd_name_in = |msg: &str| {
            msg.lines()
                .find_map(|l| l.strip_prefix("FDNAME="))
                .unwrap()
                .to_string()
        };
        let (fd_name, group_fd) = loop {
            if let (msg, Some(fd)) = next_message()
                && msg.contains("FDSTORE=1")
            {
                break (fd_name_in(&msg), fd);
            }
        };
        // Not a line prefix: with one CPU available, libtest runs tests serially and writes
        // "test <name> ... " before the test runs, on the same line as the marker.
        let mut lines = BufReader::new(predecessor.stdout.take().unwrap()).lines();
        let mountpoint = lines
            .find_map(|l| {
                l.unwrap()
                    .split_once("PREDECESSOR_READY ")
                    .map(|(_, path)| PathBuf::from(path))
            })
            .expect("the predecessor never mounted");
        // A graceful predecessor still writes its test result.
        std::thread::spawn(move || lines.for_each(drop));
        let token = if graceful {
            drop(predecessor.stdin.take());
            let token = loop {
                if let (msg, Some(fd)) = next_message()
                    && fd_name_in(&msg) == EVENTS_ANSWERED_FDNAME
                {
                    break fd;
                }
            };
            assert!(predecessor.wait().unwrap().success());
            let mut listed = String::new();
            let mut file = fs::File::from(token.try_clone().unwrap());
            io::Seek::rewind(&mut file).unwrap();
            io::Read::read_to_string(&mut file, &mut listed).unwrap();
            assert_eq!(
                listed.lines().skip(1).collect::<Vec<_>>(),
                [fd_name.as_str()],
                "the token lists the group it vouches for"
            );
            Some(token)
        } else {
            predecessor.kill().unwrap();
            predecessor.wait().unwrap();
            None
        };
        assert_eq!(mount_fstype_at(&mountpoint).as_deref(), Some("erofs"));
        if let Some(blob) = std::env::var_os("NYDUS_TAKEOVER_REMOVE_BLOB") {
            fs::remove_file(root.join("artifact/backend").join(blob)).unwrap();
        }
        // A state the successor cannot decode, as after a rollback across a state change.
        if std::env::var_os("NYDUS_TAKEOVER_CORRUPT_STATE").is_some() {
            atomic_write(&supervisor().failover_state_path(&fd_name), b"not a state").unwrap();
        }
        // An upgrade from a release whose saved state has no blob list.
        if std::env::var_os("NYDUS_TAKEOVER_STATE_WITHOUT_BLOB_LIST").is_some() {
            let state_path = supervisor().failover_state_path(&fd_name);
            let state = fs::read(&state_path).unwrap();
            let legacy =
                nydus_service::upgrade::fanotify_upgrade::without_blob_list(&state).unwrap();
            atomic_write(&state_path, &legacy).unwrap();
        }
        // An event the predecessor read and died before answering, as a SIGKILL during a fill
        // leaves one: a child reads it off the queue and exits. Unless the successor answers it,
        // its reader stays blocked for as long as the group lives.
        let stranded_file = mountpoint.join("bin/tool");
        let (stranded_tx, stranded) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = stranded_tx.send(fs::read(stranded_file).map_err(|e| e.raw_os_error()));
        });
        let mut queued = libc::pollfd {
            fd: group_fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `queued` is one valid `pollfd`.
        let polled = unsafe { libc::poll(&mut queued, 1, 10_000) };
        assert_eq!(polled, 1, "the read raised no event");
        // SAFETY: the child only reads and exits, both async-signal-safe.
        let child = unsafe { libc::fork() };
        if child == 0 {
            let mut buf = [0u8; 4096];
            // SAFETY: `buf` is writable for its length; the child exits holding the event.
            unsafe {
                libc::read(queued.fd, buf.as_mut_ptr().cast(), buf.len());
                libc::_exit(0);
            }
        }
        // SAFETY: `child` is this process's own child.
        let reaped = unsafe { libc::waitpid(child, std::ptr::null_mut(), 0) };
        assert_eq!(reaped, child);

        let raw = group_fd.as_raw_fd();
        let raw_token = token.as_ref().map(|token| token.as_raw_fd());
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([NAME, "--exact", "--ignored", "--nocapture"])
            .env("NYDUS_TAKEOVER_ROLE", "successor")
            .env("NYDUS_TAKEOVER_MNT", &mountpoint)
            .env("NOTIFY_SOCKET", &notify_path);
        match raw_token {
            Some(_) => command.env("LISTEN_FDS", "2").env(
                "LISTEN_FDNAMES",
                format!("{fd_name}:{EVENTS_ANSWERED_FDNAME}"),
            ),
            None => command
                .env("LISTEN_FDS", "1")
                .env("LISTEN_FDNAMES", &fd_name),
        };
        // SAFETY: dup2 and close are async-signal-safe; they hand the fds over as LISTEN_FDS fds
        // 3 and 4 and close the copies this test received without close-on-exec, so the successor
        // holds only what systemd would pass it.
        unsafe {
            command.pre_exec(move || {
                if libc::dup2(raw, 3) < 0 || raw_token.is_some_and(|token| libc::dup2(token, 4) < 0)
                {
                    return Err(io::Error::last_os_error());
                }
                for fd in std::iter::once(raw).chain(raw_token) {
                    if fd > 4 {
                        libc::close(fd);
                    }
                }
                Ok(())
            });
        }
        if graceful {
            command.stdout(Stdio::piped());
        }
        let mut successor = command.stdin(Stdio::piped()).spawn().unwrap();
        drop(group_fd);
        drop(token);
        if graceful {
            // The successor evicts the token before it serves, so no later process reuses it.
            loop {
                let (msg, _) = next_message();
                if msg.contains("FDSTOREREMOVE=1") && fd_name_in(&msg) == EVENTS_ANSWERED_FDNAME {
                    break;
                }
            }
            // The successor prints the marker once its startup (and any sweep) is over and it
            // served file data through the parked group.
            let (served_tx, served) = std::sync::mpsc::channel();
            let lines = BufReader::new(successor.stdout.take().unwrap()).lines();
            std::thread::spawn(move || {
                for line in lines.map_while(|l| l.ok()) {
                    println!("successor: {line}");
                    if line.contains("SUCCESSOR_READ_OK") {
                        let _ = served_tx.send(());
                    }
                }
            });
            if served.recv_timeout(Duration::from_secs(60)).is_err() {
                successor.kill().unwrap();
                successor.wait().unwrap();
                panic!("the successor never served file data through the parked group");
            }
            // A vouched-for group is not swept: the event stranded after the predecessor
            // exited stays unanswered (it is allowed once the successor closes the group). A
            // sweep would have answered it before the marker; the wait covers the reader's wakeup.
            assert!(
                stranded.recv_timeout(Duration::from_secs(1)).is_err(),
                "the successor swept a group the token vouched for"
            );
            drop(successor.stdin.take());
            assert!(successor.wait().unwrap().success());
            return;
        }
        // The denied event fails a readahead at most, which the read retries with an event the
        // successor serves; unanswered, it blocks the read for as long as the group lives.
        let stranded = stranded.recv_timeout(Duration::from_secs(30));
        drop(successor.stdin.take());
        if stranded.is_err() {
            successor.kill().unwrap();
            successor.wait().unwrap();
            panic!("the successor left the stranded event unanswered");
        }

        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        let status = loop {
            if let Some(status) = successor.try_wait().unwrap() {
                break status;
            }
            if std::time::Instant::now() > deadline {
                let pid = successor.id();
                let mut stuck = Vec::new();
                for task in fs::read_dir(format!("/proc/{pid}/task")).unwrap() {
                    let task = task.unwrap().path();
                    let stat = fs::read_to_string(task.join("stat")).unwrap_or_default();
                    let wchan = fs::read_to_string(task.join("wchan")).unwrap_or_default();
                    let state = stat.rsplit(')').next().unwrap_or("").trim();
                    stuck.push(format!(
                        "{} {} wchan={wchan}",
                        task.display(),
                        state.split(' ').next().unwrap_or("?")
                    ));
                }
                successor.kill().unwrap();
                successor.wait().unwrap();
                panic!(
                    "reads through the taken-over mount hung for 60s:\n{}",
                    stuck.join("\n")
                );
            }
            std::thread::sleep(Duration::from_millis(200));
        };
        assert!(status.success(), "the successor failed: {status}");
        match stranded.unwrap() {
            Ok(data) => assert!(data == fs::read(root.join("src/bin/tool")).unwrap()),
            Err(errno) => assert_eq!(errno, Some(libc::EIO)),
        }
    }

    /// A mount that lists its directories but cannot serve file data is dead:
    /// a FUSE daemon whose registry is unreachable (through
    /// `probe_mount_health`), and an EROFS mount of a v6 bootstrap without its
    /// `device=` data devices. `NYDUS_E2E_ROOT` is a dir holding
    /// `probe/bootstrap`, built from a tree with a `hello.txt`; its data blob
    /// is deliberately absent.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs root, FUSE and EROFS; run misc/fanotify/mount-health-probe-test.sh"]
    fn mount_health_probe_reports_mounts_without_data_dead() {
        let root = PathBuf::from(std::env::var("NYDUS_E2E_ROOT").expect("NYDUS_E2E_ROOT unset"));
        let mut config = SnapshotterConfig::default();
        config.snapshotter.root = root.join("snapshotter");
        config.snapshotter.cache.work_dir = root.join("cache");
        // Nothing listens on port 1: every blob fetch is refused at once.
        config.backends.registry = Some(crate::config::RegistryBackendConfig {
            mirrors: Vec::new(),
            skip_verify: false,
            ca_cert_files: Vec::new(),
            plain_http: true,
            request_timeout: "1s".to_string(),
        });
        let supervisor = DaemonSupervisor::new(config);
        let runtime = compio::runtime::Runtime::new().unwrap();
        let image_ref = "127.0.0.1:1/probe/app:1";
        // The FUSE read gives up only after the blob-meta fetch exhausts its
        // retries (about 30s); a probe abandoned mid-read would wedge the
        // test's exit in `fuse_flush` once the daemon is gone.
        let timeout = Duration::from_secs(90);

        let handle = runtime
            .block_on(supervisor.ensure_instance(
                image_ref,
                &root.join("probe/bootstrap"),
                "k1",
                Some(FsDriverType::Fusedev),
            ))
            .unwrap_or_else(|e| panic!("fusedev start: {e:#}"));
        let mountpoint = handle.mountpoint().to_path_buf();
        assert!(mount_fstype_at(&mountpoint).is_some_and(|t| t.contains("fuse")));
        assert!(fs::read_dir(&mountpoint).unwrap().count() > 0);
        let report = runtime.block_on(supervisor.probe_mount_health(timeout));
        let result = &report.results[0];
        assert!(!result.healthy, "fuse mount without data reported healthy");
        // Dead at the data read, not at the listing or a timeout.
        let error = result.error.as_deref().unwrap_or_default();
        assert!(error.contains("hello.txt"), "{error}");
        drop(handle);
        runtime
            .block_on(supervisor.release(image_ref, "k1"))
            .unwrap();

        let mnt = root.join("erofs-mnt");
        fs::create_dir_all(&mnt).unwrap();
        let status = std::process::Command::new("mount")
            .args(["-t", "erofs", "-o", "ro"])
            .arg(root.join("probe/bootstrap"))
            .arg(&mnt)
            .status()
            .unwrap();
        assert!(
            status.success(),
            "mounting the bootstrap without devices failed"
        );
        assert!(fs::read_dir(&mnt).unwrap().count() > 0);
        let outcome = runtime.block_on(probe_with_timeout(
            mnt.clone(),
            timeout,
            read_data_probe,
            (),
        ));
        let _ = std::process::Command::new("umount").arg(&mnt).status();
        assert!(
            matches!(&outcome, ProbeOutcome::Error(e) if e.contains("hello.txt")),
            "device-less EROFS mount: {outcome:?}"
        );
    }

    /// A panic in one image's fanotify worker fails only that daemon: its reads get EIO and
    /// it reports itself unhealthy, another image keeps serving, and the reconciler's
    /// `recover()` replaces it over the live mount on the same fanotify group, while a caller
    /// still holds the failed daemon's handle and its failover state cannot be written: a read
    /// issued while no handler serves the group waits and gets the right bytes, every file
    /// then reads the same as through the healthy image, and the (fake) systemd fd store still
    /// holds exactly one fd for the image, the group now serving it. Releasing both then leaves no
    /// cache file open and nothing parked. `NYDUS_E2E_ROOT` is laid out as for
    /// `auto_accel_daemon_serves_file_data_across_restarts`.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs root, Linux >= 6.14 and an ext4 work dir; run misc/fanotify/auto-accel-restart-test.sh"]
    fn auto_accel_worker_panic_fails_only_its_daemon_until_recovered() {
        use std::os::fd::FromRawFd;
        use std::os::unix::net::UnixDatagram;
        use std::sync::mpsc;

        // A regression here hangs reads in the kernel, not the test's own code.
        let done = Arc::new(AtomicBool::new(false));
        let watchdog_done = done.clone();
        std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(240);
            while !watchdog_done.load(Ordering::Acquire) {
                if Instant::now() > deadline {
                    eprintln!("worker-panic recovery test hung for 240s");
                    std::process::exit(101);
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        });

        // Stand in for systemd's fd store: keep every FDSTORE fd by name until FDSTOREREMOVE.
        let notify_dir = tempfile::tempdir().unwrap();
        let notify_path = notify_dir.path().join("notify");
        let notify = UnixDatagram::bind(&notify_path).unwrap();
        notify
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let store: Arc<StdMutex<HashMap<String, Vec<std::os::fd::OwnedFd>>>> = Arc::default();
        let store_writer = store.clone();
        let store_done = done.clone();
        std::thread::spawn(move || {
            while !store_done.load(Ordering::Acquire) {
                let mut buf = [0u8; 256];
                let mut fds = [-1; 1];
                let Ok((len, nfds)) = sendfd::RecvWithFd::recv_with_fd(&notify, &mut buf, &mut fds)
                else {
                    continue;
                };
                let msg = String::from_utf8_lossy(&buf[..len]).into_owned();
                let name = msg
                    .lines()
                    .find_map(|l| l.strip_prefix("FDNAME="))
                    .unwrap_or_default()
                    .to_string();
                let mut store = store_writer.lock().unwrap();
                if msg.contains("FDSTOREREMOVE=1") {
                    store.remove(&name);
                } else if msg.contains("FDSTORE=1") && nfds == 1 {
                    // SAFETY: `nfds == 1`, so `fds[0]` is a descriptor just received over
                    // `SCM_RIGHTS`, owned only by this thread, and wrapped exactly once.
                    let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[0]) };
                    store.entry(name).or_default().push(fd);
                }
            }
        });
        // SAFETY: this ignored test runs alone (`--exact`), so nothing reads the environment
        // concurrently.
        unsafe { std::env::set_var("NOTIFY_SOCKET", &notify_path) };
        // Messages are datagrams on one socket, so a later one cannot overtake an earlier one;
        // this waits for the receiver to have handled everything sent so far.
        let settle = || std::thread::sleep(Duration::from_millis(300));

        let root = PathBuf::from(std::env::var("NYDUS_E2E_ROOT").expect("NYDUS_E2E_ROOT unset"));
        // Recovery restarts an auto-accel daemon from the production layout only:
        // `<id>/stage/bootstrap` beside `<id>/backend`.
        let accel = root.join("panic-accel");
        fs::create_dir_all(accel.join("stage")).unwrap();
        let bootstrap = accel.join("stage/bootstrap");
        fs::copy(root.join("artifact/bootstrap"), &bootstrap).unwrap();
        let backend = accel.join("backend");
        std::os::unix::fs::symlink(root.join("artifact/backend"), &backend).unwrap();
        let mut config = SnapshotterConfig::default();
        config.snapshotter.root = root.join("snapshotter-panic");
        let daemons = config.snapshotter.root.join("daemons");
        let supervisor = DaemonSupervisor::new(config);
        let runtime = compio::runtime::Runtime::new().unwrap();
        let refs = ["e2e.invalid/panic/broken:1", "e2e.invalid/panic/healthy:1"];
        let [broken, healthy] = refs.map(|image_ref| {
            runtime
                .block_on(supervisor.ensure_instance_local(image_ref, &bootstrap, &backend, "t"))
                .unwrap()
        });
        let broken_slug = slug_for(refs[0]);
        settle();
        assert_eq!(
            store.lock().unwrap().get(&broken_slug).map(Vec::len),
            Some(1),
            "the broken image's group was not parked"
        );

        nydus_service::fanotify::inject_panic_on_next_event(broken.mountpoint());
        let (total, failed) = read_every_file(broken.mountpoint());
        assert!(!failed.is_empty(), "no read of {total} files hit the panic");
        for failure in &failed {
            assert!(failure.contains("os error 5"), "expected EIO: {failure}");
        }
        assert_eq!(broken.state(), DaemonState::UNKNOWN);
        assert_eq!(healthy.state(), DaemonState::RUNNING);
        let (_, failed) = read_every_file(healthy.mountpoint());
        assert!(
            failed.is_empty(),
            "the other image stopped serving: {failed:#?}"
        );
        let mountpoints = [&broken, &healthy].map(|h| h.mountpoint().to_path_buf());
        drop(healthy);
        // The failed daemon's handle stays held across the recovery, as a caller's could be,
        // so the old daemon outlives it. And its failover state can no longer be written:
        // nothing may need it, and the fd store must not be left holding the old group.
        let state_path = daemons.join(&broken_slug).join("upgrade.state");
        fs::remove_file(&state_path).unwrap();
        fs::create_dir(&state_path).unwrap();

        // Every file's bytes as the healthy image serves them; the broken image denied its
        // reads, so none of its data has been fetched.
        let mut expected = Vec::new();
        let mut stack = vec![PathBuf::new()];
        while let Some(rel) = stack.pop() {
            for entry in fs::read_dir(mountpoints[1].join(&rel)).unwrap() {
                let entry = entry.unwrap();
                let rel = rel.join(entry.file_name());
                let ft = entry.file_type().unwrap();
                if ft.is_dir() {
                    stack.push(rel);
                } else if ft.is_file() {
                    let bytes = fs::read(entry.path()).unwrap();
                    expected.push((rel, bytes));
                }
            }
        }
        expected.sort_by_key(|(_, bytes)| std::cmp::Reverse(bytes.len()));
        assert!(
            expected[0].1.iter().any(|&b| b != 0),
            "the largest file is all zeros, so zeros could not be told from data"
        );

        // A takeover that fails after the new daemon started serving leaves the old daemon in
        // place: its failed handlers serve the group again and deny, so a read fails (or, had
        // the new daemon filled it, succeeds) instead of hanging or reading zeros.
        FAIL_NEXT_ADOPTION.store(true, Ordering::Release);
        let report = runtime.block_on(supervisor.recover()).unwrap();
        assert_eq!(report.failed, 1, "{report:?}");
        assert_eq!(
            runtime.block_on(supervisor.instances.read())[refs[0]]
                .daemon
                .get_state(),
            DaemonState::UNKNOWN
        );
        let (read_tx, read_rx) = mpsc::channel();
        let probe = mountpoints[0].join(&expected[1].0);
        std::thread::spawn(move || {
            let _ = read_tx.send(fs::read(probe));
        });
        match read_rx
            .recv_timeout(Duration::from_secs(30))
            .expect("a read after the failed takeover hung")
        {
            Ok(bytes) => assert!(
                bytes == expected[1].1,
                "a read after the failed takeover returned wrong bytes"
            ),
            Err(e) => assert_eq!(e.raw_os_error(), Some(libc::EIO), "{e}"),
        }
        supervisor.recent_recoveries.lock().unwrap().clear();

        // Read the largest file while the takeover has no handler serving the group.
        let (gap_tx, gap_rx) = mpsc::channel();
        let gap_file = mountpoints[0].join(&expected[0].0);
        // Whether the reader was still waiting when the takeover went on; checked after the
        // takeover, so a failed check cannot leave the group unserved.
        let gap_waited = Arc::new(AtomicBool::new(false));
        let gap_waited_by_hook = gap_waited.clone();
        *TAKEOVER_GAP_HOOK.lock().unwrap() = Some(Box::new(move || {
            let reader = std::thread::spawn(move || {
                let _ = gap_tx.send(fs::read(&gap_file));
            });
            std::thread::sleep(Duration::from_millis(500));
            gap_waited_by_hook.store(!reader.is_finished(), Ordering::Release);
        }));
        let report = runtime.block_on(supervisor.recover()).unwrap();
        assert_eq!(report.restarted, 1, "{report:?}");
        assert_eq!(report.outcomes[0].image_ref, refs[0]);
        assert!(
            gap_waited.load(Ordering::Acquire),
            "the read issued during the takeover did not wait for the new handler"
        );
        assert!(
            TAKEOVER_GAP_HOOK.lock().unwrap().is_none(),
            "recovery did not take over the group"
        );
        let gap_read = gap_rx
            .recv_timeout(Duration::from_secs(60))
            .expect("the read issued during the takeover never completed");
        assert!(
            gap_read.as_ref().ok() == Some(&expected[0].1),
            "the read issued during the takeover did not return the file's bytes: {}",
            match &gap_read {
                Ok(bytes) if bytes.iter().all(|&b| b == 0) => "all zeros".to_string(),
                Ok(_) => "wrong bytes".to_string(),
                Err(e) => e.to_string(),
            }
        );
        drop(broken);
        fs::remove_dir(&state_path).unwrap();
        for (rel, bytes) in &expected {
            let got = fs::read(mountpoints[0].join(rel))
                .unwrap_or_else(|e| panic!("{} after recovery: {e}", rel.display()));
            assert!(
                &got == bytes,
                "{} reads differently after recovery",
                rel.display()
            );
        }

        settle();
        {
            let store = store.lock().unwrap();
            let parked = store
                .get(&broken_slug)
                .map(Vec::as_slice)
                .unwrap_or_default();
            assert_eq!(parked.len(), 1, "fd store entries for the broken image");
            let instances = runtime.block_on(supervisor.instances.read());
            let controller = instances[refs[0]]
                .daemon
                .as_any()
                .downcast_ref::<nydus_service::ServiceController>()
                .unwrap();
            let groups = controller.collect_fanotify_upgrade_state().unwrap();
            assert_eq!(groups.len(), 1);
            const KCMP_FILE: libc::c_long = 0;
            let pid = std::process::id() as libc::c_long;
            // SAFETY: `kcmp` only takes integers (pids, a type, and two descriptor numbers) and
            // dereferences nothing.
            let same = unsafe {
                libc::syscall(
                    libc::SYS_kcmp,
                    pid,
                    pid,
                    KCMP_FILE,
                    parked[0].as_raw_fd() as libc::c_long,
                    groups[0].4.as_raw_fd() as libc::c_long,
                )
            };
            assert_eq!(same, 0, "the parked fd is not the group serving the mount");
        }

        for (image_ref, mountpoint) in refs.iter().zip(&mountpoints) {
            runtime
                .block_on(supervisor.release(image_ref, "t"))
                .unwrap();
            assert!(
                !is_mounted_at(mountpoint),
                "{image_ref}: mount outlived its daemon"
            );
        }
        settle();
        assert!(
            store.lock().unwrap().is_empty(),
            "released daemons left fds parked"
        );
        let open: Vec<PathBuf> = fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(|fd| fs::read_link(fd.unwrap().path()).ok())
            .filter(|target| target.starts_with(&daemons))
            .collect();
        assert!(
            open.is_empty(),
            "released daemons left cache files open: {open:#?}"
        );
        done.store(true, Ordering::Release);
        // SAFETY: as above.
        unsafe { std::env::remove_var("NOTIFY_SOCKET") };
    }

    /// A registration that fails after its workers started must stop them, or every supervisor
    /// retry leaks a worker pool and a fanotify group.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs root (fanotify_init); run misc/fanotify/auto-accel-restart-test.sh"]
    fn failed_fanotify_registration_stops_its_workers() {
        let dir = tempfile::tempdir().unwrap();
        let stage = dir.path().join("stage");
        fs::create_dir_all(&stage).unwrap();
        // All zeros: no data devices to open, and no EROFS magic, so the mount fails.
        fs::write(stage.join("bootstrap"), vec![0u8; 4096]).unwrap();
        let poll = Poll::new().unwrap();
        let waker = Arc::new(Waker::new(poll.registry(), Token(1)).unwrap());
        let daemon = create_daemon(
            Some("registration".to_string()),
            None,
            None,
            None,
            None,
            None,
            DaemonSupervisor::new(SnapshotterConfig::default()).build_info,
            waker,
            None::<&Path>,
            false,
        )
        .unwrap();
        let controller = daemon
            .as_any()
            .downcast_ref::<nydus_service::ServiceController>()
            .unwrap();
        let threads = || fs::read_dir("/proc/self/task").unwrap().count();
        let before = threads();
        controller
            .register_fanotify_handler(
                "registration",
                stage.to_str().unwrap(),
                dir.path().join("mnt").to_str().unwrap(),
                4,
            )
            .expect_err("mounting a zeroed bootstrap must fail");
        let deadline = Instant::now() + Duration::from_secs(5);
        while threads() > before && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            threads(),
            before,
            "the failed registration left workers running"
        );
    }

    #[test]
    fn overlay_references_matches_whole_lowerdir_components() {
        let mnt = "/var/lib/nydus/daemons/slug/mnt";
        assert!(overlay_references(
            "rw,lowerdir=/var/lib/nydus/daemons/slug/mnt:/other/dir,upperdir=/u,workdir=/w",
            mnt
        ));
        // Subpath of the mountpoint also counts (EROFS content used directly).
        assert!(overlay_references(
            "ro,lowerdir=/var/lib/nydus/daemons/slug/mnt/sub",
            mnt
        ));
        // Prefix-similar but distinct path must NOT match.
        assert!(!overlay_references(
            "rw,lowerdir=/var/lib/nydus/daemons/slug/mnt-other",
            mnt
        ));
        assert!(!overlay_references("rw,upperdir=/u,workdir=/w", mnt));
    }

    #[test]
    fn probe_with_timeout_reports_all_outcomes() {
        let runtime = compio::runtime::Runtime::new().unwrap();
        let dir = tempfile::tempdir().unwrap();
        // Healthy: readable directory.
        let outcome = runtime.block_on(probe_with_timeout(
            dir.path().to_path_buf(),
            Duration::from_secs(2),
            read_data_probe,
            (),
        ));
        assert!(matches!(outcome, ProbeOutcome::Ok), "got {outcome:?}");
        // Error: nonexistent path.
        let outcome = runtime.block_on(probe_with_timeout(
            dir.path().join("missing"),
            Duration::from_secs(2),
            read_data_probe,
            (),
        ));
        assert!(matches!(outcome, ProbeOutcome::Error(_)), "got {outcome:?}");
        // A probe stuck in the filesystem is abandoned once the timeout passes.
        let started = Instant::now();
        let outcome = runtime.block_on(probe_with_timeout(
            dir.path().to_path_buf(),
            Duration::from_millis(100),
            |_| {
                std::thread::sleep(Duration::from_secs(5));
                Ok(())
            },
            (),
        ));
        assert!(matches!(outcome, ProbeOutcome::TimedOut), "got {outcome:?}");
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn read_data_probe_reads_the_first_non_empty_file() {
        let dir = tempfile::tempdir().unwrap();
        // Nothing to read: a mount without non-empty files passes.
        assert_eq!(read_data_probe(dir.path()), Ok(()));
        fs::write(dir.path().join("empty"), b"").unwrap();
        fs::create_dir(dir.path().join("etc")).unwrap();
        fs::write(dir.path().join("etc/passwd"), b"root:x:0:0").unwrap();
        assert_eq!(read_data_probe(dir.path()), Ok(()));
        // A path that cannot be listed is reported with the path.
        let missing = dir.path().join("missing");
        let err = read_data_probe(&missing).unwrap_err();
        assert!(err.contains("missing"), "{err}");
    }

    #[test]
    fn probe_mount_health_with_no_instances_is_empty_and_cached() {
        let supervisor = DaemonSupervisor::new(SnapshotterConfig::default());
        assert!(supervisor.last_mount_health().is_none());
        let report = compio::runtime::Runtime::new()
            .unwrap()
            .block_on(supervisor.probe_mount_health(Duration::from_millis(100)));
        assert_eq!(report.probed, 0);
        assert_eq!(report.dead, 0);
        assert!(supervisor.last_mount_health().is_some());
    }

    #[test]
    fn overlapping_probe_pass_waits_and_returns_that_pass_report() {
        let dir = tempfile::tempdir().unwrap();
        let supervisor = DaemonSupervisor::new(SnapshotterConfig::default());
        let rt = compio::runtime::Runtime::new().unwrap();
        rt.block_on(supervisor.insert_test_instance("app", dir.path().join("mnt")));

        // Another pass holds the lock and stores its report when it ends: the
        // overlapping caller waits for it and returns that report unprobed.
        let running = MountHealthReport {
            probed: 7,
            ..MountHealthReport::default()
        };
        let report = rt.block_on(async {
            let pass = supervisor.probe_pass.try_lock().unwrap();
            let (report, ()) = futures::join!(
                supervisor.probe_mount_health(Duration::from_millis(100)),
                async {
                    *supervisor.last_mount_health.lock().unwrap() = Some(running);
                    drop(pass);
                }
            );
            report
        });
        assert_eq!(report.probed, 7);

        // With no pass running, the caller probes and finds nothing mounted.
        let report = rt.block_on(supervisor.probe_mount_health(Duration::from_millis(100)));
        assert_eq!((report.probed, report.dead), (1, 1));
    }

    #[test]
    fn in_flight_marker_clears_only_its_own_entry() {
        let map = Arc::new(StdMutex::new(HashMap::new()));
        let old = InFlightMarker::insert(&map, "app");
        drop(InFlightMarker::insert(&map, "other"));
        assert!(!map.lock().unwrap().contains_key("other"));
        // A newer probe of the same slug replaced the entry; the old marker
        // dropping late must not clear it.
        let newer = InFlightMarker::insert(&map, "app");
        drop(old);
        assert!(map.lock().unwrap().contains_key("app"));
        drop(newer);
        assert!(map.lock().unwrap().is_empty());
    }

    #[test]
    fn probe_thread_clears_its_marker_after_a_timeout() {
        let map = Arc::new(StdMutex::new(HashMap::new()));
        let marker = InFlightMarker::insert(&map, "app");
        let outcome = compio::runtime::Runtime::new()
            .unwrap()
            .block_on(probe_with_timeout(
                PathBuf::from("/"),
                Duration::from_millis(20),
                |_| {
                    std::thread::sleep(Duration::from_millis(200));
                    Ok(())
                },
                marker,
            ));
        assert!(matches!(outcome, ProbeOutcome::TimedOut), "got {outcome:?}");
        assert!(map.lock().unwrap().contains_key("app"), "still in flight");
        let deadline = Instant::now() + Duration::from_secs(5);
        while map.lock().unwrap().contains_key("app") {
            assert!(Instant::now() < deadline, "marker never cleared");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn released_or_replaced_daemon_is_not_current() {
        let dir = tempfile::tempdir().unwrap();
        let supervisor = DaemonSupervisor::new(SnapshotterConfig::default());
        let rt = compio::runtime::Runtime::new().unwrap();
        rt.block_on(supervisor.insert_test_instance("app", dir.path().join("mnt")));
        let daemon = rt.block_on(supervisor.instances.read())["app"]
            .daemon
            .clone();
        assert!(rt.block_on(supervisor.is_current_daemon("app", &daemon)));

        rt.block_on(supervisor.insert_test_instance("app", dir.path().join("mnt")));
        assert!(!rt.block_on(supervisor.is_current_daemon("app", &daemon)));

        rt.block_on(supervisor.instances.write()).remove("app");
        assert!(!rt.block_on(supervisor.is_current_daemon("app", &daemon)));
    }

    #[test]
    fn accel_backend_for_detects_stage_layout() {
        let dir = tempfile::tempdir().unwrap();
        let stage = dir.path().join("auto-accel/abc123/stage");
        let backend = dir.path().join("auto-accel/abc123/backend");
        std::fs::create_dir_all(&stage).unwrap();
        std::fs::create_dir_all(&backend).unwrap();
        let bootstrap = stage.join("bootstrap");
        std::fs::write(&bootstrap, b"x").unwrap();

        assert_eq!(
            DaemonSupervisor::accel_backend_for(&bootstrap),
            Some(backend)
        );
        // Registry-shaped bootstrap (no stage/backend layout) -> None.
        let plain = dir.path().join("meta/image.boot");
        std::fs::create_dir_all(plain.parent().unwrap()).unwrap();
        std::fs::write(&plain, b"x").unwrap();
        assert_eq!(DaemonSupervisor::accel_backend_for(&plain), None);
        // stage dir without a backend sibling -> None.
        let lonely_stage = dir.path().join("auto-accel/def456/stage");
        std::fs::create_dir_all(&lonely_stage).unwrap();
        let lonely = lonely_stage.join("bootstrap");
        std::fs::write(&lonely, b"x").unwrap();
        assert_eq!(DaemonSupervisor::accel_backend_for(&lonely), None);
    }

    /// A supervisor with retention on under `root`, and the record and stage dir of a stopped
    /// daemon of `image_ref`.
    async fn retained(
        root: &Path,
        image_ref: &str,
    ) -> (Arc<DaemonSupervisor>, DaemonInstance, PathBuf) {
        let mut config = SnapshotterConfig::default();
        config.snapshotter.root = root.to_path_buf();
        config.snapshotter.cache.retention = true;
        let supervisor = Arc::new(DaemonSupervisor::new(config));
        let dir = supervisor.daemons_root().join(slug_for(image_ref));
        fs::create_dir_all(dir.join("stage")).unwrap();
        fs::write(dir.join("stage/bootstrap"), b"view").unwrap();
        let inst = test_daemon_instance(image_ref, dir.join("mnt"));
        supervisor
            .persist_instance_record(&inst, false)
            .await
            .unwrap();
        (supervisor, inst, dir)
    }

    /// A live daemon's record is written again only if it changed, if the file does not hold
    /// it, or if the last write failed, after which the file may hold an unsynced record.
    #[compio::test]
    async fn an_unchanged_live_record_is_written_once() {
        use std::os::unix::fs::MetadataExt as _;
        let tmp = tempfile::tempdir().unwrap();
        let (supervisor, inst, _) = retained(tmp.path(), "app").await;
        let path = supervisor.record_path(&slug_for("app"));
        let persist = |live| supervisor.persist_instance_record(&inst, live);
        // Every write renames a new file into place; a link keeps the old inode number taken.
        let keep = tmp.path().join("keep");
        let written = || {
            let new = !keep.exists()
                || fs::metadata(&keep).unwrap().ino() != fs::metadata(&path).unwrap().ino();
            let _ = fs::remove_file(&keep);
            fs::hard_link(&path, &keep).unwrap();
            new
        };
        let on_disk = || supervisor.read_persisted_records().pop().unwrap();

        inst.acquire_holder("a");
        persist(true).await.unwrap();
        assert!(written());
        inst.acquire_holder("a");
        persist(true).await.unwrap();
        assert!(!written());

        inst.acquire_holder("b");
        persist(true).await.unwrap();
        assert!(written());
        assert_eq!(on_disk().holder_keys, ["a", "b"]);

        fs::remove_file(&path).unwrap();
        persist(true).await.unwrap();
        assert!(written());

        // A directory in the way fails the write.
        let bytes = fs::read(&path).unwrap();
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(persist(true).await.is_err());
        fs::remove_dir(&path).unwrap();
        fs::write(&path, bytes).unwrap();
        written();
        persist(true).await.unwrap();
        assert!(written());

        // The time of a stop counts.
        persist(false).await.unwrap();
        assert!(written());
        persist(false).await.unwrap();
        assert!(written());
        persist(true).await.unwrap();
        assert!(written());
        assert!(on_disk().live);
    }

    /// An eviction waits for a start that holds the image's start lock, and then keeps the
    /// stage the start took. Once the image is stopped again its stage is evicted, and its record
    /// stays.
    #[compio::test]
    async fn an_eviction_racing_a_start_keeps_the_started_stage() {
        let tmp = tempfile::tempdir().unwrap();
        let image_ref = "registry.local/team/app:1";
        let (supervisor, inst, dir) = retained(tmp.path(), image_ref).await;
        let stopped = supervisor.read_persisted_records().pop().unwrap();

        let start_lock = supervisor.start_lock(image_ref).await;
        let starting = start_lock.lock().await;
        let eviction = compio::runtime::spawn({
            let supervisor = supervisor.clone();
            let stopped = stopped.clone();
            async move { supervisor.evict_retained(&stopped).await }
        });
        compio::time::sleep(Duration::from_millis(50)).await;
        assert!(dir.join("stage").exists(), "the eviction did not wait");
        supervisor
            .persist_instance_record(&inst, true)
            .await
            .unwrap();
        drop(starting);
        assert!(!eviction.await.unwrap().unwrap());
        assert!(dir.join("stage/bootstrap").exists());

        // A daemon serves it: kept.
        supervisor
            .insert_test_instance(image_ref, dir.join("mnt"))
            .await;
        let live = supervisor.read_persisted_records().pop().unwrap();
        assert!(!supervisor.evict_retained(&live).await.unwrap());
        supervisor.instances.write().await.clear();

        supervisor
            .persist_instance_record(&inst, false)
            .await
            .unwrap();
        let stopped = supervisor.read_persisted_records().pop().unwrap();
        assert!(supervisor.evict_retained(&stopped).await.unwrap());
        assert!(!dir.exists());
        assert_eq!(supervisor.read_persisted_records(), vec![stopped]);
    }

    /// A daemon being started is neither inserted nor recorded live yet, so only its held start
    /// lock keeps cache GC off the files it is opening.
    #[compio::test]
    async fn cache_gc_spares_an_image_being_started() {
        let tmp = tempfile::tempdir().unwrap();
        let mut config = SnapshotterConfig::default();
        config.snapshotter.root = tmp.path().to_path_buf();
        let supervisor = DaemonSupervisor::new(config);
        let image_ref = "registry.local/team/starting:1";
        let slug = slug_for(image_ref);

        let start_lock = supervisor.start_lock(image_ref).await;
        let starting = start_lock.lock().await;
        assert!(
            supervisor
                .protected_cache_slugs()
                .await
                .unwrap()
                .contains(&slug)
        );
        drop(starting);
        assert!(
            !supervisor
                .protected_cache_slugs()
                .await
                .unwrap()
                .contains(&slug)
        );
    }

    /// A stage dir is detached only while no Prepare holds it: a hold taken after the sweep read
    /// the live set still keeps it.
    #[test]
    fn an_accel_work_dir_is_detached_only_while_unheld() {
        let tmp = tempfile::tempdir().unwrap();
        let mut config = SnapshotterConfig::default();
        config.snapshotter.root = tmp.path().to_path_buf();
        let supervisor = DaemonSupervisor::new(config);
        let slug = "0123456789abcdef";
        let dir = tmp.path().join("auto-accel").join(slug);
        let trash = tmp.path().join("auto-accel/.detached-x");
        fs::create_dir_all(dir.join("stage")).unwrap();

        let hold = supervisor.hold_accel_work_dir(slug);
        assert!(
            !supervisor
                .detach_accel_work_dir(slug, &dir, &trash)
                .unwrap()
        );
        assert!(dir.exists());
        drop(hold);
        assert!(
            supervisor
                .detach_accel_work_dir(slug, &dir, &trash)
                .unwrap()
        );
        assert!(!dir.exists() && trash.join("stage").exists());
    }

    /// A Prepare's own hold does not make its work dir used by others; a second Prepare's hold,
    /// a live record serving it, or a record that cannot be decoded does.
    #[compio::test]
    async fn an_accel_work_dir_is_used_by_others_beyond_the_own_hold() {
        let tmp = tempfile::tempdir().unwrap();
        let mut config = SnapshotterConfig::default();
        config.snapshotter.root = tmp.path().to_path_buf();
        let supervisor = DaemonSupervisor::new(config);
        let slug = "0123456789abcdef";
        let own = supervisor.hold_accel_work_dir(slug);
        assert!(!supervisor.accel_work_dir_used_by_others(&own).await);

        let other = supervisor.hold_accel_work_dir(slug);
        assert!(supervisor.accel_work_dir_used_by_others(&own).await);
        drop(other);
        assert!(!supervisor.accel_work_dir_used_by_others(&own).await);

        fs::create_dir_all(supervisor.record_dir()).unwrap();
        let record = sample_record(
            tmp.path()
                .join(format!("auto-accel/{slug}/stage/bootstrap")),
        );
        fs::write(
            supervisor.record_path(&record.slug),
            serde_json::to_vec(&record).unwrap(),
        )
        .unwrap();
        assert!(supervisor.accel_work_dir_used_by_others(&own).await);
        fs::write(supervisor.record_path(&record.slug), b"{ not a record").unwrap();
        assert!(supervisor.accel_work_dir_used_by_others(&own).await);
        fs::remove_file(supervisor.record_path(&record.slug)).unwrap();
        assert!(!supervisor.accel_work_dir_used_by_others(&own).await);
    }

    /// A live mount known only by its record keeps its cache protected: a record that cannot be
    /// read or decoded might be that mount, so the protection set is an error rather than one
    /// without it.
    #[compio::test]
    async fn cache_gc_protection_fails_while_a_record_is_unreadable() {
        let tmp = tempfile::tempdir().unwrap();
        let mut config = SnapshotterConfig::default();
        config.snapshotter.root = tmp.path().to_path_buf();
        let supervisor = DaemonSupervisor::new(config);
        fs::create_dir_all(supervisor.record_dir()).unwrap();
        let record = sample_record(PathBuf::from("/tmp/bootstrap"));
        fs::write(
            supervisor.record_path(&record.slug),
            serde_json::to_vec(&record).unwrap(),
        )
        .unwrap();
        assert!(
            supervisor
                .protected_cache_slugs()
                .await
                .unwrap()
                .contains(&record.slug)
        );

        let bad = supervisor.record_path("other-app");
        fs::write(&bad, b"{ not a record").unwrap();
        assert!(supervisor.protected_cache_slugs().await.is_err());
        assert_eq!(supervisor.bad_record_counts(), (0, 1));

        fs::remove_file(&bad).unwrap();
        // A record that is no readable file (EISDIR here) is unreadable, not undecodable.
        fs::create_dir(&bad).unwrap();
        assert!(supervisor.protected_cache_slugs().await.is_err());
        assert_eq!(supervisor.bad_record_counts(), (1, 0));

        fs::remove_dir(&bad).unwrap();
        assert!(supervisor.protected_cache_slugs().await.is_ok());
        assert_eq!(supervisor.bad_record_counts(), (0, 0));
    }

    /// An explicit spawn waits for the image's start lock, so it cannot stage or mount while an
    /// eviction removes the dir.
    #[compio::test]
    async fn a_spawn_waits_for_the_start_lock() {
        let tmp = tempfile::tempdir().unwrap();
        let image_ref = "registry.local/team/app:1";
        let (supervisor, _, dir) = retained(tmp.path(), image_ref).await;
        supervisor
            .insert_test_instance(image_ref, dir.join("mnt"))
            .await;
        // Another bootstrap than the instance's: the spawn fails as soon as it gets in.
        let other = tmp.path().join("other-bootstrap");
        fs::write(&other, b"other").unwrap();

        let start_lock = supervisor.start_lock(image_ref).await;
        let evicting = start_lock.lock().await;
        let done = Arc::new(AtomicBool::new(false));
        let spawn = compio::runtime::spawn({
            let (supervisor, done) = (supervisor.clone(), done.clone());
            async move {
                let result = supervisor.spawn_instance(image_ref, &other).await;
                done.store(true, Ordering::SeqCst);
                result
            }
        });
        compio::time::sleep(Duration::from_millis(50)).await;
        assert!(!done.load(Ordering::SeqCst), "the spawn did not wait");
        drop(evicting);
        assert!(spawn.await.unwrap().is_err());
    }

    /// A record changed since the policy read it (stopped again later) keeps its stage.
    #[compio::test]
    async fn an_eviction_skips_a_changed_record() {
        let tmp = tempfile::tempdir().unwrap();
        let (supervisor, _, dir) = retained(tmp.path(), "registry.local/team/app:1").await;
        let mut seen = supervisor.read_persisted_records().pop().unwrap();
        seen.updated_at -= 10;
        assert!(!supervisor.evict_retained(&seen).await.unwrap());
        // A record that names another image's dir is never acted on.
        let mut forged = supervisor.read_persisted_records().pop().unwrap();
        forged.slug = "..".to_string();
        assert!(!supervisor.evict_retained(&forged).await.unwrap());
        assert!(dir.join("stage/bootstrap").exists());
    }

    /// A daemon serving the image keeps its stage even while the record still reads stopped,
    /// as after a start whose record write failed.
    #[compio::test]
    async fn an_eviction_skips_an_image_a_daemon_serves() {
        let tmp = tempfile::tempdir().unwrap();
        let image_ref = "registry.local/team/app:1";
        let (supervisor, _, dir) = retained(tmp.path(), image_ref).await;
        let stopped = supervisor.read_persisted_records().pop().unwrap();
        supervisor
            .insert_test_instance(image_ref, dir.join("mnt"))
            .await;
        assert!(!supervisor.evict_retained(&stopped).await.unwrap());
        assert!(dir.join("stage/bootstrap").exists());
    }

    /// Stopped records outlive their stage until they are idle too long or too many.
    #[compio::test]
    async fn stopped_records_are_pruned_by_age_and_count() {
        let tmp = tempfile::tempdir().unwrap();
        let (supervisor, _, dir) = retained(tmp.path(), "registry.local/team/app:1").await;
        let now = unix_now();
        let old = now + RECORD_MAX_IDLE.as_secs() as i64 + 1;
        let stopped = || supervisor.read_persisted_records();
        assert_eq!(
            supervisor.prune_stopped_records(stopped(), old).await,
            0,
            "its stage is still there"
        );
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(supervisor.prune_stopped_records(stopped(), now).await, 0);
        assert_eq!(supervisor.prune_stopped_records(stopped(), old).await, 1);
        assert!(supervisor.read_persisted_records().is_empty());

        let records = supervisor.record_dir();
        for i in 0..=RECORD_MAX_STOPPED {
            let image_ref = format!("registry.local/team/app{i}:1");
            let mut record = sample_record(PathBuf::from("/b"));
            record.slug = slug_for(&image_ref);
            record.image_ref = image_ref;
            record.live = false;
            record.updated_at = now - i as i64;
            fs::write(
                records.join(format!("{}.json", record.slug)),
                serde_json::to_vec(&record).unwrap(),
            )
            .unwrap();
        }
        assert_eq!(supervisor.prune_stopped_records(stopped(), now).await, 1);
        let oldest = slug_for(&format!("registry.local/team/app{RECORD_MAX_STOPPED}:1"));
        assert!(!records.join(format!("{oldest}.json")).exists());
    }

    #[test]
    fn reconcile_refcounts_shrinks_only_and_floors_at_holders() {
        let supervisor = DaemonSupervisor::new(SnapshotterConfig::default());
        let runtime = compio::runtime::Runtime::new().unwrap();
        let inst = test_instance();
        inst.acquire_holder("k1");
        inst.refcount.store(240, Ordering::SeqCst);
        runtime.block_on(async {
            supervisor
                .instances
                .write()
                .await
                .insert("img".to_string(), Arc::new(inst));
        });

        let listed = HashSet::from(["k1".to_string()]);
        let reconcile = |observed: &HashMap<String, HashSet<String>>| {
            runtime.block_on(supervisor.reconcile_refcounts(observed, &listed, Instant::now()))
        };

        // Observed {k1, k2} -> clamp 240 -> 2.
        let observed = HashMap::from([(
            "img".to_string(),
            HashSet::from(["k1".to_string(), "k2".to_string()]),
        )]);
        let report = reconcile(&observed);
        assert_eq!(report.checked, 1);
        assert_eq!(report.clamped, 1);
        assert_eq!(report.corrections[0].before, 240);
        assert_eq!(report.corrections[0].after, 2);

        // Observed empty -> floors at tracked holders (1), never below.
        let report = reconcile(&HashMap::new());
        assert_eq!(report.clamped, 1);
        assert_eq!(report.corrections[0].after, 1);

        // Never grows: refcount 1 with observed 5 stays 1.
        let observed = HashMap::from([(
            "img".to_string(),
            (1..=5).map(|i| format!("k{i}")).collect::<HashSet<_>>(),
        )]);
        let report = reconcile(&observed);
        assert_eq!(report.clamped, 0);
    }

    /// A daemon shell whose `umount()` blocks like a busy EROFS unmount retry, until the test
    /// opens `gate` (or 10 s pass). `opened` records which of the two ended it.
    struct SlowUmountDaemon {
        inner: BlockdevDaemon,
        gate: StdMutex<std::sync::mpsc::Receiver<()>>,
        opened: Arc<AtomicBool>,
    }

    impl DaemonStateMachineSubscriber for SlowUmountDaemon {
        fn on_event(&self, event: DaemonStateMachineInput) -> nydus_service::Result<()> {
            self.inner.on_event(event)
        }
    }

    impl NydusDaemon for SlowUmountDaemon {
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
        fn id(&self) -> Option<String> {
            self.inner.id()
        }
        fn version(&self) -> BuildTimeInfo {
            self.inner.version()
        }
        fn get_state(&self) -> DaemonState {
            self.inner.get_state()
        }
        fn set_state(&self, state: DaemonState) {
            self.inner.set_state(state)
        }
        fn start(&self) -> nydus_service::Result<()> {
            self.inner.start()
        }
        fn umount(&self) -> nydus_service::Result<()> {
            let gate = self.gate.lock().unwrap();
            let opened = gate.recv_timeout(Duration::from_secs(10)).is_ok();
            self.opened.store(opened, Ordering::SeqCst);
            Ok(())
        }
        fn wait(&self) -> nydus_service::Result<()> {
            Ok(())
        }
        fn supervisor(&self) -> Option<String> {
            None
        }
        fn save(&self) -> nydus_service::Result<()> {
            Ok(())
        }
        fn restore(&self) -> nydus_service::Result<()> {
            Ok(())
        }
    }

    /// Unmounting a busy mount retries for seconds. It must run off the
    /// reactor and without the instances lock, or every other image's
    /// Prepare/Mounts/Remove stalls behind it.
    #[test]
    fn release_teardown_does_not_block_other_images() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = SnapshotterConfig::default();
        config.snapshotter.root = dir.path().to_path_buf();
        let supervisor = DaemonSupervisor::new(config);
        let runtime = compio::runtime::Runtime::new().unwrap();
        let slow_mnt = dir.path().join("daemons/slow/mnt");
        let (open_gate, gate) = std::sync::mpsc::channel();
        let opened = Arc::new(AtomicBool::new(false));
        let slow = test_instance_with_daemon(
            "slow",
            slow_mnt.clone(),
            Arc::new(SlowUmountDaemon {
                inner: test_blockdev_daemon(slow_mnt),
                gate: StdMutex::new(gate),
                opened: opened.clone(),
            }),
        );
        slow.acquire_holder("k1");
        let other = test_daemon_instance("other", dir.path().join("daemons/other/mnt"));
        runtime.block_on(async {
            let mut instances = supervisor.instances.write().await;
            instances.insert("slow".to_string(), Arc::new(slow));
            instances.insert("other".to_string(), Arc::new(other));
        });

        // The teardown's unmount stays blocked until the other image has been acquired. An
        // acquire queued behind the teardown can only finish after the unmount gives up.
        runtime.block_on(async {
            let (released, ()) = futures::join!(supervisor.release("slow", "k1"), async {
                compio::time::sleep(Duration::from_millis(50)).await;
                supervisor
                    .acquire_live_instance("other", None, "k2")
                    .await
                    .expect("other daemon stays live");
                // Fails only once the unmount gave up waiting, which the assert reports.
                let _ = open_gate.send(());
            });
            released.unwrap();
        });

        assert!(
            opened.load(Ordering::SeqCst),
            "acquiring another image waited behind a teardown"
        );
        let live = runtime.block_on(supervisor.active_slugs());
        assert!(!live.contains(&slug_for("slow")));
    }

    /// A holder is dropped only when a listing begun after its latest acquisition
    /// lacks its snapshot.
    #[test]
    fn reconcile_refcounts_prunes_holders_gone_from_the_store() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = SnapshotterConfig::default();
        config.snapshotter.root = dir.path().to_path_buf();
        let supervisor = DaemonSupervisor::new(config);
        let runtime = compio::runtime::Runtime::new().unwrap();
        let inst = Arc::new(test_daemon_instance(
            "img",
            dir.path().join("daemons/img/mnt"),
        ));
        let keys = |keys: &[&str]| keys.iter().map(|k| k.to_string()).collect::<HashSet<_>>();
        let mut record = sample_record(PathBuf::from("/tmp/bootstrap"));
        record.holder_keys = vec!["restored-gone".to_string(), "restored-live".to_string()];
        let (refcount, holders) = restored_holder_state(&record);
        inst.refcount.store(refcount, Ordering::SeqCst);
        *inst.holders.lock().unwrap() = holders;
        for key in ["gone", "unstamped", "again"] {
            inst.acquire_holder(key);
        }
        runtime.block_on(async {
            supervisor
                .instances
                .write()
                .await
                .insert("img".to_string(), inst.clone());
        });
        // Strictly after every acquisition above, whatever the clock's resolution.
        let acquired = Instant::now();
        while Instant::now() == acquired {}

        let listed_at = Instant::now();
        // Prepared after the listing: one for the first time, one under a key held before.
        inst.acquire_holder("new");
        inst.acquire_holder("again");
        let observed = HashMap::from([("img".to_string(), keys(&["restored-live"]))]);
        let listed = keys(&["restored-live", "unstamped"]);
        runtime.block_on(supervisor.reconcile_refcounts(&observed, &listed, listed_at));
        let held: HashSet<String> = inst.holders.lock().unwrap().keys().cloned().collect();
        assert_eq!(held, keys(&["restored-live", "unstamped", "new", "again"]));
        assert_eq!(inst.refcount.load(Ordering::SeqCst), 4);
    }

    #[test]
    fn reconcile_refcounts_stops_daemons_nothing_holds() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = SnapshotterConfig::default();
        config.snapshotter.root = dir.path().to_path_buf();
        let supervisor = DaemonSupervisor::new(config);
        let runtime = compio::runtime::Runtime::new().unwrap();
        let held = test_daemon_instance("held", dir.path().join("daemons/held/mnt"));
        held.acquire_holder("k1");
        let idle = test_daemon_instance("idle", dir.path().join("daemons/idle/mnt"));
        runtime.block_on(async {
            let mut instances = supervisor.instances.write().await;
            instances.insert("held".to_string(), Arc::new(held));
            instances.insert("idle".to_string(), Arc::new(idle));
        });

        let listed = HashSet::from(["k1".to_string()]);
        runtime.block_on(supervisor.reconcile_refcounts(&HashMap::new(), &listed, Instant::now()));

        let live = runtime.block_on(supervisor.active_slugs());
        assert!(
            live.contains(&slug_for("held")),
            "a held daemon must survive"
        );
        assert!(
            !live.contains(&slug_for("idle")),
            "an unheld daemon must be stopped"
        );
        let record = supervisor
            .read_persisted_records()
            .into_iter()
            .find(|r| r.image_ref == "idle")
            .expect("stopped daemon record persisted");
        assert!(!record.live);
    }

    #[test]
    fn persisted_holder_keys_restore_exact_holders() {
        let inst = test_instance();
        inst.acquire_holder("k1");
        inst.acquire_holder("k2");
        let supervisor = DaemonSupervisor::new(SnapshotterConfig::default());
        let json = serde_json::to_vec(&supervisor.record_for_instance(&inst, true)).unwrap();
        let record: DaemonStatusRecord = serde_json::from_slice(&json).unwrap();

        let (refcount, holders) = restored_holder_state(&record);
        assert_eq!(refcount, 2);
        let mut keys: Vec<&str> = holders.keys().map(String::as_str).collect();
        keys.sort();
        assert_eq!(keys, ["k1", "k2"]);

        // Re-acquiring a restored key (containerd re-issuing Mounts) must not
        // count it twice.
        let restored = test_instance();
        restored.refcount.store(refcount, Ordering::SeqCst);
        *restored.holders.lock().unwrap() = holders;
        restored.acquire_holder("k1");
        assert_eq!(restored.refcount.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn restored_holder_state_keeps_a_zero_refcount() {
        let mut record = sample_record(PathBuf::from("/tmp/bootstrap"));
        record.refcount = 0;
        assert_eq!(restored_holder_state(&record), (0, HashMap::new()));
    }

    #[test]
    fn records_without_holder_keys_still_load() {
        let mut value =
            serde_json::to_value(sample_record(PathBuf::from("/tmp/bootstrap"))).unwrap();
        value.as_object_mut().unwrap().remove("holder_keys");
        let record: DaemonStatusRecord = serde_json::from_value(value).unwrap();
        assert!(record.holder_keys.is_empty());
        assert_eq!(restored_holder_state(&record), (1, HashMap::new()));
    }

    /// A parked fd without a live record is reclaimed only when every record was read: a
    /// record that cannot be read or decoded may be its live mount.
    #[test]
    fn parked_fds_without_a_record_are_kept_while_a_record_is_unreadable() {
        let record = sample_record(PathBuf::from("/tmp/bootstrap"));
        let live = HashMap::from([(record.slug.as_str(), &record)]);
        let parked = [record.slug.as_str(), "lost"];
        assert_eq!(reclaimable_parked(parked, &live, true), ["lost"]);
        assert!(reclaimable_parked(parked, &live, false).is_empty());
    }

    #[test]
    fn restore_from_store_returns_zero_without_preserved_fds() {
        // No systemd socket-activation env => nothing to take over. Guard on the
        // env being genuinely absent so we never clobber a real activation
        // environment and stay race-free under nextest's process-per-test model.
        if std::env::var_os("LISTEN_FDS").is_some() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let mut config = SnapshotterConfig::default();
        config.snapshotter.root = tmp.path().to_path_buf();
        let supervisor = DaemonSupervisor::new(config);
        let restored = compio::runtime::Runtime::new()
            .unwrap()
            .block_on(supervisor.restore_from_store());
        assert_eq!(restored, 0);
    }

    /// The events-answered token lists the slugs `preserve_for_failover` stopped; the successor
    /// takes it out of what was parked, once, and sweeps every group it does not list.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_events_answered_token_spares_only_the_groups_it_lists() {
        use std::os::fd::OwnedFd;
        const NONCE: u64 = 0x0123_4567_89ab_cdef;
        let parked = || OwnedFd::from(tempfile::tempfile().unwrap());
        let token = |slugs: &[&str]| {
            let slugs: Vec<String> = slugs.iter().map(|s| s.to_string()).collect();
            events_answered_token(NONCE, &slugs).unwrap()
        };
        let stored: HashMap<String, Vec<OwnedFd>> = HashMap::from([
            ("stopped".to_string(), vec![parked()]),
            ("running".to_string(), vec![parked(), parked()]),
        ]);

        let answered =
            read_events_answered(vec![token(&["stopped", "gone"])], Some(NONCE)).unwrap();
        assert_eq!(
            answered,
            HashSet::from(["stopped".to_string(), "gone".to_string()])
        );
        let swept: Vec<String> = groups_to_sweep(&stored, Some(&answered))
            .into_iter()
            .map(|(slug, _)| slug)
            .collect();
        assert_eq!(swept, ["running", "running"]);
        assert_eq!(groups_to_sweep(&stored, None).len(), 3);
        // An empty list vouches for nothing.
        assert_eq!(
            read_events_answered(vec![token(&[])], Some(NONCE)),
            Some(HashSet::new())
        );
        // Two tokens were never parked by one process: trust neither.
        assert_eq!(
            read_events_answered(vec![token(&["a"]), token(&["a"])], Some(NONCE)),
            None
        );
        // A token of a process before the predecessor (one that never evicted it, then died),
        // or with no predecessor record to check it against, vouches for nothing.
        assert_eq!(
            read_events_answered(vec![token(&["a"])], Some(NONCE + 1)),
            None
        );
        assert_eq!(read_events_answered(vec![token(&["a"])], None), None);
    }

    /// Without an fd store to evict it from, a token is consumed but trusted for nothing, so
    /// every parked group is swept.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_token_that_cannot_be_evicted_vouches_for_nothing() {
        if std::env::var_os("NOTIFY_SOCKET").is_some() {
            return;
        }
        const NONCE: u64 = 7;
        let token = events_answered_token(NONCE, &["stopped".to_string()]).unwrap();
        let mut stored = HashMap::from([(EVENTS_ANSWERED_FDNAME.to_string(), vec![token])]);
        assert_eq!(take_events_answered(&mut stored, Some(NONCE)), None);
        assert!(stored.is_empty());
    }

    /// The startup sweep reports every group it could not finish, a kernel error included, and
    /// skips a parked descriptor that is no fanotify group.
    #[cfg(target_os = "linux")]
    #[compio::test]
    async fn a_failed_sweep_is_reported_and_a_non_group_skipped() {
        use std::os::fd::{FromRawFd, OwnedFd};
        // No process holds this fd number, so the group check fails with `ENOENT`.
        let gone = std::os::fd::RawFd::MAX - 1;
        let not_a_group = OwnedFd::from(tempfile::tempfile().unwrap());
        // A notification group takes no `FAN_DENY_ERRNO` response: the kernel's own `EINVAL`
        // fails the sweep like any other error, whereas a descriptor that is no group is skipped.
        // SAFETY: `fanotify_init` only takes integer flags; the result is checked.
        let raw = unsafe {
            libc::fanotify_init(
                libc::FAN_CLASS_NOTIF | libc::FAN_REPORT_FID | libc::FAN_CLOEXEC,
                libc::O_RDONLY as u32,
            )
        };
        assert!(raw >= 0, "fanotify_init: {}", io::Error::last_os_error());
        // SAFETY: `raw` is the new group descriptor, owned by nothing else.
        let notification_group = unsafe { OwnedFd::from_raw_fd(raw) };
        let mut failed = deny_stranded_events(
            vec![
                ("gone".to_string(), gone),
                ("file".to_string(), not_a_group.as_raw_fd()),
                ("einval".to_string(), notification_group.as_raw_fd()),
            ],
            16,
        )
        .await;
        failed.sort();
        assert_eq!(
            failed,
            ["einval", "gone"],
            "a descriptor that is not a group is skipped, a kernel error fails the sweep"
        );
    }

    /// The token lists every armed daemon `preserve_for_failover` stopped and sealed, but never
    /// one whose startup sweep failed (even once a daemon adopted its group and stopped cleanly)
    /// nor an unarmed one, whose group is not parked.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_token_leaves_out_unswept_and_unarmed_groups() {
        let stopped = [
            ("clean".to_string(), true, true),
            ("unswept".to_string(), true, true),
            ("unarmed".to_string(), false, true),
            ("unsealed".to_string(), true, false),
        ];
        let unswept = HashSet::from(["unswept".to_string()]);
        assert_eq!(events_answered_slugs(&stopped, &unswept), ["clean"]);
    }

    /// The sweep covers the predecessor's recorded soft limit, or the largest limit a release
    /// raises itself to when it recorded none, and at least this process's, up to the cap.
    #[test]
    fn the_sweep_bound_covers_the_dead_readers_limit() {
        use nydus_utils::fd_limit::RLIMIT_NOFILE_MAX;
        assert_eq!(sweep_fd_bound(None, 1024), RLIMIT_NOFILE_MAX as i32);
        assert_eq!(sweep_fd_bound(Some(65_536), 1024), 65_536);
        assert_eq!(sweep_fd_bound(Some(1024), 524_288), 524_288);
        assert_eq!(sweep_fd_bound(Some(1_000_000_000), 1024), 1 << 20);
        assert_eq!(sweep_fd_bound(None, 1_000_000_000), 1 << 20);
    }

    /// Each start records its own soft limit for the successor and returns its predecessor's.
    #[test]
    fn the_nofile_record_hands_the_limit_to_the_successor() {
        let tmp = tempfile::tempdir().unwrap();
        let mut config = SnapshotterConfig::default();
        // On a node's first start the root does not exist yet.
        config.snapshotter.root = tmp.path().join("root");
        let predecessor = DaemonSupervisor::new(config.clone());
        assert_eq!(predecessor.swap_nofile_record(), None);
        let successor = DaemonSupervisor::new(config);
        assert_ne!(predecessor.nonce, successor.nonce);
        assert_eq!(
            successor.swap_nofile_record(),
            Some(PredecessorRecord {
                nofile: current_nofile().unwrap(),
                nonce: predecessor.nonce,
            })
        );
        for garbage in ["garbage", "1024", "1024 xyz"] {
            fs::write(successor.nofile_record(), garbage).unwrap();
            assert_eq!(successor.swap_nofile_record(), None, "{garbage}");
        }
    }

    /// `preserve_for_failover` waits for a start already holding its image's start lock, and no
    /// start, spawn or recovery begins after it.
    #[compio::test]
    async fn no_daemon_starts_once_failover_preservation_began() {
        let tmp = tempfile::tempdir().unwrap();
        let image_ref = "registry.local/team/app:1";
        let (supervisor, _, dir) = retained(tmp.path(), image_ref).await;
        let bootstrap = dir.join("stage/bootstrap");

        let start_lock = supervisor.start_lock(image_ref).await;
        let starting = start_lock.lock().await;
        let done = Arc::new(AtomicBool::new(false));
        let preserving = compio::runtime::spawn({
            let (supervisor, done) = (supervisor.clone(), done.clone());
            async move {
                supervisor.preserve_for_failover().await;
                done.store(true, Ordering::SeqCst);
            }
        });
        compio::time::sleep(Duration::from_millis(50)).await;
        assert!(supervisor.shutting_down.load(Ordering::SeqCst));
        assert!(
            !done.load(Ordering::SeqCst),
            "preservation did not wait for the start"
        );
        drop(starting);
        preserving.await.unwrap();

        // An unhealthy daemon of the same bootstrap, which every path would replace.
        let mut unhealthy = test_daemon_instance(image_ref, dir.join("mnt"));
        unhealthy.bootstrap = bootstrap.clone();
        unhealthy.daemon.stop();
        let unhealthy = Arc::new(unhealthy);
        supervisor
            .instances
            .write()
            .await
            .insert(image_ref.to_string(), unhealthy.clone());
        let kept =
            || async { Arc::ptr_eq(&supervisor.instances.read().await[image_ref], &unhealthy) };

        let refused = supervisor
            .spawn_instance(image_ref, &bootstrap)
            .await
            .unwrap_err();
        assert!(
            format!("{refused:#}").contains("shutting down"),
            "{refused:#}"
        );
        assert!(kept().await, "the spawn tore the old daemon down");
        let Err(refused) = supervisor
            .ensure_instance(image_ref, &bootstrap, "k1", None)
            .await
        else {
            panic!("a daemon started after failover preservation began");
        };
        assert!(
            format!("{refused:#}").contains("shutting down"),
            "{refused:#}"
        );
        assert!(kept().await, "the ensure tore the old daemon down");
        let report = supervisor.recover().await.unwrap();
        assert_eq!(
            (report.checked, report.restarted, report.failed),
            (1, 0, 0),
            "an unhealthy daemon is left for the successor"
        );
        assert!(kept().await, "the recovery tore the old daemon down");
    }

    /// `shutdown_all` waits for a start already holding its image's start lock, and no start
    /// begins after it: the process exits right after, and a daemon started meanwhile would leave
    /// a mount without its group.
    #[compio::test]
    async fn no_daemon_starts_once_shutdown_began() {
        let tmp = tempfile::tempdir().unwrap();
        let image_ref = "registry.local/team/app:1";
        let (supervisor, _, dir) = retained(tmp.path(), image_ref).await;
        let bootstrap = dir.join("stage/bootstrap");

        let start_lock = supervisor.start_lock(image_ref).await;
        let starting = start_lock.lock().await;
        let done = Arc::new(AtomicBool::new(false));
        let shutting_down = compio::runtime::spawn({
            let (supervisor, done) = (supervisor.clone(), done.clone());
            async move {
                supervisor.shutdown_all().await;
                done.store(true, Ordering::SeqCst);
            }
        });
        compio::time::sleep(Duration::from_millis(50)).await;
        assert!(supervisor.shutting_down.load(Ordering::SeqCst));
        assert!(
            !done.load(Ordering::SeqCst),
            "the shutdown did not wait for the start"
        );
        drop(starting);
        shutting_down.await.unwrap();

        let refused = supervisor
            .spawn_instance(image_ref, &bootstrap)
            .await
            .unwrap_err();
        assert!(
            format!("{refused:#}").contains("shutting down"),
            "{refused:#}"
        );
        let Err(refused) = supervisor
            .ensure_instance(image_ref, &bootstrap, "k1", None)
            .await
        else {
            panic!("a daemon started after the shutdown began");
        };
        assert!(
            format!("{refused:#}").contains("shutting down"),
            "{refused:#}"
        );
        assert!(supervisor.instances.read().await.is_empty());
    }

    /// Once `preserve_for_failover` began, an upgrade leaves every daemon running as it is.
    #[compio::test]
    async fn an_upgrade_after_failover_preservation_began_stops_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let image_ref = "registry.local/team/app:1";
        let (supervisor, _, dir) = retained(tmp.path(), image_ref).await;
        supervisor
            .insert_test_instance(image_ref, dir.join("mnt"))
            .await;
        // As `preserve_for_failover` sets it, without its stopping the unarmed daemon itself.
        supervisor.shutting_down.store(true, Ordering::SeqCst);

        let report = supervisor
            .upgrade_instances(DaemonUpgradeOptions::default())
            .await
            .unwrap();
        assert_eq!((report.upgraded, report.failed), (0, 0));
        let instances = supervisor.instances.read().await;
        assert_eq!(
            instances[image_ref].daemon.get_state(),
            DaemonState::RUNNING,
            "the upgrade stopped a daemon it could not replace"
        );
    }

    /// Once `preserve_for_failover` began, a heal (from a recovery, an ensure or an auth update)
    /// is refused before it stops the old daemon's workers.
    #[cfg(target_os = "linux")]
    #[compio::test]
    async fn a_heal_after_failover_preservation_began_stops_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let image_ref = "registry.local/team/app:1";
        let (supervisor, _, dir) = retained(tmp.path(), image_ref).await;
        supervisor.preserve_for_failover().await;

        let old = Arc::new(test_daemon_instance(image_ref, dir.join("mnt")));
        let Err(refused) = supervisor.heal_fanotify_in_place(&old).await else {
            panic!("a heal ran after failover preservation began");
        };
        assert!(
            format!("{refused:#}").contains("shutting down"),
            "{refused:#}"
        );
        assert_eq!(old.daemon.get_state(), DaemonState::RUNNING);
    }

    #[test]
    fn restore_instance_runs_under_any_configured_driver() {
        // Default driver chain is [Fanotify, Blockdev, Fusedev] -> active=Fanotify.
        // Fusedev takeover must NOT be gated on the configured driver (a
        // fanotify node still mounts some images via fusedev); the first
        // error must be a *real* validation failure, not a driver guard.
        let supervisor = DaemonSupervisor::new(SnapshotterConfig::default());
        assert_ne!(supervisor.active_fs_driver(), FsDriverType::Fusedev);
        let record = sample_record(PathBuf::from("/nonexistent/bootstrap.boot"));
        let err = compio::runtime::Runtime::new()
            .unwrap()
            .block_on(supervisor.restore_instance(&record, -1))
            .unwrap_err();
        assert!(
            err.to_string().contains("is gone"),
            "expected missing-bootstrap validation error, got: {err}"
        );
    }

    #[test]
    fn restore_instance_bails_on_missing_bootstrap() {
        let mut config = SnapshotterConfig::default();
        config.snapshotter.fs_drivers.swap(0, 2); // promote Fusedev to active
        let supervisor = DaemonSupervisor::new(config);
        assert_eq!(supervisor.active_fs_driver(), FsDriverType::Fusedev);
        let record = sample_record(PathBuf::from("/nonexistent/bootstrap.boot"));
        let err = compio::runtime::Runtime::new()
            .unwrap()
            .block_on(supervisor.restore_instance(&record, -1))
            .unwrap_err();
        assert!(
            err.to_string().contains("bootstrap") && err.to_string().contains("gone"),
            "expected missing-bootstrap guard, got: {err}"
        );
    }
}
