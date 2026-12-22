// Copyright (C) 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: (Apache-2.0 AND BSD-3-Clause)

//! Handler to serve on-demand blob data through fanotify pre-content hooks.
//!
//! [`FanotifyHandler`] works by:
//! 1. Creating a fanotify group with `FAN_CLASS_PRE_CONTENT`.
//! 2. Placing marks (`FAN_PRE_ACCESS` **only** — never `FAN_OPEN_PERM`, which would
//!    block every open including the daemon's own) on each sparse data blob that is
//!    not already fully cached. The mark goes on the blob's `.blob.data` cache file,
//!    which is the same inode as its `blob_<i>` EROFS device file. A blob is unmarked
//!    again once its cache fills, so warm reads bypass the daemon and regain kernel
//!    readahead — see [`FanotifyHandler::disarm_if_complete`].
//! 3. Issuing a file-backed EROFS mount with the **bootstrap as the mount source**
//!    and the data blobs as `device=` options, one `fsconfig(2)` call each:
//!    `source=<bootstrap>`, `ro`, `device=blob_0`, `device=blob_1`, ..., then `fsmount(2)`
//!    with `MOUNT_ATTR_RDONLY|NODEV|NOSUID` and `move_mount(2)` onto the mountpoint.
//! 4. Polling the fanotify fd; when a `FAN_PRE_ACCESS` event arrives, the handler
//!    fetches the missing chunk data from the [`BlobCacheMgr`], writes it into the
//!    sparse blob via `pwrite(2)`, and responds `FAN_ALLOW`.
//!
//! The kernel floor for this path is **Linux 6.14** (`CONFIG_FANOTIFY_ACCESS_PERMISSIONS=y`).

use std::collections::HashMap;
use std::fs::File;
use std::io::{ErrorKind, Result, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Barrier, LazyLock, Mutex, RwLock};
use std::time::{Duration, Instant};

use mio::unix::SourceFd;
use mio::{Events, Interest, Poll, Token, Waker};
use nydus_rafs::metadata::RafsSuper;
use nydus_rafs::metadata::kernel_layout::chunk_digest_tables;
use nydus_rafs::metadata::layout::v6::{EROFS_SUPER_OFFSET, RafsV6Device, RafsV6SuperBlock};
use nydus_storage::device::{BlobChunkInfo, FillOutcome};
use nydus_utils::fanotify::{fd_identity, for_each_parsable_event, open_without_events};
use nydus_utils::metrics::DurationHistogram;

use crate::blob_cache::{BlobCacheMgr, DataBlob};
use crate::fanotify_sys::{
    FAN_CLASS_PRE_CONTENT, FAN_EVENT_INFO_TYPE_RANGE, FAN_NOFD, FAN_PRE_ACCESS, FAN_Q_OVERFLOW,
    FSCONFIG_CMD_CREATE, FSCONFIG_SET_FLAG, FSCONFIG_SET_STRING, FSCONFIG_VALUE_MAX,
    FSMOUNT_CLOEXEC, FSOPEN_CLOEXEC, MOVE_MOUNT_F_EMPTY_PATH, fan_deny_errno,
    fanotify_event_info_header, fanotify_event_info_range,
};

const TOKEN_EVENT_WAKER: usize = 1;
const TOKEN_EVENT_FANOTIFY: usize = 2;

/// Default capacity of the event buffer (must be ≥ `fanotify(7)` minimum of 4096).
const EVENT_BUF_SIZE: usize = 256 * 1024;

/// Maximum number of events to process per poll wakeup.
const MAX_EVENTS_PER_POLL: usize = 64;

/// Allow response for fanotify permission events.
const FAN_ALLOW: u32 = 0x01;

/// Bucket bounds of [`event_seconds`] in microseconds: 50 µs to 120 s. A ready answer takes tens
/// of µs, a fill ms to seconds, and a wait is bounded by the pending-fill timeout.
const EVENT_SECONDS_BOUNDS_US: [u64; 19] = [
    50,
    100,
    250,
    500,
    1_000,
    2_500,
    5_000,
    10_000,
    25_000,
    50_000,
    100_000,
    250_000,
    500_000,
    1_000_000,
    2_500_000,
    5_000_000,
    10_000_000,
    30_000_000,
    120_000_000,
];
type EventHistogram = DurationHistogram<{ EVENT_SECONDS_BOUNDS_US.len() }>;
static EVENT_SECONDS: [EventHistogram; 3] =
    [const { DurationHistogram::new(EVENT_SECONDS_BOUNDS_US) }; 3];
static FILL_BYTES: AtomicU64 = AtomicU64::new(0);

/// Process-wide histograms of how long served pre-access events on managed blobs took, from
/// identifying the blob to the range being ready, by `result`: `ready` (nothing to fetch),
/// `filled` (this event fetched chunks) or `waited` (other events were fetching them).
pub fn event_seconds() -> [(&'static str, &'static EventHistogram); 3] {
    [
        ("ready", &EVENT_SECONDS[0]),
        ("filled", &EVENT_SECONDS[1]),
        ("waited", &EVENT_SECONDS[2]),
    ]
}

/// Uncompressed bytes pre-access events fetched from the backend, process-wide.
pub fn fill_bytes_total() -> u64 {
    FILL_BYTES.load(Ordering::Relaxed)
}

fn record_event(outcome: FillOutcome, elapsed: Duration) {
    let index = match outcome {
        FillOutcome::Ready => 0,
        FillOutcome::Filled { bytes } => {
            FILL_BYTES.fetch_add(bytes, Ordering::Relaxed);
            1
        }
        FillOutcome::Waited => 2,
    };
    EVENT_SECONDS[index].observe(elapsed);
}

/// Response structure written back to the fanotify fd.
#[repr(C)]
struct fanotify_response {
    fd: i32,
    response: u32,
}

/// Scoped thread-safety assertion for [`DataBlob`].
///
/// `DataBlob` holds a compio `File` (an `Rc`-based `SharedFd`), which makes it `!Send + !Sync`.
/// Within the fanotify handler the compio handle is only ever used for `as_raw_fd()` (fd
/// identity, hardlink staging, `fallocate` cache culls) — its `Rc` refcount is touched solely
/// at construction (`assemble`, single-threaded) and on handler drop. Worker threads never
/// clone it or await on it. Keep it that way: do NOT call `async_read`/`async_fetch` (or
/// anything else that clones the compio fd) on a [`BlobBacking`] from `run_loop` workers —
/// range fills go through `blob().get_blob_object()` instead.
///
/// The assertion is scoped to this one field rather than a blanket
/// `unsafe impl Send/Sync for FanotifyHandler` (which would vouch for every present and future
/// field), so the compiler keeps checking the rest of the struct.
struct AssertBlobThreadSafe(DataBlob);

// SAFETY: see the type-level comment — raw-fd-only access from worker threads; the inner
// compio fd's refcount is never mutated concurrently.
unsafe impl Send for AssertBlobThreadSafe {}
// SAFETY: shared access to the inner `DataBlob` only reads its raw fd (see the type-level comment),
// so no `Rc` refcount or other unsynchronized state is touched concurrently.
unsafe impl Sync for AssertBlobThreadSafe {}

impl std::ops::Deref for AssertBlobThreadSafe {
    type Target = DataBlob;

    fn deref(&self) -> &DataBlob {
        &self.0
    }
}

/// A data blob whose sparse backing file is mounted as an EROFS device and serviced on demand.
///
/// `dev`/`ino` identify the backing cache file so an incoming event fd can be resolved to the
/// right blob; `blob` provides `fetch_range_uncompressed()` to populate the requested range.
struct BlobBacking {
    dev: u64,
    ino: u64,
    blob: AssertBlobThreadSafe,
    /// Excludes chunk revocation from in-flight fetches for *this* blob.
    ///
    /// Serving takes it shared (many worker threads fill ranges concurrently, which is the
    /// whole point of the worker pool); the verifier's revocation takes it exclusively.
    ///
    /// Without it, a fetch that started before a revocation can write its chunk *after* the
    /// hole punch and then mark that chunk ready — leaving the map claiming ready for bytes
    /// that were just discarded, which is served to the next reader as zeros. Per-blob rather
    /// than global so revoking a chunk of one blob does not stall reads of the others.
    io_lock: RwLock<()>,
    /// Whether this blob's `FAN_PRE_ACCESS` mark is believed to be armed.
    ///
    /// Only ever a syscall-avoidance hint, never a correctness input: [`FanotifyHandler::arm`]
    /// clears it for blobs that were already complete at startup and
    /// [`FanotifyHandler::disarm_if_complete`] clears it once a blob finishes filling, but a
    /// revocation re-marks *unconditionally* rather than consulting it.
    /// So a stale value in either direction costs at most one redundant `fanotify_mark`, and
    /// cannot leave an unmarked blob whose bytes are about to be punched away.
    ///
    /// The one place the hint is not merely an optimisation of itself is
    /// [`FanotifyHandler::from_restored_fd`], which inherits live marks without calling `arm()`
    /// and so must set this explicitly; see the note there.
    armed: AtomicBool,
    /// The cache file's path, next to which the mount's marked-open record lives.
    cache_path: PathBuf,
    /// This handler's entry in the cache file's mount registry, held locked shared while the
    /// handler lives (see [`other_live_mounts`]).
    mount_entry: Mutex<Option<File>>,
}

impl BlobBacking {
    /// Add or remove this blob's `FAN_PRE_ACCESS` mark.
    ///
    /// The mark goes on the cache file's own descriptor (`dirfd` with a `NULL` path) rather
    /// than on the `blob_<i>` device path. The two are hardlinks to one inode -- the invariant
    /// the whole path rests on -- so they are the same object to fanotify, and a descriptor we
    /// already hold cannot be raced by a rename the way a path lookup can.
    fn set_mark(&self, fan_fd: RawFd, flags: u32) -> Result<()> {
        // SAFETY: `fan_fd` is the caller's live group fd and the blob file's descriptor stays open
        // for the call; a NULL path marks that descriptor itself.
        let ret = unsafe {
            libc::fanotify_mark(
                fan_fd,
                flags,
                FAN_PRE_ACCESS,
                self.blob.file().as_raw_fd(),
                std::ptr::null(),
            )
        };
        if ret != 0 {
            let err = std::io::Error::last_os_error();
            // Removing a mark that is already gone is the outcome we wanted.
            if flags & libc::FAN_MARK_REMOVE != 0 && err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(());
            }
            return Err(err);
        }
        Ok(())
    }

    /// Whether every chunk marked ready in this blob's cache file was checked against its digest.
    fn is_verified(&self) -> bool {
        self.blob
            .blob()
            .get_blob_object()
            .is_some_and(|obj| obj.is_data_verified())
    }

    /// Whether every byte the kernel can read from this blob's cache file has been checked
    /// against its digest, and every later fill will be.
    fn is_served_verified(&self) -> bool {
        self.blob
            .blob()
            .get_blob_object()
            .is_some_and(|obj| obj.is_served_data_verified())
    }

    /// Whether every byte of this blob that a file of the mount maps is already in its cache
    /// file; chunks no bootstrap references stay holes the kernel never serves as file data.
    ///
    /// `false` whenever the answer is unavailable, which keeps the mark armed -- the direction
    /// that costs performance rather than correctness.
    fn is_fully_cached(&self) -> bool {
        self.blob
            .blob()
            .get_blob_object()
            .is_some_and(|obj| obj.is_all_data_ready())
    }
}

/// Map a serve error to the errno carried in a `FAN_DENY_ERRNO` response.
///
/// Only errnos the kernel's fanotify UAPI documents as valid response
/// payloads are passed through; everything else collapses to `EIO`. The
/// distinction matters most for disk pressure: a full cache filesystem is
/// answered `ENOSPC`, not a generic I/O error.
///
/// How far that errno travels depends on how the data is being read, and the
/// answer is not the intuitive one (measured on Linux 7.0.11 by
/// `misc/fanotify/precontent-cases.sh` case C13):
///
/// - A process reading the **marked file directly** gets this exact errno from
///   its `read(2)`. The kernel honours `FAN_DENY_ERRNO` faithfully.
/// - A process reading through the **EROFS mount** — which is every container —
///   gets `EIO` regardless. EROFS pulls the marked backing file through the page
///   cache, and the outer read only learns that the folio is not uptodate.
///
/// So the payoff is not that a container can tell a full disk from an I/O error
/// -- today it cannot. It is still worth getting right: this is the errno the
/// daemon logs and reports, the one a direct reader of the cache file observes,
/// and the one containers would get for free if EROFS ever propagated it.
/// Answering `EIO` for a full disk throws it away at the only point where we
/// still hold it.
fn deny_errno_for(e: &std::io::Error) -> libc::c_int {
    // `source_errno`, not `raw_os_error`: the failure originates several layers down (a cache
    // `pwrite` in nydus-storage) and reaches here through typed errors. If any of them wraps
    // it in a `Custom` `io::Error` on the way, `raw_os_error()` reports `None` and a full disk
    // would be answered as a generic `EIO`. Walking the chain sees through that.
    match nydus_utils::source_errno(e) {
        Some(errno @ (libc::ENOSPC | libc::EDQUOT | libc::EIO)) => errno,
        _ => libc::EIO,
    }
}

/// The errnos a handler denies with, as [`ResponseCounts`] counts them; any other is counted as
/// `EIO`, the errno the kernel falls back to.
const DENY_ERRNOS: [(libc::c_int, &str); 3] = [
    (libc::EIO, "EIO"),
    (libc::ENOSPC, "ENOSPC"),
    (libc::EDQUOT, "EDQUOT"),
];

/// How many permission events the handlers of one mountpoint answered, by verdict.
#[derive(Default)]
struct ResponseCounts {
    allowed: AtomicU64,
    /// Denied while serving, indexed like [`DENY_ERRNOS`].
    denied: [AtomicU64; DENY_ERRNOS.len()],
    /// Denied, with `EIO`, by a failed handler or a [`DenyingGroup`] of the mountpoint.
    denied_failed: AtomicU64,
}

impl ResponseCounts {
    fn record(&self, response: u32, failed: bool) {
        let counter = if response == FAN_ALLOW {
            &self.allowed
        } else if failed {
            &self.denied_failed
        } else {
            let errno = ((response >> 24) & 0xff) as libc::c_int;
            let slot = DENY_ERRNOS.iter().position(|(e, _)| *e == errno);
            &self.denied[slot.unwrap_or(0)]
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

/// The response counts of every mountpoint a handler of this process served. A handler that
/// replaces another on the same mountpoint (a heal, a takeover, a restart of the image) counts
/// on from where the last one stopped, so the counts only ever grow.
type ResponseRegistry = Mutex<HashMap<PathBuf, Arc<ResponseCounts>>>;
static RESPONSE_COUNTS: LazyLock<ResponseRegistry> = LazyLock::new(Default::default);

/// The response counts of `mountpoint`, registered on first use.
fn response_counts_of(mountpoint: &Path) -> Arc<ResponseCounts> {
    RESPONSE_COUNTS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .entry(mountpoint.to_path_buf())
        .or_default()
        .clone()
}

/// One row of [`response_counts`]: the handler's mountpoint, the verdict (`allow`, `deny`, or
/// `deny_failed` for a failed handler or a [`DenyingGroup`], which deny everything), the errno
/// name of a denial (empty for `allow`), and how many events got that answer.
pub type ResponseCount = (PathBuf, &'static str, &'static str, u64);

/// How many permission events the handlers of each mountpoint answered in this process, by
/// verdict and errno. A mountpoint stays listed, with its last counts, once its handler is gone.
pub fn response_counts() -> Vec<ResponseCount> {
    let registry = RESPONSE_COUNTS.lock().unwrap_or_else(|e| e.into_inner());
    let mut rows = Vec::new();
    for (mountpoint, counts) in registry.iter() {
        let load = |c: &AtomicU64| c.load(Ordering::Relaxed);
        rows.push((mountpoint.clone(), "allow", "", load(&counts.allowed)));
        for ((_, name), denied) in DENY_ERRNOS.iter().zip(&counts.denied) {
            rows.push((mountpoint.clone(), "deny", *name, load(denied)));
        }
        rows.push((
            mountpoint.clone(),
            "deny_failed",
            "EIO",
            load(&counts.denied_failed),
        ));
    }
    rows
}

/// Exactly-once owner of a permission event's fd between parse and answer.
///
/// A pre-content permission event MUST be answered: an event that is dropped
/// unanswered leaves the accessing task blocked in `D` state until the whole
/// group closes. The happy path calls [`finish`](Self::finish) with the
/// computed response; if event handling panics and unwinds past the guard,
/// `Drop` answers with `FAN_DENY_ERRNO(EIO)` and closes the fd so the reader
/// gets an honest error instead of a hang (pattern mined from upstream v3's
/// `PendingPermission`).
struct EventFdGuard<'a> {
    handler: &'a FanotifyHandler,
    fd: RawFd,
    answered: bool,
}

impl<'a> EventFdGuard<'a> {
    fn new(handler: &'a FanotifyHandler, fd: RawFd) -> Self {
        // Overflow/queue records carry fd == FAN_NOFD; nothing to answer.
        Self {
            handler,
            fd,
            answered: fd < 0,
        }
    }

    /// Answer the event with `response` and close its fd, consuming the guard.
    fn finish(mut self, response: u32) {
        if !self.answered {
            self.handler.write_response(self.fd, response);
            // SAFETY: `self.fd` is the event's descriptor, owned by this guard, and `answered`
            // ensures it is closed exactly once.
            unsafe {
                libc::close(self.fd);
            }
            self.answered = true;
        }
    }
}

impl Drop for EventFdGuard<'_> {
    fn drop(&mut self) {
        if !self.answered {
            self.handler
                .write_response(self.fd, fan_deny_errno(libc::EIO));
            // SAFETY: `self.fd` is the event's descriptor, owned by this guard, and `answered`
            // ensures it is closed exactly once.
            unsafe {
                libc::close(self.fd);
            }
            self.answered = true;
        }
    }
}

/// Held for each warm-up fill, so one runs at a time in the process.
static WARM_UP_GATE: Mutex<()> = Mutex::new(());
/// The largest range one warm-up fill asks for: a reader that meets a chunk the warm-up holds
/// pending waits for at most this much.
const WARM_UP_RANGE: u64 = 1 << 20;
static WARM_UP_BYTES: AtomicU64 = AtomicU64::new(0);
static WARM_UP_FAILURES: AtomicU64 = AtomicU64::new(0);

/// Bytes the warm-up filled (ranges found ready included) and ranges it failed to fill, in this
/// process.
pub fn warm_up_counts() -> (u64, u64) {
    (
        WARM_UP_BYTES.load(Ordering::Relaxed),
        WARM_UP_FAILURES.load(Ordering::Relaxed),
    )
}

/// Handler that serves RAFS v6 blob data through fanotify pre-content hooks.
///
/// The lifetime mirrors the existing service handler pattern:
/// one `FanotifyHandler` per image, N worker threads each calling `run_loop()`.
pub struct FanotifyHandler {
    /// Set to `false` to signal workers to exit.
    active: AtomicBool,
    /// Set once a worker hits a fatal error or panics. From then on every worker denies every
    /// event instead of serving it, and the owning daemon reports itself unhealthy so the
    /// supervisor replaces the handler. See [`fail`](Self::fail).
    failed: AtomicBool,
    /// Runs as [`seal`](Self::seal) starts, for tests to raise an event during a seal.
    #[cfg(test)]
    #[allow(clippy::type_complexity)]
    before_seal: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Barrier that workers must reach before `stop()` returns.
    barrier: Barrier,
    /// The worker threads, joined once they pass the barrier, so a stopped handler is held
    /// by nobody else.
    workers: Mutex<Vec<std::thread::JoinHandle<()>>>,
    /// Number of worker threads.
    threads: usize,
    /// Fanotify notification fd (owned — `close(2)` on drop).
    fan_fd: OwnedFd,
    /// mio poll instance.
    poller: Mutex<Poll>,
    /// Waker to unblock poll when `stop()` is called.
    waker: Arc<Waker>,
    /// Directory containing sparse blob files (bootstrap + `blob_*`).
    blob_dir: PathBuf,
    /// EROFS mountpoint (where the filesystem will be visible).
    mountpoint: PathBuf,
    /// Reference to the blob cache manager (kept alive for the lifetime of the handler).
    _blob_cache_mgr: Arc<BlobCacheMgr>,
    /// Configuration and blob id of each device's cache, to collect them once released.
    cache_keys: Vec<(Arc<nydus_api::ConfigV2>, String)>,
    /// Data blobs serviced on demand, indexed by their backing-file identity.
    blob_backings: Vec<BlobBacking>,

    /// Bootstrap file path.
    bootstrap_path: PathBuf,
    /// Device blob paths passed to the EROFS mount options.
    device_blobs: Vec<PathBuf>,
    /// EROFS `domain_id` to mount with `inode_share`, from the blobs' fanotify cache config.
    inode_share_domain: Option<String>,
    /// Every answer the handlers of this mountpoint wrote, by verdict; listed by
    /// [`response_counts`].
    responses: Arc<ResponseCounts>,
}

// Helper: open the blob directory and enumerate blob files.
fn discover_blobs(blob_dir: &Path) -> Result<(PathBuf, Vec<PathBuf>)> {
    let dir = std::path::absolute(blob_dir)?;
    if !dir.is_dir() {
        return Err(std::io::Error::new(
            ErrorKind::NotFound,
            format!("blob directory {:?} is not a directory", dir),
        ));
    }

    let mut bootstrap = None;
    let mut blobs = Vec::new();

    for entry in dir.read_dir()? {
        let entry = entry?;
        let path = entry.path();
        if path.is_file() {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            if name == "bootstrap" {
                bootstrap = Some(path);
            } else if name.starts_with("blob_") {
                blobs.push(path);
            }
        }
    }

    let bootstrap = bootstrap.ok_or_else(|| {
        std::io::Error::new(
            ErrorKind::NotFound,
            format!("no bootstrap file in blob directory {:?}", dir),
        )
    })?;

    Ok((bootstrap, blobs))
}

/// Test-only fault hook: the handler mounted at the given path panics on its next pre-access
/// event, the way a bug in the fill path would.
#[cfg(any(test, feature = "fault-injection"))]
static PANIC_ON_NEXT_EVENT: Mutex<Option<PathBuf>> = Mutex::new(None);

/// Make the handler mounted at `mountpoint` panic while handling its next pre-access event.
#[cfg(any(test, feature = "fault-injection"))]
pub fn inject_panic_on_next_event(mountpoint: &Path) {
    *PANIC_ON_NEXT_EVENT.lock().unwrap() = Some(mountpoint.to_path_buf());
}

/// Whether the bootstrap declares inode fingerprints for EROFS page cache sharing.
fn bootstrap_has_fingerprints(bootstrap: &Path) -> Result<bool> {
    let mut sb = RafsV6SuperBlock::new();
    File::open(bootstrap)?.read_exact_at(sb.as_mut(), EROFS_SUPER_OFFSET as u64)?;
    Ok(sb.has_ishare_xattrs())
}

/// Why a mount must not join its page cache sharing domain, or `None` when it may.
///
/// The kernel shares a file's pages with every file of the domain whose fingerprint is equal and
/// never looks at the data, so a mount joins only when an equal fingerprint means equal bytes:
/// the bootstrap carries fingerprints (the caller passes a domain only for a node-built view, see
/// `nydus_builder::build_node_view`) and every byte its devices serve is checked against the
/// digests the fingerprints are computed from. `inode_share` is fixed for the mount's life, so a
/// cache holding chunks nobody checked yet keeps the whole mount out until it is mounted again.
fn inode_share_refusal(
    has_fingerprints: Result<bool>,
    unverified: &[String],
) -> Option<(crate::erofs_ishare::MountOutcome, String)> {
    use crate::erofs_ishare::MountOutcome;
    match has_fingerprints {
        Err(e) => Some((
            MountOutcome::NoFingerprints,
            format!("cannot read the bootstrap superblock: {e}"),
        )),
        Ok(false) => Some((
            MountOutcome::NoFingerprints,
            "the bootstrap carries no fingerprints".to_string(),
        )),
        Ok(true) if !unverified.is_empty() => Some((
            MountOutcome::Unverified,
            format!(
                "cached data of blob(s) {} is not verified yet",
                unverified.join(", ")
            ),
        )),
        Ok(true) => None,
    }
}

/// Blob ids of the bootstrap's EROFS device table, in device order.
fn bootstrap_device_ids(bootstrap: &Path) -> Result<Vec<String>> {
    let file = File::open(bootstrap)?;
    let mut sb = RafsV6SuperBlock::new();
    file.read_exact_at(sb.as_mut(), EROFS_SUPER_OFFSET as u64)?;
    let slot_size = std::mem::size_of::<RafsV6Device>() as u64;
    (0..sb.extra_devices() as u64)
        .map(|i| {
            let mut slot = RafsV6Device::new();
            file.read_exact_at(slot.as_mut(), sb.device_table_offset() + i * slot_size)?;
            Ok(String::from_utf8_lossy(slot.blob_id()).into_owned())
        })
        .collect()
}

/// Take, for each device-table slot in order, the item whose blob id is that slot's.
///
/// Fails unless every slot has one. The candidates may include blobs of other bootstraps the
/// same blob cache manager serves; those are left out.
fn order_by_device_table<T>(
    device_ids: &[String],
    mut items: Vec<T>,
    blob_id: impl Fn(&T) -> String,
) -> Result<Vec<T>> {
    device_ids
        .iter()
        .map(|id| {
            let pos = items.iter().position(|item| blob_id(item) == *id);
            pos.map(|pos| items.swap_remove(pos)).ok_or_else(|| {
                std::io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("no registered data blob backs device {id}"),
                )
            })
        })
        .collect()
}

/// Reject a mount parameter value `fsconfig(2)` would refuse with a bare `EINVAL`.
fn check_fsconfig_value(what: &str, value: &[u8]) -> Result<()> {
    if value.len() > FSCONFIG_VALUE_MAX {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "{what} {:?} is {} bytes, over the {FSCONFIG_VALUE_MAX}-byte kernel limit for \
                 one mount option; use a shorter blob cache directory path",
                String::from_utf8_lossy(value),
                value.len()
            ),
        ));
    }
    Ok(())
}

/// Build the `device=<path>,device=<path>,…` option list for a file-backed EROFS mount.
///
/// Split out from [`mount_erofs`] so the validation is unit-testable without root or a
/// 6.14 kernel. [`mount_erofs_with`] issues each comma-separated entry as its own
/// `fsconfig(2)` call, so the list has no total length limit (`mount(2)` silently truncates
/// its data at one page, which an image with ~45 layers under a deep cache directory
/// exceeds); each path is bounded by [`FSCONFIG_VALUE_MAX`] instead. A path containing a
/// comma or NUL would silently change the meaning of the mount rather than fail — both are
/// rejected up front.
fn build_erofs_device_options(blobs: &[PathBuf]) -> Result<String> {
    for blob in blobs {
        let bytes = blob.as_os_str().as_encoded_bytes();
        check_fsconfig_value("device path", bytes)?;
        if bytes.contains(&b',') {
            return Err(std::io::Error::new(
                ErrorKind::InvalidInput,
                format!(
                    "device path {:?} contains a comma, which would split the EROFS mount \
                     option list",
                    blob
                ),
            ));
        }
        if bytes.contains(&0) {
            return Err(std::io::Error::new(
                ErrorKind::InvalidInput,
                format!("device path {:?} contains an interior NUL byte", blob),
            ));
        }
    }

    Ok(blobs
        .iter()
        .map(|blob| format!("device={}", blob.display()))
        .collect::<Vec<_>>()
        .join(","))
}

/// Whether anything is mounted exactly at `mountpoint`.
///
/// Reads `/proc/self/mounts` rather than comparing `st_dev` with the parent, which cannot tell a
/// mount from a bind of the same filesystem. Paths with spaces are octal-escaped there, so the
/// escaped form is matched too. An unreadable `/proc` answers `false`, which keeps the caller on
/// the mount path -- failing to mount is a loud, immediate error, whereas wrongly skipping the
/// mount would leave the image unserved with nothing to say so.
fn is_mounted_at(mountpoint: &Path) -> bool {
    let target = mountpoint.display().to_string();
    let escaped = target.replace(' ', "\\040");
    std::fs::read_to_string("/proc/self/mounts")
        .map(|mounts| {
            mounts.lines().any(|line| {
                line.split_whitespace()
                    .nth(1)
                    .is_some_and(|path| path == target || path == escaped)
            })
        })
        .unwrap_or(false)
}

// Issue a file-backed EROFS mount through the new mount API (kernel ≥ 6.12).
//
// The **bootstrap** is the mount source: it holds the EROFS superblock, inode metadata and the
// device table. The **data blobs** are the extra block devices that back file content; they are
// passed as `device=<path>` parameters in device-table order. The bootstrap itself is NOT a
// `device=` entry, and the source must be the bootstrap path — passing a NULL/`none` source fails
// with `EINVAL` ("special device none does not exist").
//
// With `inode_share_domain`, the mount first asks for EROFS page cache sharing; a kernel that
// rejects the options with `EINVAL` (no `inode_share` before 7.0) gets the plain mount instead.
fn mount_erofs(
    bootstrap: &Path,
    blobs: &[PathBuf],
    mountpoint: &Path,
    inode_share_domain: Option<&str>,
) -> Result<()> {
    // The caller's bootstrap may end inside a page: see `erofs_folio`. A blob dir that cannot
    // hold the padded copy keeps the old behaviour, which only an affected kernel fails. The
    // copy lives until this function returns, by which time the mount holds its own reference.
    let source = crate::erofs_folio::page_aligned_source(bootstrap)
        .inspect_err(|e| {
            warn!(
                "fanotify: cannot stage a page-padded copy of {}: {e}; mounting it as is",
                bootstrap.display()
            )
        })
        .ok();
    let bootstrap = source.as_ref().map_or(bootstrap, |s| s.path());
    check_fsconfig_value("bootstrap path", bootstrap.as_os_str().as_encoded_bytes())?;
    let options = build_erofs_device_options(blobs)?;
    if let Some(domain) = inode_share_domain {
        match erofs_inode_share_options(&options, domain)
            .and_then(|shared| mount_erofs_with(bootstrap, mountpoint, &shared))
        {
            Err(e) if e.kind() == ErrorKind::InvalidInput => warn!(
                "fanotify: EROFS inode_share (domain {domain}) refused: {e}; mounting {} \
                 without page cache sharing",
                mountpoint.display()
            ),
            other => return other,
        }
    }
    mount_erofs_with(bootstrap, mountpoint, &options)
}

/// Append `inode_share,domain_id=<domain>` to the device options.
pub(crate) fn erofs_inode_share_options(device_options: &str, domain: &str) -> Result<String> {
    if domain.is_empty() || domain.contains(',') {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            format!("invalid EROFS domain_id {domain:?}"),
        ));
    }
    check_fsconfig_value("EROFS domain_id", domain.as_bytes())?;
    let share = format!("inode_share,domain_id={domain}");
    Ok(if device_options.is_empty() {
        share
    } else {
        format!("{device_options},{share}")
    })
}

/// Mount EROFS from `bootstrap` at `mountpoint`, setting each comma-separated `key[=value]`
/// entry of `options` with its own `fsconfig(2)` call. `mount(2)` would take the same list as
/// one string, and silently truncate it at one page.
pub(crate) fn mount_erofs_with(bootstrap: &Path, mountpoint: &Path, options: &str) -> Result<()> {
    fn cstr(bytes: &[u8]) -> Result<std::ffi::CString> {
        std::ffi::CString::new(bytes).map_err(|e| std::io::Error::new(ErrorKind::InvalidInput, e))
    }
    fn cvt(ret: libc::c_long) -> Result<libc::c_long> {
        if ret < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(ret)
    }
    fn fd(ret: libc::c_long) -> Result<OwnedFd> {
        // SAFETY: on success the syscall returned a fresh descriptor that nothing else owns.
        cvt(ret).map(|fd| unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
    }

    // SAFETY: `fsopen` takes a NUL-terminated string literal and integer flags; the result is
    // checked by `fd`.
    let fs = fd(unsafe { libc::syscall(libc::SYS_fsopen, c"erofs".as_ptr(), FSOPEN_CLOEXEC) })?;
    let config = |cmd: libc::c_uint, key: Option<&str>, value: Option<&[u8]>| -> Result<()> {
        let key = key.map(|k| cstr(k.as_bytes())).transpose()?;
        let value = value.map(cstr).transpose()?;
        // SAFETY: `fs` is the live fs-context fd, and the key and value are NUL-terminated
        // `CString`s (or NULL where the command takes none) that outlive the call.
        let ret = unsafe {
            libc::syscall(
                libc::SYS_fsconfig,
                fs.as_raw_fd(),
                cmd,
                key.as_ref().map_or(std::ptr::null(), |k| k.as_ptr()),
                value.as_ref().map_or(std::ptr::null(), |v| v.as_ptr()),
                0,
            )
        };
        cvt(ret).map(drop)
    };

    let configured = (|| {
        config(
            FSCONFIG_SET_STRING,
            Some("source"),
            Some(bootstrap.as_os_str().as_encoded_bytes()),
        )?;
        config(FSCONFIG_SET_FLAG, Some("ro"), None)?;
        for option in options.split(',').filter(|o| !o.is_empty()) {
            match option.split_once('=') {
                Some((key, value)) => {
                    config(FSCONFIG_SET_STRING, Some(key), Some(value.as_bytes()))?
                }
                None => config(FSCONFIG_SET_FLAG, Some(option), None)?,
            }
        }
        config(FSCONFIG_CMD_CREATE, None, None)
    })();
    if configured.is_err() {
        // With the new mount API the kernel logs the reason for a refused parameter into the
        // context fd rather than dmesg; surface it, leaving the returned errno untouched. INFO,
        // not WARN: the caller reports the failure itself, and the inode_share self-test refuses
        // a mount on purpose at every start.
        let mut buf = [0u8; 512];
        loop {
            // SAFETY: `buf` is writable for `buf.len()` bytes and `fs` is the live fs-context fd.
            let n = unsafe { libc::read(fs.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                break;
            }
            info!(
                "fanotify: EROFS mount of {}: {}",
                mountpoint.display(),
                String::from_utf8_lossy(&buf[..n as usize]).trim_end()
            );
        }
    }
    configured?;

    // The mounted tree is an untrusted container image. EROFS is read-only anyway, but
    // `MOUNT_ATTR_RDONLY` states it rather than relying on the driver, and `NODEV`/`NOSUID`
    // stop a device node or setuid bit baked into the image from being honoured through
    // this mount.
    let attrs = libc::MOUNT_ATTR_RDONLY | libc::MOUNT_ATTR_NODEV | libc::MOUNT_ATTR_NOSUID;
    let mnt =
        // SAFETY: `fsmount` takes the live fs-context fd and integer flags; the result is checked
        // by `fd`.
        fd(unsafe { libc::syscall(libc::SYS_fsmount, fs.as_raw_fd(), FSMOUNT_CLOEXEC, attrs) })?;
    let mountpoint_c = cstr(mountpoint.as_os_str().as_encoded_bytes())?;
    // SAFETY: `mnt` is the live detached-mount fd, and both paths are NUL-terminated strings that
    // outlive the call.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            mnt.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_FDCWD,
            mountpoint_c.as_ptr(),
            MOVE_MOUNT_F_EMPTY_PATH,
        )
    };
    cvt(ret).map(drop)
}

impl FanotifyHandler {
    /// Create a new [`FanotifyHandler`].
    ///
    /// # Arguments
    /// * `blob_dir` — directory containing bootstrap + sparse blob files.
    /// * `mountpoint` — where the EROFS filesystem will be mounted.
    /// * `blob_cache_mgr` — shared blob-cache manager for chunk fetching.
    /// * `threads` — number of worker threads.
    pub fn new(
        blob_dir: &str,
        mountpoint: &str,
        blob_cache_mgr: Arc<BlobCacheMgr>,
        threads: usize,
    ) -> Result<Self> {
        // Create the fanotify notification group with raw libc calls; the `nix` crate's
        // fanotify module does not expose the 6.14 pre-content API (see `fanotify_sys`).
        //
        // `FAN_REPORT_FID` is deliberately NOT set: pre-content fill needs a real file
        // descriptor on each event (to identify the target via `fstat` and to respond), whereas
        // `FAN_REPORT_FID` reports an opaque file handle and sets `metadata.fd` to `FAN_NOFD`.
        let init_flags = FAN_CLASS_PRE_CONTENT | libc::FAN_CLOEXEC | libc::FAN_NONBLOCK;
        // `O_LARGEFILE` is deliberately NOT ORed in for the event_f_flags
        // arg even though the kernel's `FANOTIFY_INIT_FD_FLAGS` allowlist
        // accepts it: the Rust `libc` crate on `aarch64-unknown-linux-musl`
        // defines `O_LARGEFILE` as 0x8000 (the generic 32-bit value), but
        // on the aarch64 Linux UAPI 0x8000 is `O_NOFOLLOW` and
        // `O_LARGEFILE` is 0x20000. Passing `libc::O_LARGEFILE` on this
        // target therefore makes the kernel see `O_NOFOLLOW` (not in the
        // allowlist) and `fanotify_init` returns EINVAL on every aarch64
        // host — including kernels with `CONFIG_FANOTIFY_ACCESS_PERMISSIONS=y`.
        // On 64-bit Linux `O_LARGEFILE` is implicit anyway, so the only
        // observable difference of leaving it off is that fanotify_init
        // succeeds where it previously failed. Same fix mirrored in
        // `snapshotter/src/probe/mod.rs::try_fanotify_init`.
        // SAFETY: `fanotify_init` only takes integer flags; the result is checked below.
        let raw_fd = unsafe { libc::fanotify_init(init_flags, libc::O_RDONLY as u32) };
        if raw_fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `raw_fd` is the new group descriptor (checked non-negative above) and nothing
        // else owns it.
        let fan_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        Self::assemble(blob_dir, mountpoint, blob_cache_mgr, threads, fan_fd)
    }

    /// Rebuild a handler around a fanotify group fd preserved across a hot upgrade.
    ///
    /// The preserved fd (handed over via `SCM_RIGHTS` by the predecessor) still carries the live
    /// `FAN_PRE_ACCESS` marks and the EROFS mount is still up, so the successor must **not** call
    /// [`arm`](Self::arm) or [`mount`](Self::mount) again — it only re-derives the in-memory
    /// blob-backing/device state and re-registers the fd with a fresh poller. Reconstruction only
    /// opens (never reads) the marked backing files, so it cannot deadlock against the live marks.
    pub fn from_restored_fd(
        blob_dir: &str,
        mountpoint: &str,
        blob_cache_mgr: Arc<BlobCacheMgr>,
        threads: usize,
        fan_file: File,
    ) -> Result<Self> {
        let handler = Self::assemble(
            blob_dir,
            mountpoint,
            blob_cache_mgr,
            threads,
            OwnedFd::from(fan_file),
        )?;

        // `assemble` starts every backing at `armed == false`, which is right for a fresh group
        // whose marks `arm()` has yet to place. Here the marks came across with the fd, and this
        // path deliberately never calls `arm()` -- so leaving the hint at `false` would make
        // `disarm_if_complete` short-circuit forever and silently cost the successor daemon the
        // whole optimisation. Claiming armed for a blob the predecessor had already disarmed is
        // the harmless direction: the redundant `FAN_MARK_REMOVE` answers `ENOENT`, which
        // `set_mark` already treats as success.
        for backing in &handler.blob_backings {
            backing.armed.store(true, Ordering::Release);
        }
        // Not entered in the mount registry here: its lock may be held, and events queued on
        // the group wait for workers. The caller enters it once they run (`enter_live_mount`).

        Ok(handler)
    }

    /// Assemble the in-memory handler state around an already-created fanotify group `fan_fd`.
    ///
    /// Shared by [`new`](Self::new) (fresh group) and [`from_restored_fd`](Self::from_restored_fd)
    /// (group preserved across upgrade). Does not arm marks or mount — see those callers.
    fn assemble(
        blob_dir: &str,
        mountpoint: &str,
        blob_cache_mgr: Arc<BlobCacheMgr>,
        threads: usize,
        fan_fd: OwnedFd,
    ) -> Result<Self> {
        if threads == 0 {
            return Err(std::io::Error::new(
                ErrorKind::InvalidInput,
                "fanotify worker thread count must be greater than zero",
            ));
        }

        let blob_dir_path = Path::new(blob_dir);
        // Only the bootstrap must pre-exist; the EROFS device files are derived from the blob
        // cache below (each data blob's `.blob.data` cache file, hardlinked to a stable `blob_<i>`
        // name) so callers do not have to pre-stage device files at the right inode.
        let (bootstrap_path, _preexisting_blobs) = discover_blobs(blob_dir_path)?;

        // Ensure the mountpoint exists.
        let mp = Path::new(mountpoint);
        if !mp.exists() {
            std::fs::create_dir_all(mp)?;
        }

        // NOTE: marks are *not* placed here. They go on only once the workers are draining
        // events (`arm()`), or a read raised before then would wait on a queue nobody reads.

        // mio poll setup.
        let poller = Poll::new().map_err(|e| std::io::Error::other(format!("mio poll: {}", e)))?;
        let waker = Waker::new(poller.registry(), Token(TOKEN_EVENT_WAKER))
            .map_err(|e| std::io::Error::other(format!("mio waker: {}", e)))?;
        poller
            .registry()
            .register(
                &mut SourceFd(&fan_fd.as_raw_fd()),
                Token(TOKEN_EVENT_FANOTIFY),
                Interest::READABLE,
            )
            .map_err(|e| std::io::Error::other(format!("mio register: {}", e)))?;

        // EROFS reads device `i` of the bootstrap's device table through the `i`-th `device=`
        // option, so the backings follow that table, matched slot by slot on blob id. The blob
        // cache manager may also hold other bootstraps' blobs, so a count alone could pair this
        // bootstrap with the wrong layers -- and without any match, EROFS would read the image as
        // one flat device and answer every data read with EIO. Nothing is linked below until
        // every slot has its blob.
        let device_ids = bootstrap_device_ids(&bootstrap_path)?;
        let configs =
            order_by_device_table(&device_ids, blob_cache_mgr.get_all_data_blobs(), |cfg| {
                cfg.blob_info().blob_id()
            })
            .map_err(|e| {
                std::io::Error::new(
                    e.kind(),
                    format!("fanotify: bootstrap {}: {e}", bootstrap_path.display()),
                )
            })?;

        // Each `DataBlob` owns a handle to its sparse backing file; we record that file's
        // identity so an incoming event fd can be resolved back to the blob without relying on
        // path names.
        let cache_keys: Vec<(Arc<nydus_api::ConfigV2>, String)> = configs
            .iter()
            .map(|cfg| (cfg.config_v2().clone(), cfg.blob_info().blob_id()))
            .collect();
        // The mount shares page cache only when every one of its own devices names the same
        // domain; the manager may hold other bootstraps' blobs with other domains.
        let domains: Vec<Option<String>> = configs
            .iter()
            .map(|cfg| {
                cfg.config_v2()
                    .cache
                    .as_ref()?
                    .fanotify
                    .as_ref()?
                    .erofs_inode_share_domain
                    .clone()
            })
            .collect();
        let inode_share_domain = common_domain(&domains);
        // The longest reopen wait any of the mount's blobs is configured with.
        let reopen_timeout = configs
            .iter()
            .map(|cfg| {
                let cache = cfg.config_v2().cache.as_ref();
                let file_cache = cache.and_then(|c| c.file_cache.clone()).unwrap_or_default();
                file_cache.reopen_timeout()
            })
            .try_fold(std::time::Duration::ZERO, |longest, t| {
                t.map(|t| longest.max(t))
            })
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;

        let runtime = compio::runtime::Runtime::new()
            .map_err(|e| std::io::Error::other(format!("fanotify: compio runtime: {}", e)))?;
        let mut blob_backings = Vec::with_capacity(configs.len());
        for cfg in configs {
            let blob = runtime.block_on(DataBlob::new(&cfg)).map_err(|e| {
                warn!(
                    "fanotify: failed to open data blob {}: {}",
                    cfg.blob_info().blob_id(),
                    e
                );
                std::io::Error::from(e)
            })?;
            let (dev, ino) = fd_identity(blob.file().as_raw_fd())?;
            let cache_path =
                std::fs::read_link(format!("/proc/self/fd/{}", blob.file().as_raw_fd()))?;
            blob_backings.push(BlobBacking {
                dev,
                ino,
                blob: AssertBlobThreadSafe(blob),
                io_lock: RwLock::new(()),
                armed: AtomicBool::new(false),
                cache_path,
                mount_entry: Mutex::new(None),
            });
        }

        // A file opened under a pre-content mark raises pre-content events for its own I/O: a
        // fill write would wait on an event that only the writing worker could answer, and
        // every reader of the mount would hang. The marks may already be live here (an
        // inherited group, or another group still marking the inode), so the descriptors just
        // opened are replaced, by number, with ones that raise no events, before any worker
        // runs.
        let file_fds: Vec<RawFd> = blob_backings
            .iter()
            .map(|backing| backing.blob.file().as_raw_fd())
            .collect();
        let quiet_fds = open_without_events(&file_fds, true, reopen_timeout)?;
        for (backing, quiet) in blob_backings.iter().zip(&quiet_fds) {
            let cache_fd = backing
                .blob
                .blob()
                .get_blob_object()
                .ok_or_else(|| {
                    std::io::Error::other(format!(
                        "fanotify: blob object unavailable for {}",
                        backing.blob.blob_info().blob_id()
                    ))
                })?
                .as_raw_fd();
            for target in [cache_fd, backing.blob.file().as_raw_fd()] {
                // SAFETY: `quiet` and `target` are both open descriptors held for the duration of
                // the call. `dup3` atomically re-points the existing `target` number at the
                // event-free open file; ownership of the number stays with the blob objects, and
                // `quiet` keeps its own.
                if unsafe { libc::dup3(quiet.as_raw_fd(), target, libc::O_CLOEXEC) } < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
        }

        if let Some((config, _)) = cache_keys.first() {
            install_bootstrap_digests(&bootstrap_path, config, &blob_backings)?;
        }

        // Materialise the EROFS device files from the cache. Each data blob's cache file
        // (`<work_dir>/<blob_id>.blob.data`) *is* the device the kernel reads on demand; hardlink it
        // to a stable `blob_<i>` name so `mount_erofs` and the event inode-match resolve to a single
        // inode. Resolving the path via `/proc/self/fd` avoids assuming `work_dir == blob_dir`.
        let mut device_blobs = Vec::with_capacity(blob_backings.len());
        for (i, backing) in blob_backings.iter().enumerate() {
            let cache_fd = backing.blob.file().as_raw_fd();
            let cache_path =
                std::fs::read_link(format!("/proc/self/fd/{}", cache_fd)).map_err(|e| {
                    std::io::Error::other(format!(
                        "fanotify: cannot resolve cache file path for blob {}: {}",
                        backing.blob.blob_info().blob_id(),
                        e
                    ))
                })?;
            let device_path = cache_path.with_file_name(format!("blob_{i}"));
            // Already this cache file: re-linking would only change the inode's ctime, which
            // would make its verified record stale on every start.
            if std::fs::metadata(&device_path)
                .is_ok_and(|m| (m.dev(), m.ino()) == (backing.dev, backing.ino))
            {
                device_blobs.push(device_path);
                continue;
            }
            // Re-link defensively so a stale `blob_<i>` from a previous run cannot point at the
            // wrong inode. Removing the name is safe on both construction paths: on `new()` nothing
            // is mounted yet, and on `from_restored_fd()` (EROFS mount still live) the kernel holds
            // the device by inode, not by name — and the re-link targets that same inode.
            let _ = std::fs::remove_file(&device_path);
            std::fs::hard_link(&cache_path, &device_path).map_err(|e| {
                std::io::Error::other(format!(
                    "fanotify: failed to link device {:?} -> {:?}: {}",
                    device_path, cache_path, e
                ))
            })?;
            device_blobs.push(device_path);
        }

        let responses = response_counts_of(mp);
        Ok(FanotifyHandler {
            responses,
            active: AtomicBool::new(true),
            failed: AtomicBool::new(false),
            #[cfg(test)]
            before_seal: Mutex::new(None),
            barrier: Barrier::new(threads + 1),
            workers: Mutex::new(Vec::new()),
            threads,
            fan_fd,
            poller: Mutex::new(poller),
            waker: Arc::new(waker),
            blob_dir: blob_dir_path.to_path_buf(),
            mountpoint: mp.to_path_buf(),
            _blob_cache_mgr: blob_cache_mgr,
            cache_keys,
            blob_backings,
            bootstrap_path,
            device_blobs,
            inode_share_domain,
        })
    }

    /// Arm `FAN_PRE_ACCESS` marks on the on-demand data-blob device files.
    ///
    /// Must be called **after** the worker threads are running (so events raised the instant a
    /// mark goes live can be drained) and **before** `mount()` (so the EROFS reads that follow the
    /// mount raise pre-content events). Only the sparse data blobs are marked — the bootstrap is
    /// fully materialised, so marking it would just add allow-only events on every metadata read.
    /// `FAN_OPEN_PERM` is deliberately *not* requested: only content reads need to block; making
    /// every open block would stall the mount and the daemon's own descriptors.
    ///
    /// A blob whose cache is *already complete* is not marked at all. Every event it could raise
    /// would be answered `FAN_ALLOW` after a no-op fetch, and the mark's real cost is not that
    /// round trip but that a pre-content mark suppresses kernel readahead on the file it guards.
    /// Leaving one armed over a fully-cached blob therefore slows down exactly the reads that
    /// need the daemon least. See [`Self::disarm_if_complete`] for the same decision taken later,
    /// once a blob finishes filling while the mount is live.
    pub fn arm(&self) -> Result<()> {
        // `device_blobs[i]` is the hardlink to `blob_backings[i]`'s cache file: the vector is
        // built from the backings, in order, immediately after they are sorted. A hard assert
        // rather than a `debug_assert`, because the release build is where it would matter:
        // `zip` stops at the shorter vector, so a divergence here would silently leave the tail
        // blobs unmarked and hand their reads to EROFS as zeros.
        assert_eq!(
            self.device_blobs.len(),
            self.blob_backings.len(),
            "fanotify: device files and blob backings are built together and must stay aligned"
        );
        for (backing, blob_path) in self.blob_backings.iter().zip(self.device_blobs.iter()) {
            // A missing device file is always pathological — assemble() just created
            // every entry in `device_blobs`. Skipping it would leave the sparse file
            // unmarked, and EROFS would then silently serve zeros for that blob (the
            // exact corruption class the pre-content path exists to prevent).
            if !blob_path.exists() {
                return Err(std::io::Error::new(
                    ErrorKind::NotFound,
                    format!(
                        "fanotify: device file {:?} vanished before arming; refusing to \
                         serve a mount that would read zero-filled data",
                        blob_path
                    ),
                ));
            }
            // A complete blob whose cache was never checked stays marked: the verifier may yet
            // revoke chunks of it, and only a mount that opened it marked raises events then.
            if backing.is_fully_cached() && backing.is_verified() {
                info!(
                    "fanotify: blob {} is already fully cached; leaving it unmarked so the \
                     kernel can read it ahead",
                    backing.blob.blob_info().blob_id()
                );
                continue;
            }
            // Named by the blob, not by `blob_path`: the mark goes on the cache file's own
            // descriptor, and the device path above is its hardlink.
            backing
                .set_mark(self.fan_fd.as_raw_fd(), libc::FAN_MARK_ADD)
                .map_err(|e| {
                    std::io::Error::other(format!(
                        "fanotify_mark on blob {} (device file {:?}) failed: {}",
                        backing.blob.blob_info().blob_id(),
                        blob_path,
                        e
                    ))
                })?;
            backing.armed.store(true, Ordering::Release);
        }
        Ok(())
    }

    /// Drop a blob's mark once its cache holds every byte.
    ///
    /// Two different things make this safe, and it is worth keeping them apart:
    ///
    /// * Against a revocation: the caller still holds the blob's `io_lock` **shared**, and
    ///   revocation takes it exclusively, so bytes cannot be punched out from under a blob we
    ///   are in the middle of unmarking.
    /// * Against a *concurrent fetch* on another worker, the lock gives nothing -- it is shared,
    ///   so those workers hold it too. What rules that race out is the storage layer's ordering:
    ///   a chunk's bytes are pwritten before its ready bit is set (`persist_chunk_data` in
    ///   `storage/src/cache/cachedfile.rs`), and `is_all_data_ready` is exactly "no referenced
    ///   chunk is still not-ready". So such a blob cannot have a write of file data still in
    ///   flight, and unmarking it cannot expose an unfilled hole as file data.
    ///
    /// Failure is logged and swallowed. The mark staying on is the status quo, not a hazard, and
    /// a read that has just been served correctly must not be turned into a denial because an
    /// optimisation could not be applied.
    fn disarm_if_complete(&self, backing: &BlobBacking) {
        if !backing.armed.load(Ordering::Acquire)
            || !backing.is_fully_cached()
            || !backing.is_verified()
        {
            return;
        }
        // Whichever worker wins the swap issues the syscall; the rest return immediately.
        if backing
            .armed
            .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let blob_id = backing.blob.blob_info().blob_id();
        match backing.set_mark(self.fan_fd.as_raw_fd(), libc::FAN_MARK_REMOVE) {
            Ok(()) => info!(
                "fanotify: blob {} is fully cached; dropped its mark so later reads bypass \
                 the daemon entirely",
                blob_id
            ),
            Err(e) => {
                // Restore the hint. Believing a mark is armed when it is not merely costs a
                // revocation a redundant `FAN_MARK_ADD`; it re-marks unconditionally either
                // way, so neither value can strand a blob unmarked over punched-out bytes.
                backing.armed.store(true, Ordering::Release);
                warn!(
                    "fanotify: could not drop the mark on blob {}: {}",
                    blob_id, e
                );
            }
        }
    }

    /// Put the blob's mark back unconditionally, before any of its cached bytes stop being
    /// ready: an unmarked blob raises no event, so the kernel would read them unfilled.
    /// `FAN_MARK_ADD` on a marked inode is a no-op, so this never consults [`BlobBacking::armed`].
    fn rearm(&self, backing: &BlobBacking) -> Result<()> {
        backing
            .set_mark(self.fan_fd.as_raw_fd(), libc::FAN_MARK_ADD)
            .map(|()| backing.armed.store(true, Ordering::Release))
            .inspect_err(|e| {
                warn!(
                    "fanotify: cannot re-arm the mark on blob {}: {e}; leaving its cached bytes \
                     in place",
                    backing.blob.blob_info().blob_id()
                )
            })
    }

    /// Whether this blob's chunks may be revoked under the live mount: only if that mount
    /// opened the blob while it was marked, as recorded by [`Self::mount`]. The kernel decides
    /// when it opens a file whether reads of it raise pre-content events at all, so a mark
    /// added later would not stop the mount reading a revoked chunk as a hole.
    fn can_revoke(&self, backing: &BlobBacking) -> bool {
        let recorded = std::fs::read_to_string(marked_mount_record(&backing.cache_path));
        match (recorded, mount_unique_id(&self.mountpoint)) {
            (Ok(recorded), Ok(live)) => recorded.trim() == live.to_string(),
            _ => false,
        }
    }

    /// Whether a chunk of this blob may be punched out now: [`Self::can_revoke`], and no other
    /// live mount serves the cache file. A punched chunk must be re-marked on every group that
    /// serves the file, and this handler can re-mark only its own: another group whose mark is
    /// already dropped, or a mount that opened the file unmarked, would read the hole as
    /// zeros. Call it with the mount registry locked.
    fn may_punch(&self, backing: &BlobBacking) -> bool {
        if !self.can_revoke(backing) {
            return false;
        }
        let others = mount_unique_id(&self.mountpoint)
            .and_then(|own| other_live_mounts(&backing.cache_path, own));
        match others {
            Ok(others) if others.is_empty() => true,
            Ok(others) => {
                warn!(
                    "fanotify: not revoking chunks of blob {}: its cache file is also served by                      {others:?}",
                    backing.blob.blob_info().blob_id()
                );
                false
            }
            Err(e) => {
                warn!(
                    "fanotify: not revoking chunks of blob {}: cannot tell which mounts serve                      its cache file: {e}",
                    backing.blob.blob_info().blob_id()
                );
                false
            }
        }
    }

    /// Enter the live mount at the mountpoint in the mount registry of every blob, for a
    /// handler that serves a mount it did not make (a takeover, or a heal over a live mount).
    /// A failure leaves the mount unregistered, which only keeps others from punching less
    /// often than they could: an entry that cannot be made is logged.
    pub(crate) fn enter_live_mount(&self) {
        let id = match mount_unique_id(&self.mountpoint) {
            Ok(id) => id,
            Err(e) => {
                warn!(
                    "fanotify: cannot identify the mount at {}: {e}; it is not in the mount \
                     registry of its blobs",
                    self.mountpoint.display()
                );
                return;
            }
        };
        for backing in &self.blob_backings {
            let entry = lock_mount_registry(&backing.cache_path).and_then(|_registry| {
                hold_mount_entry(&backing.cache_path, &id.to_string(), &self.mountpoint)
            });
            match entry {
                Ok(file) => *backing.mount_entry.lock().unwrap() = Some(file),
                Err(e) => warn!(
                    "fanotify: cannot enter {} in the mount registry of {:?}: {e}",
                    self.mountpoint.display(),
                    backing.cache_path
                ),
            }
        }
    }

    /// Whether every chunk marked ready in the cache of `blob_id` has been checked against its
    /// digest and the cache file has not been written since but by validating fills.
    pub fn is_blob_verified(&self, blob_id: &str) -> bool {
        self.blob_backings
            .iter()
            .find(|b| b.blob.blob_info().blob_id() == blob_id)
            .is_some_and(|b| b.is_verified())
    }

    /// Start a thread that checks, once per cache file, the chunks found already marked ready
    /// against the bootstrap's digests: fills are validated as they happen, but a cache file
    /// filled before (or by a non-validating opener) was not. Runs at idle CPU and I/O priority
    /// while the workers keep serving, and stops with them. Start it after [`Self::mount`].
    ///
    /// A failing chunk is revoked under the exclusive `io_lock`: the mark is re-armed, the
    /// storage layer clears its ready bit and punches it out while holding it pending, so no
    /// fill can mark it ready over the hole, and the mounted files that use it are dropped from
    /// the page cache, which would otherwise keep serving what was read before. The next read
    /// fetches it again through the validating fill. When the mount opened the blob unmarked
    /// ([`Self::can_revoke`]), the chunk cannot be revoked: it is reported, counted, and the
    /// blob stays unverified until it is mounted again.
    pub(crate) fn spawn_verifier(self: &Arc<Self>) -> Result<std::thread::JoinHandle<()>> {
        let handler = self.clone();
        std::thread::Builder::new()
            .name("fanotify-verify".to_string())
            .spawn(move || {
                lower_thread_priority();
                for backing in &handler.blob_backings {
                    if let Err(e) = handler.verify_blob(backing) {
                        warn!(
                            "fanotify: cannot verify the cache of blob {}: {}",
                            backing.blob.blob_info().blob_id(),
                            e
                        );
                    }
                }
            })
    }

    fn verify_blob(&self, backing: &BlobBacking) -> Result<()> {
        let Some(obj) = backing.blob.blob().get_blob_object() else {
            return Ok(());
        };
        if obj.is_data_verified() {
            return Ok(());
        }
        let stop = || !self.active.load(Ordering::Acquire) || self.is_failed();
        let mut users: Option<HashMap<u32, Vec<PathBuf>>> = None;
        let mut revoke = |chunk: &dyn BlobChunkInfo| -> nydus_storage::StorageResult<bool> {
            // Held through the punch, so no other mount of the file starts meanwhile.
            let _registry = lock_mount_registry(&backing.cache_path)
                .map_err(|e| nydus_storage::StorageError::cache_io("lock the mount registry", e))?;
            if !self.may_punch(backing) {
                return Ok(false);
            }
            let users = match &mut users {
                Some(users) => users,
                None => users.insert(self.chunk_users(backing).map_err(|e| {
                    nydus_storage::StorageError::cache_io("find the files a chunk belongs to", e)
                })?),
            };
            let _revoking = backing.io_lock.write().map_err(|_| {
                nydus_storage::StorageError::InvalidState("blob io lock poisoned".to_string())
            })?;
            self.rearm(backing)
                .map_err(|e| nydus_storage::StorageError::cache_io("re-arm a blob's mark", e))?;
            obj.revoke_chunk(chunk.id())?;
            for path in users.get(&chunk.id()).into_iter().flatten() {
                drop_page_cache(&self.mountpoint.join(path));
            }
            Ok(true)
        };
        match obj.verify_ready_chunks(&stop, &mut revoke) {
            Ok(true) => {
                info!(
                    "fanotify: checked every cached chunk of blob {} against its digest",
                    backing.blob.blob_info().blob_id()
                );
                // `arm()` kept the blob marked until now if it was complete but unchecked.
                if let Ok(_serving) = backing.io_lock.read() {
                    self.disarm_if_complete(backing);
                }
                Ok(())
            }
            Ok(false) | Err(nydus_storage::StorageError::Unsupported) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Start filling the chunks the files at `paths` (absolute in the image, in the order a
    /// container first read them) map, ahead of the reads, once the mount is up.
    ///
    /// The warm-up never reads the group or answers an event. It fills through the same
    /// validating `fetch_range_uncompressed` as the event path, under the blob's shared
    /// `io_lock`, so a reader that meets a chunk it is filling waits for that fill. It ends at
    /// the first range after the handler stops or fails; a fill error is logged and skipped, and
    /// only a panic fails the handler, as on the event path.
    pub(crate) fn spawn_warm_up(
        self: &Arc<Self>,
        paths: Vec<String>,
    ) -> Result<std::thread::JoinHandle<()>> {
        let handler = self.clone();
        std::thread::Builder::new()
            .name("fanotify-warmup".to_string())
            .spawn(move || handler.warm_up(&paths))
    }

    fn warm_up(&self, paths: &[String]) {
        let plan = match self.warm_up_plan(paths) {
            Ok(plan) => plan,
            Err(e) => {
                warn!("fanotify: no warm-up for {:?}: {e}", self.mountpoint);
                return;
            }
        };
        let (mut bytes, mut failures) = (0u64, 0u64);
        let mut reported = std::collections::HashSet::new();
        for (index, offset, len) in plan {
            if !self.active.load(Ordering::Acquire) || self.is_failed() {
                break;
            }
            let backing = &self.blob_backings[index];
            let Some(obj) = backing.blob.blob().get_blob_object() else {
                continue;
            };
            // One warm-up fill node-wide, so daemons starting together do not decode at once.
            let _one = WARM_UP_GATE.lock().unwrap_or_else(|e| e.into_inner());
            let Ok(_serving) = backing.io_lock.read() else {
                break;
            };
            match nydus_utils::panic_policy::contain(|| obj.fetch_range_uncompressed(offset, len)) {
                // Filled or found ready: both count as warmed bytes.
                Ok(Ok(_)) => {
                    bytes += len;
                    self.disarm_if_complete(backing);
                }
                Ok(Err(e)) => {
                    failures += 1;
                    if reported.insert(index) {
                        debug!(
                            "fanotify: warm-up of blob {} at {offset:#x}+{len:#x} failed: {e}",
                            backing.blob.blob_info().blob_id()
                        );
                    }
                }
                Err(_) => {
                    self.fail(&"a warm-up fill panicked");
                    break;
                }
            }
        }
        WARM_UP_BYTES.fetch_add(bytes, Ordering::Relaxed);
        WARM_UP_FAILURES.fetch_add(failures, Ordering::Relaxed);
        info!(
            "fanotify: warm-up of {:?} filled {bytes} bytes, {failures} ranges failed",
            self.mountpoint
        );
    }

    /// The chunk ranges the regular files at `paths` map, as `(backing index, offset, length)`:
    /// blobs in the order the paths first reach them, each blob's ranges by offset, adjacent
    /// chunks joined up to [`WARM_UP_RANGE`]. Paths not in the image are skipped, and a file
    /// reached twice (a hardlink) is counted once.
    fn warm_up_plan(&self, paths: &[String]) -> Result<Vec<(usize, u64, u64)>> {
        let (rs, _) = RafsSuper::load_from_file(
            &self.bootstrap_path,
            Arc::new(nydus_api::ConfigV2::default()),
            false,
        )?;
        let backing_of: Vec<Option<usize>> = rs
            .superblock
            .get_blob_infos()
            .iter()
            .map(|b| {
                self.blob_backings
                    .iter()
                    .position(|k| k.blob.blob_info().blob_id() == b.blob_id())
            })
            .collect();
        let mut order = Vec::new();
        let mut chunks: HashMap<usize, Vec<(u64, u64)>> = HashMap::new();
        let mut seen = std::collections::HashSet::new();
        let root = rs.get_extended_inode(rs.superblock.root_ino(), false)?;
        for path in paths {
            // Resolved one component at a time from the root: `ino_from_path` returns an inode
            // number `get_extended_inode` does not take for RAFS v6.
            let Some(inode) =
                Path::new(path)
                    .components()
                    .try_fold(root.clone(), |node, c| match c {
                        std::path::Component::RootDir => Some(node),
                        std::path::Component::Normal(name) => node.get_child_by_name(name).ok(),
                        _ => None,
                    })
            else {
                continue;
            };
            let ino = inode.ino();
            if !inode.is_reg() || !seen.insert(ino) {
                continue;
            }
            for idx in 0..inode.get_chunk_count() {
                let chunk = inode.get_chunk_info(idx)?;
                let Some(&Some(index)) = backing_of.get(chunk.blob_index() as usize) else {
                    continue;
                };
                if !order.contains(&index) {
                    order.push(index);
                }
                chunks.entry(index).or_default().push((
                    chunk.uncompressed_offset(),
                    chunk.uncompressed_size() as u64,
                ));
            }
        }
        let mut plan = Vec::new();
        for index in order {
            let mut ranges = chunks.remove(&index).unwrap_or_default();
            ranges.sort_unstable();
            let mut current: Option<(u64, u64)> = None;
            for (offset, len) in ranges {
                current = match current {
                    Some((start, end))
                        if offset <= end && offset + len - start <= WARM_UP_RANGE =>
                    {
                        Some((start, end.max(offset + len)))
                    }
                    Some((start, end)) => {
                        plan.push((index, start, end - start));
                        Some((offset, offset + len))
                    }
                    None => Some((offset, offset + len)),
                };
            }
            if let Some((start, end)) = current {
                plan.push((index, start, end - start));
            }
        }
        Ok(plan)
    }

    /// The mounted files, relative to the mountpoint, that read each chunk of `backing`'s blob.
    fn chunk_users(&self, backing: &BlobBacking) -> Result<HashMap<u32, Vec<PathBuf>>> {
        crate::contain_parse(
            || self.walk_chunk_users(backing),
            || std::io::Error::other("fanotify: the bootstrap parser panicked walking chunk users"),
        )
    }

    fn walk_chunk_users(&self, backing: &BlobBacking) -> Result<HashMap<u32, Vec<PathBuf>>> {
        let (rs, _) = RafsSuper::load_from_file(
            &self.bootstrap_path,
            Arc::new(nydus_api::ConfigV2::default()),
            false,
        )?;
        let blob_id = backing.blob.blob_info().blob_id();
        let Some(blob_index) = rs
            .superblock
            .get_blob_infos()
            .iter()
            .position(|b| b.blob_id() == blob_id)
        else {
            return Ok(HashMap::new());
        };
        let mut users: HashMap<u32, Vec<PathBuf>> = HashMap::new();
        let root = rs.get_extended_inode(rs.superblock.root_ino(), false)?;
        let mut pending = vec![(PathBuf::new(), root)];
        while let Some((path, inode)) = pending.pop() {
            if inode.is_dir() {
                for idx in 0..inode.get_child_count() {
                    let child = inode.get_child_by_index(idx)?;
                    // The bootstrap is untrusted: a name must stay one component under the mount.
                    let name = child.name();
                    if !matches!(
                        Path::new(&name).components().collect::<Vec<_>>().as_slice(),
                        [std::path::Component::Normal(_)]
                    ) {
                        continue;
                    }
                    pending.push((path.join(name), child));
                }
            } else if inode.is_reg() {
                for idx in 0..inode.get_chunk_count() {
                    let chunk = inode.get_chunk_info(idx)?;
                    if chunk.blob_index() as usize == blob_index {
                        users.entry(chunk.id()).or_default().push(path.clone());
                    }
                }
            }
        }
        Ok(users)
    }

    /// Blobs whose cache may serve data not checked against its digests, which keeps a mount
    /// out of the page cache sharing domain.
    fn unverified_blobs(&self) -> Vec<String> {
        self.blob_backings
            .iter()
            .filter(|b| !b.is_served_verified())
            .map(|b| b.blob.blob_info().blob_id())
            .collect()
    }

    /// Mount the EROFS filesystem after all marks are in place.
    ///
    /// This must be called **after** `new()`, **after** `arm()`, and **after** the workers start.
    ///
    /// A mountpoint that already carries a live mount is left alone, and that is the whole
    /// point rather than a shortcut. When a handler is rebuilt for an image whose kernel mount
    /// survived -- the "healed in place" path, where the supervisor deliberately stops the old
    /// daemon *without* unmounting so live container overlays are not torn away -- the marks
    /// armed above are on the same `.blob.data` cache inodes the existing mount already reads
    /// through. Mounting again would stack a second EROFS on the same target: new opens would
    /// see the fresh mount, the old one would stay pinned with no way to reach it, and every
    /// subsequent rebuild would add another layer. Nothing unmounts them, because the
    /// reconciler will not tear down a directory whose mount is still active, so the stack only
    /// ever grows. Observed 578 deep on one production mountpoint before this guard existed.
    pub fn mount(&self) -> Result<()> {
        if is_mounted_at(&self.mountpoint) {
            info!(
                "fanotify: {} is already mounted; re-armed the marks over the live EROFS mount \
                 instead of stacking a second one",
                self.mountpoint.display()
            );
            self.enter_live_mount();
            return Ok(());
        }
        // Every mount of a cache file is entered in its mount registry before it opens the file,
        // under the registry lock a revocation holds through its punch. So a revocation either
        // finishes first, and the blob is found incomplete or unverified below (from the shared
        // bitmap, so also when another process revoked) and marked, or sees this mount and
        // punches nothing.
        let mut caches: Vec<&Path> = self
            .blob_backings
            .iter()
            .map(|b| b.cache_path.as_path())
            .collect();
        caches.sort_unstable();
        caches.dedup();
        let _registries = caches
            .iter()
            .map(|cache| lock_mount_registry(cache))
            .collect::<Result<Vec<_>>>()?;
        for backing in &self.blob_backings {
            let complete = backing.is_fully_cached() && backing.is_verified();
            if !backing.armed.load(Ordering::Acquire) && !complete {
                self.rearm(backing)?;
            }
        }
        static PENDING: AtomicU64 = AtomicU64::new(0);
        let pending = format!(
            "pending-{}-{}",
            std::process::id(),
            PENDING.fetch_add(1, Ordering::Relaxed)
        );
        // A mount that did not happen leaves no entry behind.
        let forget_pending = |entries: Vec<File>| {
            drop(entries);
            for backing in &self.blob_backings {
                let _ = std::fs::remove_file(mount_entry_path(&backing.cache_path, &pending));
            }
        };
        let mut entries = Vec::with_capacity(self.blob_backings.len());
        for backing in &self.blob_backings {
            // Prunes the entries of mounts that are gone, so they do not pile up.
            let _ = other_live_mounts(&backing.cache_path, u64::MAX);
            match hold_mount_entry(&backing.cache_path, &pending, &self.mountpoint) {
                Ok(entry) => entries.push(entry),
                Err(e) => {
                    forget_pending(entries);
                    return Err(e);
                }
            }
        }
        let share = self.inode_share_domain.as_deref().filter(|domain| {
            let unverified = self.unverified_blobs();
            let refused = inode_share_refusal(
                bootstrap_has_fingerprints(&self.bootstrap_path),
                &unverified,
            );
            crate::erofs_ishare::record_mount(match &refused {
                None => crate::erofs_ishare::MountOutcome::Shared,
                Some((outcome, _)) => *outcome,
            });
            if let Some((_, reason)) = &refused {
                info!(
                    "fanotify: mounting {} without page cache sharing (domain {domain}): {reason}",
                    self.mountpoint.display()
                );
            }
            refused.is_none()
        });
        if let Err(e) = mount_erofs(
            &self.bootstrap_path,
            &self.device_blobs,
            &self.mountpoint,
            share,
        ) {
            forget_pending(entries);
            return Err(e);
        }
        // Record, per blob, that this mount opened it marked, so that this handler and any that
        // takes the mount over may revoke its chunks; a blob it opened unmarked has none.
        let id = mount_unique_id(&self.mountpoint);
        for (backing, entry) in self.blob_backings.iter().zip(entries) {
            // An entry left pending still counts while this handler holds it.
            if let Ok(id) = &id
                && let Err(e) = std::fs::rename(
                    mount_entry_path(&backing.cache_path, &pending),
                    mount_entry_path(&backing.cache_path, &id.to_string()),
                )
            {
                warn!(
                    "fanotify: cannot name the mount registry entry of {:?}: {e}",
                    backing.cache_path
                );
            }
            *backing.mount_entry.lock().unwrap() = Some(entry);
        }
        match id {
            Ok(id) => {
                for backing in &self.blob_backings {
                    let record = marked_mount_record(&backing.cache_path);
                    if backing.armed.load(Ordering::Acquire) {
                        if let Err(e) = write_atomically(&record, id.to_string().as_bytes()) {
                            warn!("fanotify: cannot record the mount of {record:?}: {e}");
                        }
                    } else {
                        let _ = std::fs::remove_file(&record);
                    }
                }
            }
            Err(e) => warn!(
                "fanotify: cannot identify the mount at {}: {e}; its cached chunks cannot be \
                 revoked",
                self.mountpoint.display()
            ),
        }
        Ok(())
    }

    /// Number of worker threads.
    pub fn working_threads(&self) -> usize {
        self.threads
    }

    /// Signal all workers to stop and wait until they have exited, then deny
    /// any permission events still queued on the group.
    ///
    /// Between worker quiesce and the eventual close of the group fd, readers
    /// that raise new pre-content events would block in `D` state with nobody
    /// draining the queue. Answering the residue with `FAN_DENY_ERRNO(EIO)`
    /// converts that hang into an honest read error; whatever races in after
    /// the drain fails open when the fd finally closes, which is the kernel's
    /// own fallback semantic.
    pub fn stop(&self) {
        self.stop_workers();
        self.drain_deny_pending();
    }

    /// [`stop`](Self::stop) with a [`seal`](Self::seal) between stopping the workers and the
    /// drain, so events raised during the seal's flush are denied too rather than left for the
    /// group's release to allow.
    pub fn stop_and_seal(&self) {
        self.stop_workers();
        self.seal();
        self.drain_deny_pending();
    }

    /// Seal every blob's cache after [`stop`](Self::stop) or [`stop_workers`](Self::stop_workers),
    /// so a later boot trusts what it holds (`BlobObject::seal`). A failed handler seals
    /// nothing: whatever failed may have left its caches half-updated, and an unsealed cache
    /// is only rechecked. Never call it from `Drop`, nor for a handler a heal or takeover
    /// suspends: its successor serves the same caches.
    pub fn seal(&self) {
        #[cfg(test)]
        if let Some(hook) = self.before_seal.lock().unwrap().take() {
            hook();
        }
        if self.is_failed() {
            return;
        }
        for backing in &self.blob_backings {
            let blob_id = backing.blob.blob_info().blob_id();
            // Excludes the verifier's revocations; fills are ordered by the chunk map itself.
            let Ok(_sealing) = backing.io_lock.write() else {
                warn!("fanotify: not sealing the cache of blob {blob_id}: its io lock is poisoned");
                continue;
            };
            let Some(obj) = backing.blob.blob().get_blob_object() else {
                continue;
            };
            match obj.seal() {
                Ok(()) | Err(nydus_storage::StorageError::Unsupported) => {}
                Err(e) => warn!(
                    "fanotify: cannot seal the cache of blob {blob_id}: {e}; it is rechecked \
                     after a reboot"
                ),
            }
        }
    }

    /// Signal all workers to stop and wait until they have exited, leaving queued events for a
    /// successor handler on the same group. Every event a worker read has been answered by then:
    /// a worker answers its whole batch before it looks at the stop signal. Idempotent.
    pub fn stop_workers(&self) {
        if self.active.swap(false, Ordering::AcqRel) {
            let _ = self.waker.wake();
            self.barrier.wait();
        }
        for worker in std::mem::take(&mut *self.workers.lock().unwrap()) {
            let _ = worker.join();
        }
    }

    /// Undo [`stop_workers`](Self::stop_workers), so newly spawned workers run again.
    pub(crate) fn reactivate(&self) {
        self.active.store(true, Ordering::Release);
    }

    /// Keep the worker threads running [`run_loop`](Self::run_loop), for `stop_workers` to join.
    pub(crate) fn add_workers(
        &self,
        workers: impl IntoIterator<Item = std::thread::JoinHandle<()>>,
    ) {
        self.workers.lock().unwrap().extend(workers);
    }

    /// Configuration and blob id of each device's cache, for collecting them with
    /// `BLOB_FACTORY.gc` once this handler is dropped.
    pub(crate) fn cache_keys(&self) -> &[(Arc<nydus_api::ConfigV2>, String)] {
        &self.cache_keys
    }

    /// Answer every event still readable on the (non-blocking) group fd with
    /// `FAN_DENY_ERRNO(EIO)` and close its fd. Best-effort: stops at `EAGAIN`
    /// or any read error.
    ///
    /// Public because teardown needs to keep the queue drained between unmount
    /// attempts — see `ServiceController::unregister_fanotify_handler`.
    pub fn drain_deny_pending(&self) {
        let mut buf = vec![0u8; EVENT_BUF_SIZE];
        let mut denied = 0usize;
        loop {
            // SAFETY: `buf` is writable for `buf.len()` bytes and the group fd is owned by `self`.
            let n = unsafe {
                libc::read(
                    self.fan_fd.as_raw_fd(),
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                )
            };
            if n <= 0 {
                break;
            }
            denied += self.deny_events_in_buffer(&buf[..n as usize]);
        }
        if denied > 0 {
            warn!(
                "fanotify: denied {} pending pre-content event(s) during shutdown",
                denied
            );
        }
    }

    /// Answer `event_fd` with `FAN_DENY_ERRNO(EIO)` and close it; no-op for `FAN_NOFD`.
    fn deny_event_fd(&self, event_fd: RawFd) {
        if event_fd < 0 {
            return;
        }
        self.write_response(event_fd, fan_deny_errno(libc::EIO));
        // SAFETY: `event_fd` is an event descriptor (checked non-negative above) owned by the
        // caller, who hands it over to be answered and closed exactly once here.
        unsafe {
            libc::close(event_fd);
        }
    }

    /// Deny and close every parsable event in `buf`, returning how many were answered.
    ///
    /// Shared by the shutdown drain and by [`process_event_buffer`](Self::process_event_buffer)'s
    /// structural-failure path.
    fn deny_events_in_buffer(&self, buf: &[u8]) -> usize {
        let mut denied = 0usize;
        for_each_parsable_event(buf, |meta, _| {
            let event_fd = meta.fd as RawFd;
            if event_fd >= 0 {
                self.deny_event_fd(event_fd);
                denied += 1;
            }
        });
        denied
    }

    /// Get a clone of the underlying fanotify fd for upgrade/restore paths.
    ///
    /// Duplicated with `F_DUPFD_CLOEXEC` (plain `dup(2)` clears close-on-exec) so the
    /// copy cannot leak into spawned children such as `modprobe` or `nydus-image`;
    /// the upgrade path passes it explicitly via `SCM_RIGHTS` instead.
    pub fn get_file(&self) -> Result<File> {
        let raw = self.fan_fd.as_raw_fd();
        // SAFETY: `F_DUPFD_CLOEXEC` duplicates the live group fd owned by `self`; the result is
        // checked below.
        let fd = unsafe { libc::fcntl(raw, libc::F_DUPFD_CLOEXEC, 0) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `fcntl` returned a new descriptor (checked non-negative above) that nothing else
        // owns.
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    /// Get the EROFS mountpoint path.
    pub fn mountpoint(&self) -> &Path {
        &self.mountpoint
    }

    /// Get the blob staging directory (bootstrap + sparse `blob_*` files).
    ///
    /// Used by the hot-upgrade path to record where to re-derive device files when rebuilding the
    /// handler around a preserved fanotify fd.
    pub fn blob_dir(&self) -> &Path {
        &self.blob_dir
    }

    /// Whether a worker hit a fatal error or panicked. A failed handler answers every event
    /// with `FAN_DENY_ERRNO(EIO)` until [`stop`](Self::stop); the owning daemon reports itself
    /// unhealthy so the supervisor can replace it.
    pub fn is_failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }

    /// Mark the handler failed: every worker stops serving and denies whatever arrives.
    ///
    /// Serving on is not an option after any of the causes. A `FAN_Q_OVERFLOW` means the kernel
    /// already fail-opened events, so the stream is known to have holes; a panic or a poisoned
    /// lock means state shared by all workers may be half-updated. Denying rather than exiting
    /// keeps the queue drained, so no reader waits in `D` state for the supervisor's restart.
    pub(crate) fn fail(&self, reason: &dyn std::fmt::Display) {
        if !self.failed.swap(true, Ordering::AcqRel) {
            error!(
                "fanotify: handler for {:?} failed ({}); denying every further event until it \
                 is replaced",
                self.mountpoint, reason
            );
        }
    }

    /// Run [`run_loop_inner`](Self::run_loop_inner) with panics contained to this handler.
    fn run_contained(&self) -> Result<()> {
        nydus_utils::panic_policy::contain(|| self.run_loop_inner()).unwrap_or_else(|_| {
            Err(std::io::Error::other(
                "fanotify worker panicked while handling events",
            ))
        })
    }

    /// Run the fanotify event loop on a single worker thread.
    ///
    /// Blocks until `stop()` is called or an unrecoverable error occurs.
    ///
    /// A fatal error or panic fails the whole handler (see [`fail`](Self::fail)), and the worker
    /// carries on denying events until `stop()`. Only an error in that denying loop too, such as
    /// a broken poller, ends the worker early.
    ///
    /// Every exit path participates in the shutdown barrier. The barrier is sized `threads + 1`
    /// and [`stop`](Self::stop) blocks on it, so a worker that returned without waiting would
    /// deadlock `stop()` forever (and, because the singleton calls `stop()` while holding its
    /// handlers mutex, wedge every subsequent register/unregister daemon-wide).
    pub fn run_loop(&self) -> Result<()> {
        let result = self.run_contained();
        if let Err(ref e) = result {
            self.fail(e);
            // The error may have cut a drain short, and the registration is edge-triggered:
            // answer what is already queued before waiting for the next edge.
            self.drain_deny_pending();
            if self.active.load(Ordering::Acquire)
                && let Err(e) = self.run_contained()
            {
                error!(
                    "fanotify: worker for {:?} cannot keep denying events ({}); parking on the \
                     shutdown barrier",
                    self.mountpoint, e
                );
            }
        }
        // Cascade the wake so a sibling still in `poll` sees a `stop()` this worker consumed.
        let _ = self.waker.wake();
        self.barrier.wait();
        result
    }

    fn run_loop_inner(&self) -> Result<()> {
        let mut events = Events::with_capacity(MAX_EVENTS_PER_POLL);
        let mut buf = vec![0u8; EVENT_BUF_SIZE];
        // The registration is edge-triggered, and events queued while no worker ran (before a
        // takeover, or while suspended) may have had their edge consumed already.
        self.drain_events(&mut buf)?;

        loop {
            // Only a panic inside `Poll::poll` itself can poison this lock; the poller holds no
            // state of ours, so it can still drain events once the handler is marked failed.
            let mut poller = self.poller.lock().unwrap_or_else(|poisoned| {
                self.fail(&"poller lock poisoned");
                poisoned.into_inner()
            });
            let polled = poller.poll(&mut events, None);
            drop(poller);
            match polled {
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => {
                    warn!("fanotify: poll failed: {}", e);
                    return Err(e);
                }
            }

            for event in events.iter() {
                if event.is_error() {
                    error!("fanotify: error event on poll");
                    continue;
                }
                match event.token() {
                    Token(TOKEN_EVENT_FANOTIFY) if event.is_readable() => {
                        self.drain_events(&mut buf)?;
                    }
                    Token(TOKEN_EVENT_WAKER) if !self.active.load(Ordering::Acquire) => {
                        return Ok(());
                    }
                    _ => {}
                }
            }
        }
    }

    /// Read and process all pending fanotify events in a non-blocking loop.
    ///
    /// The mio registration is edge-triggered, so this must keep reading until
    /// `EAGAIN` — returning early with events still queued would strand them until
    /// an unrelated new event re-arms the readiness edge.
    fn drain_events(&self, buf: &mut [u8]) -> Result<()> {
        loop {
            // SAFETY: `buf` is writable for `buf.len()` bytes and the group fd is owned by `self`.
            let n = unsafe {
                libc::read(
                    self.fan_fd.as_raw_fd(),
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                )
            };
            match n {
                0 => return Ok(()),
                n if n > 0 && self.is_failed() => {
                    self.deny_events_in_buffer(&buf[..n as usize]);
                }
                n if n > 0 => self.process_event_buffer(&buf[..n as usize])?,
                _ => {
                    let err = std::io::Error::last_os_error();
                    match err.raw_os_error() {
                        Some(libc::EINTR) => continue,
                        Some(libc::EAGAIN) => return Ok(()),
                        // Without FAN_REPORT_FD_ERROR the kernel fails the read()
                        // itself when it cannot allocate the per-event fd. fd/memory
                        // pressure is transient node sickness, not a broken group —
                        // killing the worker here would deadlock stop() and wedge the
                        // daemon (see run_loop). Back off briefly and retry so the
                        // still-queued permission events eventually get answered.
                        Some(libc::EMFILE) | Some(libc::ENFILE) | Some(libc::ENOMEM) => {
                            // Stay responsive to stop(): the waker can't reach us
                            // while we're off the poll loop.
                            if !self.active.load(Ordering::Acquire) {
                                return Ok(());
                            }
                            warn!(
                                "fanotify: transient {} reading events; retrying after backoff",
                                err
                            );
                            std::thread::sleep(std::time::Duration::from_millis(10));
                            continue;
                        }
                        _ => return Err(err),
                    }
                }
            }
        }
    }

    /// Walk the raw event buffer, dispatch each metadata record, and answer the permission event.
    ///
    /// Parse failures fall into two classes, and conflating them is a hang:
    ///
    /// * **Semantic** — the record is well-formed but unusable (no `FAN_EVENT_INFO_TYPE_RANGE`
    ///   record, unresolvable backing file). [`handle_event`](Self::handle_event) returns `Err`,
    ///   that one event is denied, and the walk continues with the rest of the batch.
    /// * **Structural** — the record boundary itself is untrustworthy (bad `vers`, bogus
    ///   `event_len`). The remainder of the buffer cannot be walked, so the batch is abandoned —
    ///   but every fd we can still account for is denied first. An event fd that is neither
    ///   answered nor closed leaves its reader blocked in `D` state until the whole group closes.
    fn process_event_buffer(&self, buf: &[u8]) -> Result<()> {
        let mut offset = 0usize;
        while offset + std::mem::size_of::<libc::fanotify_event_metadata>() <= buf.len() {
            // SAFETY: we verified the buffer has enough bytes; the event buffer is a `Vec<u8>` with no
            // alignment guarantee, so the record is copied out rather than referenced.
            let meta = unsafe {
                std::ptr::read_unaligned(
                    buf.as_ptr().add(offset) as *const libc::fanotify_event_metadata
                )
            };

            // fanotify(7) mandates checking the metadata version before consuming an
            // event; a mismatched kernel ABI must fail loudly, not be misparsed.
            //
            // The fd field is deliberately NOT touched on mismatch: with an unknown
            // layout the value at that offset may be garbage, and answering on (or
            // closing) an arbitrary descriptor — possibly one of our own — is worse
            // than leaving the event unanswered. A version mismatch is a wrong-kernel
            // condition that shows up on the very first event, not a mid-flight hazard.
            if meta.vers != libc::FANOTIFY_METADATA_VERSION {
                return Err(std::io::Error::other(format!(
                    "fanotify: metadata version {} != expected {}; kernel ABI mismatch",
                    meta.vers,
                    libc::FANOTIFY_METADATA_VERSION
                )));
            }

            // A `FAN_Q_OVERFLOW` record (fd == FAN_NOFD) means the kernel's event queue
            // filled and it DROPPED permission events. The kernel fail-opens what it
            // drops, so the readers behind those events have already been served
            // unfilled sparse holes as zeros — silent data corruption that we cannot
            // retroactively repair. There is nothing to answer here and no way to
            // recover the lost events, so surface it loudly and fail closed rather than
            // keep serving a stream we know has holes in it. `FAN_UNLIMITED_QUEUE` is
            // deliberately not set in `new()` so this safety valve stays reachable.
            if meta.fd == FAN_NOFD {
                let denied = self.deny_events_in_buffer(&buf[offset..]);
                error!(
                    "fanotify: kernel event queue overflowed (mask {:#x}) for mount {:?}; \
                     dropped pre-content events were fail-opened by the kernel and may have \
                     served zeros. Denied {} further event(s) in this batch and failing closed.",
                    meta.mask & FAN_Q_OVERFLOW,
                    self.mountpoint,
                    denied
                );
                return Err(std::io::Error::other(
                    "fanotify: event queue overflow; dropped permission events cannot be answered",
                ));
            }

            let meta_len = meta.event_len as usize;
            if meta_len < std::mem::size_of::<libc::fanotify_event_metadata>()
                || offset + meta_len > buf.len()
            {
                // The next record boundary is unknowable, so the rest of the buffer is
                // lost. This record's own fd is still trustworthy (the metadata version
                // checked out above), so answer it instead of stranding its reader, then
                // fail closed — a corrupt event stream must not be chewed on silently.
                self.deny_event_fd(meta.fd as RawFd);
                return Err(std::io::Error::other(format!(
                    "fanotify: bogus event_len {} at buffer offset {} (buffer {} bytes); \
                     denied the current event and abandoned the batch",
                    meta_len,
                    offset,
                    buf.len()
                )));
            }

            // Serve the event; the response reflects whether the content is now available.
            // The guard owns the event fd for exactly-once answering. A panic in
            // `handle_event` is contained per event, so it fails the handler and the rest of
            // this batch is still answered (denied); were anything else here to unwind, the
            // guard's Drop denies with EIO so the reader errors instead of hanging in D-state.
            let guard = EventFdGuard::new(self, meta.fd as RawFd);
            let raw = &buf[offset..offset + meta_len];
            let response = if self.is_failed() {
                fan_deny_errno(libc::EIO)
            } else {
                let served = nydus_utils::panic_policy::contain(|| self.handle_event(&meta, raw))
                    .unwrap_or_else(|_| {
                        self.fail(&"panic while serving a pre-content event");
                        Err(std::io::Error::other("fanotify: event handler panicked"))
                    });
                match served {
                    Ok(()) => FAN_ALLOW,
                    Err(e) => {
                        warn!("fanotify: failed to serve pre-content event: {}", e);
                        // Deny — never allow — so the reader gets an error instead of
                        // the unfetched hole's zeros. The errno is the most specific
                        // one we still hold (see `deny_errno_for`); EROFS flattens it
                        // to EIO for readers coming through the mount, but denying is
                        // what makes the read fail at all.
                        fan_deny_errno(deny_errno_for(&e))
                    }
                }
            };
            guard.finish(response);

            offset += meta_len;
        }
        Ok(())
    }

    /// Answer `event_fd` on this handler's group; see [`write_response`].
    fn write_response(&self, event_fd: RawFd, response: u32) {
        self.responses.record(response, self.is_failed());
        write_response(self.fan_fd.as_raw_fd(), event_fd, response);
    }

    /// Extract the trailing `FAN_EVENT_INFO_TYPE_RANGE` record from a raw event buffer, if present.
    ///
    /// Pure function over the event bytes so it can be unit-tested without a live fanotify fd.
    fn parse_range(raw_buf: &[u8]) -> Option<fanotify_event_info_range> {
        let mut cursor = std::mem::size_of::<libc::fanotify_event_metadata>();
        while cursor + std::mem::size_of::<fanotify_event_info_header>() <= raw_buf.len() {
            // SAFETY: bounds checked by the loop condition.
            let hdr = unsafe {
                std::ptr::read_unaligned(
                    raw_buf.as_ptr().add(cursor) as *const fanotify_event_info_header
                )
            };
            let hdr_len = hdr.len as usize;
            if hdr_len < std::mem::size_of::<fanotify_event_info_header>()
                || cursor + hdr_len > raw_buf.len()
            {
                break;
            }
            if hdr.info_type == FAN_EVENT_INFO_TYPE_RANGE
                && hdr_len >= std::mem::size_of::<fanotify_event_info_range>()
            {
                // SAFETY: verified the record is large enough for `fanotify_event_info_range`.
                return Some(unsafe {
                    std::ptr::read_unaligned(
                        raw_buf.as_ptr().add(cursor) as *const fanotify_event_info_range
                    )
                });
            }
            cursor += hdr_len;
        }
        None
    }

    /// Whether this handler serves `blob_id`, i.e. that blob's cache file is one of the EROFS
    /// devices behind the live mount.
    pub fn serves_blob(&self, blob_id: &str) -> bool {
        self.blob_backings
            .iter()
            .any(|b| b.blob.blob_info().blob_id() == blob_id)
    }

    /// Resolve a backing-file identity to the data blob serving it.
    fn find_backing(&self, dev: u64, ino: u64) -> Option<&BlobBacking> {
        self.blob_backings
            .iter()
            .find(|b| b.dev == dev && b.ino == ino)
    }

    /// Inspect a single event and, for `FAN_PRE_ACCESS`, fetch + materialize the requested range.
    ///
    /// Returns `Ok(())` when the content is present (or the event needs no fill); the caller maps
    /// that to `FAN_ALLOW` and any error to `FAN_DENY_ERRNO(EIO)`.
    fn handle_event(&self, meta: &libc::fanotify_event_metadata, raw_buf: &[u8]) -> Result<()> {
        // Only pre-access content events need filling; FAN_OPEN_PERM and friends are allowed.
        if (meta.mask & FAN_PRE_ACCESS) == 0 {
            return Ok(());
        }
        #[cfg(any(test, feature = "fault-injection"))]
        {
            let mut target = PANIC_ON_NEXT_EVENT.lock().unwrap();
            if target.as_deref() == Some(self.mountpoint.as_path()) {
                *target = None;
                drop(target);
                panic!("injected fanotify worker panic");
            }
        }
        let range = match Self::parse_range(raw_buf) {
            Some(r) => r,
            // Every 6.14+ pre-access read carries a RANGE record. An event
            // without one cannot be filled, and allowing it blind would let
            // the reader see unfilled sparse holes as zeros — the silent
            // corruption class this whole path exists to prevent. Deny loudly
            // instead (upstream v3 made the same call).
            None => {
                return Err(std::io::Error::other(
                    "pre-access event carries no range record; denying un-fillable access",
                ));
            }
        };
        // Defensive: `process_event_buffer` rejects `FAN_NOFD` before dispatching here, so
        // this should be unreachable. Kept because everything below dereferences the fd,
        // and a future second call site must not silently `fstat(-1)`.
        let event_fd = meta.fd as RawFd;
        if event_fd < 0 {
            return Ok(());
        }

        // Identify which blob's sparse file this event refers to. A match by (dev, ino) also
        // proves the blob's cache file *is* the EROFS-visible device file, so populating the
        // cache below makes the bytes visible to the kernel without an extra copy.
        let (dev, ino) = fd_identity(event_fd)?;
        let backing = match self.find_backing(dev, ino) {
            Some(b) => b,
            None => {
                // Unmanaged file (e.g. the fully-present bootstrap): nothing to fetch.
                trace!(
                    "fanotify: pre-access for unmanaged file dev={} ino={}, allowing",
                    dev, ino
                );
                return Ok(());
            }
        };

        let started = Instant::now();
        trace!(
            "fanotify: pre-access blob={} offset={} count={}",
            backing.blob.blob_info().blob_id(),
            range.offset,
            range.count
        );

        // Clamp the kernel-reported range to the blob's uncompressed size before
        // fetching. fanotify(7) documents pre-content ranges as block-aligned and
        // possibly extending beyond EOF (and page-cache large-folio work keeps
        // widening read granularity), while `get_chunks_uncompressed` hard-errors on
        // any range past the end — without the clamp a legitimate read of the last
        // partial block would be answered FAN_DENY_ERRNO(EIO).
        // A zero-length range (the kernel can deliver count == 0) has nothing to fill; it is not
        // pushed into the chunk resolver, whose behavior for empty ranges is not a contract.
        let Some(count) = fill_count(
            range.offset,
            range.count,
            backing.blob.blob_info().uncompressed_size(),
        ) else {
            return Ok(());
        };

        // Download and decompress the requested range into the sparse backing file.
        let obj = backing.blob.blob().get_blob_object().ok_or_else(|| {
            std::io::Error::other(format!(
                "fanotify: blob object unavailable for {}",
                backing.blob.blob_info().blob_id()
            ))
        })?;
        // Shared for the whole fetch: `fetch_range_uncompressed` both writes the bytes and
        // marks them ready, and an invalidation interleaved between those two steps would
        // leave the map promising data that was just punched away. Concurrent fetches of
        // other ranges (and of other blobs) are unaffected.
        let _serving = backing.io_lock.read().map_err(|_| {
            self.fail(&"blob io lock poisoned");
            std::io::Error::other("fanotify: blob io lock poisoned")
        })?;
        let outcome = obj.fetch_range_uncompressed(range.offset, count)?;
        record_event(outcome, started.elapsed());

        // That fetch may have been the one that completed the blob. Still under the shared
        // `io_lock`, so this cannot interleave with a revocation.
        self.disarm_if_complete(backing);

        Ok(())
    }
}

/// Where [`FanotifyHandler::mount`] records that the live mount opened a blob marked.
fn marked_mount_record(cache_path: &Path) -> PathBuf {
    let mut name = cache_path.as_os_str().to_owned();
    name.push(".marked-mount");
    PathBuf::from(name)
}

/// The entry `name` of the mount registry of the cache file `cache_path`.
///
/// Every mount that serves a cache file has an entry `<cache>.mount-<unique mount id>` holding
/// its mountpoint, kept locked shared by each handler serving that mount, and entered under
/// [`lock_mount_registry`] before the mount opens the file. A chunk punched out of the file
/// must be re-marked on every group that serves it, and a handler can re-mark only its own, so
/// a handler revokes only while no other mount is live ([`other_live_mounts`]). This assumes
/// every mount of the file is made by this code in one mount namespace: a mount made by a
/// release without the registry, or one in another namespace once its handler is gone, is not
/// seen. Both ways it can err keep chunks rather than punch them: a daemon that died without a
/// successor leaves its mount, and so its entry, live until the mount goes, and no other
/// handler revokes meanwhile.
fn mount_entry_path(cache_path: &Path, name: &str) -> PathBuf {
    let mut path = cache_path.as_os_str().to_owned();
    path.push(".mount-");
    path.push(name);
    PathBuf::from(path)
}

/// `flock(2)` on `file`, retried when interrupted.
fn flock(file: &File, operation: libc::c_int) -> Result<()> {
    loop {
        // SAFETY: `flock` only takes the descriptor of the open `file` and an integer.
        if unsafe { libc::flock(file.as_raw_fd(), operation) } == 0 {
            return Ok(());
        }
        let e = std::io::Error::last_os_error();
        if e.kind() != ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

/// Lock the mount registry of `cache_path` exclusively, until the returned file is dropped.
fn lock_mount_registry(cache_path: &Path) -> Result<File> {
    let mut path = cache_path.as_os_str().to_owned();
    path.push(".mounts.lock");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(PathBuf::from(path))?;
    flock(&file, libc::LOCK_EX)?;
    Ok(file)
}

/// Create or open the registry entry `name` of `cache_path` for the mount at `mountpoint`,
/// locked shared until the returned file is dropped. Call it with the registry locked.
fn hold_mount_entry(cache_path: &Path, name: &str, mountpoint: &Path) -> Result<File> {
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(mount_entry_path(cache_path, name))?;
    flock(&file, libc::LOCK_SH)?;
    (&file).write_all(mountpoint.as_os_str().as_encoded_bytes())?;
    Ok(file)
}

/// The entries of the mount registry of `cache_path` other than the mount `own` that are
/// live, removing the others. An entry is live while a handler holds it, or while the mount it
/// names is still at its mountpoint (a takeover before the successor holds it). Call it with
/// the registry locked.
fn other_live_mounts(cache_path: &Path, own: u64) -> Result<Vec<String>> {
    let (Some(dir), Some(file_name)) = (cache_path.parent(), cache_path.file_name()) else {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            format!("{cache_path:?} names no file in a directory"),
        ));
    };
    let mut prefix = file_name.to_owned();
    prefix.push(".mount-");
    let prefix = prefix.as_encoded_bytes();
    let own = own.to_string();
    let mut live = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(suffix) = name.as_encoded_bytes().strip_prefix(prefix) else {
            continue;
        };
        let suffix = String::from_utf8_lossy(suffix).into_owned();
        if suffix == own {
            continue;
        }
        if mount_entry_is_live(&entry.path(), &suffix)? {
            live.push(suffix);
        } else if let Err(e) = std::fs::remove_file(entry.path())
            && e.kind() != ErrorKind::NotFound
        {
            return Err(e);
        }
    }
    Ok(live)
}

fn mount_entry_is_live(path: &Path, name: &str) -> Result<bool> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    match flock(&file, libc::LOCK_EX | libc::LOCK_NB) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(true),
        Err(e) => return Err(e),
    }
    // Held by nobody: live while its mount is still at its mountpoint. A pending entry has no
    // id to tell its mount from a later one there (its daemon died, or the rename after the
    // mount failed), so any mount there keeps it.
    let mountpoint = std::fs::read(path)?;
    let mountpoint = Path::new(std::ffi::OsStr::from_bytes(&mountpoint));
    Ok(match name.parse::<u64>() {
        Ok(id) => mount_unique_id(mountpoint).is_ok_and(|live| live == id),
        Err(_) => is_mounted_at(mountpoint),
    })
}

/// The kernel's unique id (`STATX_MNT_ID_UNIQUE`) of the mount at `mountpoint`, which no later
/// mount reuses.
fn mount_unique_id(mountpoint: &Path) -> Result<u64> {
    const STATX_MNT_ID_UNIQUE: u32 = 0x4000;
    // `struct statx`: `stx_mask` at offset 0, `stx_mnt_id` at offset 144, 256 bytes in all.
    let mut buf = [0u64; 32];
    let path = std::ffi::CString::new(mountpoint.as_os_str().as_encoded_bytes())
        .map_err(|e| std::io::Error::new(ErrorKind::InvalidInput, e))?;
    // SAFETY: `path` is NUL-terminated and `buf` is a writable, 8-byte aligned 256-byte buffer,
    // the size of `struct statx`; both outlive the call.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_statx,
            libc::AT_FDCWD,
            path.as_ptr(),
            0,
            STATX_MNT_ID_UNIQUE,
            buf.as_mut_ptr(),
        )
    };
    if ret != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if (buf[0] as u32) & STATX_MNT_ID_UNIQUE == 0 {
        return Err(std::io::Error::from(ErrorKind::Unsupported));
    }
    Ok(buf[144 / 8])
}

/// Replace `path` with `data`, durably and atomically.
fn write_atomically(path: &Path, data: &[u8]) -> Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let mut f = File::create(&tmp)?;
    std::io::Write::write_all(&mut f, data)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

/// Drop the page cache of the mounted file at `path`, best effort. A file-backed EROFS file
/// keeps its own pages, which punching its bytes out of the backing device file does not
/// touch; pages a process has mapped stay until it unmaps them.
fn drop_page_cache(path: &Path) {
    let dropped = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .and_then(|f| {
            // SAFETY: `posix_fadvise` only takes integers; `f` is open for the call.
            match unsafe { libc::posix_fadvise(f.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED) } {
                0 => Ok(()),
                errno => Err(std::io::Error::from_raw_os_error(errno)),
            }
        });
    if let Err(e) = dropped {
        warn!(
            "fanotify: cannot drop the page cache of {}: {e}; it may keep serving a revoked \
             chunk until evicted",
            path.display()
        );
    }
}

/// Lower the calling thread to the lowest CPU priority and the idle I/O class, best effort.
fn lower_thread_priority() {
    const IOPRIO_WHO_PROCESS: libc::c_long = 1;
    const IOPRIO_CLASS_IDLE: libc::c_long = 3;
    const IOPRIO_CLASS_SHIFT: libc::c_long = 13;
    // SAFETY: both take integers only; on Linux, `who == 0` names the calling thread.
    unsafe {
        libc::setpriority(libc::PRIO_PROCESS, 0, 19);
        libc::syscall(
            libc::SYS_ioprio_set,
            IOPRIO_WHO_PROCESS,
            0,
            IOPRIO_CLASS_IDLE << IOPRIO_CLASS_SHIFT,
        );
    }
}

/// Have each backing's cache validate its fills against the digests `bootstrap`'s chunk table
/// records for that blob. Fails, and with it the handler's construction, when the chunk table
/// is inconsistent, disagrees with a blob's meta, or contradicts digests another bootstrap
/// supplied for a shared blob before: the fill path could not tell which bytes are right.
fn install_bootstrap_digests(
    bootstrap: &Path,
    config: &Arc<nydus_api::ConfigV2>,
    backings: &[BlobBacking],
) -> Result<()> {
    // `RafsError` keeps only its errno once converted, so the message is logged first.
    let log = |e: &nydus_rafs::RafsError| {
        warn!(
            "fanotify: no chunk digests from bootstrap {}: {e}",
            bootstrap.display()
        )
    };
    let (blobs, tables) = crate::contain_parse(
        || {
            let (rs, _) =
                RafsSuper::load_from_file(bootstrap, config.clone(), false).inspect_err(log)?;
            let tables = chunk_digest_tables(&rs).inspect_err(log)?;
            Ok::<_, std::io::Error>((rs.superblock.get_blob_infos(), tables))
        },
        || std::io::Error::other("fanotify: the bootstrap parser panicked reading chunk digests"),
    )?;
    for backing in backings {
        let info = backing.blob.blob_info();
        // A tarfs device is the layer's tar itself; nothing is ever filled into it.
        if info.features().is_tarfs() {
            continue;
        }
        let blob_id = info.blob_id();
        let index = blobs
            .iter()
            .position(|b| b.blob_id() == blob_id)
            .ok_or_else(|| {
                std::io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("fanotify: bootstrap has no blob {blob_id}"),
                )
            })?;
        match backing.blob.blob().add_chunk_digests(&tables[index]) {
            Ok(()) => {}
            // Only a `fanotify` cache validates its fills; any other keeps serving as it always
            // has, and never reports its data verified.
            Err(nydus_storage::StorageError::Unsupported) => warn!(
                "fanotify: blob {blob_id} is not in a fanotify cache; its fills are not validated"
            ),
            Err(e) => {
                warn!("fanotify: blob {blob_id}: bootstrap digests refused: {e}");
                return Err(e.into());
            }
        }
    }
    Ok(())
}

/// The number of bytes from `offset` of a pre-content event range of `count` bytes that lie in
/// a blob of `blob_size` uncompressed bytes, or `None` when there are none to fill.
pub(crate) fn fill_count(offset: u64, count: u64, blob_size: u64) -> Option<u64> {
    Some(count.min(blob_size.checked_sub(offset)?)).filter(|&c| c > 0)
}

/// The domain every entry names, or `None` if one names none or they disagree.
fn common_domain(domains: &[Option<String>]) -> Option<String> {
    match domains.first() {
        Some(Some(domain)) if domains.iter().all(|d| d.as_ref() == Some(domain)) => {
            Some(domain.clone())
        }
        _ => None,
    }
}

/// Write a permission response (`FAN_ALLOW` / `FAN_DENY_ERRNO`) for `event_fd` to `group`.
///
/// A response that never reaches the kernel leaves the accessing task blocked in
/// `D` state indefinitely, so `EINTR` is retried rather than dropped; any other
/// failure is logged loudly (there is no recovery — the fd is closed either way).
fn write_response(group: RawFd, event_fd: RawFd, response: u32) {
    let resp = fanotify_response {
        fd: event_fd,
        response,
    };
    // SAFETY: `fanotify_response` is a `#[repr(C)]` pair of 32-bit integers with no padding, so all
    // its bytes are initialized; the slice borrows the local `resp`.
    let resp_buf = unsafe {
        std::slice::from_raw_parts(
            &resp as *const fanotify_response as *const u8,
            std::mem::size_of::<fanotify_response>(),
        )
    };
    loop {
        // SAFETY: `resp_buf` is readable for its length and outlives the call.
        let ret = unsafe {
            libc::write(
                group,
                resp_buf.as_ptr() as *const libc::c_void,
                resp_buf.len(),
            )
        };
        if ret >= 0 {
            return;
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        // A kernel that rejects a specific DENY errno payload (EINVAL)
        // must still get *a* response, or the reader stalls in D-state
        // forever. Retry once with the always-valid EIO form. The guard
        // excludes FAN_ALLOW: a rejected allow must not be flipped into a
        // spurious read error.
        if err.raw_os_error() == Some(libc::EINVAL)
            && response != FAN_ALLOW
            && response != fan_deny_errno(libc::EIO)
        {
            warn!(
                "fanotify: kernel rejected deny response {:#x} for fd {}; retrying with EIO",
                response, event_fd
            );
            write_response(group, event_fd, fan_deny_errno(libc::EIO));
            return;
        }
        error!(
            "fanotify: failed to write permission response for fd {}: {}; \
             the blocked reader will stall until the group closes",
            event_fd, err
        );
        return;
    }
}

/// Deny, with `EIO`, every permission event of the fanotify group `group` that a reader took
/// off its queue and never answered, and return how many there were.
///
/// A process that dies between reading an event and answering it leaves the event on the
/// group's `access_list` for as long as the group lives: the kernel answers it only when the
/// group closes, and a group parked in systemd's fd store outlives its reader. Its reader stays
/// blocked until killed. The kernel matches a response to an event by the event's fd number
/// alone, never checking that the writer holds that fd, so writing a response for every fd
/// number the dead reader could have used answers exactly those events. A reader allocates event
/// fds below its soft `RLIMIT_NOFILE`, so `fd_limit`, at least the largest soft limit any dead
/// reader of `group` ran with, bounds the sweep. Readers in successive processes can strand
/// events under the same fd number, so each number is answered until no event is left under it.
///
/// Call it only while no process reads `group`, or a live reader's events are denied under it.
/// Returns `None`, answering nothing, if `group` is not a fanotify group; every error is the
/// kernel's, raw.
pub fn deny_stranded_events(group: RawFd, fd_limit: RawFd) -> Result<Option<usize>> {
    let link = std::fs::read_link(format!("/proc/self/fd/{group}"))?;
    if link.as_os_str() != "anon_inode:[fanotify]" {
        return Ok(None);
    }
    let mut denied = 0;
    for fd in 0..fd_limit {
        let resp = fanotify_response {
            fd,
            response: fan_deny_errno(libc::EIO),
        };
        loop {
            // SAFETY: `resp` is a `#[repr(C)]` pair of 32-bit integers, readable for its size.
            let ret = unsafe {
                libc::write(
                    group,
                    (&resp as *const fanotify_response).cast(),
                    std::mem::size_of::<fanotify_response>(),
                )
            };
            if ret >= 0 {
                denied += 1;
                continue;
            }
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                // No event is left under this fd number.
                Some(libc::ENOENT) => break,
                _ => {
                    warn!(
                        "fanotify: sweep of group {} failed at fd {} after denying {} stranded event(s): {}",
                        group, fd, denied, err
                    );
                    return Err(err);
                }
            }
        }
    }
    Ok(Some(denied))
}

/// A fanotify group no handler serves, whose events a thread of its own denies with `EIO`.
///
/// It keeps a group open under its live mount while nothing can serve it, for example after
/// a takeover failed: closing the group would allow (`fanotify_release()`) every queued event
/// and leave the mount unmarked, so reads of unfilled ranges would return the sparse holes'
/// zeros. A denied read fails, or retries its readahead, until a daemon armed on the same
/// cache files serves it. Dropping it stops the thread, denies what is still queued, and only
/// then closes the group.
pub struct DenyingGroup {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<OwnedFd>>,
    /// The counts of the mountpoint the group marks; its denials are `deny_failed` ones.
    responses: Arc<ResponseCounts>,
}

impl DenyingGroup {
    /// Start denying the events of `group`. Fails, leaving `group` untouched, when it is not a
    /// fanotify group: answering a descriptor of another kind would parse its bytes as events
    /// and close and write to whatever descriptors they name.
    /// Its denials are counted under `mountpoint`, the mount the group marks.
    pub fn spawn(group: OwnedFd, mountpoint: &Path) -> Result<Self> {
        let link = std::fs::read_link(format!("/proc/self/fd/{}", group.as_raw_fd()))?;
        if link.as_os_str() != "anon_inode:[fanotify]" {
            return Err(std::io::Error::new(
                ErrorKind::InvalidInput,
                format!("fanotify: {} is not a fanotify group", link.display()),
            ));
        }
        Self::spawn_unchecked(group, response_counts_of(mountpoint))
    }

    fn spawn_unchecked(group: OwnedFd, responses: Arc<ResponseCounts>) -> Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        let counts = responses.clone();
        let thread = std::thread::Builder::new()
            .name("fanotify-deny".into())
            .spawn(move || {
                let mut failing = None;
                while !stopping.load(Ordering::Acquire) {
                    match deny_ready_events(group.as_raw_fd(), 100) {
                        Ok(n) => {
                            counts.denied_failed.fetch_add(n as u64, Ordering::Relaxed);
                            failing = None
                        }
                        Err(e) => {
                            // Logged once per errno; the pause keeps a broken group from spinning.
                            if failing != e.raw_os_error() {
                                error!("fanotify: cannot read a denying group's events: {e}");
                                failing = e.raw_os_error();
                            }
                            std::thread::sleep(std::time::Duration::from_millis(100));
                        }
                    }
                }
                group
            })?;
        Ok(Self {
            stop,
            thread: Some(thread),
            responses,
        })
    }
}

impl Drop for DenyingGroup {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(Ok(group)) = self.thread.take().map(|thread| thread.join()) {
            // Whatever was raised after the thread's last poll; the group closes after this.
            while let Ok(n @ 1..) = deny_ready_events(group.as_raw_fd(), 0) {
                self.responses
                    .denied_failed
                    .fetch_add(n as u64, Ordering::Relaxed);
            }
        }
    }
}

/// Wait up to `timeout_ms` for `group` to become readable, then deny and close every event of
/// one read of it. Returns how many events were denied; an error is the kernel's, raw.
fn deny_ready_events(group: RawFd, timeout_ms: libc::c_int) -> Result<usize> {
    let mut ready = libc::pollfd {
        fd: group,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `ready` is one valid `pollfd`.
    match unsafe { libc::poll(&mut ready, 1, timeout_ms) } {
        0 => return Ok(0),
        n if n < 0 => {
            let err = std::io::Error::last_os_error();
            return match err.raw_os_error() {
                Some(libc::EINTR) => Ok(0),
                _ => Err(err),
            };
        }
        _ if ready.revents & libc::POLLNVAL != 0 => {
            return Err(std::io::Error::from_raw_os_error(libc::EBADF));
        }
        _ => {}
    }
    let mut buf = vec![0u8; EVENT_BUF_SIZE];
    // SAFETY: `buf` is writable for `buf.len()` bytes; one read after POLLIN does not block.
    let n = unsafe { libc::read(group, buf.as_mut_ptr().cast(), buf.len()) };
    if n < 0 {
        let err = std::io::Error::last_os_error();
        return match err.raw_os_error() {
            Some(libc::EINTR | libc::EAGAIN) => Ok(0),
            _ => Err(err),
        };
    }
    let mut denied = 0;
    for_each_parsable_event(&buf[..n as usize], |meta, _| {
        let event_fd = meta.fd as RawFd;
        if event_fd >= 0 {
            write_response(group, event_fd, fan_deny_errno(libc::EIO));
            // SAFETY: the read handed this event fd to us, to be answered and closed once.
            unsafe { libc::close(event_fd) };
            denied += 1;
        } else if meta.mask & FAN_Q_OVERFLOW != 0 {
            error!(
                "fanotify: a denying group's queue overflowed; the kernel allowed the events it \
                 dropped, which may have served zeros"
            );
        }
    });
    Ok(denied)
}

/// Walk an untrusted event buffer the way the worker does, extracting each record's range, and
/// return how many records carried one. Entry point for the `fanotify_events` fuzz target.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub fn fuzz_event_buffer(buf: &[u8]) -> usize {
    let mut ranges = 0;
    for_each_parsable_event(buf, |_, raw| {
        if FanotifyHandler::parse_range(raw).is_some() {
            ranges += 1;
        }
    });
    ranges
}

// The fanotify fd is closed when OwnedFd drops. `FanotifyHandler` derives Send/Sync
// automatically from its fields — do not add blanket `unsafe impl`s here: they would
// silently vouch for any future non-thread-safe field.

/// A handler whose "group fd" is one end of a `SOCK_SEQPACKET` pair, so tests can feed it event
/// buffers and read its responses without root or a 6.14 kernel.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use std::os::unix::fs::FileExt;
    use tempfile::TempDir;

    pub(crate) struct SocketHandler {
        pub handler: Arc<FanotifyHandler>,
        /// The test's end: write event buffers, read `fanotify_response` records.
        pub peer: OwnedFd,
        pub workers: Vec<std::thread::JoinHandle<Result<()>>>,
        _dir: TempDir,
    }

    /// Copy the fixture bootstrap into `dir`, letting `edit` change its superblock and first
    /// device slot.
    pub(crate) fn stage_bootstrap(
        dir: &Path,
        edit: impl FnOnce(&mut RafsV6SuperBlock, &mut RafsV6Device),
    ) {
        let root = env!("CARGO_MANIFEST_DIR");
        let path = dir.join("bootstrap");
        std::fs::copy(
            format!("{root}/../tests/texture/bootstrap/rafs-v6-2.2.boot"),
            &path,
        )
        .unwrap();
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let mut sb = RafsV6SuperBlock::new();
        file.read_exact_at(sb.as_mut(), EROFS_SUPER_OFFSET as u64)
            .unwrap();
        let mut slot = RafsV6Device::new();
        let slot_off = sb.device_table_offset();
        file.read_exact_at(slot.as_mut(), slot_off).unwrap();
        edit(&mut sb, &mut slot);
        file.write_all_at(slot.as_ref(), slot_off).unwrap();
        file.write_all_at(sb.as_ref(), EROFS_SUPER_OFFSET as u64)
            .unwrap();
    }

    impl SocketHandler {
        /// Start `threads` workers over a bootstrap without data devices.
        pub(crate) fn start(threads: usize) -> Self {
            let dir = TempDir::new().unwrap();
            stage_bootstrap(dir.path(), |sb, _| sb.set_extra_devices(0));
            let mut fds = [0; 2];
            // SAFETY: `fds` is a writable array of two descriptors, as `socketpair` requires.
            let ret = unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                    0,
                    fds.as_mut_ptr(),
                )
            };
            assert_eq!(ret, 0);
            // Like a real group fd, the handler's end never blocks a read.
            assert_eq!(
                // SAFETY: `fds[0]` is the socket just created above.
                unsafe { libc::fcntl(fds[0], libc::F_SETFL, libc::O_NONBLOCK) },
                0
            );
            // SAFETY: `fds[1]` is the socket just created above and is wrapped exactly once.
            let peer = unsafe { OwnedFd::from_raw_fd(fds[1]) };
            let timeout = libc::timeval {
                tv_sec: 5,
                tv_usec: 0,
            };
            // SAFETY: `fds[1]` is a live socket and `timeout` is a `timeval` that outlives the
            // call, with its exact size passed.
            let ret = unsafe {
                libc::setsockopt(
                    fds[1],
                    libc::SOL_SOCKET,
                    libc::SO_RCVTIMEO,
                    &timeout as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::timeval>() as libc::socklen_t,
                )
            };
            assert_eq!(ret, 0);
            let handler = Arc::new(
                FanotifyHandler::from_restored_fd(
                    dir.path().to_str().unwrap(),
                    dir.path().join("mnt").to_str().unwrap(),
                    Arc::new(BlobCacheMgr::new()),
                    threads,
                    // SAFETY: `fds[0]` is the socket just created above and is wrapped exactly
                    // once.
                    unsafe { File::from_raw_fd(fds[0]) },
                )
                .unwrap(),
            );
            let workers = (0..threads)
                .map(|_| {
                    let h = handler.clone();
                    std::thread::spawn(move || h.run_loop())
                })
                .collect();
            Self {
                handler,
                peer,
                workers,
                _dir: dir,
            }
        }

        pub(crate) fn send(&self, buf: &[u8]) {
            // SAFETY: `buf` is readable for `buf.len()` bytes and the peer socket is owned by
            // `self`.
            let n = unsafe {
                libc::write(
                    self.peer.as_raw_fd(),
                    buf.as_ptr() as *const libc::c_void,
                    buf.len(),
                )
            };
            assert_eq!(n, buf.len() as isize);
        }

        /// Next `(event fd, response)`; panics after the 5 s receive timeout.
        pub(crate) fn response(&self) -> (i32, u32) {
            let mut resp = fanotify_response { fd: 0, response: 0 };
            // A socket read with SO_RCVTIMEO is not restarted after a signal, even with
            // SA_RESTART, so retry EINTR here.
            let n = loop {
                // SAFETY: `resp` is a writable `fanotify_response` of exactly the size passed,
                // and any bytes are a valid value for its two integers.
                let n = unsafe {
                    libc::read(
                        self.peer.as_raw_fd(),
                        &mut resp as *mut _ as *mut libc::c_void,
                        std::mem::size_of::<fanotify_response>(),
                    )
                };
                if n >= 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                    break n;
                }
            };
            assert_eq!(
                n,
                std::mem::size_of::<fanotify_response>() as isize,
                "no response: {}",
                std::io::Error::last_os_error()
            );
            (resp.fd, resp.response)
        }

        /// Stop the handler; every worker must reach the shutdown barrier.
        pub(crate) fn stop(self) {
            self.handler.stop();
            for worker in self.workers {
                let _ = worker.join().unwrap();
            }
        }
    }

    /// A `FAN_PRE_ACCESS` event for `fd` with a one-block range record.
    pub(crate) fn pre_access_event(fd: RawFd) -> Vec<u8> {
        let range = fanotify_event_info_range {
            hdr: fanotify_event_info_header {
                info_type: FAN_EVENT_INFO_TYPE_RANGE,
                pad: 0,
                len: std::mem::size_of::<fanotify_event_info_range>() as u16,
            },
            pad: 0,
            offset: 0,
            count: 4096,
        };
        let meta = libc::fanotify_event_metadata {
            event_len: (std::mem::size_of::<libc::fanotify_event_metadata>()
                + std::mem::size_of::<fanotify_event_info_range>()) as u32,
            vers: libc::FANOTIFY_METADATA_VERSION,
            reserved: 0,
            metadata_len: std::mem::size_of::<libc::fanotify_event_metadata>() as u16,
            mask: FAN_PRE_ACCESS,
            fd,
            pid: 0,
        };
        // SAFETY: both are `#[repr(C)]` POD structs.
        let mut buf = unsafe {
            std::slice::from_raw_parts(&meta as *const _ as *const u8, std::mem::size_of_val(&meta))
        }
        .to_vec();
        // SAFETY: `fanotify_event_info_range` is a `#[repr(C)]` struct laid out without padding
        // (header, `u32`, two `u64`s), so all its bytes are initialized; the slice borrows `range`.
        buf.extend_from_slice(unsafe {
            std::slice::from_raw_parts(
                &range as *const _ as *const u8,
                std::mem::size_of_val(&range),
            )
        });
        buf
    }

    /// An fd the handler may answer and close: it resolves to no blob, so a healthy handler
    /// allows it.
    pub(crate) fn event_fd() -> RawFd {
        use std::os::fd::IntoRawFd;
        File::open("/dev/null").unwrap().into_raw_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;

    #[test]
    fn served_events_are_counted_by_outcome_with_their_fill_bytes() {
        use super::{event_seconds, fill_bytes_total, record_event};
        use nydus_storage::device::FillOutcome;
        use std::time::Duration;

        let counts = || event_seconds().map(|(_, h)| h.count());
        let (before, bytes) = (counts(), fill_bytes_total());
        record_event(FillOutcome::Ready, Duration::from_micros(10));
        record_event(
            FillOutcome::Filled { bytes: 4096 },
            Duration::from_millis(3),
        );
        record_event(FillOutcome::Waited, Duration::from_millis(7));
        let after = counts();
        // Other tests serve events concurrently, so the totals only grow at least this much.
        for (i, (a, b)) in after.iter().zip(before).enumerate() {
            assert!(*a > b, "{i}");
        }
        assert!(fill_bytes_total() >= bytes + 4096);
    }

    /// Every regular file under `dir` with its contents, read through the mount after dropping
    /// its page cache, so the read reaches the cache file.
    fn read_all_cold(dir: &std::path::Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
        let mut out = Vec::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            for entry in std::fs::read_dir(&d).unwrap() {
                let entry = entry.unwrap();
                let ft = entry.file_type().unwrap();
                if ft.is_dir() {
                    stack.push(entry.path());
                } else if ft.is_file() {
                    super::drop_page_cache(&entry.path());
                    out.push((entry.path(), std::fs::read(entry.path()).unwrap()));
                }
            }
        }
        out.sort();
        out
    }

    const FIXTURE_BLOB: &str = "be7d77eeb719f70884758d1aa800ed0fb09d701aaec469964e9d54325f0d5fef";

    /// A work dir under `NYDUS_FANOTIFY_TEST_DIR` with the fixture blob as the backend, the
    /// fixture bootstrap staged in `stage/`, and a blob cache manager over a fanotify cache there.
    fn fanotify_fixture(id: &str) -> (tempfile::TempDir, Arc<super::BlobCacheMgr>) {
        fanotify_fixture_borrowing(fanotify_test_dir().as_ref(), id, &[])
    }

    /// The tests that use it are ignored, so a run that selects them must be able to run them:
    /// it panics without `NYDUS_FANOTIFY_TEST_DIR` rather than pass without testing anything.
    fn fanotify_test_dir() -> std::ffi::OsString {
        std::env::var_os("NYDUS_FANOTIFY_TEST_DIR")
            .expect("set NYDUS_FANOTIFY_TEST_DIR to an ext4 directory and run as root")
    }

    /// [`fanotify_fixture`] in a work dir under `base`, with a cache that borrows from the
    /// cache dirs `borrow_from` matches. Every fixture stage names one backend identity.
    fn fanotify_fixture_borrowing(
        base: &std::path::Path,
        id: &str,
        borrow_from: &[String],
    ) -> (tempfile::TempDir, Arc<super::BlobCacheMgr>) {
        use super::*;

        let root = env!("CARGO_MANIFEST_DIR");
        let work = tempfile::TempDir::new_in(base).unwrap();
        let stage = work.path().join("stage");
        std::fs::create_dir_all(&stage).unwrap();
        std::fs::write(
            stage.join(nydus_storage::cache::BORROW_IDENTITY_FILE),
            "fanotify-fixture",
        )
        .unwrap();
        std::fs::copy(
            format!("{root}/../tests/texture/blobs/{FIXTURE_BLOB}"),
            work.path().join(FIXTURE_BLOB),
        )
        .unwrap();
        stage_bootstrap(&stage, |_, slot| {
            slot.set_blob_id(FIXTURE_BLOB.as_bytes().try_into().unwrap())
        });
        let config = r#"{
            "type": "bootstrap", "id": "rafs-v6", "domain_id": "d",
            "config_v2": {
                "version": 2, "id": "ID",
                "backend": { "type": "localfs", "localfs": { "dir": "WORK" } },
                "cache": { "type": "fanotify", "fanotify": { "work_dir": "STAGE" },
                           "filecache": { "work_dir": "STAGE", "borrow_from": BORROW } },
                "metadata_path": "STAGE/bootstrap"
            }
        }"#
        .replace("BORROW", &serde_json::to_string(borrow_from).unwrap())
        .replace("ID", id)
        .replace("WORK", work.path().to_str().unwrap())
        .replace("STAGE", stage.to_str().unwrap());
        let mut entry: nydus_api::config::BlobCacheEntry = serde_json::from_str(&config).unwrap();
        assert!(entry.prepare_configuration_info());
        let mgr = Arc::new(BlobCacheMgr::new());
        mgr.add_blob_entry(&entry).unwrap();
        // SAFETY: `fanotify_init` only takes integer flags; the result is checked and closed.
        let probe = unsafe { libc::fanotify_init(FAN_CLASS_PRE_CONTENT, 0) };
        assert!(
            probe >= 0,
            "no fanotify pre-content support here: {}",
            std::io::Error::last_os_error()
        );
        // SAFETY: `probe` is the descriptor just created and owned by nothing else.
        unsafe { libc::close(probe) };
        (work, mgr)
    }

    /// Run one worker thread for `handler`, for `stop_workers` to join.
    fn spawn_worker(handler: &Arc<super::FanotifyHandler>) {
        let h = handler.clone();
        handler.add_workers([std::thread::spawn(move || {
            let _ = h.run_loop();
        })]);
    }

    /// Every regular file under `dir`, unread.
    fn walkdir(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
        let mut out = Vec::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            for entry in std::fs::read_dir(&d).unwrap() {
                let entry = entry.unwrap();
                let ft = entry.file_type().unwrap();
                if ft.is_dir() {
                    stack.push(entry.path());
                } else if ft.is_file() {
                    out.push(entry.path());
                }
            }
        }
        out.sort();
        out
    }

    /// The 8-byte chunk map header word at `offset` of the cache file `cache`.
    fn chunk_map_word(cache: &std::path::Path, offset: u64) -> u64 {
        use std::os::unix::fs::FileExt;
        let mut map = cache.as_os_str().to_owned();
        map.push(".chunk_map");
        let mut word = [0u8; 8];
        std::fs::File::open(map)
            .unwrap()
            .read_exact_at(&mut word, offset)
            .unwrap();
        u64::from_ne_bytes(word)
    }

    /// Unmount `mnt`, lazily.
    fn umount(mnt: &std::path::Path) {
        let mnt = std::ffi::CString::new(mnt.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: `umount2` takes a NUL-terminated path that outlives the call.
        unsafe { libc::umount2(mnt.as_ptr(), libc::MNT_DETACH) };
    }

    /// A verified cache stays verified when its handler is rebuilt over the same work dir with
    /// no data changed, so the next daemon neither re-checks it nor keeps it from sharing. Two
    /// workers fill it concurrently after it was verified, which may leave the stamp of the
    /// slower fill recorded; the seal at stop repairs that and records the cache as sealed.
    #[test]
    #[ignore = "needs root, Linux >= 6.14 and NYDUS_FANOTIFY_TEST_DIR on ext4; misc/fanotify runs it"]
    fn a_verified_cache_stays_verified_across_handlers() {
        use super::*;

        let (work, mgr) = fanotify_fixture("verified-across-handlers");
        let (stage, mnt) = (work.path().join("stage"), work.path().join("mnt"));
        let (stage_s, mnt_s) = (stage.to_str().unwrap(), mnt.to_str().unwrap());
        let first = Arc::new(FanotifyHandler::new(stage_s, mnt_s, mgr.clone(), 2).unwrap());
        // A fresh cache may share from its first mount on.
        assert!(first.unverified_blobs().is_empty());
        spawn_worker(&first);
        spawn_worker(&first);
        first.arm().unwrap();
        first.mount().unwrap();
        let files: Vec<_> = walkdir(&mnt);
        assert!(files.len() > 1);
        // Verify after one file, then fill the rest from two readers at once.
        drop_page_cache(&files[0]);
        std::fs::read(&files[0]).unwrap();
        first.spawn_verifier().unwrap().join().unwrap();
        assert!(first.is_blob_verified(FIXTURE_BLOB));
        let (left, right) = files[1..].split_at(files.len() / 2);
        std::thread::scope(|s| {
            for half in [left, right] {
                s.spawn(move || {
                    for f in half {
                        drop_page_cache(f);
                        std::fs::read(f).unwrap();
                    }
                });
            }
        });
        let good = read_all_cold(&mnt);
        let cache = first.blob_backings[0].cache_path.clone();
        assert_ne!(
            chunk_map_word(&cache, 32),
            0,
            "filled without unsealing the map"
        );
        let ctime = |p: &Path| {
            let m = std::fs::metadata(p).unwrap();
            (m.ctime(), m.ctime_nsec())
        };
        let before = ctime(&cache);
        first.stop();
        umount(&mnt);
        first.seal();
        assert_eq!(chunk_map_word(&cache, 32), 0, "stopped cleanly, not sealed");
        assert!(first.is_blob_verified(FIXTURE_BLOB));
        drop(first);
        // As in a new daemon: the next handler opens the cache afresh.
        nydus_storage::factory::BLOB_FACTORY.forget("verified-across-handlers");

        let second = Arc::new(FanotifyHandler::new(stage_s, mnt_s, mgr.clone(), 1).unwrap());
        assert_eq!(
            ctime(&cache),
            before,
            "building a handler leaves the cache file alone"
        );
        assert!(second.is_blob_verified(FIXTURE_BLOB));
        // The warm cache of the restarted daemon still lets its mount share page cache.
        assert!(second.unverified_blobs().is_empty());
        assert_eq!(
            inode_share_refusal(Ok(true), &second.unverified_blobs()),
            None
        );
        spawn_worker(&second);
        second.arm().unwrap();
        second.mount().unwrap();
        assert!(!second.blob_backings[0].armed.load(Ordering::Acquire));
        second.spawn_verifier().unwrap().join().unwrap();
        assert_eq!(
            ctime(&cache),
            before,
            "the verifier found nothing to re-check"
        );
        assert_eq!(read_all_cold(&mnt), good);
        second.stop();
        umount(&mnt);
    }

    /// The files of the fixture mount, as absolute paths in the image.
    fn image_paths(mnt: &std::path::Path) -> Vec<String> {
        walkdir(mnt)
            .iter()
            .map(|f| format!("/{}", f.strip_prefix(mnt).unwrap().display()))
            .collect()
    }

    /// The warm-up plan covers each profiled file's chunks once, by offset, in ranges no longer
    /// than one batch, and skips paths that are not in the image.
    #[test]
    #[ignore = "needs root, Linux >= 6.14 and NYDUS_FANOTIFY_TEST_DIR on ext4; misc/fanotify runs it"]
    fn the_warm_up_plan_covers_the_profiled_chunks_by_offset() {
        use super::*;

        let (work, mgr) = fanotify_fixture("warm-up-plan");
        let (stage, mnt) = (work.path().join("stage"), work.path().join("mnt"));
        let handler = Arc::new(
            FanotifyHandler::new(stage.to_str().unwrap(), mnt.to_str().unwrap(), mgr, 1).unwrap(),
        );
        spawn_worker(&handler);
        handler.arm().unwrap();
        handler.mount().unwrap();
        let mut paths = image_paths(&mnt);
        assert!(paths.len() > 1);
        paths.insert(1, "/not/in/the/image".to_string());
        paths.push(paths[0].clone());
        let plan = handler.warm_up_plan(&paths).unwrap();
        handler.stop();
        umount(&mnt);
        assert!(!plan.is_empty());
        let size = handler.blob_backings[0]
            .blob
            .blob_info()
            .uncompressed_size();
        let mut end = 0;
        for &(index, offset, len) in &plan {
            assert_eq!(index, 0);
            assert!(offset >= end, "{plan:?}");
            assert!(
                len > 0 && len <= WARM_UP_RANGE && offset + len <= size,
                "{plan:?}"
            );
            end = offset + len;
        }
    }

    /// A warm-up over every file of the image fills the whole blob before anything reads it,
    /// which drops its mark, and the files read the same as without it.
    #[test]
    #[ignore = "needs root, Linux >= 6.14 and NYDUS_FANOTIFY_TEST_DIR on ext4; misc/fanotify runs it"]
    fn a_warm_up_of_every_file_completes_the_blob() {
        use super::*;

        let (work, mgr) = fanotify_fixture("warm-up-all");
        let (stage, mnt) = (work.path().join("stage"), work.path().join("mnt"));
        let handler = Arc::new(
            FanotifyHandler::new(stage.to_str().unwrap(), mnt.to_str().unwrap(), mgr, 1).unwrap(),
        );
        spawn_worker(&handler);
        handler.arm().unwrap();
        handler.mount().unwrap();
        let obj = handler.blob_backings[0]
            .blob
            .blob()
            .get_blob_object()
            .unwrap();
        assert!(!obj.is_all_data_ready());
        let (before, _) = warm_up_counts();
        handler
            .spawn_warm_up(image_paths(&mnt))
            .unwrap()
            .join()
            .unwrap();
        assert!(obj.is_all_data_ready());
        assert!(warm_up_counts().0 > before);
        assert!(!handler.is_failed());
        // The verifier has nothing to check that the validating fills did not.
        handler.spawn_verifier().unwrap().join().unwrap();
        assert!(!handler.blob_backings[0].armed.load(Ordering::Acquire));
        let warm = read_all_cold(&mnt);
        handler.stop();
        umount(&mnt);
        drop(handler);
        nydus_storage::factory::BLOB_FACTORY.forget("warm-up-all");

        let (work, mgr) = fanotify_fixture("warm-up-none");
        let (stage, cold_mnt) = (work.path().join("stage"), work.path().join("mnt"));
        let handler = Arc::new(
            FanotifyHandler::new(stage.to_str().unwrap(), cold_mnt.to_str().unwrap(), mgr, 1)
                .unwrap(),
        );
        spawn_worker(&handler);
        handler.arm().unwrap();
        handler.mount().unwrap();
        let cold = read_all_cold(&cold_mnt);
        handler.stop();
        umount(&cold_mnt);
        let strip = |files: Vec<(std::path::PathBuf, Vec<u8>)>, root: &std::path::Path| {
            files
                .into_iter()
                .map(|(p, d)| (p.strip_prefix(root).unwrap().to_path_buf(), d))
                .collect::<Vec<_>>()
        };
        assert_eq!(strip(warm, &mnt), strip(cold, &cold_mnt));
    }

    /// A stopped handler's warm-up fills nothing.
    #[test]
    #[ignore = "needs root, Linux >= 6.14 and NYDUS_FANOTIFY_TEST_DIR on ext4; misc/fanotify runs it"]
    fn a_stopped_handler_s_warm_up_fills_nothing() {
        use super::*;

        let (work, mgr) = fanotify_fixture("warm-up-stopped");
        let (stage, mnt) = (work.path().join("stage"), work.path().join("mnt"));
        let handler = Arc::new(
            FanotifyHandler::new(stage.to_str().unwrap(), mnt.to_str().unwrap(), mgr, 1).unwrap(),
        );
        spawn_worker(&handler);
        handler.arm().unwrap();
        handler.mount().unwrap();
        let paths = image_paths(&mnt);
        handler.stop_workers();
        handler.spawn_warm_up(paths).unwrap().join().unwrap();
        let blob = handler.blob_backings[0].blob.blob();
        let count = handler.blob_backings[0].blob.blob_info().chunk_count();
        for i in 0..count {
            let chunk = blob.get_chunk_info(i).unwrap();
            assert!(
                !blob.get_chunk_map().is_ready(chunk.as_ref()).unwrap(),
                "chunk {i}"
            );
        }
        handler.stop();
        umount(&mnt);
    }

    /// A handler finding a corrupt chunk does not punch it out while another mount serves the
    /// cache file: a mount that opened the file unmarked (its cache was complete and verified)
    /// raises no event for the hole and would read it as zeros, and so would one whose group
    /// dropped its mark, once this handler's mark goes. Once the other mount is gone, the chunk
    /// is revoked and filled again.
    #[test]
    #[ignore = "needs root, Linux >= 6.14 and NYDUS_FANOTIFY_TEST_DIR on ext4; misc/fanotify runs it"]
    fn a_chunk_is_not_punched_while_another_mount_serves_the_cache() {
        use super::*;

        let (work, mgr) = fanotify_fixture("punch-shared");
        let stage = work.path().join("stage");
        let stage_s = stage.to_str().unwrap();
        let mnt = |n: u32| work.path().join(format!("mnt{n}"));
        let start = |n: u32| {
            let handler = Arc::new(
                FanotifyHandler::new(stage_s, mnt(n).to_str().unwrap(), mgr.clone(), 1).unwrap(),
            );
            spawn_worker(&handler);
            handler.arm().unwrap();
            handler.mount().unwrap();
            handler
        };
        // A complete, verified, sealed cache.
        let first = start(0);
        let good = read_all_cold(&mnt(0));
        first.spawn_verifier().unwrap().join().unwrap();
        assert!(first.is_blob_verified(FIXTURE_BLOB));
        first.stop();
        umount(&mnt(0));
        first.seal();
        drop(first);
        nydus_storage::factory::BLOB_FACTORY.forget("punch-shared");

        // Opened unmarked, since it is complete and verified.
        let unmarked = start(1);
        assert!(!unmarked.blob_backings[0].armed.load(Ordering::Acquire));
        let backing = &unmarked.blob_backings[0];
        let users = unmarked.chunk_users(backing).unwrap();
        let (&victim, paths) = users.iter().next().unwrap();
        let chunk = backing.blob.blob().get_chunk_info(victim).unwrap();
        let is_ready = || {
            backing
                .blob
                .blob()
                .get_chunk_map()
                .is_ready(chunk.as_ref())
                .unwrap()
        };
        // Corrupt the chunk on disk: the cache is no longer verified, so the next mount opens
        // it marked and its verifier finds the chunk.
        let corrupt = vec![0x5au8; chunk.uncompressed_size() as usize];
        std::fs::OpenOptions::new()
            .write(true)
            .open(&backing.cache_path)
            .unwrap()
            .write_all_at(&corrupt, chunk.uncompressed_offset())
            .unwrap();
        let marked = start(2);
        assert!(marked.blob_backings[0].armed.load(Ordering::Acquire));
        marked.spawn_verifier().unwrap().join().unwrap();
        assert!(
            is_ready(),
            "chunk {victim} was punched under a mount that opened it unmarked"
        );
        let read = |n: u32, path: &Path| {
            let file = mnt(n).join(path);
            drop_page_cache(&file);
            std::fs::read(file).unwrap()
        };
        let good: HashMap<_, _> = good
            .into_iter()
            .map(|(p, d)| (p.strip_prefix(mnt(0)).unwrap().to_path_buf(), d))
            .collect();
        for path in paths {
            let before = read(1, path);
            assert_eq!(before.len(), good[path].len());
            // The corrupt bytes or the right ones, never a hole.
            assert!(
                before
                    .iter()
                    .zip(&good[path])
                    .all(|(r, g)| r == g || *r == 0x5a),
                "the unmarked mount reads zeros in {path:?}"
            );
        }

        // With the other mount gone, the chunk is revoked and read right again.
        unmarked.stop();
        umount(&mnt(1));
        drop(unmarked);
        marked.spawn_verifier().unwrap().join().unwrap();
        for path in paths {
            assert_eq!(read(2, path), good[path], "{path:?}");
        }
        marked.stop();
        umount(&mnt(2));
    }

    /// A handler finding a corrupt chunk does not punch it out while another mount whose group
    /// dropped its mark serves the cache file: that mount would read the hole as zeros once
    /// this handler, the only one marking the file, stops.
    #[test]
    #[ignore = "needs root, Linux >= 6.14 and NYDUS_FANOTIFY_TEST_DIR on ext4; misc/fanotify runs it"]
    fn a_chunk_is_not_punched_while_a_disarmed_mount_serves_the_cache() {
        use super::*;

        let (work, mgr) = fanotify_fixture("punch-disarmed");
        let stage = work.path().join("stage");
        let stage_s = stage.to_str().unwrap();
        let mnt = |n: u32| work.path().join(format!("mnt{n}"));
        let start = |n: u32| {
            let handler = Arc::new(
                FanotifyHandler::new(stage_s, mnt(n).to_str().unwrap(), mgr.clone(), 1).unwrap(),
            );
            spawn_worker(&handler);
            handler.arm().unwrap();
            handler.mount().unwrap();
            handler
        };
        // Filled through its mark, which drops once the cache is complete and verified.
        let disarmed = start(1);
        let good = read_all_cold(&mnt(1));
        disarmed.spawn_verifier().unwrap().join().unwrap();
        assert!(!disarmed.blob_backings[0].armed.load(Ordering::Acquire));
        let backing = &disarmed.blob_backings[0];
        let users = disarmed.chunk_users(backing).unwrap();
        let (&victim, paths) = users.iter().next().unwrap();
        let chunk = backing.blob.blob().get_chunk_info(victim).unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&backing.cache_path)
            .unwrap()
            .write_all_at(
                &vec![0x5au8; chunk.uncompressed_size() as usize],
                chunk.uncompressed_offset(),
            )
            .unwrap();
        let marked = start(2);
        marked.spawn_verifier().unwrap().join().unwrap();
        assert!(
            backing
                .blob
                .blob()
                .get_chunk_map()
                .is_ready(chunk.as_ref())
                .unwrap(),
            "chunk {victim} was punched under a mount whose group dropped its mark"
        );
        marked.stop();
        umount(&mnt(2));
        drop(marked);
        let good: HashMap<_, _> = good
            .into_iter()
            .map(|(p, d)| (p.strip_prefix(mnt(1)).unwrap().to_path_buf(), d))
            .collect();
        for path in paths {
            let file = mnt(1).join(path);
            drop_page_cache(&file);
            let read = std::fs::read(&file).unwrap();
            assert_eq!(read.len(), good[path].len());
            // The corrupt bytes or the right ones, never a hole.
            assert!(
                read.iter()
                    .zip(&good[path])
                    .all(|(r, g)| r == g || *r == 0x5a),
                "{path:?} reads zeros"
            );
        }
        disarmed.stop();
        umount(&mnt(1));
    }

    /// The marks `group` holds, from its fdinfo.
    fn marks_of(group: &impl AsRawFd) -> usize {
        std::fs::read_to_string(format!("/proc/self/fdinfo/{}", group.as_raw_fd()))
            .unwrap()
            .lines()
            .filter(|l| l.starts_with("fanotify ino:"))
            .count()
    }

    /// A successor that takes over a group whose blob is complete and unmarked (the restart
    /// takeover, and the in-place heal, which takes the group over the same way) leaves it
    /// unmarked and serves its reads from the cache without filling. A chunk later found
    /// corrupt is still revoked safely: the successor marks the blob again first, and the read
    /// is filled and right.
    #[test]
    #[ignore = "needs root, Linux >= 6.14 and NYDUS_FANOTIFY_TEST_DIR on ext4; misc/fanotify runs it"]
    fn a_takeover_of_a_disarmed_blob_keeps_it_unmarked_and_revokes_safely() {
        use super::*;

        let (work, mgr) = fanotify_fixture("takeover-disarmed");
        let (stage, mnt) = (work.path().join("stage"), work.path().join("mnt"));
        let (stage_s, mnt_s) = (stage.to_str().unwrap(), mnt.to_str().unwrap());
        let first = Arc::new(FanotifyHandler::new(stage_s, mnt_s, mgr.clone(), 1).unwrap());
        spawn_worker(&first);
        first.arm().unwrap();
        first.mount().unwrap();
        let good = read_all_cold(&mnt);
        first.spawn_verifier().unwrap().join().unwrap();
        assert!(!first.blob_backings[0].armed.load(Ordering::Acquire));
        assert_eq!(marks_of(&first.fan_fd), 0);

        let group = first.get_file().unwrap();
        first.stop_workers();
        let second = Arc::new(
            FanotifyHandler::from_restored_fd(stage_s, mnt_s, mgr.clone(), 1, group).unwrap(),
        );
        spawn_worker(&second);
        second.spawn_verifier().unwrap().join().unwrap();
        assert_eq!(
            marks_of(&second.fan_fd),
            0,
            "the successor marked a complete blob"
        );
        let backing = &second.blob_backings[0];
        let ctime = || {
            let m = std::fs::metadata(&backing.cache_path).unwrap();
            (m.ctime(), m.ctime_nsec())
        };
        let before = ctime();
        assert_eq!(read_all_cold(&mnt), good);
        assert_eq!(ctime(), before, "the successor filled a complete blob");

        // A chunk corrupted on disk is found by the next check and revoked under a mark.
        let users = second.chunk_users(backing).unwrap();
        let (&victim, paths) = users.iter().next().unwrap();
        let chunk = backing.blob.blob().get_chunk_info(victim).unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&backing.cache_path)
            .unwrap()
            .write_all_at(
                &vec![0x5au8; chunk.uncompressed_size() as usize],
                chunk.uncompressed_offset(),
            )
            .unwrap();
        second.spawn_verifier().unwrap().join().unwrap();
        assert_eq!(
            marks_of(&second.fan_fd),
            1,
            "revoked without marking the blob"
        );
        let good: HashMap<_, _> = good.into_iter().collect();
        for path in paths {
            let file = mnt.join(path);
            drop_page_cache(&file);
            assert_eq!(std::fs::read(&file).unwrap(), good[&file], "{path:?}");
        }
        second.stop();
        umount(&mnt);
        drop(first);
    }

    /// A takeover builds its handler without waiting for the mount registry, which another
    /// handler's revocation may hold: the inherited queue needs workers, not the registry.
    #[test]
    #[ignore = "needs root, Linux >= 6.14 and NYDUS_FANOTIFY_TEST_DIR on ext4; misc/fanotify runs it"]
    fn a_takeover_is_not_held_up_by_a_locked_mount_registry() {
        use super::*;

        let (work, mgr) = fanotify_fixture("takeover-locked");
        let (stage, mnt) = (work.path().join("stage"), work.path().join("mnt"));
        let (stage_s, mnt_s) = (
            stage.to_str().unwrap().to_string(),
            mnt.to_str().unwrap().to_string(),
        );
        let first = Arc::new(FanotifyHandler::new(&stage_s, &mnt_s, mgr.clone(), 1).unwrap());
        spawn_worker(&first);
        first.arm().unwrap();
        first.mount().unwrap();
        let group = first.get_file().unwrap();
        first.stop_workers();
        let registry = lock_mount_registry(&first.blob_backings[0].cache_path).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let successor = std::thread::spawn(move || {
            let handler = FanotifyHandler::from_restored_fd(&stage_s, &mnt_s, mgr, 1, group);
            let _ = tx.send(handler.is_ok());
            handler
        });
        let built = rx.recv_timeout(std::time::Duration::from_secs(10));
        drop(registry);
        assert_eq!(
            built,
            Ok(true),
            "the takeover waited for the mount registry"
        );
        let successor = Arc::new(successor.join().unwrap().unwrap());
        spawn_worker(&successor);
        successor.enter_live_mount();
        successor.stop();
        umount(&mnt);
        drop(first);
    }

    /// A mount that fails leaves no pending entry in the mount registry of its blobs.
    #[test]
    #[ignore = "needs root, Linux >= 6.14 and NYDUS_FANOTIFY_TEST_DIR on ext4; misc/fanotify runs it"]
    fn a_failed_mount_leaves_no_registry_entry() {
        use super::*;

        let (work, mgr) = fanotify_fixture("failed-mount");
        let stage = work.path().join("stage");
        // A regular file, so the mount fails after the entries are made.
        let mnt = work.path().join("not-a-directory");
        std::fs::write(&mnt, b"").unwrap();
        let handler = Arc::new(
            FanotifyHandler::new(stage.to_str().unwrap(), mnt.to_str().unwrap(), mgr, 1).unwrap(),
        );
        spawn_worker(&handler);
        handler.arm().unwrap();
        assert!(handler.mount().is_err());
        let left: Vec<_> = std::fs::read_dir(&stage)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".mount-"))
            .collect();
        assert!(left.is_empty(), "{left:?}");
        handler.stop();
    }

    /// A failed handler seals nothing: whatever failed may have left its caches half-updated,
    /// so they stay unsealed and are rechecked after a reboot.
    #[test]
    #[ignore = "needs root, Linux >= 6.14 and NYDUS_FANOTIFY_TEST_DIR on ext4; misc/fanotify runs it"]
    fn a_failed_handler_leaves_its_caches_unsealed() {
        use super::*;

        let (work, mgr) = fanotify_fixture("failed-seal");
        let (stage, mnt) = (work.path().join("stage"), work.path().join("mnt"));
        let handler =
            FanotifyHandler::new(stage.to_str().unwrap(), mnt.to_str().unwrap(), mgr, 1).unwrap();
        let backing = &handler.blob_backings[0];
        backing
            .blob
            .blob()
            .get_blob_object()
            .unwrap()
            .fetch_range_uncompressed(0, backing.blob.blob_info().uncompressed_size())
            .unwrap();
        let cache = backing.cache_path.clone();
        assert_ne!(chunk_map_word(&cache, 32), 0, "filled without unsealing");
        handler.fail(&"test");
        handler.seal();
        assert_ne!(
            chunk_map_word(&cache, 32),
            0,
            "a failed handler sealed its cache"
        );
        drop(handler);
        nydus_storage::factory::BLOB_FACTORY.forget("failed-seal");
    }

    /// A successor that takes over a live mount which opened the blob marked revokes a cached
    /// chunk found corrupt, and readers of the mount get the right bytes again; over a mount
    /// that opened it unmarked the chunk is reported and left, and the blob stays unverified.
    ///
    /// Needs root, a >= 6.14 kernel and `NYDUS_FANOTIFY_TEST_DIR` on a file system with
    /// pre-content marks (ext4).
    #[test]
    #[ignore = "needs root, Linux >= 6.14 and NYDUS_FANOTIFY_TEST_DIR on ext4; misc/fanotify runs it"]
    fn takeover_revokes_a_corrupt_chunk_only_over_a_mount_that_opened_it_marked() {
        use super::*;
        use std::os::unix::fs::FileExt;

        let (work, mgr) = fanotify_fixture("takeover-revoke");
        let (stage, mnt) = (work.path().join("stage"), work.path().join("mnt"));
        let (stage_s, mnt_s) = (stage.to_str().unwrap(), mnt.to_str().unwrap());
        let first = Arc::new(FanotifyHandler::new(stage_s, mnt_s, mgr.clone(), 1).unwrap());
        spawn_worker(&first);
        first.arm().unwrap();
        first.mount().unwrap();
        let good = read_all_cold(&mnt);
        let backing = &first.blob_backings[0];
        let obj = backing.blob.blob().get_blob_object().unwrap();
        assert!(obj.is_all_data_ready());
        // Corrupt the first chunk behind the daemon's back, through the event-free descriptor.
        let chunk = backing.blob.blob().get_chunk_info(0).unwrap();
        // SAFETY: the descriptor is the blob object's open cache file, borrowed for the I/O.
        let cache = std::mem::ManuallyDrop::new(unsafe { File::from_raw_fd(obj.as_raw_fd()) });
        let corrupt = || {
            let mut byte = [0u8; 1];
            cache
                .read_exact_at(&mut byte, chunk.uncompressed_offset())
                .unwrap();
            cache
                .write_all_at(&[byte[0] ^ 0xff], chunk.uncompressed_offset())
                .unwrap();
        };
        corrupt();
        assert_ne!(read_all_cold(&mnt), good, "the corruption reaches readers");

        // Take the mount over, as a restarted daemon does, and check the cache.
        let group = first.get_file().unwrap();
        first.stop_workers();
        let second = Arc::new(
            FanotifyHandler::from_restored_fd(stage_s, mnt_s, mgr.clone(), 1, group).unwrap(),
        );
        spawn_worker(&second);
        assert!(second.can_revoke(&second.blob_backings[0]));
        second.spawn_verifier().unwrap().join().unwrap();
        assert!(second.is_blob_verified(FIXTURE_BLOB));
        assert_eq!(
            read_all_cold(&mnt),
            good,
            "the revoked chunk is fetched again"
        );

        // Without the record that the mount opened the blob marked, nothing is revoked.
        std::fs::remove_file(marked_mount_record(&second.blob_backings[0].cache_path)).unwrap();
        assert!(!second.can_revoke(&second.blob_backings[0]));
        corrupt();
        second.spawn_verifier().unwrap().join().unwrap();
        assert!(!second.is_blob_verified(FIXTURE_BLOB));
        assert!(
            obj.is_all_data_ready(),
            "an unrevocable chunk stays in place"
        );

        second.stop();
        umount(&mnt);
    }

    /// Borrowing reads a lender through a descriptor that raises no fanotify events, even while
    /// the lender carries a live `FAN_PRE_ACCESS` mark: a group counting the lender's events
    /// sees none while a second image fills its cache from it, and none for `SEEK_DATA` through
    /// an ordinary descriptor, but one for an ordinary read, which shows that it counts.
    ///
    /// Needs root, a >= 6.14 kernel and `NYDUS_FANOTIFY_TEST_DIR` on a file system with
    /// pre-content marks (ext4).
    #[test]
    #[ignore = "needs root, Linux >= 6.14 and NYDUS_FANOTIFY_TEST_DIR on ext4; misc/fanotify runs it"]
    fn borrowing_raises_no_event_on_a_marked_lender() {
        use super::*;
        use crate::fanotify_sys::{FAN_CLASS_PRE_CONTENT, FAN_PRE_ACCESS};
        use std::os::unix::fs::FileExt;
        use std::sync::atomic::AtomicUsize;

        let base = fanotify_test_dir();
        // Both images' work dirs sit in one directory, so each stage matches `<dir>/*/stage`.
        let dir = tempfile::TempDir::new_in(base).unwrap();
        let (lender_work, lender_mgr) =
            fanotify_fixture_borrowing(dir.path(), "borrow-lender", &[]);
        let pattern = format!("{}/*/stage", dir.path().display());
        let (work, mgr) = fanotify_fixture_borrowing(dir.path(), "borrow-borrower", &[pattern]);
        let serve = |work: &tempfile::TempDir, mgr: Arc<BlobCacheMgr>, prime: bool| {
            let (stage, mnt) = (work.path().join("stage"), work.path().join("mnt"));
            let handler = Arc::new(
                FanotifyHandler::new(stage.to_str().unwrap(), mnt.to_str().unwrap(), mgr, 1)
                    .unwrap(),
            );
            if prime {
                // One chunk from the own backend opens the borrowing gate, so the mount's
                // reads borrow the rest even where one event spans the whole blob (large pages).
                let blob = handler.blob_backings[0].blob.blob();
                let first = blob.get_chunk_info(0).unwrap();
                blob.get_blob_object()
                    .unwrap()
                    .fetch_range_uncompressed(
                        first.uncompressed_offset(),
                        first.uncompressed_size() as u64,
                    )
                    .unwrap();
            }
            spawn_worker(&handler);
            handler.arm().unwrap();
            handler.mount().unwrap();
            let files: Vec<_> = read_all_cold(&mnt)
                .into_iter()
                .map(|(p, data)| (p.strip_prefix(&mnt).unwrap().to_path_buf(), data))
                .collect();
            (handler, mnt, files)
        };
        let (lender, lender_mnt, want) = serve(&lender_work, lender_mgr, false);
        let lender_file = lender_work
            .path()
            .join("stage")
            .join(format!("{FIXTURE_BLOB}.blob.data"));

        // A group that counts and allows every pre-content event on the lender's cache file.
        // SAFETY: `fanotify_init` only takes integer flags; the result is checked.
        let raw = unsafe {
            libc::fanotify_init(
                FAN_CLASS_PRE_CONTENT | libc::FAN_CLOEXEC | libc::FAN_NONBLOCK,
                libc::O_RDONLY as u32,
            )
        };
        assert!(raw >= 0, "{}", std::io::Error::last_os_error());
        // SAFETY: `raw` is the new group descriptor, owned by nothing else.
        let group = unsafe { OwnedFd::from_raw_fd(raw) };
        let path = std::ffi::CString::new(lender_file.to_str().unwrap()).unwrap();
        // SAFETY: `raw` is the live group and `path` a NUL-terminated path.
        let marked = unsafe {
            libc::fanotify_mark(
                raw,
                libc::FAN_MARK_ADD,
                FAN_PRE_ACCESS,
                libc::AT_FDCWD,
                path.as_ptr(),
            )
        };
        assert_eq!(marked, 0, "{}", std::io::Error::last_os_error());
        let events = Arc::new(AtomicUsize::new(0));
        let done = Arc::new(AtomicBool::new(false));
        let counter = {
            let (events, done) = (events.clone(), done.clone());
            std::thread::spawn(move || {
                let mut buf = vec![0u8; 4096];
                while !done.load(Ordering::Acquire) {
                    // SAFETY: `buf` is writable for its length and `raw` is the live group.
                    let n = unsafe { libc::read(raw, buf.as_mut_ptr().cast(), buf.len()) };
                    if n <= 0 {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                        continue;
                    }
                    for_each_parsable_event(&buf[..n as usize], |meta, _| {
                        if meta.fd >= 0 {
                            events.fetch_add(1, Ordering::SeqCst);
                            write_response(raw, meta.fd, FAN_ALLOW);
                            // SAFETY: the event's descriptor is ours to close, once.
                            drop(unsafe { OwnedFd::from_raw_fd(meta.fd) });
                        }
                    });
                }
            })
        };

        let before = nydus_storage::cache::borrow_counters();
        let (borrower, mnt, got) = serve(&work, mgr, true);
        assert_eq!(got, want, "the borrower reads other bytes than the lender");
        let borrowed = nydus_storage::cache::borrow_counters().chunks - before.chunks;
        let during = events.load(Ordering::SeqCst);

        let plain = File::open(&lender_file).unwrap();
        // SAFETY: `lseek` only takes integers; `plain` is open.
        let data = unsafe { libc::lseek(plain.as_raw_fd(), 0, libc::SEEK_DATA) };
        assert!(data >= 0);
        std::thread::sleep(std::time::Duration::from_millis(100));
        let after_seek = events.load(Ordering::SeqCst);
        let mut byte = [0u8; 1];
        plain.read_exact_at(&mut byte, data as u64).unwrap();
        let after_read = events.load(Ordering::SeqCst);
        println!(
            "BORROW EVENTS: borrowed {borrowed} chunks, lender events while borrowing \
             {during}, after SEEK_DATA {after_seek}, after a plain read {after_read}"
        );
        done.store(true, Ordering::Release);
        counter.join().unwrap();
        drop(group);
        borrower.stop();
        umount(&mnt);
        lender.stop();
        umount(&lender_mnt);

        assert!(borrowed > 0, "nothing was borrowed");
        assert_eq!(during, 0, "borrowing raised events on the lender");
        assert_eq!(after_seek, during, "SEEK_DATA raised an event");
        assert!(
            after_read > after_seek,
            "the counting group sees no events at all"
        );
    }

    /// An event read by a process that died without answering it blocks its reader for as long
    /// as the group lives; `deny_stranded_events` answers it with `EIO`, including two events
    /// that dead readers in turn held under the same fd number, and leaves a descriptor that is
    /// not a fanotify group alone.
    ///
    /// Needs root, a >= 6.14 kernel and `NYDUS_FANOTIFY_TEST_DIR` on a file system with
    /// pre-content marks (ext4).
    #[test]
    #[ignore = "needs root, Linux >= 6.14 and NYDUS_FANOTIFY_TEST_DIR on ext4; misc/fanotify runs it"]
    fn a_dead_readers_event_is_denied_by_the_sweep() {
        use super::*;
        use crate::fanotify_sys::{FAN_CLASS_PRE_CONTENT, FAN_PRE_ACCESS};
        use std::sync::mpsc::Receiver;
        use std::time::Duration;

        let base = fanotify_test_dir();
        let dir = tempfile::TempDir::new_in(base).unwrap();
        // SAFETY: `fanotify_init` only takes integer flags; the result is checked.
        let raw = unsafe {
            libc::fanotify_init(
                FAN_CLASS_PRE_CONTENT | libc::FAN_CLOEXEC,
                libc::O_RDONLY as u32,
            )
        };
        assert!(raw >= 0, "{}", std::io::Error::last_os_error());
        // SAFETY: `raw` is the new group descriptor, owned by nothing else.
        let group = unsafe { OwnedFd::from_raw_fd(raw) };

        // Starts a read of a fresh marked file and lets a child process read its event and exit
        // without answering it. Returns the blocked read's outcome and the event's fd number.
        let strand = |name: &str| -> (Receiver<std::result::Result<usize, Option<i32>>>, i32) {
            let file = dir.path().join(name);
            std::fs::write(&file, [7u8; 4096]).unwrap();
            let path = std::ffi::CString::new(file.to_str().unwrap()).unwrap();
            // SAFETY: `raw` is the live group and `path` a NUL-terminated path.
            let marked = unsafe {
                libc::fanotify_mark(
                    raw,
                    libc::FAN_MARK_ADD,
                    FAN_PRE_ACCESS,
                    libc::AT_FDCWD,
                    path.as_ptr(),
                )
            };
            assert_eq!(marked, 0, "{}", std::io::Error::last_os_error());
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let read = File::open(&file).and_then(|f| f.read_at(&mut [0u8; 16], 0));
                let _ = tx.send(read.map_err(|e| e.raw_os_error()));
            });
            let mut queued = libc::pollfd {
                fd: raw,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: `queued` is one valid `pollfd`.
            assert_eq!(unsafe { libc::poll(&mut queued, 1, 10_000) }, 1, "no event");
            let mut pipe = [-1; 2];
            // SAFETY: `pipe` is writable for two descriptors.
            assert_eq!(unsafe { libc::pipe(pipe.as_mut_ptr()) }, 0);
            // SAFETY: the child only reads, writes and exits, all async-signal-safe.
            let child = unsafe { libc::fork() };
            if child == 0 {
                let mut buf = [0u8; 4096];
                // SAFETY: `buf` is writable for its length. The child keeps only the group and
                // the pipe, at fixed numbers, so the event takes the lowest free fd (3) in every
                // child; it reports that number and dies holding the event.
                unsafe {
                    libc::dup2(raw, 1001);
                    libc::dup2(pipe[1], 1000);
                    for fd in 3..1000 {
                        libc::close(fd);
                    }
                    libc::read(1001, buf.as_mut_ptr().cast(), buf.len());
                    let meta = buf.as_ptr().cast::<libc::fanotify_event_metadata>();
                    let fd = std::ptr::read_unaligned(meta).fd;
                    libc::write(1000, (&fd as *const i32).cast(), 4);
                    libc::_exit(0);
                }
            }
            // SAFETY: `pipe[1]` is this process's copy of the write end, closed once.
            unsafe { libc::close(pipe[1]) };
            // SAFETY: `pipe[0]` is the read end, owned by nothing else.
            let mut reported = File::from(unsafe { OwnedFd::from_raw_fd(pipe[0]) });
            let mut fd = [0u8; 4];
            std::io::Read::read_exact(&mut reported, &mut fd).unwrap();
            // SAFETY: `child` is our own child process.
            let reaped = unsafe { libc::waitpid(child, std::ptr::null_mut(), 0) };
            assert_eq!(reaped, child);
            assert!(
                rx.recv_timeout(Duration::from_millis(500)).is_err(),
                "the reader was answered although its event's reader died"
            );
            (rx, i32::from_ne_bytes(fd))
        };
        let (first, first_fd) = strand("first");
        let (second, second_fd) = strand("second");
        assert_eq!((first_fd, second_fd), (3, 3));

        // A bound at or below the fd number reaches neither event.
        assert_eq!(deny_stranded_events(raw, first_fd).unwrap(), Some(0));
        assert_eq!(deny_stranded_events(raw, first_fd + 1).unwrap(), Some(2));
        for stranded in [first, second] {
            assert_eq!(
                stranded.recv_timeout(Duration::from_secs(10)).unwrap(),
                Err(Some(libc::EIO))
            );
        }
        assert_eq!(deny_stranded_events(raw, first_fd + 1).unwrap(), Some(0));
        let plain = File::open(dir.path()).unwrap();
        assert_eq!(deny_stranded_events(plain.as_raw_fd(), 1).unwrap(), None);
        drop(group);
    }

    /// A parser panic reading a bootstrap's chunk digests fails the handler's construction.
    #[test]
    fn a_bootstrap_parser_panic_fails_installing_chunk_digests() {
        let bootstrap = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../tests/texture/bootstrap/rafs-v6-2.2.boot");
        crate::tests::panic_at_parse(1);
        let installed = super::install_bootstrap_digests(&bootstrap, &Default::default(), &[]);
        assert!(installed.unwrap_err().to_string().contains("panicked"));
    }

    #[test]
    fn deny_errno_passthrough_table() {
        use super::deny_errno_for;
        let e = |errno| std::io::Error::from_raw_os_error(errno);
        assert_eq!(deny_errno_for(&e(libc::ENOSPC)), libc::ENOSPC);
        assert_eq!(deny_errno_for(&e(libc::EDQUOT)), libc::EDQUOT);
        assert_eq!(deny_errno_for(&e(libc::EIO)), libc::EIO);
        // Everything else collapses to EIO — including errnos the kernel
        // would reject as deny payloads.
        assert_eq!(deny_errno_for(&e(libc::ENOENT)), libc::EIO);
        assert_eq!(
            deny_errno_for(&std::io::Error::other("no raw errno")),
            libc::EIO
        );

        // The shape the on-demand path actually produces: a cache `pwrite` that hit ENOSPC,
        // as a `StorageError`, converted at the storage boundary. The errno has to survive
        // -- answering EIO here tells a reader "I/O error" for a full disk, and answering
        // FAN_ALLOW would hand it an unfilled sparse hole full of zeros.
        let storage = nydus_storage::StorageError::cache_io(
            "pwrite",
            std::io::Error::from_raw_os_error(libc::ENOSPC),
        );
        assert_eq!(deny_errno_for(&std::io::Error::from(storage)), libc::ENOSPC);

        // ... and the same through a `Custom` wrapper, which `raw_os_error()` alone cannot see
        // through. This is the regression the switch to `source_errno` exists for.
        let storage = nydus_storage::StorageError::cache_io(
            "pwrite",
            std::io::Error::from_raw_os_error(libc::EDQUOT),
        );
        let wrapped = std::io::Error::other(crate::Error::from(storage));
        assert_eq!(
            wrapped.raw_os_error(),
            None,
            "precondition: wrapper hides the errno"
        );
        assert_eq!(deny_errno_for(&wrapped), libc::EDQUOT);

        // A fill whose data fails validation is denied, never allowed over the unfilled hole.
        let invalid = nydus_storage::StorageError::InvalidData("digest mismatch".to_string());
        assert_eq!(deny_errno_for(&std::io::Error::from(invalid)), libc::EIO);
    }

    use super::*;

    /// A bootstrap with data devices and no registered data blob would mount as one flat
    /// device and answer every file read with EIO, so the handler must refuse it.
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support copy_file_range")]
    fn test_refuses_bootstrap_whose_devices_have_no_data_blob() {
        let dir = tempfile::TempDir::new().unwrap();
        let root = env!("CARGO_MANIFEST_DIR");
        // This bootstrap's device table holds one data blob.
        std::fs::copy(
            format!("{root}/../tests/texture/bootstrap/rafs-v6-2.2.boot"),
            dir.path().join("bootstrap"),
        )
        .unwrap();
        // Any pollable fd stands in for a group fd: the check runs before it is used.
        // SAFETY: `eventfd` only takes integers; the result is checked below.
        let group = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC) };
        assert!(group >= 0);
        let err = FanotifyHandler::from_restored_fd(
            dir.path().to_str().unwrap(),
            dir.path().join("mnt").to_str().unwrap(),
            Arc::new(BlobCacheMgr::new()),
            1,
            // SAFETY: `group` is the eventfd just created (checked above) and is wrapped exactly
            // once.
            unsafe { File::from_raw_fd(group) },
        )
        .err()
        .expect("a handler without data blobs must be refused");
        assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err}");
    }

    /// A wrong layer set of the right size must be refused, and before any device file is
    /// linked: the blob cache manager may hold other bootstraps' blobs, so only the bootstrap's
    /// own device table says which blob backs which device.
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support copy_file_range")]
    fn refuses_data_blobs_that_do_not_match_the_device_table() {
        const BLOB: &str = "be7d77eeb719f70884758d1aa800ed0fb09d701aaec469964e9d54325f0d5fef";
        let root = env!("CARGO_MANIFEST_DIR");
        let work = tempfile::TempDir::new().unwrap();
        std::fs::copy(
            format!("{root}/../tests/texture/blobs/{BLOB}"),
            work.path().join(BLOB),
        )
        .unwrap();
        let config = r#"{
            "type": "bootstrap", "id": "rafs-v6", "domain_id": "d",
            "config_v2": {
                "version": 2, "id": "factory",
                "backend": { "type": "localfs", "localfs": { "dir": "WORK" } },
                "cache": { "type": "filecache", "filecache": { "work_dir": "WORK" } },
                "metadata_path": "ROOT/../tests/texture/bootstrap/rafs-v6-2.2.boot"
            }
        }"#
        .replace("WORK", work.path().to_str().unwrap())
        .replace("ROOT", root);
        let mut entry: nydus_api::config::BlobCacheEntry = serde_json::from_str(&config).unwrap();
        assert!(entry.prepare_configuration_info());
        let mgr = Arc::new(BlobCacheMgr::new());
        mgr.add_blob_entry(&entry).unwrap();

        let open = |device_id: &[u8; 64]| {
            let dir = tempfile::TempDir::new().unwrap();
            stage_bootstrap(dir.path(), |_, slot| slot.set_blob_id(device_id));
            // SAFETY: `eventfd` only takes integers; the result is checked below.
            let group = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC) };
            assert!(group >= 0);
            let result = FanotifyHandler::from_restored_fd(
                dir.path().to_str().unwrap(),
                dir.path().join("mnt").to_str().unwrap(),
                mgr.clone(),
                1,
                // SAFETY: `group` is the eventfd just created (checked above) and is wrapped
                // exactly once.
                unsafe { File::from_raw_fd(group) },
            );
            (result.map(|_| ()), dir)
        };

        let err = open(&[b'a'; 64])
            .0
            .expect_err("another image's layer must be refused");
        assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err}");
        assert!(
            !work.path().join("blob_0").exists(),
            "a refused bootstrap re-linked the device files"
        );

        // Accepting goes on to reopen the blob caches through a private fanotify group, which
        // needs CAP_SYS_ADMIN; the refusal above is decided before that.
        match open(BLOB.as_bytes().try_into().unwrap()).0 {
            Err(e) if nydus_utils::source_errno(&e) == Some(libc::EPERM) => {
                eprintln!("skipping the accepted half without CAP_SYS_ADMIN: {e}")
            }
            accepted => {
                accepted.expect("the bootstrap's own layer is accepted");
                assert!(work.path().join("blob_0").exists());
            }
        }
    }

    #[test]
    fn device_table_order_comes_from_the_bootstrap() {
        let ids = ["b".to_string(), "a".to_string()];
        let items = vec!["x", "a", "b"];
        assert_eq!(
            order_by_device_table(&ids, items, |s| s.to_string()).unwrap(),
            vec!["b", "a"]
        );
        let err = order_by_device_table(&ids, vec!["a"], |s| s.to_string()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    /// A panic while serving one event answers that event and the rest of its batch with
    /// `EIO`, fails the handler, and leaves every worker able to reach the shutdown barrier.
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support copy_file_range")]
    fn worker_panic_denies_the_batch_and_fails_the_handler() {
        let h = SocketHandler::start(2);
        inject_panic_on_next_event(h.handler.mountpoint());
        let (a, b) = (event_fd(), event_fd());
        let mut batch = pre_access_event(a);
        batch.extend_from_slice(&pre_access_event(b));
        h.send(&batch);
        let deny = fan_deny_errno(libc::EIO);
        assert_eq!(h.response(), (a, deny), "the panicking event is denied");
        assert_eq!(h.response(), (b, deny), "the rest of its batch is denied");
        assert!(h.handler.is_failed());

        // A failed handler keeps answering, with errors, until it is stopped.
        let c = event_fd();
        h.send(&pre_access_event(c));
        assert_eq!(h.response(), (c, deny));
        h.stop();
    }

    /// An event raised while a stopping handler seals its caches, with no worker left to serve
    /// it, is denied by the drain after the seal instead of being allowed when the group closes.
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support copy_file_range")]
    fn an_event_raised_during_a_seal_is_denied() {
        let h = SocketHandler::start(1);
        let peer = h.peer.try_clone().unwrap();
        let fd = event_fd();
        *h.handler.before_seal.lock().unwrap() = Some(Box::new(move || {
            let buf = pre_access_event(fd);
            // SAFETY: `buf` is readable for `buf.len()` bytes and `peer` is open.
            let n = unsafe {
                libc::write(
                    std::os::fd::AsRawFd::as_raw_fd(&peer),
                    buf.as_ptr() as *const libc::c_void,
                    buf.len(),
                )
            };
            assert_eq!(n, buf.len() as isize);
        }));
        h.handler.stop_and_seal();
        assert_eq!(h.response(), (fd, fan_deny_errno(libc::EIO)));
        h.stop();
    }

    /// Every answer is counted by verdict and errno, under the handler's mountpoint.
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support copy_file_range")]
    fn responses_are_counted_by_verdict_and_errno() {
        let h = SocketHandler::start(1);
        let counts = |verdict: &str, errno: &str| {
            super::response_counts()
                .into_iter()
                .find(|(mnt, v, e, _)| {
                    mnt == h.handler.mountpoint() && *v == verdict && *e == errno
                })
                .map(|(_, _, _, count)| count)
        };
        let allowed = event_fd();
        h.send(&pre_access_event(allowed));
        assert_eq!(h.response(), (allowed, FAN_ALLOW));
        // An event that cannot be filled is denied, as a fill that fails validation is.
        let denied = event_fd();
        h.send(&event_header(denied, FAN_PRE_ACCESS, 0));
        assert_eq!(h.response(), (denied, fan_deny_errno(libc::EIO)));
        h.handler.fail(&"test");
        let failed = event_fd();
        h.send(&pre_access_event(failed));
        assert_eq!(h.response(), (failed, fan_deny_errno(libc::EIO)));

        assert_eq!(counts("allow", ""), Some(1));
        assert_eq!(counts("deny", "EIO"), Some(1));
        assert_eq!(counts("deny", "ENOSPC"), Some(0));
        assert_eq!(counts("deny_failed", "EIO"), Some(1));
        let mountpoint = h.handler.mountpoint().to_path_buf();
        h.stop();
        let after_stop = |verdict: &str, errno: &str| {
            super::response_counts()
                .into_iter()
                .find(|(mnt, v, e, _)| *mnt == mountpoint && *v == verdict && *e == errno)
                .map(|(_, _, _, count)| count)
        };
        // The mountpoint keeps its counts once its handler is gone, so a handler replacing it
        // counts on instead of starting the series over.
        assert_eq!(after_stop("allow", ""), Some(1));
        assert_eq!(after_stop("deny", "EIO"), Some(1));
    }

    /// `FAN_Q_OVERFLOW` fails the whole handler: no worker serves the stream afterwards.
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support copy_file_range")]
    fn queue_overflow_stops_every_worker_from_serving() {
        let h = SocketHandler::start(2);
        // Sanity: a healthy handler allows an event that maps to no blob.
        let a = event_fd();
        h.send(&pre_access_event(a));
        assert_eq!(h.response(), (a, FAN_ALLOW));

        h.send(&event_header(FAN_NOFD, FAN_Q_OVERFLOW, 0));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !h.handler.is_failed() {
            assert!(
                std::time::Instant::now() < deadline,
                "overflow did not fail the handler"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        for _ in 0..4 {
            let fd = event_fd();
            h.send(&pre_access_event(fd));
            assert_eq!(h.response(), (fd, fan_deny_errno(libc::EIO)));
        }
        h.stop();
    }

    /// Serialize a `fanotify_event_info_range` record to raw bytes.
    fn range_record(offset: u64, count: u64) -> Vec<u8> {
        let rec = fanotify_event_info_range {
            hdr: fanotify_event_info_header {
                info_type: FAN_EVENT_INFO_TYPE_RANGE,
                pad: 0,
                len: std::mem::size_of::<fanotify_event_info_range>() as u16,
            },
            pad: 0,
            offset,
            count,
        };
        // SAFETY: `rec` is a `#[repr(C)]` POD struct.
        let bytes = unsafe {
            std::slice::from_raw_parts(
                &rec as *const _ as *const u8,
                std::mem::size_of::<fanotify_event_info_range>(),
            )
        };
        bytes.to_vec()
    }

    /// Build an event buffer: a (zeroed) metadata header followed by `records`.
    fn event_with_records(records: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; std::mem::size_of::<libc::fanotify_event_metadata>()];
        buf.extend_from_slice(records);
        buf
    }

    #[test]
    fn test_parse_range_extracts_record() {
        let buf = event_with_records(&range_record(0x4000, 0x1000));
        let r = FanotifyHandler::parse_range(&buf).expect("range record should be parsed");
        assert_eq!(r.offset, 0x4000);
        assert_eq!(r.count, 0x1000);
    }

    #[test]
    fn test_parse_range_absent_returns_none() {
        let buf = event_with_records(&[]);
        assert!(FanotifyHandler::parse_range(&buf).is_none());
    }

    #[test]
    fn test_parse_range_truncated_returns_none() {
        // A record whose header claims the full length but whose body is truncated must be
        // rejected rather than read out of bounds.
        let mut rec = range_record(1, 2);
        rec.truncate(rec.len() - 4);
        let buf = event_with_records(&rec);
        assert!(FanotifyHandler::parse_range(&buf).is_none());
    }

    #[test]
    fn test_fan_deny_errno_encoding() {
        // Kernel macro: FAN_DENY (0x02) in the low bits, errno in the top 8 bits
        // (FAN_ERRNO_SHIFT = 32 - FAN_ERRNO_BITS = 24).
        let resp = fan_deny_errno(libc::EIO);
        assert_eq!(resp & 0x0000_ffff, 0x02);
        assert_eq!((resp >> 24) & 0xff, libc::EIO as u32);
        // Exact kernel-computed value for EIO (5): 0x02 | (5 << 24) = 0x0500_0002.
        assert_eq!(resp, 0x0500_0002);
    }

    // ---- mount option construction (Part 2d) ------------------------------

    #[test]
    fn test_device_options_join_in_order() {
        let blobs = vec![
            PathBuf::from("/cache/blob_0"),
            PathBuf::from("/cache/blob_1"),
        ];
        let opts = build_erofs_device_options(&blobs).expect("plain paths are accepted");
        // Device-table order is load-bearing: the Nth `device=` entry backs the Nth
        // slot in the EROFS device table.
        assert_eq!(opts, "device=/cache/blob_0,device=/cache/blob_1");
    }

    #[test]
    fn test_device_options_empty_is_empty_string() {
        // A bootstrap-only image has no data blobs; `mount_erofs` maps this to a NULL
        // data pointer rather than an empty C string.
        assert_eq!(
            build_erofs_device_options(&[]).expect("no devices is valid"),
            ""
        );
    }

    #[test]
    fn test_device_options_reject_comma_in_path() {
        // A comma would silently split one path into two bogus mount options.
        let blobs = vec![PathBuf::from("/cache/we,ird/blob_0")];
        let err = build_erofs_device_options(&blobs).expect_err("comma must be rejected");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("comma"),
            "error should name the problem: {err}"
        );
    }

    #[test]
    fn test_device_options_have_no_total_length_limit() {
        // Each device is its own fsconfig(2) call, so a large device table under a deep cache
        // dir mounts even though the joined list is far past mount(2)'s one-page data limit.
        let blobs: Vec<_> = (0..128)
            .map(|i| PathBuf::from(format!("/{}/blob_{i}", "d".repeat(140))))
            .collect();
        let opts = build_erofs_device_options(&blobs).expect("128 deep devices are valid");
        assert!(opts.len() > 4 * 4096);
        assert_eq!(opts.split(',').count(), 128);
    }

    #[test]
    fn test_device_options_bound_each_path() {
        let at_limit = PathBuf::from(format!("/{}", "d".repeat(FSCONFIG_VALUE_MAX - 1)));
        build_erofs_device_options(std::slice::from_ref(&at_limit))
            .expect("a path of exactly the fsconfig value limit is valid");
        let over = PathBuf::from(format!("/{}", "d".repeat(FSCONFIG_VALUE_MAX)));
        let err = build_erofs_device_options(&[over]).expect_err("an over-long path is rejected");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("shorter blob cache directory"),
            "error should say how to fix it: {err}"
        );
    }

    #[test]
    fn inode_share_needs_fingerprints_and_verified_caches() {
        use crate::erofs_ishare::MountOutcome;
        assert_eq!(inode_share_refusal(Ok(true), &[]), None);
        let (outcome, reason) = inode_share_refusal(Ok(false), &[]).unwrap();
        assert_eq!(outcome, MountOutcome::NoFingerprints);
        assert!(reason.contains("no fingerprints"));
        let (outcome, reason) = inode_share_refusal(Ok(true), &["b1".to_string()]).unwrap();
        assert_eq!(outcome, MountOutcome::Unverified);
        assert!(reason.contains("b1"), "{reason}");
        assert!(inode_share_refusal(Err(ErrorKind::NotFound.into()), &[]).is_some());

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bootstrap");
        let mut image = vec![0u8; 4096];
        std::fs::write(&path, &image).unwrap();
        assert!(!bootstrap_has_fingerprints(&path).unwrap());
        let mut sb = RafsV6SuperBlock::new();
        sb.set_ishare_xattr_prefix(1024).unwrap();
        let at = EROFS_SUPER_OFFSET as usize;
        image[at..at + sb.as_ref().len()].copy_from_slice(sb.as_ref());
        std::fs::write(&path, &image).unwrap();
        assert!(bootstrap_has_fingerprints(&path).unwrap());
    }

    #[test]
    fn test_inode_share_options_append_the_domain() {
        assert_eq!(
            erofs_inode_share_options("device=/c/blob_0", "d").unwrap(),
            "device=/c/blob_0,inode_share,domain_id=d"
        );
        assert_eq!(
            erofs_inode_share_options("", "d").unwrap(),
            "inode_share,domain_id=d"
        );
        let long = "d".repeat(FSCONFIG_VALUE_MAX + 1);
        for bad in ["", "a,b", long.as_str()] {
            let err = erofs_inode_share_options("device=/x", bad).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
        }
    }

    // ---- event buffer walking (Parts 2a / 2b) ----------------------------

    /// Serialize a `fanotify_event_metadata` header with the given fd and mask.
    ///
    /// `event_len` covers the header plus `extra_len` trailing bytes.
    fn event_header(fd: i32, mask: u64, extra_len: usize) -> Vec<u8> {
        let meta = libc::fanotify_event_metadata {
            event_len: (std::mem::size_of::<libc::fanotify_event_metadata>() + extra_len) as u32,
            vers: libc::FANOTIFY_METADATA_VERSION,
            reserved: 0,
            metadata_len: std::mem::size_of::<libc::fanotify_event_metadata>() as u16,
            mask,
            fd,
            pid: 0,
        };
        // SAFETY: `fanotify_event_metadata` is a `#[repr(C)]` POD struct.
        unsafe {
            std::slice::from_raw_parts(
                &meta as *const _ as *const u8,
                std::mem::size_of::<libc::fanotify_event_metadata>(),
            )
        }
        .to_vec()
    }

    /// Offset of the `vers` field within `fanotify_event_metadata`.
    const VERS_OFFSET: usize = std::mem::offset_of!(libc::fanotify_event_metadata, vers);

    #[test]
    fn test_overflow_record_is_recognisable_by_nofd() {
        // The FAN_Q_OVERFLOW record is what `process_event_buffer` keys on to fail
        // closed. Guard the two properties that make it detectable.
        let buf = event_header(FAN_NOFD, FAN_Q_OVERFLOW, 0);
        // SAFETY: `buf` holds a full event header (`event_header` builds one), and `read_unaligned`
        // imposes no alignment requirement.
        let meta = unsafe {
            std::ptr::read_unaligned(buf.as_ptr() as *const libc::fanotify_event_metadata)
        };
        assert_eq!(meta.fd, FAN_NOFD);
        assert_ne!(meta.mask & FAN_Q_OVERFLOW, 0);
        assert_eq!(meta.vers, libc::FANOTIFY_METADATA_VERSION);
    }

    #[test]
    fn test_deny_walk_stops_at_bad_version() {
        // A record whose metadata version is unknown has an untrusted layout: the
        // walk must stop there rather than read an `fd` field that may be garbage.
        let hdr_len = std::mem::size_of::<libc::fanotify_event_metadata>();
        let mut buf = event_header(7, FAN_PRE_ACCESS, 0);
        buf.extend_from_slice(&event_header(8, FAN_PRE_ACCESS, 0));
        buf[hdr_len + VERS_OFFSET] = libc::FANOTIFY_METADATA_VERSION.wrapping_add(1);

        assert_eq!(
            walk_deniable_events(&buf),
            vec![7],
            "the second record's fd must not be touched once the version is unknown"
        );
    }

    #[test]
    fn test_deny_walk_stops_at_bogus_event_len() {
        // event_len smaller than the fixed header makes the next boundary unknowable.
        let hdr_len = std::mem::size_of::<libc::fanotify_event_metadata>();
        let mut buf = event_header(7, FAN_PRE_ACCESS, 0);
        buf.extend_from_slice(&event_header(8, FAN_PRE_ACCESS, 0));
        buf[hdr_len..hdr_len + 4].copy_from_slice(&4u32.to_ne_bytes());

        assert_eq!(walk_deniable_events(&buf), vec![7]);
    }

    #[test]
    fn test_deny_walk_stops_when_record_runs_past_buffer() {
        // A truncated read: the last record claims more bytes than were delivered.
        let hdr_len = std::mem::size_of::<libc::fanotify_event_metadata>();
        let mut buf = event_header(7, FAN_PRE_ACCESS, 0);
        buf.extend_from_slice(&event_header(8, FAN_PRE_ACCESS, 64));
        assert!(buf.len() < 2 * hdr_len + 64);

        assert_eq!(walk_deniable_events(&buf), vec![7]);
    }

    #[test]
    fn test_deny_walk_covers_whole_batch_and_skips_nofd() {
        // The happy path for the structural-failure and shutdown drains: every fd in
        // the batch is accounted for, and the fd-less overflow record is skipped
        // rather than treated as a descriptor to close.
        let mut buf = event_header(7, FAN_PRE_ACCESS, 0);
        buf.extend_from_slice(&event_header(FAN_NOFD, FAN_Q_OVERFLOW, 0));
        buf.extend_from_slice(&event_header(9, FAN_PRE_ACCESS, 0));

        assert_eq!(walk_deniable_events(&buf), vec![7, 9]);
    }

    /// Only a fanotify group is denied: another descriptor parked under the same name, such as
    /// `/dev/fuse`, would have its bytes parsed as events naming descriptors to close.
    #[test]
    #[cfg_attr(miri, ignore = "Miri file descriptors are not in /proc/self/fd")]
    fn a_denying_group_refuses_a_descriptor_that_is_not_a_fanotify_group() {
        let not_a_group: OwnedFd = File::open("/dev/null").unwrap().into();
        let refused = DenyingGroup::spawn(not_a_group, Path::new("/nonexistent"));
        assert_eq!(
            refused.err().map(|e| e.kind()),
            Some(ErrorKind::InvalidInput)
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support SOCK_SEQPACKET")]
    fn a_denying_group_answers_an_event_queued_before_it_drops() {
        let mut fds = [0; 2];
        // SAFETY: `fds` is a writable array of two descriptors, as `socketpair` requires.
        let ret = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        };
        assert_eq!(ret, 0);
        // SAFETY: both are the sockets just created above, each wrapped exactly once.
        let (group, peer) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        // The event fd the deny closes: a descriptor of this process, as a read hands it over.
        let event_fd = std::os::fd::IntoRawFd::into_raw_fd(File::open("/dev/null").unwrap());
        let event = event_header(event_fd, FAN_PRE_ACCESS, 0);
        let counts = Arc::new(ResponseCounts::default());
        let denying = DenyingGroup::spawn_unchecked(group, counts.clone()).unwrap();
        // SAFETY: `event` is readable for its length.
        let sent = unsafe { libc::write(peer.as_raw_fd(), event.as_ptr().cast(), event.len()) };
        assert_eq!(sent, event.len() as isize);
        // Answered by the thread or, at the latest, by the drain on drop.
        drop(denying);
        let mut resp = [0u8; std::mem::size_of::<fanotify_response>()];
        // SAFETY: `resp` is writable for its length; the queued answer makes this not block.
        let n = unsafe { libc::read(peer.as_raw_fd(), resp.as_mut_ptr().cast(), resp.len()) };
        assert_eq!(n, resp.len() as isize, "the event was never answered");
        assert_eq!(i32::from_ne_bytes(resp[..4].try_into().unwrap()), event_fd);
        assert_eq!(
            u32::from_ne_bytes(resp[4..].try_into().unwrap()),
            fan_deny_errno(libc::EIO)
        );
        assert_eq!(counts.denied_failed.load(Ordering::Relaxed), 1);
    }

    /// Collect the fds that [`FanotifyHandler::deny_events_in_buffer`] would answer.
    ///
    /// Drives the production walk ([`for_each_parsable_event`]) — the part whose
    /// termination rules strand readers in `D` state when they are wrong — without
    /// needing a live fanotify group (root + kernel ≥ 6.14). The `write`/`close` pair
    /// itself is covered by `misc/fanotify/*.sh`.
    fn walk_deniable_events(buf: &[u8]) -> Vec<RawFd> {
        let mut fds = Vec::new();
        for_each_parsable_event(buf, |meta, _| {
            if meta.fd >= 0 {
                fds.push(meta.fd as RawFd);
            }
        });
        fds
    }

    /// An unheld pending registry entry (its daemon died, or the rename after its mount
    /// failed) counts as live while its mountpoint is mounted, since it may name that mount.
    #[test]
    fn an_unheld_pending_entry_is_live_while_its_mountpoint_is_mounted() {
        use super::{mount_entry_is_live, mount_entry_path};
        let dir = tempfile::tempdir().unwrap();
        let entry = mount_entry_path(&dir.path().join("b.blob.data"), "pending-1-0");
        // `/proc` is mounted on every host this code runs on; the temp dir is not a mountpoint.
        std::fs::write(&entry, "/proc").unwrap();
        assert!(mount_entry_is_live(&entry, "pending-1-0").unwrap());
        std::fs::write(&entry, dir.path().as_os_str().as_encoded_bytes()).unwrap();
        assert!(!mount_entry_is_live(&entry, "pending-1-0").unwrap());
    }

    #[test]
    fn inode_share_domain_needs_every_device_to_agree() {
        use super::common_domain;
        let d = |s: &str| Some(s.to_string());
        assert_eq!(common_domain(&[d("a"), d("a")]), d("a"));
        assert_eq!(common_domain(&[d("a"), d("b")]), None);
        assert_eq!(common_domain(&[d("a"), None]), None);
        assert_eq!(common_domain(&[None, d("a")]), None);
        assert_eq!(common_domain(&[]), None);
    }

    #[test]
    fn is_mounted_at_recognises_a_real_mountpoint_and_rejects_a_plain_directory() {
        use super::is_mounted_at;
        use std::path::Path;
        // `/proc` is mounted on every host this code runs on; a temp dir under it is not.
        assert!(is_mounted_at(Path::new("/proc")));

        let dir = tempfile::TempDir::new().unwrap();
        assert!(
            !is_mounted_at(dir.path()),
            "a plain directory must not look mounted, or mount() would skip and leave the \
             image unserved"
        );

        // A path that merely shares a prefix with a mountpoint is not one.
        assert!(!is_mounted_at(Path::new("/proc-not-really")));
    }
}

/// The event buffer is filled by the kernel but walked with unchecked `read_unaligned`s, so these
/// proofs check that no record length, however corrupt, moves a read past the buffer.
#[cfg(kani)]
mod verification {
    use super::*;

    /// A metadata header, two info headers and a range record.
    const BUF: usize = size_of::<libc::fanotify_event_metadata>()
        + 2 * size_of::<fanotify_event_info_header>()
        + size_of::<fanotify_event_info_range>();

    fn any_prefix(buf: &[u8; BUF]) -> &[u8] {
        let len: usize = kani::any();
        kani::assume(len <= BUF);
        &buf[..len]
    }

    #[kani::proof]
    #[kani::unwind(10)]
    fn parse_range_stays_in_bounds() {
        let buf: [u8; BUF] = kani::any();
        let raw = any_prefix(&buf);
        if let Some(range) = FanotifyHandler::parse_range(raw) {
            assert_eq!(range.hdr.info_type, FAN_EVENT_INFO_TYPE_RANGE);
        }
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn event_walk_stays_in_bounds() {
        let buf: [u8; BUF] = kani::any();
        let raw = any_prefix(&buf);
        let mut walked = 0usize;
        for_each_parsable_event(raw, |meta, record| {
            assert_eq!(record.len(), meta.event_len as usize);
            walked += record.len();
        });
        assert!(walked <= raw.len());
    }
}
