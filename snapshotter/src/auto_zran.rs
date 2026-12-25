// Copyright (C) 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: (Apache-2.0 AND BSD-3-Clause)

//! Low-priority background node-local zran artifact generation.
//!
//! Triggered by structured prefetch profiles submitted to the sysctl API by the
//! access tracer (after pod-startup settle). The worker dequeues each job and
//! runs `local_accel::convert` to produce a RAFS v6 + zran artifact node-locally,
//! then uploads the artifact (merged bootstrap + per-layer zran indexes +
//! optional prefetch blob + a small auto-accel manifest JSON) into containerd's
//! content store with labels linking it to the original image manifest. Spegel
//! mirrors the artifact to peer nodes; subsequent pods of the same image on any
//! node get a fanotify-served mount of the converted bootstrap on top of the
//! original, unchanged gzip layers — no tag change, no sha256 churn.

use crate::access_tracer::AccessTracer;
use crate::auto_accel_sidecar::SidecarLocator;
use crate::config::{AutoZranConfig, ContainerdConfig, SchedClass as ConfigSchedClass};
use crate::containerd_grpc::ContainerdFault;
use crate::containerd_lookup::{ContainerdLookup, ManifestInfo, MissingLayers};
use crate::containerd_transfer::{BackfillReport, LayerBackfill};
use crate::content_store::{ContentStoreClient, containerd_fault_of};
use crate::local_accel::{
    self, LocalAccelConfig, NodeLocalArtifact, SchedClass as AccelSchedClass,
};
use crate::peer_mirror::PullOutcome;
use crate::prefetch_profile::{PrefetchProfile, PrefetchProfileStore};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_channel::{Receiver, Sender, WeakSender};
use tracing::{debug, error, info, warn};

/// Version of `AutoAccelManifest`. A sidecar whose manifest carries another version is treated as
/// absent and reconverted; bump it when the artifact's content changes for every image (such as
/// the layer merge rules), since the record name does not change. Since version 4 every sidecar
/// comes from a build that checked each layer against its diff ID, so an older one, from this
/// node or a peer, is never served.
pub const AUTO_ACCEL_MANIFEST_VERSION: u32 = 4;

/// Auto-accel sidecar manifest written into containerd's content store
/// alongside the bootstrap + zran index + prefetch blobs. The whole JSON is
/// itself a content blob (so spegel mirrors it), and we register it under
/// the well-known ref `nydus-auto-accel:v1:<subject_manifest_digest>` so
/// peer nodes can discover it without enumerating labels.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AutoAccelManifest {
    pub version: u32,
    /// Original image manifest digest (the GC subject).
    pub subject_manifest_digest: String,
    /// Human-readable image ref hint (NOT load-bearing).
    pub image_ref: String,
    pub bootstrap: AutoAccelDescriptor,
    /// Per-layer zran index blobs (same order as the original gzip layers).
    pub zran_indexes: Vec<AutoAccelLayerDescriptor>,
    /// Optional packed prefetch blob (only set when convert had prefetch_files).
    pub prefetch_blob: Option<AutoAccelDescriptor>,
    /// OCI image config sentinel fields. Spegel's `FingerprintMediaType`
    /// only recognises a JSON blob as an OCI image config when the body
    /// contains `architecture`, `os`, AND `rootfs` keys (see
    /// spegel/pkg/oci/oci.go). A blob it can't classify gets served as
    /// 404 from `/v2/blobs` even when it's physically present in
    /// containerd's content store — that broke the cross-node config
    /// fetch with "response status=404 Not Found" while every layer blob
    /// served 200. These three fields are inert (linux/amd64 + empty layer
    /// list) and the only cost is ~30 bytes on the wire.
    ///
    /// Kept UNCONDITIONALLY: Spegel-gossip-specific, but harmless (inert
    /// metadata) to any non-Spegel peer mirror; removing them would break
    /// the Spegel preset's config fetch.
    #[serde(default = "default_oci_architecture")]
    pub architecture: String,
    #[serde(default = "default_oci_os")]
    pub os: String,
    #[serde(default = "default_oci_rootfs")]
    pub rootfs: OciConfigRootfs,
}

/// Minimal OCI image-config `rootfs` shape — exists only to satisfy
/// spegel's `FingerprintMediaType` heuristic. Contents are inert.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct OciConfigRootfs {
    #[serde(rename = "type")]
    pub kind: String,
    pub diff_ids: Vec<String>,
}

fn default_oci_architecture() -> String {
    "amd64".to_string()
}

fn default_oci_os() -> String {
    "linux".to_string()
}

fn default_oci_rootfs() -> OciConfigRootfs {
    OciConfigRootfs {
        kind: "layers".to_string(),
        diff_ids: Vec::new(),
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AutoAccelDescriptor {
    pub digest: String,
    pub size: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AutoAccelLayerDescriptor {
    /// Original gzip layer digest (== nydus zran data blob id).
    pub layer_digest: String,
    pub digest: String,
    pub size: u64,
}

// OCI image-manifest types + assembly helper now live in
// `crate::auto_accel_oci`. The producer and consumer share that module
// for a single wire-schema definition. Re-export the constants the
// producer below references so the rest of this file stays terse.
pub use crate::auto_accel_oci::{
    AUTO_ACCEL_BOOTSTRAP_MEDIATYPE, AUTO_ACCEL_CONFIG_MEDIATYPE, AUTO_ACCEL_INDEX_MEDIATYPE,
    AUTO_ACCEL_LAYER_DIGEST_ANNOTATION, AUTO_ACCEL_PREFETCH_MEDIATYPE,
    AUTO_ACCEL_SUBJECT_ANNOTATION, OCI_MANIFEST_MEDIATYPE, OciDescriptor, OciImageManifest,
    OciManifestInputs, build_oci_manifest,
};

/// Dependencies that the conversion worker needs in addition to the static
/// `AutoZranConfig`. Bundled so the manager's `start()` signature stays
/// terse and the worker_loop can take a single Arc.
#[derive(Clone)]
pub struct ConversionDeps {
    pub content_store: ContentStoreClient,
    pub containerd: ContainerdConfig,
    pub containerd_lookup: Arc<ContainerdLookup>,
    pub access_tracer: Arc<AccessTracer>,
    pub layer_backfill: LayerBackfill,
    pub sidecar_locator: Arc<SidecarLocator>,
}

/// Which half of the two-stage conversion a job represents.
///
/// Both stages share one per-image on-disk `work_dir` (keyed by `job_key`), so
/// stage 2 can reuse stage 1's create+merge output. They are deduped
/// independently (see [`dedupe_key`]) so a `Base` enqueue at prepare and an
/// `Optimize` enqueue at tracer settle for the same image can both be queued.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum AutoZranStage {
    /// create + merge with an EMPTY prefetch list → a fully servable sidecar
    /// (the optimize step is skipped, see `local_accel::convert`). Enqueued
    /// immediately at the first eligible `prepare` so peers can fetch a
    /// sidecar as soon as it lands, long before this pod's tracer settles.
    Base,
    /// Enqueued on tracer settle. Ends the capture once a sidecar exists; the
    /// base sidecar is final (see [`run_optimize_stage`]). Without one it
    /// uploads the `Base` stage's on-disk artifact or converts first (handles
    /// "settle arrived before base").
    Optimize,
}

impl AutoZranStage {
    /// Short, dedupe-key-safe discriminant tag.
    fn tag(self) -> &'static str {
        match self {
            AutoZranStage::Base => "base",
            AutoZranStage::Optimize => "opt",
        }
    }
}

/// What triggered a conversion job. Drives the worker's re-optimize gate: an
/// [`JobOrigin::ReconSweep`] optimize job for an image whose base sidecar does
/// not exist yet is *deferred* rather than run as a full-pipeline conversion —
/// a profiled-but-non-candidate image (e.g. a published `*-nydus` image the
/// tracer happened to see) would otherwise fail conversion and burn the failure
/// backoff on every slow pass. Settle-driven jobs keep the full-pipeline
/// fallback for the legitimate settle-before-base race.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub enum JobOrigin {
    /// Tracer settle or sysctl force-settle: this node just captured the
    /// profile and wants it optimized now. When no base sidecar exists yet the
    /// optimize stage runs the full pipeline once WITH prefetch (the profile is
    /// never lost — see the ordering note on [`run_conversion`]).
    #[default]
    Settle,
    /// Reconciler slow-pass re-optimize sweep replaying a persisted profile to
    /// recover an image wedged at Base. Proceeds only when a base sidecar
    /// already exists; otherwise the job is deferred to a later pass.
    ReconSweep,
}

/// Conversion job persisted in memory while waiting for the worker.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AutoZranJob {
    pub image: String,
    pub stage: AutoZranStage,
    /// Empty for [`AutoZranStage::Base`]; the captured access profile (in
    /// first-seen order) for [`AutoZranStage::Optimize`].
    pub prefetch_files: Vec<String>,
    /// What triggered this job. Defaults to [`JobOrigin::Settle`] so older
    /// serialized jobs (no `origin` key) keep the full-pipeline fallback.
    #[serde(default)]
    pub origin: JobOrigin,
}

impl AutoZranJob {
    /// A stage-1 base job: empty prefetch, verified servable.
    pub fn base(image: String) -> Self {
        Self {
            image,
            stage: AutoZranStage::Base,
            prefetch_files: Vec::new(),
            origin: JobOrigin::Settle,
        }
    }

    /// A stage-2 optimize job from a settled prefetch profile. `None` when the
    /// profile captured no files (nothing to optimize for). `origin` records
    /// whether the profile came from a live settle or the recon sweep.
    pub fn from_profile(profile: &PrefetchProfile, origin: JobOrigin) -> Option<Self> {
        let prefetch_files = profile.prefetch_files();
        (!prefetch_files.is_empty()).then(|| Self {
            image: profile.image.clone(),
            stage: AutoZranStage::Optimize,
            prefetch_files,
            origin,
        })
    }
}

/// Snapshot of auto-zran worker state for sysctl and Prometheus exposition.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct AutoZranStatus {
    pub enabled: bool,
    pub queue_depth: usize,
    pub known_jobs: usize,
    pub running_jobs: u64,
    pub queued_total: u64,
    pub dropped_total: u64,
    pub skipped_total: u64,
    pub started_total: u64,
    pub succeeded_total: u64,
    pub failed_total: u64,
    /// Failed jobs whose image had a layer that does not decompress to its diff ID.
    #[serde(default)]
    pub diff_id_mismatch_total: u64,
    /// Attempts put off because containerd was unreachable (no failure strike).
    pub deferred_total: u64,
    /// Jobs given up after waiting [`OUTAGE_WAIT_BUDGET`] for containerd (no failure strike).
    pub abandoned_total: u64,
    /// Jobs on the queue, not yet picked up by the worker.
    pub pending_jobs: usize,
    /// Jobs whose latest attempt found containerd unreachable, sleeping until they are re-queued.
    pub waiting_jobs: usize,
    pub active_image: Option<String>,
}

impl AutoZranStatus {
    pub fn disabled() -> Self {
        Self::default()
    }
}

/// After this many consecutive conversion failures for one image, stop
/// enqueueing new jobs for it entirely (either stage). The negative cache is
/// memory-only: a snapshotter restart clears it, which is the intended manual
/// escape hatch for images that become convertible again (e.g. after a
/// `nydus-image` upgrade). Without this cap, a deterministically failing image
/// (zstd layers, a broken `nydus-image` binary, …) would re-run the full
/// conversion pipeline at EVERY pod prepare, forever — `try_enqueue_base`
/// fires on each prepare and a failed job releases its dedupe key.
const MAX_CONVERSION_FAILURES: u32 = 3;

static CONVERSION_SECONDS: [crate::local_accel::ConversionHistogram; 2] = [const {
    crate::local_accel::ConversionHistogram::new(crate::local_accel::CONVERSION_SECONDS_BOUNDS_US)
}; 2];

/// Wall time of jobs that converted the image (see [`converts`]) by `stage` (`base`,
/// `optimize`), from the start of the conversion (after any wait for a peer's sidecar) to its
/// upload.
pub fn conversion_seconds() -> [(
    &'static str,
    &'static crate::local_accel::ConversionHistogram,
); 2] {
    [
        ("base", &CONVERSION_SECONDS[0]),
        ("optimize", &CONVERSION_SECONDS[1]),
    ]
}

/// Spacing between retries before [`MAX_CONVERSION_FAILURES`] is reached;
/// doubles per recorded failure (5m after the first failure, 10m after the
/// second), so transient failures (containerd hiccup, disk pressure) retry
/// soon-ish while a hard-failing image doesn't burn CPU on every pod start.
const FAILURE_BACKOFF_BASE: Duration = Duration::from_secs(5 * 60);

/// First retry delay of a job put off because containerd was unreachable; doubles per attempt
/// up to [`UNAVAILABLE_RETRY_MAX`]. Such a job takes no failure strike and is retried until
/// containerd answers, at most [`UNAVAILABLE_RETRY_MAX`] after it is back.
const UNAVAILABLE_RETRY_BASE: Duration = Duration::from_secs(5);
const UNAVAILABLE_RETRY_MAX: Duration = Duration::from_secs(2 * 60);

/// How long a job may spend in retry delays for one containerd outage (time spent running
/// attempts does not count). Past it the job is dropped without a strike and its dedupe key
/// released, so it is enqueued afresh (a base job by the image's next prepare, an optimize job
/// by the recon sweep from its saved profile) instead of one job waiting forever.
const OUTAGE_WAIT_BUDGET: Duration = Duration::from_secs(60 * 60);

/// How long after startup containerd may stay unreachable before that is logged as an error
/// naming the configured socket. The snapshotter starts before containerd (containerd waits
/// for its READY), so a short outage at boot is expected; one this long is a misconfiguration
/// or a containerd that does not come up.
const CONTAINERD_STARTUP_GRACE: Duration = Duration::from_secs(5 * 60);

/// The delay before retry number `attempt` (1-based) of a job put off by a containerd outage.
fn unavailable_retry_delay(attempt: u32) -> Duration {
    UNAVAILABLE_RETRY_BASE
        .saturating_mul(2u32.saturating_pow(attempt.saturating_sub(1)))
        .min(UNAVAILABLE_RETRY_MAX)
}

/// A job waiting out a containerd outage.
#[derive(Default)]
struct OutageWait {
    /// Consecutive attempts that found containerd unreachable.
    attempts: u32,
    /// Sum of the retry delays handed out for them.
    waited: Duration,
}

/// Per-image record of consecutive conversion failures (both stages share it:
/// a base failure and an optimize failure both count against the image).
struct ImageFailures {
    count: u32,
    last_failure: Instant,
}

#[derive(Default)]
struct AutoZranMetrics {
    queued_total: AtomicU64,
    dropped_total: AtomicU64,
    skipped_total: AtomicU64,
    started_total: AtomicU64,
    succeeded_total: AtomicU64,
    failed_total: AtomicU64,
    diff_id_mismatch_total: AtomicU64,
    deferred_total: AtomicU64,
    abandoned_total: AtomicU64,
    running_jobs: AtomicU64,
    /// Deferred jobs whose retry delay has not run out yet (see [`AutoZranState::retry_due`]).
    waiting_jobs: AtomicU64,
}

struct AutoZranState {
    queue_depth: usize,
    queued_or_done: Mutex<HashSet<String>>,
    active_image: Mutex<Option<String>>,
    /// Negative cache: image → consecutive-failure record. Guards BOTH stages'
    /// enqueue paths (see [`MAX_CONVERSION_FAILURES`]). Memory-only by design.
    failures: Mutex<HashMap<String, ImageFailures>>,
    /// image ref → the manifest digest we last saw it resolve to. All other
    /// per-image state (`queued_or_done`, `failures`) is keyed by *ref*, so a
    /// tag repointed to new content would stay deduped/suppressed forever;
    /// [`AutoZranManager::note_sidecar_missing`] uses this map to detect the
    /// repoint and clear the stale state.
    last_manifest: Mutex<HashMap<String, String>>,
    /// Dedupe key → outage record of a job whose latest attempts found containerd unreachable
    /// (see [`AutoZranState::mark_waiting`]), through its retry delays and re-runs alike.
    /// Cleared when the job finishes or is abandoned.
    waiting: Mutex<HashMap<String, OutageWait>>,
    metrics: AutoZranMetrics,
}

impl AutoZranState {
    fn new(queue_depth: usize) -> Self {
        Self {
            queue_depth,
            queued_or_done: Mutex::new(HashSet::new()),
            active_image: Mutex::new(None),
            failures: Mutex::new(HashMap::new()),
            last_manifest: Mutex::new(HashMap::new()),
            waiting: Mutex::new(HashMap::new()),
            metrics: AutoZranMetrics::default(),
        }
    }

    fn mark_started(&self, job: &AutoZranJob) {
        self.metrics.started_total.fetch_add(1, Ordering::Relaxed);
        self.metrics.running_jobs.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut active) = self.active_image.lock() {
            *active = Some(job.image.clone());
        }
    }

    fn mark_finished(&self, job: &AutoZranJob, success: bool) {
        self.metrics.running_jobs.fetch_sub(1, Ordering::Relaxed);
        self.stop_waiting(job);
        if success {
            self.metrics.succeeded_total.fetch_add(1, Ordering::Relaxed);
            // Any successful stage resets the negative cache for the image.
            if let Ok(mut failures) = self.failures.lock() {
                failures.remove(&job.image);
            }
        } else {
            self.metrics.failed_total.fetch_add(1, Ordering::Relaxed);
            if let Ok(mut seen) = self.queued_or_done.lock() {
                seen.remove(&dedupe_key(&job.image, job.stage));
            }
            self.record_failure(&job.image);
        }
        self.clear_active(job);
    }

    /// A job the worker chose not to run (the re-optimize gate deferred it: no
    /// base sidecar yet). Unlike a failure, this records NO strike — the image
    /// is not non-convertible, it simply has no base to optimize against — and
    /// releases the `(image, stage)` dedupe key so a later sweep (or a real
    /// settle-driven optimize once the base exists) can enqueue again.
    fn mark_skipped(&self, job: &AutoZranJob) {
        self.metrics.running_jobs.fetch_sub(1, Ordering::Relaxed);
        self.metrics.skipped_total.fetch_add(1, Ordering::Relaxed);
        self.stop_waiting(job);
        if let Ok(mut seen) = self.queued_or_done.lock() {
            seen.remove(&dedupe_key(&job.image, job.stage));
        }
        self.clear_active(job);
    }

    /// A job whose attempt found containerd unreachable. That says nothing about the image, so
    /// it records NO strike. Returns the delay after which the worker re-sends the job
    /// ([`unavailable_retry_delay`] of its consecutive outage attempts); the job keeps its
    /// dedupe key meanwhile, as it is still pending. Returns `None` once the job's delays add
    /// up to [`OUTAGE_WAIT_BUDGET`]: it is abandoned and its dedupe key released.
    fn mark_waiting(&self, job: &AutoZranJob) -> Option<Duration> {
        self.metrics.running_jobs.fetch_sub(1, Ordering::Relaxed);
        self.clear_active(job);
        let key = dedupe_key(&job.image, job.stage);
        let delay = match self.waiting.lock() {
            Ok(mut waiting) => {
                let wait = waiting.entry(key.clone()).or_default();
                if wait.waited >= OUTAGE_WAIT_BUDGET {
                    waiting.remove(&key);
                    None
                } else {
                    wait.attempts = wait.attempts.saturating_add(1);
                    let delay = unavailable_retry_delay(wait.attempts);
                    wait.waited += delay;
                    Some(delay)
                }
            }
            Err(_) => Some(UNAVAILABLE_RETRY_BASE),
        };
        let Some(delay) = delay else {
            self.metrics.abandoned_total.fetch_add(1, Ordering::Relaxed);
            if let Ok(mut seen) = self.queued_or_done.lock() {
                seen.remove(&key);
            }
            return None;
        };
        self.metrics.deferred_total.fetch_add(1, Ordering::Relaxed);
        self.metrics.waiting_jobs.fetch_add(1, Ordering::Relaxed);
        Some(delay)
    }

    /// The retry delay of a job [`Self::mark_waiting`] returned ran out; it goes back on the
    /// queue, where it counts as queued, not waiting.
    fn retry_due(&self) {
        self.metrics.waiting_jobs.fetch_sub(1, Ordering::Relaxed);
    }

    fn stop_waiting(&self, job: &AutoZranJob) {
        if let Ok(mut waiting) = self.waiting.lock() {
            waiting.remove(&dedupe_key(&job.image, job.stage));
        }
    }

    fn clear_active(&self, job: &AutoZranJob) {
        if let Ok(mut active) = self.active_image.lock()
            && active.as_deref() == Some(job.image.as_str())
        {
            *active = None;
        }
    }

    /// Bump the per-image consecutive-failure count. Logs at warn exactly once
    /// when the count crosses [`MAX_CONVERSION_FAILURES`]; subsequent
    /// suppressed enqueues only log at debug.
    fn record_failure(&self, image: &str) {
        let Ok(mut failures) = self.failures.lock() else {
            return;
        };
        let record = failures.entry(image.to_string()).or_insert(ImageFailures {
            count: 0,
            last_failure: Instant::now(),
        });
        record.count = record.count.saturating_add(1);
        record.last_failure = Instant::now();
        if record.count == MAX_CONVERSION_FAILURES {
            warn!(
                image = %image,
                failures = record.count,
                "auto-zran conversion keeps failing; image marked non-convertible until snapshotter restart"
            );
        }
    }

    /// Whether an enqueue for `image` is suppressed by the failure negative
    /// cache: permanently once [`MAX_CONVERSION_FAILURES`] is reached, or
    /// temporarily while inside the exponential backoff window between
    /// earlier failures. `now` is injected for testability.
    fn enqueue_suppressed(&self, image: &str, now: Instant) -> bool {
        let Ok(failures) = self.failures.lock() else {
            return false;
        };
        let Some(record) = failures.get(image) else {
            return false;
        };
        if record.count >= MAX_CONVERSION_FAILURES {
            return true;
        }
        let window = FAILURE_BACKOFF_BASE * 2u32.saturating_pow(record.count.saturating_sub(1));
        now.saturating_duration_since(record.last_failure) < window
    }

    fn status(&self) -> AutoZranStatus {
        AutoZranStatus {
            enabled: true,
            queue_depth: self.queue_depth,
            known_jobs: self
                .queued_or_done
                .lock()
                .map(|seen| seen.len())
                .unwrap_or_default(),
            running_jobs: self.metrics.running_jobs.load(Ordering::Relaxed),
            queued_total: self.metrics.queued_total.load(Ordering::Relaxed),
            dropped_total: self.metrics.dropped_total.load(Ordering::Relaxed),
            skipped_total: self.metrics.skipped_total.load(Ordering::Relaxed),
            started_total: self.metrics.started_total.load(Ordering::Relaxed),
            succeeded_total: self.metrics.succeeded_total.load(Ordering::Relaxed),
            failed_total: self.metrics.failed_total.load(Ordering::Relaxed),
            diff_id_mismatch_total: self.metrics.diff_id_mismatch_total.load(Ordering::Relaxed),
            deferred_total: self.metrics.deferred_total.load(Ordering::Relaxed),
            abandoned_total: self.metrics.abandoned_total.load(Ordering::Relaxed),
            // Filled in by the manager, which owns the queue.
            pending_jobs: 0,
            waiting_jobs: self.metrics.waiting_jobs.load(Ordering::Relaxed) as usize,
            active_image: self
                .active_image
                .lock()
                .ok()
                .and_then(|active| active.clone()),
        }
    }
}

/// Queue manager for the single background zran conversion worker.
pub struct AutoZranManager {
    sender: Sender<AutoZranJob>,
    state: Arc<AutoZranState>,
}

impl std::fmt::Debug for AutoZranManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AutoZranManager").finish_non_exhaustive()
    }
}

impl AutoZranManager {
    /// A manager with no worker; the receiver stands in for it.
    #[cfg(test)]
    pub(crate) fn without_worker(depth: usize) -> (Arc<Self>, Receiver<AutoZranJob>) {
        let (sender, receiver) = async_channel::bounded(depth);
        let manager = Arc::new(Self {
            sender,
            state: Arc::new(AutoZranState::new(depth)),
        });
        (manager, receiver)
    }

    /// Start the manager when configured. Returns `None` when auto-zran is
    /// disabled so callers can keep the fast path branch-free.
    pub fn start(config: &AutoZranConfig, deps: ConversionDeps) -> Option<Arc<Self>> {
        if !config.enable {
            return None;
        }

        let depth = config.queue_depth.max(1);
        let (sender, receiver) = async_channel::bounded(depth);
        let state = Arc::new(AutoZranState::new(depth));
        let manager = Arc::new(Self {
            sender,
            state: state.clone(),
        });
        let worker_config = config.clone();
        let retry = manager.sender.downgrade();
        compio::runtime::spawn(report_unreachable_containerd(deps.content_store.clone())).detach();
        compio::runtime::spawn(async move {
            worker_loop(worker_config, deps, receiver, retry, state).await
        })
        .detach();
        info!(queue_depth = depth, "auto-zran worker started");
        Some(manager)
    }

    pub fn status(&self) -> AutoZranStatus {
        AutoZranStatus {
            pending_jobs: self.sender.len(),
            ..self.state.status()
        }
    }

    /// Directory-safe key of the job the (single) worker is currently converting,
    /// if any. The reconciler's stale-job-dir sweep (`recon::check_stale_autozran_dirs`)
    /// excludes this key (through [`Self::work_dir_in_use`]) so it never races the live
    /// worker: a long conversion's job
    /// dir can go a while without its own mtime changing (the worker writes into
    /// nested subdirs, which doesn't bump the parent's mtime), so mtime age alone
    /// isn't sufficient proof that a directory is abandoned.
    pub fn active_job_key(&self) -> Option<String> {
        self.state
            .active_image
            .lock()
            .ok()
            .and_then(|active| active.clone())
            .map(|image| job_key(&image))
    }

    /// Whether the work dir named `key` belongs to the running job or to a job waiting out a
    /// containerd outage, whose retry reuses the conversion in it. The recon stale-dir sweep
    /// leaves such a dir alone however old it is.
    pub fn work_dir_in_use(&self, key: &str) -> bool {
        self.active_job_key().as_deref() == Some(key)
            || self.state.waiting.lock().is_ok_and(|waiting| {
                [AutoZranStage::Base, AutoZranStage::Optimize]
                    .into_iter()
                    .any(|stage| waiting.contains_key(&stage_key(stage, key)))
            })
    }

    /// Enqueue the stage-1 BASE conversion for `image` without blocking the
    /// caller (the gRPC `prepare` path). Non-blocking channel push; deduped by
    /// the base job key so repeated prepares of the same image enqueue at most
    /// one base job. A no-op (dropped, counted) when the queue is full.
    pub fn try_enqueue_base(&self, image: &str) {
        self.enqueue(AutoZranJob::base(image.to_string()));
    }

    /// Record that a `prepare` for `image` resolved to `manifest_digest` and
    /// found no sidecar. Returns `true` when this reveals a **tag repoint**
    /// (the ref previously resolved to different content): in that case the
    /// per-ref dedupe keys and failure backoff are cleared so the new content
    /// can be converted, instead of staying suppressed until a snapshotter
    /// restart. The caller should also clear the access tracer's skip entry.
    pub fn note_sidecar_missing(&self, image: &str, manifest_digest: &str) -> bool {
        let mut last = match self.state.last_manifest.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        match last.insert(image.to_string(), manifest_digest.to_string()) {
            Some(prev) if prev != manifest_digest => {
                drop(last);
                info!(
                    image,
                    previous = %prev,
                    current = %manifest_digest,
                    "auto-zran: tag repointed to new content; clearing stale conversion state"
                );
                // A job still in a containerd-outage streak keeps its key: its retry resolves the
                // tag afresh and so converts the new content, and a second job would duplicate it.
                let waiting = self.state.waiting.lock().ok();
                if let Ok(mut seen) = self.state.queued_or_done.lock() {
                    for stage in [AutoZranStage::Base, AutoZranStage::Optimize] {
                        let key = dedupe_key(image, stage);
                        if !waiting.as_ref().is_some_and(|w| w.contains_key(&key)) {
                            seen.remove(&key);
                        }
                    }
                }
                drop(waiting);
                if let Ok(mut failures) = self.state.failures.lock() {
                    failures.remove(image);
                }
                true
            }
            _ => false,
        }
    }

    /// Enqueue the stage-2 OPTIMIZE conversion from a settled prefetch profile
    /// without blocking the sysctl request path. Deduped independently of the
    /// base stage, so this queues even when a base job for the same image is
    /// already queued/done. Origin [`JobOrigin::Settle`]: when no base sidecar
    /// exists the worker runs the full pipeline (settle-before-base race).
    /// Returns whether the job was accepted onto the queue.
    pub fn try_enqueue_profile(&self, profile: &PrefetchProfile) -> bool {
        self.enqueue_profile(profile, JobOrigin::Settle)
    }

    /// Shared body of [`Self::try_enqueue_profile`] and the recon sweep,
    /// parameterized by origin so the worker's re-optimize gate can tell a live
    /// settle apart from a replayed profile.
    fn enqueue_profile(&self, profile: &PrefetchProfile, origin: JobOrigin) -> bool {
        let Some(job) = AutoZranJob::from_profile(profile, origin) else {
            self.state
                .metrics
                .skipped_total
                .fetch_add(1, Ordering::Relaxed);
            debug!(image = %profile.image, "auto-zran skipped empty prefetch profile");
            return false;
        };
        self.enqueue(job)
    }

    /// Recon slow-pass driver for the wedge-at-Base limitation: re-enqueue
    /// the OPTIMIZE stage for every persisted prefetch profile. Cheap by
    /// construction — the existing guards do all the filtering: the per-image
    /// failure negative cache, the `(image, stage)` dedupe (once per process
    /// lifetime unless a run fails), the bounded queue, the worker's own
    /// `SidecarState::Optimized` early-exit for already-optimized sidecars, and
    /// — because these jobs carry [`JobOrigin::ReconSweep`] — the worker's
    /// re-optimize gate, which defers (no strike, dedupe key released) any
    /// profile whose image no longer resolves or whose base sidecar does not
    /// exist yet, so a profiled non-candidate image never triggers a failing
    /// conversion. Returns the number of profiles submitted to the enqueue path
    /// (not necessarily accepted).
    pub fn retry_stuck_optimizes(&self, store: &PrefetchProfileStore) -> usize {
        let profiles = match store.list() {
            Ok(profiles) => profiles,
            Err(e) => {
                warn!(
                    error = format!("{e:#}"),
                    "auto-zran re-optimize: listing prefetch profiles failed"
                );
                return 0;
            }
        };
        // Respect the bounded queue. This sweep runs every recon slow pass, so
        // on a node with more persisted profiles than the queue depth, blindly
        // enqueuing every one would flood the channel and log a drop warning
        // per rejected job on each pass. Stop once the queue is full; the
        // remainder are picked up next pass (the dedupe set and failure cache
        // make repeated passes idempotent). Dedup/suppressed profiles skip
        // without consuming a slot, so they never trip the capacity guard.
        let capacity = self.sender.capacity().unwrap_or(usize::MAX);
        let mut submitted = 0;
        let mut deferred = 0;
        for profile in &profiles {
            if self.sender.len() >= capacity {
                deferred = profiles.len() - submitted;
                break;
            }
            self.enqueue_profile(profile, JobOrigin::ReconSweep);
            submitted += 1;
        }
        if deferred > 0 {
            debug!(
                deferred,
                "auto-zran re-optimize: queue at capacity; deferring remaining profiles to the next pass"
            );
        }
        submitted
    }

    /// Shared, non-blocking enqueue path for both stages. Consults the
    /// per-image failure negative cache first (see
    /// [`MAX_CONVERSION_FAILURES`]), then dedupes on `(image, stage)` via
    /// `queued_or_done`, then `try_send`s onto the bounded channel, rolling
    /// the dedupe key back if the send fails so the job can be retried later.
    /// Returns whether the job was accepted onto the queue.
    fn enqueue(&self, job: AutoZranJob) -> bool {
        if self.state.enqueue_suppressed(&job.image, Instant::now()) {
            self.state
                .metrics
                .skipped_total
                .fetch_add(1, Ordering::Relaxed);
            debug!(
                image = %job.image,
                stage = job.stage.tag(),
                "auto-zran enqueue suppressed by failure backoff"
            );
            return false;
        }
        let key = dedupe_key(&job.image, job.stage);
        match self.state.queued_or_done.lock() {
            Ok(mut seen) => {
                if !seen.insert(key.clone()) {
                    self.state
                        .metrics
                        .skipped_total
                        .fetch_add(1, Ordering::Relaxed);
                    debug!(image = %job.image, stage = job.stage.tag(), "auto-zran job already queued");
                    return false;
                }
            }
            Err(_) => {
                self.state
                    .metrics
                    .dropped_total
                    .fetch_add(1, Ordering::Relaxed);
                warn!(image = %job.image, "auto-zran dedupe set lock poisoned; dropping job");
                return false;
            }
        }

        let image = job.image.clone();
        let stage = job.stage;
        if let Err(e) = self.sender.try_send(job) {
            self.state
                .metrics
                .dropped_total
                .fetch_add(1, Ordering::Relaxed);
            warn!(error = %e, image = %image, stage = stage.tag(), "auto-zran queue is full or closed; dropping job");
            if let Ok(mut seen) = self.state.queued_or_done.lock() {
                seen.remove(&key);
            }
            false
        } else {
            self.state
                .metrics
                .queued_total
                .fetch_add(1, Ordering::Relaxed);
            true
        }
    }
}

/// Log one error if containerd is still unreachable [`CONTAINERD_STARTUP_GRACE`] after startup,
/// naming the configured socket, so a wrong path does not hide behind jobs that keep waiting.
async fn report_unreachable_containerd(content_store: ContentStoreClient) {
    compio::time::sleep(CONTAINERD_STARTUP_GRACE).await;
    // Any digest will do: an answer, NotFound included, proves containerd is reachable.
    let probe = format!("sha256:{}", "0".repeat(64));
    if let Err(e) = content_store.info(&probe).await
        && containerd_fault_of(&e).is_some()
    {
        error!(
            socket = %content_store.socket().display(),
            after_secs = CONTAINERD_STARTUP_GRACE.as_secs(),
            error = %format!("{e:#}"),
            "containerd is still unreachable; auto-zran conversions wait for it. Start \
             containerd/k3s, or fix [snapshotter.containerd].address / [snapshotter].profile"
        );
    }
}

/// Set once a misconfigured containerd socket has been logged as an error, so a node full of
/// images reports it once rather than once per job. Once per process is enough: the socket
/// path comes from the config read at startup, so fixing it means a restart, which resets
/// this; and every failed job still logs its full error at warn.
static MISCONFIGURED_SOCKET_REPORTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Runs queued jobs one at a time. A job that finds containerd unreachable is re-sent through
/// `retry` after a capped exponential delay instead of failing (see
/// [`AutoZranState::mark_waiting`]); `retry` is weak so the loop still ends once the manager
/// and its sender are gone.
async fn worker_loop(
    config: AutoZranConfig,
    deps: ConversionDeps,
    receiver: Receiver<AutoZranJob>,
    retry: WeakSender<AutoZranJob>,
    state: Arc<AutoZranState>,
) {
    match deps.layer_backfill.remove_stale_records().await {
        Ok(0) => {}
        Ok(removed) => info!(
            removed,
            "auto-zran removed stale layer-backfill image records"
        ),
        Err(e) => warn!(error = ?e, "auto-zran could not sweep stale layer-backfill image records"),
    }
    while let Ok(job) = receiver.recv().await {
        state.mark_started(&job);
        match run_conversion(&config, &deps, &job).await {
            Ok(ConversionOutcome::Completed) => state.mark_finished(&job, true),
            Ok(ConversionOutcome::Deferred) => state.mark_skipped(&job),
            Err(e) => match containerd_fault_of(&e) {
                Some(ContainerdFault::Unreachable) => {
                    let Some(delay) = state.mark_waiting(&job) else {
                        warn!(
                            image = %job.image,
                            stage = job.stage.tag(),
                            waited_secs = OUTAGE_WAIT_BUDGET.as_secs(),
                            error = %format!("{e:#}"),
                            "auto-zran conversion abandoned: containerd stayed unreachable; the \
                             image's next prepare enqueues a base job again, and the recon sweep an \
                             optimize job from its saved profile"
                        );
                        continue;
                    };
                    warn!(
                        image = %job.image,
                        stage = job.stage.tag(),
                        retry_in_secs = delay.as_secs(),
                        error = %format!("{e:#}"),
                        "auto-zran conversion waiting: containerd is unreachable"
                    );
                    let retry = retry.clone();
                    let state = state.clone();
                    compio::runtime::spawn(async move {
                        compio::time::sleep(delay).await;
                        // Counted as waiting until it is on the queue, also while a full queue
                        // blocks the send.
                        if let Some(sender) = retry.upgrade() {
                            let _ = sender.send(job).await;
                        }
                        state.retry_due();
                    })
                    .detach();
                }
                fault => {
                    state.mark_finished(&job, false);
                    if let Some(mismatch) = e.downcast_ref::<local_accel::DiffIdMismatch>() {
                        state
                            .metrics
                            .diff_id_mismatch_total
                            .fetch_add(1, Ordering::Relaxed);
                        warn!(
                            image = %job.image,
                            layer = %mismatch.digest,
                            diff_id = %mismatch.diff_id,
                            "auto-zran refused the image: a layer does not decompress to the diff ID its config lists; no sidecar is built"
                        );
                        continue;
                    }
                    if let Some(ContainerdFault::Misconfigured(socket)) = fault
                        && !MISCONFIGURED_SOCKET_REPORTED.swap(true, Ordering::Relaxed)
                    {
                        error!(
                            socket = %socket.display(),
                            error = %format!("{e:#}"),
                            "the containerd socket path cannot work (no permission, or not a socket); \
                             auto-zran conversions fail until \
                             [snapshotter.containerd].address / [snapshotter].profile is fixed"
                        );
                    }
                    warn!(image = %job.image, error = ?e, "auto-zran conversion failed");
                }
            },
        }
    }
}

/// Resolve a job's manifest. When layer blobs are missing, backfill them once and resolve
/// again; blobs still missing then fail the job through the normal strike path, naming them.
async fn resolve_with_backfill(
    resolve: impl AsyncFn() -> Result<ManifestInfo>,
    backfill: impl AsyncFnOnce(&MissingLayers) -> Result<BackfillReport>,
) -> Result<ManifestInfo> {
    let err = match resolve().await {
        Ok(info) => return Ok(info),
        Err(err) => err,
    };
    let Some(missing) = err.downcast_ref::<MissingLayers>() else {
        return Err(err);
    };
    backfill(missing)
        .await
        .with_context(|| format!("backfill: {missing}"))?;
    resolve().await
}

/// Terminal disposition of a worker job, distinguishing a real conversion from
/// a gated no-op (see [`AutoZranState::mark_skipped`]).
enum ConversionOutcome {
    /// The stage ran (or was a legitimate already-present skip): count success.
    Completed,
    /// The re-optimize gate declined the job (no base sidecar yet): no strike,
    /// dedupe key released, revisited on a later slow pass.
    Deferred,
}

/// Whether the worker must defer a job instead of converting: a
/// [`JobOrigin::ReconSweep`] optimize job whose subject has no base sidecar
/// yet. Base jobs and settle-driven optimize jobs are never deferred — the
/// latter keep the settle-before-base full-pipeline fallback.
fn sweep_job_deferred(stage: AutoZranStage, origin: JobOrigin, existing: SidecarState) -> bool {
    matches!(
        (stage, origin, existing),
        (
            AutoZranStage::Optimize,
            JobOrigin::ReconSweep,
            SidecarState::Absent,
        )
    )
}

/// Map our config-side scheduling enum to the local_accel-side one.
/// (Two enums exist because `SchedClass` was originally lower-level in
/// `local_accel`; the config-side enum is the public-facing one.)
fn map_sched(class: ConfigSchedClass) -> AccelSchedClass {
    match class {
        ConfigSchedClass::Idle => AccelSchedClass::Idle,
        ConfigSchedClass::Normal => AccelSchedClass::Normal,
    }
}

/// Which servable form of a sidecar already exists in the content store for a
/// given subject manifest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SidecarState {
    /// No complete sidecar (absent, or present-but-missing-blobs → re-convert).
    Absent,
    /// A sidecar written under another [`AUTO_ACCEL_MANIFEST_VERSION`]: never served, so it
    /// is re-converted. Unlike `Absent` the image is a proven candidate, so the sweep's
    /// re-optimize gate lets it through instead of waiting for a base that is never built.
    Stale,
    /// A complete BASE sidecar (no prefetch blob): servable, upgradeable.
    Base,
    /// A complete OPTIMIZED sidecar (has a packed prefetch blob).
    Optimized,
}

/// Dispatch a job to its stage. Shared prologue: resolve the manifest + layers
/// and probe the existing sidecar state once, then hand off.
///
/// Ordering-race handling (both are correct):
/// * settle AFTER base done — the base job left `work_dir` + `artifact.json` on
///   disk, so the optimize stage runs ONLY `nydus-image optimize`.
/// * settle BEFORE base done — no base output on disk, so the optimize stage
///   runs the full pipeline once WITH prefetch (the profile is never lost).
///
/// Re-optimize gate (two stages, both BEFORE any conversion work): a
/// [`JobOrigin::ReconSweep`] optimize job is deferred — no failure strike, no
/// WARN — when it is not a live acceleration candidate. The sweep replays every
/// persisted profile on the recon slow pass, and a stale/non-candidate profile
/// would otherwise run (and fail) a full-pipeline conversion every pass. Two
/// non-candidate signals are caught here:
/// * its image manifest no longer resolves (moving tag gone, image evicted from
///   the content store) — nothing to recover; and
/// * its base sidecar is [`SidecarState::Absent`] (no base will exist for a
///   non-node-local-accel image).
///
/// A settle-driven job (the tracer just saw the image) keeps the hard error /
/// full-pipeline fallback for both cases. The gate costs one manifest resolve +
/// sidecar probe per deferred profile per pass, which is cheap and local.
async fn run_conversion(
    config: &AutoZranConfig,
    deps: &ConversionDeps,
    job: &AutoZranJob,
) -> Result<ConversionOutcome> {
    // (1) Resolve manifest + layers, backfilling layer blobs containerd never
    // fetched. A sweep-replayed profile whose image no longer resolves is not a
    // live candidate — defer quietly instead of burning a failure strike (a live
    // settle keeps the hard error).
    let content_root = deps.containerd.content_root();
    let info = match resolve_with_backfill(
        async || {
            deps.containerd_lookup
                .manifest_info(&job.image, &content_root)
                .await
        },
        async |missing| deps.layer_backfill.fetch(&job.image, missing).await,
    )
    .await
    {
        Ok(info) => info,
        Err(e) if job.origin == JobOrigin::ReconSweep => {
            debug!(
                image = %job.image,
                error = %format!("{e:#}"),
                "auto-zran re-optimize deferred: image manifest no longer resolves"
            );
            return Ok(ConversionOutcome::Deferred);
        }
        Err(e) => return Err(e).with_context(|| format!("resolve manifest for {}", job.image)),
    };
    let manifest_digest = info.manifest_digest.clone();
    let image_name = auto_accel_image_name(&manifest_digest);

    // Probe whether a sidecar already exists (and, if so, whether it is
    // already optimized). Half-uploaded sidecars (snapshotter killed
    // mid-write, GC raced) read back as `Absent` so we re-convert rather
    // than mark-accelerated-then-fail-to-mount. Probed BEFORE the start log so
    // a gated sweep job produces no info-level noise.
    let (existing, _) = existing_sidecar_state(deps, &image_name).await;

    if sweep_job_deferred(job.stage, job.origin, existing) {
        debug!(
            image = %job.image,
            manifest = %manifest_digest,
            "auto-zran re-optimize deferred: no base sidecar yet (revisited next slow pass)"
        );
        return Ok(ConversionOutcome::Deferred);
    }

    // A peer may already hold the finished sidecar while the prepare-time lookup missed it
    // (a transient peer-mirror failure). Pulling it is far cheaper than converting locally.
    // Both validated at startup.
    let wait = config.peer_sidecar_wait().unwrap_or_default();
    let retry = config.peer_sidecar_retry().unwrap_or_default();
    let existing = if existing == SidecarState::Absent
        && !wait.is_zero()
        && deps.sidecar_locator.peer_mirror_enabled()
        && await_peer_sidecar(wait, retry, async || {
            let result = deps
                .sidecar_locator
                .resolve_or_pull_outcome(&manifest_digest)
                .await;
            let probe = match &result {
                Ok((found, outcome)) => PeerProbe::of(found.is_some(), outcome.as_ref()),
                Err(e) => {
                    debug!(image = %job.image, error = %format!("{e:#}"), "auto-zran peer sidecar lookup failed");
                    PeerProbe::Unsure
                }
            };
            debug!(image = %job.image, ?probe, "auto-zran peer sidecar lookup");
            probe
        })
        .await
    {
        existing_sidecar_state(deps, &image_name).await.0
    } else {
        existing
    };

    info!(
        image = %job.image,
        stage = job.stage.tag(),
        manifest = %manifest_digest,
        layers = info.layers.len(),
        prefetch_files = job.prefetch_files.len(),
        ?existing,
        "auto-zran starting conversion"
    );

    let started = Instant::now();
    let histogram = &CONVERSION_SECONDS[match job.stage {
        AutoZranStage::Base => 0,
        AutoZranStage::Optimize => 1,
    }];
    match job.stage {
        AutoZranStage::Base => {
            run_base_stage(
                config,
                deps,
                job,
                info.layers,
                &manifest_digest,
                &image_name,
                existing,
            )
            .await
        }
        AutoZranStage::Optimize => {
            run_optimize_stage(
                config,
                deps,
                job,
                info.layers,
                &manifest_digest,
                &image_name,
                existing,
            )
            .await
        }
    }
    .map(|()| {
        if converts(existing) {
            histogram.observe(started.elapsed());
        }
        ConversionOutcome::Completed
    })
}

/// Whether a job finding `existing` converts the image, rather than skipping it.
fn converts(existing: SidecarState) -> bool {
    matches!(existing, SidecarState::Absent | SidecarState::Stale)
}

/// What one peer lookup for a job's sidecar showed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PeerProbe {
    /// The sidecar is in the local content store (pulled from a peer, or by another prepare).
    Found,
    /// The peer mirror's lookup finished and no node advertises the sidecar.
    NoProvider,
    /// A provider may exist but could not be reached, or the lookup failed.
    Unsure,
}

impl PeerProbe {
    fn of(found: bool, outcome: Option<&PullOutcome>) -> Self {
        match (found, outcome) {
            (true, _) => Self::Found,
            (false, Some(PullOutcome::NoProvider)) => Self::NoProvider,
            _ => Self::Unsure,
        }
    }
}

/// Runs `probe` every `retry` until it finds the sidecar (`true`), two consecutive lookups
/// report no provider, or `wait` has passed (`false`). One no-provider answer is not enough:
/// Spegel caches a lookup for 5 s (`lookupCacheTTL` in its `pkg/routing/p2p.go`) and drops a
/// peer it failed to fetch from out of the cached result, so inside that window it answers
/// "could not find peer" although a provider exists.
async fn await_peer_sidecar(
    wait: Duration,
    retry: Duration,
    mut probe: impl AsyncFnMut() -> PeerProbe,
) -> bool {
    let deadline = Instant::now() + wait;
    let mut no_provider = false;
    loop {
        no_provider = match probe().await {
            PeerProbe::Found => return true,
            PeerProbe::NoProvider if no_provider => return false,
            PeerProbe::NoProvider => true,
            PeerProbe::Unsure => false,
        };
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        compio::time::sleep(retry.min(left)).await;
    }
}

/// Stage 1: create + merge with an EMPTY prefetch list → a fully servable base
/// sidecar. Uploads it, then RETAINS the work dir (and a serialized
/// `artifact.json`) so the optimize stage can reuse the create+merge output.
/// Deliberately does NOT mark the image accelerated: the access tracer must
/// keep capturing to drive stage 2.
#[allow(clippy::too_many_arguments)]
async fn run_base_stage(
    config: &AutoZranConfig,
    deps: &ConversionDeps,
    job: &AutoZranJob,
    layers: Vec<local_accel::SourceLayer>,
    manifest_digest: &str,
    image_name: &str,
    existing: SidecarState,
) -> Result<()> {
    if matches!(existing, SidecarState::Base | SidecarState::Optimized) {
        // A base or optimized sidecar already exists — base is redundant.
        // Do NOT mark accelerated: leave the tracer capturing so the optimize
        // stage still fires (it will skip if already optimized).
        info!(image = %job.image, ?existing, "auto-zran base skip: sidecar already present");
        return Ok(());
    }

    let artifact = load_or_convert(config, job, layers).await?;
    upload_artifact(deps, job, manifest_digest, image_name, &artifact, None).await?;

    // IMPORTANT: do NOT mark accelerated and do NOT remove work_dir — the
    // tracer keeps capturing, and stage 2 reuses this work_dir. A pod that
    // dies before settle leaves the dir for the recon stale-dir sweep.
    info!(image = %job.image, "auto-zran base conversion complete; work dir retained for optimize");
    Ok(())
}

/// Stage 2: end the capture once a sidecar exists. The base sidecar is final:
/// `nydus-image optimize` refuses to repack a node-local artifact (its chunks
/// decode only through the original layers' zran indexes). Without a sidecar,
/// uploads stage 1's on-disk artifact when present, otherwise converts first.
///
/// Drivers: the access tracer's settle, the NRI `StopContainer`
/// force-settle, and the reconciler's slow-cadence
/// [`AutoZranManager::retry_stuck_optimizes`], which re-enqueues persisted
/// profiles so an image is not wedged at Base when the first pod dies before
/// settle or the settle-driven upload fails past the in-memory backoff. Sweep
/// jobs only reach this stage once a base sidecar exists — the re-optimize gate
/// in [`run_conversion`] defers them otherwise — so a `SidecarState::Absent`
/// here means a live settle raced ahead of its own base (full-pipeline path).
#[allow(clippy::too_many_arguments)]
async fn run_optimize_stage(
    config: &AutoZranConfig,
    deps: &ConversionDeps,
    job: &AutoZranJob,
    layers: Vec<local_accel::SourceLayer>,
    manifest_digest: &str,
    image_name: &str,
    existing: SidecarState,
) -> Result<()> {
    if matches!(existing, SidecarState::Base | SidecarState::Optimized) {
        // `nydus-image optimize` cannot repack a node-local artifact: its chunks live in the
        // original layers and decode only with their zran index. The base sidecar is final, so
        // the captured profile only ends the capture.
        info!(image = %job.image, ?existing, "auto-zran optimize skip: sidecar already present");
        deps.access_tracer.mark_image_accelerated(&job.image);
        cleanup_work_dir(config, &job.image);
        return Ok(());
    }

    // Reuses stage 1's output (its sidecar is gone) or an earlier attempt's; otherwise the
    // settle beat the base job, or the dir was swept, and this converts now.
    let artifact = load_or_convert(config, job, layers).await?;
    upload_artifact(deps, job, manifest_digest, image_name, &artifact, None).await?;

    deps.access_tracer.mark_image_accelerated(&job.image);
    cleanup_work_dir(config, &job.image);
    Ok(())
}

/// The converted artifact of `layers` in the job's work dir: reloaded when an earlier
/// attempt or stage left a reusable one (see [`load_reusable_base_artifact`]), else
/// converted now and persisted, so a retry after a failed upload (e.g. containerd was
/// down) and the optimize stage skip the conversion. Persisting is non-fatal: they
/// convert again when they can't reload it.
async fn load_or_convert(
    config: &AutoZranConfig,
    job: &AutoZranJob,
    layers: Vec<local_accel::SourceLayer>,
) -> Result<NodeLocalArtifact> {
    let work_dir = job_work_dir(config, &job.image);
    std::fs::create_dir_all(&work_dir)
        .with_context(|| format!("create work dir {}", work_dir.display()))?;
    if let Some(artifact) = load_reusable_base_artifact(&work_dir, &layers) {
        info!(image = %job.image, stage = job.stage.tag(), "auto-zran: reusing converted work dir (create/merge skipped)");
        return Ok(artifact);
    }
    info!(image = %job.image, stage = job.stage.tag(), "auto-zran: no reusable work dir; running the conversion");
    let local_cfg = local_accel_config(config, &work_dir);
    let digester = config.digester.as_nydus_image_arg();
    let artifact = blocking::unblock(move || local_accel::convert(&local_cfg, &layers, digester))
        .await
        .with_context(|| format!("local_accel::convert ({}) failed", job.stage.tag()))?;
    if let Err(e) = write_base_artifact(&work_dir, &artifact) {
        warn!(image = %job.image, error = ?e, "auto-zran failed to persist the converted artifact; a retry or the optimize stage re-runs the conversion");
    }
    Ok(artifact)
}

/// Build a `LocalAccelConfig` for a job's per-image `work_dir`.
pub(crate) fn local_accel_config(config: &AutoZranConfig, work_dir: &Path) -> LocalAccelConfig {
    LocalAccelConfig {
        nydus_image: config.nydus_image.clone(),
        work_dir: work_dir.to_path_buf(),
        sched: map_sched(config.sched_class),
        nice: config.nice,
        sandbox: config.sandbox,
    }
}

/// Best-effort removal of a completed job's per-image work dir.
fn cleanup_work_dir(config: &AutoZranConfig, image: &str) {
    let work_dir = job_work_dir(config, image);
    if let Err(e) = std::fs::remove_dir_all(&work_dir)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        warn!(error = %e, work_dir = %work_dir.display(), "auto-zran work_dir cleanup failed (non-fatal)");
    }
}

/// File under a job's work dir holding the serialized base [`NodeLocalArtifact`].
const BASE_ARTIFACT_FILE: &str = "artifact.json";

fn base_artifact_path(work_dir: &Path) -> PathBuf {
    work_dir.join(BASE_ARTIFACT_FILE)
}

/// Persist a base-stage artifact so the optimize stage can reload it and skip
/// create/merge.
fn write_base_artifact(work_dir: &Path, artifact: &NodeLocalArtifact) -> Result<()> {
    let path = base_artifact_path(work_dir);
    let bytes = serde_json::to_vec(artifact).context("serialize base artifact")?;
    std::fs::write(&path, bytes).with_context(|| format!("write {}", path.display()))
}

/// Load a persisted base artifact IF it was built from exactly `layers` (blobs and diff IDs), its
/// on-disk inputs (merged bootstrap + backend dir, plus the prefetch blob when
/// the artifact claims one) are still present and its `format_version` is
/// [`AUTO_ACCEL_MANIFEST_VERSION`]. The work dir is keyed by image ref, so a
/// tag repointed since stage 1 finds the old image's artifact there.
/// `Some` ⇒ stage 2 uploads it as is; `None` ⇒ stage 2 converts first.
fn load_reusable_base_artifact(
    work_dir: &Path,
    layers: &[local_accel::SourceLayer],
) -> Option<NodeLocalArtifact> {
    let bytes = std::fs::read(base_artifact_path(work_dir)).ok()?;
    let artifact: NodeLocalArtifact = serde_json::from_slice(&bytes).ok()?;
    if artifact.format_version != AUTO_ACCEL_MANIFEST_VERSION
        || !artifact
            .layer_blob_ids
            .iter()
            .map(String::as_str)
            .eq(layers.iter().map(local_accel::SourceLayer::blob_id))
        || !artifact
            .layer_diff_ids
            .iter()
            .eq(layers.iter().map(|l| &l.diff_id))
    {
        return None;
    }
    let prefetch_ok = artifact
        .prefetch_blob_id
        .as_ref()
        .is_none_or(|id| artifact.backend_dir.join(id).is_file());
    (artifact.bootstrap.is_file() && artifact.backend_dir.is_dir() && prefetch_ok)
        .then_some(artifact)
}

/// Probe whether a complete sidecar already exists for `image_name`, and if so
/// whether it already carries a prefetch blob (i.e. is optimized). Any RPC /
/// completeness failure resolves to `Absent` (re-convert) or `Base` (allow
/// optimize) so a transient error never wedges the pipeline.
///
/// The second tuple element is the existing sidecar OCI manifest digest (the
/// Image record's target) whenever a complete sidecar exists — the optimize
/// stage uses it to keep the pre-promotion BASE manifest tree GC-rooted (see
/// `manifest_gc_labels`).
async fn existing_sidecar_state(
    deps: &ConversionDeps,
    image_name: &str,
) -> (SidecarState, Option<String>) {
    let existing = match deps.content_store.images_get(image_name).await {
        Ok(Some(e)) => e,
        Ok(None) => return (SidecarState::Absent, None),
        Err(e) => {
            warn!(image_name = %image_name, error = ?e, "auto-accel images.Get failed; treating sidecar as absent");
            return (SidecarState::Absent, None);
        }
    };
    // Conservative: an unreadable manifest counts as base so the optimize stage still runs.
    let state = match sidecar_manifest(deps, &existing.digest).await {
        Ok(manifest) => sidecar_state_of(&manifest),
        Err(e) => {
            debug!(image_name = %image_name, error = ?e, "auto-accel prefetch-state probe failed; treating sidecar as base");
            SidecarState::Base
        }
    };
    if state == SidecarState::Stale {
        return (SidecarState::Stale, None);
    }
    match completeness_check(&deps.content_store, &existing.digest).await {
        Ok(true) => {}
        Ok(false) => {
            warn!(image_name = %image_name, "auto-accel sidecar present but some referenced blobs are missing; re-converting");
            return (SidecarState::Absent, None);
        }
        Err(e) => {
            warn!(image_name = %image_name, error = ?e, "auto-accel sidecar completeness check failed; re-converting to be safe");
            return (SidecarState::Absent, None);
        }
    }
    (state, Some(existing.digest))
}

/// Parse an on-store OCI sidecar manifest → its config blob (our `AutoAccelManifest`).
async fn sidecar_manifest(
    deps: &ConversionDeps,
    oci_manifest_digest: &str,
) -> Result<AutoAccelManifest> {
    let manifest_bytes = deps.content_store.fetch_bytes(oci_manifest_digest).await?;
    let oci: serde_json::Value = serde_json::from_slice(&manifest_bytes)
        .with_context(|| format!("parse OCI manifest {oci_manifest_digest}"))?;
    let config_digest = oci
        .get("config")
        .and_then(|c| c.get("digest"))
        .and_then(|d| d.as_str())
        .ok_or_else(|| {
            anyhow::anyhow!("oci manifest {oci_manifest_digest} missing config.digest")
        })?;
    let config_bytes = deps.content_store.fetch_bytes(config_digest).await?;
    serde_json::from_slice(&config_bytes)
        .with_context(|| format!("parse auto-accel config blob {config_digest}"))
}

/// A sidecar of another manifest version is stale; otherwise the prefetch blob tells a base
/// sidecar from an optimized one.
fn sidecar_state_of(manifest: &AutoAccelManifest) -> SidecarState {
    if manifest.version != AUTO_ACCEL_MANIFEST_VERSION {
        SidecarState::Stale
    } else if manifest.prefetch_blob.is_some() {
        SidecarState::Optimized
    } else {
        SidecarState::Base
    }
}

/// Upload a converted artifact as a content-store sidecar (bootstrap + zran
/// indexes + optional prefetch blob + config + OCI manifest) and create-or-
/// update the sidecar Image record. Shared by both stages.
///
/// Every blob is written under one lease, which keeps them from containerd's GC
/// until the Image record roots them and is deleted once it does. An upload that
/// fails before that leaves the lease to expire (`UPLOAD_LEASE_TTL`), so a retry
/// finds the blobs still there. The Image record is what makes the sidecar
/// reachable at all (peers discover it, GC keeps it), so failing to write it
/// fails the upload.
///
/// The `images_upsert` at the end is what lets stage 2 PROMOTE the record from
/// the base manifest to the optimized one — `Images.Create` alone swallows
/// AlreadyExists without repointing the target. All blobs are content-addressed
/// (`write_blob`/`write_bytes`), so re-uploading never corrupts a
/// concurrently-fetched artifact; only the Image record's target moves.
///
/// `base_manifest_digest` (optimize stage only, when a BASE sidecar record
/// existed) pins the pre-promotion base manifest tree via a
/// `containerd.io/gc.ref.content.base` label on the new manifest.
async fn upload_artifact(
    deps: &ConversionDeps,
    job: &AutoZranJob,
    manifest_digest: &str,
    image_name: &str,
    artifact: &NodeLocalArtifact,
    base_manifest_digest: Option<&str>,
) -> Result<()> {
    // Own the digest so the step-4/5 label helpers below can `.clone()` it.
    let manifest_digest = manifest_digest.to_string();
    let upload = deps
        .content_store
        .begin_upload("auto-accel-upload")
        .await
        .context("create upload lease")?;

    // (4) Upload artifacts. Labels:
    //   - gc.ref.content.subject  is an OUTGOING GC edge (blob → referenced
    //     digest): it keeps the ORIGINAL manifest — and, via containerd's
    //     pull-time labels on that manifest, the original gzip layers — alive
    //     for as long as this sidecar blob exists. That direction is
    //     deliberate: the zran indexes read the original gzip layers out of
    //     the content store at serve time, so the sidecar must pin them. It
    //     does NOT make the sidecar follow the original's lifetime — the
    //     sidecar itself is rooted by its synthetic Image record, which the
    //     reconciler's sidecar sweep deletes once the subject image is gone
    //     (recon::check_orphan_sidecars); only then can GC collect the sidecar
    //     tree and, transitively, release the pinned original layers.
    //   - nydus.auto-accel.role   identifies bootstrap / index / prefetch-blob
    //   - nydus.auto-accel.layer-digest plus the gc.ref.content.layer edge
    //     (index only, `index_blob_labels`) link to the original gzip layer
    //     the blob accelerates
    let subject = manifest_digest.as_str();
    let base_labels = |role: &str| sidecar_blob_labels(subject, role);

    let bootstrap_meta = std::fs::metadata(&artifact.bootstrap)
        .with_context(|| format!("stat bootstrap {}", artifact.bootstrap.display()))?;
    let mut bootstrap_labels = base_labels("bootstrap");
    bootstrap_labels.insert(
        crate::auto_accel_sidecar::LABEL_BUILT_ON_NODE.to_string(),
        "true".to_string(),
    );
    let bootstrap_digest = upload
        .write_blob(&artifact.bootstrap, bootstrap_labels)
        .await
        .context("upload bootstrap")?;

    let mut zran_descriptors = Vec::with_capacity(artifact.zran_index_blob_ids.len());
    let mut skipped_edges = Vec::new();
    for (i, blob_id) in artifact.zran_index_blob_ids.iter().enumerate() {
        // Data-less layers (directory/whiteout-only tars) have no zran index; the
        // sidecar manifest simply carries no descriptor for them.
        let Some(blob_id) = blob_id else { continue };
        let layer_digest = artifact
            .layer_blob_ids
            .get(i)
            .map(|id| {
                if id.starts_with("sha256:") {
                    id.clone()
                } else {
                    format!("sha256:{id}")
                }
            })
            .unwrap_or_default();
        let path = artifact.backend_dir.join(blob_id);
        let size = std::fs::metadata(&path)
            .with_context(|| format!("stat zran index {}", path.display()))?
            .len();
        if !crate::source::trust::is_canonical_digest(&layer_digest) {
            skipped_edges.push(layer_digest.clone());
        }
        let digest = upload
            .write_blob(&path, index_blob_labels(subject, &layer_digest))
            .await
            .with_context(|| format!("upload zran index for layer {layer_digest}"))?;
        zran_descriptors.push(AutoAccelLayerDescriptor {
            layer_digest,
            digest,
            size,
        });
    }
    if !skipped_edges.is_empty() {
        info!(
            subject,
            layers = ?skipped_edges,
            "non-canonical layer digests; their index blobs get no GC edge"
        );
    }

    let prefetch_descriptor = if let Some(prefetch_id) = &artifact.prefetch_blob_id {
        let path = artifact.backend_dir.join(prefetch_id);
        let size = std::fs::metadata(&path)
            .with_context(|| format!("stat prefetch blob {}", path.display()))?
            .len();
        let digest = upload
            .write_blob(&path, base_labels("prefetch-blob"))
            .await
            .context("upload prefetch blob")?;
        Some(AutoAccelDescriptor { digest, size })
    } else {
        None
    };

    // (5) AutoAccelManifest goes up as the OCI image *config* blob.
    let manifest = AutoAccelManifest {
        version: AUTO_ACCEL_MANIFEST_VERSION,
        subject_manifest_digest: manifest_digest.clone(),
        image_ref: job.image.clone(),
        bootstrap: AutoAccelDescriptor {
            digest: bootstrap_digest.clone(),
            size: bootstrap_meta.len(),
        },
        zran_indexes: zran_descriptors.clone(),
        prefetch_blob: prefetch_descriptor.clone(),
        architecture: default_oci_architecture(),
        os: default_oci_os(),
        rootfs: default_oci_rootfs(),
    };
    let config_bytes = serde_json::to_vec(&manifest).context("serialize auto-accel config")?;
    // The ingest-time ref is just a label for the streaming Write; after
    // commit the blob is addressed by its content digest. Use a
    // distinguishable string so half-uploaded sidecars are debuggable
    // (`ctr -n k8s.io content ls` shows the ingest ref).
    let config_ingest_ref = format!("nydus-auto-accel-config:v1:{manifest_digest}");
    let config_digest = upload
        .write_bytes(&config_bytes, &config_ingest_ref, base_labels("config"))
        .await
        .context("upload auto-accel config")?;

    // (5a) Wrap the config + data blobs as a real OCI image manifest so
    // `ctr image pull <synthetic-ref>` pulls everything in one go via the
    // registries.yaml mirror chain (spegel). The assembly is in
    // `auto_accel_oci::build_oci_manifest` so the consumer parses the
    // exact same wire schema and the unit tests cover this code path
    // without an in-flight conversion.
    let bootstrap_descriptor = AutoAccelDescriptor {
        digest: bootstrap_digest.clone(),
        size: bootstrap_meta.len(),
    };
    let oci_manifest = build_oci_manifest(&OciManifestInputs {
        subject_manifest_digest: &manifest_digest,
        config_digest: &config_digest,
        config_size: config_bytes.len() as u64,
        bootstrap: &bootstrap_descriptor,
        zran_indexes: &zran_descriptors,
        prefetch_blob: prefetch_descriptor.as_ref(),
    });
    let manifest_bytes =
        serde_json::to_vec(&oci_manifest).context("serialize auto-accel oci manifest")?;
    let manifest_oci_ref = format!("nydus-auto-accel-oci:v1:{manifest_digest}");
    let manifest_labels = manifest_gc_labels(
        base_labels("manifest"),
        &config_digest,
        &bootstrap_digest,
        &zran_descriptors,
        prefetch_descriptor.as_ref(),
        base_manifest_digest,
    );
    let manifest_digest_in_store = upload
        .write_bytes(&manifest_bytes, &manifest_oci_ref, manifest_labels)
        .await
        .context("upload auto-accel oci manifest")?;

    // (5b) Register the containerd Image record at the OCI manifest. spegel
    // watches image records and advertises them to peers via libp2p; a peer
    // doing `ctr image pull <image_name>` resolves through registries.yaml's
    // mirror config → spegel → producer node → all blobs flow through the
    // registry-mirror path in one transfer. Without an Image record the
    // manifest blob sits in the content store but spegel has no name to
    // publish.
    // The record roots the blobs; finishing then deletes the lease.
    upload
        .finish_upsert(
            image_name,
            &manifest_digest_in_store,
            manifest_bytes.len() as u64,
            OCI_MANIFEST_MEDIATYPE,
            sidecar_image_labels(base_labels("manifest"), &job.image),
        )
        .await
        .with_context(|| format!("register sidecar image record {image_name}"))?;

    info!(
        image = %job.image,
        subject = %manifest_digest,
        auto_accel_manifest = %manifest_digest_in_store,
        image_name = %image_name,
        "auto-zran sidecar uploaded"
    );

    // The stage caller decides whether to mark the image accelerated and clean
    // up the work dir (base retains it for stage 2; optimize tears it down).
    Ok(())
}

/// GC labels stamped onto the sidecar OCI manifest blob.
///
/// Containerd's GC roots a manifest blob through its Image record, then walks
/// the manifest's outgoing `gc.ref.content.*` labels to find its config +
/// layer blobs. Without these labels the just-written
/// config/bootstrap/index/prefetch blobs become orphans the moment GC runs
/// (which happens on every container/image churn), even though the manifest
/// body itself names them by digest — containerd does NOT parse the manifest
/// JSON for GC; it relies on operators to mirror those references into
/// labels. Adding them here keeps the artifact alive until the original image
/// (`gc.ref.content.subject`) is pruned.
///
/// `base_manifest_digest` covers the base→optimized promotion window: the
/// promotion repoints the sidecar Image record at the optimized manifest, so
/// nothing would root the BASE manifest anymore and a peer that resolved the
/// base digest just before promotion could 404 mid-pull after a GC pass.
/// `containerd.io/gc.ref.content.base` keeps the base manifest — and,
/// transitively via that manifest's own `gc.ref.content.*` labels, its whole
/// blob tree — GC-rooted for as long as the optimized sidecar lives.
fn manifest_gc_labels(
    mut labels: HashMap<String, String>,
    config_digest: &str,
    bootstrap_digest: &str,
    zran_descriptors: &[AutoAccelLayerDescriptor],
    prefetch_descriptor: Option<&AutoAccelDescriptor>,
    base_manifest_digest: Option<&str>,
) -> HashMap<String, String> {
    labels.insert(
        "containerd.io/gc.ref.content.config".to_string(),
        config_digest.to_string(),
    );
    labels.insert(
        "containerd.io/gc.ref.content.l.0".to_string(),
        bootstrap_digest.to_string(),
    );
    for (i, layer) in zran_descriptors.iter().enumerate() {
        labels.insert(
            format!("containerd.io/gc.ref.content.l.{}", i + 1),
            layer.digest.clone(),
        );
    }
    if let Some(prefetch) = prefetch_descriptor {
        labels.insert(
            format!(
                "containerd.io/gc.ref.content.l.{}",
                zran_descriptors.len() + 1
            ),
            prefetch.digest.clone(),
        );
    }
    if let Some(base) = base_manifest_digest {
        labels.insert(
            "containerd.io/gc.ref.content.base".to_string(),
            base.to_string(),
        );
    }
    labels
}

/// Per-image scratch dir under `auto_zran.work_dir`. We use a sha256 of the
/// image ref so concurrent conversions of different images don't collide.
fn job_work_dir(config: &AutoZranConfig, image: &str) -> std::path::PathBuf {
    config.work_dir.join(job_key(image))
}

/// Verify every descriptor referenced by an OCI sidecar manifest is still
/// in the local content store. Used by the early-skip path in
/// `run_conversion`: a pre-existing Image record is only safe to skip on
/// if `config` + every `layer` blob still exists locally. Otherwise the
/// next pod's discovery will succeed at the manifest level but fail
/// during backend staging (`ensure_present` in auto_accel_sidecar.rs)
/// and degrade to overlay — silently if our log filter happens to miss
/// it. Catches: snapshotter killed mid-upload, containerd GC race after
/// a label-stripping bug, manual `ctr content rm` poking. The reconciler's
/// sidecar sweep uses it too, to drop records that can never be served.
///
/// `Ok(false)` only on evidence: the manifest or a blob it names is absent
/// (containerd answered NotFound), or the manifest has no config or layers.
/// Any RPC failure is an error, never `Ok(false)`.
pub async fn completeness_check(
    content_store: &crate::content_store::ContentStoreClient,
    manifest_digest: &str,
) -> Result<bool> {
    if content_store.info(manifest_digest).await?.is_none() {
        return Ok(false);
    }
    let manifest_bytes = match content_store.fetch_bytes(manifest_digest).await {
        Ok(b) => b,
        Err(e) => {
            return Err(anyhow::anyhow!(
                "completeness fetch_bytes({manifest_digest}): {e}"
            ));
        }
    };
    let oci: serde_json::Value = serde_json::from_slice(&manifest_bytes)
        .with_context(|| format!("parse OCI manifest {manifest_digest}"))?;
    let mut descriptors: Vec<String> = Vec::new();
    if let Some(config) = oci
        .get("config")
        .and_then(|c| c.get("digest"))
        .and_then(|d| d.as_str())
    {
        descriptors.push(config.to_string());
    } else {
        return Ok(false);
    }
    if let Some(layers) = oci.get("layers").and_then(|l| l.as_array()) {
        for layer in layers {
            if let Some(digest) = layer.get("digest").and_then(|d| d.as_str()) {
                descriptors.push(digest.to_string());
            } else {
                return Ok(false);
            }
        }
    } else {
        return Ok(false);
    }
    for digest in descriptors {
        if content_store.info(&digest).await?.is_none() {
            debug!(missing = %digest, "auto-accel completeness check: blob missing");
            return Ok(false);
        }
    }
    Ok(true)
}

/// Labels carried by every sidecar blob a local conversion uploads (bootstrap, index, prefetch,
/// config, manifest).
fn sidecar_blob_labels(subject: &str, role: &str) -> HashMap<String, String> {
    let mut m = HashMap::new();
    m.insert(
        "containerd.io/gc.ref.content.subject".to_string(),
        subject.to_string(),
    );
    m.insert(
        "containerd.io/snapshot/nydus.auto-accel.role".to_string(),
        role.to_string(),
    );
    // Spegel's containerd watcher only advertises blobs that carry a
    // `distribution.source.<host>` label, since that's the signal the
    // upstream OCI distribution conventions use to say "this blob
    // originates from this registry host." Without it Spegel logs the
    // image-record CREATE but never gossips the underlying digests over
    // libp2p, so peer nodes can't discover the sidecar via the mirror.
    // Kept UNCONDITIONALLY: Spegel-gossip-specific, but a harmless extra
    // label for any non-Spegel peer mirror; removing it breaks Spegel.
    m.insert(
        "containerd.io/distribution.source.nydus.auto-accel.local".to_string(),
        "sidecar".to_string(),
    );
    m
}

/// Labels of the zran index blob that accelerates `layer_digest`: the sidecar blob labels plus
/// the layer labels, whose GC edge keeps the layer as long as the index.
fn index_blob_labels(subject: &str, layer_digest: &str) -> HashMap<String, String> {
    let mut labels = sidecar_blob_labels(subject, "index");
    crate::auto_accel_sidecar::insert_layer_labels(&mut labels, layer_digest);
    labels
}

/// Synthetic registry-shaped image name we register the auto-accel manifest
/// under after upload. Containerd's embedded spegel watches image records
/// and advertises them to peers via libp2p; the host part
/// (`nydus.auto-accel.local`) deliberately doesn't resolve to a real
/// registry so the fallback path (when no peer has the manifest) is a
/// clean 404, not a noisy upstream DNS lookup.
///
/// `<bare-hex>` is the hex part of the subject manifest digest so peers can
/// derive this name themselves from the parent chain → original-image
/// manifest digest mapping that already feeds discovery.
pub fn auto_accel_image_name(subject_manifest_digest: &str) -> String {
    let hex = subject_manifest_digest
        .strip_prefix("sha256:")
        .unwrap_or(subject_manifest_digest);
    format!("nydus.auto-accel.local/sidecar:{hex}")
}

/// Labels of the sidecar Image record: `manifest_labels` plus the subject
/// image and the CRI pin. The upsert replaces every label on update, so the
/// pin must be in this set each time. Pinned, kubelet's image GC never deletes
/// the record (no container uses it, so its age-based GC otherwise would); the
/// reconciler's sidecar sweep removes it once its subject image is gone.
fn sidecar_image_labels(
    mut manifest_labels: HashMap<String, String>,
    image: &str,
) -> HashMap<String, String> {
    manifest_labels.insert(
        "containerd.io/snapshot/nydus.auto-accel.subject-image".to_string(),
        image.to_string(),
    );
    manifest_labels.insert(
        crate::content_store::CRI_PINNED_LABEL.to_string(),
        crate::content_store::CRI_PINNED_VALUE.to_string(),
    );
    manifest_labels
}

fn job_key(image: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(image.as_bytes());
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Dedupe key for the in-flight `queued_or_done` set. It carries the stage
/// discriminant so a `Base` and an `Optimize` job for the SAME image are
/// deduped independently (both can be queued), while repeated enqueues of the
/// same stage collapse. Distinct from `job_key` (which names the shared,
/// stage-agnostic on-disk work dir the recon sweep watches).
fn dedupe_key(image: &str, stage: AutoZranStage) -> String {
    stage_key(stage, &job_key(image))
}

/// The dedupe key of `stage` for the job whose work dir key ([`job_key`]) is `job_key`.
fn stage_key(stage: AutoZranStage, job_key: &str) -> String {
    format!("{}:{job_key}", stage.tag())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AutoZranDigester;
    use crate::nri::AccessProfileRecord;

    #[test]
    fn only_jobs_that_convert_are_timed() {
        assert!(converts(SidecarState::Absent));
        assert!(converts(SidecarState::Stale));
        // The stages return at once when a sidecar is there.
        assert!(!converts(SidecarState::Base));
        assert!(!converts(SidecarState::Optimized));
    }

    #[test]
    fn peer_probe_is_definitive_only_for_a_hit_or_no_provider() {
        use PeerProbe::*;
        let error = PullOutcome::RegistryError {
            status: 0,
            body: String::new(),
        };
        let cases = [
            (true, None, Found),
            (true, Some(PullOutcome::NoProvider), Found),
            (false, Some(PullOutcome::NoProvider), NoProvider),
            (false, Some(PullOutcome::NotFound), Unsure),
            (false, Some(error), Unsure),
            (
                false,
                Some(PullOutcome::ContentStoreError(String::new())),
                Unsure,
            ),
            (false, Some(PullOutcome::Ok), Unsure),
            // A local Image record whose sidecar is unusable: nothing was asked of the peers.
            (false, None, Unsure),
        ];
        for (found, outcome, expected) in cases {
            assert_eq!(
                PeerProbe::of(found, outcome.as_ref()),
                expected,
                "{outcome:?}"
            );
        }
    }

    /// Feeds `answers` (the last one repeats) to the wait; returns its result and the lookups.
    fn wait_for_peer(answers: &[PeerProbe], wait: Duration) -> (bool, usize) {
        let calls = std::cell::Cell::new(0);
        let tick = Duration::from_millis(1);
        let found = compio::runtime::Runtime::new()
            .unwrap()
            .block_on(await_peer_sidecar(wait, tick, async || {
                calls.set(calls.get() + 1);
                answers[(calls.get() - 1).min(answers.len() - 1)]
            }));
        (found, calls.get())
    }

    #[test]
    fn peer_sidecar_wait_stops_on_a_hit_or_a_confirmed_no_provider() {
        use PeerProbe::*;
        let long = Duration::from_secs(60);
        assert_eq!(wait_for_peer(&[Found], long), (true, 1));
        assert_eq!(wait_for_peer(&[Unsure, Unsure, Found], long), (true, 3));
        // A no-provider answer is trusted once a second lookup repeats it.
        assert_eq!(wait_for_peer(&[NoProvider], long), (false, 2));
        assert_eq!(wait_for_peer(&[NoProvider, Found], long), (true, 2));
        // An unreachable provider in between resets the confirmation.
        assert_eq!(
            wait_for_peer(&[NoProvider, Unsure, NoProvider, NoProvider], long),
            (false, 4)
        );
    }

    #[test]
    fn peer_sidecar_wait_gives_up_when_the_budget_is_spent() {
        let (found, calls) = wait_for_peer(&[PeerProbe::Unsure], Duration::from_millis(50));
        assert!(!found);
        assert!(calls > 1, "retried {calls} times");
        assert_eq!(
            wait_for_peer(&[PeerProbe::Unsure], Duration::ZERO),
            (false, 1)
        );
    }

    fn missing(digests: &[&str]) -> anyhow::Error {
        MissingLayers {
            manifest: "sha256:m".to_string(),
            digests: digests.iter().map(|d| d.to_string()).collect(),
        }
        .into()
    }

    fn resolved() -> ManifestInfo {
        ManifestInfo {
            manifest_digest: "sha256:m".to_string(),
            layers: vec![],
            chain_id: "sha256:c".to_string(),
        }
    }

    /// The worker tells a diff ID mismatch from other failures through the context the
    /// conversion adds.
    #[test]
    fn a_diff_id_mismatch_is_found_through_the_conversion_context() {
        let e = anyhow::anyhow!("nydus-image targz-ref convert failed (exit status: 3)")
            .context(local_accel::DiffIdMismatch {
                digest: "sha256:l".to_string(),
                diff_id: "sha256:d".to_string(),
            })
            .context("local_accel::convert (base) failed");
        assert_eq!(
            e.downcast_ref::<local_accel::DiffIdMismatch>()
                .map(|m| m.digest.as_str()),
            Some("sha256:l")
        );
    }

    /// The source layers the `layer_blob_ids: ["deadbeef"]` fixtures were built from.
    fn layers() -> Vec<local_accel::SourceLayer> {
        vec![local_accel::SourceLayer {
            digest: "sha256:deadbeef".to_string(),
            diff_id: "sha256:d".to_string(),
            path: PathBuf::from("/nonexistent"),
        }]
    }

    fn report() -> BackfillReport {
        BackfillReport {
            blobs: 1,
            bytes: 1,
            duration: Duration::ZERO,
        }
    }

    /// Runs `resolve_with_backfill` against scripted resolve results; returns the outcome,
    /// the number of resolves, and the digests each backfill call saw.
    fn run_backfill_hook(
        mut results: Vec<Result<ManifestInfo>>,
        backfill_result: Result<BackfillReport>,
    ) -> (Result<ManifestInfo>, usize, Vec<Vec<String>>) {
        results.reverse();
        let results = std::cell::RefCell::new(results);
        let resolves = std::cell::Cell::new(0);
        let backfills = std::cell::RefCell::new(Vec::new());
        let outcome = compio::runtime::Runtime::new()
            .unwrap()
            .block_on(resolve_with_backfill(
                async || {
                    resolves.set(resolves.get() + 1);
                    results
                        .borrow_mut()
                        .pop()
                        .expect("unexpected extra resolve")
                },
                async |missing: &MissingLayers| {
                    backfills.borrow_mut().push(missing.digests.clone());
                    backfill_result
                },
            ));
        (outcome, resolves.get(), backfills.into_inner())
    }

    #[test]
    fn backfill_runs_once_for_missing_layers_and_resolves_again() {
        let (outcome, resolves, backfills) = run_backfill_hook(
            vec![Err(missing(&["sha256:a", "sha256:b"])), Ok(resolved())],
            Ok(report()),
        );
        assert_eq!(outcome.unwrap().manifest_digest, "sha256:m");
        assert_eq!(resolves, 2);
        assert_eq!(backfills, vec![vec!["sha256:a", "sha256:b"]]);
    }

    #[test]
    fn layers_still_missing_after_a_backfill_fail_without_a_second_backfill() {
        let (outcome, resolves, backfills) = run_backfill_hook(
            vec![Err(missing(&["sha256:a"])), Err(missing(&["sha256:a"]))],
            Ok(report()),
        );
        let err = outcome.unwrap_err();
        assert!(err.downcast_ref::<MissingLayers>().is_some(), "{err:#}");
        assert_eq!((resolves, backfills.len()), (2, 1));
    }

    #[test]
    fn a_failed_backfill_fails_the_job_naming_the_missing_layers() {
        let (outcome, resolves, _) = run_backfill_hook(
            vec![Err(missing(&["sha256:a"]))],
            Err(anyhow::anyhow!("registry said no")),
        );
        let err = format!("{:#}", outcome.unwrap_err());
        assert!(
            err.contains("sha256:a") && err.contains("registry said no"),
            "{err}"
        );
        assert_eq!(resolves, 1);
    }

    #[test]
    fn other_resolve_errors_skip_the_backfill() {
        let (outcome, resolves, backfills) =
            run_backfill_hook(vec![Err(anyhow::anyhow!("not pulled"))], Ok(report()));
        assert!(outcome.is_err());
        assert_eq!((resolves, backfills.len()), (1, 0));
    }

    fn profile(image: &str) -> PrefetchProfile {
        PrefetchProfile::from_access_records(
            image,
            [AccessProfileRecord {
                container_id: "ctr".to_string(),
                image: image.to_string(),
                path: "/bin/app".to_string(),
                op: "open".to_string(),
                timestamp_unix: 1,
            }],
        )
    }

    fn manifest(version: u32, prefetch: bool) -> AutoAccelManifest {
        let desc = AutoAccelDescriptor {
            digest: "sha256:0".to_string(),
            size: 1,
        };
        AutoAccelManifest {
            version,
            subject_manifest_digest: "sha256:1".to_string(),
            image_ref: "registry.local/app:1".to_string(),
            bootstrap: desc.clone(),
            zran_indexes: Vec::new(),
            prefetch_blob: prefetch.then_some(desc),
            architecture: default_oci_architecture(),
            os: default_oci_os(),
            rootfs: default_oci_rootfs(),
        }
    }

    #[test]
    fn sidecar_state_treats_other_manifest_versions_as_stale() {
        assert_eq!(
            sidecar_state_of(&manifest(AUTO_ACCEL_MANIFEST_VERSION, false)),
            SidecarState::Base
        );
        assert_eq!(
            sidecar_state_of(&manifest(AUTO_ACCEL_MANIFEST_VERSION, true)),
            SidecarState::Optimized
        );
        // Sidecars written by an older manifest version are reconverted.
        assert_eq!(
            sidecar_state_of(&manifest(AUTO_ACCEL_MANIFEST_VERSION - 1, true)),
            SidecarState::Stale
        );
    }

    #[test]
    fn job_from_profile_keeps_prefetch_order() {
        let profile = profile("registry.local/app:1");
        let job = AutoZranJob::from_profile(&profile, JobOrigin::Settle).unwrap();
        assert_eq!(job.image, "registry.local/app:1");
        assert_eq!(job.stage, AutoZranStage::Optimize);
        assert_eq!(job.prefetch_files, vec!["/bin/app"]);
        assert_eq!(job.origin, JobOrigin::Settle);
    }

    #[test]
    fn base_job_has_empty_prefetch_and_base_stage() {
        // A base job carries no prefetch → `local_accel::convert` skips the
        // optimize step and produces a fully servable sidecar.
        let job = AutoZranJob::base("registry.local/app:1".to_string());
        assert_eq!(job.image, "registry.local/app:1");
        assert_eq!(job.stage, AutoZranStage::Base);
        assert!(job.prefetch_files.is_empty());
    }

    #[test]
    fn dedupe_key_separates_stages_but_is_stable_per_stage() {
        let img = "registry.local/app:1";
        assert_eq!(
            dedupe_key(img, AutoZranStage::Base),
            dedupe_key(img, AutoZranStage::Base)
        );
        assert_ne!(
            dedupe_key(img, AutoZranStage::Base),
            dedupe_key(img, AutoZranStage::Optimize)
        );
        // The stage-agnostic work-dir key (what the recon sweep watches) is the
        // same for both stages so they share one on-disk work dir.
        assert!(dedupe_key(img, AutoZranStage::Base).ends_with(&job_key(img)));
        assert!(dedupe_key(img, AutoZranStage::Optimize).ends_with(&job_key(img)));
    }

    #[test]
    fn note_sidecar_missing_clears_state_only_on_repoint() {
        let (sender, _receiver) = async_channel::bounded(1);
        let manager = AutoZranManager {
            sender,
            state: Arc::new(AutoZranState::new(1)),
        };
        let img = "registry.local/app:latest";

        // First sighting: records the digest, nothing to clear.
        assert!(!manager.note_sidecar_missing(img, "sha256:aaa"));

        // Simulate a completed conversion for digest aaa.
        manager
            .state
            .queued_or_done
            .lock()
            .unwrap()
            .insert(dedupe_key(img, AutoZranStage::Base));
        manager
            .state
            .queued_or_done
            .lock()
            .unwrap()
            .insert(dedupe_key(img, AutoZranStage::Optimize));
        manager.state.record_failure(img);

        // Same digest again: state untouched (still deduped).
        assert!(!manager.note_sidecar_missing(img, "sha256:aaa"));
        assert!(
            manager
                .state
                .queued_or_done
                .lock()
                .unwrap()
                .contains(&dedupe_key(img, AutoZranStage::Base))
        );

        // Tag repointed to new content: dedupe keys + failure backoff cleared
        // so the new manifest can be converted without a restart.
        assert!(manager.note_sidecar_missing(img, "sha256:bbb"));
        let seen = manager.state.queued_or_done.lock().unwrap();
        assert!(!seen.contains(&dedupe_key(img, AutoZranStage::Base)));
        assert!(!seen.contains(&dedupe_key(img, AutoZranStage::Optimize)));
        drop(seen);
        assert!(manager.state.failures.lock().unwrap().get(img).is_none());
    }

    #[test]
    fn state_tracks_started_success_and_failure_lifecycle() {
        let state = AutoZranState::new(8);
        let success_job = AutoZranJob {
            image: "registry.local/success:1".to_string(),
            stage: AutoZranStage::Optimize,
            prefetch_files: vec!["/bin/app".to_string()],
            origin: JobOrigin::Settle,
        };
        state
            .queued_or_done
            .lock()
            .unwrap()
            .insert(dedupe_key(&success_job.image, success_job.stage));

        state.mark_started(&success_job);
        let status = state.status();
        assert_eq!(status.running_jobs, 1);
        assert_eq!(status.started_total, 1);
        assert_eq!(
            status.active_image.as_deref(),
            Some("registry.local/success:1")
        );

        state.mark_finished(&success_job, true);
        let status = state.status();
        assert_eq!(status.running_jobs, 0);
        assert_eq!(status.succeeded_total, 1);
        assert_eq!(status.failed_total, 0);
        assert_eq!(status.known_jobs, 1);
        assert!(status.active_image.is_none());

        let failed_job = AutoZranJob {
            image: "registry.local/fail:1".to_string(),
            stage: AutoZranStage::Optimize,
            prefetch_files: vec!["/bin/app".to_string()],
            origin: JobOrigin::Settle,
        };
        state
            .queued_or_done
            .lock()
            .unwrap()
            .insert(dedupe_key(&failed_job.image, failed_job.stage));
        state.mark_started(&failed_job);
        state.mark_finished(&failed_job, false);
        let status = state.status();

        assert_eq!(status.running_jobs, 0);
        assert_eq!(status.succeeded_total, 1);
        assert_eq!(status.failed_total, 1);
        assert_eq!(status.known_jobs, 1);
        assert!(status.active_image.is_none());
    }

    #[test]
    fn active_job_key_tracks_the_running_job_and_clears_on_finish() {
        let (sender, _receiver) = async_channel::bounded(2);
        let state = Arc::new(AutoZranState::new(2));
        let manager = AutoZranManager {
            sender,
            state: state.clone(),
        };
        assert!(manager.active_job_key().is_none());

        let job = AutoZranJob {
            image: "registry.local/app:1".to_string(),
            stage: AutoZranStage::Optimize,
            prefetch_files: vec!["/bin/app".to_string()],
            origin: JobOrigin::Settle,
        };
        state.mark_started(&job);
        // active_job_key is the stage-AGNOSTIC work-dir key (both stages share
        // one work dir), so the recon sweep can exclude it regardless of stage.
        assert_eq!(manager.active_job_key(), Some(job_key(&job.image)));

        state.mark_finished(&job, true);
        assert!(manager.active_job_key().is_none());
    }

    #[test]
    fn enqueue_profile_deduplicates_same_image() {
        let (sender, receiver) = async_channel::bounded(2);
        let state = Arc::new(AutoZranState::new(2));
        let manager = AutoZranManager {
            sender,
            state: state.clone(),
        };
        let profile = profile("registry.local/app:1");

        // The tracer logs this result, so a deduplicated settle must not read as queued.
        assert!(manager.try_enqueue_profile(&profile));
        assert!(!manager.try_enqueue_profile(&profile));

        let queued = receiver.try_recv().unwrap();
        let status = manager.status();
        assert_eq!(queued.image, "registry.local/app:1");
        assert_eq!(status.queued_total, 1);
        assert_eq!(status.skipped_total, 1);
        assert_eq!(status.dropped_total, 0);
        assert_eq!(status.known_jobs, 1);
        assert!(receiver.try_recv().is_err());
    }

    #[test]
    fn enqueue_profile_drops_when_queue_is_full_and_rolls_back_dedupe_key() {
        let (sender, _receiver) = async_channel::bounded(1);
        let state = Arc::new(AutoZranState::new(1));
        let manager = AutoZranManager {
            sender,
            state: state.clone(),
        };

        assert!(manager.try_enqueue_profile(&profile("registry.local/first:1")));
        assert!(!manager.try_enqueue_profile(&profile("registry.local/second:1")));

        let status = manager.status();
        assert_eq!(status.queued_total, 1);
        assert_eq!(status.dropped_total, 1);
        assert_eq!(status.known_jobs, 1);
        assert!(!state.queued_or_done.lock().unwrap().contains(&dedupe_key(
            "registry.local/second:1",
            AutoZranStage::Optimize
        )));
    }

    #[test]
    fn enqueue_base_deduplicates_same_image() {
        let (sender, receiver) = async_channel::bounded(4);
        let state = Arc::new(AutoZranState::new(4));
        let manager = AutoZranManager {
            sender,
            state: state.clone(),
        };

        manager.try_enqueue_base("registry.local/app:1");
        manager.try_enqueue_base("registry.local/app:1");

        let queued = receiver.try_recv().unwrap();
        assert_eq!(queued.image, "registry.local/app:1");
        assert_eq!(queued.stage, AutoZranStage::Base);
        assert!(queued.prefetch_files.is_empty());
        let status = manager.status();
        assert_eq!(status.queued_total, 1);
        assert_eq!(status.skipped_total, 1);
        assert!(receiver.try_recv().is_err());
    }

    /// Base and optimize dedupe INDEPENDENTLY: a base enqueue at prepare and an
    /// optimize enqueue at settle for the same image both make it onto the
    /// queue. Verified for BOTH orderings (prepare-then-settle and the reverse
    /// race where settle wins).
    #[test]
    fn base_and_optimize_enqueue_independently_in_either_order() {
        for base_first in [true, false] {
            let (sender, receiver) = async_channel::bounded(4);
            let state = Arc::new(AutoZranState::new(4));
            let manager = AutoZranManager {
                sender,
                state: state.clone(),
            };
            let prof = profile("registry.local/app:1");

            if base_first {
                manager.try_enqueue_base("registry.local/app:1");
                manager.try_enqueue_profile(&prof);
            } else {
                manager.try_enqueue_profile(&prof);
                manager.try_enqueue_base("registry.local/app:1");
            }

            let status = manager.status();
            assert_eq!(
                status.queued_total, 2,
                "both stages queue (base_first={base_first})"
            );
            assert_eq!(status.skipped_total, 0);

            let mut stages: Vec<AutoZranStage> = Vec::new();
            while let Ok(job) = receiver.try_recv() {
                assert_eq!(job.image, "registry.local/app:1");
                stages.push(job.stage);
            }
            assert_eq!(stages.len(), 2);
            assert!(stages.contains(&AutoZranStage::Base));
            assert!(stages.contains(&AutoZranStage::Optimize));
        }
    }

    /// Stage-2 reuse seam: with a persisted base artifact whose referenced
    /// on-disk inputs exist, `load_reusable_base_artifact` returns `Some`
    /// (⇒ optimize-only path, create/merge SKIPPED); without them it returns
    /// `None` (⇒ full pipeline).
    #[test]
    fn load_reusable_base_artifact_gates_on_disk_inputs() {
        let tmp = tempfile::tempdir().unwrap();
        let work_dir = tmp.path();
        let backend = work_dir.join("backend");
        std::fs::create_dir_all(&backend).unwrap();
        let bootstrap = work_dir.join("bootstrap");
        std::fs::write(&bootstrap, b"merged-bootstrap").unwrap();

        let artifact = NodeLocalArtifact {
            bootstrap: bootstrap.clone(),
            backend_dir: backend.clone(),
            work_dir: work_dir.to_path_buf(),
            layer_blob_ids: vec!["deadbeef".to_string()],
            layer_diff_ids: vec!["sha256:d".to_string()],
            zran_index_blob_ids: vec![Some("cafef00d".to_string())],
            prefetch_blob_id: None,
            format_version: AUTO_ACCEL_MANIFEST_VERSION,
        };

        // No artifact.json yet → full pipeline.
        assert!(load_reusable_base_artifact(work_dir, &layers()).is_none());

        write_base_artifact(work_dir, &artifact).unwrap();
        let reused =
            load_reusable_base_artifact(work_dir, &layers()).expect("base artifact reusable");
        assert_eq!(reused, artifact);
        assert!(
            reused.prefetch_blob_id.is_none(),
            "base has no prefetch blob"
        );

        // If the merged bootstrap is gone the base is NOT reusable even though
        // artifact.json remains → force the full pipeline rather than optimize
        // against a missing input.
        std::fs::remove_file(&bootstrap).unwrap();
        assert!(load_reusable_base_artifact(work_dir, &layers()).is_none());
    }

    /// A work dir left by a build whose artifact format differs (no stamp, or an older
    /// one) is not reused: its merged bootstrap may carry merge results the current
    /// manifest version exists to discard, so stage 2 must run the full pipeline.
    #[test]
    fn load_reusable_base_artifact_rejects_stale_format_version() {
        let tmp = tempfile::tempdir().unwrap();
        let work_dir = tmp.path();
        let backend = work_dir.join("backend");
        std::fs::create_dir_all(&backend).unwrap();
        let bootstrap = work_dir.join("bootstrap");
        std::fs::write(&bootstrap, b"merged-bootstrap").unwrap();
        let artifact = NodeLocalArtifact {
            bootstrap,
            backend_dir: backend,
            work_dir: work_dir.to_path_buf(),
            layer_blob_ids: vec!["deadbeef".to_string()],
            layer_diff_ids: vec!["sha256:d".to_string()],
            zran_index_blob_ids: vec![Some("cafef00d".to_string())],
            prefetch_blob_id: None,
            format_version: AUTO_ACCEL_MANIFEST_VERSION,
        };
        write_base_artifact(work_dir, &artifact).unwrap();
        assert!(load_reusable_base_artifact(work_dir, &layers()).is_some());

        let path = base_artifact_path(work_dir);
        let mut json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        json.as_object_mut().unwrap().remove("format_version");
        std::fs::write(&path, serde_json::to_vec(&json).unwrap()).unwrap();
        assert!(load_reusable_base_artifact(work_dir, &layers()).is_none());

        json["format_version"] = serde_json::json!(AUTO_ACCEL_MANIFEST_VERSION - 1);
        std::fs::write(&path, serde_json::to_vec(&json).unwrap()).unwrap();
        assert!(load_reusable_base_artifact(work_dir, &layers()).is_none());
    }

    /// The work dir is keyed by image ref: after the tag moves to another
    /// image, the artifact stage 1 left there for the old image must not be
    /// uploaded as the new image's sidecar.
    #[test]
    fn load_reusable_base_artifact_rejects_another_images_layers() {
        let tmp = tempfile::tempdir().unwrap();
        let work_dir = tmp.path();
        let backend = work_dir.join("backend");
        std::fs::create_dir_all(&backend).unwrap();
        let bootstrap = work_dir.join("bootstrap");
        std::fs::write(&bootstrap, b"merged-bootstrap").unwrap();
        let artifact = NodeLocalArtifact {
            bootstrap,
            backend_dir: backend,
            work_dir: work_dir.to_path_buf(),
            layer_blob_ids: vec!["deadbeef".to_string()],
            layer_diff_ids: vec!["sha256:d".to_string()],
            zran_index_blob_ids: vec![Some("cafef00d".to_string())],
            prefetch_blob_id: None,
            format_version: AUTO_ACCEL_MANIFEST_VERSION,
        };
        write_base_artifact(work_dir, &artifact).unwrap();
        assert!(load_reusable_base_artifact(work_dir, &layers()).is_some());

        let layer = |digest: &str| local_accel::SourceLayer {
            digest: digest.to_string(),
            diff_id: "sha256:d".to_string(),
            path: PathBuf::from("/nonexistent"),
        };
        let repointed = [layer("sha256:0ddba11")];
        let other_diff_id = [local_accel::SourceLayer {
            diff_id: "sha256:other".to_string(),
            ..layer("sha256:deadbeef")
        }];
        assert!(load_reusable_base_artifact(work_dir, &other_diff_id).is_none());
        assert!(load_reusable_base_artifact(work_dir, &repointed).is_none());
        let extra_layer = [layer("sha256:deadbeef"), layer("sha256:0ddba11")];
        assert!(load_reusable_base_artifact(work_dir, &extra_layer).is_none());
        assert!(load_reusable_base_artifact(work_dir, &[]).is_none());
    }

    /// Fix for the "retry after failed optimize upload" seam: a persisted
    /// artifact that already claims a prefetch blob is only reusable when the
    /// blob file is actually present; otherwise stage 2 must fall back to the
    /// full pipeline instead of uploading a dangling reference.
    #[test]
    fn load_reusable_artifact_gates_on_prefetch_blob_presence() {
        let tmp = tempfile::tempdir().unwrap();
        let work_dir = tmp.path();
        let backend = work_dir.join("backend");
        std::fs::create_dir_all(&backend).unwrap();
        let bootstrap = work_dir.join("bootstrap");
        std::fs::write(&bootstrap, b"optimized-bootstrap").unwrap();

        let artifact = NodeLocalArtifact {
            bootstrap,
            backend_dir: backend.clone(),
            work_dir: work_dir.to_path_buf(),
            layer_blob_ids: vec!["deadbeef".to_string()],
            layer_diff_ids: vec!["sha256:d".to_string()],
            zran_index_blob_ids: vec![Some("cafef00d".to_string())],
            prefetch_blob_id: Some("prefetch01".to_string()),
            format_version: AUTO_ACCEL_MANIFEST_VERSION,
        };
        write_base_artifact(work_dir, &artifact).unwrap();

        // artifact.json claims a prefetch blob that is not on disk → None.
        assert!(load_reusable_base_artifact(work_dir, &layers()).is_none());

        std::fs::write(backend.join("prefetch01"), b"packed-chunks").unwrap();
        let reused =
            load_reusable_base_artifact(work_dir, &layers()).expect("optimized artifact reusable");
        assert_eq!(reused, artifact);
        assert!(reused.prefetch_blob_id.is_some());
    }

    /// A conversion left in the work dir is used whatever `digester` says now: the converter
    /// does not exist here, so a second conversion would fail.
    #[test]
    fn a_changed_digester_converts_nothing_again() {
        let tmp = tempfile::tempdir().unwrap();
        let mut config = AutoZranConfig {
            work_dir: tmp.path().to_path_buf(),
            nydus_image: PathBuf::from("/nonexistent/nydus-image"),
            ..AutoZranConfig::default()
        };
        let job = AutoZranJob::base("example.com/app:1".to_string());
        let work_dir = job_work_dir(&config, &job.image);
        let backend_dir = work_dir.join("backend");
        std::fs::create_dir_all(&backend_dir).unwrap();
        let bootstrap = work_dir.join("bootstrap");
        std::fs::write(&bootstrap, b"merged-bootstrap").unwrap();
        let artifact = NodeLocalArtifact {
            bootstrap,
            backend_dir,
            work_dir: work_dir.clone(),
            layer_blob_ids: vec!["deadbeef".to_string()],
            layer_diff_ids: vec!["sha256:d".to_string()],
            zran_index_blob_ids: vec![Some("cafef00d".to_string())],
            prefetch_blob_id: None,
            format_version: AUTO_ACCEL_MANIFEST_VERSION,
        };
        write_base_artifact(&work_dir, &artifact).unwrap();

        let runtime = compio::runtime::Runtime::new().unwrap();
        for digester in [
            AutoZranDigester::Auto,
            AutoZranDigester::Sha256,
            AutoZranDigester::Blake3,
            AutoZranDigester::KangarooTwelve,
        ] {
            config.digester = digester;
            let reused = runtime
                .block_on(load_or_convert(&config, &job, layers()))
                .unwrap();
            assert_eq!(reused, artifact);
        }
    }

    /// The recon-driven re-optimize trigger flows persisted profiles through
    /// the exact same guards as any other enqueue: the failure negative cache
    /// still suppresses, everything else queues.
    #[test]
    fn retry_stuck_optimizes_submits_persisted_profiles_through_the_guards() {
        let (sender, receiver) = async_channel::bounded(8);
        let state = Arc::new(AutoZranState::new(8));
        let manager = AutoZranManager {
            sender,
            state: state.clone(),
        };
        let tmp = tempfile::tempdir().unwrap();
        let store = PrefetchProfileStore::new(tmp.path());
        store.put(&profile("registry.local/stuck:1")).unwrap();
        store.put(&profile("registry.local/broken:1")).unwrap();

        // Suppress one image via the real failure path.
        let bad = AutoZranJob::from_profile(&profile("registry.local/broken:1"), JobOrigin::Settle)
            .unwrap();
        for _ in 0..MAX_CONVERSION_FAILURES {
            state.mark_started(&bad);
            state.mark_finished(&bad, false);
        }

        let submitted = manager.retry_stuck_optimizes(&store);
        assert_eq!(submitted, 2, "both persisted profiles are submitted");
        assert_eq!(
            receiver.try_recv().unwrap().image,
            "registry.local/stuck:1",
            "non-suppressed image queues"
        );
        assert!(
            receiver.try_recv().is_err(),
            "suppressed image must not pass the negative cache"
        );
    }

    /// The re-optimize gate: only a `ReconSweep` optimize job whose base sidecar
    /// is `Absent` is deferred. Base jobs and settle-driven optimize jobs (the
    /// legitimate settle-before-base race) always proceed.
    #[test]
    fn sweep_gate_defers_only_reconsweep_optimize_without_base() {
        // The one deferred combination.
        assert!(sweep_job_deferred(
            AutoZranStage::Optimize,
            JobOrigin::ReconSweep,
            SidecarState::Absent
        ));

        // Settle-driven optimize keeps the full-pipeline fallback.
        assert!(!sweep_job_deferred(
            AutoZranStage::Optimize,
            JobOrigin::Settle,
            SidecarState::Absent
        ));
        // A sweep job with a base present proceeds (it has something to optimize).
        assert!(!sweep_job_deferred(
            AutoZranStage::Optimize,
            JobOrigin::ReconSweep,
            SidecarState::Base
        ));
        assert!(!sweep_job_deferred(
            AutoZranStage::Optimize,
            JobOrigin::ReconSweep,
            SidecarState::Optimized
        ));
        // A stale-version sidecar is never served and no base job rebuilds it for a pod that
        // keeps running, so the sweep must reconvert it rather than wait for a base.
        assert!(!sweep_job_deferred(
            AutoZranStage::Optimize,
            JobOrigin::ReconSweep,
            SidecarState::Stale
        ));
        // Base jobs are never gated by this rule, regardless of origin/state.
        for origin in [JobOrigin::Settle, JobOrigin::ReconSweep] {
            for existing in [
                SidecarState::Absent,
                SidecarState::Stale,
                SidecarState::Base,
                SidecarState::Optimized,
            ] {
                assert!(!sweep_job_deferred(AutoZranStage::Base, origin, existing));
            }
        }
    }

    /// A containerd outage is not the image's fault: however long it lasts, the job takes no
    /// strike, keeps its dedupe key (it is still pending), and retries at a growing but capped
    /// interval; finishing clears the wait.
    #[test]
    fn containerd_outage_defers_without_a_strike_and_backs_off_to_a_cap() {
        let state = AutoZranState::new(8);
        let job = AutoZranJob::base("registry.local/app:1".to_string());
        let key = dedupe_key(&job.image, job.stage);
        state.queued_or_done.lock().unwrap().insert(key.clone());

        let mut delays = Vec::new();
        for attempt in 0..MAX_CONVERSION_FAILURES + 5 {
            if attempt > 0 {
                state.retry_due();
                assert_eq!(
                    state.status().waiting_jobs,
                    0,
                    "a re-queued job is not waiting"
                );
            }
            state.mark_started(&job);
            delays.push(state.mark_waiting(&job).expect("within the budget"));
        }
        assert_eq!(delays[0], UNAVAILABLE_RETRY_BASE);
        assert_eq!(delays[1], UNAVAILABLE_RETRY_BASE * 2);
        assert!(delays.windows(2).all(|w| w[0] <= w[1]));
        assert_eq!(*delays.last().unwrap(), UNAVAILABLE_RETRY_MAX);

        let status = state.status();
        assert_eq!(status.failed_total, 0);
        assert_eq!(status.deferred_total, delays.len() as u64);
        assert_eq!(status.waiting_jobs, 1);
        assert_eq!(status.running_jobs, 0);
        assert!(status.active_image.is_none());
        assert!(!state.enqueue_suppressed(&job.image, Instant::now()));
        assert!(state.queued_or_done.lock().unwrap().contains(&key));

        state.retry_due();
        state.mark_started(&job);
        state.mark_finished(&job, true);
        assert_eq!(state.status().waiting_jobs, 0);
        assert!(state.waiting.lock().unwrap().is_empty());
        assert_eq!(state.status().succeeded_total, 1);
    }

    /// A tag repoint while a job sleeps between outage retries does not enqueue a second job
    /// for the same image and stage: the retry resolves the tag afresh. A stage with no job
    /// pending is released.
    #[test]
    fn tag_repoint_during_an_outage_retry_does_not_duplicate_the_job() {
        let (manager, queue) = AutoZranManager::without_worker(4);
        let job = AutoZranJob::base("registry.local/app:1".to_string());
        assert!(manager.enqueue(job.clone()));
        let job = queue.try_recv().unwrap();
        manager.state.mark_started(&job);
        assert!(manager.state.mark_waiting(&job).is_some());
        manager
            .state
            .queued_or_done
            .lock()
            .unwrap()
            .insert(dedupe_key(&job.image, AutoZranStage::Optimize));

        manager.note_sidecar_missing(&job.image, "sha256:old");
        assert!(manager.note_sidecar_missing(&job.image, "sha256:new"));
        assert!(
            !manager.enqueue(job.clone()),
            "the waiting job is still pending"
        );
        assert!(queue.is_empty());
        assert!(
            !manager
                .state
                .queued_or_done
                .lock()
                .unwrap()
                .contains(&dedupe_key(&job.image, AutoZranStage::Optimize))
        );
    }

    /// A job that waits out [`OUTAGE_WAIT_BUDGET`] is abandoned, still without a strike: its
    /// dedupe key is released so the image can be enqueued afresh, and it stops holding its
    /// work dir against the recon sweep.
    #[test]
    fn containerd_outage_past_the_budget_abandons_the_job_without_a_strike() {
        let (manager, _queue) = AutoZranManager::without_worker(4);
        let state = &manager.state;
        let job = AutoZranJob::base("registry.local/app:1".to_string());
        let key = dedupe_key(&job.image, job.stage);
        let dir = job_key(&job.image);
        state.queued_or_done.lock().unwrap().insert(key.clone());

        let mut waited = Duration::ZERO;
        let mut retries = 0u64;
        loop {
            state.mark_started(&job);
            let Some(delay) = state.mark_waiting(&job) else {
                break;
            };
            assert!(
                manager.work_dir_in_use(&dir),
                "a waiting job keeps its work dir"
            );
            assert!(!manager.work_dir_in_use(&job_key("registry.local/other:1")));
            assert!(waited < OUTAGE_WAIT_BUDGET, "retried past the budget");
            waited += delay;
            retries += 1;
            state.retry_due();
        }
        assert!(
            waited >= OUTAGE_WAIT_BUDGET && waited < OUTAGE_WAIT_BUDGET + UNAVAILABLE_RETRY_MAX
        );

        let status = state.status();
        assert_eq!(status.abandoned_total, 1);
        assert_eq!(status.deferred_total, retries);
        assert_eq!(status.failed_total, 0);
        assert_eq!(status.waiting_jobs, 0);
        assert_eq!(status.running_jobs, 0);
        assert!(!state.queued_or_done.lock().unwrap().contains(&key));
        assert!(!manager.work_dir_in_use(&dir));
        assert!(
            manager.enqueue(job.clone()),
            "the image can be enqueued afresh"
        );
    }

    /// A deferred sweep job (`mark_skipped`) records NO failure strike and
    /// releases the `(image, stage)` dedupe key, so the image can be re-swept
    /// (or optimized for real once its base lands) instead of being wedged.
    #[test]
    fn mark_skipped_releases_dedupe_without_a_failure_strike() {
        let state = AutoZranState::new(8);
        let job = AutoZranJob {
            image: "registry.local/no-base:1".to_string(),
            stage: AutoZranStage::Optimize,
            prefetch_files: vec!["/bin/app".to_string()],
            origin: JobOrigin::ReconSweep,
        };
        state
            .queued_or_done
            .lock()
            .unwrap()
            .insert(dedupe_key(&job.image, job.stage));

        state.mark_started(&job);
        state.mark_skipped(&job);
        let status = state.status();

        assert_eq!(status.running_jobs, 0, "running gauge is released");
        assert_eq!(status.skipped_total, 1, "deferral counts as a skip");
        assert_eq!(status.failed_total, 0, "a deferral is not a failure");
        assert!(status.active_image.is_none(), "active image cleared");
        // Dedupe key released → a fresh enqueue for the same image/stage is not
        // suppressed as a duplicate.
        assert!(
            !state
                .queued_or_done
                .lock()
                .unwrap()
                .contains(&dedupe_key(&job.image, job.stage)),
            "dedupe key released so the image can be re-swept"
        );
        // No failure recorded → the enqueue path is not backing off the image.
        assert!(
            !state.enqueue_suppressed(&job.image, Instant::now()),
            "a deferral must not trip the failure backoff"
        );
    }

    /// Fix 1 (negative cache): after `MAX_CONVERSION_FAILURES` consecutive
    /// failures for an image, BOTH stages' enqueue paths are suppressed; any
    /// subsequent success for the image resets the count.
    #[test]
    fn enqueue_suppressed_after_max_failures_until_a_success_resets() {
        let (sender, receiver) = async_channel::bounded(8);
        let state = Arc::new(AutoZranState::new(8));
        let manager = AutoZranManager {
            sender,
            state: state.clone(),
        };
        let image = "registry.local/broken:1";
        let job = AutoZranJob::base(image.to_string());

        // Simulate MAX consecutive failures through the real worker path
        // (mark_finished(false) both releases the dedupe key and records the
        // failure).
        for _ in 0..MAX_CONVERSION_FAILURES {
            state.mark_started(&job);
            state.mark_finished(&job, false);
        }

        // Both stages are suppressed permanently (no temporal component once
        // the cutoff is reached).
        manager.try_enqueue_base(image);
        manager.try_enqueue_profile(&profile(image));
        assert!(
            receiver.try_recv().is_err(),
            "suppressed image must not queue"
        );
        let status = manager.status();
        assert_eq!(status.queued_total, 0);
        assert_eq!(status.skipped_total, 2);

        // Unrelated images are unaffected.
        manager.try_enqueue_base("registry.local/healthy:1");
        assert_eq!(
            receiver.try_recv().unwrap().image,
            "registry.local/healthy:1"
        );

        // A success (e.g. a queued-before-cutoff job completing) resets the
        // negative cache → enqueue works again immediately.
        state.mark_started(&job);
        state.mark_finished(&job, true);
        manager.try_enqueue_base(image);
        let queued = receiver.try_recv().expect("reset image queues again");
        assert_eq!(queued.image, image);
        assert_eq!(queued.stage, AutoZranStage::Base);
    }

    /// Fix 1 (backoff spacing): before the permanent cutoff, retries are
    /// spaced exponentially (base, 2×base) from the last failure.
    #[test]
    fn failure_backoff_spacing_is_exponential_before_permanent_cutoff() {
        let state = AutoZranState::new(2);
        let image = "registry.local/flaky:1";
        let job = AutoZranJob::base(image.to_string());
        let last_failure = |state: &AutoZranState| {
            state
                .failures
                .lock()
                .unwrap()
                .get(image)
                .expect("failure recorded")
                .last_failure
        };

        state.mark_started(&job);
        state.mark_finished(&job, false); // count = 1 → window = base
        let failed_at = last_failure(&state);
        assert!(state.enqueue_suppressed(image, failed_at));
        assert!(state.enqueue_suppressed(
            image,
            failed_at + FAILURE_BACKOFF_BASE - Duration::from_secs(1)
        ));
        assert!(!state.enqueue_suppressed(image, failed_at + FAILURE_BACKOFF_BASE));

        state.mark_started(&job);
        state.mark_finished(&job, false); // count = 2 → window = 2×base
        let failed_at = last_failure(&state);
        assert!(state.enqueue_suppressed(image, failed_at + FAILURE_BACKOFF_BASE));
        assert!(!state.enqueue_suppressed(image, failed_at + 2 * FAILURE_BACKOFF_BASE));

        state.mark_started(&job);
        state.mark_finished(&job, false); // count = 3 → permanent
        let failed_at = last_failure(&state);
        assert!(
            state.enqueue_suppressed(image, failed_at + Duration::from_secs(365 * 24 * 60 * 60))
        );

        // Images without a failure record are never suppressed.
        assert!(!state.enqueue_suppressed("registry.local/other:1", failed_at));
    }

    /// A locally converted index blob roots its layer directly, beside the subject edge, so the
    /// sidecar keeps the layer when the subject manifest has no layer edges.
    #[test]
    fn index_blob_labels_carry_a_gc_edge_to_the_layer() {
        let subject = format!("sha256:{:064x}", 1);
        let layer = format!("sha256:{:064x}", 2);
        let labels = index_blob_labels(&subject, &layer);
        assert_eq!(
            labels.get("containerd.io/gc.ref.content.layer"),
            Some(&layer)
        );
        assert_eq!(
            labels.get("containerd.io/snapshot/nydus.auto-accel.layer-digest"),
            Some(&layer)
        );
        assert_eq!(
            labels.get("containerd.io/gc.ref.content.subject"),
            Some(&subject)
        );
        assert_eq!(
            labels
                .get("containerd.io/snapshot/nydus.auto-accel.role")
                .map(String::as_str),
            Some("index")
        );
        // A non-canonical layer digest gets no edge.
        assert!(
            !index_blob_labels(&subject, "").contains_key("containerd.io/gc.ref.content.layer")
        );
    }

    /// The manifest GC labels reference config + every data blob, and — only
    /// when a base record existed — carry `gc.ref.content.base` pointing at
    /// the pre-promotion base manifest so its tree stays GC-rooted while the
    /// optimized sidecar lives.
    #[test]
    fn manifest_gc_labels_pin_blobs_and_optionally_the_base_manifest() {
        let zran = vec![AutoAccelLayerDescriptor {
            layer_digest: "sha256:aaa".to_string(),
            digest: "sha256:idx0".to_string(),
            size: 1,
        }];
        let prefetch = AutoAccelDescriptor {
            digest: "sha256:pf".to_string(),
            size: 2,
        };

        // Optimize-stage shape: prefetch blob + pre-existing base manifest.
        let labels = manifest_gc_labels(
            HashMap::new(),
            "sha256:cfg",
            "sha256:boot",
            &zran,
            Some(&prefetch),
            Some("sha256:base-manifest"),
        );
        assert_eq!(labels["containerd.io/gc.ref.content.config"], "sha256:cfg");
        assert_eq!(labels["containerd.io/gc.ref.content.l.0"], "sha256:boot");
        assert_eq!(labels["containerd.io/gc.ref.content.l.1"], "sha256:idx0");
        assert_eq!(labels["containerd.io/gc.ref.content.l.2"], "sha256:pf");
        assert_eq!(
            labels["containerd.io/gc.ref.content.base"],
            "sha256:base-manifest"
        );

        // Base-stage shape: no prefetch blob, no base pin.
        let labels = manifest_gc_labels(
            HashMap::new(),
            "sha256:cfg",
            "sha256:boot",
            &zran,
            None,
            None,
        );
        assert_eq!(labels["containerd.io/gc.ref.content.l.1"], "sha256:idx0");
        assert!(!labels.contains_key("containerd.io/gc.ref.content.l.2"));
        assert!(!labels.contains_key("containerd.io/gc.ref.content.base"));
    }

    #[test]
    fn enqueue_profile_skips_empty_profiles() {
        let (sender, receiver) = async_channel::bounded(2);
        let state = Arc::new(AutoZranState::new(2));
        let manager = AutoZranManager { sender, state };
        let empty = PrefetchProfile::from_access_records(
            "registry.local/empty:1",
            Vec::<AccessProfileRecord>::new(),
        );

        manager.try_enqueue_profile(&empty);

        let status = manager.status();
        assert_eq!(status.queued_total, 0);
        assert_eq!(status.skipped_total, 1);
        assert_eq!(status.known_jobs, 0);
        assert!(receiver.try_recv().is_err());
    }

    /// The upsert replaces every label when it repoints the record, so the
    /// pin must survive both the create and the update.
    #[test]
    fn sidecar_record_is_pinned_on_create_and_on_update() {
        use crate::content_store::{CRI_PINNED_LABEL, CRI_PINNED_VALUE, ContentStoreClient};
        use crate::test_containerd::{FakeContainerd, config, serve};

        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("containerd.sock");
        let images = serve(&socket, FakeContainerd::default());
        let client = ContentStoreClient::new(&config(&socket, dir.path())).unwrap();
        let name = auto_accel_image_name(&format!("sha256:{:064x}", 1));
        let labels = || {
            sidecar_image_labels(
                HashMap::from([(
                    "containerd.io/snapshot/nydus.auto-accel.role".to_string(),
                    "manifest".to_string(),
                )]),
                "reg/app:1",
            )
        };
        let runtime = compio::runtime::Runtime::new().unwrap();
        for target in [format!("sha256:{:064x}", 2), format!("sha256:{:064x}", 3)] {
            runtime
                .block_on(client.images_upsert(&name, &target, 1, OCI_MANIFEST_MEDIATYPE, labels()))
                .unwrap();
            let images = images.lock().unwrap();
            let [record] = images.as_slice() else {
                panic!("one record expected, got {images:?}");
            };
            assert_eq!(record.target.as_ref().unwrap().digest, target);
            assert_eq!(
                record.labels.get(CRI_PINNED_LABEL).map(String::as_str),
                Some(CRI_PINNED_VALUE)
            );
        }
    }
}
