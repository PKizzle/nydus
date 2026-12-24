// Copyright (C) 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: (Apache-2.0 AND BSD-3-Clause)

//! Prometheus metrics for the Rust snapshotter.
//!
//! Metric names intentionally include the Go snapshotter names where the Rust
//! in-process design can expose equivalent values. Labels are bounded to avoid
//! unbounded image/path cardinality in operation metrics.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::auto_zran::AutoZranManager;

const SNAPSHOT_DURATION_BUCKETS_MS: [f64; 14] = [
    0.5, 1.0, 5.0, 10.0, 50.0, 100.0, 150.0, 200.0, 250.0, 300.0, 350.0, 400.0, 600.0, 1000.0,
];

/// gRPC handlers slower than this get a `warn!`. A handler that does its work
/// on the snapshotter's single-threaded runtime stalls every concurrent
/// containerd call, so these must be loud, not just a histogram bucket.
const SLOW_OPERATION_THRESHOLD: Duration = Duration::from_secs(1);

/// Background work whose CPU time is counted by `snapshotter_task_cpu_seconds_total`.
#[derive(Clone, Copy, Debug)]
pub enum CpuTask {
    /// `nydus-image create`: the conversion of one layer.
    Create,
    /// `nydus-image merge`.
    Merge,
    /// `nydus-image node-view`.
    NodeView,
    /// Reconciliation passes: their share of the reactor thread and their blocking work.
    Reconcile,
}

const CPU_TASKS: [(CpuTask, &str); 4] = [
    (CpuTask::Create, "create"),
    (CpuTask::Merge, "merge"),
    (CpuTask::NodeView, "node_view"),
    (CpuTask::Reconcile, "reconcile"),
];
/// By `CpuTask as usize`.
static CPU_TASK_NANOS: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

impl CpuTask {
    pub fn record(self, cpu: Duration) {
        CPU_TASK_NANOS[self as usize].fetch_add(cpu.as_nanos() as u64, Ordering::Relaxed);
    }

    /// CPU seconds counted so far.
    pub fn seconds(self) -> f64 {
        CPU_TASK_NANOS[self as usize].load(Ordering::Relaxed) as f64 / 1e9
    }

    /// Run `f`, counting the CPU time this thread spends in it.
    pub fn measure<T>(self, f: impl FnOnce() -> T) -> T {
        let before = thread_cpu_time();
        let result = f();
        self.record(thread_cpu_time().saturating_sub(before));
        result
    }
}

/// CPU time the calling thread has used.
fn thread_cpu_time() -> Duration {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid timespec to write to. The clock always exists, so the call
    // cannot fail.
    unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
    Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
}

#[derive(Debug)]
pub struct SnapshotterMetrics {
    started_at: Instant,
    snapshot_operations: Mutex<BTreeMap<&'static str, SnapshotOperationStats>>,
    /// Last result of the peer-mirror local self-check: `Some(true)` healthy,
    /// `Some(false)` the local mirror is not advertising local content (or is
    /// unreachable), `None` no probe has run yet (nothing local to probe, or
    /// the mirror is disabled). Rendered as `snapshotter_peer_mirror_selfcheck_ok`
    /// only once it holds a value, so a "never probed" node is distinguishable
    /// from a failing one by the metric's absence.
    peer_mirror_selfcheck_ok: Mutex<Option<bool>>,
    /// Auto-accel sidecar Image records, and how many of them carry CRI's pin
    /// label, as of the reconciler's last sidecar sweep. `None` until a sweep
    /// listed the records.
    sidecar_records: Mutex<Option<(usize, usize)>>,
    /// (mount, blob) pairs of live auto-accel mounts whose backend link a
    /// daemon rebuild could not open, and the live auto-accel mounts whose
    /// bootstrap could not be read, as of the reconciler's last slow pass.
    /// `None` until one counted.
    live_accel_blobs: Mutex<Option<(usize, usize)>>,
    /// `auto-accel/<slug>` stage dirs the reconciler removed, and their allocated bytes.
    accel_dirs_removed_total: AtomicU64,
    accel_dir_bytes_removed_total: AtomicU64,
    /// Bytes on disk by category, each as of the last slow reconciler pass that measured it.
    disk_bytes: Mutex<BTreeMap<&'static str, u64>>,
    /// Snapshot removals where the owning daemon could not be resolved due to
    /// an error (store stat / meta-chain walk failed): each one is a refcount
    /// release that never happened. The reconciler's clamp pass repairs the
    /// count; this counter says how often that repair is being relied on.
    daemon_release_missing_total: AtomicU64,
    /// Container-rootfs prepares whose parent chain several images claim, so
    /// no accelerated content was served for it.
    ambiguous_chain_total: AtomicU64,
    /// Prepare/View calls refused because their parent chain stacks on a
    /// nydus data layer with no bootstrap vouching for it.
    unapplied_chain_refused_total: AtomicU64,
    /// The conversion worker, once it exists (auto_zran enabled); its status is rendered as
    /// the `snapshotter_auto_zran_*` families.
    auto_zran: OnceLock<Arc<AutoZranManager>>,
}

#[derive(Clone, Debug)]
struct SnapshotOperationStats {
    in_flight: u64,
    total_by_status: BTreeMap<&'static str, u64>,
    duration_count: u64,
    duration_sum_ms: f64,
    duration_buckets: [u64; SNAPSHOT_DURATION_BUCKETS_MS.len()],
}

pub struct SnapshotOperationTimer {
    metrics: Arc<SnapshotterMetrics>,
    operation: &'static str,
    started_at: Instant,
    finished: bool,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CacheMetricSnapshot {
    pub total_bytes: u64,
    /// GC counters, `Some` only for the sysctl UDS renderer (which owns them).
    /// The TCP endpoint can't reach the sysctl controller's counters, so it
    /// leaves this `None` and the GC-counter families are OMITTED rather than
    /// emitted frozen at 0 — a permanently-zero counter on a second scrape
    /// target is worse than an absent one.
    pub gc: Option<CacheGcCounters>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CacheGcCounters {
    pub deleted_blobs: u64,
    pub deletion_errors: u64,
    /// `None` when the set of blobs in use cannot be built (a daemon record cannot be read).
    pub blobs_in_use: Option<u64>,
}

impl Default for SnapshotterMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl SnapshotterMetrics {
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
            snapshot_operations: Mutex::new(BTreeMap::new()),
            peer_mirror_selfcheck_ok: Mutex::new(None),
            sidecar_records: Mutex::new(None),
            live_accel_blobs: Mutex::new(None),
            accel_dirs_removed_total: AtomicU64::new(0),
            accel_dir_bytes_removed_total: AtomicU64::new(0),
            disk_bytes: Mutex::new(BTreeMap::new()),
            daemon_release_missing_total: AtomicU64::new(0),
            ambiguous_chain_total: AtomicU64::new(0),
            unapplied_chain_refused_total: AtomicU64::new(0),
            auto_zran: OnceLock::new(),
        }
    }

    /// Export `manager`'s job status with these metrics. Only the first call takes effect.
    pub fn set_auto_zran(&self, manager: Arc<AutoZranManager>) {
        let _ = self.auto_zran.set(manager);
    }

    /// Count a snapshot removal whose daemon release was skipped because the
    /// snapshot's image could not be resolved (store error or missing
    /// metadata). Feeds the `snapshotter_daemon_release_missing_total` counter.
    pub fn record_daemon_release_missing(&self) {
        self.daemon_release_missing_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Count a container-rootfs prepare served the plain overlay because
    /// several images claim its parent chain. Feeds the
    /// `snapshotter_ambiguous_chain_total` counter.
    pub fn record_ambiguous_chain(&self) {
        self.ambiguous_chain_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Count a Prepare/View refused on an unapplied nydus data layer. Feeds
    /// the `snapshotter_unapplied_chain_refused_total` counter.
    pub fn record_unapplied_chain_refused(&self) {
        self.unapplied_chain_refused_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Record the outcome of the latest peer-mirror local self-check. `true`
    /// means the local mirror served a known-local digest (advertising works);
    /// `false` means it did not (404 = not advertising, or unreachable). Feeds
    /// the `snapshotter_peer_mirror_selfcheck_ok` gauge (see [`crate::peer_mirror_selfcheck`]).
    pub fn set_peer_mirror_selfcheck(&self, ok: bool) {
        if let Ok(mut slot) = self.peer_mirror_selfcheck_ok.lock() {
            *slot = Some(ok);
        }
    }

    /// Record the sidecar Image records the reconciler's sweep found: `total`,
    /// of which `pinned` carry CRI's pin label. Feeds the
    /// `snapshotter_auto_accel_sidecar_records` gauges.
    pub fn set_sidecar_records(&self, total: usize, pinned: usize) {
        if let Ok(mut slot) = self.sidecar_records.lock() {
            *slot = Some((total, pinned));
        }
    }

    /// Record how many blobs of live auto-accel mounts the reconciler found
    /// without a resolving backend link, and how many mounts it could not
    /// check. Feeds the `snapshotter_auto_accel_live_blobs_missing` and
    /// `snapshotter_auto_accel_live_mounts_unchecked` gauges.
    pub fn set_live_accel_blobs(&self, missing: usize, unchecked: usize) {
        if let Ok(mut slot) = self.live_accel_blobs.lock() {
            *slot = Some((missing, unchecked));
        }
    }

    /// Count one removed `auto-accel/<slug>` stage dir of `bytes` allocated bytes.
    pub fn record_accel_dir_removed(&self, bytes: u64) {
        self.accel_dirs_removed_total
            .fetch_add(1, Ordering::Relaxed);
        self.accel_dir_bytes_removed_total
            .fetch_add(bytes, Ordering::Relaxed);
    }

    /// Record the `bytes` on disk of `category` (see [`crate::recon`]). Feeds the
    /// `snapshotter_disk_bytes` gauge.
    pub fn set_disk_bytes(&self, category: &'static str, bytes: u64) {
        if let Ok(mut disk) = self.disk_bytes.lock() {
            disk.insert(category, bytes);
        }
    }

    pub fn start_snapshot_operation(
        self: &Arc<Self>,
        operation: &'static str,
    ) -> SnapshotOperationTimer {
        if let Ok(mut operations) = self.snapshot_operations.lock() {
            operations
                .entry(operation)
                .or_insert_with(SnapshotOperationStats::default)
                .in_flight += 1;
        }
        SnapshotOperationTimer {
            metrics: self.clone(),
            operation,
            started_at: Instant::now(),
            finished: false,
        }
    }

    pub fn record_snapshot_operation(
        &self,
        operation: &'static str,
        status: &'static str,
        elapsed: Duration,
    ) {
        let elapsed_ms = elapsed.as_secs_f64() * 1000.0;
        if let Ok(mut operations) = self.snapshot_operations.lock() {
            let stats = operations
                .entry(operation)
                .or_insert_with(SnapshotOperationStats::default);
            *stats.total_by_status.entry(status).or_insert(0) += 1;
            stats.duration_count += 1;
            stats.duration_sum_ms += elapsed_ms;
            for (idx, bucket) in SNAPSHOT_DURATION_BUCKETS_MS.iter().enumerate() {
                if elapsed_ms <= *bucket {
                    stats.duration_buckets[idx] += 1;
                }
            }
        }
    }

    fn finish_snapshot_operation(
        &self,
        operation: &'static str,
        status: &'static str,
        elapsed: Duration,
    ) {
        if let Ok(mut operations) = self.snapshot_operations.lock() {
            let stats = operations
                .entry(operation)
                .or_insert_with(SnapshotOperationStats::default);
            stats.in_flight = stats.in_flight.saturating_sub(1);
        }
        // The snapshotter serves gRPC from a single-threaded runtime, so a
        // slow handler that is not offloaded head-of-line-blocks every
        // concurrent containerd call (pulls stall, CreateContainer hits its
        // deadline); offloaded ones (e.g. usage) only delay their caller.
        // Surface any handler that crosses the threshold so the operator
        // sees the culprit operation instead of diffuse cluster slowness.
        if elapsed >= SLOW_OPERATION_THRESHOLD {
            tracing::warn!(
                operation,
                status,
                elapsed_ms = elapsed.as_millis() as u64,
                "slow snapshotter operation"
            );
        }
        self.record_snapshot_operation(operation, status, elapsed);
    }

    fn cancel_snapshot_operation(&self, operation: &'static str) {
        if let Ok(mut operations) = self.snapshot_operations.lock()
            && let Some(stats) = operations.get_mut(operation)
        {
            stats.in_flight = stats.in_flight.saturating_sub(1);
        }
    }

    pub fn render_prometheus(&self, cache: CacheMetricSnapshot) -> String {
        let mut out = String::new();
        self.render_snapshot_operations(&mut out);
        self.render_process_metrics(&mut out);
        self.render_cache_metrics(&mut out, cache);
        self.render_peer_mirror_selfcheck(&mut out);
        self.render_sidecar_records(&mut out);
        self.render_live_accel_blobs(&mut out);
        self.render_accel_dirs_removed(&mut out);
        self.render_release_missing(&mut out);
        self.render_ambiguous_chain(&mut out);
        self.render_auto_zran(&mut out);
        self.render_disk_bytes(&mut out);
        render_task_cpu(&mut out);
        #[cfg(target_os = "linux")]
        {
            render_resident_memory(&mut out, Path::new("/proc/self/status"));
            if let Ok(dir) = crate::cgroup::own_cgroup_dir() {
                render_cgroup_memory(&mut out, &dir);
            }
        }
        render_containerd_reachable(&mut out, crate::containerd_grpc::containerd_reachable());
        render_cgroup_pressure(&mut out, Path::new("/"));
        #[cfg(target_os = "linux")]
        render_fanotify_responses(&mut out, nydus_service::fanotify::response_counts());
        out
    }

    fn render_auto_zran(&self, out: &mut String) {
        let Some(manager) = self.auto_zran.get() else {
            return;
        };
        let status = manager.status();
        out.push_str("# HELP snapshotter_auto_zran_jobs_total Auto-zran conversion jobs by event: queued, dropped (queue full), skipped (deduplicated, suppressed or deferred by the sweep gate), started, succeeded, failed (a failure strike), diff_id_mismatch (failed: a layer does not decompress to its diff ID), deferred (containerd unreachable, retried without a strike), abandoned (containerd still unreachable after the wait budget, dropped without a strike).\n");
        out.push_str("# TYPE snapshotter_auto_zran_jobs_total counter\n");
        for (event, value) in [
            ("queued", status.queued_total),
            ("dropped", status.dropped_total),
            ("skipped", status.skipped_total),
            ("started", status.started_total),
            ("succeeded", status.succeeded_total),
            ("failed", status.failed_total),
            ("diff_id_mismatch", status.diff_id_mismatch_total),
            ("deferred", status.deferred_total),
            ("abandoned", status.abandoned_total),
        ] {
            push_labeled_metric(
                out,
                "snapshotter_auto_zran_jobs_total",
                &[(event, "event")],
                value,
            );
        }
        push_help_gauge(
            out,
            "snapshotter_auto_zran_jobs",
            "Auto-zran conversion jobs by state: queued (waiting for the worker), running, waiting (for containerd to become reachable).",
        );
        for (state, value) in [
            ("queued", status.pending_jobs as u64),
            ("running", status.running_jobs),
            ("waiting", status.waiting_jobs as u64),
        ] {
            push_labeled_metric(
                out,
                "snapshotter_auto_zran_jobs",
                &[(state, "state")],
                value,
            );
        }
        render_conversion_seconds(out);
    }

    fn render_release_missing(&self, out: &mut String) {
        out.push_str("# HELP snapshotter_daemon_release_missing_total Snapshot removals whose daemon release was skipped due to a resolution error.\n");
        out.push_str("# TYPE snapshotter_daemon_release_missing_total counter\n");
        push_metric(
            out,
            "snapshotter_daemon_release_missing_total",
            self.daemon_release_missing_total.load(Ordering::Relaxed),
        );
        out.push_str("# HELP snapshotter_unapplied_chain_refused_total Prepare/View calls refused because their parent chain stacks on an unapplied nydus data layer.\n");
        out.push_str("# TYPE snapshotter_unapplied_chain_refused_total counter\n");
        push_metric(
            out,
            "snapshotter_unapplied_chain_refused_total",
            self.unapplied_chain_refused_total.load(Ordering::Relaxed),
        );
    }

    fn render_ambiguous_chain(&self, out: &mut String) {
        out.push_str("# HELP snapshotter_ambiguous_chain_total Container-rootfs prepares served the plain overlay because several images claim the parent chain.\n");
        out.push_str("# TYPE snapshotter_ambiguous_chain_total counter\n");
        push_metric(
            out,
            "snapshotter_ambiguous_chain_total",
            self.ambiguous_chain_total.load(Ordering::Relaxed),
        );
    }

    /// Render the peer-mirror self-check gauge. Emitted only once a probe has
    /// run (the `Option` holds a value) so operators can alert on
    /// `snapshotter_peer_mirror_selfcheck_ok == 0` for the "local mirror not
    /// advertising local content" failure class without a "never probed" node
    /// firing a false positive.
    fn render_peer_mirror_selfcheck(&self, out: &mut String) {
        let value = match self.peer_mirror_selfcheck_ok.lock() {
            Ok(slot) => *slot,
            Err(_) => None,
        };
        if let Some(ok) = value {
            push_help_gauge(
                out,
                "snapshotter_peer_mirror_selfcheck_ok",
                "Whether the local peer mirror served a digest known to be in this node's content store (1) or not (0).",
            );
            push_metric(out, "snapshotter_peer_mirror_selfcheck_ok", ok as u64);
        }
    }

    /// Render the sidecar record gauges, once a sweep has listed the records:
    /// a drop of the total that the sweep did not log is a mass deletion by
    /// something else, and `total - pinned` is what kubelet's image GC can
    /// still delete.
    fn render_sidecar_records(&self, out: &mut String) {
        let Some((total, pinned)) = self.sidecar_records.lock().ok().and_then(|slot| *slot) else {
            return;
        };
        push_help_gauge(
            out,
            "snapshotter_auto_accel_sidecar_records",
            "Auto-accel sidecar image records in containerd, as of the last reconciler sweep.",
        );
        push_metric(out, "snapshotter_auto_accel_sidecar_records", total as u64);
        push_help_gauge(
            out,
            "snapshotter_auto_accel_sidecar_records_pinned",
            "Auto-accel sidecar image records carrying the CRI pin label, which kubelet image GC skips.",
        );
        push_metric(
            out,
            "snapshotter_auto_accel_sidecar_records_pinned",
            pinned as u64,
        );
    }

    /// Render the live accel blob gauges, once a pass has counted: a non-zero
    /// missing count is a mount that keeps serving through its open
    /// descriptors but fails its next daemon rebuild; an unchecked mount is
    /// one whose blobs could not be counted.
    fn render_live_accel_blobs(&self, out: &mut String) {
        let Some((missing, unchecked)) = self.live_accel_blobs.lock().ok().and_then(|slot| *slot)
        else {
            return;
        };
        push_help_gauge(
            out,
            "snapshotter_auto_accel_live_blobs_missing",
            "(mount, blob) pairs of live auto-accel mounts whose blob a daemon rebuild could not open, as of the last slow reconciler pass.",
        );
        push_metric(
            out,
            "snapshotter_auto_accel_live_blobs_missing",
            missing as u64,
        );
        push_help_gauge(
            out,
            "snapshotter_auto_accel_live_mounts_unchecked",
            "Live auto-accel mounts whose bootstrap could not be read to count their blobs, as of the last slow reconciler pass.",
        );
        push_metric(
            out,
            "snapshotter_auto_accel_live_mounts_unchecked",
            unchecked as u64,
        );
    }

    fn render_accel_dirs_removed(&self, out: &mut String) {
        out.push_str("# HELP snapshotter_auto_accel_stage_dirs_removed_total auto-accel stage dirs the reconciler removed after their sidecar record went.\n");
        out.push_str("# TYPE snapshotter_auto_accel_stage_dirs_removed_total counter\n");
        push_metric(
            out,
            "snapshotter_auto_accel_stage_dirs_removed_total",
            self.accel_dirs_removed_total.load(Ordering::Relaxed),
        );
        out.push_str("# HELP snapshotter_auto_accel_stage_dir_bytes_removed_total Allocated bytes of the auto-accel stage dirs the reconciler removed.\n");
        out.push_str("# TYPE snapshotter_auto_accel_stage_dir_bytes_removed_total counter\n");
        push_metric(
            out,
            "snapshotter_auto_accel_stage_dir_bytes_removed_total",
            self.accel_dir_bytes_removed_total.load(Ordering::Relaxed),
        );
    }

    fn render_disk_bytes(&self, out: &mut String) {
        let disk = match self.disk_bytes.lock() {
            Ok(disk) => disk.clone(),
            Err(_) => return,
        };
        if disk.is_empty() {
            return;
        }
        push_help_gauge(
            out,
            "snapshotter_disk_bytes",
            "Bytes on disk by category, as of the last slow reconciler pass: cache, stages, accel_stages, conversions, sidecars (in containerd's content store) and snapshots (apparent size).",
        );
        for (category, bytes) in disk {
            push_labeled_metric(
                out,
                "snapshotter_disk_bytes",
                &[(category, "category")],
                bytes,
            );
        }
    }

    fn render_snapshot_operations(&self, out: &mut String) {
        let operations = match self.snapshot_operations.lock() {
            Ok(operations) => operations.clone(),
            Err(_) => BTreeMap::new(),
        };

        out.push_str("# HELP snapshotter_snapshot_operation_total Snapshotter gRPC operations by method and status.\n");
        out.push_str("# TYPE snapshotter_snapshot_operation_total counter\n");
        for (operation, stats) in &operations {
            for (status, value) in &stats.total_by_status {
                push_labeled_metric(
                    out,
                    "snapshotter_snapshot_operation_total",
                    &[(*operation, "snapshot_operation"), (*status, "status")],
                    *value,
                );
            }
        }

        out.push_str("# HELP snapshotter_snapshot_operation_inflight Snapshotter gRPC operations currently in flight.\n");
        out.push_str("# TYPE snapshotter_snapshot_operation_inflight gauge\n");
        for (operation, stats) in &operations {
            push_labeled_metric(
                out,
                "snapshotter_snapshot_operation_inflight",
                &[(*operation, "snapshot_operation")],
                stats.in_flight,
            );
        }

        out.push_str("# HELP snapshotter_snapshot_operation_elapsed_milliseconds The elapsed time for snapshot events.\n");
        out.push_str("# TYPE snapshotter_snapshot_operation_elapsed_milliseconds histogram\n");
        for (operation, stats) in &operations {
            for (idx, bucket) in SNAPSHOT_DURATION_BUCKETS_MS.iter().enumerate() {
                push_labeled_metric(
                    out,
                    "snapshotter_snapshot_operation_elapsed_milliseconds_bucket",
                    &[
                        (*operation, "snapshot_operation"),
                        (bucket_label(*bucket), "le"),
                    ],
                    stats.duration_buckets[idx],
                );
            }
            push_labeled_metric(
                out,
                "snapshotter_snapshot_operation_elapsed_milliseconds_bucket",
                &[(*operation, "snapshot_operation"), ("+Inf", "le")],
                stats.duration_count,
            );
            push_labeled_metric_f64(
                out,
                "snapshotter_snapshot_operation_elapsed_milliseconds_sum",
                &[(*operation, "snapshot_operation")],
                stats.duration_sum_ms,
            );
            push_labeled_metric(
                out,
                "snapshotter_snapshot_operation_elapsed_milliseconds_count",
                &[(*operation, "snapshot_operation")],
                stats.duration_count,
            );
        }
    }

    fn render_process_metrics(&self, out: &mut String) {
        let process = ProcessMetrics::collect(self.started_at.elapsed());
        push_help_gauge(
            out,
            "snapshotter_run_time_seconds",
            "Running time of snapshotter from starting.",
        );
        push_metric_f64(
            out,
            "snapshotter_run_time_seconds",
            process.run_time_seconds,
        );
        push_help_gauge(out, "snapshotter_fd_counts", "Fd counts of snapshotter.");
        push_metric(out, "snapshotter_fd_counts", process.fd_count);
        push_help_gauge(
            out,
            "snapshotter_thread_counts",
            "Thread counts of snapshotter.",
        );
        push_metric(out, "snapshotter_thread_counts", process.thread_count);
        push_help_gauge(
            out,
            "snapshotter_memory_usage_kilobytes",
            "Memory usage (RSS) of snapshotter.",
        );
        push_metric(out, "snapshotter_memory_usage_kilobytes", process.rss_kib);
        push_help_gauge(
            out,
            "snapshotter_cpu_user_time_seconds",
            "CPU time of snapshotter in user.",
        );
        push_metric_f64(
            out,
            "snapshotter_cpu_user_time_seconds",
            process.cpu_user_seconds,
        );
        push_help_gauge(
            out,
            "snapshotter_cpu_system_time_seconds",
            "CPU time of snapshotter in system.",
        );
        push_metric_f64(
            out,
            "snapshotter_cpu_system_time_seconds",
            process.cpu_system_seconds,
        );
        out.push_str("# HELP snapshotter_reactor_cpu_seconds_total CPU time of the main thread, which runs the gRPC, sysctl and reconciler tasks; part of the snapshotter's CPU time.\n");
        out.push_str("# TYPE snapshotter_reactor_cpu_seconds_total counter\n");
        push_metric_f64(
            out,
            "snapshotter_reactor_cpu_seconds_total",
            process.cpu_reactor_seconds,
        );
        push_help_gauge(
            out,
            "snapshotter_cpu_usage_percentage",
            "CPU usage percentage of snapshotter.",
        );
        push_metric_f64(out, "snapshotter_cpu_usage_percentage", 0.0);
    }

    fn render_cache_metrics(&self, out: &mut String, cache: CacheMetricSnapshot) {
        push_help_gauge(
            out,
            "snapshotter_cache_usage_kilobytes",
            "Disk usage of snapshotter local cache.",
        );
        push_metric(
            out,
            "snapshotter_cache_usage_kilobytes",
            cache.total_bytes / 1024,
        );
        // GC counters live in the sysctl controller; only render them when the
        // caller actually has them (the UDS endpoint). The TCP renderer passes
        // `None` so these families are absent there rather than frozen at 0.
        if let Some(gc) = cache.gc {
            out.push_str("# HELP snapshotter_cache_blobs_deleted_total Total number of cache blobs deleted during cleanup.\n");
            out.push_str("# TYPE snapshotter_cache_blobs_deleted_total counter\n");
            push_metric(
                out,
                "snapshotter_cache_blobs_deleted_total",
                gc.deleted_blobs,
            );
            if let Some(blobs_in_use) = gc.blobs_in_use {
                push_help_gauge(
                    out,
                    "snapshotter_cache_blobs_in_use",
                    "Number of cache blobs currently in use by running daemons.",
                );
                push_metric(out, "snapshotter_cache_blobs_in_use", blobs_in_use);
            }
            out.push_str("# HELP snapshotter_cache_blob_deletion_errors_total Total number of errors encountered while deleting cache blobs.\n");
            out.push_str("# TYPE snapshotter_cache_blob_deletion_errors_total counter\n");
            push_metric(
                out,
                "snapshotter_cache_blob_deletion_errors_total",
                gc.deletion_errors,
            );
        }
    }
}

impl SnapshotOperationTimer {
    pub fn finish(mut self, status: &'static str) {
        self.finished = true;
        self.metrics
            .finish_snapshot_operation(self.operation, status, self.started_at.elapsed());
    }
}

impl Drop for SnapshotOperationTimer {
    fn drop(&mut self) {
        if !self.finished {
            self.metrics.cancel_snapshot_operation(self.operation);
        }
    }
}

impl Default for SnapshotOperationStats {
    fn default() -> Self {
        Self {
            in_flight: 0,
            total_by_status: BTreeMap::new(),
            duration_count: 0,
            duration_sum_ms: 0.0,
            duration_buckets: [0; SNAPSHOT_DURATION_BUCKETS_MS.len()],
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct ProcessMetrics {
    run_time_seconds: f64,
    fd_count: u64,
    thread_count: u64,
    rss_kib: u64,
    cpu_user_seconds: f64,
    cpu_system_seconds: f64,
    cpu_reactor_seconds: f64,
}

impl ProcessMetrics {
    fn collect(run_time: Duration) -> Self {
        let (rss_kib, cpu_user_seconds, cpu_system_seconds, cpu_reactor_seconds) =
            platform_process_metrics();
        Self {
            run_time_seconds: run_time.as_secs_f64(),
            fd_count: count_dir_entries("/proc/self/fd"),
            thread_count: count_dir_entries("/proc/self/task"),
            rss_kib,
            cpu_user_seconds,
            cpu_system_seconds,
            cpu_reactor_seconds,
        }
    }
}

#[cfg(target_os = "linux")]
fn platform_process_metrics() -> (u64, f64, f64, f64) {
    let (user, system) = linux_cpu_seconds("/proc/self/stat");
    let main_thread = format!("/proc/self/task/{}/stat", std::process::id());
    let (reactor_user, reactor_system) = linux_cpu_seconds(&main_thread);
    (linux_rss_kib(), user, system, reactor_user + reactor_system)
}

#[cfg(not(target_os = "linux"))]
fn platform_process_metrics() -> (u64, f64, f64, f64) {
    (0, 0.0, 0.0, 0.0)
}

#[cfg(target_os = "linux")]
fn linux_rss_kib() -> u64 {
    let Ok(statm) = std::fs::read_to_string("/proc/self/statm") else {
        return 0;
    };
    let Some(resident_pages) = statm
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse::<u64>().ok())
    else {
        return 0;
    };
    resident_pages.saturating_mul(nydus_utils::host_page_size()) / 1024
}

#[cfg(target_os = "linux")]
fn linux_cpu_seconds(stat_path: &str) -> (f64, f64) {
    let Ok(stat) = std::fs::read_to_string(stat_path) else {
        return (0.0, 0.0);
    };
    let Some(close) = stat.rfind(')') else {
        return (0.0, 0.0);
    };
    let fields = stat[close + 1..].split_whitespace().collect::<Vec<_>>();
    let user_ticks = fields
        .get(11)
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(0);
    let system_ticks = fields
        .get(12)
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(0);
    // SAFETY: `sysconf` only takes an integer and has no memory-safety preconditions.
    let ticks_per_second = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if ticks_per_second <= 0 {
        return (0.0, 0.0);
    }
    (
        user_ticks as f64 / ticks_per_second as f64,
        system_ticks as f64 / ticks_per_second as f64,
    )
}

fn count_dir_entries(path: &str) -> u64 {
    std::fs::read_dir(path)
        .map(|entries| entries.flatten().count() as u64)
        .unwrap_or(0)
}

fn bucket_label(bucket: f64) -> &'static str {
    match bucket {
        0.5 => "0.5",
        1.0 => "1",
        5.0 => "5",
        10.0 => "10",
        50.0 => "50",
        100.0 => "100",
        150.0 => "150",
        200.0 => "200",
        250.0 => "250",
        300.0 => "300",
        350.0 => "350",
        400.0 => "400",
        600.0 => "600",
        1000.0 => "1000",
        _ => "+Inf",
    }
}

/// `snapshotter_containerd_reachable`: whether the latest call to containerd reached it. Absent
/// before the first call, so a node that has not needed containerd yet does not read as down.
/// Cgroups whose pressure stall information `render_cgroup_pressure` exports, besides the
/// whole node: k3s/etcd (`kube.slice`) and the system services, the snapshotter included.
const PRESSURE_CGROUPS: [&str; 2] = ["kube.slice", "system.slice"];

/// Exports the PSI stall totals of the node and of [`PRESSURE_CGROUPS`] as counters, read at
/// scrape time. Collects the data for deciding whether auto-zran conversions should wait while
/// k3s is under pressure, and at which threshold; see `pressure_metrics_decision_is_due`.
/// Files that do not exist (no PSI, cgroup v1, another init system) are skipped.
fn render_cgroup_pressure(out: &mut String, root: &Path) {
    let name = "snapshotter_cgroup_pressure_seconds_total";
    let mut header = false;
    let sources = std::iter::once(("node", root.join("proc/pressure"))).chain(
        PRESSURE_CGROUPS
            .iter()
            .map(|cgroup| (*cgroup, root.join("sys/fs/cgroup").join(cgroup))),
    );
    for (cgroup, dir) in sources {
        for resource in ["cpu", "memory", "io"] {
            let file = if cgroup == "node" {
                dir.join(resource)
            } else {
                dir.join(format!("{resource}.pressure"))
            };
            let Ok(text) = std::fs::read_to_string(&file) else {
                continue;
            };
            for line in text.lines() {
                let mut fields = line.split_whitespace();
                let Some(kind) = fields.next() else { continue };
                let Some(micros) = fields
                    .find_map(|f| f.strip_prefix("total="))
                    .and_then(|t| t.parse::<u64>().ok())
                else {
                    continue;
                };
                if !header {
                    let _ = writeln!(
                        out,
                        "# HELP {name} Pressure stall time (PSI total) by cgroup, resource and kind (some/full); cgroup=\"node\" is the whole node."
                    );
                    let _ = writeln!(out, "# TYPE {name} counter");
                    header = true;
                }
                let _ = writeln!(
                    out,
                    "{name}{{cgroup=\"{cgroup}\",resource=\"{resource}\",kind=\"{kind}\"}} {}",
                    micros as f64 / 1e6
                );
            }
        }
    }
}

fn render_task_cpu(out: &mut String) {
    let name = "snapshotter_task_cpu_seconds_total";
    let _ = writeln!(
        out,
        "# HELP {name} CPU time of background work: the nydus-image subprocesses create, merge and node_view, counted when they exit, and the reconcile passes.\n# TYPE {name} counter"
    );
    for (task, label) in CPU_TASKS {
        push_labeled_metric_f64(out, name, &[(label, "task")], task.seconds());
    }
}

/// The number after `key` in a kernel file of `key value` lines.
#[cfg(any(target_os = "linux", test))]
fn keyed_value(text: &str, key: &str) -> Option<u64> {
    text.lines().find_map(|line| {
        let mut fields = line.split_whitespace();
        (fields.next() == Some(key)).then(|| fields.next()?.parse().ok())?
    })
}

/// The process's resident memory by kind, from `/proc/self/status`.
#[cfg(any(target_os = "linux", test))]
fn render_resident_memory(out: &mut String, status: &Path) {
    let Ok(text) = std::fs::read_to_string(status) else {
        return;
    };
    let name = "snapshotter_resident_memory_bytes";
    push_help_gauge(
        out,
        name,
        "Resident memory of the snapshotter process: anon (heap and stacks) or file (mapped files, such as blob metadata and chunk maps).",
    );
    for (key, kind) in [("RssAnon:", "anon"), ("RssFile:", "file")] {
        if let Some(kib) = keyed_value(&text, key) {
            push_labeled_metric(out, name, &[(kind, "type")], kib * 1024);
        }
    }
}

/// Memory charged to the snapshotter's own cgroup `dir`, which `memory.high` limits as a whole,
/// and how often that limit was hit. Files that do not exist (cgroup v1, the root cgroup) are
/// skipped.
#[cfg(any(target_os = "linux", test))]
fn render_cgroup_memory(out: &mut String, dir: &Path) {
    if let Ok(stat) = std::fs::read_to_string(dir.join("memory.stat")) {
        let name = "snapshotter_cgroup_memory_bytes";
        push_help_gauge(
            out,
            name,
            "Memory charged to the snapshotter's cgroup, subprocesses included: anon, file (page cache) or kernel.",
        );
        for kind in ["anon", "file", "kernel"] {
            if let Some(bytes) = keyed_value(&stat, kind) {
                push_labeled_metric(out, name, &[(kind, "type")], bytes);
            }
        }
    }
    if let Ok(events) = std::fs::read_to_string(dir.join("memory.events")) {
        let name = "snapshotter_cgroup_memory_events_total";
        let _ = writeln!(
            out,
            "# HELP {name} Times the snapshotter's cgroup was throttled over memory.high (high), was about to exceed memory.max (max), or had a process OOM-killed (oom_kill).\n# TYPE {name} counter"
        );
        for event in ["high", "max", "oom_kill"] {
            if let Some(count) = keyed_value(&events, event) {
                push_labeled_metric(out, name, &[(event, "event")], count);
            }
        }
    }
}

/// Conversion wall times: per `nydus-image` step, and per completed job.
fn render_conversion_seconds(out: &mut String) {
    let name = "snapshotter_auto_zran_step_seconds";
    let _ = writeln!(
        out,
        "# HELP {name} Wall time of each nydus-image conversion subprocess: create (one layer) or merge.\n# TYPE {name} histogram"
    );
    for (step, histogram) in crate::local_accel::step_seconds() {
        histogram.render(out, name, &[("step", step)]);
    }
    let name = "snapshotter_auto_zran_conversion_seconds";
    let _ = writeln!(
        out,
        "# HELP {name} Wall time of conversion jobs that converted the image (not those that found a sidecar), from their start (after any wait for a peer's sidecar) to the upload, by stage.\n# TYPE {name} histogram"
    );
    for (stage, histogram) in crate::auto_zran::conversion_seconds() {
        histogram.render(out, name, &[("stage", stage)]);
    }
}

fn render_containerd_reachable(out: &mut String, reachable: Option<bool>) {
    if let Some(reachable) = reachable {
        push_help_gauge(
            out,
            "snapshotter_containerd_reachable",
            "Whether the latest call to containerd reached it (1) or could not connect (0).",
        );
        push_metric(out, "snapshotter_containerd_reachable", reachable as u64);
    }
}

/// Render the fanotify permission responses of every daemon this process ran, summed per slug (the
/// directory above its mountpoint). Series that are still zero are left out.
#[cfg(target_os = "linux")]
fn render_fanotify_responses(out: &mut String, rows: Vec<nydus_service::fanotify::ResponseCount>) {
    const NAME: &str = "nydus_snapshotter_fanotify_responses_total";
    let mut by_slug: BTreeMap<(String, &str, &str), u64> = BTreeMap::new();
    for (mountpoint, verdict, errno, count) in rows {
        let slug = mountpoint
            .parent()
            .and_then(Path::file_name)
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        *by_slug.entry((slug, verdict, errno)).or_default() += count;
    }
    let _ = writeln!(
        out,
        "# HELP {NAME} Fanotify pre-content events answered, by daemon slug, verdict (allow; deny; deny_failed, by a failed handler or takeover) and errno of a denial."
    );
    let _ = writeln!(out, "# TYPE {NAME} counter");
    for ((slug, verdict, errno), count) in by_slug {
        if count > 0 {
            push_labeled_metric(
                out,
                NAME,
                &[(&slug, "slug"), (verdict, "verdict"), (errno, "errno")],
                count,
            );
        }
    }
}

fn push_help_gauge(out: &mut String, name: &str, help: &str) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} gauge");
}

fn push_metric(out: &mut String, name: &str, value: u64) {
    let _ = writeln!(out, "{name} {value}");
}

fn push_metric_f64(out: &mut String, name: &str, value: f64) {
    let _ = writeln!(out, "{name} {:.6}", value);
}

fn push_labeled_metric(out: &mut String, name: &str, labels: &[(&str, &str)], value: u64) {
    push_labeled_metric_value(out, name, labels, &value.to_string());
}

fn push_labeled_metric_f64(out: &mut String, name: &str, labels: &[(&str, &str)], value: f64) {
    push_labeled_metric_value(out, name, labels, &format!("{value:.6}"));
}

fn push_labeled_metric_value(out: &mut String, name: &str, labels: &[(&str, &str)], value: &str) {
    out.push_str(name);
    out.push('{');
    for (idx, (label_value, label_name)) in labels.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(label_name);
        out.push_str("=\"");
        out.push_str(&escape_label_value(label_value));
        out.push('"');
    }
    out.push_str("} ");
    out.push_str(value);
    out.push('\n');
}

fn escape_label_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            _ => out.push(ch),
        }
    }
    out
}

/// Shared state for the optional TCP metrics endpoint: the live metrics
/// registry plus the cache manager used to report on-disk cache usage.
#[derive(Clone)]
struct MetricsState {
    metrics: Arc<SnapshotterMetrics>,
    cache: crate::cache::CacheManager,
}

/// Serve a minimal Prometheus `GET /metrics` HTTP endpoint on a TCP socket.
///
/// Opt-in via `[snapshotter.metrics] listen = "host:port"`. Reuses
/// [`SnapshotterMetrics::render_prometheus`] — the same renderer the sysctl UDS
/// `GET /metrics` handler uses — so no metric text is duplicated here. Runs on
/// the compio runtime and is served over cyper-axum (hyper-on-compio), the same
/// stack as the gRPC and sysctl servers, so no tokio runtime is involved.
///
/// `GET /metrics` returns the Prometheus text; every other path returns 404.
pub async fn serve_metrics_tcp(
    listen: String,
    metrics: Arc<SnapshotterMetrics>,
    cache: crate::cache::CacheManager,
) -> anyhow::Result<()> {
    use anyhow::Context as _;
    let listener = compio::net::TcpListener::bind(&listen)
        .await
        .with_context(|| format!("bind metrics TCP listener on {listen}"))?;
    let local_addr = listener
        .local_addr()
        .map(|addr| addr.to_string())
        .unwrap_or_else(|_| listen.clone());
    tracing::info!(address = %local_addr, "starting Prometheus metrics TCP endpoint");
    let state = MetricsState { metrics, cache };
    let app = axum::Router::new()
        .route("/metrics", axum::routing::get(handle_metrics))
        .with_state(state);
    cyper_axum::serve(listener, app.into_make_service()).await?;
    Ok(())
}

async fn handle_metrics(
    axum::extract::State(state): axum::extract::State<MetricsState>,
) -> axum::response::Response {
    use axum::response::IntoResponse as _;
    let total_bytes = scan_cache_bytes(state.cache.clone()).await;
    let body = render_metrics_body(&state.metrics, total_bytes);
    (
        axum::http::StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4",
        )],
        body,
    )
        .into_response()
}

/// Total on-disk cache bytes, computed off the compio reactor.
///
/// `CacheManager::scan` recurses `std::fs::read_dir` synchronously; running it
/// inline in the async handler would block the compio reactor thread that also
/// serves the Snapshotter gRPC for the full cache-tree walk. Since the TCP
/// metrics endpoint is network-exposed and unauthenticated, a frequent scraper
/// (or an attacker) could otherwise repeatedly stall gRPC. Offload the walk to a
/// blocking thread via `blocking::unblock` — the same pattern peer_mirror /
/// referrer use for blocking work — so the reactor stays responsive.
async fn scan_cache_bytes(cache: crate::cache::CacheManager) -> u64 {
    blocking::unblock(move || {
        cache
            .scan_recent(crate::cache::METRICS_SCAN_MAX_AGE)
            .map(|usage| usage.total_bytes)
            .unwrap_or(0)
    })
    .await
}

/// Render the Prometheus body for the TCP endpoint. `total_bytes` is the live
/// cache usage (matching the sysctl endpoint's
/// `snapshotter_cache_usage_kilobytes`); all metric-text generation is delegated
/// to [`SnapshotterMetrics::render_prometheus`]. The GC counters
/// (`deleted_blobs`/`deletion_errors`/`blobs_in_use`) are tracked by the sysctl
/// controller and unreachable here, so they render at their defaults — the TCP
/// endpoint omits the sysctl-only GC counters; scrape the UDS `/metrics` for those.
fn render_metrics_body(metrics: &SnapshotterMetrics, total_bytes: u64) -> String {
    metrics.render_prometheus(CacheMetricSnapshot {
        total_bytes,
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {

    #[test]
    fn cgroup_pressure_is_exported_per_cgroup_resource_and_kind() {
        let root = tempfile::tempdir().unwrap();
        let node = root.path().join("proc/pressure");
        let kube = root.path().join("sys/fs/cgroup/kube.slice");
        std::fs::create_dir_all(&node).unwrap();
        std::fs::create_dir_all(&kube).unwrap();
        std::fs::write(
            node.join("cpu"),
            "some avg10=52.75 avg60=49.87 avg300=48.59 total=163482088501\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
        )
        .unwrap();
        std::fs::write(
            kube.join("memory.pressure"),
            "some avg10=0.00 avg60=0.00 avg300=0.00 total=2500000\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=1000000\n",
        )
        .unwrap();
        let mut out = String::new();
        render_cgroup_pressure(&mut out, root.path());
        assert_eq!(
            out.matches("# TYPE snapshotter_cgroup_pressure_seconds_total counter")
                .count(),
            1
        );
        assert!(out.contains(r#"snapshotter_cgroup_pressure_seconds_total{cgroup="node",resource="cpu",kind="some"} 163482.088501"#));
        assert!(out.contains(r#"snapshotter_cgroup_pressure_seconds_total{cgroup="kube.slice",resource="memory",kind="full"} 1"#));
        assert!(!out.contains("system.slice"));

        let mut empty = String::new();
        render_cgroup_pressure(&mut empty, &root.path().join("missing"));
        assert!(empty.is_empty());
    }

    #[test]
    fn resource_metrics_are_rendered_by_component() {
        let dir = tempfile::tempdir().unwrap();
        let status = dir.path().join("status");
        std::fs::write(
            &status,
            "VmRSS:\t   60 kB\nRssAnon:\t      48 kB\nRssFile:\t      12 kB\n",
        )
        .unwrap();
        // `file_mapped` must not be taken for `file`, nor `oom` for `oom_kill`.
        std::fs::write(
            dir.path().join("memory.stat"),
            "anon 100\nfile_mapped 7\nfile 200\nkernel 300\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("memory.events"),
            "low 9\nhigh 5\nmax 1\noom 8\noom_kill 2\n",
        )
        .unwrap();
        let mut out = String::new();
        render_resident_memory(&mut out, &status);
        render_cgroup_memory(&mut out, dir.path());
        let samples: Vec<_> = out.lines().filter(|l| !l.starts_with('#')).collect();
        assert_eq!(
            samples,
            [
                "snapshotter_resident_memory_bytes{type=\"anon\"} 49152",
                "snapshotter_resident_memory_bytes{type=\"file\"} 12288",
                "snapshotter_cgroup_memory_bytes{type=\"anon\"} 100",
                "snapshotter_cgroup_memory_bytes{type=\"file\"} 200",
                "snapshotter_cgroup_memory_bytes{type=\"kernel\"} 300",
                "snapshotter_cgroup_memory_events_total{event=\"high\"} 5",
                "snapshotter_cgroup_memory_events_total{event=\"max\"} 1",
                "snapshotter_cgroup_memory_events_total{event=\"oom_kill\"} 2",
            ]
        );
        let mut out = String::new();
        render_cgroup_memory(&mut out, &dir.path().join("missing"));
        assert!(out.is_empty());

        let metrics = SnapshotterMetrics::new();
        let body = metrics.render_prometheus(CacheMetricSnapshot::default());
        assert!(!body.contains("snapshotter_disk_bytes"));
        for (_, task) in CPU_TASKS {
            assert!(body.contains(&format!(
                "snapshotter_task_cpu_seconds_total{{task=\"{task}\"}} "
            )));
        }
        metrics.set_disk_bytes("stages", 4096);
        let body = metrics.render_prometheus(CacheMetricSnapshot::default());
        assert!(body.contains("snapshotter_disk_bytes{category=\"stages\"} 4096\n"));
    }

    /// Tripwire: `snapshotter_cgroup_pressure_seconds_total` collects data for one decision and
    /// must not outlive it unnoticed.
    #[test]
    fn pressure_metrics_decision_is_due() {
        let due = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_799_971_200); // 2027-01-15
        assert!(
            std::time::SystemTime::now() < due,
            "Decide on snapshotter_cgroup_pressure_seconds_total: plot rate(...{{cgroup=\"kube.slice\"}}[1m]) \
             per resource against etcd compaction duration, etcd_server_slow_apply_total, \
             etcd_server_slow_read_indexes_total and leader changes. Either set the thresholds of the \
             auto-zran pressure deferral from the level where etcd starts to suffer and keep the metric, \
             or drop the deferral and delete render_cgroup_pressure. Then delete this test."
        );
    }
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn fanotify_responses_are_summed_per_slug_without_zero_series() {
        let mnt = |slug: &str| std::path::PathBuf::from(format!("/r/daemons/{slug}/mnt"));
        let mut out = String::new();
        render_fanotify_responses(
            &mut out,
            vec![
                (mnt("a"), "allow", "", 5),
                (mnt("a"), "deny", "EIO", 2),
                (mnt("a"), "deny", "ENOSPC", 0),
                // Two mountpoints under one slug are summed.
                (mnt("a"), "deny", "EIO", 1),
                (mnt("b"), "deny_failed", "EIO", 7),
            ],
        );
        assert!(out.contains("# TYPE nydus_snapshotter_fanotify_responses_total counter"));
        assert!(out.contains(
            r#"nydus_snapshotter_fanotify_responses_total{slug="a",verdict="allow",errno=""} 5"#
        ));
        assert!(out.contains(
            r#"nydus_snapshotter_fanotify_responses_total{slug="a",verdict="deny",errno="EIO"} 3"#
        ));
        assert!(out.contains(
            r#"nydus_snapshotter_fanotify_responses_total{slug="b",verdict="deny_failed",errno="EIO"} 7"#
        ));
        assert!(!out.contains("ENOSPC"));
    }

    #[test]
    fn conversion_step_and_job_seconds_are_exported() {
        let mut out = String::new();
        render_conversion_seconds(&mut out);
        for (name, label) in [
            ("snapshotter_auto_zran_step_seconds", "step=\"create\""),
            ("snapshotter_auto_zran_step_seconds", "step=\"merge\""),
            ("snapshotter_auto_zran_conversion_seconds", "stage=\"base\""),
            (
                "snapshotter_auto_zran_conversion_seconds",
                "stage=\"optimize\"",
            ),
        ] {
            assert!(
                out.contains(&format!("# TYPE {name} histogram\n")),
                "{name}"
            );
            assert!(
                out.contains(&format!("{name}_bucket{{{label},le=\"1\"}} ")),
                "{name} {label}"
            );
            assert!(
                out.contains(&format!("{name}_bucket{{{label},le=\"1800\"}} ")),
                "{name} {label}"
            );
            assert!(
                out.contains(&format!("{name}_count{{{label}}} ")),
                "{name} {label}"
            );
        }
    }

    #[test]
    fn tcp_metrics_body_reuses_render_prometheus() {
        let metrics = Arc::new(SnapshotterMetrics::new());
        metrics.start_snapshot_operation("prepare").finish("ok");
        let body = render_metrics_body(&metrics, 0);
        // Identical Go-parity output to the UDS endpoint's renderer.
        assert!(body.contains(
            "snapshotter_snapshot_operation_total{snapshot_operation=\"prepare\",status=\"ok\"} 1"
        ));
        assert!(body.contains("snapshotter_run_time_seconds"));
        assert!(body.contains("snapshotter_cache_usage_kilobytes 0"));
    }

    #[compio::test]
    async fn scan_cache_bytes_offloads_and_sums_usage() {
        // The cache walk must run off the reactor (via blocking::unblock) yet
        // still return the real on-disk byte total that feeds
        // snapshotter_cache_usage_kilobytes.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("blob.data"), b"0123456789").unwrap();
        let cache = crate::cache::CacheManager::new(dir.path());
        let total_bytes = scan_cache_bytes(cache).await;
        // Bytes allocated on disk, not the file length.
        let allocated = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(dir.path().join("blob.data"))
                .unwrap()
                .blocks()
                * 512
        };
        assert_eq!(total_bytes, allocated);

        let metrics = SnapshotterMetrics::new();
        let body = render_metrics_body(&metrics, total_bytes);
        // The offloaded total flows into the reused renderer.
        assert!(body.contains(&format!(
            "snapshotter_cache_usage_kilobytes {}",
            total_bytes / 1024
        )));
    }

    #[compio::test]
    async fn scan_cache_bytes_missing_root_is_zero() {
        // A missing cache root scans as empty (cheap first-boot path).
        let cache =
            crate::cache::CacheManager::new(std::path::PathBuf::from("/nonexistent-nydus-metrics"));
        assert_eq!(scan_cache_bytes(cache).await, 0);
    }

    #[test]
    fn renders_go_parity_snapshot_operation_metrics() {
        let metrics = Arc::new(SnapshotterMetrics::new());
        let timer = metrics.start_snapshot_operation("prepare");
        timer.finish("ok");

        let body = metrics.render_prometheus(CacheMetricSnapshot::default());
        assert!(body.contains("snapshotter_snapshot_operation_elapsed_milliseconds_bucket{snapshot_operation=\"prepare\",le=\"+Inf\"} 1"));
        assert!(body.contains(
            "snapshotter_snapshot_operation_total{snapshot_operation=\"prepare\",status=\"ok\"} 1"
        ));
        assert!(
            body.contains(
                "snapshotter_snapshot_operation_inflight{snapshot_operation=\"prepare\"} 0"
            )
        );
    }

    #[test]
    fn sidecar_record_gauges_absent_until_a_sweep_then_report_counts() {
        let metrics = SnapshotterMetrics::new();
        let body = metrics.render_prometheus(CacheMetricSnapshot::default());
        assert!(!body.contains("snapshotter_auto_accel_sidecar_records"));

        metrics.set_sidecar_records(5, 3);
        let body = metrics.render_prometheus(CacheMetricSnapshot::default());
        assert!(body.contains("snapshotter_auto_accel_sidecar_records 5\n"));
        assert!(body.contains("snapshotter_auto_accel_sidecar_records_pinned 3\n"));
        assert!(!body.contains("snapshotter_auto_accel_live_blobs_missing"));

        metrics.set_live_accel_blobs(2, 1);
        let body = metrics.render_prometheus(CacheMetricSnapshot::default());
        assert!(body.contains("snapshotter_auto_accel_live_blobs_missing 2\n"));
        assert!(body.contains("snapshotter_auto_accel_live_mounts_unchecked 1\n"));
    }

    #[test]
    fn peer_mirror_selfcheck_gauge_absent_until_probed_then_reflects_result() {
        // Before any probe: the gauge is absent so a "never probed" node does
        // not read as a failure.
        let metrics = SnapshotterMetrics::new();
        let body = metrics.render_prometheus(CacheMetricSnapshot::default());
        assert!(
            !body.contains("snapshotter_peer_mirror_selfcheck_ok"),
            "gauge must be absent before the first probe"
        );

        // A failing probe renders 0 (the alertable "not advertising" state).
        metrics.set_peer_mirror_selfcheck(false);
        let body = metrics.render_prometheus(CacheMetricSnapshot::default());
        assert!(body.contains("snapshotter_peer_mirror_selfcheck_ok 0"));

        // A subsequent healthy probe flips it to 1.
        metrics.set_peer_mirror_selfcheck(true);
        let body = metrics.render_prometheus(CacheMetricSnapshot::default());
        assert!(body.contains("snapshotter_peer_mirror_selfcheck_ok 1"));
    }

    #[test]
    fn containerd_reachable_gauge_absent_until_called_then_reflects_result() {
        let mut out = String::new();
        render_containerd_reachable(&mut out, None);
        assert!(out.is_empty());
        render_containerd_reachable(&mut out, Some(false));
        assert!(out.contains("# TYPE snapshotter_containerd_reachable gauge"));
        assert!(out.ends_with("snapshotter_containerd_reachable 0\n"));
        let mut out = String::new();
        render_containerd_reachable(&mut out, Some(true));
        assert!(out.ends_with("snapshotter_containerd_reachable 1\n"));
    }

    #[test]
    fn auto_zran_status_is_rendered_once_the_manager_is_set() {
        let metrics = SnapshotterMetrics::new();
        let body = metrics.render_prometheus(CacheMetricSnapshot::default());
        assert!(!body.contains("snapshotter_auto_zran"));

        let (manager, _queue) = crate::auto_zran::AutoZranManager::without_worker(4);
        manager.try_enqueue_base("registry.local/app:1");
        metrics.set_auto_zran(manager);
        let body = metrics.render_prometheus(CacheMetricSnapshot::default());
        assert!(body.contains("snapshotter_auto_zran_jobs_total{event=\"queued\"} 1"));
        assert!(body.contains("snapshotter_auto_zran_jobs_total{event=\"deferred\"} 0"));
        assert!(body.contains("snapshotter_auto_zran_jobs{state=\"queued\"} 1"));
        assert!(body.contains("snapshotter_auto_zran_jobs{state=\"waiting\"} 0"));
    }

    #[test]
    fn renders_go_parity_process_and_cache_metrics() {
        let metrics = SnapshotterMetrics::new();
        let body = metrics.render_prometheus(CacheMetricSnapshot {
            total_bytes: 4096,
            gc: Some(CacheGcCounters {
                deleted_blobs: 2,
                deletion_errors: 1,
                blobs_in_use: Some(3),
            }),
        });
        assert!(body.contains("snapshotter_run_time_seconds"));
        assert!(body.contains("snapshotter_cache_usage_kilobytes 4"));
        assert!(body.contains("snapshotter_cache_blobs_deleted_total 2"));
        assert!(body.contains("snapshotter_cache_blob_deletion_errors_total 1"));
        assert!(body.contains("snapshotter_cache_blobs_in_use 3"));
    }

    #[test]
    fn tcp_renderer_omits_sysctl_only_gc_counters() {
        // With `gc: None` (the TCP endpoint's snapshot) the GC-counter families
        // must be ABSENT, not emitted frozen at 0 — a permanently-zero counter
        // on a second scrape target misleads alerting.
        let metrics = SnapshotterMetrics::new();
        let body = render_metrics_body(&metrics, 4096);
        assert!(body.contains("snapshotter_cache_usage_kilobytes 4"));
        assert!(!body.contains("snapshotter_cache_blobs_deleted_total"));
        assert!(!body.contains("snapshotter_cache_blob_deletion_errors_total"));
        assert!(!body.contains("snapshotter_cache_blobs_in_use"));
    }
}
