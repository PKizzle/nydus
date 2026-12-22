// Copyright (C) 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: (Apache-2.0 AND BSD-3-Clause)

//! Node-local acceleration: convert a standard OCI image's layers into a RAFS v6 artifact that
//! references them in place, **locally**, with no registry push and no image-tag change, then
//! serve it on demand through the fanotify pre-content path. gzip layers are referenced through
//! zran, zstd layers through contexts starting at zstd frame boundaries, and uncompressed tar
//! layers directly; `nydus-image create --type targz-ref` picks the method from the layer bytes.
//!
//! The data model (verified end-to-end): in OCI a layer's digest *is* the sha256 of its
//! compressed bytes, and that is exactly the id nydus uses for the referenced data blob and
//! the key containerd's content store files it under. So a `localfs` backend pointed at the content
//! store serves the layers byte-for-byte with zero re-download; the only new artifacts are the
//! merged bootstrap and the tiny per-layer zran index blobs, generated here.
//!
//! Pipeline (each step is a verified `nydus-image` invocation — see
//! `misc/fanotify/zran-multilayer-test.sh`):
//!   1. for each layer:       `nydus-image create --type targz-ref --fs-version 6 -B <b_i> -D <d_i> <layer>`
//!   2. merge:                `nydus-image merge -B <bootstrap> --original-blob-ids <d0,d1,..> <b0> <b1> ..`
//!   3. stage a `localfs` backend dir holding the layers (symlinked from the content store,
//!      keyed by digest) plus the per-layer index blobs.
//!
//! The resulting `(bootstrap, backend_dir, work_dir)` feeds a fanotify `BlobCacheEntry`; the
//! `FanotifyHandler` self-stages the EROFS device files and serves reads on demand.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::auto_zran::AUTO_ACCEL_MANIFEST_VERSION;

/// A layer of the source image (tar, gzip or zstd) as it exists in containerd's content store.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceLayer {
    /// OCI digest of the layer (`sha256:...` or bare hex). This is also the nydus data blob id
    /// and the content-store key.
    pub digest: String,
    /// The diff ID the image config lists for the layer: the conversion fails unless the
    /// layer decompresses to exactly the tar it names ([`DiffIdMismatch`]).
    pub diff_id: String,
    /// Path to the layer blob in the content store.
    pub path: PathBuf,
}

impl SourceLayer {
    /// Bare lowercase hex of the digest (strips an optional `sha256:` / `algo:` prefix), which is
    /// how nydus names the data blob and how the localfs backend files it.
    pub fn blob_id(&self) -> &str {
        match self.digest.split_once(':') {
            Some((_algo, hex)) => hex,
            None => &self.digest,
        }
    }
}

/// Low-priority scheduling class for background conversion work, resolved per OS so the same
/// request maps to the right primitive (`ionice` + `nice` on Linux, `taskpolicy` on macOS).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SchedClass {
    /// Run at normal priority.
    Normal,
    /// Idle CPU (`nice`) and, where available, idle I/O priority.
    Idle,
}

impl SchedClass {
    /// Build the command prefix (program + leading args) that wraps the real command to lower its
    /// priority on the current OS. Returns `None` when no wrapper is needed/available, in which
    /// case the caller runs the program directly.
    ///
    /// * Linux: `ionice -c 3 nice -n <nice>` (idle I/O + low CPU).
    /// * macOS: `taskpolicy -c utility` (no `ionice`; `taskpolicy` is the closest analogue).
    /// * other: no wrapper.
    pub fn command_prefix(self, nice: i32, os: &str) -> Option<Vec<OsString>> {
        if self == SchedClass::Normal {
            return None;
        }
        let nice = nice.clamp(0, 19).to_string();
        match os {
            "linux" => Some(vec![
                "ionice".into(),
                "-c".into(),
                "3".into(),
                "nice".into(),
                "-n".into(),
                nice.into(),
            ]),
            "macos" => Some(vec!["taskpolicy".into(), "-c".into(), "utility".into()]),
            _ => None,
        }
    }
}

/// Configuration for a node-local conversion.
#[derive(Clone, Debug)]
pub struct LocalAccelConfig {
    /// Path to the `nydus-image` binary.
    pub nydus_image: PathBuf,
    /// Per-image working directory (bootstrap + index blobs + backend symlinks are staged here).
    pub work_dir: PathBuf,
    /// Scheduling class for the (CPU-heavy) conversion subprocesses.
    pub sched: SchedClass,
    /// `nice` level when `sched` is `Idle`.
    pub nice: i32,
    /// Run each `nydus-image` subprocess with no capability but `CAP_DAC_READ_SEARCH`, with
    /// `no_new_privs` and under Landlock (Linux only; see [`sandbox`]).
    pub sandbox: bool,
}

/// Result of a node-local conversion, ready to feed a fanotify `BlobCacheEntry`
/// and uploaded as a content-store sidecar by the auto-zran worker.
///
/// Serializable so the two-stage auto-accel pipeline can persist a base
/// artifact to `work_dir/artifact.json` and reload it on stage 2 without
/// re-running create/merge.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NodeLocalArtifact {
    /// Merged RAFS v6 bootstrap (the fanotify staging dir's `bootstrap`).
    pub bootstrap: PathBuf,
    /// `localfs` backend directory holding the gzip layers (symlinked, by
    /// blob_id) and the per-layer zran index blobs (real files, by blob_id).
    pub backend_dir: PathBuf,
    /// Blob-cache working directory (also the fanotify staging dir); equals
    /// the parent of `bootstrap`.
    pub work_dir: PathBuf,
    /// Original gzip-layer blob ids, lower→upper, in device-table order.
    pub layer_blob_ids: Vec<String>,
    /// The diff ID each layer was checked against, same order. A persisted artifact is reused
    /// only for the same layers with the same diff IDs.
    #[serde(default)]
    pub layer_diff_ids: Vec<String>,
    /// Per-layer zran index blob ids (one entry per gzip layer, same order as
    /// `layer_blob_ids`). Each blob lives at `backend_dir.join(id)`. `None`
    /// marks a layer with no data chunks (directory/whiteout/metadata-only
    /// tars): `nydus-image create` emits no zran blob for those, the merged
    /// blob table never references them, and only their namespace entries
    /// survive into the merged bootstrap.
    pub zran_index_blob_ids: Vec<Option<String>>,
    /// Packed prefetch blob id, at `backend_dir.join(id)`. Always `None` from
    /// [`convert`] (see there); kept so the sidecar manifest format is unchanged.
    pub prefetch_blob_id: Option<String>,
    /// [`AUTO_ACCEL_MANIFEST_VERSION`] of the build that produced the merged bootstrap. A
    /// persisted artifact without it (`0`) or with another value is not reused.
    #[serde(default)]
    pub format_version: u32,
}

/// A source layer does not decompress to the tar its diff ID names: its blob is not the layer
/// containerd applied for the chain, so no artifact may be built from it.
#[derive(Debug, thiserror::Error)]
#[error("layer {digest} does not decompress to its diff ID {diff_id}")]
pub struct DiffIdMismatch {
    pub digest: String,
    pub diff_id: String,
}

/// `nydus-image create` exit status for a source that does not match `--diff-id`.
const DIFF_ID_MISMATCH_STATUS: i32 = 3;

/// Bucket bounds of the conversion histograms in microseconds: 1 s to 30 min.
pub(crate) const CONVERSION_SECONDS_BOUNDS_US: [u64; 10] = [
    1_000_000,
    5_000_000,
    10_000_000,
    30_000_000,
    60_000_000,
    120_000_000,
    300_000_000,
    600_000_000,
    1_200_000_000,
    1_800_000_000,
];
pub(crate) type ConversionHistogram =
    nydus_utils::metrics::DurationHistogram<{ CONVERSION_SECONDS_BOUNDS_US.len() }>;
static STEP_SECONDS: [ConversionHistogram; 2] =
    [const { ConversionHistogram::new(CONVERSION_SECONDS_BOUNDS_US) }; 2];

/// Wall time of each `nydus-image` conversion subprocess by `step`: `create` (one layer's
/// `targz-ref` conversion) and `merge`, whether it succeeded or not.
pub fn step_seconds() -> [(&'static str, &'static ConversionHistogram); 2] {
    [("create", &STEP_SECONDS[0]), ("merge", &STEP_SECONDS[1])]
}

/// `nydus-image` exited unsuccessfully.
#[derive(Debug, thiserror::Error)]
#[error("nydus-image {what} failed ({status}): {stderr}")]
struct RunFailed {
    what: String,
    status: std::process::ExitStatus,
    stderr: String,
}

/// Build the args for a per-layer `nydus-image create --type targz-ref` conversion, which
/// fails unless `layer` decompresses to the tar `diff_id` names.
///
/// `bootstrap_out` receives the per-layer bootstrap; `blob_out_dir` receives the zran index blob.
pub fn targz_ref_args(
    layer: &Path,
    diff_id: &str,
    bootstrap_out: &Path,
    blob_out_dir: &Path,
) -> Vec<OsString> {
    vec![
        "create".into(),
        "--type".into(),
        "targz-ref".into(),
        // One argument, so a diff ID from an image config can never read as an option.
        format!("--diff-id={diff_id}").into(),
        "--fs-version".into(),
        "6".into(),
        "-B".into(),
        bootstrap_out.into(),
        "-D".into(),
        blob_out_dir.into(),
        layer.into(),
    ]
}

/// Build the args for `nydus-image merge` of the per-layer bootstraps (lower→upper) into one
/// overlaid bootstrap. `original_blob_ids` are the gzip-layer digests in the same order.
///
/// The merge writes no page cache sharing fingerprints: a node mounts every image, its own
/// artifacts included, through a [`node_view`] that computes them.
pub fn merge_args(
    bootstrap_out: &Path,
    original_blob_ids: &[String],
    layer_bootstraps: &[PathBuf],
) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec![
        "merge".into(),
        "-B".into(),
        bootstrap_out.into(),
        "--original-blob-ids".into(),
        original_blob_ids.join(",").into(),
    ];
    for b in layer_bootstraps {
        args.push(b.into());
    }
    args
}

/// Wrap a program+args with the scheduling-class prefix for the current OS.
fn build_command(prog: &Path, args: &[OsString], sched: SchedClass, nice: i32) -> Command {
    match sched.command_prefix(nice, std::env::consts::OS) {
        Some(prefix) => {
            // prefix[0] is the wrapper program; the rest are its args, then the real program.
            let mut cmd = Command::new(&prefix[0]);
            cmd.args(&prefix[1..]);
            cmd.arg(prog);
            cmd.args(args);
            cmd
        }
        None => {
            let mut cmd = Command::new(prog);
            cmd.args(args);
            cmd
        }
    }
}

/// Run `nydus-image` with `args`. `reads` are the input files it may read besides the ones under
/// `config.work_dir`, which is the only place it may write.
fn run(config: &LocalAccelConfig, args: &[OsString], reads: &[&Path], what: &str) -> Result<()> {
    let mut cmd = build_command(&config.nydus_image, args, config.sched, config.nice);
    #[cfg(target_os = "linux")]
    if config.sandbox {
        let mut ro = vec![config.nydus_image.as_path()];
        ro.extend_from_slice(reads);
        sandbox::confine(&mut cmd, &ro, &config.work_dir)?;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = reads;
    let output = cmd
        .output()
        .with_context(|| format!("failed to spawn nydus-image for {what}"))?;
    if !output.status.success() {
        return Err(RunFailed {
            what: what.to_string(),
            status: output.status,
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
        .into());
    }
    Ok(())
}

/// Deterministic, content-derived subdirectory name for one layer's per-invocation
/// `targz-ref` output dir. Combining the layer's position (readable device-table
/// ordering when debugging) with its blob id (content hash of the *input*, not the
/// nydus-image-chosen output name) means retries of the same job after a crash land
/// in the same place instead of minting a fresh name every attempt -- which matters
/// for the recon sweep and for correlating a stuck job with a directory by eye.
fn layer_invocation_dir(index: usize, blob_id: &str) -> String {
    format!("l{index}-{blob_id}")
}

/// (Re)create `dir` as empty, discarding any stray content a crashed prior
/// invocation may have left behind. Every `nydus-image` invocation below gets its
/// own freshly-wiped directory so "exactly one output file" is a structural
/// guarantee -- nothing else can have written into `dir` since it was last emptied
/// -- rather than something detected heuristically via a before/after diff or an
/// "ignore the known bootstrap name" scan.
fn fresh_dir(dir: &Path) -> Result<()> {
    match std::fs::remove_dir_all(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("clearing stale dir {}", dir.display())),
    }
    std::fs::create_dir_all(dir).with_context(|| format!("creating dir {}", dir.display()))
}

/// Return the at-most-one file in `dir` other than `exclude` (if given). The caller
/// must have just wiped-and-recreated `dir` exclusively for one `nydus-image`
/// invocation (see `fresh_dir`), so finding more than one candidate here means
/// `nydus-image` itself produced unexpected output -- a real bug to surface, not a
/// discovery race to paper over. Zero candidates is a legal outcome for steps where
/// the tool may legitimately emit nothing (a data-less layer produces no zran blob).
fn expect_at_most_one_output(dir: &Path, exclude: Option<&Path>) -> Result<Option<PathBuf>> {
    let exclude_name = exclude.and_then(Path::file_name);
    let mut found = None;
    for entry in
        std::fs::read_dir(dir).with_context(|| format!("reading output dir {}", dir.display()))?
    {
        let entry = entry?;
        if !entry.path().is_file() || Some(entry.file_name().as_os_str()) == exclude_name {
            continue;
        }
        if found.is_some() {
            bail!(
                "nydus-image wrote more than one output file into the fresh dir {} \
                 (dir is private to this invocation, so this is unexpected)",
                dir.display()
            );
        }
        found = Some(entry.path());
    }
    Ok(found)
}

/// Convert the gzip layers (lower→upper) of a standard OCI image into a
/// node-local RAFS v6 + zran artifact. No registry interaction; the gzip
/// layers are referenced in place.
///
/// The artifact carries no prefetch blob: `nydus-image optimize` packs a prefetch blob by
/// copying chunk bytes, and the chunks of a layer referenced in place decode only with that
/// layer's zran index, so it refuses these artifacts.
pub fn convert(config: &LocalAccelConfig, layers: &[SourceLayer]) -> Result<NodeLocalArtifact> {
    if layers.is_empty() {
        bail!("node-local conversion requires at least one layer");
    }
    let stage = &config.work_dir;
    let backend = stage.join("backend");
    let convert_root = stage.join("convert");
    std::fs::create_dir_all(&backend)
        .with_context(|| format!("creating backend dir {}", backend.display()))?;
    std::fs::create_dir_all(&convert_root)?;

    let mut layer_bootstraps = Vec::with_capacity(layers.len());
    let mut blob_ids = Vec::with_capacity(layers.len());
    let mut zran_index_blob_ids = Vec::with_capacity(layers.len());

    for (i, layer) in layers.iter().enumerate() {
        if !layer.path.is_file() {
            bail!(
                "layer {} not found at {}",
                layer.digest,
                layer.path.display()
            );
        }
        let out_dir = convert_root.join(layer_invocation_dir(i, layer.blob_id()));
        fresh_dir(&out_dir)?;
        let bootstrap = out_dir.join("bootstrap");
        let args = targz_ref_args(&layer.path, &layer.diff_id, &bootstrap, &out_dir);
        let started = std::time::Instant::now();
        let created = run(config, &args, &[&layer.path], "targz-ref convert");
        STEP_SECONDS[0].observe(started.elapsed());
        if let Err(e) = created {
            if e.downcast_ref::<RunFailed>()
                .is_some_and(|f| f.status.code() == Some(DIFF_ID_MISMATCH_STATUS))
            {
                return Err(e.context(DiffIdMismatch {
                    digest: layer.digest.clone(),
                    diff_id: layer.diff_id.clone(),
                }));
            }
            return Err(e);
        }
        let index = expect_at_most_one_output(&out_dir, Some(&bootstrap))
            .context("locating zran index blob")?;

        let blob_id = layer.blob_id().to_string();
        match index {
            Some(index) => {
                // Stage the backend: symlink the gzip layer in place (no copy), and move the
                // small zran index blob in, both keyed by their nydus blob ids.
                crate::auto_accel_sidecar::symlink_force(&layer.path, &backend.join(&blob_id))?;
                let index_name = index
                    .file_name()
                    .context("zran index blob has no file name")?
                    .to_string_lossy()
                    .into_owned();
                stage_blob(&index, &backend.join(&index_name), "zran index blob")?;
                zran_index_blob_ids.push(Some(index_name));
            }
            None => {
                // A tar with no regular-file data (directories, whiteouts, metadata-only
                // layers) yields a bootstrap that references no blob, so there is no zran
                // index to stage and the merged blob table will never ask for this layer.
                // The blob id still occupies its position in `blob_ids`: `nydus-image merge
                // --original-blob-ids` requires one id per bootstrap source and ignores the
                // ids of blob-less sources.
                tracing::info!(
                    layer = %layer.digest,
                    "layer has no data chunks; merging namespace only (no zran index blob)"
                );
                zran_index_blob_ids.push(None);
            }
        }

        layer_bootstraps.push(bootstrap);
        blob_ids.push(blob_id);
    }

    let bootstrap = stage.join("bootstrap");
    let margs = merge_args(&bootstrap, &blob_ids, &layer_bootstraps);
    let started = std::time::Instant::now();
    let merged = run(config, &margs, &[], "merge");
    STEP_SECONDS[1].observe(started.elapsed());
    merged?;

    Ok(NodeLocalArtifact {
        bootstrap,
        backend_dir: backend,
        work_dir: stage.clone(),
        layer_blob_ids: blob_ids,
        layer_diff_ids: layers.iter().map(|l| l.diff_id.clone()).collect(),
        zran_index_blob_ids,
        prefetch_blob_id: None,
        format_version: AUTO_ACCEL_MANIFEST_VERSION,
    })
}

/// How `nydus-image node-view` ended without a view.
#[derive(Debug, thiserror::Error)]
pub enum NodeViewError {
    /// The image has no view (exit status 2): a verdict on the image.
    #[error("the image has no node view: {0}")]
    Refused(String),
    /// The build used up its CPU time limit (`RLIMIT_CPU`), in seconds. CPU time does not grow
    /// with load, so a build of the same bootstrap under the same limit stops there again.
    #[error(
        "nydus-image node-view used up its CPU time limit of {0} s; raise [snapshotter.cache] \
         node_view_cpu_secs or node_view_cpu_secs_per_mib"
    )]
    CpuLimit(u64),
    /// The node could not build one: spawn, sandbox, I/O failure, or a child that stopped using
    /// CPU (see [`stall_window`]). Says nothing about the image.
    #[error(transparent)]
    Failed(#[from] anyhow::Error),
}

/// How long a node-view child may go without using any CPU before it is killed: the kernel's
/// own hung-task threshold (`kernel.hung_task_timeout_secs`), so a child is given up exactly
/// when the kernel would report a task blocked that long as hung. Where the detector is off
/// (`0`) or not built, the kernel's default of 120 s. The child reads and writes local files
/// only, so it stops using CPU only when its disk stalls or it deadlocks; a child that merely
/// waits for a CPU still gets some within this window, however loaded the node.
pub fn stall_window() -> std::time::Duration {
    let secs = std::fs::read_to_string("/proc/sys/kernel/hung_task_timeout_secs")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&s| s > 0)
        .unwrap_or(120);
    std::time::Duration::from_secs(secs)
}

/// CPU time `pid` has used so far, in clock ticks (`utime + stime` of `/proc/<pid>/stat`).
fn cpu_ticks(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // Fields after the parenthesized command name, which may itself hold spaces: state is the
    // first, utime the 12th and stime the 13th.
    let mut fields = stat.rsplit_once(") ")?.1.split(' ').skip(11);
    let utime: u64 = fields.next()?.parse().ok()?;
    let stime: u64 = fields.next()?.parse().ok()?;
    Some(utime + stime)
}

/// Write the node view of the RAFS v6 bootstrap `source` to `target`, which must lie under
/// `config.work_dir`, the only place the subprocess may write: `nydus-image node-view`, a
/// metadata-only rebuild at 4 KiB blocks with page cache sharing fingerprints (see
/// `nydus_builder::build_node_view`). The source is untrusted, so the subprocess runs confined
/// like a conversion. Its output is untrusted too: the caller checks it
/// (`nydus_rafs::metadata::kernel_layout::check_node_view`).
///
/// The build is single-threaded and CPU-bound, so it is bounded by CPU time, not by the clock:
/// wall time also counts the time it waits for a CPU, which other builds of a restart take. It
/// gets `RLIMIT_CPU` of `cpu_secs` (`SIGXCPU`, then `SIGKILL` a second later), and is killed
/// once it has used no CPU for `stall`.
pub fn node_view(
    config: &LocalAccelConfig,
    source: &Path,
    target: &Path,
    cpu_secs: u64,
    stall: std::time::Duration,
) -> std::result::Result<(), NodeViewError> {
    let args: Vec<OsString> = vec![
        "node-view".into(),
        "-B".into(),
        target.into(),
        source.into(),
    ];
    let mut cmd = build_command(&config.nydus_image, &args, config.sched, config.nice);
    #[cfg(target_os = "linux")]
    if config.sandbox {
        sandbox::confine(
            &mut cmd,
            &[config.nydus_image.as_path(), source],
            &config.work_dir,
        )
        .context("failed to confine nydus-image node-view")?;
    }
    // A file rather than a pipe: a child blocked on a full pipe would only time out.
    let stderr_path = config.work_dir.join("node-view.stderr");
    let stderr = std::fs::File::create(&stderr_path)
        .with_context(|| format!("failed to create {}", stderr_path.display()))?;
    // Its own process group, so that whatever it leaves running is killed with it.
    std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
    // The soft limit sends SIGXCPU, whose default action ends the process; the hard one a second
    // later kills a child that handles it.
    let cpu = libc::rlimit {
        rlim_cur: cpu_secs as libc::rlim_t,
        rlim_max: cpu_secs.saturating_add(1) as libc::rlim_t,
    };
    // And it dies with this process: a unit with `KillMode=process` stops only the snapshotter,
    // so a child it left would finish a build nobody takes and leave its scratch dir behind. The
    // signal fires when the spawning thread exits, and that thread waits for the child below.
    #[cfg(target_os = "linux")]
    {
        // SAFETY: getpid takes nothing and returns an integer.
        let parent = unsafe { libc::getpid() };
        // SAFETY: prctl, getppid and setrlimit are syscalls on integers and a stack struct;
        // nothing here allocates.
        unsafe {
            std::os::unix::process::CommandExt::pre_exec(&mut cmd, move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                // The parent died before the prctl: the signal will never come.
                if libc::getppid() != parent {
                    return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
                }
                Ok(())
            });
        }
    }
    // SAFETY: setrlimit is a syscall on a stack struct; nothing here allocates.
    unsafe {
        std::os::unix::process::CommandExt::pre_exec(&mut cmd, move || {
            if libc::setrlimit(libc::RLIMIT_CPU, &cpu) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(stderr)
        .spawn()
        .context("failed to spawn nydus-image node-view")?;
    let kill_group = |pid: u32| {
        // SAFETY: kill(2) with a negative pid signals that process group, which is the child's
        // own, so nothing else is signalled. ESRCH (all gone) is fine.
        unsafe { libc::kill(-(pid as libc::pid_t), libc::SIGKILL) };
    };
    // When the child last used CPU, and how much it had used then.
    let mut progress = (cpu_ticks(child.id()), std::time::Instant::now());
    let status = loop {
        if let Some(status) = child.try_wait().context("failed to wait for nydus-image")? {
            // Nothing it started may outlive it and write its output after the caller's check.
            kill_group(child.id());
            break status;
        }
        // An unreadable count is no progress: the child is then bounded by `stall` of wall time.
        let ticks = cpu_ticks(child.id());
        if ticks.is_some() && ticks != progress.0 {
            progress = (ticks, std::time::Instant::now());
        } else if progress.1.elapsed() >= stall {
            kill_group(child.id());
            let _ = child.wait();
            return Err(anyhow::anyhow!(
                "nydus-image node-view used no CPU for {stall:?}; killed it"
            )
            .into());
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    if status.success() {
        return Ok(());
    }
    use std::os::unix::process::ExitStatusExt;
    // A SIGKILL is the hard limit only after the child had used up the soft one; otherwise it
    // came from elsewhere, such as the OOM killer.
    // SAFETY: sysconf takes and returns integers.
    let ticks_per_sec = u64::try_from(unsafe { libc::sysconf(libc::_SC_CLK_TCK) }).unwrap_or(100);
    let spent = progress
        .0
        .is_some_and(|t| t >= cpu_secs.saturating_mul(ticks_per_sec));
    match status.signal() {
        Some(libc::SIGXCPU) => return Err(NodeViewError::CpuLimit(cpu_secs)),
        Some(libc::SIGKILL) if spent => return Err(NodeViewError::CpuLimit(cpu_secs)),
        _ => {}
    }
    let stderr = std::fs::read_to_string(&stderr_path).unwrap_or_default();
    let tail = stderr.lines().rev().take(5).collect::<Vec<_>>();
    let tail = tail.into_iter().rev().collect::<Vec<_>>().join("\n");
    if status.code() == Some(2) {
        Err(NodeViewError::Refused(tail))
    } else {
        Err(anyhow::anyhow!("nydus-image node-view failed ({status}): {tail}").into())
    }
}

/// Move `src` into the backend as `dst`, both of which live under the same
/// per-image `work_dir` (so a plain rename normally succeeds). Falls back to a
/// copy+remove ONLY on `EXDEV` (rename across filesystems), so a genuine rename
/// failure -- `EACCES`, `ENOSPC`, a vanished source -- surfaces as itself instead
/// of being masked by whatever the copy attempt then reports.
fn stage_blob(src: &Path, dst: &Path, what: &str) -> Result<()> {
    match std::fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {
            std::fs::copy(src, dst)
                .with_context(|| format!("copying {} across filesystems into backend", what))?;
            let _ = std::fs::remove_file(src);
            Ok(())
        }
        Err(e) => Err(e).with_context(|| format!("staging {} into backend", what)),
    }
}

/// Confinement for the converter subprocesses. They parse untrusted gzip, zstd and tar layers as
/// root, so each one drops every capability but `CAP_DAC_READ_SEARCH` and gets `no_new_privs`
/// and a Landlock domain that allows reading its inputs and the system directories the
/// `SchedClass` wrappers and the dynamic loader need, and writing only the per-image work dir.
/// TCP bind/connect (ABI 4) and signals and abstract unix sockets leaving the domain (ABI 6) are
/// denied too. Enforcement is best-effort by kernel ABI: rights the running kernel does not know
/// are dropped, never an error. A Landlock call failing on a kernel that has Landlock is an
/// error, and that conversion fails.
///
/// The subprocess keeps uid 0 because the snapshotter root is private to root (`0700`). Inside a
/// standard install it needs no capability, since everything it opens is root-owned; it keeps
/// `CAP_DAC_READ_SEARCH` for a binary or inputs under directories root does not own. There is no
/// seccomp filter. Module loading, kexec, mount, swapon and reboot all need a capability,
/// ptrace needs one against any process holding more than it does, and Landlock confines ptrace
/// to its own domain.
#[cfg(target_os = "linux")]
mod sandbox {
    use std::io;
    use std::os::unix::process::CommandExt;
    use std::path::Path;
    use std::process::Command;
    use std::sync::Once;

    use landlock::{
        ABI, Access, AccessFs, AccessNet, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetError,
        Scope, path_beneath_rules,
    };

    /// Newest ABI whose rights the ruleset handles; older kernels enforce the subset they know.
    const TARGET_ABI: ABI = ABI::V9;

    /// Read and execute: `ionice`, `nice`, and the loader and libraries of dynamically linked
    /// binaries (the release `nydus-image` is static musl and needs none of it).
    const SYSTEM_PATHS: &[&str] = &[
        "/usr",
        "/lib",
        "/lib64",
        "/bin",
        "/sbin",
        "/etc/ld.so.cache",
    ];

    #[derive(Debug, thiserror::Error)]
    #[error("building the Landlock ruleset for nydus-image")]
    pub struct SandboxError(#[from] RulesetError);

    /// Landlock ABI of the running kernel (`ABI::Unsupported` without Landlock).
    pub(super) fn kernel_abi() -> ABI {
        // SAFETY: LANDLOCK_CREATE_RULESET_VERSION with a null attr only returns the ABI version.
        let v = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                std::ptr::null::<libc::c_void>(),
                0usize,
                1u32,
            )
        };
        ABI::from(v as i32)
    }

    fn log_enforcement_once() {
        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            let abi = kernel_abi();
            if abi == ABI::Unsupported {
                tracing::info!(
                    "nydus-image sandbox: Landlock unavailable on this kernel, enforcing CAP_DAC_READ_SEARCH only and no_new_privs"
                );
            } else {
                tracing::info!(
                    landlock_abi = ?abi,
                    tcp_denied = abi >= ABI::V4,
                    signals_and_abstract_sockets_scoped = abi >= ABI::V6,
                    "nydus-image sandbox: CAP_DAC_READ_SEARCH only, no_new_privs + Landlock filesystem confinement"
                );
            }
        });
    }

    /// `struct __user_cap_header_struct` and `struct __user_cap_data_struct` of
    /// `<linux/capability.h>`; the libc crate does not export them.
    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: libc::c_int,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }

    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

    /// `CAP_DAC_READ_SEARCH`, the one capability the subprocess keeps: uid 0 reaches its binary
    /// and inputs through directories it may not own (a checkout under a user's home, say).
    /// Landlock still bounds what it can read.
    const CAP_DAC_READ_SEARCH: u32 = 2;

    /// Drop every capability but [`CAP_DAC_READ_SEARCH`] for good, in the forked child before
    /// exec. The bounding set goes first, because dropping from it needs `CAP_SETPCAP` and an
    /// exec as uid 0 is granted the whole bounding set; then the ambient and inheritable sets,
    /// and effective and permitted down to `CAP_DAC_READ_SEARCH` if held. A caller that is not
    /// root and lacks `CAP_SETPCAP` keeps its bounding set: under `no_new_privs` its exec gains
    /// nothing from it. Syscalls only, nothing allocates.
    fn drop_capabilities() -> io::Result<()> {
        // SAFETY: prctl and geteuid take and return integers only.
        unsafe {
            let mut cap = 0;
            // PR_CAPBSET_READ fails with EINVAL past the last capability the kernel knows.
            while libc::prctl(libc::PR_CAPBSET_READ, cap) >= 0 {
                if cap != CAP_DAC_READ_SEARCH && libc::prctl(libc::PR_CAPBSET_DROP, cap) < 0 {
                    let e = io::Error::last_os_error();
                    if e.raw_os_error() != Some(libc::EPERM) || libc::geteuid() == 0 {
                        return Err(e);
                    }
                    break;
                }
                cap += 1;
            }
            if libc::prctl(
                libc::PR_CAP_AMBIENT,
                libc::PR_CAP_AMBIENT_CLEAR_ALL,
                0,
                0,
                0,
            ) < 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        let mut header = CapHeader {
            version: LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let mut data = [CapData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        }; 2];
        // SAFETY: version 3 takes a header and two data structs, both of which outlive the calls.
        if unsafe { libc::syscall(libc::SYS_capget, &mut header, data.as_mut_ptr()) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let keep = 1u32 << CAP_DAC_READ_SEARCH;
        data[0] = CapData {
            effective: data[0].effective & keep,
            permitted: data[0].permitted & keep,
            inheritable: 0,
        };
        data[1] = CapData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        };
        // SAFETY: as above.
        if unsafe { libc::syscall(libc::SYS_capset, &mut header, data.as_ptr()) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Make `cmd` drop its capabilities and confine itself before exec: read-only (plus execute)
    /// on `read` and [`SYSTEM_PATHS`], full access under `write_dir`, nothing else.
    ///
    /// The ruleset and its path fds are built here, in the parent; the child only calls
    /// `landlock_restrict_self`, because nothing between fork and exec may allocate.
    pub(super) fn confine(
        cmd: &mut Command,
        read: &[&Path],
        write_dir: &Path,
    ) -> Result<(), SandboxError> {
        log_enforcement_once();
        let ro = AccessFs::from_read(TARGET_ABI);
        let mut ruleset = Some(
            Ruleset::default()
                .handle_access(AccessFs::from_all(TARGET_ABI))?
                .handle_access(AccessNet::from_all(TARGET_ABI))?
                .scope(Scope::from_all(TARGET_ABI))?
                .create()?
                .add_rules(path_beneath_rules(SYSTEM_PATHS, ro))?
                .add_rules(path_beneath_rules(read, ro))?
                .add_rules(path_beneath_rules(
                    [write_dir],
                    AccessFs::from_all(TARGET_ABI),
                ))?,
        );
        // SAFETY: `drop_capabilities` makes syscalls only; `restrict_self` makes the prctl and
        // landlock_restrict_self syscalls and closes the ruleset fd; neither it nor the errno
        // recovery allocates.
        unsafe {
            cmd.pre_exec(move || {
                drop_capabilities()?;
                match ruleset.take() {
                    Some(r) => r.restrict_self().map(drop).map_err(|e| {
                        nydus_utils::source_errno(&e)
                            .map_or_else(io::Error::last_os_error, io::Error::from_raw_os_error)
                    }),
                    None => Ok(()),
                }
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn blob_id_strips_algorithm_prefix() {
        let l = SourceLayer {
            digest: "sha256:deadbeef".into(),
            diff_id: String::new(),
            path: "/x".into(),
        };
        assert_eq!(l.blob_id(), "deadbeef");
        let l2 = SourceLayer {
            digest: "cafef00d".into(),
            diff_id: String::new(),
            path: "/x".into(),
        };
        assert_eq!(l2.blob_id(), "cafef00d");
    }

    #[test]
    fn sched_prefix_is_os_specific() {
        assert_eq!(SchedClass::Normal.command_prefix(10, "linux"), None);
        assert_eq!(
            SchedClass::Idle.command_prefix(10, "linux"),
            Some(
                ["ionice", "-c", "3", "nice", "-n", "10"]
                    .iter()
                    .map(OsString::from)
                    .collect()
            )
        );
        assert_eq!(
            SchedClass::Idle.command_prefix(10, "macos"),
            Some(
                ["taskpolicy", "-c", "utility"]
                    .iter()
                    .map(OsString::from)
                    .collect()
            )
        );
        // nice is clamped into [0,19].
        let linux = SchedClass::Idle.command_prefix(99, "linux").unwrap();
        assert_eq!(linux.last().unwrap(), OsStr::new("19"));
        // Unknown OS: no wrapper.
        assert_eq!(SchedClass::Idle.command_prefix(10, "plan9"), None);
    }

    #[test]
    fn targz_ref_args_are_well_formed() {
        let args = targz_ref_args(
            Path::new("/cs/layer.tar.gz"),
            "sha256:d",
            Path::new("/w/l0/bootstrap"),
            Path::new("/w/l0"),
        );
        let s: Vec<String> = args.iter().map(|a| a.to_string_lossy().into()).collect();
        assert_eq!(s[0], "create");
        assert!(s.iter().any(|a| a == "--diff-id=sha256:d"));
        assert!(s.windows(2).any(|w| w == ["--type", "targz-ref"]));
        assert!(s.windows(2).any(|w| w == ["--fs-version", "6"]));
        assert!(s.windows(2).any(|w| w == ["-B", "/w/l0/bootstrap"]));
        assert_eq!(s.last().unwrap(), "/cs/layer.tar.gz");
    }

    #[test]
    fn merge_args_join_blob_ids_in_order() {
        let args = merge_args(
            Path::new("/w/bootstrap"),
            &["d0".into(), "d1".into()],
            &[
                PathBuf::from("/w/l0/bootstrap"),
                PathBuf::from("/w/l1/bootstrap"),
            ],
        );
        let s: Vec<String> = args.iter().map(|a| a.to_string_lossy().into()).collect();
        assert_eq!(s[0], "merge");
        assert!(s.windows(2).any(|w| w == ["--original-blob-ids", "d0,d1"]));
        assert!(!s.iter().any(|a| a == "--inode-share-fingerprint"));
        // sources follow, lower then upper
        assert_eq!(s[s.len() - 2], "/w/l0/bootstrap");
        assert_eq!(s[s.len() - 1], "/w/l1/bootstrap");
    }

    #[test]
    fn layer_invocation_dir_is_deterministic_and_disambiguates_duplicate_digests() {
        // Same (index, blob_id) always yields the same name -- this is what lets a
        // retry of the same job reuse (and re-wipe) the same location.
        assert_eq!(layer_invocation_dir(0, "deadbeef"), "l0-deadbeef");
        assert_eq!(layer_invocation_dir(0, "deadbeef"), "l0-deadbeef");
        // Different positions with the same content digest (a degenerate but legal
        // OCI image with two identical layers) must not collide.
        assert_ne!(
            layer_invocation_dir(0, "deadbeef"),
            layer_invocation_dir(1, "deadbeef")
        );
    }

    #[test]
    fn fresh_dir_wipes_stray_files_left_by_a_crashed_prior_invocation() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("l0-abc123");
        std::fs::create_dir_all(&target).unwrap();
        // Simulate debris from a crashed earlier attempt: an old bootstrap AND an
        // extra stray file that would trip `expect_at_most_one_output` if it were not
        // wiped before the next invocation.
        std::fs::write(target.join("bootstrap"), b"old").unwrap();
        std::fs::write(target.join("stray-leftover"), b"old").unwrap();

        fresh_dir(&target).unwrap();

        let entries: Vec<_> = std::fs::read_dir(&target).unwrap().collect();
        assert!(entries.is_empty(), "fresh_dir must leave the dir empty");
    }

    #[test]
    fn fresh_dir_creates_a_missing_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("does/not/exist/yet");
        fresh_dir(&target).unwrap();
        assert!(target.is_dir());
    }

    #[test]
    fn expect_at_most_one_output_returns_none_for_an_empty_dir() {
        // A data-less layer (directory/whiteout-only tar) legitimately produces a
        // bootstrap and nothing else; the convert loop maps that to a None index.
        let tmp = tempfile::tempdir().unwrap();
        let bootstrap = tmp.path().join("bootstrap");
        std::fs::write(&bootstrap, b"boot").unwrap();
        let found = expect_at_most_one_output(tmp.path(), Some(&bootstrap)).unwrap();
        assert_eq!(found, None);
    }

    #[test]
    fn stage_blob_moves_within_the_same_dir_and_surfaces_a_missing_source() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("new-blob");
        std::fs::write(&src, b"payload").unwrap();
        let dst = tmp.path().join("staged");

        stage_blob(&src, &dst, "test blob").unwrap();
        assert!(!src.exists(), "source should be consumed by the move");
        assert_eq!(std::fs::read(&dst).unwrap(), b"payload");

        // A genuine rename failure (source gone) surfaces as an error, not a mask.
        let err = stage_blob(&tmp.path().join("absent"), &dst, "test blob").unwrap_err();
        assert!(err.to_string().contains("staging test blob"));
    }

    #[test]
    fn expect_at_most_one_output_errors_when_more_than_one_candidate_remains() {
        // With a fresh, private dir this can only happen if nydus-image itself wrote
        // more than one file -- a real bug, which is why this stays an error rather
        // than a silent pick.
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("blob-a"), b"a").unwrap();
        std::fs::write(tmp.path().join("blob-b"), b"b").unwrap();
        let err = expect_at_most_one_output(tmp.path(), None).unwrap_err();
        assert!(err.to_string().contains("more than one"));
    }

    /// A converter-like child under the sandbox reads its input and writes its work dir, and a
    /// write anywhere else fails with EACCES.
    #[cfg(target_os = "linux")]
    #[test]
    fn sandbox_denies_writes_outside_the_work_dir() {
        if sandbox::kernel_abi() == landlock::ABI::Unsupported {
            eprintln!("skip: kernel has no Landlock");
            return;
        }
        let input = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(input.path(), "layer bytes").unwrap();
        let work = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let script = format!(
            "cat {} > {}/out && echo x > {}/escaped",
            input.path().display(),
            work.path().display(),
            outside.path().display()
        );
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", &script]);
        sandbox::confine(&mut cmd, &[input.path()], work.path()).unwrap();
        let out = cmd.output().unwrap();

        assert_eq!(
            std::fs::read_to_string(work.path().join("out")).unwrap(),
            "layer bytes"
        );
        assert!(!outside.path().join("escaped").exists(), "write escaped");
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("Permission denied"), "stderr: {stderr}");
    }

    /// A fake `nydus-image` running `body`, and a config that runs it unconfined.
    #[cfg(target_os = "linux")]
    fn fake_node_view_tool(dir: &Path, body: &str) -> LocalAccelConfig {
        let tool = dir.join("nydus-image");
        std::fs::write(&tool, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&tool, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();
        LocalAccelConfig {
            nydus_image: tool,
            work_dir: dir.to_path_buf(),
            sched: SchedClass::Normal,
            nice: 0,
            sandbox: false,
        }
    }

    /// A build that keeps using CPU is stopped by its CPU time limit, however long the stall
    /// window, and says so.
    #[cfg(target_os = "linux")]
    #[test]
    fn node_view_is_stopped_by_its_cpu_limit() {
        use std::time::{Duration, Instant};
        let dir = tempfile::tempdir().unwrap();
        let config = fake_node_view_tool(dir.path(), "while :; do :; done");
        let started = Instant::now();
        let err = node_view(
            &config,
            &dir.path().join("source"),
            &dir.path().join("bootstrap"),
            1,
            Duration::from_secs(600),
        )
        .unwrap_err();
        assert!(matches!(err, NodeViewError::CpuLimit(1)), "{err:?}");
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "{:?}",
            started.elapsed()
        );
    }

    /// A build that uses no CPU is stopped by the stall window alone, never reported as having
    /// used up its CPU limit.
    #[cfg(target_os = "linux")]
    #[test]
    fn node_view_without_cpu_use_is_stopped_by_the_stall_window() {
        use std::time::{Duration, Instant};
        let dir = tempfile::tempdir().unwrap();
        let config = fake_node_view_tool(dir.path(), "exec sleep 600");
        let started = Instant::now();
        let err = node_view(
            &config,
            &dir.path().join("source"),
            &dir.path().join("bootstrap"),
            1,
            Duration::from_secs(2),
        )
        .unwrap_err();
        match err {
            NodeViewError::Failed(e) => assert!(format!("{e:#}").contains("used no CPU"), "{e:#}"),
            other => panic!("{other:?}"),
        }
        let took = started.elapsed();
        assert!(
            took >= Duration::from_secs(2) && took < Duration::from_secs(60),
            "{took:?}"
        );
    }

    /// A node-view child dies with the process that runs it: this test runs itself again as that
    /// process, kills it, and the fake tool it started must be gone too.
    #[cfg(target_os = "linux")]
    #[test]
    fn node_view_dies_with_the_snapshotter() {
        use std::time::{Duration, Instant};
        const NAME: &str = "local_accel::tests::node_view_dies_with_the_snapshotter";
        const ROLE: &str = "NYDUS_NODE_VIEW_PARENT";
        if let Some(dir) = std::env::var_os(ROLE) {
            let dir = PathBuf::from(dir);
            let config = LocalAccelConfig {
                nydus_image: dir.join("nydus-image"),
                work_dir: dir.clone(),
                sched: SchedClass::Normal,
                nice: 0,
                sandbox: false,
            };
            let _ = node_view(
                &config,
                &dir.join("source"),
                &dir.join("bootstrap"),
                600,
                Duration::from_secs(600),
            );
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("pid");
        let tool = dir.path().join("nydus-image");
        std::fs::write(
            &tool,
            format!(
                "#!/bin/sh\necho $$ > '{0}.tmp' && mv '{0}.tmp' '{0}'\nexec sleep 600\n",
                pid_file.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&tool, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();
        let mut parent = Command::new(std::env::current_exe().unwrap())
            .args([NAME, "--exact", "--nocapture"])
            .env(ROLE, dir.path())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        let pid: libc::pid_t = loop {
            if let Ok(pid) = std::fs::read_to_string(&pid_file) {
                break pid.trim().parse().unwrap();
            }
            assert!(Instant::now() < deadline, "the fake tool never started");
            std::thread::sleep(Duration::from_millis(20));
        };
        parent.kill().unwrap();
        parent.wait().unwrap();
        // Gone, or a zombie nobody has reaped yet.
        let alive = || {
            std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| {
                s.rsplit_once(") ")
                    .is_some_and(|(_, r)| !r.starts_with('Z'))
            })
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        while alive() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        let survived = alive();
        // SAFETY: kill(2) on the fake tool's pid, which this test read from it.
        unsafe { libc::kill(pid, libc::SIGKILL) };
        assert!(!survived, "the node-view child outlived its parent");
    }

    /// A child under the sandbox holds no capability but `CAP_DAC_READ_SEARCH`: in its
    /// effective, permitted and, when the test runs as root, bounding sets, so its exec as uid 0
    /// regains nothing else. Inheritable and ambient are empty.
    #[cfg(target_os = "linux")]
    #[test]
    fn sandbox_keeps_only_dac_read_search() {
        let work = tempfile::tempdir().unwrap();
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "grep ^Cap /proc/self/status"]);
        sandbox::confine(&mut cmd, &[Path::new("/proc")], work.path()).unwrap();
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let status = String::from_utf8(out.stdout).unwrap();
        // SAFETY: geteuid has no preconditions.
        let root = unsafe { libc::geteuid() } == 0;
        let mut checked = 0;
        for line in status.lines() {
            let (name, mask) = line.split_once(':').unwrap();
            if name == "CapBnd" && !root {
                continue;
            }
            let allowed = match name {
                "CapInh" | "CapAmb" => 0,
                _ => 1 << 2,
            };
            let mask = u64::from_str_radix(mask.trim(), 16).unwrap();
            assert_eq!(mask & !allowed, 0, "{line}");
            checked += 1;
        }
        assert!(checked >= 4, "capability lines missing: {status}");
    }

    /// The real conversion of a gzip layer succeeds under the sandbox, through the `Idle`
    /// `ionice`/`nice` wrappers, while the `nydus-image` it runs cannot write outside its work
    /// dir. `nydus_image` is a wrapper script that tries such a write before exec'ing the real
    /// binary (copied into the work dir, the one place the sandbox lets it execute from besides
    /// the system dirs). Needs a nydus-image binary (NYDUS_IMAGE).
    #[cfg(target_os = "linux")]
    #[test]
    fn convert_runs_under_the_sandbox() {
        use sha2::Digest;
        use std::os::unix::fs::PermissionsExt;

        let Ok(real) = std::env::var("NYDUS_IMAGE") else {
            assert!(
                std::env::var_os("CI").is_none(),
                "CI is set but NYDUS_IMAGE is not: this test would pass without running"
            );
            eprintln!("skip: set NYDUS_IMAGE");
            return;
        };
        if sandbox::kernel_abi() == landlock::ABI::Unsupported {
            assert!(
                std::env::var_os("CI").is_none(),
                "CI runs on kernels with Landlock"
            );
            eprintln!("skip: kernel has no Landlock");
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        // Run as root, everything below sits in a directory owned by someone else, as in a
        // checkout under a user's home: reached only through CAP_DAC_READ_SEARCH.
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            std::os::unix::fs::chown(tmp.path(), Some(65534), Some(65534)).unwrap();
            std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let outside = tempfile::tempdir().unwrap();
        let work = tmp.path().join("work");
        let bin = work.join("bin/nydus-image");
        std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
        std::fs::copy(&real, &bin).unwrap();
        let wrapper = tmp.path().join("nydus-image");
        std::fs::write(
            &wrapper,
            format!(
                "#!/bin/sh\necho x > {}/escaped\nexec {} \"$@\"\n",
                outside.path().display(),
                bin.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();

        // Laid out like a content-store blob: read-only, in a directory only its owner may
        // enter, which the converter reaches by owner rights alone, holding no capability.
        let content = tmp.path().join("content");
        std::fs::create_dir(&content).unwrap();
        std::fs::set_permissions(&content, std::fs::Permissions::from_mode(0o700)).unwrap();
        let layer = content.join("blob");
        std::fs::copy(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../tests/texture/zran/zran-two-streams.tar.gz"),
            &layer,
        )
        .unwrap();
        std::fs::set_permissions(&layer, std::fs::Permissions::from_mode(0o444)).unwrap();
        let digest = hex::encode(sha2::Sha256::digest(std::fs::read(&layer).unwrap()));
        // containerd decompresses every gzip member, as Go's reader does by default.
        let mut tar = Vec::new();
        std::io::Read::read_to_end(
            &mut flate2::read::MultiGzDecoder::new(std::fs::File::open(&layer).unwrap()),
            &mut tar,
        )
        .unwrap();
        let diff_id = format!("sha256:{}", hex::encode(sha2::Sha256::digest(&tar)));
        let config = LocalAccelConfig {
            nydus_image: wrapper,
            work_dir: work,
            sched: SchedClass::Idle,
            nice: 19,
            sandbox: true,
        };
        let artifact = convert(
            &config,
            &[SourceLayer {
                digest: format!("sha256:{digest}"),
                diff_id: diff_id.clone(),
                path: layer.clone(),
            }],
        )
        .unwrap();
        let err = convert(
            &config,
            &[SourceLayer {
                digest: format!("sha256:{digest}"),
                diff_id: format!("sha256:{}", "0".repeat(64)),
                path: layer,
            }],
        )
        .unwrap_err();
        assert!(err.downcast_ref::<DiffIdMismatch>().is_some(), "{err:#}");

        assert!(artifact.bootstrap.is_file());
        assert_eq!(artifact.zran_index_blob_ids.len(), 1);
        assert!(artifact.zran_index_blob_ids[0].is_some());
        assert!(!outside.path().join("escaped").exists(), "write escaped");
    }
}
