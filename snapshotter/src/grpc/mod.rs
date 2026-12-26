// Copyright (C) 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: (Apache-2.0 AND BSD-3-Clause)

//! gRPC proxy-plugin server for containerd.
//!
//! Uses the `containerd-snapshots` crate to implement the `Snapshotter` trait
//! and serve it over a Unix domain socket.

use crate::auto_zran::AutoZranManager;
use crate::cache::{CacheGcPolicy, CacheManager, parse_duration};
use crate::config::SnapshotterConfig;
use crate::containerd_lookup::{Claim, Claimant, namespace_of_key};
use crate::daemon::DaemonSupervisor;
use crate::metrics::SnapshotterMetrics;
use crate::overlay::{ChainError, MetaUse, NydusMetaInfo, OverlayEngine, PrepareOutcome};
use crate::recon::Reconciler;
use crate::store::{SnapshotInfo, SnapshotStore, StoreError};
use crate::sysctl::serve_unix as serve_sysctl_unix;
use anyhow::{Context as _, Result};
use containerd_snapshots::{self as snapshots, Info, Kind, Usage};
use futures::Stream;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tracing::{debug, info, warn};

/// How old an auto-zran per-job scratch directory's mtime must be before the
/// reconciler treats it as abandoned and removes it. A successful BASE stage
/// deliberately RETAINS its job dir (plus `artifact.json`) so the optimize
/// stage can reuse the create+merge output; only a completed OPTIMIZE stage
/// removes the dir (`auto_zran::cleanup_work_dir`). This sweep is the fallback
/// for jobs whose settle never arrives (pod died pre-settle, worker crashed
/// mid-conversion). Sweeping a retained base dir is safe: a late optimize job
/// simply finds no reusable base (`auto_zran::load_reusable_base_artifact` →
/// `None`) and degrades to the full pipeline. Six hours is deliberately
/// generous: conversions run at idle scheduling priority and a large
/// multi-layer image can legitimately churn for a long time, so the sweep must
/// never race a slow-but-healthy job (the live job, and any job waiting out a
/// containerd outage, are additionally excluded via `work_dir_in_use()`).
const AUTO_ZRAN_STALE_JOB_MAX_AGE: std::time::Duration =
    std::time::Duration::from_secs(6 * 60 * 60);

/// Small snapshotter error carrier.
///
/// `tonic::Status` is intentionally boxed so `Result<_, Error>` stays small in
/// async trait futures and list streams while still converting cleanly to the
/// gRPC status required by `containerd-snapshots`.
#[derive(Debug)]
pub struct SnapshotterError(Box<snapshots::tonic::Status>);

impl SnapshotterError {
    fn not_found(message: impl Into<String>) -> Self {
        Self(Box::new(snapshots::tonic::Status::not_found(
            message.into(),
        )))
    }

    fn internal(message: impl Into<String>) -> Self {
        Self(Box::new(snapshots::tonic::Status::internal(message.into())))
    }

    fn already_exists(message: impl Into<String>) -> Self {
        Self(Box::new(snapshots::tonic::Status::already_exists(
            message.into(),
        )))
    }

    fn invalid_argument(message: impl Into<String>) -> Self {
        Self(Box::new(snapshots::tonic::Status::invalid_argument(
            message.into(),
        )))
    }

    fn failed_precondition(message: impl Into<String>) -> Self {
        Self(Box::new(snapshots::tonic::Status::failed_precondition(
            message.into(),
        )))
    }

    fn unavailable(message: impl Into<String>) -> Self {
        Self(Box::new(snapshots::tonic::Status::unavailable(
            message.into(),
        )))
    }

    fn status_label(&self) -> &'static str {
        match self.0.code() {
            snapshots::tonic::Code::Ok => "ok",
            snapshots::tonic::Code::Cancelled => "cancelled",
            snapshots::tonic::Code::Unknown => "unknown",
            snapshots::tonic::Code::InvalidArgument => "invalid_argument",
            snapshots::tonic::Code::DeadlineExceeded => "deadline_exceeded",
            snapshots::tonic::Code::NotFound => "not_found",
            snapshots::tonic::Code::AlreadyExists => "already_exists",
            snapshots::tonic::Code::PermissionDenied => "permission_denied",
            snapshots::tonic::Code::ResourceExhausted => "resource_exhausted",
            snapshots::tonic::Code::FailedPrecondition => "failed_precondition",
            snapshots::tonic::Code::Aborted => "aborted",
            snapshots::tonic::Code::OutOfRange => "out_of_range",
            snapshots::tonic::Code::Unimplemented => "unimplemented",
            snapshots::tonic::Code::Internal => "internal",
            snapshots::tonic::Code::Unavailable => "unavailable",
            snapshots::tonic::Code::DataLoss => "data_loss",
            snapshots::tonic::Code::Unauthenticated => "unauthenticated",
        }
    }
}

impl From<SnapshotterError> for snapshots::tonic::Status {
    fn from(error: SnapshotterError) -> Self {
        *error.0
    }
}

/// Map an internal failure onto a gRPC status, keeping the class of error where we know it.
///
/// Every one of these used to be `grpc_error(&e)`, which told
/// containerd two untruths at once: that a missing snapshot was an internal server fault, and
/// -- because `to_string()` on an `anyhow::Error` renders only the outermost context -- that
/// the cause was whatever the last `.context()` said. containerd retries `Unavailable` and
/// gives up on `Internal`, so the distinction changes its behaviour, not just its logs.
///
/// The daemon's own errors reach here inside an `anyhow` chain, so the root is recovered by
/// downcast; anything we cannot classify still becomes `internal`, now with the full chain.
fn grpc_error(e: &anyhow::Error) -> SnapshotterError {
    let message = format!("{:#}", e);
    for cause in e.chain() {
        // The chain or the image records, not the request or the server, are
        // what must change before the call can succeed.
        if cause.downcast_ref::<ChainError>().is_some() {
            return SnapshotterError::failed_precondition(message);
        }
        if let Some(store) = cause.downcast_ref::<StoreError>() {
            return match store {
                StoreError::NotFound(_) => SnapshotterError::not_found(message),
                StoreError::AlreadyExists(_) => SnapshotterError::already_exists(message),
            };
        }
        if let Some(svc) = cause.downcast_ref::<nydus_service::Error>() {
            return match svc {
                nydus_service::Error::NotFound => SnapshotterError::not_found(message),
                nydus_service::Error::AlreadyExists => SnapshotterError::already_exists(message),
                nydus_service::Error::InvalidArguments(_)
                | nydus_service::Error::InvalidConfig(_)
                | nydus_service::Error::InvalidPrefetchList => {
                    SnapshotterError::invalid_argument(message)
                }
                nydus_service::Error::Busy(_) | nydus_service::Error::NotReady => {
                    SnapshotterError::unavailable(message)
                }
                _ => SnapshotterError::internal(message),
            };
        }
    }
    SnapshotterError::internal(message)
}

/// Convert a store `SnapshotInfo` to the containerd `Info` type.
fn info_to_snapshots(si: SnapshotInfo) -> Info {
    Info {
        kind: match si.kind.as_str() {
            "kind_active" => Kind::Active,
            "kind_committed" => Kind::Committed,
            "kind_view" => Kind::View,
            _ => Kind::Unknown,
        },
        name: si.key,
        parent: si.parent.unwrap_or_default(),
        labels: si.labels,
        created_at: SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(si.created_at as u64),
        updated_at: SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(si.updated_at as u64),
    }
}

/// How `update()` should apply the label field of an incoming `Info`, derived
/// from containerd's protobuf `update_mask`.
///
/// containerd sends a field-mask whose paths select which mutable properties of
/// a snapshot to write. For snapshots only labels are mutable, so exactly two
/// shapes are recognised (mirroring containerd's own `metadata` snapshotter):
///   * a bare `labels` path — replace the entire label set;
///   * `labels.<key>` paths — merge only those keys, preserving every other
///     existing label (crucially containerd's `containerd.io/gc.ref.*` GC roots).
#[derive(Debug, PartialEq, Eq)]
enum LabelMask {
    /// Replace all labels with the incoming set (also the `fieldpaths == None`
    /// default).
    ReplaceAll,
    /// Merge only these keys from the incoming set into the existing labels.
    Merge(Vec<String>),
}

/// Parse containerd `update_mask` paths into a [`LabelMask`].
///
/// Returns `Err(path)` for the first path that is neither `labels` nor
/// `labels.<key>` so the caller can answer with gRPC `InvalidArgument`, matching
/// containerd's own snapshotter (`cannot update %q field`). A bare `labels`
/// anywhere in the list wins (replace-all subsumes any per-key merge, exactly as
/// containerd's sequential apply would end up), but every path is still validated
/// so an unsupported field is never silently accepted.
fn parse_label_mask(fieldpaths: &[String]) -> Result<LabelMask, String> {
    let mut keys = Vec::new();
    let mut replace_all = false;
    for path in fieldpaths {
        if path == "labels" {
            replace_all = true;
        } else if let Some(key) = path.strip_prefix("labels.") {
            keys.push(key.to_string());
        } else {
            return Err(path.clone());
        }
    }
    Ok(if replace_all {
        LabelMask::ReplaceAll
    } else {
        LabelMask::Merge(keys)
    })
}

/// Merge the masked `keys` from `incoming` onto a clone of `existing`, preserving
/// all other existing labels. An absent key in `incoming` is written as the empty
/// string, matching containerd's `updated.Labels[key] = info.Labels[key]` (a Go
/// map miss yields "").
fn merge_labels(
    existing: &HashMap<String, String>,
    incoming: &HashMap<String, String>,
    keys: &[String],
) -> HashMap<String, String> {
    let mut merged = existing.clone();
    for key in keys {
        merged.insert(key.clone(), incoming.get(key).cloned().unwrap_or_default());
    }
    merged
}

/// A single `field==value` term of a containerd Walk filter.
#[derive(Debug, PartialEq, Eq)]
enum FilterTerm {
    /// `name==` / `key==` — the snapshot key.
    Name(String),
    /// `parent==` — the parent key ("" when the snapshot has no parent).
    Parent(String),
    /// `kind==` — one of `active` / `committed` / `view`.
    Kind(String),
    /// `labels."<key>"==<value>` — a specific label's value.
    Label { key: String, value: String },
}

/// Strip one pair of surrounding double quotes, if present. containerd's filter
/// grammar allows both quoted and bare values/keys (`labels."k"==v`, `key==v`,
/// `key=="v"`).
fn unquote(s: &str) -> &str {
    let s = s.trim();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

/// Parse a single `field==value` term. Returns `None` for any unsupported field
/// or operator so the whole filter falls back to unfiltered.
fn parse_filter_term(term: &str) -> Option<FilterTerm> {
    let (field, value) = term.trim().split_once("==")?;
    let field = field.trim();
    let value = unquote(value).to_string();
    if let Some(rest) = field.strip_prefix("labels.") {
        let key = unquote(rest).to_string();
        if key.is_empty() {
            return None;
        }
        return Some(FilterTerm::Label { key, value });
    }
    match field {
        "name" | "key" => Some(FilterTerm::Name(value)),
        "parent" => Some(FilterTerm::Parent(value)),
        "kind" => Some(FilterTerm::Kind(value)),
        _ => None,
    }
}

/// Parse one comma-separated filter string into a conjunction (AND) of terms.
/// An empty string is a valid filter that matches everything (empty conjunction).
/// Returns `None` if any term is unsupported.
fn parse_filter_expr(s: &str) -> Option<Vec<FilterTerm>> {
    let mut terms = Vec::new();
    for part in s.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        terms.push(parse_filter_term(part)?);
    }
    Some(terms)
}

/// Parse the containerd Walk `filters` vec into a disjunction (OR) of
/// conjunctions (AND). Returns `None` if ANY filter string is unsupported, so the
/// caller can safely fall back to the unfiltered list (containerd/ctr post-filter
/// the stream anyway).
fn parse_filters(filters: &[String]) -> Option<Vec<Vec<FilterTerm>>> {
    filters.iter().map(|f| parse_filter_expr(f)).collect()
}

/// Map a stored snapshot kind (`kind_active` etc.) to the containerd filter
/// token (`active` etc.). Routes through [`SnapshotKind::from_store_str`] so the
/// store's on-disk kind strings stay the single source of truth — if they ever
/// change, this mapping follows rather than silently stopping to match.
fn kind_filter_token(store_kind: &str) -> &'static str {
    match crate::store::SnapshotKind::from_store_str(store_kind) {
        Ok(crate::store::SnapshotKind::Active) => "active",
        Ok(crate::store::SnapshotKind::Committed) => "committed",
        Ok(crate::store::SnapshotKind::View) => "view",
        Err(_) => "unknown",
    }
}

fn term_matches(term: &FilterTerm, info: &SnapshotInfo) -> bool {
    match term {
        FilterTerm::Name(v) => info.key == *v,
        FilterTerm::Parent(v) => info.parent.as_deref().unwrap_or("") == v,
        FilterTerm::Kind(v) => kind_filter_token(&info.kind) == v,
        FilterTerm::Label { key, value } => info.labels.get(key).is_some_and(|x| x == value),
    }
}

/// A snapshot matches when it satisfies ALL terms of ANY filter expression
/// (OR-of-ANDs). An empty expression list means no filter was supplied → match
/// everything.
fn snapshot_matches(info: &SnapshotInfo, exprs: &[Vec<FilterTerm>]) -> bool {
    if exprs.is_empty() {
        return true;
    }
    exprs
        .iter()
        .any(|terms| terms.iter().all(|t| term_matches(t, info)))
}

fn snapshot_status_label<T>(result: &Result<T, SnapshotterError>) -> &'static str {
    match result {
        Ok(_) => "ok",
        Err(error) => error.status_label(),
    }
}

/// Parse `lowerdir=…` out of the first overlay mount in `mounts`, returning
/// **every** layer directory in the list. Used by the access tracer, which
/// must register each lowerdir as an attribution root: while a single
/// `FAN_MARK_MOUNT` mark covers event *delivery* for the whole host mount,
/// the tracer attributes an event to an image by mount-root *prefix* — an
/// open that resolves into a sibling layer's `…/snapshots/<other>/fs/…`
/// directory matches no registered root and is dropped, so registering only
/// lowerdir[0] systematically truncated multi-layer images' profiles.
///
/// containerd overlay mounts encode the layer stack as
/// `lowerdir=L0:L1:…:Ln,upperdir=U,workdir=W`, where `L0` is the layer
/// closest to the rootfs read order. The writable upper is deliberately not
/// included — it has nothing to do with the image's access pattern.
fn all_lowerdirs(mounts: &[snapshots::api::types::Mount]) -> Vec<PathBuf> {
    for mount in mounts {
        if mount.r#type != "overlay" {
            continue;
        }
        for opt in &mount.options {
            if let Some(rest) = opt.strip_prefix("lowerdir=") {
                return rest
                    .split(':')
                    .filter(|dir| !dir.is_empty())
                    .map(PathBuf::from)
                    .collect();
            }
        }
    }
    Vec::new()
}

/// Resolve a per-image fs-driver override from a Prepare's labels, if the
/// `containerd.io/snapshot/nydus-fs-driver` label names a known driver.
fn driver_override_from_labels(
    labels: &HashMap<String, String>,
) -> Option<crate::config::FsDriverType> {
    labels
        .get(crate::source::labels::NYDUS_FS_DRIVER)
        .and_then(|hint| crate::config::FsDriverType::from_hint(hint))
}

/// Extract the chainID digest from a snapshot parent string. containerd's
/// proxy-plugin protocol prefixes the snapshot key with the namespace and an
/// incrementing id (e.g. `k8s.io/18004/sha256:ead2…64hex`), so the actual
/// digest lives after the last `/`. Returns `None` when the suffix isn't a
/// `sha256:<64-hex>` digest. The hex-length check (vs just the prefix)
/// guards against a future containerd format change leaking a partial
/// or non-hex suffix through to `ContainerdLookup`, which would then
/// silently miss for every prepare on the node.
fn parent_chain_digest(parent: &str) -> Option<&str> {
    let suffix = parent.rsplit('/').next().unwrap_or(parent);
    let hex = suffix.strip_prefix("sha256:")?;
    (hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit())).then_some(suffix)
}

/// What a sidecar must match before `resolve_auto_accel_mount` serves it.
/// An image ref is usually a tag, and the manifest it points at now may not
/// be the content the snapshot was built from.
#[derive(Clone, Copy, Debug)]
enum AccelIdentity<'a> {
    /// A new snapshot: the parent's chainID must be the image's topmost chainID.
    Parent(&'a str),
    /// A snapshot already routed to a daemon: the sidecar must stage this bootstrap.
    Bootstrap(&'a Path),
}

/// Whether an image whose rootfs has topmost chainID `image_chain` is the
/// content of `parent`. A parent without a chain digest matches nothing.
fn image_is_parent(image_chain: &str, parent: &str) -> bool {
    parent_chain_digest(parent) == Some(image_chain)
}

/// The images a container-rootfs prepare serves image-specific content for
/// (an auto-accel sidecar, a published nydus entry, a referrer): only those
/// of the parent chain's sole claimant in its namespace (see [`Claim`]).
///
/// A chainID names layer content, not an image, so with several claimants
/// nothing tells which one the container was created from, and it gets the
/// plain overlay: the layers containerd applied for the chain, unaccelerated.
/// A container is created from an image record containerd held when CRI
/// resolved the image, and every lookup lists the records afresh, so a sole
/// claimant is the one the container came from unless that record was removed
/// between CRI's image resolution and this prepare. A tag claimant's images
/// are all one publisher's, so any of them may answer for the container's.
fn sole_chain_claimant(
    chain: &str,
    claim: Claim,
    metrics: &SnapshotterMetrics,
) -> Option<Claimant> {
    match claim {
        Claim::One(claimant) => Some(claimant),
        Claim::Unclaimed => None,
        Claim::Ambiguous(repositories) => {
            metrics.record_ambiguous_chain();
            debug!(
                chain,
                ?repositories,
                "several repositories claim the parent chain; serving the plain overlay"
            );
            None
        }
    }
}

/// A daemon decision recorded on a snapshot by `stamp_daemon_ref_label`.
struct Stamp<'a> {
    image_ref: &'a str,
    bootstrap: Option<&'a str>,
    /// Recorded after a claimant check (see [`labels::NYDUS_DAEMON_CHECKED`]).
    checked: bool,
}

fn stamp_of(labels: &HashMap<String, String>) -> Option<Stamp<'_>> {
    use crate::source::labels::{
        NYDUS_DAEMON_BOOTSTRAP, NYDUS_DAEMON_CHECKED, NYDUS_DAEMON_IMAGE_REF,
    };
    Some(Stamp {
        image_ref: labels.get(NYDUS_DAEMON_IMAGE_REF)?,
        bootstrap: labels.get(NYDUS_DAEMON_BOOTSTRAP).map(String::as_str),
        checked: labels.contains_key(NYDUS_DAEMON_CHECKED),
    })
}

/// The prefix of the image annotations containerd's CRI adds to unpack prepares.
const CRI_LABEL_PREFIX: &str = "containerd.io/snapshot/cri.";

/// Whether a `Prepare` is containerd's unpacker extracting a layer.
fn is_unpack(labels: &HashMap<String, String>) -> bool {
    labels.contains_key(crate::source::TARGET_SNAPSHOT_REF)
}

/// The main snapshotter implementation.
///
/// Bridges containerd's gRPC proxy-plugin protocol to the overlay engine
/// and daemon supervisor.
pub struct NydusSnapshotter {
    /// Snapshotter runtime config. Held so `prepare()` can read feature flags
    /// (e.g. `features.referrer_detect`) and pass the config to the referrer
    /// detector for registry auth/timeout.
    config: SnapshotterConfig,
    store: Arc<SnapshotStore>,
    overlay: OverlayEngine,
    supervisor: Arc<DaemonSupervisor>,
    metrics: Arc<SnapshotterMetrics>,
    /// The reconciler, shared with the background reconciliation loop. The
    /// Cleanup RPC (`clear()`) runs a single synchronous pass through it for
    /// on-demand orphan reclamation.
    reconciler: Arc<Reconciler>,
    /// Auto-accel access tracer. Disabled (no-op) when
    /// `auto_zran.capture.enable = false` or fanotify init fails; cheap
    /// (no-op) clone otherwise.
    access_tracer: Arc<crate::access_tracer::AccessTracer>,
    /// Conversion-queue manager. `Some` when `auto_zran.enable` is on. Used by
    /// `prepare` to enqueue the stage-1 BASE conversion the moment an image
    /// becomes eligible, so peers can fetch a sidecar long before this pod's
    /// access tracer settles (which drives stage 2). Non-blocking channel push.
    auto_zran: Option<Arc<AutoZranManager>>,
    /// Auto-accel sidecar discovery + staging. `Some` when `auto_zran.enable`
    /// is on (with a containerd content-store client behind it); `None`
    /// otherwise — in which case `resolve_auto_accel_mount` is a no-op.
    auto_accel_discovery: Option<crate::auto_accel_sidecar::AutoAccelDiscovery>,
    /// Which images claim a chain (the one lookup the overlay engine shares),
    /// and the image-ref → manifest resolution of `resolve_auto_accel_mount`.
    /// `None` only in tests.
    containerd_lookup: Option<Arc<crate::containerd_lookup::ContainerdLookup>>,
    containerd_content_root: Option<PathBuf>,
}

impl NydusSnapshotter {
    /// Ensure the Nydus daemon for `parent`'s rootfs is mounted, then return
    /// its mountpoint and a snapshot of the underlying meta info. Returns
    /// `Ok(None)` when the parent chain does not include a Nydus meta layer.
    ///
    /// `holder` is the snapshot key on whose behalf the daemon is resolved; the
    /// supervisor registers it idempotently, so repeated `Mounts` RPCs for a
    /// key cannot inflate the daemon refcount. A `stamp` checked when the
    /// holder was prepared names the daemon without listing containerd's
    /// images again (the image the container came from cannot change); any
    /// other resolution lists them and stamps the holder.
    async fn resolve_nydus_mount(
        &self,
        parent: &str,
        labels: &HashMap<String, String>,
        holder: &str,
        stamp: Option<&Stamp<'_>>,
    ) -> Result<Option<(NydusMetaInfo, PathBuf)>, SnapshotterError> {
        let store = self.store.as_ref();
        let Some((meta_key, bootstrap)) = self
            .overlay
            .nydus_meta_layer(store, parent)
            .map_err(|e| SnapshotterError::internal(format!("{e:#}")))?
        else {
            return Ok(None);
        };
        // Per-image driver override from the `nydus-fs-driver` label.
        let driver_override = driver_override_from_labels(labels);
        let meta = match stamp {
            Some(stamp) if stamp.checked && stamp.bootstrap == bootstrap.to_str() => {
                NydusMetaInfo {
                    image_ref: stamp.image_ref.to_string(),
                    bootstrap,
                }
            }
            _ => {
                // `nydus_meta_info` names the meta layer's image from the memo
                // of which images claim it. List containerd's images first, so
                // an image pulled or removed since the last lookup cannot
                // decide it; without a current listing nothing is served.
                if let (Some(namespace), Some(lookup)) = (
                    namespace_of_key(&meta_key),
                    self.overlay.containerd_lookup(),
                ) && let Err(e) = lookup.refresh(namespace).await
                {
                    warn!(meta_key, error = %format_args!("{e:#}"), "containerd image claims unknown; not serving the nydus image");
                    return Err(SnapshotterError::unavailable(format!(
                        "list containerd images for nydus meta layer {meta_key}: {e:#}"
                    )));
                }
                let Some(meta) = self
                    .overlay
                    .nydus_meta_info(store, parent, MetaUse::Serve)
                    .map_err(|e| grpc_error(&e))?
                else {
                    return Ok(None);
                };
                meta
            }
        };
        let handle = self
            .supervisor
            .ensure_instance(&meta.image_ref, &meta.bootstrap, holder, driver_override)
            .await
            .map_err(|e| {
                warn!(image_ref = %meta.image_ref, error = %e, "failed to start nydus daemon");
                grpc_error(&e)
            })?;
        if !stamp.is_some_and(|s| s.checked) {
            self.stamp_daemon_ref_label(holder, &meta.image_ref, &meta.bootstrap);
        }
        let mountpoint = handle.mountpoint().to_path_buf();
        Ok(Some((meta, mountpoint)))
    }

    /// The claimant of `parent`'s chain in its namespace whose images a
    /// container-rootfs prepare may serve image-specific content for (see
    /// [`sole_chain_claimant`]). `None` when no such serving is enabled.
    async fn chain_claimant(&self, parent: &str) -> Option<Claimant> {
        let features = &self.config.snapshotter.features;
        if self.auto_zran.is_none() && !features.dual_index_detect && !features.referrer_detect {
            return None;
        }
        let namespace = namespace_of_key(parent)?;
        let chain = parent_chain_digest(parent)?;
        match self
            .containerd_lookup
            .as_ref()?
            .lookup(namespace, chain)
            .await
        {
            Ok(claim) => sole_chain_claimant(chain, claim, &self.metrics),
            Err(e) => {
                // Logged rather than collapsed into a miss: without an image
                // auto-accel routing and capture are off, and this is the
                // only signal that the lookup pipeline itself is broken.
                warn!(chain, parent, error = %format_args!("{e:#}"), "containerd image claims unknown; serving the plain overlay");
                None
            }
        }
    }

    /// The daemons snapshot `key` holds a reference on: the one its checked
    /// stamp names, else (a snapshot prepared by an earlier release) the nydus
    /// meta layer in its parent chain and the image its stamp names.
    fn daemon_holds(&self, key: &str) -> Vec<String> {
        let store = self.store.as_ref();
        let info = match store.stat(key) {
            Ok(info) => info,
            // No row, nothing held.
            Err(e) if matches!(e.downcast_ref(), Some(StoreError::NotFound(_))) => {
                return Vec::new();
            }
            Err(e) => {
                warn!(key, error = %e, "snapshot stat failed; a daemon release may be missed");
                self.metrics.record_daemon_release_missing();
                return Vec::new();
            }
        };
        let stamp = stamp_of(&info.labels);
        if let Some(stamp) = stamp.as_ref().filter(|s| s.checked) {
            return vec![stamp.image_ref.to_string()];
        }
        let mut holds = Vec::new();
        if let Some(parent) = info.parent.as_deref() {
            match self
                .overlay
                .nydus_meta_info(store, parent, MetaUse::Account)
            {
                Ok(meta) => holds.extend(meta.map(|meta| meta.image_ref)),
                Err(e) => {
                    warn!(key, error = %e, "daemon resolution failed; a daemon release may be missed");
                    self.metrics.record_daemon_release_missing();
                }
            }
        }
        if let Some(stamp) = stamp
            && !holds.iter().any(|h| h == stamp.image_ref)
        {
            holds.push(stamp.image_ref.to_string());
        }
        holds
    }

    /// Count and log a snapshot refused because its parent chain stacks on
    /// a nydus data layer nothing vouches for (see
    /// `OverlayEngine::validate_parent`). The pull or container start fails
    /// until the image that committed that layer is removed.
    fn note_refused_chain(&self, e: &anyhow::Error) {
        if let Some(ChainError::UnappliedDataLayer { chain, layer }) = e.downcast_ref() {
            warn!(
                chain,
                layer,
                "refused a snapshot on an unapplied nydus data layer; remove the image that committed it to pull images sharing the chain"
            );
            self.metrics.record_unapplied_chain_refused();
        }
    }

    /// Release the references `key` held, once its row is gone from the store.
    async fn release_daemon_holds(&self, key: &str, holds: &[String]) {
        for image_ref in holds {
            if let Err(e) = self.supervisor.release(image_ref, key).await {
                warn!(image_ref, error = %e, "failed to release nydus daemon refcount");
            }
        }
        // Shrink tracer state with the snapshot that attached it (no-op for
        // keys that never attached).
        self.access_tracer.detach_holder(key);
    }

    /// Stamp `image_ref` into the [`labels::NYDUS_DAEMON_IMAGE_REF`] label of
    /// snapshot `key`, so `remove(key)` can release the daemon reference the
    /// key acquired, `bootstrap` into [`labels::NYDUS_DAEMON_BOOTSTRAP`], so
    /// `mounts(key)` only reuses a daemon serving the same content, and
    /// [`labels::NYDUS_DAEMON_CHECKED`]: callers stamp only an image checked
    /// to claim the snapshot's chain. Best-effort: on failure the daemon stays
    /// referenced and a warning is logged.
    fn stamp_daemon_ref_label(&self, key: &str, image_ref: &str, bootstrap: &Path) {
        use crate::source::labels::{
            NYDUS_DAEMON_BOOTSTRAP, NYDUS_DAEMON_CHECKED, NYDUS_DAEMON_IMAGE_REF,
            NYDUS_DAEMON_LABEL_PREFIX,
        };
        let store = self.store.as_ref();
        let merged = store.stat(key).map(|info| {
            let mut labels: Vec<(String, String)> = info
                .labels
                .into_iter()
                .filter(|(k, _)| !k.starts_with(NYDUS_DAEMON_LABEL_PREFIX))
                .collect();
            labels.push((NYDUS_DAEMON_IMAGE_REF.to_string(), image_ref.to_string()));
            labels.push((
                NYDUS_DAEMON_BOOTSTRAP.to_string(),
                bootstrap.display().to_string(),
            ));
            labels.push((NYDUS_DAEMON_CHECKED.to_string(), "true".to_string()));
            labels
        });
        let result = merged.and_then(|labels| store.update(key, &labels));
        if let Err(e) = result {
            warn!(
                key,
                image_ref,
                error = %e,
                "failed to stamp daemon-ref label; daemon release on remove() will miss this key"
            );
        }
    }

    /// Resolve a sidecar-backed auto-accel mount for `image_ref` if one is
    /// present in containerd's content store (locally produced or
    /// spegel-mirrored). Returns the daemon mountpoint to substitute for the
    /// overlay mount plus the bootstrap it serves, or `Ok(None)` when no
    /// sidecar exists or auto-accel is disabled — the caller falls back to
    /// overlay. So is a sidecar of other content than `identity` names (the
    /// tag now points at another image).
    ///
    /// Distinct from `resolve_nydus_mount` (which handles tag-of-image-was-
    /// converted nydus-meta layers) because the auto-accel path uses a
    /// localfs+fanotify daemon over symlinked gzip layers, not a registry
    /// FUSE/RAFS mount.
    /// Count the unpacks of `unpacked` (taking `took`) as ones a lazy commit could have skipped
    /// for `image_ref`, with their extracted bytes measured off the request path.
    fn count_skip_unpack_candidate(&self, image_ref: &str, took: Duration, unpacked: Vec<String>) {
        let (overlay, store, image_ref) = (
            self.overlay.clone(),
            Arc::clone(&self.store),
            image_ref.to_string(),
        );
        compio::runtime::spawn(async move {
            let layers = unpacked.len();
            let bytes = blocking::unblock(move || {
                unpacked
                    .iter()
                    .filter_map(|key| overlay.usage(&store, key).ok())
                    .map(|(size, _)| size.max(0) as u64)
                    .sum::<u64>()
            })
            .await;
            crate::unpack_shadow::add_candidate(took, bytes);
            info!(
                image_ref,
                layers,
                unpack_seconds = took.as_secs_f64(),
                bytes,
                "skip-unpack candidate: the sidecar was resolvable right after the unpack"
            );
        })
        .detach();
    }

    async fn resolve_auto_accel_mount(
        &self,
        image_ref: &str,
        holder: &str,
        identity: AccelIdentity<'_>,
    ) -> Result<Option<(PathBuf, PathBuf)>, SnapshotterError> {
        let (Some(discovery), Some(lookup), Some(content_root)) = (
            self.auto_accel_discovery.as_ref(),
            self.containerd_lookup.as_ref(),
            self.containerd_content_root.as_ref(),
        ) else {
            return Ok(None);
        };
        let info = match lookup.manifest_info(image_ref, content_root).await {
            Ok(info) => info,
            Err(e) => {
                debug!(image_ref, error = %e, "auto-accel manifest_info failed; falling back to overlay");
                return Ok(None);
            }
        };
        if let AccelIdentity::Parent(parent) = identity
            && !image_is_parent(&info.chain_id, parent)
        {
            debug!(
                image_ref,
                parent,
                image_chain = %info.chain_id,
                "auto-accel image ref points at other content than the parent; falling back to overlay"
            );
            return Ok(None);
        }
        // Held until the daemon is up or failed, so the sidecar sweep sees it starting.
        let Some(slug) = crate::auto_accel_sidecar::slug_for_digest(&info.manifest_digest) else {
            debug!(image_ref, manifest = %info.manifest_digest, "auto-accel needs a sha256 manifest digest; falling back to overlay");
            return Ok(None);
        };
        let hold = self.supervisor.hold_accel_work_dir(&slug);
        let in_use = async || self.supervisor.accel_work_dir_used_by_others(&hold).await;
        let staged = match discovery.resolve(&info.manifest_digest, in_use).await {
            Ok(Some(s)) => s,
            Ok(None) => {
                // No sidecar for this manifest. If the ref previously resolved
                // to different content (tag repoint), clear the per-ref
                // conversion dedupe + tracer skip so the new content gets
                // converted and captured instead of staying suppressed until a
                // snapshotter restart.
                if let Some(manager) = self.auto_zran.as_ref()
                    && manager.note_sidecar_missing(image_ref, &info.manifest_digest)
                {
                    self.access_tracer.clear_image_skip(image_ref);
                }
                return Ok(None);
            }
            Err(e) => {
                warn!(image_ref, error = %e, "auto-accel discovery failed; falling back to overlay");
                return Ok(None);
            }
        };
        if let AccelIdentity::Bootstrap(b) = identity
            && b != staged.bootstrap
        {
            debug!(
                image_ref,
                staged = %staged.bootstrap.display(),
                "auto-accel sidecar now serves other content than the snapshot; falling back to overlay"
            );
            return Ok(None);
        }
        // Daemon start failure is NON-FATAL: the sidecar mount is an
        // optimization, never a requirement. Failing the prepare would wedge
        // pods in CreateContainerError loops on hosts where the fanotify
        // daemon cannot come up; falling back to overlay keeps the pod
        // scheduling while the warn (with the full error chain) tells the
        // operator why acceleration is off.
        let handle = match self
            .supervisor
            .ensure_instance_local(image_ref, &staged.bootstrap, &staged.backend_dir, holder)
            .await
        {
            Ok(handle) => handle,
            Err(e) => {
                warn!(
                    image_ref,
                    error = format!("{e:#}"),
                    "auto-accel fanotify daemon failed to start; falling back to overlay"
                );
                return Ok(None);
            }
        };
        debug!(
            image_ref,
            mountpoint = %handle.mountpoint().display(),
            "auto-accel mount ready"
        );
        Ok(Some((handle.mountpoint().to_path_buf(), staged.bootstrap)))
    }

    /// Daemon mountpoint for a snapshot `prepare()` routed to a daemon without
    /// a nydus meta layer in its chain (auto-accel or published-nydus
    /// serving), which recorded the serving image in its stamp. containerd
    /// starts the task from `Mounts(key)`, so this must return the same daemon
    /// mount `prepare()` did.
    ///
    /// A stamp without the checked mark was written by a release that did not
    /// check the image against the chain's claimants: it is used only while
    /// the stamped image's repository is the sole claimant of `parent`'s chain.
    ///
    /// Only a daemon serving the stamped `bootstrap` is used: the image ref is
    /// usually a tag, and a daemon for its current content may serve another
    /// manifest than the one this snapshot's chain was built from. The live
    /// daemon is reused (held once per key); a daemon that is gone is
    /// restarted through the auto-accel route when its sidecar still stages
    /// the same bootstrap. `Ok(None)` falls back to the plain overlay, which
    /// always carries the snapshot's own image content, unaccelerated.
    async fn resolve_stamped_daemon_mount(
        &self,
        parent: &str,
        stamp: &Stamp<'_>,
        key: &str,
    ) -> Result<Option<PathBuf>, SnapshotterError> {
        let image_ref = stamp.image_ref;
        let Some(bootstrap) = stamp.bootstrap.map(Path::new) else {
            warn!(
                key,
                image_ref,
                "daemon-routed snapshot has no bootstrap stamp; serving the plain overlay"
            );
            return Ok(None);
        };
        if !stamp.checked {
            let namespace = namespace_of_key(parent);
            let chain = parent_chain_digest(parent);
            let claim = match (namespace, chain, self.containerd_lookup.as_ref()) {
                (Some(namespace), Some(chain), Some(lookup)) => {
                    lookup.lookup(namespace, chain).await.ok()
                }
                _ => None,
            };
            if !matches!(&claim, Some(Claim::One(c)) if c.admits(image_ref)) {
                warn!(
                    key,
                    image_ref,
                    ?claim,
                    "stamped image is not the sole claimant of the snapshot's chain; serving the plain overlay"
                );
                return Ok(None);
            }
            self.stamp_daemon_ref_label(key, image_ref, bootstrap);
        }
        if let Some(handle) = self
            .supervisor
            .acquire_live_instance(image_ref, Some(bootstrap), key)
            .await
        {
            return Ok(Some(handle.mountpoint().to_path_buf()));
        }
        let restarted = self
            .resolve_auto_accel_mount(image_ref, key, AccelIdentity::Bootstrap(bootstrap))
            .await?
            .map(|(mountpoint, _)| mountpoint);
        if restarted.is_none() {
            warn!(
                key,
                image_ref,
                bootstrap = %bootstrap.display(),
                "no daemon serves this snapshot's content; serving the plain overlay"
            );
        }
        Ok(restarted)
    }

    /// Serve a published nydus image for `image_ref` (`repo@digest` of a
    /// record target): a nydus entry of that index or a trusted referrer of
    /// that digest. On a hit the bootstrap is fetched and digest-verified
    /// (`materialize_bootstrap_blocking`, which also enforces the trust policy
    /// and blob binding) and mounted via the shared `ensure_instance` path,
    /// whose registry backend serves every data blob on demand. Returns the
    /// daemon mountpoint and the bootstrap.
    ///
    /// Best-effort and NON-FATAL: every detection / trust / auth / network /
    /// materialize / daemon-start failure logs one warning and returns `None`,
    /// so a pod is NEVER blocked on this. Runs off the gRPC runtime (cyper is
    /// `!Send`) via the `*_blocking` helpers; detection results are cached
    /// per image ref and the bootstrap is cached on disk.
    async fn resolve_published_nydus_mount(
        &self,
        image_ref: &str,
        key: &str,
    ) -> Option<(PathBuf, PathBuf)> {
        use crate::source::referrer::ImageType;
        let info = match crate::source::referrer::detect_referrer_blocking(image_ref, &self.config)
            .await
        {
            Ok(info) => info,
            Err(e) => {
                debug!(image = %image_ref, error = %e, "referrer detection failed; falling through to overlay");
                return None;
            }
        };
        match info.image_type {
            ImageType::NydusRafs => {}
            ImageType::OciBlockDevice => {
                info!(
                    image = %image_ref,
                    fs_driver_hint = info.fs_driver_hint.as_deref().unwrap_or("<none>"),
                    "OCI block-device image detected via OCI referrers; serving not yet wired (see B4b)"
                );
                return None;
            }
            ImageType::StandardOci => {
                debug!(image = %image_ref, "referrer detection: standard OCI image (no nydus optimization)");
                return None;
            }
        }
        let Some(bootstrap_digest) = info.bootstrap_digest.clone() else {
            warn!(
                image = %image_ref,
                "published nydus image detected but it carried no bootstrap digest; falling back to overlay"
            );
            return None;
        };
        // `materialize_bootstrap_blocking` blocks its thread on the compio
        // HTTP runtime; offload it so the gRPC reactor is never blocked and no
        // `block_on` nests inside the running runtime.
        let materialized = {
            let image_ref = image_ref.to_string();
            let info = info.clone();
            let config = self.config.clone();
            let root = self.config.snapshotter.root.clone();
            blocking::unblock(move || {
                crate::source::referrer::materialize_bootstrap_blocking(
                    &image_ref, &info, &config, &root,
                )
            })
            .await
        };
        let bootstrap = match materialized {
            Ok(bootstrap) => bootstrap,
            Err(e) => {
                warn!(
                    image = %image_ref,
                    manifest = %bootstrap_digest,
                    error = format!("{e:#}"),
                    "published nydus bootstrap not served; falling back to overlay"
                );
                return None;
            }
        };
        // A published nydus image may pin its serving driver via the
        // referrer's `nydus-fs-driver` annotation (e.g. a tarfs/dm-verity
        // image).
        let driver_override = info
            .fs_driver_hint
            .as_deref()
            .and_then(crate::config::FsDriverType::from_hint);
        match self
            .supervisor
            .ensure_instance(image_ref, &bootstrap, key, driver_override)
            .await
        {
            Ok(handle) => {
                let mountpoint = handle.mountpoint().to_path_buf();
                info!(
                    image = %image_ref,
                    manifest = %bootstrap_digest,
                    referrer_subject = info.referrer_subject.as_deref().unwrap_or("<own index>"),
                    mountpoint = %mountpoint.display(),
                    "serving published nydus image"
                );
                Some((mountpoint, bootstrap))
            }
            Err(e) => {
                warn!(
                    image = %image_ref,
                    error = format!("{e:#}"),
                    "published nydus daemon failed to start; falling back to overlay"
                );
                None
            }
        }
    }

    fn rewrite_mounts_with_daemon(
        &self,
        key: &str,
        daemon_mountpoint: &Path,
        readonly: bool,
    ) -> Vec<snapshots::api::types::Mount> {
        vec![
            self.overlay
                .mount_with_daemon(key, daemon_mountpoint, readonly),
        ]
    }
}

#[snapshots::tonic::async_trait]
impl snapshots::Snapshotter for NydusSnapshotter {
    type Error = SnapshotterError;
    type InfoStream = Pin<Box<dyn Stream<Item = Result<Info, Self::Error>> + Send>>;

    async fn stat(&self, key: String) -> Result<Info, Self::Error> {
        let timer = self.metrics.start_snapshot_operation("stat");
        let result = async {
            debug!(key, "stat snapshot");
            let store = self.store.as_ref();
            store.stat(&key).map(info_to_snapshots).map_err(|e| {
                debug!(key, error = %e, "stat snapshot failed");
                grpc_error(&e)
            })
        }
        .await;
        timer.finish(snapshot_status_label(&result));
        result
    }

    async fn update(
        &self,
        info: Info,
        fieldpaths: Option<Vec<String>>,
    ) -> Result<Info, Self::Error> {
        let timer = self.metrics.start_snapshot_operation("update");
        let result = async {
            info!(name = %info.name, fieldpaths = ?fieldpaths, labels = ?info.labels, "update snapshot");
            let store = self.store.as_ref();

            // Honor containerd's field-mask. An absent or empty mask replaces
            // all labels (containerd's proxy always sends a mask, empty for
            // "all"); a bare `labels` path does the same; `labels.<key>` paths
            // merge only those keys, preserving every other existing label so a
            // masked update never clobbers containerd's GC-root labels.
            let mask = match fieldpaths.as_deref() {
                None | Some([]) => LabelMask::ReplaceAll,
                Some(paths) => parse_label_mask(paths).map_err(|path| {
                    warn!(name = %info.name, %path, "update snapshot: unsupported fieldpath");
                    SnapshotterError::invalid_argument(format!(
                        "cannot update {path:?} field on snapshot {:?}",
                        info.name
                    ))
                })?,
            };

            // Stat up front on BOTH mask paths so a missing snapshot always
            // answers NotFound (containerd's expectation), not Internal — the
            // merge path needs the existing labels anyway, and the replace-all
            // path needs the existence check for a consistent status code.
            //
            // This stat + the store.update below is a read-then-write TOCTOU. It
            // is safe only because containerd serializes RPCs per snapshot key,
            // so no concurrent update can race between the two calls.
            let existing = store.stat(&info.name).map_err(|e| {
                warn!(name = %info.name, error = %e, "update snapshot: stat failed");
                grpc_error(&e)
            })?;

            // Only this snapshotter writes its stamp labels: an update drops
            // them from the call, as containerd drops labels a backend does not
            // own, and keeps the snapshot's own. containerd's metadata store
            // replays a snapshot's caller labels on every update, so refusing
            // them would fail every later update of that snapshot.
            use crate::source::labels::{NYDUS_DAEMON_LABEL_PREFIX, strip_daemon_labels};
            let mut incoming = info.labels.clone();
            strip_daemon_labels(&mut incoming);
            let new_labels = match mask {
                LabelMask::ReplaceAll => {
                    let stamps = existing
                        .labels
                        .iter()
                        .filter(|(k, _)| k.starts_with(NYDUS_DAEMON_LABEL_PREFIX));
                    incoming.extend(stamps.map(|(k, v)| (k.clone(), v.clone())));
                    incoming
                }
                LabelMask::Merge(mut keys) => {
                    keys.retain(|k| !k.starts_with(NYDUS_DAEMON_LABEL_PREFIX));
                    merge_labels(&existing.labels, &incoming, &keys)
                }
            };

            let labels: Vec<(String, String)> = new_labels.into_iter().collect();
            store.update(&info.name, &labels).map_err(|e| {
                warn!(name = %info.name, error = %e, "update snapshot failed");
                grpc_error(&e)
            })?;
            // Re-fetch the updated info (with the bumped updated_at the store sets).
            store.stat(&info.name).map(info_to_snapshots).map_err(|e| {
                warn!(name = %info.name, error = %e, "stat updated snapshot failed");
                grpc_error(&e)
            })
        }
        .await;
        timer.finish(snapshot_status_label(&result));
        result
    }

    async fn usage(&self, key: String) -> Result<Usage, Self::Error> {
        let timer = self.metrics.start_snapshot_operation("usage");
        let result = async {
            debug!(key, "usage snapshot");
            // Full recursive stat walk of the snapshot tree — offload it so a
            // large snapshot cannot stall the shared gRPC reactor thread.
            let overlay = self.overlay.clone();
            let store = Arc::clone(&self.store);
            let walk_key = key.clone();
            let (size, inodes) = blocking::unblock(move || overlay.usage(&store, &walk_key))
                .await
                .map_err(|e| {
                    warn!(key, error = %e, "usage snapshot failed");
                    grpc_error(&e)
                })?;
            Ok(Usage { inodes, size })
        }
        .await;
        timer.finish(snapshot_status_label(&result));
        result
    }

    async fn mounts(&self, key: String) -> Result<Vec<snapshots::api::types::Mount>, Self::Error> {
        let timer = self.metrics.start_snapshot_operation("mounts");
        let result = async {
            debug!(key, "mounts snapshot");
            let store = self.store.as_ref();
            let info = store.stat(&key).map_err(|e| grpc_error(&e))?;
            let readonly = info.kind == "kind_view";
            let parent = info.parent.clone().unwrap_or_default();
            let labels = info.labels.clone();

            let stamp = stamp_of(&labels);
            if let Some((_, daemon_mnt)) = self
                .resolve_nydus_mount(&parent, &labels, &key, stamp.as_ref())
                .await?
            {
                return Ok(self.rewrite_mounts_with_daemon(&key, &daemon_mnt, readonly));
            }
            // A committed snapshot can inherit the stamp but has no mounts;
            // the overlay engine answers it below.
            if info.kind != "kind_committed"
                && let Some(stamp) = stamp.as_ref()
                && let Some(daemon_mnt) = self
                    .resolve_stamped_daemon_mount(&parent, stamp, &key)
                    .await?
            {
                return Ok(self.rewrite_mounts_with_daemon(&key, &daemon_mnt, readonly));
            }

            self.overlay.mounts(store, &key).map_err(|e| {
                warn!(key, error = %e, "mounts snapshot failed");
                grpc_error(&e)
            })
        }
        .await;
        timer.finish(snapshot_status_label(&result));
        result
    }

    async fn prepare(
        &self,
        key: String,
        parent: String,
        labels: HashMap<String, String>,
    ) -> Result<Vec<snapshots::api::types::Mount>, Self::Error> {
        let timer = self.metrics.start_snapshot_operation("prepare");
        let mut labels = labels;
        crate::source::labels::strip_daemon_labels(&mut labels);
        let result = async {
            info!(
                %key,
                %parent,
                ?labels,
                "prepare snapshot"
            );
            let store = self.store.as_ref();
            let outcome = self
                .overlay
                .prepare(store, &key, &parent, &labels)
                .map_err(|e| {
                    warn!(key, parent, error = %e, "prepare snapshot failed");
                    self.note_refused_chain(&e);
                    grpc_error(&e)
                })?;

            match outcome {
                // containerd's unpacker applies a layer onto these mounts and
                // commits the result as a chain every image with it shares,
                // so they are always the plain overlay of the parent chain.
                // Their labels come from the image manifest being pulled.
                PrepareOutcome::Mounts(mounts) if is_unpack(&labels) => {
                    crate::unpack_shadow::unpack_prepared(
                        &key,
                        labels.keys().any(|k| k.starts_with(CRI_LABEL_PREFIX)),
                    );
                    Ok(mounts)
                }
                PrepareOutcome::Mounts(mounts) => {
                    let (unpack_took, unpacked) = crate::unpack_shadow::take_chain(store, &parent);
                    if let Some((_, daemon_mnt)) =
                        self.resolve_nydus_mount(&parent, &labels, &key, None).await?
                    {
                        debug!(key, parent, mountpoint = %daemon_mnt.display(), "prepared nydus rootfs");
                        return Ok(self.rewrite_mounts_with_daemon(&key, &daemon_mnt, false));
                    }
                    // Name the image for this prepare. containerd's CRI plugin
                    // sends no image label on the container rootfs prepare,
                    // and an image ref in a call's labels is whatever its
                    // sender chose, so the image comes from the chain's
                    // claimants in the parent's namespace
                    // (`sole_chain_claimant`).
                    let claimant = self.chain_claimant(&parent).await;
                    // Auto-accel (sidecars, conversion, capture) works on the
                    // configured containerd namespace's images.
                    let accel_image = claimant
                        .as_ref()
                        .filter(|_| {
                            namespace_of_key(&parent)
                                == Some(self.config.snapshotter.containerd.namespace.as_str())
                        })
                        .map(|c| c.image_ref().to_string());

                    // Auto-accel routing: if a sidecar artifact exists for
                    // this image in containerd's content store (locally
                    // produced or spegel-mirrored), substitute a
                    // localfs+fanotify daemon mount for the overlay. The
                    // original gzip layers stay where they are; the daemon
                    // serves them on demand from the merged bootstrap.
                    if let Some(image_ref) = accel_image.as_deref()
                        && let Some((daemon_mnt, bootstrap)) =
                            self.resolve_auto_accel_mount(image_ref, &key, AccelIdentity::Parent(&parent)).await?
                    {
                        info!(key, parent, image_ref, mountpoint = %daemon_mnt.display(), "prepared auto-accel rootfs");
                        if !unpacked.is_empty() {
                            self.count_skip_unpack_candidate(image_ref, unpack_took, unpacked);
                        }
                        // No nydus meta layer exists in this chain for remove()
                        // to find the daemon by — record it on the snapshot.
                        self.stamp_daemon_ref_label(&key, image_ref, &bootstrap);
                        return Ok(self.rewrite_mounts_with_daemon(&key, &daemon_mnt, false));
                    }

                    // Published nydus images: a nydus entry of the image's own
                    // index (`features.dual_index_detect`, default on) or an
                    // OCI referrer artifact (`features.referrer_detect`, default
                    // off, served only when `[snapshotter.referrer_trust]`
                    // accepts its cosign signature -- see `source::trust`).
                    // Each claiming image is looked up by its record target
                    // (`repo@digest`), whose index containerd holds, so a tag
                    // repointed in the registry cannot choose the content.
                    let features = &self.config.snapshotter.features;
                    if (features.referrer_detect || features.dual_index_detect)
                        && let Some(claimant) = claimant.as_ref()
                    {
                        for image in &claimant.images {
                            let image_ref = format!("{}@{}", claimant.repository, image.target);
                            if let Some((mountpoint, bootstrap)) =
                                self.resolve_published_nydus_mount(&image_ref, &key).await
                            {
                                // Like the auto-accel branch: no meta layer for
                                // remove() to find the daemon by.
                                self.stamp_daemon_ref_label(&key, &image_ref, &bootstrap);
                                return Ok(self.rewrite_mounts_with_daemon(&key, &mountpoint, false));
                            }
                        }
                    }

                    // Two-stage auto-accel, stage 1: no sidecar exists yet, so
                    // enqueue the BASE conversion immediately (empty prefetch →
                    // a fully servable sidecar). This is a non-blocking channel
                    // push; prepare NEVER awaits conversion and still returns the
                    // overlay mounts below. The worker uploads the base sidecar
                    // ASAP so peers requesting this image early can fetch it,
                    // instead of waiting the full pod-start + tracer-settle
                    // (5-60s) + convert window and hitting NotFound → overlay.
                    if let (Some(manager), Some(image_ref)) =
                        (self.auto_zran.as_ref(), accel_image.as_deref())
                    {
                        manager.try_enqueue_base(image_ref);
                    }

                    // Auto-accel capture (stage 2 trigger): attach the tracer to
                    // EVERY lowerdir of the chain (event attribution is by
                    // mount-root prefix — see `all_lowerdirs`) and let it record
                    // reads during pod startup. On settle the OPTIMIZE stage
                    // runs (reusing stage 1's work dir) and re-uploads the
                    // optimized sidecar that the next pod (or peer node) picks
                    // up via the resolve_auto_accel_mount branch above. The
                    // snapshot key is the holder so remove() shrinks tracer
                    // state via detach_holder.
                    if let Some(image_ref) = accel_image {
                        for image_root in all_lowerdirs(&mounts) {
                            if let Err(e) =
                                self.access_tracer.attach(&image_ref, &image_root, &key)
                            {
                                debug!(image = %image_ref, root = %image_root.display(), error = %e, "access_tracer attach failed");
                            }
                        }
                    }
                    debug!(key, parent, mounts = mounts.len(), "prepared snapshot");
                    Ok(mounts)
                }
                PrepareOutcome::AlreadyExists {
                    target,
                    commit_labels,
                } => {
                    info!(
                        %key,
                        %target,
                        "nydus blob layer; committing target and returning AlreadyExists"
                    );
                    if let Err(e) = self.overlay.commit(store, &target, &key, &commit_labels) {
                        if matches!(e.downcast_ref(), Some(StoreError::AlreadyExists(_))) {
                            // Re-prepare of an already-committed target. Drop the
                            // active row we just created so it doesn't leak.
                            if let Err(cleanup) = self.overlay.remove(store, &key) {
                                warn!(%key, error = %cleanup, "failed to clean up active snapshot after idempotent re-prepare");
                            }
                        } else {
                            warn!(%key, %target, error = %e, "commit of nydus blob target failed");
                            return Err(grpc_error(&e));
                        }
                    }
                    Err(SnapshotterError::already_exists(format!(
                        "target snapshot {target}"
                    )))
                }
            }
        }
        .await;
        timer.finish(snapshot_status_label(&result));
        result
    }

    async fn view(
        &self,
        key: String,
        parent: String,
        labels: HashMap<String, String>,
    ) -> Result<Vec<snapshots::api::types::Mount>, Self::Error> {
        let mut labels = labels;
        crate::source::labels::strip_daemon_labels(&mut labels);
        let timer = self.metrics.start_snapshot_operation("view");
        let result = async {
            debug!(key, parent, "view snapshot");
            let store = self.store.as_ref();
            let mounts = self
                .overlay
                .view(store, &key, &parent, &labels)
                .inspect(|mounts| {
                    debug!(key, parent, mounts = mounts.len(), "created view snapshot")
                })
                .map_err(|e| {
                    warn!(key, parent, error = %e, "view snapshot failed");
                    self.note_refused_chain(&e);
                    grpc_error(&e)
                })?;

            if let Some((_, daemon_mnt)) = self
                .resolve_nydus_mount(&parent, &labels, &key, None)
                .await?
            {
                return Ok(self.rewrite_mounts_with_daemon(&key, &daemon_mnt, true));
            }
            Ok(mounts)
        }
        .await;
        timer.finish(snapshot_status_label(&result));
        result
    }

    async fn commit(
        &self,
        name: String,
        key: String,
        labels: HashMap<String, String>,
    ) -> Result<(), Self::Error> {
        let mut labels = labels;
        crate::source::labels::strip_daemon_labels(&mut labels);
        let timer = self.metrics.start_snapshot_operation("commit");
        let result = async {
            info!(name, key, ?labels, "commit snapshot");
            // Commit consumes the active key, so no remove(key) will ever
            // release what it held.
            let holds = self.daemon_holds(&key);
            let (overlay, store) = (self.overlay.clone(), Arc::clone(&self.store));
            let (commit_name, commit_key) = (name.clone(), key.clone());
            blocking::unblock(move || overlay.commit(&store, &commit_name, &commit_key, &labels))
                .await
                .map_err(|e| {
                    warn!(name, key, error = %e, "commit snapshot failed");
                    grpc_error(&e)
                })?;
            debug!(name, key, "committed snapshot");
            crate::unpack_shadow::committed(&name, &key);
            self.release_daemon_holds(&key, &holds).await;
            Ok(())
        }
        .await;
        timer.finish(snapshot_status_label(&result));
        result
    }

    async fn remove(&self, key: String) -> Result<(), Self::Error> {
        let timer = self.metrics.start_snapshot_operation("remove");
        let result = async {
            debug!(key, "remove snapshot");
            let holds = self.daemon_holds(&key);
            {
                // remove_dir_all over an arbitrarily large snapshot tree —
                // never inline on the shared gRPC reactor thread.
                let overlay = self.overlay.clone();
                let store = Arc::clone(&self.store);
                let remove_key = key.clone();
                blocking::unblock(move || overlay.remove(&store, &remove_key))
                    .await
                    .inspect(|_| debug!(key, "removed snapshot"))
                    .map_err(|e| {
                        warn!(key, error = %e, "remove snapshot failed");
                        grpc_error(&e)
                    })?;
            }
            self.release_daemon_holds(&key, &holds).await;
            Ok(())
        }
        .await;
        timer.finish(snapshot_status_label(&result));
        result
    }

    async fn list(
        &self,
        _snapshotter: String,
        filters: Vec<String>,
    ) -> Result<Self::InfoStream, Self::Error> {
        let timer = self.metrics.start_snapshot_operation("list");
        let result = async {
            let store = self.store.as_ref();

            // Parse containerd Walk filters (OR across the vec, AND within each
            // comma-separated string). ANY unsupported filter falls back to the
            // unfiltered list — safe because containerd/ctr post-filter the
            // stream themselves. `None` means no filtering (either no filter was
            // supplied, or the fallback path).
            let exprs = if filters.is_empty() {
                None
            } else {
                match parse_filters(&filters) {
                    Some(exprs) => Some(exprs),
                    None => {
                        warn!(
                            ?filters,
                            "unsupported walk filter; returning unfiltered list"
                        );
                        None
                    }
                }
            };

            let snapshots = store
                .list()
                .map_err(|e| grpc_error(&e))?
                .into_iter()
                .filter(move |info| match &exprs {
                    Some(exprs) => snapshot_matches(info, exprs),
                    None => true,
                })
                .map(|info| Ok(info_to_snapshots(info)));
            Ok(Box::pin(futures::stream::iter(snapshots)) as Self::InfoStream)
        }
        .await;
        timer.finish(snapshot_status_label(&result));
        result
    }

    /// Cleanup RPC. containerd calls this for orphan reclamation; run a single
    /// synchronous reconciler pass (recover daemons, sweep stale daemon dirs,
    /// cache GC, auto-zran debris) rather than the default no-op.
    async fn clear(&self) -> Result<(), Self::Error> {
        let timer = self.metrics.start_snapshot_operation("clear");
        let result = async {
            info!("cleanup RPC: running one-shot reconciler pass");
            self.reconciler.run_once().await.map_err(|e| {
                warn!(error = %e, "cleanup reconciler pass failed");
                grpc_error(&e)
            })
        }
        .await;
        timer.finish(snapshot_status_label(&result));
        result
    }
}

/// Start the gRPC proxy-plugin server on the configured Unix socket.
pub async fn serve(mut config: SnapshotterConfig) -> Result<()> {
    let work_dir = config.snapshotter.cache.work_dir.clone();
    let (probe_results, selected) = crate::probe::probe_and_promote_driver(
        &mut config.snapshotter.fs_drivers,
        config.snapshotter.fs_driver_policy,
        Some(&work_dir),
    );
    crate::probe::spawn_erofs_inode_share_self_test(
        &work_dir,
        config.snapshotter.features.erofs_inode_share,
    );
    for result in &probe_results {
        info!(
            driver = ?result.driver_type,
            available = result.available,
            reason = %result.reason,
            "driver probe result"
        );
    }
    let Some(selected) = selected else {
        anyhow::bail!("no viable filesystem driver found during snapshotter startup");
    };
    info!(driver = ?selected, "selected filesystem driver");
    let store = open_store_for_config(&config)?;
    serve_with_supervisor(
        config.clone(),
        Arc::new(DaemonSupervisor::new(config)),
        store,
    )
    .await
}

/// Create the snapshotter root and its `snapshots/` and `daemons/` subtrees as
/// 0700, and tighten them if they already exist with a wider mode. They hold
/// container upperdirs and mounted image content, including setuid binaries a
/// root container can plant, so other host users must not be able to reach
/// them. Only root needs access: containerd, runc and kubelet all run as root,
/// and an overlay resolves its lowerdirs once at mount time.
fn create_private_dirs(root: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    for dir in [
        root.to_path_buf(),
        root.join("snapshots"),
        root.join("daemons"),
    ] {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .with_context(|| format!("creating {}", dir.display()))?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("restricting {} to 0700", dir.display()))?;
    }
    Ok(())
}

/// Build the snapshot store at the path the config implies. Separate from
/// `serve_with_supervisor` so the binary entry point can open the store before
/// the runtime spawns the server task — that way it can `persist_now()` on a
/// SIGTERM path without reaching into the server task to fish out its handle,
/// which matters because the server task may be cancelled by runtime drop
/// before its inner Drops fire.
pub fn open_store_for_config(config: &SnapshotterConfig) -> Result<Arc<SnapshotStore>> {
    let root = PathBuf::from(&config.snapshotter.root);
    create_private_dirs(&root)?;
    // Runs before READY at startup: opening replays the journal, which has no timeout of its own.
    let step_timeout = config.snapshotter.daemon.startup_timeout()?;
    crate::fdstore::extend_start_timeout(step_timeout);
    let store = Arc::new(SnapshotStore::open(&root.join("metadata.fjall"))?);
    // Import a legacy Go-snapshotter bbolt `metadata.db` (if one sits under
    // the root and the fjall store is fresh) so operators don't have to run
    // `nydus-migrate store` by hand. Logs and degrades on failure; when no
    // legacy db exists this is a single existence check.
    //
    // Stamp imported records with the node's actual resolved driver:
    // `config.snapshotter.fs_drivers.first()`, already reordered to the
    // probed/promoted driver by `probe_and_promote_driver`, which both
    // `serve()` (above) and `containerd-nydus.rs` run before calling this
    // function. The label is
    // non-authoritative (the live mount driver always comes from the node's
    // probed driver, never from a snapshot record; see
    // `migrate::auto_migrate_if_needed`), but a wrong label is still
    // misleading to an operator inspecting the store directly.
    #[cfg(feature = "migrate")]
    {
        let fs_driver = config
            .snapshotter
            .fs_drivers
            .first()
            .map(|driver| match driver.driver_type {
                crate::config::FsDriverType::Fanotify => "fanotify",
                crate::config::FsDriverType::Fusedev => "fusedev",
                crate::config::FsDriverType::Blockdev => "blockdev",
                crate::config::FsDriverType::Tarfs => "tarfs",
            })
            .unwrap_or("fusedev");
        crate::migrate::auto_migrate_at_startup(&root, &store, fs_driver, step_timeout);
    }
    Ok(store)
}

/// Start the gRPC server with a caller-provided supervisor so that the binary
/// entry point can install a SIGTERM handler that shuts the same supervisor
/// down on exit. Callers should pass a config whose filesystem driver list has
/// already been normalized with `probe_and_promote_driver` so all runtime
/// components agree on the active driver.
pub async fn serve_with_supervisor(
    config: SnapshotterConfig,
    supervisor: Arc<DaemonSupervisor>,
    store: Arc<SnapshotStore>,
) -> Result<()> {
    let socket_path = PathBuf::from(&config.snapshotter.address);
    // Before the HTTP API that receives credentials starts serving.
    supervisor.heal_on_auth_updates();

    let cache_gc_policy = CacheGcPolicy::from_config(&config)?;
    let cache_manager = CacheManager::from_config(&config);
    let metrics = Arc::new(SnapshotterMetrics::new());

    // Deprecation notice for the Kubernetes node fan-out. Native Spegel libp2p
    // routing (v0.7.1+) is the default (`peer_discovery = "off"` for every
    // preset); the fan-out is an opt-in resilience fallback scheduled for
    // removal after a production soak of default-off. The code is retained
    // until then — this only warns.
    if config.snapshotter.peer_mirror.peer_discovery()
        == crate::config::PeerDiscoveryMode::Kubernetes
    {
        warn!(
            "peer_discovery = \"kubernetes\" is enabled: the Kubernetes node fan-out is a \
             DEPRECATED resilience fallback. Native Spegel libp2p routing is verified working \
             and is the default (peer_discovery = \"off\"); the fan-out is scheduled for removal \
             after a production soak. Remove the explicit setting to rely on native routing."
        );
    }

    // Optional TCP Prometheus endpoint (opt-in via `[snapshotter.metrics]`).
    // When `listen` is unset this block is skipped and metrics stay UDS-only.
    // When set, a one-route cyper-axum server exposes `GET /metrics` reusing
    // the same `SnapshotterMetrics` renderer as the sysctl UDS endpoint (no
    // metric text is duplicated).
    if let Some(listen) = config.snapshotter.metrics.listen.clone() {
        let metrics = metrics.clone();
        let cache = cache_manager.clone();
        compio::runtime::spawn(async move {
            if let Err(e) = crate::metrics::serve_metrics_tcp(listen, metrics, cache).await {
                warn!(error = %e, "Prometheus metrics TCP endpoint exited unexpectedly");
            }
        })
        .detach();
    }

    // Auto-accel: build the access tracer and conversion deps. The tracer is
    // built unconditionally but becomes a no-op when
    // `auto_zran.capture.enable = false` so prepare() can call its attach()
    // without a branch. The `AutoZranManager` (conversion worker) only spins
    // up when `auto_zran.enable = true`.
    let profile_store = crate::prefetch_profile::PrefetchProfileStore::from_cache_root(
        &config.snapshotter.cache.work_dir,
    );
    let access_tracer = crate::access_tracer::AccessTracer::start(
        config.snapshotter.auto_zran.capture.clone(),
        profile_store,
        None, // back-filled below once AutoZranManager exists
    );
    let content_store =
        crate::content_store::ContentStoreClient::new(&config.snapshotter.containerd)
            .context("connect to containerd content store")?;
    // The one record of which images claim which chains, shared by every
    // consumer so none answers from a memo another has not refreshed. Serving
    // a nydus meta layer reads it whatever auto_zran says. gRPC-backed: image
    // walks go over Images.List + Content.Read, never by spawning crictl/ctr
    // per image — a CLI walk takes ~80 s per refresh on a loaded node and
    // head-of-line-blocks every other snapshotter call.
    let containerd_lookup = Arc::new(crate::containerd_lookup::ContainerdLookup::new(
        content_store.clone(),
    ));
    let (auto_zran, auto_accel_discovery, containerd_lookup_for_discovery, content_store_for_recon) =
        if config.snapshotter.auto_zran.enable {
            let discovery = crate::auto_accel_sidecar::AutoAccelDiscovery::new(
                content_store.clone(),
                &config.snapshotter.root,
                &config.snapshotter.peer_mirror,
            );
            let deps = crate::auto_zran::ConversionDeps {
                content_store: content_store.clone(),
                containerd: config.snapshotter.containerd.clone(),
                containerd_lookup: containerd_lookup.clone(),
                access_tracer: access_tracer.clone(),
                layer_backfill: crate::containerd_transfer::LayerBackfill::new(
                    &config.snapshotter.containerd,
                    content_store.clone(),
                ),
                sidecar_locator: discovery.locator.clone(),
            };
            let auto_zran = AutoZranManager::start(&config.snapshotter.auto_zran, deps);
            // Back-fill the access_tracer's auto_zran link now that the
            // manager exists. AccessTracer was built first because the
            // manager's `ConversionDeps` borrow the tracer; without this
            // back-fill, settled profiles get persisted to disk but never
            // enqueue into the conversion worker.
            if let Some(ref manager) = auto_zran {
                access_tracer.set_auto_zran(manager.clone());
                metrics.set_auto_zran(manager.clone());
            }
            // Peer-mirror local self-check: turns the silent "local mirror not
            // advertising local content" misconfiguration (e.g. a broken
            // registries.yaml) into a loud, diagnosable warning + the
            // `snapshotter_peer_mirror_selfcheck_ok` gauge. It probes a
            // node-local auto-accel sidecar digest against ONLY the local mirror
            // endpoint, so it can only run on the auto_zran path (where a
            // content store and locally-produced sidecars exist). Best-effort,
            // detached background loop — never blocks or crashes startup.
            if config.snapshotter.peer_mirror.is_enabled()
                && let Some(selfcheck) =
                    crate::peer_mirror_selfcheck::PeerMirrorSelfCheck::from_config(
                        content_store.clone(),
                        &config.snapshotter.peer_mirror,
                        metrics.clone(),
                    )
            {
                compio::runtime::spawn(async move { selfcheck.run_loop().await }).detach();
            }
            (
                auto_zran,
                Some(discovery),
                Some(containerd_lookup.clone()),
                Some(content_store),
            )
        } else {
            (None, None, None, None)
        };

    // The overlay engine reads the lookup's memo only (sync code never walks
    // the image store); `resolve_nydus_mount` refreshes it before serving.
    // Serving a nydus meta layer takes its image from there or the call's
    // labels, never from the ref the chain's first committer stored.
    let containerd_lookup_for_prepare = containerd_lookup.clone();
    // Learn containerd's version for logs and /readyz.
    compio::runtime::spawn(crate::containerd_grpc::probe_version(
        crate::containerd_grpc::ContainerdChannel::new(
            config.snapshotter.containerd.address(),
            &config.snapshotter.containerd.namespace,
        ),
    ))
    .detach();
    let overlay =
        OverlayEngine::new(config.clone()).with_containerd_lookup(Some(containerd_lookup));

    // Not `nydus_storage::utils::boot_id`, which takes an unreadable ID for a new boot.
    let boot_id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default();
    let leftover_dirs = overlay.leftover_dirs(&store, &boot_id)?;

    if config.snapshotter.sysctl.enable {
        let sysctl_path = config.snapshotter.sysctl.address.clone();
        let controller = crate::sysctl::SystemControllerBuilder::new(
            supervisor.clone(),
            store.clone(),
            cache_manager.clone(),
            cache_gc_policy.clone(),
        )
        .with_metrics(metrics.clone())
        .with_auto_zran(auto_zran.clone())
        .with_access_tracer(Some(access_tracer.clone()))
        .with_grpc_socket(socket_path.clone())
        .with_mount_probe_timeout(parse_duration(
            &config.snapshotter.recon.mount_probe_timeout,
        )?)
        .build();
        compio::runtime::spawn(async move {
            if let Err(e) = serve_sysctl_unix(sysctl_path, controller).await {
                warn!(error = %e, "system-controller API exited unexpectedly");
            }
        })
        .detach();
    }

    // Cheap self-healing passes tick at [snapshotter.recon] period; the
    // expensive passes (cache GC, auto-zran sweep, sidecar GC) stay on the
    // cache gc_period cadence.
    let mut reconciler = Reconciler::new(
        supervisor.clone(),
        store.clone(),
        parse_duration(&config.snapshotter.recon.period)?,
    )
    .with_slow_interval(parse_duration(&config.snapshotter.cache.gc_period)?)
    .with_cache_gc(cache_manager, cache_gc_policy)
    .with_refcount_recon(Arc::new(overlay.clone()))
    .with_disk_metrics(metrics.clone())
    .with_leftover_dirs(leftover_dirs);
    if config.snapshotter.recon.mount_probe {
        reconciler = reconciler.with_mount_probe(parse_duration(
            &config.snapshotter.recon.mount_probe_timeout,
        )?);
    }
    // Sweep abandoned auto-zran job dirs. Retention semantics and why sweeping
    // a retained base dir is safe are documented on
    // `AUTO_ZRAN_STALE_JOB_MAX_AGE`.
    if let Some(manager) = auto_zran.clone() {
        reconciler = reconciler.with_auto_zran_sweep(
            config.snapshotter.auto_zran.work_dir.clone(),
            AUTO_ZRAN_STALE_JOB_MAX_AGE,
            manager,
        );
        // Default-on opt-out: the re-optimize sweep replays persisted profiles
        // to recover images wedged at Base. The worker's re-optimize gate
        // defers sweep jobs whose base sidecar is absent (no strike, no failing
        // conversion — see the config field doc), so non-candidate profiles are
        // harmless. Set `reoptimize_stuck_base = false` to disable the sweep.
        if config.snapshotter.auto_zran.reoptimize_stuck_base {
            reconciler = reconciler.with_reoptimize_profiles(
                crate::prefetch_profile::PrefetchProfileStore::from_cache_root(
                    &config.snapshotter.cache.work_dir,
                ),
            );
        }
    }
    // Sidecar GC: without this sweep a deleted (or repointed) image's sidecar
    // record lives forever — and it transitively pins the original gzip layer
    // tree via its `gc.ref.content.*` labels, so image churn never frees disk.
    if let (Some(content_store), Some(lookup)) = (
        content_store_for_recon,
        containerd_lookup_for_discovery.clone(),
    ) {
        reconciler = reconciler.with_sidecar_gc(crate::recon::SidecarGcDeps {
            content_store,
            lookup,
            content_root: config.snapshotter.containerd.content_root(),
            metrics: metrics.clone(),
        });
    }
    // Share the reconciler between the background loop and the snapshotter's
    // Cleanup RPC (`clear()` → `run_once()`).
    let reconciler = Arc::new(reconciler);
    let reconciler_loop = reconciler.clone();
    compio::runtime::spawn(async move {
        if let Err(e) = reconciler_loop.run().await {
            warn!(error = %e, "reconciler exited unexpectedly");
        }
    })
    .detach();

    let snapshotter = NydusSnapshotter {
        config: config.clone(),
        store,
        overlay,
        supervisor,
        metrics,
        reconciler,
        access_tracer,
        auto_zran,
        auto_accel_discovery,
        containerd_lookup: Some(containerd_lookup_for_prepare),
        containerd_content_root: if config.snapshotter.auto_zran.enable {
            Some(config.snapshotter.containerd.content_root())
        } else {
            None
        },
    };

    // Remove stale socket if it exists.
    if socket_path.exists() {
        std::fs::remove_file(&socket_path)?;
    }

    info!(path = %socket_path.display(), "starting containerd proxy-plugin server");

    // Serve the containerd snapshots gRPC service over compio. The service from
    // `containerd-snapshots` is a tonic tower-service; instead of tonic's tokio
    // transport we mount it as an axum router and run it on the compio runtime
    // via cyper-axum's hyper-http2 server (CompioExecutor). No tokio runtime is
    // involved — the whole snapshotter runs thread-per-core on compio/io_uring.
    let listener = crate::sysctl::bind_owner_only(&socket_path).await?;
    let grpc = snapshots::server(Arc::new(snapshotter));

    // Standard grpc.health.v1.Health service so containerd's proxy-plugin dialer
    // and grpc_health_probe can check readiness. tonic-health is a
    // runtime-agnostic tower service (tokio::sync primitives only, no runtime
    // spawn), so its `HealthServer` composes with `tonic::service::Routes`
    // exactly like the Snapshots service and rides the same cyper-axum
    // (hyper-on-compio) server — no tokio runtime, no second transport.
    let (health_reporter, health_service) = tonic_health::server::health_reporter();
    // Mark both the overall server ("") and the Snapshots service SERVING now
    // that the listener is bound. The empty service is what grpc_health_probe and
    // containerd's dialer check by default. There is no graceful-shutdown signal
    // wired into this serve loop (cyper-axum runs until the task is dropped), so
    // there is no NOT_SERVING transition to set here.
    health_reporter
        .set_service_status("", tonic_health::ServingStatus::Serving)
        .await;
    health_reporter
        .set_service_status(
            "containerd.services.snapshots.v1.Snapshots",
            tonic_health::ServingStatus::Serving,
        )
        .await;

    let app = tonic::service::Routes::new(grpc)
        .add_service(health_service)
        .into_axum_router()
        .layer(axum::middleware::from_fn(run_to_completion));
    cyper_axum::serve(listener, app.into_make_service()).await?;

    Ok(())
}

/// Axum middleware running each request on its own task, so a client that gives up cannot stop
/// it halfway: hyper drops a cancelled request's future at whatever await it reached, which for a
/// `Prepare` starting or healing a daemon leaves the daemon untracked and its mount unserved.
/// A streamed response body stays with the connection and still ends with the client.
pub(crate) async fn run_to_completion(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse as _;
    let (tx, rx) = futures::channel::oneshot::channel();
    compio::runtime::spawn(async move {
        // Nobody receives the response of a cancelled request.
        let _ = tx.send(next.run(request).await);
    })
    .detach();
    rx.await
        .unwrap_or_else(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

#[cfg(test)]
pub(crate) mod tests {
    #[test]
    fn create_private_dirs_creates_and_tightens_0700() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        // An existing root from an older install, left world-traversable.
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
        create_private_dirs(&root).unwrap();
        for dir in [root.clone(), root.join("snapshots"), root.join("daemons")] {
            let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o7777;
            assert_eq!(mode, 0o700, "{} has mode {mode:o}", dir.display());
        }
    }

    /// The gRPC socket is owner-only whatever the umask: the default 022 alone leaves it 0755.
    #[compio::test]
    async fn grpc_socket_is_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::tempdir().unwrap();
        let socket = tmp.path().join("grpc.sock");
        let _listener = crate::sysctl::bind_owner_only(&socket).await.unwrap();
        let mode = std::fs::metadata(&socket).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o600, "socket mode {mode:o}");
    }

    use super::*;
    use crate::metrics::CacheMetricSnapshot;
    use crate::source::{NYDUS_DATA_LAYER, SNAPSHOT_DIFF_ID, TARGET_SNAPSHOT_REF};
    use containerd_snapshots::Snapshotter as _;
    use std::path::Path;
    use tempfile::tempdir;

    fn test_snapshotter(root: &Path) -> NydusSnapshotter {
        let mut config = SnapshotterConfig::default();
        config.snapshotter.root = root.to_path_buf();
        test_snapshotter_with_config(root, config)
    }

    fn test_snapshotter_with_config(root: &Path, config: SnapshotterConfig) -> NydusSnapshotter {
        let store = Arc::new(SnapshotStore::open(&root.join("metadata.fjall")).unwrap());
        let overlay = OverlayEngine::new(config.clone());
        let supervisor = Arc::new(DaemonSupervisor::new(config.clone()));
        let reconciler = Arc::new(Reconciler::new(
            supervisor.clone(),
            store.clone(),
            std::time::Duration::from_secs(3600),
        ));
        NydusSnapshotter {
            config,
            store,
            overlay,
            supervisor,
            metrics: Arc::new(SnapshotterMetrics::new()),
            reconciler,
            access_tracer: crate::access_tracer::AccessTracer::start(
                Default::default(),
                crate::prefetch_profile::PrefetchProfileStore::from_cache_root(root),
                None,
            ),
            auto_zran: None,
            auto_accel_discovery: None,
            containerd_lookup: None,
            containerd_content_root: None,
        }
    }

    fn nydus_blob_labels(target: &str) -> HashMap<String, String> {
        HashMap::from([
            (TARGET_SNAPSHOT_REF.to_string(), target.to_string()),
            (NYDUS_DATA_LAYER.to_string(), "true".to_string()),
            // A base layer's chain ID is its diff ID.
            (SNAPSHOT_DIFF_ID.to_string(), target.to_string()),
        ])
    }

    fn status_code(error: SnapshotterError) -> snapshots::tonic::Code {
        let status: snapshots::tonic::Status = error.into();
        status.code()
    }

    /// The gating guarantee for the OFF path: with referrer detection disabled,
    /// a plain OCI prepare (even with an image-ref label) returns the overlay
    /// mounts untouched and performs zero referrer interaction. If the referrer
    /// branch were not gated on the flag, this prepare would instead attempt a
    /// live registry round-trip for the bogus ref. (`dual_index_detect`
    /// defaults ON, so this test disables both flags explicitly.)
    #[compio::test]
    async fn prepare_with_referrer_detect_off_returns_overlay_mounts() {
        let dir = tempdir().unwrap();
        let mut config = SnapshotterConfig::default();
        config.snapshotter.root = dir.path().to_path_buf();
        config.snapshotter.features.referrer_detect = false;
        config.snapshotter.features.dual_index_detect = false;
        let snapshotter = test_snapshotter_with_config(dir.path(), config);
        assert!(
            !snapshotter.config.snapshotter.features.referrer_detect,
            "referrer_detect must be off for this fall-through test"
        );

        let labels = HashMap::from([(
            crate::source::CRI_IMAGE_REF.to_string(),
            "registry.invalid.test/team/app:1".to_string(),
        )]);
        let mounts = snapshotter
            .prepare("prepare-plain".to_string(), String::new(), labels)
            .await
            .expect("plain prepare must succeed with referrer detection off");
        assert!(
            !mounts.is_empty(),
            "flag-off prepare must return the overlay mounts unchanged"
        );
    }

    fn plain_prepare_snapshotter(root: &Path) -> NydusSnapshotter {
        let mut config = SnapshotterConfig::default();
        config.snapshotter.root = root.to_path_buf();
        config.snapshotter.features.referrer_detect = false;
        config.snapshotter.features.dual_index_detect = false;
        test_snapshotter_with_config(root, config)
    }

    /// containerd starts a task from `Mounts(key)`, not from the `Prepare`
    /// reply, so a snapshot that `Prepare` routed to a daemon (auto-accel or
    /// referrer: stamped with the daemon-ref label) must get the same daemon
    /// mount back from `mounts()`, holding the daemon exactly once.
    #[compio::test]
    async fn mounts_routes_stamped_snapshot_to_live_daemon() {
        let dir = tempdir().unwrap();
        let snapshotter = plain_prepare_snapshotter(dir.path());
        let image_ref = "registry.invalid.test/team/app:1";
        let key = "accel-rootfs";
        snapshotter
            .prepare(key.to_string(), String::new(), HashMap::new())
            .await
            .unwrap();
        snapshotter.stamp_daemon_ref_label(key, image_ref, Path::new("/tmp/bootstrap"));
        let daemon_mnt = dir.path().join("daemons/app/mnt");
        snapshotter
            .supervisor
            .insert_test_instance(image_ref, daemon_mnt.clone())
            .await;

        for _ in 0..2 {
            let mounts = snapshotter.mounts(key.to_string()).await.unwrap();
            assert_eq!(mounts.len(), 1);
            let lowerdir = format!("lowerdir={}", daemon_mnt.display());
            assert!(
                mounts[0].options.contains(&lowerdir),
                "expected {lowerdir} in {:?}",
                mounts[0].options
            );
        }
        let record = snapshotter
            .supervisor
            .daemon_record(image_ref)
            .await
            .unwrap();
        assert_eq!(
            record.refcount, 1,
            "repeated Mounts must hold the daemon once"
        );
        assert_eq!(record.holders, 1);
    }

    /// Commit consumes the active key, so it must drop the daemon reference
    /// the key took; no remove(key) will ever come for it.
    #[compio::test]
    async fn commit_releases_the_daemon_held_by_the_active_key() {
        let dir = tempdir().unwrap();
        let snapshotter = plain_prepare_snapshotter(dir.path());
        let image_ref = "registry.invalid.test/team/app:1";
        let key = "accel-rootfs";
        snapshotter
            .prepare(key.to_string(), String::new(), HashMap::new())
            .await
            .unwrap();
        stamp(&snapshotter, key, image_ref, "/tmp/bootstrap");
        snapshotter
            .supervisor
            .insert_test_instance(image_ref, dir.path().join("daemons/app/mnt"))
            .await;
        snapshotter.mounts(key.to_string()).await.unwrap();

        snapshotter
            .commit("committed".to_string(), key.to_string(), HashMap::new())
            .await
            .unwrap();
        let holders = snapshotter
            .supervisor
            .daemon_record(image_ref)
            .await
            .map_or(0, |record| record.holders);
        assert_eq!(holders, 0);
    }

    /// Only a missing row is NotFound. Any other store failure must not tell
    /// containerd the snapshot is gone, or its GC acts on it.
    #[compio::test]
    async fn stat_of_an_unreadable_record_is_internal() {
        let dir = tempdir().unwrap();
        let snapshotter = test_snapshotter(dir.path());
        let missing = snapshotter.stat("missing".to_string()).await.unwrap_err();
        assert_eq!(status_code(missing), snapshots::tonic::Code::NotFound);

        snapshotter.store.insert_raw("corrupt", b"not json");
        let corrupt = snapshotter.stat("corrupt".to_string()).await.unwrap_err();
        assert_eq!(status_code(corrupt), snapshots::tonic::Code::Internal);
        let corrupt = snapshotter.mounts("corrupt".to_string()).await.unwrap_err();
        assert_eq!(status_code(corrupt), snapshots::tonic::Code::Internal);
    }

    /// With the stamped daemon gone and no way to restart it, `mounts()` falls
    /// back to the plain overlay rather than failing the task start.
    #[compio::test]
    async fn mounts_falls_back_to_overlay_when_stamped_daemon_is_gone() {
        let dir = tempdir().unwrap();
        let snapshotter = plain_prepare_snapshotter(dir.path());
        let key = "accel-rootfs";
        let plain = snapshotter
            .prepare(key.to_string(), String::new(), HashMap::new())
            .await
            .unwrap();
        snapshotter.stamp_daemon_ref_label(
            key,
            "registry.invalid.test/team/app:1",
            Path::new("/tmp/bootstrap"),
        );
        let mounts = snapshotter.mounts(key.to_string()).await.unwrap();
        assert_eq!(mounts, plain);
    }

    /// Stamp `key` the way `prepare()` does for a daemon-routed snapshot.
    fn stamp(snapshotter: &NydusSnapshotter, key: &str, image_ref: &str, bootstrap: &str) {
        snapshotter.stamp_daemon_ref_label(key, image_ref, Path::new(bootstrap));
    }

    /// The image-ref label is usually a tag. If it was repointed after
    /// `Prepare`, the daemon now live for it serves other content than the
    /// snapshot was built on, so `mounts()` must serve the plain overlay.
    #[compio::test]
    async fn mounts_serves_overlay_when_live_daemon_serves_other_content() {
        let dir = tempdir().unwrap();
        let snapshotter = plain_prepare_snapshotter(dir.path());
        let image_ref = "registry.invalid.test/team/app:1";
        let key = "accel-rootfs";
        let plain = snapshotter
            .prepare(key.to_string(), String::new(), HashMap::new())
            .await
            .unwrap();
        // The test instance serves `/tmp/bootstrap`.
        stamp(
            &snapshotter,
            key,
            image_ref,
            "/tmp/older-manifest/bootstrap",
        );
        snapshotter
            .supervisor
            .insert_test_instance(image_ref, dir.path().join("daemons/app/mnt"))
            .await;

        let mounts = snapshotter.mounts(key.to_string()).await.unwrap();
        assert_eq!(mounts, plain);
        let record = snapshotter
            .supervisor
            .daemon_record(image_ref)
            .await
            .unwrap();
        assert_eq!(
            record.holders, 0,
            "a mismatched daemon must not be acquired"
        );
    }

    /// A committed snapshot can carry the stamp of the active snapshot it was
    /// committed from; it has no mounts and must not acquire the daemon.
    #[compio::test]
    async fn mounts_of_committed_stamped_snapshot_does_not_acquire() {
        let dir = tempdir().unwrap();
        let snapshotter = plain_prepare_snapshotter(dir.path());
        let image_ref = "registry.invalid.test/team/app:1";
        snapshotter
            .prepare("active".to_string(), String::new(), HashMap::new())
            .await
            .unwrap();
        stamp(&snapshotter, "active", image_ref, "/tmp/bootstrap");
        let labels = snapshotter.store.stat("active").unwrap().labels;
        snapshotter
            .commit("committed".to_string(), "active".to_string(), labels)
            .await
            .unwrap();
        snapshotter
            .supervisor
            .insert_test_instance(image_ref, dir.path().join("daemons/app/mnt"))
            .await;

        assert!(snapshotter.mounts("committed".to_string()).await.is_err());
        let record = snapshotter
            .supervisor
            .daemon_record(image_ref)
            .await
            .unwrap();
        assert_eq!(record.holders, 0);
    }

    /// Unpacks are timed by the snapshot they commit, and the first rootfs prepare over the chain
    /// takes them: one that is not accelerated counts nothing, and a later one finds nothing.
    #[compio::test]
    async fn the_first_rootfs_prepare_takes_the_chain_s_unpack_times() {
        let dir = tempdir().unwrap();
        let snapshotter = plain_prepare_snapshotter(dir.path());
        let before = crate::unpack_shadow::counts();
        let mut parent = String::new();
        for layer in ["shadow-base", "shadow-top"] {
            let key = format!("extract-{layer}");
            let labels = HashMap::from([(TARGET_SNAPSHOT_REF.to_string(), layer.to_string())]);
            snapshotter
                .prepare(key.clone(), parent.clone(), labels)
                .await
                .unwrap();
            snapshotter
                .commit(layer.to_string(), key, HashMap::new())
                .await
                .unwrap();
            parent = layer.to_string();
        }
        let after = crate::unpack_shadow::counts();
        assert!(after.without_cri_labels >= before.without_cri_labels + 2);

        let (took, taken) = crate::unpack_shadow::take_chain(&snapshotter.store, "shadow-top");
        assert_eq!(taken, ["shadow-top", "shadow-base"]);
        assert!(took > Duration::ZERO);
        assert!(
            crate::unpack_shadow::take_chain(&snapshotter.store, "shadow-top")
                .1
                .is_empty()
        );

        for layer in ["shadow-base", "shadow-top"] {
            crate::unpack_shadow::unpack_prepared(&format!("again-{layer}"), false);
            crate::unpack_shadow::committed(layer, &format!("again-{layer}"));
        }
        snapshotter
            .prepare(
                "shadow-rootfs".to_string(),
                "shadow-top".to_string(),
                HashMap::new(),
            )
            .await
            .unwrap();
        let (took, taken) = crate::unpack_shadow::take_chain(&snapshotter.store, "shadow-top");
        assert!(taken.is_empty(), "{taken:?}");
        assert_eq!(took, Duration::ZERO);
        assert_eq!(crate::unpack_shadow::counts().images, before.images);
    }

    #[compio::test]
    async fn prepare_nydus_blob_commits_target_and_returns_already_exists() {
        let dir = tempdir().unwrap();
        let snapshotter = test_snapshotter(dir.path());
        let target = "sha256:target";
        let key = "extract-1 sha256:blob";
        let labels = nydus_blob_labels(target);

        let err = snapshotter
            .prepare(key.to_string(), String::new(), labels)
            .await
            .expect_err("nydus blob prepare should return AlreadyExists");

        assert_eq!(status_code(err), snapshots::tonic::Code::AlreadyExists);

        let info = snapshotter.stat(target.to_string()).await.unwrap();
        assert_eq!(info.kind, Kind::Committed);
        assert_eq!(
            info.labels.get(NYDUS_DATA_LAYER).map(String::as_str),
            Some("true")
        );
        assert!(snapshotter.stat(key.to_string()).await.is_err());
    }

    #[compio::test]
    async fn prepare_nydus_blob_is_idempotent_when_target_already_exists() {
        let dir = tempdir().unwrap();
        let snapshotter = test_snapshotter(dir.path());
        let target = "sha256:target";

        let first = snapshotter
            .prepare(
                "extract-1 sha256:blob".to_string(),
                String::new(),
                nydus_blob_labels(target),
            )
            .await
            .expect_err("first prepare should return AlreadyExists");
        assert_eq!(status_code(first), snapshots::tonic::Code::AlreadyExists);

        let second_key = "extract-2 sha256:blob";
        let second = snapshotter
            .prepare(
                second_key.to_string(),
                String::new(),
                nydus_blob_labels(target),
            )
            .await
            .expect_err("repeat prepare should still return AlreadyExists");
        assert_eq!(status_code(second), snapshots::tonic::Code::AlreadyExists);

        assert_eq!(
            snapshotter.stat(target.to_string()).await.unwrap().kind,
            Kind::Committed
        );
        assert!(snapshotter.stat(second_key.to_string()).await.is_err());

        let metrics = snapshotter
            .metrics
            .render_prometheus(CacheMetricSnapshot::default());
        assert!(metrics.contains(
            "snapshotter_snapshot_operation_total{snapshot_operation=\"prepare\",status=\"already_exists\"}"
        ));
    }

    /// A Commit or Remove cut off between its directory and its record leaves
    /// a directory without a record, which must not block the next pull.
    #[compio::test]
    async fn a_directory_without_a_record_does_not_block_a_pull() {
        let dir = tempfile::tempdir().unwrap();
        let snapshotter = test_snapshotter(dir.path());
        let target = "sha256:target-chain-id";
        let pull = async |key: &str| {
            let err = snapshotter
                .prepare(key.to_string(), String::new(), nydus_blob_labels(target))
                .await
                .unwrap_err();
            assert_eq!(status_code(err), snapshots::tonic::Code::AlreadyExists);
            assert!(snapshotter.store.exists(target).unwrap());
        };
        pull("active-1").await;
        // Remove: the record is gone, the directory is not.
        snapshotter.store.remove(target).unwrap();
        pull("active-2").await;
        snapshotter.remove(target.to_string()).await.unwrap();

        // Commit: the directory has its new name, the record does not.
        let snapshot_dir = |key: &str| {
            dir.path()
                .join("snapshots")
                .join(crate::overlay::snapshot_dir_name(key))
        };
        snapshotter
            .prepare("active-3".to_string(), String::new(), HashMap::new())
            .await
            .unwrap();
        std::fs::rename(snapshot_dir("active-3"), snapshot_dir(target)).unwrap();
        pull("active-4").await;
    }

    /// Cleanup finishes a Remove that was cut off while deleting the tree.
    #[compio::test]
    async fn cleanup_finishes_an_interrupted_remove() {
        let dir = tempfile::tempdir().unwrap();
        let mut snapshotter = test_snapshotter(dir.path());
        snapshotter.reconciler = Arc::new(refcount_reconciler(&snapshotter));
        let removed = dir.path().join("snapshots").join(format!(
            "rm-{}",
            crate::overlay::snapshot_dir_name("sha256:gone")
        ));
        std::fs::create_dir_all(removed.join("fs/etc")).unwrap();
        std::fs::write(removed.join("fs/etc/passwd"), b"x").unwrap();

        snapshotter.clear().await.unwrap();
        assert!(!removed.exists());
    }

    #[compio::test]
    async fn update_masked_merge_preserves_gc_labels() {
        use crate::store::SnapshotKind;
        let dir = tempdir().unwrap();
        let snapshotter = test_snapshotter(dir.path());
        snapshotter
            .store
            .create(
                "snap",
                None,
                SnapshotKind::Active,
                "fusedev",
                None,
                &labels(&[
                    ("containerd.io/gc.ref.content.0", "sha256:abc"),
                    ("app", "old"),
                ]),
            )
            .unwrap();

        let mut info = Info {
            name: "snap".to_string(),
            ..Default::default()
        };
        info.labels = labels(&[("app", "new")]);
        let updated = snapshotter
            .update(info, Some(vec!["labels.app".to_string()]))
            .await
            .unwrap();

        assert_eq!(updated.labels.get("app").map(String::as_str), Some("new"));
        assert_eq!(
            updated
                .labels
                .get("containerd.io/gc.ref.content.0")
                .map(String::as_str),
            Some("sha256:abc"),
            "masked update must not clobber the GC-root label"
        );
    }

    #[compio::test]
    async fn update_replace_all_when_mask_absent() {
        use crate::store::SnapshotKind;
        let dir = tempdir().unwrap();
        let snapshotter = test_snapshotter(dir.path());
        snapshotter
            .store
            .create(
                "snap",
                None,
                SnapshotKind::Active,
                "fusedev",
                None,
                &labels(&[("old", "1")]),
            )
            .unwrap();

        let info = Info {
            name: "snap".to_string(),
            labels: labels(&[("only", "kept")]),
            ..Default::default()
        };
        let updated = snapshotter.update(info, None).await.unwrap();
        assert!(!updated.labels.contains_key("old"));
        assert_eq!(updated.labels.get("only").map(String::as_str), Some("kept"));
    }

    #[compio::test]
    async fn update_missing_snapshot_is_not_found() {
        // Both mask paths must agree: updating a snapshot that does not exist
        // is NotFound, not Internal — including the common absent-mask
        // replace-all path, which must not skip the existence check.
        let dir = tempdir().unwrap();
        let snapshotter = test_snapshotter(dir.path());
        let info = Info {
            name: "missing".to_string(),
            labels: labels(&[("k", "v")]),
            ..Default::default()
        };
        let err = snapshotter
            .update(info, None)
            .await
            .expect_err("replace-all update of a missing snapshot must fail");
        assert_eq!(status_code(err), snapshots::tonic::Code::NotFound);
    }

    #[compio::test]
    async fn update_unsupported_fieldpath_is_invalid_argument() {
        use crate::store::SnapshotKind;
        let dir = tempdir().unwrap();
        let snapshotter = test_snapshotter(dir.path());
        snapshotter
            .store
            .create(
                "snap",
                None,
                SnapshotKind::Active,
                "fusedev",
                None,
                &labels(&[]),
            )
            .unwrap();

        let info = Info {
            name: "snap".to_string(),
            ..Default::default()
        };
        let err = snapshotter
            .update(info, Some(vec!["parent".to_string()]))
            .await
            .expect_err("unsupported fieldpath must be rejected");
        assert_eq!(status_code(err), snapshots::tonic::Code::InvalidArgument);
    }

    #[compio::test]
    async fn clear_runs_a_reconciler_pass() {
        // With no daemons/mounts the pass is a clean no-op, but it must return
        // Ok — i.e. the Cleanup RPC is wired to the reconciler, not the default.
        let dir = tempdir().unwrap();
        let snapshotter = test_snapshotter(dir.path());
        snapshotter.clear().await.unwrap();
    }

    #[compio::test]
    async fn list_filters_by_key() {
        use crate::store::SnapshotKind;
        use futures::StreamExt as _;
        let dir = tempdir().unwrap();
        let snapshotter = test_snapshotter(dir.path());
        for key in ["a", "b", "c"] {
            snapshotter
                .store
                .create(
                    key,
                    None,
                    SnapshotKind::Active,
                    "fusedev",
                    None,
                    &labels(&[]),
                )
                .unwrap();
        }

        let stream = snapshotter
            .list(String::new(), vec!["key==b".to_string()])
            .await
            .unwrap();
        let got: Vec<_> = stream.collect().await;
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].as_ref().unwrap().name, "b");
    }

    /// End-to-end check of the gRPC transport: serve the containerd snapshots
    /// service over compio (cyper-axum + hyper http2) on a Unix socket, as in
    /// production, and drive it with tonic's generated client on the compio
    /// `ContainerdChannel` the snapshotter uses to reach containerd. A `Stat`
    /// of a missing key must come back as a clean `NotFound` gRPC status,
    /// exercising HTTP/2 connect, gRPC request decode, handler dispatch, gRPC
    /// error encode and the HTTP/2 response, without needing a real containerd.
    #[test]
    fn grpc_transport_round_trips_a_real_client_over_compio() {
        use containerd_snapshots::api::snapshots::v1::{
            StatSnapshotRequest, snapshots_client::SnapshotsClient,
        };

        let dir = tempdir().unwrap();
        let server_root = dir.path().to_path_buf();
        let socket = dir.path().join("snapshotter.sock");
        let server_socket = socket.clone();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            compio::runtime::Runtime::new()
                .unwrap()
                .block_on(async move {
                    let listener = compio::net::UnixListener::bind(&server_socket)
                        .await
                        .unwrap();
                    ready_tx.send(()).unwrap();
                    let snapshotter = test_snapshotter(&server_root);
                    let grpc = snapshots::server(Arc::new(snapshotter));
                    let app = snapshots::tonic::service::Routes::new(grpc)
                        .into_axum_router()
                        .layer(axum::middleware::from_fn(run_to_completion));
                    cyper_axum::serve(listener, app.into_make_service())
                        .await
                        .unwrap();
                });
        });
        ready_rx.recv().unwrap();

        compio::runtime::Runtime::new()
            .unwrap()
            .block_on(async move {
                let channel = crate::containerd_grpc::ContainerdChannel::new(&socket, "k8s.io");
                let mut client = SnapshotsClient::new(channel);
                let status = client
                    .stat(StatSnapshotRequest {
                        snapshotter: String::new(),
                        key: "does-not-exist".to_string(),
                    })
                    .await
                    .expect_err("stat of a missing snapshot should return a gRPC error");
                assert_eq!(status.code(), snapshots::tonic::Code::NotFound);
            });

        // The detached server thread keeps serving; keep its root alive.
        std::mem::forget(dir);
    }

    /// A snapshotter whose overlay engine and prepare path share `lookup`
    /// (memo only: no containerd behind it).
    fn claims_snapshotter(
        root: &Path,
        lookup: &Arc<crate::containerd_lookup::ContainerdLookup>,
    ) -> NydusSnapshotter {
        let mut snapshotter = test_snapshotter(root);
        snapshotter.overlay = snapshotter
            .overlay
            .clone()
            .with_containerd_lookup(Some(lookup.clone()));
        snapshotter.containerd_lookup = Some(lookup.clone());
        snapshotter
    }

    /// Commit a nydus image's chain as containerd does: a data layer under its
    /// bare chain ID, then the meta layer (applied, holding a bootstrap) under
    /// `k8s.io/<id>/<chain ID>`. Returns the meta layer's key and bootstrap.
    fn commit_nydus_chain(snapshotter: &NydusSnapshotter) -> (String, PathBuf) {
        use crate::source::NYDUS_META_LAYER;
        let store = snapshotter.store.as_ref();
        let data = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
        let outcome = snapshotter
            .overlay
            .prepare(store, "k8s.io/1/extract-1", "", &nydus_blob_labels(data))
            .unwrap();
        let PrepareOutcome::AlreadyExists {
            target,
            commit_labels,
        } = outcome
        else {
            panic!("a nydus data layer is committed unapplied");
        };
        snapshotter
            .overlay
            .commit(store, &target, "k8s.io/1/extract-1", &commit_labels)
            .unwrap();
        let meta_chain = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
        let meta = format!("k8s.io/3/{meta_chain}");
        let labels = HashMap::from([
            (TARGET_SNAPSHOT_REF.to_string(), meta_chain.to_string()),
            (NYDUS_META_LAYER.to_string(), "true".to_string()),
        ]);
        snapshotter
            .overlay
            .prepare(store, "k8s.io/2/extract-2", data, &labels)
            .unwrap();
        snapshotter
            .overlay
            .commit(store, &meta, "k8s.io/2/extract-2", &labels)
            .unwrap();
        let bootstrap = snapshotter.overlay.nydus_meta_layer(store, &meta).unwrap();
        assert!(bootstrap.is_none(), "no bootstrap file yet");
        let dir = snapshotter
            .config
            .snapshotter
            .root
            .join("snapshots")
            .join(crate::overlay::snapshot_dir_name(&meta))
            .join("fs/image");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("image.boot"), b"bootstrap").unwrap();
        let (_, bootstrap) = snapshotter
            .overlay
            .nydus_meta_layer(store, &meta)
            .unwrap()
            .expect("the meta layer holds a bootstrap");
        (meta, bootstrap)
    }

    /// Serve a snapshotter with `config` on a Unix socket from its own thread, as production
    /// does. Its store holds the chain of a nydus image `image_ref` with `bootstrap`. Returns
    /// the socket, the supervisor and the key to prepare a container's rootfs on.
    #[cfg(target_os = "linux")]
    pub(crate) fn serve_nydus_image(
        config: SnapshotterConfig,
        image_ref: &str,
        bootstrap: &Path,
    ) -> (PathBuf, Arc<DaemonSupervisor>, String) {
        let root = config.snapshotter.root.clone();
        std::fs::create_dir_all(&root).unwrap();
        let lookup = Arc::new(crate::containerd_lookup::ContainerdLookup::new_cli_only());
        let mut snapshotter = test_snapshotter_with_config(&root, config);
        snapshotter.overlay = snapshotter
            .overlay
            .clone()
            .with_containerd_lookup(Some(lookup.clone()));
        snapshotter.containerd_lookup = Some(lookup.clone());
        let (meta, staged) = commit_nydus_chain(&snapshotter);
        std::fs::copy(bootstrap, staged).unwrap();
        let chain = parent_chain_digest(&meta).unwrap();
        lookup.seed("k8s.io", "sha256:t1", &[image_ref], 1, &[chain]);
        let supervisor = snapshotter.supervisor.clone();
        let socket = root.join("grpc.sock");
        let path = socket.clone();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            compio::runtime::Runtime::new()
                .unwrap()
                .block_on(async move {
                    let listener = compio::net::UnixListener::bind(&path).await.unwrap();
                    ready_tx.send(()).unwrap();
                    let app = snapshots::tonic::service::Routes::new(snapshots::server(Arc::new(
                        snapshotter,
                    )))
                    .into_axum_router()
                    .layer(axum::middleware::from_fn(run_to_completion));
                    cyper_axum::serve(listener, app.into_make_service())
                        .await
                        .unwrap();
                });
        });
        ready_rx.recv().unwrap();
        (socket, supervisor, meta)
    }

    /// A client that drops a `List` stream ends it on the server: `run_to_completion` detaches
    /// the handler, never the response body.
    #[compio::test]
    async fn a_dropped_client_ends_a_streamed_response() {
        use futures::StreamExt as _;
        use tower::ServiceExt as _;
        let alive = Arc::new(());
        let held = alive.clone();
        let app = axum::Router::new()
            .fallback(move || async move {
                axum::body::Body::from_stream(futures::stream::repeat_with(move || {
                    let _held = &held;
                    Ok::<_, std::io::Error>("x")
                }))
            })
            .layer(axum::middleware::from_fn(run_to_completion));
        let response = app
            .oneshot(axum::extract::Request::new(axum::body::Body::empty()))
            .await
            .unwrap();
        let mut body = response.into_body().into_data_stream();
        assert!(body.next().await.is_some());
        assert_eq!(Arc::strong_count(&alive), 2);
        drop(body);
        assert_eq!(Arc::strong_count(&alive), 1);
    }

    fn lowerdir_of(mounts: &[snapshots::api::types::Mount]) -> String {
        mounts[0]
            .options
            .iter()
            .find(|o| o.starts_with("lowerdir="))
            .cloned()
            .unwrap_or_default()
    }

    /// A container on a nydus meta layer keeps the daemon `Prepare` chose:
    /// `Mounts` reuses it after another tag of the image is pulled, a second
    /// container shares it, and removing both releases it.
    #[compio::test]
    async fn nydus_rootfs_keeps_its_daemon_across_tags() {
        let dir = tempdir().unwrap();
        let lookup = Arc::new(crate::containerd_lookup::ContainerdLookup::new_cli_only());
        let snapshotter = claims_snapshotter(dir.path(), &lookup);
        let (meta, bootstrap) = commit_nydus_chain(&snapshotter);
        let meta_chain = parent_chain_digest(&meta).unwrap();
        lookup.seed("k8s.io", "sha256:t1", &["reg/app:v1"], 1, &[meta_chain]);
        let daemon_mnt = dir.path().join("daemons/app/mnt");
        snapshotter
            .supervisor
            .insert_test_instance_serving("reg/app:v1", daemon_mnt.clone(), &bootstrap)
            .await;
        let served = format!("lowerdir={}", daemon_mnt.display());

        let mounts = snapshotter
            .prepare("k8s.io/4/c1".into(), meta.clone(), HashMap::new())
            .await
            .unwrap();
        assert_eq!(lowerdir_of(&mounts), served);
        // A newer tag of the same image now sorts first among the claimants.
        lookup.seed("k8s.io", "sha256:t2", &["reg/app:latest"], 2, &[meta_chain]);
        let mounts = snapshotter.mounts("k8s.io/4/c1".into()).await.unwrap();
        assert_eq!(lowerdir_of(&mounts), served);
        let mounts = snapshotter
            .prepare("k8s.io/5/c2".into(), meta.clone(), HashMap::new())
            .await
            .unwrap();
        assert_eq!(lowerdir_of(&mounts), served);
        assert!(
            snapshotter
                .supervisor
                .daemon_record("reg/app:latest")
                .await
                .is_none()
        );
        let holders = || async {
            snapshotter
                .supervisor
                .daemon_record("reg/app:v1")
                .await
                .map_or(0, |r| r.holders)
        };
        assert_eq!(holders().await, 2);
        snapshotter.remove("k8s.io/4/c1".into()).await.unwrap();
        assert_eq!(holders().await, 1);
        snapshotter.remove("k8s.io/5/c2".into()).await.unwrap();
        assert_eq!(holders().await, 0);
    }

    async fn holders_of(snapshotter: &NydusSnapshotter, image_ref: &str) -> usize {
        snapshotter
            .supervisor
            .daemon_record(image_ref)
            .await
            .map_or(0, |record| record.holders)
    }

    /// A reconciler that runs its slow steps, refcounts included, on every pass.
    fn refcount_reconciler(snapshotter: &NydusSnapshotter) -> Reconciler {
        Reconciler::new(
            snapshotter.supervisor.clone(),
            snapshotter.store.clone(),
            std::time::Duration::ZERO,
        )
        .with_refcount_recon(Arc::new(snapshotter.overlay.clone()))
    }

    /// A `Prepare` whose client gives up is dropped at an await. Dropped between
    /// taking its daemon reference and stamping the snapshot, it leaves a holder
    /// `remove()` cannot find: the reconciler keeps it while the snapshot exists
    /// and drops it, stopping the daemon, once the snapshot is gone.
    #[compio::test]
    async fn a_prepare_cancelled_before_its_stamp_does_not_pin_the_daemon() {
        use crate::auto_zran::{
            AUTO_ACCEL_MANIFEST_VERSION, AutoAccelDescriptor, AutoAccelManifest, OciConfigRootfs,
            auto_accel_image_name,
        };
        use crate::test_containerd::{FakeContainerd, config, image, serve};
        const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";

        let digest = |n: u32| format!("sha256:{n:064x}");
        let (manifest, image_config, layer, chain) = (digest(1), digest(2), digest(3), digest(4));
        let (sidecar, sidecar_config, bootstrap) = (digest(5), digest(6), digest(7));
        let image_ref = "reg/app:1";
        let accel = AutoAccelManifest {
            version: AUTO_ACCEL_MANIFEST_VERSION,
            subject_manifest_digest: manifest.clone(),
            image_ref: image_ref.to_string(),
            bootstrap: AutoAccelDescriptor {
                digest: bootstrap.clone(),
                size: 1,
            },
            zran_indexes: Vec::new(),
            prefetch_blob: None,
            architecture: "amd64".to_string(),
            os: "linux".to_string(),
            rootfs: OciConfigRootfs {
                kind: "layers".to_string(),
                diff_ids: Vec::new(),
            },
        };
        let json = |value: serde_json::Value| Ok(value.to_string().into_bytes());
        let fake = FakeContainerd {
            images: vec![
                image(image_ref, MANIFEST, &manifest),
                image(&auto_accel_image_name(&manifest), MANIFEST, &sidecar),
            ],
            blobs: HashMap::from([
                (
                    manifest.clone(),
                    json(serde_json::json!({
                        "config": { "digest": image_config },
                        "layers": [{
                            "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                            "digest": layer,
                        }],
                    })),
                ),
                (
                    image_config.clone(),
                    json(
                        serde_json::json!({ "rootfs": { "type": "layers", "diff_ids": [chain] } }),
                    ),
                ),
                (
                    sidecar.clone(),
                    json(serde_json::json!({ "config": { "digest": sidecar_config } })),
                ),
                (
                    sidecar_config.clone(),
                    Ok(serde_json::to_vec(&accel).unwrap()),
                ),
            ]),
            ..Default::default()
        };

        let dir = tempdir().unwrap();
        let socket = dir.path().join("containerd.sock");
        serve(&socket, fake);
        let client =
            crate::content_store::ContentStoreClient::new(&config(&socket, dir.path())).unwrap();
        std::fs::create_dir_all(dir.path().join("blobs/sha256")).unwrap();
        for blob in [&layer, &bootstrap] {
            std::fs::write(client.blob_path(blob).unwrap(), b"blob").unwrap();
        }
        let lookup = Arc::new(crate::containerd_lookup::ContainerdLookup::new(
            client.clone(),
        ));
        let mut snapshotter = claims_snapshotter(dir.path(), &lookup);
        snapshotter.containerd_content_root = Some(dir.path().to_path_buf());
        snapshotter.auto_accel_discovery =
            Some(crate::auto_accel_sidecar::AutoAccelDiscovery::new(
                client,
                dir.path(),
                &Default::default(),
            ));
        let store = snapshotter.store.as_ref();
        let parent = format!("k8s.io/2/{chain}");
        snapshotter
            .overlay
            .prepare(store, "k8s.io/1/x", "", &HashMap::new())
            .unwrap();
        snapshotter
            .overlay
            .commit(store, &parent, "k8s.io/1/x", &HashMap::new())
            .unwrap();
        let slug = crate::auto_accel_sidecar::slug_for_digest(&manifest).unwrap();
        snapshotter
            .supervisor
            .insert_test_instance_serving(
                image_ref,
                dir.path().join("daemons/app/mnt"),
                &dir.path()
                    .join("auto-accel")
                    .join(slug)
                    .join("stage/bootstrap"),
            )
            .await;

        let key = "k8s.io/3/c";
        let mut prepare = snapshotter.prepare(key.into(), parent, HashMap::new());
        while holders_of(&snapshotter, image_ref).await == 0 {
            let polled = futures::poll!(&mut prepare);
            assert!(polled.is_pending(), "not cancelled: {polled:?}");
            compio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        drop(prepare);
        assert!(stamp_of(&store.stat(key).unwrap().labels).is_none());

        let reconciler = refcount_reconciler(&snapshotter);
        reconciler.run_once().await.unwrap();
        assert_eq!(
            holders_of(&snapshotter, image_ref).await,
            1,
            "a snapshot that exists keeps its daemon"
        );
        snapshotter.remove(key.into()).await.unwrap();
        reconciler.run_once().await.unwrap();
        assert_eq!(
            holders_of(&snapshotter, image_ref).await,
            0,
            "the cancelled prepare still pins the daemon"
        );
    }

    /// A `Remove` dropped after its row went and before it released the daemon
    /// leaves the same kind of holder; a retry finds no row and releases nothing.
    #[compio::test]
    async fn a_remove_cancelled_before_its_release_does_not_pin_the_daemon() {
        let dir = tempdir().unwrap();
        let lookup = Arc::new(crate::containerd_lookup::ContainerdLookup::new_cli_only());
        let snapshotter = claims_snapshotter(dir.path(), &lookup);
        let (meta, bootstrap) = commit_nydus_chain(&snapshotter);
        let chain = parent_chain_digest(&meta).unwrap();
        lookup.seed("k8s.io", "sha256:t1", &["reg/app:v1"], 1, &[chain]);
        snapshotter
            .supervisor
            .insert_test_instance_serving(
                "reg/app:v1",
                dir.path().join("daemons/app/mnt"),
                &bootstrap,
            )
            .await;
        let key = "k8s.io/4/c1";
        snapshotter
            .prepare(key.into(), meta, HashMap::new())
            .await
            .unwrap();

        let mut remove = snapshotter.remove(key.into());
        assert!(futures::poll!(&mut remove).is_pending());
        while snapshotter.store.stat(key).is_ok() {
            compio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        drop(remove);
        assert_eq!(holders_of(&snapshotter, "reg/app:v1").await, 1);

        refcount_reconciler(&snapshotter).run_once().await.unwrap();
        assert_eq!(
            holders_of(&snapshotter, "reg/app:v1").await,
            0,
            "the cancelled remove still pins the daemon"
        );
    }

    /// An unpack prepare (containerd applying a layer) gets the plain overlay
    /// of its parent chain, never a daemon, whatever its labels name.
    #[compio::test]
    async fn unpack_prepare_is_never_served_by_a_daemon() {
        use crate::source::NYDUS_META_LAYER;
        let dir = tempdir().unwrap();
        let lookup = Arc::new(crate::containerd_lookup::ContainerdLookup::new_cli_only());
        let snapshotter = claims_snapshotter(dir.path(), &lookup);
        let (meta, bootstrap) = commit_nydus_chain(&snapshotter);
        lookup.seed(
            "k8s.io",
            "sha256:t1",
            &["reg/app:v1"],
            1,
            &[parent_chain_digest(&meta).unwrap()],
        );
        let daemon_mnt = dir.path().join("daemons/app/mnt");
        snapshotter
            .supervisor
            .insert_test_instance_serving("reg/app:v1", daemon_mnt.clone(), &bootstrap)
            .await;
        let labels = HashMap::from([
            (TARGET_SNAPSHOT_REF.to_string(), "sha256:next".to_string()),
            (NYDUS_META_LAYER.to_string(), "true".to_string()),
            (
                crate::source::CRI_IMAGE_REF.to_string(),
                "reg/app:v1".to_string(),
            ),
        ]);
        let mounts = snapshotter
            .prepare("k8s.io/6/extract-3".into(), meta.clone(), labels)
            .await
            .unwrap();
        assert!(!lowerdir_of(&mounts).contains("daemons"), "{mounts:?}");
        assert_eq!(
            snapshotter
                .supervisor
                .daemon_record("reg/app:v1")
                .await
                .unwrap()
                .holders,
            0
        );
    }

    /// Claims are per namespace: a chain claimed only in `k8s.io` names no
    /// image for a prepare in `default`, and a nydus meta layer of `default`
    /// is served from `default`'s claimants.
    #[compio::test]
    async fn claims_come_from_the_parent_namespace() {
        let dir = tempdir().unwrap();
        let lookup = Arc::new(crate::containerd_lookup::ContainerdLookup::new_cli_only());
        let snapshotter = claims_snapshotter(dir.path(), &lookup);
        let chain = "sha256:3333333333333333333333333333333333333333333333333333333333333333";
        lookup.seed("k8s.io", "sha256:t1", &["reg/app:v1"], 1, &[chain]);
        assert!(
            snapshotter
                .chain_claimant(&format!("default/9/{chain}"))
                .await
                .is_none()
        );
        let claimant = snapshotter
            .chain_claimant(&format!("k8s.io/9/{chain}"))
            .await
            .unwrap();
        assert_eq!(claimant.image_ref(), "reg/app:v1");
    }

    /// Labels under the snapshotter's own stamp prefix in a call (a layer
    /// annotation containerd passes on, or an `Update` from any containerd API
    /// client) are dropped, so they never name a daemon or count as checked,
    /// and an `Update` keeps the stamps the snapshotter wrote.
    #[compio::test]
    async fn call_labels_cannot_stamp_a_snapshot() {
        use crate::source::labels::{
            NYDUS_DAEMON_BOOTSTRAP, NYDUS_DAEMON_CHECKED, NYDUS_DAEMON_IMAGE_REF,
            NYDUS_DAEMON_LABEL_PREFIX,
        };
        let dir = tempdir().unwrap();
        let snapshotter = plain_prepare_snapshotter(dir.path());
        let planted = HashMap::from([
            (
                NYDUS_DAEMON_IMAGE_REF.to_string(),
                "reg/other:1".to_string(),
            ),
            (NYDUS_DAEMON_CHECKED.to_string(), "true".to_string()),
            ("containerd.io/snapshot/keep".to_string(), "1".to_string()),
        ]);
        snapshotter
            .prepare("active".into(), String::new(), planted.clone())
            .await
            .unwrap();
        let labels = snapshotter.store.stat("active").unwrap().labels;
        assert!(stamp_of(&labels).is_none(), "active: {labels:?}");
        snapshotter
            .commit("committed".into(), "active".into(), planted.clone())
            .await
            .unwrap();
        snapshotter
            .view("view".into(), "committed".into(), planted.clone())
            .await
            .unwrap();
        for key in ["committed", "view"] {
            let labels = snapshotter.store.stat(key).unwrap().labels;
            assert!(stamp_of(&labels).is_none(), "{key}: {labels:?}");
            assert!(
                !labels.contains_key(NYDUS_DAEMON_CHECKED),
                "{key}: {labels:?}"
            );
        }
        assert!(
            snapshotter
                .store
                .stat("committed")
                .unwrap()
                .labels
                .contains_key("containerd.io/snapshot/keep")
        );

        // `committed` carries a stamp the snapshotter wrote; `view` has none.
        snapshotter.stamp_daemon_ref_label("committed", "reg/app:v1", Path::new("/b/app"));
        let mut incoming = planted.clone();
        incoming.insert(NYDUS_DAEMON_BOOTSTRAP.to_string(), "/b/other".to_string());
        incoming.insert("app".to_string(), "new".to_string());
        let masks: [Option<Vec<String>>; 4] = [
            None,
            Some(Vec::new()),
            Some(vec!["labels".to_string()]),
            Some(
                [
                    NYDUS_DAEMON_IMAGE_REF,
                    NYDUS_DAEMON_BOOTSTRAP,
                    NYDUS_DAEMON_CHECKED,
                    "app",
                ]
                .iter()
                .map(|k| format!("labels.{k}"))
                .collect(),
            ),
        ];
        for mask in masks {
            for key in ["committed", "view"] {
                let info = Info {
                    name: key.to_string(),
                    labels: incoming.clone(),
                    ..Default::default()
                };
                let updated = snapshotter.update(info, mask.clone()).await.unwrap();
                let labels = snapshotter.store.stat(key).unwrap().labels;
                assert_eq!(updated.labels, labels, "{key} {mask:?}");
                assert_eq!(
                    labels.get("app").map(String::as_str),
                    Some("new"),
                    "{key} {mask:?}: {labels:?}"
                );
                if key == "committed" {
                    let stamp = stamp_of(&labels).expect("stamp kept");
                    assert_eq!(
                        (stamp.image_ref, stamp.bootstrap, stamp.checked),
                        ("reg/app:v1", Some("/b/app"), true),
                        "{key} {mask:?}: {labels:?}"
                    );
                } else {
                    assert!(
                        !labels
                            .keys()
                            .any(|k| k.starts_with(NYDUS_DAEMON_LABEL_PREFIX)),
                        "{key} {mask:?}: {labels:?}"
                    );
                }
            }
        }
    }

    /// A stamp written by a release that did not check claimants is used only
    /// while its repository is the sole claimant of the chain.
    #[compio::test]
    async fn an_unchecked_stamp_is_checked_against_the_claimants() {
        use crate::source::labels::{NYDUS_DAEMON_BOOTSTRAP, NYDUS_DAEMON_IMAGE_REF};
        let dir = tempdir().unwrap();
        let lookup = Arc::new(crate::containerd_lookup::ContainerdLookup::new_cli_only());
        let snapshotter = claims_snapshotter(dir.path(), &lookup);
        let chain = "sha256:4444444444444444444444444444444444444444444444444444444444444444";
        let store = snapshotter.store.as_ref();
        snapshotter
            .overlay
            .prepare(store, "k8s.io/1/x", "", &HashMap::new())
            .unwrap();
        let parent = format!("k8s.io/2/{chain}");
        snapshotter
            .overlay
            .commit(store, &parent, "k8s.io/1/x", &HashMap::new())
            .unwrap();
        let key = "k8s.io/3/c";
        let plain = snapshotter
            .prepare(key.into(), parent.clone(), HashMap::new())
            .await
            .unwrap();
        store
            .update(
                key,
                &[
                    (
                        NYDUS_DAEMON_IMAGE_REF.to_string(),
                        "reg/other:1".to_string(),
                    ),
                    (
                        NYDUS_DAEMON_BOOTSTRAP.to_string(),
                        "/tmp/bootstrap".to_string(),
                    ),
                ],
            )
            .unwrap();
        let daemon_mnt = dir.path().join("daemons/other/mnt");
        snapshotter
            .supervisor
            .insert_test_instance("reg/other:1", daemon_mnt.clone())
            .await;

        // Unclaimed, or claimed by another repository: the plain overlay.
        assert_eq!(snapshotter.mounts(key.into()).await.unwrap(), plain);
        lookup.seed("k8s.io", "sha256:t1", &["reg/app:1"], 1, &[chain]);
        assert_eq!(snapshotter.mounts(key.into()).await.unwrap(), plain);
        assert_eq!(
            snapshotter
                .supervisor
                .daemon_record("reg/other:1")
                .await
                .unwrap()
                .holders,
            0
        );

        // Its own repository alone: served, and stamped as checked.
        let lookup = Arc::new(crate::containerd_lookup::ContainerdLookup::new_cli_only());
        let snapshotter = NydusSnapshotter {
            containerd_lookup: Some(lookup.clone()),
            ..snapshotter
        };
        lookup.seed("k8s.io", "sha256:t2", &["reg/other:2"], 1, &[chain]);
        let mounts = snapshotter.mounts(key.into()).await.unwrap();
        assert_eq!(
            lowerdir_of(&mounts),
            format!("lowerdir={}", daemon_mnt.display())
        );
        assert!(
            stamp_of(&snapshotter.store.stat(key).unwrap().labels)
                .unwrap()
                .checked
        );
    }

    /// A chain several repositories claim names no image, so the prepare
    /// serves the plain overlay; the counter records it.
    #[test]
    fn ambiguous_chain_names_no_image_and_is_counted() {
        use crate::containerd_lookup::{Claim, Claimant, ClaimedImage};
        let metrics = crate::metrics::SnapshotterMetrics::new();
        let chain = "sha256:c";
        let ambiguous = Claim::Ambiguous(vec!["reg/claimant-a".into(), "reg/claimant-b".into()]);
        assert_eq!(super::sole_chain_claimant(chain, ambiguous, &metrics), None);
        assert_eq!(
            super::sole_chain_claimant(chain, Claim::Unclaimed, &metrics),
            None
        );
        let claimant = Claimant {
            repository: "reg/app".into(),
            images: vec![ClaimedImage {
                image_ref: "reg/app:1".into(),
                target: "sha256:t".into(),
            }],
        };
        assert_eq!(
            super::sole_chain_claimant(chain, Claim::One(claimant.clone()), &metrics),
            Some(claimant)
        );
        let rendered = metrics.render_prometheus(Default::default());
        assert!(
            rendered.contains("snapshotter_ambiguous_chain_total 1"),
            "{rendered}"
        );
    }

    /// `parent_chain_digest` is the linchpin of the Gap 1 fallback: it
    /// parses containerd's `<namespace>/<id>/sha256:<64-hex>` proxy-plugin
    /// key into a digest the lookup cache keys on. Loose validation here
    /// would silently miss every prepare on a node when containerd's
    /// format shifts.
    #[test]
    fn parent_chain_digest_accepts_well_formed_64_hex_digest() {
        let parent = "k8s.io/18004/sha256:\
ead2bc6bac86c94fd0bfe3dda6bd9c1dc39bf2bd2446f8048aee82f437584bb5";
        assert_eq!(
            parent_chain_digest(parent),
            Some("sha256:ead2bc6bac86c94fd0bfe3dda6bd9c1dc39bf2bd2446f8048aee82f437584bb5")
        );
    }

    #[test]
    fn image_is_parent_rejects_a_repointed_tag() {
        let x = format!("sha256:{}", "a".repeat(64));
        let y = format!("sha256:{}", "b".repeat(64));
        let parent_x = format!("k8s.io/18004/{x}");
        assert!(image_is_parent(&x, &parent_x));
        // The tag moved to Y: its sidecar must not serve X's container.
        assert!(!image_is_parent(&y, &parent_x));
        // No chain digest in the parent: nothing proves the content matches.
        assert!(!image_is_parent(&x, "k8s.io/2/extract-12345-RC1f"));
    }

    #[test]
    fn parent_chain_digest_rejects_non_hex_suffix() {
        assert_eq!(
            parent_chain_digest("k8s.io/18004/sha256:not-a-hex-digest"),
            None
        );
    }

    #[test]
    fn parent_chain_digest_rejects_wrong_length_hex() {
        // 63 hex chars instead of 64.
        let parent = "k8s.io/18004/sha256:\
ead2bc6bac86c94fd0bfe3dda6bd9c1dc39bf2bd2446f8048aee82f437584bb";
        assert_eq!(parent_chain_digest(parent), None);
    }

    #[test]
    fn parent_chain_digest_rejects_non_sha256_prefix() {
        assert_eq!(parent_chain_digest("k8s.io/18004/md5:abc"), None);
    }

    // ---- Field-mask merge (update) ----

    fn labels(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn parse_label_mask_bare_labels_replace_all() {
        assert_eq!(
            parse_label_mask(&["labels".to_string()]).unwrap(),
            LabelMask::ReplaceAll
        );
    }

    #[test]
    fn parse_label_mask_collects_per_key_merges() {
        assert_eq!(
            parse_label_mask(&["labels.foo".to_string(), "labels.bar".to_string()]).unwrap(),
            LabelMask::Merge(vec!["foo".to_string(), "bar".to_string()])
        );
    }

    #[test]
    fn parse_label_mask_bare_labels_wins_over_merge() {
        // A bare `labels` alongside per-key paths collapses to replace-all, and
        // every path is still validated (no early return hiding a bad field).
        assert_eq!(
            parse_label_mask(&["labels.foo".to_string(), "labels".to_string()]).unwrap(),
            LabelMask::ReplaceAll
        );
    }

    #[test]
    fn parse_label_mask_rejects_unsupported_field() {
        assert_eq!(
            parse_label_mask(&["parent".to_string()]).unwrap_err(),
            "parent".to_string()
        );
        assert_eq!(
            parse_label_mask(&["labels.foo".to_string(), "kind".to_string()]).unwrap_err(),
            "kind".to_string()
        );
    }

    #[test]
    fn merge_labels_preserves_unmasked_keys() {
        // The GC-root clobber bug: a `labels.app` update must NOT drop an
        // existing `containerd.io/gc.ref.content` label.
        let existing = labels(&[
            ("containerd.io/gc.ref.content.0", "sha256:abc"),
            ("app", "old"),
        ]);
        let incoming = labels(&[("app", "new")]);
        let merged = merge_labels(&existing, &incoming, &["app".to_string()]);
        assert_eq!(merged.get("app").unwrap(), "new");
        assert_eq!(
            merged.get("containerd.io/gc.ref.content.0").unwrap(),
            "sha256:abc"
        );
        assert_eq!(merged.len(), 2);
    }

    #[test]
    fn merge_labels_absent_incoming_key_becomes_empty() {
        // Matches containerd's `updated.Labels[key] = info.Labels[key]` (a Go map
        // miss yields "").
        let existing = labels(&[("keep", "yes")]);
        let incoming = labels(&[]);
        let merged = merge_labels(&existing, &incoming, &["gone".to_string()]);
        assert_eq!(merged.get("keep").unwrap(), "yes");
        assert_eq!(merged.get("gone").map(String::as_str), Some(""));
    }

    // ---- Walk filter parsing + matching (list) ----

    fn snap(key: &str, parent: Option<&str>, kind: &str, lbls: &[(&str, &str)]) -> SnapshotInfo {
        SnapshotInfo {
            key: key.to_string(),
            parent: parent.map(str::to_string),
            kind: kind.to_string(),
            fs_driver: "fusedev".to_string(),
            image_ref: None,
            created_at: 0,
            updated_at: 0,
            labels: labels(lbls),
            usage: None,
        }
    }

    #[test]
    fn parse_filter_term_supports_all_fields() {
        assert_eq!(
            parse_filter_term("key==foo"),
            Some(FilterTerm::Name("foo".to_string()))
        );
        assert_eq!(
            parse_filter_term("name==foo"),
            Some(FilterTerm::Name("foo".to_string()))
        );
        assert_eq!(
            parse_filter_term("parent==p"),
            Some(FilterTerm::Parent("p".to_string()))
        );
        assert_eq!(
            parse_filter_term("kind==committed"),
            Some(FilterTerm::Kind("committed".to_string()))
        );
        assert_eq!(
            parse_filter_term(r#"labels."io.k8s/x"==v"#),
            Some(FilterTerm::Label {
                key: "io.k8s/x".to_string(),
                value: "v".to_string(),
            })
        );
    }

    #[test]
    fn parse_filter_term_strips_quoted_values() {
        assert_eq!(
            parse_filter_term(r#"key=="quoted val""#),
            Some(FilterTerm::Name("quoted val".to_string()))
        );
    }

    #[test]
    fn parse_filter_term_rejects_unsupported() {
        assert_eq!(parse_filter_term("key~=regex"), None); // regex operator
        assert_eq!(parse_filter_term("bogus==x"), None); // unknown field
        assert_eq!(parse_filter_term("key"), None); // no operator/existence
        assert_eq!(parse_filter_term(r#"labels.""==v"#), None); // empty label key
    }

    #[test]
    fn parse_filters_and_within_a_string() {
        let exprs = parse_filters(&["key==foo,parent==bar".to_string()]).unwrap();
        assert_eq!(exprs.len(), 1);
        assert_eq!(exprs[0].len(), 2);
    }

    #[test]
    fn parse_filters_none_on_any_unsupported() {
        assert!(parse_filters(&["key==foo".to_string(), "weird==x".to_string()]).is_none());
    }

    #[test]
    fn snapshot_matches_and_semantics_within_expr() {
        let exprs = parse_filters(&["key==k1,parent==p1".to_string()]).unwrap();
        let hit = snap("k1", Some("p1"), "kind_active", &[]);
        let miss = snap("k1", Some("other"), "kind_active", &[]);
        assert!(snapshot_matches(&hit, &exprs));
        assert!(!snapshot_matches(&miss, &exprs));
    }

    #[test]
    fn snapshot_matches_or_semantics_across_strings() {
        // Two filter strings are OR'd (containerd `ParseAll`).
        let exprs = parse_filters(&["key==a".to_string(), "key==b".to_string()]).unwrap();
        assert!(snapshot_matches(
            &snap("a", None, "kind_active", &[]),
            &exprs
        ));
        assert!(snapshot_matches(
            &snap("b", None, "kind_active", &[]),
            &exprs
        ));
        assert!(!snapshot_matches(
            &snap("c", None, "kind_active", &[]),
            &exprs
        ));
    }

    #[test]
    fn snapshot_matches_label_and_kind_and_parent() {
        let exprs = parse_filters(&[r#"labels."role"==base,kind==committed"#.to_string()]).unwrap();
        let hit = snap("k", Some("p"), "kind_committed", &[("role", "base")]);
        let wrong_kind = snap("k", Some("p"), "kind_active", &[("role", "base")]);
        let wrong_label = snap("k", Some("p"), "kind_committed", &[("role", "app")]);
        assert!(snapshot_matches(&hit, &exprs));
        assert!(!snapshot_matches(&wrong_kind, &exprs));
        assert!(!snapshot_matches(&wrong_label, &exprs));
    }

    #[test]
    fn snapshot_matches_empty_exprs_matches_all() {
        assert!(snapshot_matches(&snap("x", None, "kind_active", &[]), &[]));
    }

    #[test]
    fn snapshot_matches_parent_empty_string_for_rootless() {
        let exprs = parse_filters(&["parent==".to_string()]).unwrap();
        assert!(snapshot_matches(
            &snap("root", None, "kind_committed", &[]),
            &exprs
        ));
        assert!(!snapshot_matches(
            &snap("child", Some("root"), "kind_active", &[]),
            &exprs
        ));
    }

    #[test]
    fn parent_chain_digest_handles_chain_root_snapshot() {
        // Some prepare keys are bare ids (chain root, sandboxes) — no
        // digest suffix at all. Return None so auto-accel cleanly skips
        // this snapshot rather than passing a garbage key to the cache.
        assert_eq!(parent_chain_digest("k8s.io/2/extract-12345-RC1f"), None);
    }
}
