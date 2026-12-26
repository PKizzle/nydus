// Copyright (C) 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: (Apache-2.0 AND BSD-3-Clause)

//! Sidecar discovery + backend-dir staging for the auto-accel read side.
//!
//! When `OverlayEngine::prepare` returns plain overlay mounts for a standard
//! OCI image, [`SidecarLocator::resolve_or_pull`] asks containerd's content
//! store whether an auto-accel manifest exists for the image's manifest
//! digest. If one is mirrored locally (either because this node produced it
//! or because a peer's peer mirror served it), [`SidecarLocator::stage`]
//! symlinks the gzip layers + per-layer zran indexes + optional prefetch
//! blob into a fresh `backend/` directory and copies the merged bootstrap
//! into a `stage/` directory. The result feeds straight into
//! `DaemonSupervisor::ensure_instance_local`.
//!
//! The HTTP transport (endpoint failover, peer discovery, mTLS) lives in
//! [`crate::peer_mirror`]; this module owns the pull *protocol* — which paths
//! to fetch, how to label what lands in the content store, and when to fall
//! back to the label-filter scan.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow};
use tracing::{debug, info, warn};

use crate::auto_accel_oci::{
    AUTO_ACCEL_BOOTSTRAP_MEDIATYPE, AUTO_ACCEL_CONFIG_MEDIATYPE, AUTO_ACCEL_PREFETCH_MEDIATYPE,
    AUTO_ACCEL_SUBJECT_ANNOTATION, OCI_MANIFEST_MEDIATYPE, OciImageManifest,
};
// `AUTO_ACCEL_INDEX_MEDIATYPE` is the producer's per-layer media type, used
// only by `role_for_media_type`'s test (#[cfg(test)] module below) — keep
// the import there rather than at the file top so a stale prod-side rename
// doesn't fail the build only in test mode.
use crate::auto_zran::{AUTO_ACCEL_MANIFEST_VERSION, AutoAccelManifest};
use crate::config::PeerMirrorConfig;
use crate::content_store::{CRI_PINNED_LABEL, CRI_PINNED_VALUE, ContentInfo, ContentStoreClient};
use crate::peer_mirror::{
    FetchResult, MAX_MANIFEST_BYTES, PeerMirror, PullOutcome, build_peer_mirror,
};
use crate::source::trust::validate_digest;

/// On every blob of a sidecar, its manifest included.
pub(crate) const LABEL_ROLE: &str = "containerd.io/snapshot/nydus.auto-accel.role";
const LABEL_SUBJECT: &str = "containerd.io/gc.ref.content.subject";
const LABEL_DISTRIBUTION_SOURCE: &str = "containerd.io/distribution.source.nydus.auto-accel.local";
const LABEL_LAYER_DIGEST: &str = "containerd.io/snapshot/nydus.auto-accel.layer-digest";
/// GC edge from an index blob to the original layer it reads, so the sidecar keeps its layers
/// even when the subject manifest carries no layer edges (CRI's `discard_unpacked_layers`).
/// containerd ignores an edge to content it does not have.
const LABEL_LAYER_GC_REF: &str = "containerd.io/gc.ref.content.layer";

/// Add the layer labels of an index blob that accelerates `layer_digest`: the plain
/// `layer-digest` label and, for a canonical digest, the GC edge to the layer.
pub(crate) fn insert_layer_labels(labels: &mut HashMap<String, String>, layer_digest: &str) {
    labels.insert(LABEL_LAYER_DIGEST.to_string(), layer_digest.to_string());
    if crate::source::trust::is_canonical_digest(layer_digest) {
        labels.insert(LABEL_LAYER_GC_REF.to_string(), layer_digest.to_string());
    }
}

/// Set only by this node's auto-zran worker on a bootstrap `local_accel` built here; a peer pull
/// writes its own labels (`labels_for_role`) and never this one. Provenance only: nothing
/// served depends on it, page cache sharing fingerprints come from the node view.
pub const LABEL_BUILT_ON_NODE: &str = "containerd.io/snapshot/nydus.auto-accel.built-on-node";

/// Accept header used on every manifest GET. We accept both the OCI media
/// type our producer emits and the docker v2 manifest media type so a
/// mirror that's been asked to fall back to upstream (or that's serving a
/// manifest we converted with a docker media type for any reason) still
/// returns the body rather than 406.
const ACCEPT_MANIFEST: &str = concat!(
    "application/vnd.oci.image.manifest.v1+json,",
    "application/vnd.docker.distribution.manifest.v2+json"
);

/// A resolved auto-accel sidecar with its on-disk paths ready for the fanotify
/// backend.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StagedSidecar {
    /// Copied merged bootstrap inside the per-image stage dir.
    pub bootstrap: PathBuf,
    /// Backend dir holding gzip-layer symlinks + zran index blobs + the
    /// optional prefetch blob.
    pub backend_dir: PathBuf,
    /// Root of the per-image scratch (parent of `bootstrap` and
    /// `backend_dir`). Removed by the reconciler's sidecar sweep once the
    /// sidecar record is gone and no live or starting mount uses it.
    pub work_dir: PathBuf,
}

/// Sidecar lookup against containerd's content store. Cheap to clone.
#[derive(Clone)]
pub struct SidecarLocator {
    content_store: ContentStoreClient,
    /// Snapshotter root joined with `"auto-accel"`; per-image scratch dirs
    /// hang off this.
    stage_root: PathBuf,
    /// Peer mirror transport. `None` when the mirror is disabled by
    /// config, or when the configured TLS material doesn't exist on disk
    /// at startup. When `None`, `peer_pull` is a no-op returning
    /// `PullOutcome::Disabled` so the locator falls through to the
    /// label-filter scan.
    peer_mirror: Option<Arc<PeerMirror>>,
    /// Per-manifest staging locks (shared across clones). Two pods of the same
    /// image scheduling together both reach `stage()` for the same manifest;
    /// without serialization their writes into the shared `work_dir` interleave.
    /// Entries are never evicted — the map is bounded by the number of distinct
    /// accelerated images on the node and each entry is a few dozen bytes.
    stage_locks: Arc<async_lock::Mutex<HashMap<String, Arc<async_lock::Mutex<()>>>>>,
}

impl SidecarLocator {
    /// Whether [`Self::resolve_or_pull`] can reach peers at all.
    pub fn peer_mirror_enabled(&self) -> bool {
        self.peer_mirror.is_some()
    }

    pub fn new(
        content_store: ContentStoreClient,
        snapshotter_root: &Path,
        peer_mirror_config: &PeerMirrorConfig,
    ) -> Self {
        let peer_mirror = match build_peer_mirror(peer_mirror_config) {
            Ok(mirror) => mirror,
            Err(e) => {
                warn!(
                    error = ?e,
                    "peer mirror setup failed; cross-node auto-accel discovery disabled"
                );
                None
            }
        };
        if peer_mirror.is_none() && peer_mirror_config.is_enabled() {
            warn!(
                endpoint = %peer_mirror_config.endpoint(),
                ca = ?peer_mirror_config.ca_path(),
                "peer mirror enabled in config but client could not be constructed; \
                 cross-node auto-accel discovery disabled"
            );
        }
        Self {
            content_store,
            stage_root: snapshotter_root.join("auto-accel"),
            peer_mirror,
            stage_locks: Arc::default(),
        }
    }

    /// Resolve an auto-accel manifest for `manifest_digest`, pulling it
    /// from a peer via the peer mirror when not already local. Tries in order:
    ///
    /// 1. Local `images.Get(synthetic-ref)` — hit on the producer node and
    ///    on any peer that already pulled this sidecar.
    /// 2. Direct HTTPS GET against the local peer mirror, then every
    ///    discovered/configured peer mirror (see [`crate::peer_mirror`] for the
    ///    failover semantics). On a hit, the OCI manifest + its config +
    ///    every layer (bootstrap, zran indexes, prefetch blob) land in the
    ///    local content store and the Image record is registered. A
    ///    categorised pull failure distinguishes "no peer has it" (clean
    ///    miss) from "mirror / registry is broken" (warn + still fall
    ///    through, but operator sees the signal).
    /// 3. Label-filter scan on the content store — covers legacy artifacts
    ///    uploaded before the image-record registration landed.
    ///
    /// Returns `Ok(None)` when nothing matches — the caller falls back to
    /// overlay. Named for the actual behaviour (not just a read-only
    /// "find") so callers see the mutation.
    pub async fn resolve_or_pull(
        &self,
        manifest_digest: &str,
    ) -> Result<Option<AutoAccelManifest>> {
        Ok(self.resolve_or_pull_outcome(manifest_digest).await?.0)
    }

    /// [`Self::resolve_or_pull`], also returning the peer pull's outcome when one ran (no
    /// Image record was found locally).
    pub async fn resolve_or_pull_outcome(
        &self,
        manifest_digest: &str,
    ) -> Result<(Option<AutoAccelManifest>, Option<PullOutcome>)> {
        let image_name = crate::auto_zran::auto_accel_image_name(manifest_digest);

        let mut resolved = self
            .content_store
            .images_get(&image_name)
            .await
            .unwrap_or_else(|e| {
                debug!(image_name = %image_name, error = %e, "auto-accel images.Get failed; will try pull");
                None
            });

        let mut pulled = None;
        if resolved.is_none() {
            // Drive a direct HTTPS pull through the peer mirror. If any mirror has
            // the image record, this brings everything down in one
            // transfer.
            let outcome = self.peer_pull(manifest_digest, &image_name).await;
            match &outcome {
                PullOutcome::Ok => {
                    info!(image_name = %image_name, "auto-accel pulled via peer mirror");
                    resolved = self
                        .content_store
                        .images_get(&image_name)
                        .await
                        .unwrap_or_else(|e| {
                            debug!(image_name = %image_name, error = %e, "post-pull images.Get failed");
                            None
                        });
                }
                PullOutcome::NotFound | PullOutcome::NoProvider => {
                    debug!(image_name = %image_name, ?outcome, "no mirror has this sidecar; falling back to label scan");
                }
                PullOutcome::RegistryError { status, body } => {
                    // Real configuration failure — surface loudly. Without
                    // this every pod on a misconfigured-mirror node would
                    // silently degrade to overlay forever.
                    warn!(
                        image_name = %image_name,
                        status,
                        body = %body,
                        "auto-accel pull failed: registry/mirror error (peer mirror mTLS, auth, daemon down?). Cross-node discovery degraded until fixed."
                    );
                }
                PullOutcome::ContentStoreError(error) => {
                    warn!(
                        image_name = %image_name,
                        error = %error,
                        "auto-accel peer pull fetched the sidecar but could not store it in containerd's content store"
                    );
                }
                PullOutcome::Disabled => {
                    debug!(image_name = %image_name, "peer mirror disabled or unconfigured; cross-node discovery skipped");
                }
            }
            pulled = Some(outcome);
        }

        let blob = match resolved {
            Some(info) => info,
            None => {
                // Label-filter fallback (legacy artifacts).
                let filters = vec![format!(
                    "labels.\"{LABEL_SUBJECT}\"=={manifest_digest},labels.\"{LABEL_ROLE}\"==manifest"
                )];
                let blobs = self.content_store.list_with_filters(filters).await?;
                let Some(blob) = pick_latest_manifest(&blobs).cloned() else {
                    return Ok((None, pulled));
                };
                blob
            }
        };

        // The Image record points at the OCI manifest. Parse it, fetch the
        // referenced config blob (which is our AutoAccelManifest JSON), and
        // return that to the caller.
        let manifest_bytes = self.content_store.fetch_bytes(&blob.digest).await?;
        let oci: serde_json::Value = serde_json::from_slice(&manifest_bytes)
            .with_context(|| format!("parse oci wrapper for {}", blob.digest))?;
        let config_digest = oci
            .get("config")
            .and_then(|c| c.get("digest"))
            .and_then(|d| d.as_str())
            .ok_or_else(|| anyhow!("oci manifest {} missing config.digest", blob.digest))?
            .to_string();
        let config_bytes = self.content_store.fetch_bytes(&config_digest).await?;
        let manifest: AutoAccelManifest = serde_json::from_slice(&config_bytes)
            .with_context(|| format!("parse auto-accel config blob {config_digest}"))?;
        if manifest.subject_manifest_digest != manifest_digest {
            warn!(
                expected = manifest_digest,
                got = manifest.subject_manifest_digest,
                "auto-accel manifest subject mismatch; ignoring"
            );
            return Ok((None, pulled));
        }
        if manifest.version != AUTO_ACCEL_MANIFEST_VERSION {
            debug!(
                version = manifest.version,
                "auto-accel manifest version is not the one this snapshotter serves; ignoring"
            );
            return Ok((None, pulled));
        }
        if let Err(e) = validate_manifest_digests(&manifest) {
            warn!(
                subject = manifest_digest,
                error = %e,
                "auto-accel sidecar config holds a non-canonical digest; ignoring"
            );
            return Ok((None, pulled));
        }
        info!(
            subject = manifest_digest,
            bootstrap = %manifest.bootstrap.digest,
            indexes = manifest.zran_indexes.len(),
            "auto-accel sidecar discovered"
        );
        Ok((Some(manifest), pulled))
    }

    /// Stage a backend directory with symlinks to all referenced blobs in
    /// containerd's content store, copy the merged bootstrap into a
    /// `stage/bootstrap` file. Idempotent: re-staging the same manifest
    /// is a no-op (the symlinks are recreated, the bootstrap is overwritten).
    ///
    /// Serialized per manifest digest: the `work_dir` is shared and live (a
    /// just-started daemon may already be reading `backend/`), so all writes
    /// below are atomic (write-temp + rename) and concurrent stagings of the
    /// same manifest take turns instead of interleaving.
    pub async fn stage(
        &self,
        manifest_digest: &str,
        manifest: &AutoAccelManifest,
    ) -> Result<StagedSidecar> {
        validate_digest(manifest_digest)?;
        validate_manifest_digests(manifest)?;
        let stage_lock = {
            let mut locks = self.stage_locks.lock().await;
            locks
                .entry(manifest_digest.to_string())
                .or_default()
                .clone()
        };
        let _guard = stage_lock.lock().await;

        let slug = slug_for_digest(manifest_digest)
            .ok_or_else(|| anyhow!("manifest digest {manifest_digest:?} is no sha256 digest"))?;
        let work_dir = self.stage_root.join(slug);
        let backend_dir = work_dir.join("backend");
        let stage_dir = work_dir.join("stage");
        std::fs::create_dir_all(&backend_dir)
            .with_context(|| format!("create auto-accel backend dir {}", backend_dir.display()))?;
        std::fs::create_dir_all(&stage_dir)
            .with_context(|| format!("create auto-accel stage dir {}", stage_dir.display()))?;

        // 1. Symlink each gzip layer (already in containerd's content store)
        //    into backend_dir/<bare-hex>. nydus's localfs backend keys blobs
        //    by their bare blob_id (no algorithm prefix).
        for layer in &manifest.zran_indexes {
            let layer_path = self.content_store.blob_path(&layer.layer_digest)?;
            if !layer_path.is_file() {
                return Err(anyhow!(
                    "gzip layer {} missing from content store",
                    layer_path.display()
                ));
            }
            let link = backend_dir.join(strip_sha256(&layer.layer_digest));
            symlink_force(&layer_path, &link)?;

            // 2. Symlink each zran index blob the same way.
            let index_path = self.content_store.blob_path(&layer.digest)?;
            ensure_present(&index_path, "zran index")?;
            let index_link = backend_dir.join(strip_sha256(&layer.digest));
            symlink_force(&index_path, &index_link)?;
        }

        // 3. Symlink the optional prefetch blob.
        if let Some(prefetch) = &manifest.prefetch_blob {
            let path = self.content_store.blob_path(&prefetch.digest)?;
            ensure_present(&path, "prefetch blob")?;
            let link = backend_dir.join(strip_sha256(&prefetch.digest));
            symlink_force(&path, &link)?;
        }

        // 4. Copy the merged bootstrap into the stage dir under the
        //    `bootstrap` name the fanotify handler expects. We use copy
        //    (not symlink) because the bootstrap is small and copy avoids
        //    the fanotify handler ever resolving a dangling link.
        let bootstrap_src = self.content_store.blob_path(&manifest.bootstrap.digest)?;
        ensure_present(&bootstrap_src, "bootstrap")?;
        let bootstrap_dst = stage_dir.join("bootstrap");
        copy_atomic(&bootstrap_src, &bootstrap_dst)?;

        Ok(StagedSidecar {
            bootstrap: bootstrap_dst,
            backend_dir,
            work_dir,
        })
    }

    /// Delete the sidecar Image record for `manifest_digest`, only while it
    /// still points at the target read here: a record repointed meanwhile is
    /// kept.
    async fn drop_record(&self, manifest_digest: &str) -> Result<()> {
        let image_name = crate::auto_zran::auto_accel_image_name(manifest_digest);
        match self.content_store.images_get(&image_name).await? {
            Some(record) => {
                self.content_store
                    .images_delete(&image_name, Some(&record.digest))
                    .await
            }
            None => Ok(()),
        }
    }

    /// Pull the auto-accel sidecar manifest + every referenced blob from
    /// the peer mirrors. Returns `PullOutcome::Disabled` when the
    /// mirror isn't configured (silent fallback to overlay), otherwise
    /// maps the HTTP responses to `Ok`, `NotFound` or `RegistryError`, and a
    /// failure to store the fetched sidecar locally to `ContentStoreError`.
    ///
    /// The whole sidecar is fetched and verified before anything is written,
    /// so a peer that fails any check leaves no trace in the content store.
    async fn peer_pull(&self, manifest_digest: &str, synthetic_ref: &str) -> PullOutcome {
        let Some(mirror) = self.peer_mirror.as_ref() else {
            return PullOutcome::Disabled;
        };
        let sidecar = match fetch_peer_sidecar(mirror, manifest_digest, synthetic_ref).await {
            Ok(s) => s,
            Err(o) => return o,
        };

        // The manifest write carries `gc.ref.content.config` +
        // `gc.ref.content.l.<n>` labels pointing at every blob the manifest
        // references. Without these labels containerd's GC orphans the
        // just-written config + layer blobs the moment GC runs (it does NOT
        // parse manifest JSON for GC walking). The producer (auto_zran)
        // mirrors the same pattern; consumer must match so the second pod on
        // this node doesn't refetch.
        let subject_labels = manifest_blob_labels(manifest_digest, synthetic_ref, &sidecar.oci);
        // One lease keeps every blob from containerd's GC until the Image record roots them.
        let upload = match self
            .content_store
            .begin_upload("auto-accel-peer-pull")
            .await
        {
            Ok(upload) => upload,
            Err(e) => {
                return PullOutcome::ContentStoreError(format!(
                    "create content store lease: {e:#}"
                ));
            }
        };
        // `write_bytes` keys the manifest by the digest of its own bytes; the
        // tag is synthetic, so no digest was known before the fetch.
        let manifest_digest_in_store = match upload
            .write_bytes(
                &sidecar.manifest,
                &format!(
                    "nydus-auto-accel-peer-manifest:{}",
                    strip_sha256(manifest_digest)
                ),
                subject_labels,
            )
            .await
        {
            Ok(d) => d,
            Err(e) => {
                return PullOutcome::ContentStoreError(format!(
                    "write manifest to content store: {e:#}"
                ));
            }
        };

        let skipped_edges: Vec<&str> = sidecar
            .blobs
            .iter()
            .filter_map(|b| b.layer_digest.as_deref())
            .filter(|d| !crate::source::trust::is_canonical_digest(d))
            .collect();
        if !skipped_edges.is_empty() {
            warn!(
                subject = manifest_digest,
                layers = ?skipped_edges,
                "peer sidecar names non-canonical layer digests; their index blobs get no GC edge"
            );
        }
        for blob in &sidecar.blobs {
            let labels = labels_for_role(
                manifest_digest,
                blob.role,
                synthetic_ref,
                blob.layer_digest.clone(),
            );
            if let Err(e) = upload
                .write_bytes(
                    &blob.bytes,
                    &format!(
                        "nydus-auto-accel-peer-{}:{}",
                        blob.role,
                        strip_sha256(&blob.digest)
                    ),
                    labels,
                )
                .await
            {
                return PullOutcome::ContentStoreError(format!(
                    "write blob {} to content store: {e:#}",
                    blob.digest
                ));
            }
        }

        // Register the Image record locally so the next pod hits
        // `images_get` straight away.
        // The lease is deleted only once the record verifiably points at this manifest.
        // Otherwise (a record for another manifest already existed, or registration failed)
        // the lease keeps the blobs until it expires; non-fatal for this pull, since the
        // label-scan fallback in `resolve_or_pull` still finds the manifest. Log loud so
        // operators see it.
        if let Err(e) = upload
            .finish_create(
                synthetic_ref,
                &manifest_digest_in_store,
                sidecar.manifest.len() as u64,
                OCI_MANIFEST_MEDIATYPE,
                image_record_labels(manifest_digest),
            )
            .await
        {
            warn!(
                image_name = %synthetic_ref,
                error = %format!("{e:#}"),
                "peer mirror pull wrote blobs but the Image record does not root them"
            );
        }

        PullOutcome::Ok
    }
}

/// A sidecar fetched from the peer mirror whose every byte has been checked.
struct PeerSidecar {
    manifest: Vec<u8>,
    oci: OciImageManifest,
    /// The config blob first, then each layer in manifest order.
    blobs: Vec<PeerBlob>,
}

struct PeerBlob {
    digest: String,
    role: &'static str,
    layer_digest: Option<String>,
    bytes: Vec<u8>,
}

fn pull_error(body: String) -> PullOutcome {
    PullOutcome::RegistryError { status: 0, body }
}

/// Fetch the sidecar for `manifest_digest` from the peer mirror and verify
/// it. The tag is synthetic, so the manifest is bound to the image by its
/// subject annotation (and the config's `subject_manifest_digest`), and every
/// blob by its descriptor digest and size. The bootstrap is not re-derived:
/// mirror peers are trusted to produce sidecars ("Sidecar trust model" in
/// ARCHITECTURE.md). All fetches share one deadline.
async fn fetch_peer_sidecar(
    mirror: &Arc<PeerMirror>,
    manifest_digest: &str,
    synthetic_ref: &str,
) -> std::result::Result<PeerSidecar, PullOutcome> {
    let (host, repo, tag) = split_synthetic_ref(synthetic_ref)
        .ok_or_else(|| pull_error(format!("malformed synthetic ref {synthetic_ref}")))?;
    let deadline = mirror.pull_deadline();
    // The mirror's query template supplies the load-bearing query parameter
    // (Spegel's `?ns=<registry>`); an empty template yields no query string.
    let query = mirror.artifact_query(&host);
    let fetch = async |path: String, accept: Option<&str>, max_bytes: u64| match mirror
        .fetch(&with_query(&path, &query), accept, max_bytes, deadline)
        .await
    {
        FetchResult::Ok(b) => Ok(b),
        FetchResult::Outcome(o) => Err(o),
        FetchResult::NotFound => Err(PullOutcome::NotFound),
        FetchResult::NoProvider => Err(PullOutcome::NoProvider),
        FetchResult::Error { status, body } => Err(PullOutcome::RegistryError { status, body }),
    };

    let manifest = fetch(
        format!("/v2/{repo}/manifests/{tag}"),
        Some(ACCEPT_MANIFEST),
        MAX_MANIFEST_BYTES,
    )
    .await?;
    let oci: OciImageManifest = serde_json::from_slice(&manifest).map_err(|e| {
        pull_error(format!(
            "parse oci manifest pulled from the peer mirror: {e}"
        ))
    })?;
    if oci.media_type != OCI_MANIFEST_MEDIATYPE {
        return Err(pull_error(format!(
            "unexpected manifest mediaType {}; expected {}",
            oci.media_type, OCI_MANIFEST_MEDIATYPE
        )));
    }
    let subject = oci.annotations.get(AUTO_ACCEL_SUBJECT_ANNOTATION);
    if subject.map(String::as_str) != Some(manifest_digest) {
        return Err(pull_error(format!(
            "peer mirror sidecar has subject {subject:?}, expected {manifest_digest}"
        )));
    }

    let config = (&oci.config, AUTO_ACCEL_CONFIG_MEDIATYPE);
    let layers = oci
        .layers
        .iter()
        .map(|l| (l, role_for_media_type(&l.media_type)));
    let mut blobs = Vec::with_capacity(oci.layers.len() + 1);
    for (desc, role) in std::iter::once(config).chain(layers) {
        // Only the manifest lookup tells whether a peer advertises the sidecar.
        let bytes = fetch(format!("/v2/{repo}/blobs/{}", desc.digest), None, desc.size)
            .await
            .map_err(|o| match o {
                PullOutcome::NoProvider => PullOutcome::NotFound,
                o => o,
            })?;
        // Unverified bytes would be committed under their own (wrong) digest:
        // the Image record registers, `resolve_or_pull` never re-pulls, and
        // `stage()` fails on the missing real digest forever.
        verify_sha256(&bytes, &desc.digest)
            .map_err(|e| pull_error(format!("peer mirror returned corrupt blob: {e}")))?;
        blobs.push(PeerBlob {
            digest: desc.digest.clone(),
            role,
            layer_digest: None,
            bytes,
        });
    }

    let config: AutoAccelManifest = serde_json::from_slice(&blobs[0].bytes)
        .map_err(|e| pull_error(format!("parse auto-accel config from the peer mirror: {e}")))?;
    if config.subject_manifest_digest != manifest_digest {
        return Err(pull_error(format!(
            "peer mirror sidecar config has subject {}, expected {manifest_digest}",
            config.subject_manifest_digest
        )));
    }
    validate_manifest_digests(&config)
        .map_err(|e| pull_error(format!("peer mirror sidecar config: {e}")))?;
    // The layer an index blob reads (and roots by its GC edge) is the one `stage()` links, taken
    // from the verified config, never from the manifest's unchecked layer annotation.
    for blob in &mut blobs[1..] {
        blob.layer_digest = config
            .zran_indexes
            .iter()
            .find(|z| z.digest == blob.digest)
            .map(|z| z.layer_digest.clone());
    }

    Ok(PeerSidecar {
        manifest,
        oci,
        blobs,
    })
}

/// When multiple auto-accel manifests claim the same subject (e.g. two nodes
/// converted with different prefetch profiles), prefer whichever blob has the
/// largest size — heuristically the most-complete profile. Fall back to the
/// lexicographically-largest digest for stable ordering when sizes match.
fn pick_latest_manifest(blobs: &[ContentInfo]) -> Option<&ContentInfo> {
    let mut best: Option<&ContentInfo> = None;
    for blob in blobs {
        match best {
            None => best = Some(blob),
            Some(prev) if blob.size > prev.size => best = Some(blob),
            Some(prev) if blob.size == prev.size && blob.digest > prev.digest => best = Some(blob),
            _ => {}
        }
    }
    best
}

/// A blob the sidecar's Image record roots (bootstrap, zran index, prefetch
/// blob) is missing from the content store, so the record cannot be served.
#[derive(Debug, thiserror::Error)]
#[error("{kind} {} missing from content store", path.display())]
struct MissingSidecarBlob {
    kind: &'static str,
    path: PathBuf,
}

fn ensure_present(path: &Path, kind: &'static str) -> Result<()> {
    if !path.is_file() {
        return Err(MissingSidecarBlob {
            kind,
            path: path.to_path_buf(),
        }
        .into());
    }
    Ok(())
}

/// (Re)point `link` at `target` without any window where the name is missing:
/// the symlink is created under a temp name and `rename(2)`d over the final
/// one. A remove+create pair would briefly leave the blob name dangling for a
/// daemon that is already serving out of this backend dir.
pub(crate) fn symlink_force(target: &Path, link: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        let tmp = link.with_extension("tmp-link");
        let _ = std::fs::remove_file(&tmp);
        std::os::unix::fs::symlink(target, &tmp)
            .with_context(|| format!("symlink {} -> {}", tmp.display(), target.display()))?;
        std::fs::rename(&tmp, link).with_context(|| {
            format!(
                "rename symlink {} into place at {}",
                tmp.display(),
                link.display()
            )
        })
    }
    #[cfg(not(unix))]
    {
        copy_atomic(target, link)
    }
}

/// Copy `src` to `dst` atomically (write to a temp name in the destination
/// directory, then `rename(2)`), so a reader never observes a half-written
/// `dst`. Callers serialize per destination via the stage lock, so the fixed
/// temp suffix cannot collide.
fn copy_atomic(src: &Path, dst: &Path) -> Result<()> {
    let tmp = dst.with_extension("tmp-copy");
    std::fs::copy(src, &tmp)
        .with_context(|| format!("copy {} -> {}", src.display(), tmp.display()))?;
    std::fs::rename(&tmp, dst)
        .with_context(|| format!("rename {} into place at {}", tmp.display(), dst.display()))
}

/// `stage()` turns every blob digest of a sidecar config into a content-store path and a
/// `backend/` entry, so each must be canonical.
fn validate_manifest_digests(
    manifest: &AutoAccelManifest,
) -> std::result::Result<(), crate::source::trust::TrustError> {
    let layers = manifest
        .zran_indexes
        .iter()
        .flat_map(|l| [&l.layer_digest, &l.digest]);
    let prefetch = manifest.prefetch_blob.iter().map(|p| &p.digest);
    for digest in std::iter::once(&manifest.bootstrap.digest)
        .chain(layers)
        .chain(prefetch)
    {
        validate_digest(digest)?;
    }
    Ok(())
}

fn strip_sha256(digest: &str) -> &str {
    digest.strip_prefix("sha256:").unwrap_or(digest)
}

/// Verify that `bytes` hash to the expected `sha256:<hex>` digest. Peer-mirror
/// responses are untrusted input: everything pulled from a peer must pass this
/// before it is written to the content store or parsed further.
fn verify_sha256(bytes: &[u8], expected: &str) -> std::result::Result<(), String> {
    use sha2::{Digest, Sha256};
    let Some(want) = expected.strip_prefix("sha256:") else {
        return Err(format!(
            "unsupported digest algorithm in {expected}; only sha256 is supported"
        ));
    };
    let got = hex::encode(Sha256::digest(bytes));
    if got.eq_ignore_ascii_case(want) {
        Ok(())
    } else {
        Err(format!(
            "digest mismatch: expected {expected}, computed sha256:{got}"
        ))
    }
}

/// Map an OCI layer mediaType from our producer to the `role` label we
/// stamp on the corresponding content blob. Unknown mediaTypes fall back
/// to `"index"` to match the producer's per-layer default (zran indexes
/// are by far the most common layer kind in a sidecar).
fn role_for_media_type(media_type: &str) -> &'static str {
    match media_type {
        AUTO_ACCEL_BOOTSTRAP_MEDIATYPE => "bootstrap",
        AUTO_ACCEL_PREFETCH_MEDIATYPE => "prefetch-blob",
        // `index` covers the canonical zran-index mediaType AND any
        // unknown mediaType (defensive against a producer-side rename).
        _ => "index",
    }
}

/// Build the label set the local content store expects for a pulled
/// blob. Mirrors the producer side so an `images_get` after a
/// peer-mirror-pulled blob hands back the same shape a locally-converted blob
/// would.
fn labels_for_role(
    manifest_digest: &str,
    role: &str,
    synthetic_ref: &str,
    layer_digest: Option<String>,
) -> HashMap<String, String> {
    let mut m = HashMap::new();
    m.insert(LABEL_SUBJECT.to_string(), manifest_digest.to_string());
    m.insert(LABEL_ROLE.to_string(), role.to_string());
    m.insert(LABEL_DISTRIBUTION_SOURCE.to_string(), "sidecar".to_string());
    if let Some(ld) = layer_digest {
        insert_layer_labels(&mut m, &ld);
    }
    // The synthetic ref is also kept as an annotation hint so logs +
    // `ctr content ls` show which sidecar this blob belongs to.
    m.insert(
        "containerd.io/snapshot/nydus.auto-accel.subject-image".to_string(),
        synthetic_ref.to_string(),
    );
    m
}

/// Labels for the OCI manifest blob itself: the `labels_for_role` base
/// plus one `gc.ref.content.*` edge per referenced blob so containerd's
/// GC keeps the config + layers alive exactly as long as the manifest.
/// Containerd does NOT parse manifest JSON when walking GC references —
/// without these labels every referenced blob is an orphan at the next
/// GC pass.
fn manifest_blob_labels(
    manifest_digest: &str,
    synthetic_ref: &str,
    oci: &OciImageManifest,
) -> HashMap<String, String> {
    let mut labels = labels_for_role(manifest_digest, "manifest", synthetic_ref, None);
    labels.insert(
        "containerd.io/gc.ref.content.config".to_string(),
        oci.config.digest.clone(),
    );
    for (i, layer) in oci.layers.iter().enumerate() {
        labels.insert(
            format!("containerd.io/gc.ref.content.l.{}", i),
            layer.digest.clone(),
        );
    }
    labels
}

/// Labels stamped on the Image record itself. The producer uses the same
/// shape — keep it identical so an `images_get` after a peer-mirror-pulled
/// record returns the same labels callers expect. Pinned like the producer's
/// record, so kubelet's image GC leaves it to the reconciler's sidecar sweep.
fn image_record_labels(manifest_digest: &str) -> HashMap<String, String> {
    let mut m = HashMap::new();
    m.insert(LABEL_SUBJECT.to_string(), manifest_digest.to_string());
    m.insert(LABEL_ROLE.to_string(), "manifest".to_string());
    m.insert(LABEL_DISTRIBUTION_SOURCE.to_string(), "sidecar".to_string());
    m.insert(CRI_PINNED_LABEL.to_string(), CRI_PINNED_VALUE.to_string());
    m
}

/// Append a peer-mirror query string to a `/v2/...` path. `None` (empty
/// query template) yields the bare path; `Some(q)` yields `<path>?<q>`.
/// The query is the mirror's [`PeerMirror::artifact_query`] output — for the
/// Spegel presets that is the load-bearing `ns=<registry>`.
fn with_query(path: &str, query: &Option<String>) -> String {
    match query {
        Some(q) => format!("{path}?{q}"),
        None => path.to_string(),
    }
}

/// Split a synthetic ref `<host>/<repo>:<tag>` into its three components.
/// Returns `None` for any shape we can't parse — that surfaces as a
/// `RegistryError { status: 0, ... }` in `peer_pull`.
fn split_synthetic_ref(synthetic_ref: &str) -> Option<(String, String, String)> {
    let (host_and_repo, tag) = synthetic_ref.rsplit_once(':')?;
    let (host, repo) = host_and_repo.split_once('/')?;
    if host.is_empty() || repo.is_empty() || tag.is_empty() {
        return None;
    }
    Some((host.to_string(), repo.to_string(), tag.to_string()))
}

/// Per-manifest slug for staging dirs: the first 16 digits of the bare hex (no `sha256:`
/// prefix), so the resulting path is short and `ls`-friendly. `None` unless the digest is a
/// sha256 digest (64 lowercase hex digits, prefixed or not); sidecar record names come from any
/// containerd client.
pub(crate) fn slug_for_digest(manifest_digest: &str) -> Option<String> {
    let hex = strip_sha256(manifest_digest);
    // 16 chars is plenty for collision avoidance in the per-manifest scratch
    // namespace; the full digest already lives in the auto-accel manifest.
    (hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .then(|| hex[..16].to_string())
}

/// Top-level "owns" wrapper for the sidecar locator + the result of one
/// resolution. Constructed in `serve_with_supervisor` only when auto-accel
/// is enabled. Held in `Arc` so cloning is cheap.
#[derive(Clone)]
pub struct AutoAccelDiscovery {
    pub locator: Arc<SidecarLocator>,
}

impl AutoAccelDiscovery {
    pub fn new(
        content_store: ContentStoreClient,
        snapshotter_root: &Path,
        peer_mirror_config: &PeerMirrorConfig,
    ) -> Self {
        Self {
            locator: Arc::new(SidecarLocator::new(
                content_store,
                snapshotter_root,
                peer_mirror_config,
            )),
        }
    }

    /// One-shot helper: resolve-or-pull + stage in one call. Returns
    /// `Ok(None)` if no sidecar exists; the caller falls back to overlay.
    ///
    /// A sidecar whose record lost a blob it roots is repaired here, on the
    /// first Prepare that needs it: the record is deleted (only while it
    /// still points at the manifest just found broken) and the sidecar is
    /// resolved again, which pulls it from a peer. Without a peer this is
    /// `Ok(None)`: the caller serves overlay and enqueues a conversion.
    ///
    /// The record roots the blobs a live mount's daemon rebuild reopens, so it is kept while
    /// `in_use` says a live mount serves the sidecar's work dir; the caller then serves overlay.
    pub async fn resolve(
        &self,
        manifest_digest: &str,
        in_use: impl AsyncFnOnce() -> bool,
    ) -> Result<Option<StagedSidecar>> {
        let Some(manifest) = self.locator.resolve_or_pull(manifest_digest).await? else {
            return Ok(None);
        };
        match self.locator.stage(manifest_digest, &manifest).await {
            Err(e) if e.is::<MissingSidecarBlob>() => {
                if in_use().await {
                    warn!(
                        subject = manifest_digest,
                        error = %e,
                        "auto-accel sidecar lost a blob; keeping its record, which a live mount uses"
                    );
                    return Ok(None);
                }
                warn!(
                    subject = manifest_digest,
                    error = %e,
                    "auto-accel sidecar lost a blob; dropping its record and resolving it again"
                );
                self.locator.drop_record(manifest_digest).await?;
                let Some(manifest) = self.locator.resolve_or_pull(manifest_digest).await? else {
                    return Ok(None);
                };
                self.locator
                    .stage(manifest_digest, &manifest)
                    .await
                    .map(Some)
            }
            staged => staged.map(Some),
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) mod test_support {
    use super::*;
    use crate::peer_mirror::test_support;

    /// Fetch and verify `subject`'s sidecar from the peer at `url`, as a peer pull does, and
    /// store its blobs in `content`, a `blobs/sha256` directory. Returns its config.
    pub(crate) async fn pull_into(url: &str, subject: &str, content: &Path) -> AutoAccelManifest {
        let mirror = test_support::mirror(url, std::time::Duration::from_secs(30));
        let name = crate::auto_zran::auto_accel_image_name(subject);
        let sidecar = match fetch_peer_sidecar(&mirror, subject, &name).await {
            Ok(sidecar) => sidecar,
            Err(outcome) => panic!("peer pull: {outcome:?}"),
        };
        for blob in &sidecar.blobs {
            std::fs::write(content.join(strip_sha256(&blob.digest)), &blob.bytes).unwrap();
        }
        serde_json::from_slice(&sidecar.blobs[0].bytes).unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auto_accel_oci::{AUTO_ACCEL_INDEX_MEDIATYPE, OciDescriptor};

    #[test]
    fn verify_sha256_accepts_matching_and_rejects_corrupt_bytes() {
        // sha256("hello") — a peer-mirror response must match the digest it was
        // requested under before it may touch the content store.
        let digest = "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
        assert!(verify_sha256(b"hello", digest).is_ok());
        assert!(
            verify_sha256(b"hello", &digest.to_uppercase().replace("SHA256", "sha256")).is_ok()
        );
        let err = verify_sha256(b"corrupted", digest).unwrap_err();
        assert!(err.contains("digest mismatch"), "{err}");
        assert!(verify_sha256(b"hello", "sha512:abc").is_err());
    }

    #[test]
    fn pick_latest_prefers_larger_size_then_digest() {
        let a = ContentInfo {
            digest: "sha256:aaa".into(),
            size: 10,
            labels: HashMap::new(),
        };
        let b = ContentInfo {
            digest: "sha256:bbb".into(),
            size: 20,
            labels: HashMap::new(),
        };
        let c = ContentInfo {
            digest: "sha256:ccc".into(),
            size: 20,
            labels: HashMap::new(),
        };
        let blobs = vec![a.clone(), b.clone(), c.clone()];
        assert_eq!(pick_latest_manifest(&blobs).unwrap().digest, "sha256:ccc");
        let blobs = vec![a, b];
        assert_eq!(pick_latest_manifest(&blobs).unwrap().digest, "sha256:bbb");
    }

    #[test]
    fn slug_for_digest_strips_prefix_and_truncates() {
        let hex = format!("abcdef1234567890{}", "0".repeat(48));
        let slug = Some("abcdef1234567890".to_string());
        assert_eq!(slug_for_digest(&format!("sha256:{hex}")), slug);
        assert_eq!(slug_for_digest(&hex), slug);
        // Only a sha256 digest has a slug: short, upper-case or non-ASCII names do not, and
        // never panic.
        assert_eq!(slug_for_digest("abc"), None);
        assert_eq!(slug_for_digest(&hex.to_uppercase()), None);
        assert_eq!(slug_for_digest(&"é".repeat(32)), None);
    }

    /// `split_synthetic_ref` is the producer/consumer contract for the
    /// `<host>/<repo>:<tag>` shape. Pin it so a rename on either side
    /// fails at compile/test time, not at runtime when a pull lands on a
    /// peer node.
    #[test]
    fn split_synthetic_ref_parses_the_canonical_shape() {
        let (host, repo, tag) =
            split_synthetic_ref("nydus.auto-accel.local/sidecar:e6017bb").unwrap();
        assert_eq!(host, "nydus.auto-accel.local");
        assert_eq!(repo, "sidecar");
        assert_eq!(tag, "e6017bb");
    }

    #[test]
    fn split_synthetic_ref_rejects_missing_pieces() {
        assert!(split_synthetic_ref("nydus.auto-accel.local").is_none()); // no `:`
        assert!(split_synthetic_ref("nydus.auto-accel.local/sidecar").is_none()); // no `:`
        assert!(split_synthetic_ref(":e6017bb").is_none()); // no host/repo
        assert!(split_synthetic_ref("nydus.auto-accel.local/:e6017bb").is_none()); // empty repo
        assert!(split_synthetic_ref("nydus.auto-accel.local/sidecar:").is_none()); // empty tag
    }

    /// `role_for_media_type` is the mediaType → role translation the
    /// consumer uses when stamping labels on a peer-mirror-pulled blob. Keep
    /// it pinned so a producer-side mediaType rename fails here, not at
    /// runtime when the wrong label lands on a blob.
    #[test]
    fn role_for_media_type_maps_each_known_layer_kind() {
        assert_eq!(
            role_for_media_type(AUTO_ACCEL_BOOTSTRAP_MEDIATYPE),
            "bootstrap"
        );
        assert_eq!(role_for_media_type(AUTO_ACCEL_INDEX_MEDIATYPE), "index");
        assert_eq!(
            role_for_media_type(AUTO_ACCEL_PREFETCH_MEDIATYPE),
            "prefetch-blob"
        );
        assert_eq!(role_for_media_type("something/unknown"), "index");
    }

    fn descriptor(media_type: &str, digest: &str) -> OciDescriptor {
        OciDescriptor {
            media_type: media_type.to_string(),
            digest: digest.to_string(),
            size: 1,
            annotations: HashMap::new(),
        }
    }

    /// A peer-pulled bootstrap is labelled by `labels_for_role`, which never marks it as built
    /// here.
    #[test]
    fn peer_pulled_blobs_are_never_marked_built_on_node() {
        for role in ["bootstrap", "index", "prefetch-blob", "config"] {
            let labels = labels_for_role("sha256:s", role, "r:t", Some("sha256:l".into()));
            assert!(!labels.contains_key(LABEL_BUILT_ON_NODE), "{role}");
        }
    }

    /// A peer-pulled index blob roots its layer directly, beside the subject edge; a
    /// non-canonical digest from the peer gets the plain label only.
    #[test]
    fn peer_pulled_index_blob_has_a_gc_edge_to_its_layer() {
        let layer = format!("sha256:{}", "ab".repeat(32));
        let labels = labels_for_role("sha256:s", "index", "r:t", Some(layer.clone()));
        assert_eq!(labels.get(LABEL_LAYER_GC_REF), Some(&layer));
        assert_eq!(labels.get(LABEL_LAYER_DIGEST), Some(&layer));
        assert_eq!(labels.get(LABEL_SUBJECT).unwrap(), "sha256:s");

        let labels = labels_for_role("sha256:s", "index", "r:t", Some("sha256:l".into()));
        assert!(!labels.contains_key(LABEL_LAYER_GC_REF));
        assert_eq!(labels.get(LABEL_LAYER_DIGEST).unwrap(), "sha256:l");
        let labels = labels_for_role("sha256:s", "bootstrap", "r:t", None);
        assert!(!labels.contains_key(LABEL_LAYER_GC_REF));
    }

    /// The GC-edge labels on the manifest blob are what keep the config
    /// and layer blobs alive across containerd GC passes. A missing edge
    /// here resurfaces as a peer-mirror 404 for a referenced blob on every
    /// consumer node — pin the full shape.
    #[test]
    fn manifest_blob_labels_carry_gc_edges_for_all_references() {
        let oci = OciImageManifest {
            schema_version: 2,
            media_type: OCI_MANIFEST_MEDIATYPE.to_string(),
            config: descriptor(AUTO_ACCEL_CONFIG_MEDIATYPE, "sha256:cfg"),
            layers: vec![
                descriptor(AUTO_ACCEL_BOOTSTRAP_MEDIATYPE, "sha256:boot"),
                descriptor(AUTO_ACCEL_INDEX_MEDIATYPE, "sha256:idx0"),
                descriptor(AUTO_ACCEL_PREFETCH_MEDIATYPE, "sha256:pf"),
            ],
            annotations: HashMap::new(),
        };
        let labels =
            manifest_blob_labels("sha256:subject", "nydus.auto-accel.local/sidecar:t", &oci);
        assert_eq!(
            labels.get("containerd.io/gc.ref.content.config").unwrap(),
            "sha256:cfg"
        );
        assert_eq!(
            labels.get("containerd.io/gc.ref.content.l.0").unwrap(),
            "sha256:boot"
        );
        assert_eq!(
            labels.get("containerd.io/gc.ref.content.l.1").unwrap(),
            "sha256:idx0"
        );
        assert_eq!(
            labels.get("containerd.io/gc.ref.content.l.2").unwrap(),
            "sha256:pf"
        );
        // Base labels still present.
        assert_eq!(labels.get(LABEL_SUBJECT).unwrap(), "sha256:subject");
        assert_eq!(labels.get(LABEL_ROLE).unwrap(), "manifest");
    }

    mod peer {
        use super::*;
        use crate::auto_accel_oci::{
            AUTO_ACCEL_LAYER_DIGEST_ANNOTATION, OciManifestInputs, build_oci_manifest,
        };
        use crate::auto_zran::{AutoAccelDescriptor, AutoAccelLayerDescriptor};
        use crate::peer_mirror::test_support::{self, Reply};
        use std::time::Duration;

        const SUBJECT: &str =
            "sha256:1111111111111111111111111111111111111111111111111111111111111111";
        const OTHER: &str =
            "sha256:2222222222222222222222222222222222222222222222222222222222222222";

        fn sha256(bytes: &[u8]) -> String {
            use sha2::{Digest, Sha256};
            format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
        }

        /// A sidecar for `SUBJECT` as the producer publishes it.
        struct Sidecar {
            manifest: OciImageManifest,
            config: serde_json::Value,
            bootstrap: Vec<u8>,
            index: Vec<u8>,
        }

        impl Sidecar {
            fn new() -> Self {
                let bootstrap = b"bootstrap".to_vec();
                let index = b"zran index".to_vec();
                let mut sidecar = Self {
                    manifest: build_oci_manifest(&OciManifestInputs {
                        subject_manifest_digest: SUBJECT,
                        config_digest: "",
                        config_size: 0,
                        bootstrap: &AutoAccelDescriptor {
                            digest: sha256(&bootstrap),
                            size: bootstrap.len() as u64,
                        },
                        zran_indexes: &[AutoAccelLayerDescriptor {
                            layer_digest: OTHER.to_string(),
                            digest: sha256(&index),
                            size: index.len() as u64,
                        }],
                        prefetch_blob: None,
                    }),
                    config: serde_json::json!({
                        "version": AUTO_ACCEL_MANIFEST_VERSION,
                        "subject_manifest_digest": SUBJECT,
                        "image_ref": "example.com/app:1",
                        "bootstrap": {"digest": sha256(&bootstrap), "size": bootstrap.len()},
                        "zran_indexes": [{
                            "layer_digest": OTHER,
                            "digest": sha256(&index),
                            "size": index.len(),
                        }],
                        "prefetch_blob": null,
                    }),
                    bootstrap,
                    index,
                };
                sidecar.set_config(sidecar.config.clone());
                sidecar
            }

            fn set_config(&mut self, config: serde_json::Value) {
                let bytes = serde_json::to_vec(&config).unwrap();
                self.manifest.config.digest = sha256(&bytes);
                self.manifest.config.size = bytes.len() as u64;
                self.config = config;
            }

            /// Serve the sidecar, with `tweak` applied to the route table.
            fn serve(&self, tweak: impl FnOnce(&mut HashMap<String, Reply>)) -> String {
                let name = crate::auto_zran::auto_accel_image_name(SUBJECT);
                let (_, repo, tag) = split_synthetic_ref(&name).unwrap();
                let blob = |d: &str| format!("/v2/{repo}/blobs/{d}");
                let config = serde_json::to_vec(&self.config).unwrap();
                let mut routes = HashMap::from([
                    (
                        format!("/v2/{repo}/manifests/{tag}"),
                        Reply::Body(serde_json::to_vec(&self.manifest).unwrap()),
                    ),
                    (blob(&self.manifest.config.digest), Reply::Body(config)),
                    (
                        blob(&sha256(&self.bootstrap)),
                        Reply::Body(self.bootstrap.clone()),
                    ),
                    (blob(&sha256(&self.index)), Reply::Body(self.index.clone())),
                ]);
                tweak(&mut routes);
                test_support::serve(routes)
            }

            fn bootstrap_path(&self) -> String {
                let name = crate::auto_zran::auto_accel_image_name(SUBJECT);
                let (_, repo, _) = split_synthetic_ref(&name).unwrap();
                format!("/v2/{repo}/blobs/{}", sha256(&self.bootstrap))
            }
        }

        /// Fetch `SUBJECT`'s sidecar from `url` on its own thread, failing
        /// the test instead of hanging it.
        fn fetch(url: &str, request_timeout: Duration) -> Result<PeerSidecar, PullOutcome> {
            let mirror = test_support::mirror(url, request_timeout);
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let name = crate::auto_zran::auto_accel_image_name(SUBJECT);
                let result = compio::runtime::Runtime::new()
                    .unwrap()
                    .block_on(fetch_peer_sidecar(&mirror, SUBJECT, &name));
                let _ = tx.send(result);
            });
            rx.recv_timeout(Duration::from_secs(10))
                .expect("peer sidecar fetch hung")
        }

        fn fetch_err(url: &str, request_timeout: Duration) -> String {
            match fetch(url, request_timeout) {
                Ok(_) => panic!("peer sidecar unexpectedly verified"),
                Err(PullOutcome::RegistryError { body, .. }) => body,
                Err(o) => panic!("unexpected outcome {o:?}"),
            }
        }

        #[test]
        fn valid_sidecar_verifies() {
            let sidecar = Sidecar::new();
            let got = fetch(&sidecar.serve(|_| {}), Duration::from_secs(5)).unwrap();
            let roles: Vec<_> = got.blobs.iter().map(|b| b.role).collect();
            assert_eq!(roles, [AUTO_ACCEL_CONFIG_MEDIATYPE, "bootstrap", "index"]);
            assert_eq!(got.blobs[1].bytes, sidecar.bootstrap);
            assert_eq!(got.blobs[2].layer_digest.as_deref(), Some(OTHER));
        }

        /// An index blob's layer comes from the verified config: a manifest annotation naming
        /// another layer does not decide its GC edge.
        #[test]
        fn index_layer_digest_comes_from_the_config_not_the_annotation() {
            let mut sidecar = Sidecar::new();
            let forged = format!("sha256:{}", "3".repeat(64));
            sidecar.manifest.layers[1]
                .annotations
                .insert(AUTO_ACCEL_LAYER_DIGEST_ANNOTATION.to_string(), forged);
            let got = fetch(&sidecar.serve(|_| {}), Duration::from_secs(5)).unwrap();
            assert_eq!(got.blobs[2].layer_digest.as_deref(), Some(OTHER));
            assert_eq!(got.blobs[1].layer_digest, None, "bootstrap");
        }

        #[test]
        fn sidecar_for_another_image_is_rejected() {
            let mut sidecar = Sidecar::new();
            sidecar
                .manifest
                .annotations
                .insert(AUTO_ACCEL_SUBJECT_ANNOTATION.to_string(), OTHER.to_string());
            let err = fetch_err(&sidecar.serve(|_| {}), Duration::from_secs(5));
            assert!(err.contains("subject"), "unexpected error: {err}");
        }

        #[test]
        fn config_for_another_image_is_rejected() {
            let mut sidecar = Sidecar::new();
            let mut config = sidecar.config.clone();
            config["subject_manifest_digest"] = OTHER.into();
            sidecar.set_config(config);
            let err = fetch_err(&sidecar.serve(|_| {}), Duration::from_secs(5));
            assert!(
                err.contains("config has subject"),
                "unexpected error: {err}"
            );
        }

        #[test]
        fn blob_with_wrong_digest_is_rejected() {
            let sidecar = Sidecar::new();
            let path = sidecar.bootstrap_path();
            let url = sidecar.serve(|r| {
                r.insert(path, Reply::Body(b"bootstrqp".to_vec()));
            });
            let err = fetch_err(&url, Duration::from_secs(5));
            assert!(err.contains("digest mismatch"), "unexpected error: {err}");
        }

        #[test]
        fn blob_larger_than_its_descriptor_is_rejected() {
            let sidecar = Sidecar::new();
            let path = sidecar.bootstrap_path();
            let url = sidecar.serve(|r| {
                r.insert(path, Reply::Endless(1 << 20));
            });
            let err = fetch_err(&url, Duration::from_secs(5));
            assert!(err.contains("exceeds"), "unexpected error: {err}");
        }

        #[test]
        fn peer_stalling_mid_sidecar_times_out() {
            let sidecar = Sidecar::new();
            let path = sidecar.bootstrap_path();
            let url = sidecar.serve(|r| {
                r.insert(path, Reply::StallAfterHeaders);
            });
            let err = fetch_err(&url, Duration::from_millis(300));
            assert!(err.contains("timed out"), "unexpected error: {err}");
        }

        /// Every digest of a peer's config becomes a path in `stage()`, so a single
        /// non-canonical one refuses the whole sidecar.
        #[test]
        fn config_with_a_non_canonical_digest_is_rejected() {
            let index = sha256(b"zran index");
            let upper = format!("sha256:{}", "AB".repeat(32));
            let layer = |layer_digest: &str, digest: &str| serde_json::json!([{"layer_digest": layer_digest, "digest": digest, "size": 10}]);
            let cases = [
                ("zran_indexes", layer("/etc/passwd", &index)),
                ("zran_indexes", layer(OTHER, "sha256:../../x")),
                ("zran_indexes", layer(&upper, &index)),
                (
                    "bootstrap",
                    serde_json::json!({"digest": "sha256:../../../etc/shadow", "size": 9}),
                ),
                (
                    "prefetch_blob",
                    serde_json::json!({"digest": "/etc/passwd", "size": 1}),
                ),
            ];
            for (field, value) in cases {
                let mut sidecar = Sidecar::new();
                let mut config = sidecar.config.clone();
                config[field] = value.clone();
                sidecar.set_config(config);
                let err = fetch_err(&sidecar.serve(|_| {}), Duration::from_secs(5));
                assert!(err.contains("invalid digest"), "{field} = {value}: {err}");
            }
        }

        /// `peer_pull` gets past verification to the content-store write
        /// (here a containerd socket that does not exist, so the upload lease fails first).
        #[test]
        fn peer_pull_of_a_valid_sidecar_reaches_the_content_store() {
            let dir = tempfile::tempdir().unwrap();
            let url = Sidecar::new().serve(|_| {});
            let content_store = ContentStoreClient::new(&crate::config::ContainerdConfig {
                address: Some(dir.path().join("containerd.sock")),
                ..Default::default()
            })
            .unwrap();
            let locator = SidecarLocator {
                content_store,
                stage_root: dir.path().join("auto-accel"),
                peer_mirror: Some(test_support::mirror(&url, Duration::from_secs(5))),
                stage_locks: Arc::default(),
            };
            let name = crate::auto_zran::auto_accel_image_name(SUBJECT);
            let outcome = compio::runtime::Runtime::new()
                .unwrap()
                .block_on(locator.peer_pull(SUBJECT, &name));
            // A containerd that cannot be reached is not reported as a mirror error.
            match outcome {
                PullOutcome::ContentStoreError(error) => {
                    assert!(error.contains("lease"), "unexpected error: {error}")
                }
                o => panic!("unexpected outcome {o:?}"),
            }
        }
    }

    /// Only a sidecar of the current [`AUTO_ACCEL_MANIFEST_VERSION`] is
    /// served: one written under another version is ignored, so the image
    /// falls back to overlay and is converted again.
    #[test]
    fn resolve_serves_only_the_current_manifest_version() {
        use crate::auto_zran::{AutoAccelDescriptor, auto_accel_image_name};
        use crate::test_containerd::{FakeContainerd, config, image, serve};

        let subject = |n: u32| format!("sha256:{n:064x}");
        let (old, current) = (subject(1), subject(2));
        let mut fake = FakeContainerd::default();
        for (i, (subject, version)) in [
            (&old, AUTO_ACCEL_MANIFEST_VERSION - 1),
            (&current, AUTO_ACCEL_MANIFEST_VERSION),
        ]
        .into_iter()
        .enumerate()
        {
            let (wrapper, config_digest) = (
                format!("sha256:{:064x}", 0x10 + i),
                format!("sha256:{:064x}", 0x20 + i),
            );
            let manifest = AutoAccelManifest {
                version,
                subject_manifest_digest: subject.clone(),
                image_ref: "reg/app:1".to_string(),
                bootstrap: AutoAccelDescriptor {
                    digest: format!("sha256:{:064x}", 0x30 + i),
                    size: 1,
                },
                zran_indexes: Vec::new(),
                prefetch_blob: None,
                architecture: "amd64".to_string(),
                os: "linux".to_string(),
                rootfs: crate::auto_zran::OciConfigRootfs {
                    kind: "layers".to_string(),
                    diff_ids: Vec::new(),
                },
            };
            fake.images.push(image(
                &auto_accel_image_name(subject),
                OCI_MANIFEST_MEDIATYPE,
                &wrapper,
            ));
            let oci = serde_json::json!({ "config": { "digest": config_digest } });
            fake.blobs.insert(wrapper, Ok(oci.to_string().into_bytes()));
            fake.blobs
                .insert(config_digest, Ok(serde_json::to_vec(&manifest).unwrap()));
        }
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("containerd.sock");
        serve(&socket, fake);
        let locator = SidecarLocator::new(
            ContentStoreClient::new(&config(&socket, dir.path())).unwrap(),
            dir.path(),
            &PeerMirrorConfig::default(),
        );
        compio::runtime::Runtime::new().unwrap().block_on(async {
            assert!(locator.resolve_or_pull(&old).await.unwrap().is_none());
            let served = locator.resolve_or_pull(&current).await.unwrap().unwrap();
            assert_eq!(served.version, AUTO_ACCEL_MANIFEST_VERSION);
            assert_eq!(served.subject_manifest_digest, current);
        });
    }

    /// A sidecar record that lost a blob it roots is dropped on the first
    /// resolve no live mount uses it, so the image is pulled from a peer or
    /// converted again instead of failing every Prepare. A dangling `backend/`
    /// link from an earlier staging is replaced once the blobs are back.
    #[test]
    fn resolve_drops_a_record_with_a_missing_blob_and_restages_later() {
        use crate::auto_zran::{
            AutoAccelDescriptor, AutoAccelLayerDescriptor, auto_accel_image_name,
        };
        use crate::test_containerd::{FakeContainerd, config, image, serve};

        let digest = |n: u32| format!("sha256:{n:064x}");
        let (subject, wrapper, config_digest) = (digest(1), digest(2), digest(3));
        let (bootstrap, layer, index) = (digest(4), digest(5), digest(6));
        let manifest = AutoAccelManifest {
            version: AUTO_ACCEL_MANIFEST_VERSION,
            subject_manifest_digest: subject.clone(),
            image_ref: "reg/app:1".to_string(),
            bootstrap: AutoAccelDescriptor {
                digest: bootstrap.clone(),
                size: 1,
            },
            zran_indexes: vec![AutoAccelLayerDescriptor {
                layer_digest: layer.clone(),
                digest: index.clone(),
                size: 1,
            }],
            prefetch_blob: None,
            architecture: "amd64".to_string(),
            os: "linux".to_string(),
            rootfs: crate::auto_zran::OciConfigRootfs {
                kind: "layers".to_string(),
                diff_ids: Vec::new(),
            },
        };
        let record = image(
            &auto_accel_image_name(&subject),
            OCI_MANIFEST_MEDIATYPE,
            &wrapper,
        );
        let mut fake = FakeContainerd::default();
        fake.images.push(record.clone());
        let oci = serde_json::json!({ "config": { "digest": config_digest } });
        fake.blobs.insert(wrapper, Ok(oci.to_string().into_bytes()));
        fake.blobs
            .insert(config_digest, Ok(serde_json::to_vec(&manifest).unwrap()));

        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("containerd.sock");
        let images = serve(&socket, fake);
        let client = ContentStoreClient::new(&config(&socket, dir.path())).unwrap();
        std::fs::create_dir_all(dir.path().join("blobs/sha256")).unwrap();
        // The gzip layer is there; the zran index and the bootstrap are not.
        std::fs::write(client.blob_path(&layer).unwrap(), b"layer").unwrap();
        let discovery =
            AutoAccelDiscovery::new(client.clone(), dir.path(), &PeerMirrorConfig::default());
        let runtime = compio::runtime::Runtime::new().unwrap();

        // While a live mount uses the sidecar, its record still roots that mount's blobs.
        assert!(
            runtime
                .block_on(discovery.resolve(&subject, async || true))
                .unwrap()
                .is_none()
        );
        assert_eq!(images.lock().unwrap().len(), 1, "a used record is dropped");

        assert!(
            runtime
                .block_on(discovery.resolve(&subject, async || false))
                .unwrap()
                .is_none()
        );
        assert!(
            images.lock().unwrap().is_empty(),
            "broken record is dropped"
        );

        // A peer pull or a conversion brings the record and its blobs back.
        std::fs::write(client.blob_path(&index).unwrap(), b"index").unwrap();
        std::fs::write(client.blob_path(&bootstrap).unwrap(), b"bootstrap").unwrap();
        images.lock().unwrap().push(record);
        let backend = dir
            .path()
            .join("auto-accel")
            .join(slug_for_digest(&subject).unwrap())
            .join("backend");
        std::fs::create_dir_all(&backend).unwrap();
        let link = backend.join(strip_sha256(&index));
        std::os::unix::fs::symlink(dir.path().join("gone"), &link).unwrap();

        let staged = runtime
            .block_on(discovery.resolve(&subject, async || false))
            .unwrap()
            .unwrap();
        assert_eq!(staged.backend_dir, backend);
        assert_eq!(std::fs::read(&link).unwrap(), b"index");
        assert_eq!(std::fs::read(&staged.bootstrap).unwrap(), b"bootstrap");
        assert_eq!(images.lock().unwrap().len(), 1);
    }

    fn sidecar_manifest(
        subject: &str,
        bootstrap: &str,
        zran_indexes: &[(&str, &str)],
        prefetch: Option<&str>,
    ) -> AutoAccelManifest {
        use crate::auto_zran::{AutoAccelDescriptor, AutoAccelLayerDescriptor};
        let desc = |digest: &str| AutoAccelDescriptor {
            digest: digest.to_string(),
            size: 1,
        };
        AutoAccelManifest {
            version: AUTO_ACCEL_MANIFEST_VERSION,
            subject_manifest_digest: subject.to_string(),
            image_ref: "reg/app:1".to_string(),
            bootstrap: desc(bootstrap),
            zran_indexes: zran_indexes
                .iter()
                .map(|(layer, index)| AutoAccelLayerDescriptor {
                    layer_digest: layer.to_string(),
                    digest: index.to_string(),
                    size: 1,
                })
                .collect(),
            prefetch_blob: prefetch.map(desc),
            architecture: "amd64".to_string(),
            os: "linux".to_string(),
            rootfs: crate::auto_zran::OciConfigRootfs {
                kind: "layers".to_string(),
                diff_ids: Vec::new(),
            },
        }
    }

    /// Every path under `root`, with whether it is a symlink.
    fn tree(root: &Path) -> Vec<(PathBuf, bool)> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(root).unwrap() {
            let path = entry.unwrap().path();
            let meta = std::fs::symlink_metadata(&path).unwrap();
            out.push((path.clone(), meta.file_type().is_symlink()));
            if meta.is_dir() {
                out.extend(tree(&path));
            }
        }
        out.sort();
        out
    }

    /// `stage()` also serves sidecars that never came through a peer pull, so it refuses
    /// a non-canonical digest itself, before it creates or links anything.
    #[test]
    fn stage_refuses_non_canonical_digests_and_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let content = dir.path().join("content");
        let blobs = content.join("blobs/sha256");
        std::fs::create_dir_all(&blobs).unwrap();
        let digest = |n: u32| format!("sha256:{n:064x}");
        for n in 1..=5 {
            std::fs::write(blobs.join(&digest(n)[7..]), b"blob").unwrap();
        }
        let victim = dir.path().join("outside/victim");
        std::fs::create_dir_all(victim.parent().unwrap()).unwrap();
        std::fs::write(&victim, b"victim").unwrap();
        let victim_abs = victim.to_str().unwrap().to_string();
        // Relative to `content/blobs/sha256`, this names `outside/victim`.
        let escape = "sha256:../../../outside/victim".to_string();
        let upper = format!("sha256:{}", "AB".repeat(32));

        let content_store = ContentStoreClient::new(&crate::config::ContainerdConfig {
            address: Some(dir.path().join("containerd.sock")),
            content_root: Some(content),
            ..Default::default()
        })
        .unwrap();
        let locator = SidecarLocator::new(
            content_store,
            &dir.path().join("snap"),
            &PeerMirrorConfig::default(),
        );
        let (subject, bootstrap, layer, index, prefetch) =
            (digest(9), digest(1), digest(2), digest(3), digest(4));
        let cases = [
            (
                subject.clone(),
                sidecar_manifest(&subject, &bootstrap, &[(&victim_abs, &index)], None),
            ),
            (
                subject.clone(),
                sidecar_manifest(&subject, &bootstrap, &[(&layer, &escape)], None),
            ),
            (
                subject.clone(),
                sidecar_manifest(&subject, &bootstrap, &[(&upper, &index)], None),
            ),
            (
                subject.clone(),
                sidecar_manifest(&subject, &escape, &[(&layer, &index)], None),
            ),
            (
                subject.clone(),
                sidecar_manifest(&subject, &bootstrap, &[(&layer, &index)], Some(&victim_abs)),
            ),
            (
                "sha256:../../../x".to_string(),
                sidecar_manifest(&subject, &bootstrap, &[(&layer, &index)], Some(&prefetch)),
            ),
        ];
        let before = tree(dir.path());
        let runtime = compio::runtime::Runtime::new().unwrap();
        for (subject, manifest) in cases {
            let err = runtime
                .block_on(locator.stage(&subject, &manifest))
                .expect_err("non-canonical digest staged");
            assert!(format!("{err:#}").contains("invalid digest"), "{err:#}");
            assert_eq!(tree(dir.path()), before);
            assert_eq!(std::fs::read(&victim).unwrap(), b"victim");
        }
        // The same blobs under canonical digests stage.
        let manifest = sidecar_manifest(&subject, &bootstrap, &[(&layer, &index)], Some(&prefetch));
        runtime
            .block_on(locator.stage(&subject, &manifest))
            .unwrap();
    }

    /// A sidecar config already in the content store (an earlier peer pull) is not served
    /// when it holds a non-canonical digest.
    #[test]
    fn resolve_ignores_a_stored_config_with_a_non_canonical_digest() {
        use crate::auto_zran::auto_accel_image_name;
        use crate::test_containerd::{FakeContainerd, config, image, serve};

        let digest = |n: u32| format!("sha256:{n:064x}");
        let (subject, wrapper, config_digest) = (digest(1), digest(2), digest(3));
        let manifest = sidecar_manifest(&subject, "sha256:../../x", &[], None);
        let mut fake = FakeContainerd::default();
        fake.images.push(image(
            &auto_accel_image_name(&subject),
            OCI_MANIFEST_MEDIATYPE,
            &wrapper,
        ));
        let oci = serde_json::json!({ "config": { "digest": config_digest } });
        fake.blobs.insert(wrapper, Ok(oci.to_string().into_bytes()));
        fake.blobs
            .insert(config_digest, Ok(serde_json::to_vec(&manifest).unwrap()));
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("containerd.sock");
        serve(&socket, fake);
        let locator = SidecarLocator::new(
            ContentStoreClient::new(&config(&socket, dir.path())).unwrap(),
            dir.path(),
            &PeerMirrorConfig::default(),
        );
        let resolved = compio::runtime::Runtime::new()
            .unwrap()
            .block_on(locator.resolve_or_pull(&subject))
            .unwrap();
        assert!(resolved.is_none());
    }

    #[test]
    fn peer_pulled_sidecar_record_is_pinned() {
        let labels = image_record_labels("sha256:subject");
        assert_eq!(
            labels.get(CRI_PINNED_LABEL).map(String::as_str),
            Some(CRI_PINNED_VALUE)
        );
    }
}
