// Copyright (C) 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: (Apache-2.0 AND BSD-3-Clause)

//! Overlay filesystem engine.
//!
//! Generates `mount.Mount` specs for containerd, manages overlay mounts,
//! and coordinates with the daemon supervisor to ensure RAFS backends are
//! serving before a mount is returned.

mod labels;
mod mounts;
mod paths;

use crate::config::SnapshotterConfig;
use crate::containerd_lookup::{Claim, ContainerdLookup, namespace_of_key};
use crate::source::{
    CRI_IMAGE_REF, LayerKind, NYDUS_META_LAYER, SNAPSHOT_DIFF_ID, classify_layer,
    target_snapshot_ref,
};
use crate::store::{SnapshotKind, SnapshotStore, StoreError};
use anyhow::{Context, Result, bail};
use containerd_snapshots::api::types::Mount;
pub use labels::{IdMap, UID_MAPPING};
use labels::{bootstrap_digest_from_key, image_ref, is_image_ref_like, normalize_parent};
use mounts::{bind_mount, overlay_mount, with_idmap};
pub use paths::snapshot_dir_name;
use paths::{dir_usage, ensure_short_link, fs_dir, remove_short_link, snapshot_dir, work_dir};
use sha2::Digest as _;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::{debug, info, warn};

/// Why a snapshot chain holding a nydus data layer cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum ChainError {
    /// A layer would stack on a nydus data layer, which the snapshotter
    /// committed without containerd applying it, with no nydus bootstrap
    /// vouching for it.
    #[error(
        "parent chain {chain} holds unapplied nydus data layer {layer} with no nydus bootstrap above it"
    )]
    UnappliedDataLayer { chain: String, layer: String },
    /// A nydus meta layer whose image is unknown, so no daemon can serve the
    /// data layers below it.
    #[error("nydus meta snapshot {0} has no usable image reference")]
    NoImageRef(String),
}

/// Check that `target`, the chain ID a nydus data layer is to be committed
/// under unapplied, is the one derived from `parent` and the diff ID sent in
/// [`SNAPSHOT_DIFF_ID`]. The label comes from the image's own config, so it
/// only proves the two agree; trust rests on `validate_parent`. Unpackers that
/// send no diff ID (containerd before 2.3, client-side unpackers) skip it.
fn check_claimed_chain(
    target: &str,
    parent: Option<&str>,
    labels: &HashMap<String, String>,
) -> Result<()> {
    let Some(diff_id) = labels.get(SNAPSHOT_DIFF_ID) else {
        debug!(
            target,
            "nydus data layer carries no {SNAPSHOT_DIFF_ID} label"
        );
        return Ok(());
    };
    let expected = match parent {
        None => diff_id.clone(),
        Some(parent) => {
            let parent_chain = parent.rsplit('/').next().unwrap_or(parent);
            let digest = sha2::Sha256::digest(format!("{parent_chain} {diff_id}"));
            format!("sha256:{}", hex::encode(digest))
        }
    };
    if expected != target {
        bail!(
            "nydus data layer {target} does not match parent {parent:?} and diff ID {diff_id}; refusing to commit it unapplied"
        );
    }
    Ok(())
}

/// What [`OverlayEngine::nydus_meta_info`] resolves the image for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetaUse {
    /// Start or reuse a daemon to serve the chain.
    Serve,
    /// Find the daemon a snapshot already holds a reference on.
    Account,
}

/// Outcome of a `Prepare` call, signalling whether containerd should mount
/// the returned filesystem or treat the layer as already extracted.
///
/// Mirrors the Go snapshotter's `skipHandler` / `defaultHandler` split in
/// `snapshot/process.go`: for Nydus blob (`application/vnd.oci.image.layer.nydus.blob.v1`)
/// layers the snapshotter commits the target snapshot itself and returns
/// `AlreadyExists`, which tells containerd's image unpacker that no
/// extraction (and no stream processor) is needed.
#[derive(Debug)]
pub enum PrepareOutcome {
    /// Containerd should mount these and proceed with normal unpack/IO.
    Mounts(Vec<Mount>),
    /// The target snapshot has been committed; containerd must treat the
    /// layer as already extracted and skip stream-processor lookup.
    AlreadyExists {
        target: String,
        commit_labels: HashMap<String, String>,
    },
}

/// Overlay engine coordinates snapshot lifecycle with mount generation.
/// `Clone` is cheap (a config clone plus an `Arc`) and lets gRPC handlers move
/// an engine into `blocking::unblock` closures for fs-heavy operations.
#[derive(Clone)]
pub struct OverlayEngine {
    config: SnapshotterConfig,
    /// Shared with the gRPC layer's async prepare path; this engine only
    /// reads the cache (`lookup_cached`) — sync code must never trigger
    /// an image-store walk.
    containerd_lookup: Option<Arc<ContainerdLookup>>,
}

impl OverlayEngine {
    /// Create a new overlay engine.
    pub fn new(config: SnapshotterConfig) -> Self {
        Self {
            config,
            containerd_lookup: None,
        }
    }

    /// Share the gRPC layer's `ContainerdLookup` so `nydus_meta_info`'s
    /// last-resort image-ref fallback can read the digest cache the async
    /// prepare path populates.
    pub fn with_containerd_lookup(mut self, lookup: Option<Arc<ContainerdLookup>>) -> Self {
        self.containerd_lookup = lookup;
        self
    }

    /// The lookup [`Self::nydus_meta_info`] resolves a meta layer's image with.
    pub fn containerd_lookup(&self) -> Option<&Arc<ContainerdLookup>> {
        self.containerd_lookup.as_ref()
    }

    /// The key and bootstrap path of the nearest nydus meta layer in
    /// `parent`'s chain: the snapshot [`Self::nydus_meta_info`] resolves an
    /// image for.
    pub fn nydus_meta_layer(
        &self,
        store: &SnapshotStore,
        parent: &str,
    ) -> Result<Option<(String, PathBuf)>> {
        if parent.is_empty() {
            return Ok(None);
        }
        Ok(store
            .parent_chain(parent)?
            .into_iter()
            .find(|snap| {
                snap.labels.contains_key(NYDUS_META_LAYER) && self.holds_bootstrap(&snap.key)
            })
            .map(|snap| {
                let bootstrap = self.fs_dir(&snap.key).join("image").join("image.boot");
                (snap.key, bootstrap)
            }))
    }

    /// Return mounts for an existing active/view snapshot.
    pub fn mounts(&self, store: &SnapshotStore, key: &str) -> Result<Vec<Mount>> {
        let info = store.stat(key)?;
        let idmap = self.idmap(&info.labels)?;
        let parent = info.parent.as_deref();
        match info.kind.as_str() {
            "kind_active" => self.mounts_for(key, parent, false, store, idmap.as_ref()),
            "kind_view" => self.mounts_for(key, parent, true, store, idmap.as_ref()),
            "kind_committed" => bail!("committed snapshot {key} does not have active mounts"),
            kind => bail!("unsupported snapshot kind {kind} for {key}"),
        }
    }

    /// Prepare an active snapshot (writable layer).
    ///
    /// Returns either the mount list for containerd or, for Nydus blob
    /// layers, an `AlreadyExists` outcome that signals containerd to skip
    /// the image unpack stage.
    pub fn prepare(
        &self,
        store: &SnapshotStore,
        key: &str,
        parent: &str,
        labels: &HashMap<String, String>,
    ) -> Result<PrepareOutcome> {
        debug!(key, parent, "prepare snapshot");
        let parent = normalize_parent(parent);
        self.validate_parent(store, parent, labels)?;
        let idmap = self.idmap(labels)?;
        let skip_target = match (target_snapshot_ref(labels), classify_layer(labels)) {
            (Some(target), LayerKind::NydusData) => {
                check_claimed_chain(target, parent, labels)?;
                Some(target)
            }
            _ => None,
        };
        self.create_snapshot_dirs(key, false, idmap.as_ref())?;
        let result = store.create(
            key,
            parent,
            SnapshotKind::Active,
            self.fs_driver_name(),
            image_ref(labels),
            labels,
        );
        if let Err(e) = result {
            let _ = fs::remove_dir_all(self.snapshot_dir(key));
            return Err(e);
        }

        if let Some(target) = skip_target {
            info!(
                %key,
                target,
                "nydus blob layer detected; skipping containerd unpack"
            );
            return Ok(PrepareOutcome::AlreadyExists {
                target: target.to_string(),
                commit_labels: labels.clone(),
            });
        }

        self.mounts_for_created_snapshot(key, parent, false, store, idmap.as_ref())
            .map(PrepareOutcome::Mounts)
    }

    /// Prepare a read-only view of a snapshot.
    /// Returns the mount list for containerd to mount.
    pub fn view(
        &self,
        store: &SnapshotStore,
        key: &str,
        parent: &str,
        labels: &HashMap<String, String>,
    ) -> Result<Vec<Mount>> {
        debug!(key, parent, "view snapshot");
        let parent = normalize_parent(parent);
        self.validate_parent(store, parent, labels)?;
        let idmap = self.idmap(labels)?;
        self.create_snapshot_dirs(key, true, idmap.as_ref())?;
        let result = store.create(
            key,
            parent,
            SnapshotKind::View,
            self.fs_driver_name(),
            image_ref(labels),
            labels,
        );
        if let Err(e) = result {
            let _ = fs::remove_dir_all(self.snapshot_dir(key));
            return Err(e);
        }

        self.mounts_for_created_snapshot(key, parent, true, store, idmap.as_ref())
    }

    /// The ID mapping containerd asks this snapshot's mounts to be idmapped
    /// with, honoured only under `snapshotter.remap_ids`: without it
    /// containerd declares no `remap-ids` capability, chowns a copy of the
    /// parent itself, and still sends the labels, so applying them as well
    /// would map the IDs twice.
    pub fn idmap(&self, labels: &HashMap<String, String>) -> Result<Option<IdMap>> {
        if !self.config.snapshotter.remap_ids {
            return Ok(None);
        }
        IdMap::from_labels(labels)
    }

    /// Commit an active snapshot into a read-only snapshot.
    pub fn commit(
        &self,
        store: &SnapshotStore,
        name: &str,
        key: &str,
        labels: &HashMap<String, String>,
    ) -> Result<()> {
        debug!(name, key, "commit snapshot");
        let info = store.stat(key)?;
        if info.kind != SnapshotKind::Active.as_str() {
            bail!("snapshot {key} is not active and cannot be committed");
        }

        let src = self.snapshot_dir(key);
        let dst = self.snapshot_dir(name);
        if store.exists(name)? {
            return Err(StoreError::AlreadyExists(name.to_string()).into());
        }
        // A directory without a row is debris, not an existing snapshot.
        if dst.exists() {
            bail!(
                "snapshot directory for {name} already exists: {}",
                dst.display()
            );
        }

        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::rename(&src, &dst).with_context(|| {
            format!(
                "failed to rename snapshot directory {} to {}",
                src.display(),
                dst.display()
            )
        })?;

        if let Err(e) = store.commit(name, key, labels) {
            let _ = fs::rename(&dst, &src);
            return Err(e);
        }

        Ok(())
    }

    /// Remove a snapshot.
    ///
    /// Ordering is load-bearing. `store.remove` commits first and is the point
    /// of no return: once the row is gone, a retry of this Remove fails with
    /// "snapshot does not exist" and can never reach the cleanup below. So
    /// everything after it must either succeed or be survivable, and the
    /// snapshot DIRECTORY is the part that must go -- its name is the committed
    /// chain id, and `commit` refuses a destination that already exists, so a
    /// stranded directory makes every future pull of that same layer fail until
    /// an operator deletes it by hand.
    ///
    /// The `l/<hash>` symlink is derived, cheap to recreate, and swept by the
    /// reconciler, so a failure to unlink it is logged rather than propagated:
    /// letting it abort the removal would trade a dangling symlink for a
    /// permanently un-repullable layer.
    pub fn remove(&self, store: &SnapshotStore, key: &str) -> Result<()> {
        debug!(key, "remove snapshot");
        let dir = self.snapshot_dir(key);
        store.remove(key)?;
        if dir.exists() {
            fs::remove_dir_all(&dir).with_context(|| {
                format!("failed to remove snapshot directory {}", dir.display())
            })?;
        }
        if let Err(e) = remove_short_link(&self.config.snapshotter.root, key) {
            warn!(
                key,
                error = %e,
                "failed to remove the snapshot's short link; leaving it for the reconciler"
            );
        }
        Ok(())
    }

    /// Return disk usage `(size, inodes)` for the snapshot's diff directory.
    ///
    /// Active and view snapshots are walked on every call. A committed
    /// snapshot is immutable, so its first walk is cached in the store and
    /// later calls -- including the one-per-snapshot sweep containerd's CRI
    /// runs after every restart -- are a metadata read.
    pub fn usage(&self, store: &SnapshotStore, key: &str) -> Result<(i64, i64)> {
        let info = store.stat(key)?;
        if let Some(usage) = info.usage {
            return Ok(usage);
        }
        let fs_dir = self.fs_dir(key);
        let usage = dir_usage(&fs_dir)?;
        // A missing fs dir measures (0, 0), which must not stick once the dir appears.
        if info.kind == SnapshotKind::Committed.as_str()
            && fs_dir.exists()
            && let Err(e) = store.record_usage(key, usage)
        {
            // The measured value is still correct; only the cache write failed.
            warn!(key, error = %e, "failed to cache committed snapshot usage");
        }
        Ok(usage)
    }

    /// Walk the parent chain starting at `parent` and return Nydus meta info
    /// (bootstrap path + image ref) if any ancestor is a committed Nydus
    /// bootstrap layer: one labelled as such whose content holds a bootstrap.
    ///
    /// Labels and the image ref stored on a shared snapshot are whatever the
    /// image that committed the chain first claimed, and an image ref in a
    /// call's labels is whatever its sender chose. [`MetaUse::Serve`]
    /// therefore takes the image from the claim containerd's image records
    /// make on the meta layer in its namespace (read from the lookup's memo,
    /// which the caller refreshes first): the stored ref while it names the
    /// claiming repository, so one bootstrap keeps one daemon, else the
    /// claimant's, which it stores. Without a sole claiming repository it
    /// fails rather than fall back to a plain overlay over the empty data
    /// layers. [`MetaUse::Account`] (which daemon a snapshot holds) reads the
    /// stored ref first, and reports no daemon when none is known.
    pub fn nydus_meta_info(
        &self,
        store: &SnapshotStore,
        parent: &str,
        usage: MetaUse,
    ) -> Result<Option<NydusMetaInfo>> {
        if parent.is_empty() {
            return Ok(None);
        }
        for snap in store.parent_chain(parent)? {
            if !snap.labels.contains_key(NYDUS_META_LAYER) || !self.holds_bootstrap(&snap.key) {
                continue;
            }
            // Guarded: an older binary could store a bare image-ID record
            // (`sha256:…`), and a daemon built from that fetches blobs from
            // repo "library/sha256", so every data read fails.
            let stored = snap.image_ref.clone().filter(|s| is_image_ref_like(s));
            let image_ref = match usage {
                MetaUse::Serve => {
                    let image_ref = self.serving_image_ref(&snap.key, stored.as_deref())?;
                    if stored.as_deref() != Some(image_ref.as_str())
                        && let Err(e) = store.set_image_ref(&snap.key, &image_ref)
                    {
                        warn!(snap = %snap.key, error = %e, "failed to persist the serving image ref");
                    }
                    Some(image_ref)
                }
                MetaUse::Account => stored
                    .or_else(|| {
                        snap.labels
                            .get(CRI_IMAGE_REF)
                            .cloned()
                            .filter(|s| is_image_ref_like(s))
                    })
                    .or_else(|| match self.cached_claim(&snap.key) {
                        Some(Claim::One(claimant)) => Some(claimant.image_ref().to_string()),
                        _ => None,
                    }),
            };
            let Some(image_ref) = image_ref else {
                info!(
                    snap = %snap.key,
                    "nydus meta layer found but no usable image reference"
                );
                continue;
            };
            debug!(snap = %snap.key, %image_ref, "resolved nydus image ref");
            return Ok(Some(NydusMetaInfo {
                image_ref,
                bootstrap: self.fs_dir(&snap.key).join("image").join("image.boot"),
            }));
        }
        Ok(None)
    }

    /// The memo's claim on committed snapshot `key`'s digest in its
    /// namespace, from the targets that could be walked; `None` without a
    /// namespace, digest or lookup. A daemon reads only blobs the bootstrap
    /// names by digest, so a target that could not be walked cannot change
    /// what it serves.
    fn cached_claim(&self, key: &str) -> Option<Claim> {
        let namespace = namespace_of_key(key)?;
        let digest = bootstrap_digest_from_key(key)?;
        Some(
            self.containerd_lookup
                .as_ref()?
                .lookup_walked(namespace, digest),
        )
    }

    /// The image a daemon serving meta layer `key` fetches blobs through: see
    /// [`Self::nydus_meta_info`].
    fn serving_image_ref(&self, key: &str, stored: Option<&str>) -> Result<String> {
        match self.cached_claim(key) {
            Some(Claim::One(claimant)) => Ok(stored
                .filter(|s| claimant.admits(s))
                .unwrap_or(claimant.image_ref())
                .to_string()),
            _ => Err(ChainError::NoImageRef(key.to_string()).into()),
        }
    }

    /// Build a mount that uses the RAFS daemon mountpoint as the single
    /// readonly lower directory.
    ///
    /// * For a writable active snapshot this produces an overlay mount with
    ///   the snapshot's `fs/` as upperdir and `work/` as workdir.
    /// * For a readonly view this produces a `bind ro` mount of the daemon
    ///   mountpoint.
    ///
    /// With an `idmap`, containerd idmaps a recursive clone of the
    /// mountpoint's parent (`daemons/<slug>/`) for the overlay lower, so that
    /// directory must hold no mount but the daemon's: one that cannot be
    /// idmapped fails the whole clone.
    pub fn mount_with_daemon(
        &self,
        key: &str,
        daemon_mountpoint: &Path,
        readonly: bool,
        idmap: Option<&IdMap>,
    ) -> Mount {
        let mount = if readonly {
            bind_mount(daemon_mountpoint, true)
        } else {
            overlay_mount(
                &[daemon_mountpoint.to_path_buf()],
                Some(&self.fs_dir(key)),
                Some(&self.work_dir(key)),
            )
        };
        with_idmap(mount, idmap)
    }

    fn mounts_for(
        &self,
        key: &str,
        parent: Option<&str>,
        readonly: bool,
        store: &SnapshotStore,
        idmap: Option<&IdMap>,
    ) -> Result<Vec<Mount>> {
        let fs_dir = self.fs_dir(key);
        let parent = parent.unwrap_or_default();

        if parent.is_empty() {
            return Ok(vec![with_idmap(bind_mount(&fs_dir, readonly), idmap)]);
        }

        let lowerdirs = self.lower_dirs(store, parent, idmap.is_some())?;
        if lowerdirs.is_empty() {
            bail!("parent snapshot {parent} did not resolve to any lower directories");
        }

        if readonly && lowerdirs.len() == 1 {
            return Ok(vec![with_idmap(bind_mount(&lowerdirs[0], true), idmap)]);
        }

        // An idmapped chain is measured as given: containerd rewrites it
        // relative to the idmapped clone of `<root>/snapshots`, which is
        // what the compaction estimate already assumes.
        mounts::ensure_lowerdir_budget(&lowerdirs)?;
        let mount = overlay_mount(
            &lowerdirs,
            (!readonly).then_some(fs_dir.as_path()),
            (!readonly).then_some(self.work_dir(key)).as_deref(),
        );
        Ok(vec![with_idmap(mount, idmap)])
    }

    /// Resolve `parent`'s chain to lowerdir paths, as `<root>/l/<hash>` short
    /// symlinks (Docker overlay2's `l/` trick): the 65-char snapshot dir names
    /// would otherwise overflow the kernel's one-page mount-option limit at
    /// ~52 layers even after containerd's lowerdir compaction.
    ///
    /// An idmapped chain (`canonical`) keeps the `snapshots/<name>/fs` paths
    /// and so the ~52-layer ceiling: containerd idmaps a clone of the lowers'
    /// common directory, and a relative link in a clone of `<root>/l` points
    /// above the clone root, where nothing is.
    fn lower_dirs(
        &self,
        store: &SnapshotStore,
        parent: &str,
        canonical: bool,
    ) -> Result<Vec<PathBuf>> {
        store
            .parent_chain(parent)?
            .iter()
            .map(|snapshot| {
                let path = self.fs_dir(&snapshot.key);
                if path.is_dir() {
                    if canonical {
                        Ok(path)
                    } else {
                        ensure_short_link(&self.config.snapshotter.root, &snapshot.key)
                    }
                } else {
                    bail!(
                        "snapshot {} is missing filesystem directory {}",
                        snapshot.key,
                        path.display()
                    )
                }
            })
            .collect()
    }

    /// Check that `parent` is a committed chain a layer described by `labels`
    /// may stack on.
    ///
    /// A nydus data layer is committed without containerd applying it. On a
    /// chain holding one, an unpack may only add further nydus data
    /// or bootstrap layers, and any other snapshot needs a nydus meta layer
    /// above every data layer that actually holds a bootstrap file.
    fn validate_parent(
        &self,
        store: &SnapshotStore,
        parent: Option<&str>,
        labels: &HashMap<String, String>,
    ) -> Result<()> {
        let Some(parent) = parent else {
            return Ok(());
        };
        let chain = store.parent_chain(parent)?;
        let Some(data) = chain
            .iter()
            .find(|s| classify_layer(&s.labels) == LayerKind::NydusData)
        else {
            return Ok(());
        };
        let refused = || {
            Err(ChainError::UnappliedDataLayer {
                chain: parent.to_string(),
                layer: data.key.clone(),
            }
            .into())
        };
        if target_snapshot_ref(labels).is_some() {
            return match classify_layer(labels) {
                LayerKind::NydusData | LayerKind::NydusMeta => Ok(()),
                _ => refused(),
            };
        }
        for snap in &chain {
            match classify_layer(&snap.labels) {
                LayerKind::NydusMeta if self.holds_bootstrap(&snap.key) => return Ok(()),
                LayerKind::NydusData => return refused(),
                _ => {}
            }
        }
        refused()
    }

    /// Whether committed snapshot `key` holds a nydus bootstrap. The meta
    /// label is a manifest annotation; the file is content containerd applied
    /// and checked against the layer's diff ID. Neither path component may be
    /// a symlink, which would lend the layer content it does not hold.
    fn holds_bootstrap(&self, key: &str) -> bool {
        let dir = self.fs_dir(key).join("image");
        fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir())
            && fs::symlink_metadata(dir.join("image.boot")).is_ok_and(|m| m.is_file())
    }

    fn mounts_for_created_snapshot(
        &self,
        key: &str,
        parent: Option<&str>,
        readonly: bool,
        store: &SnapshotStore,
        idmap: Option<&IdMap>,
    ) -> Result<Vec<Mount>> {
        match self.mounts_for(key, parent, readonly, store, idmap) {
            Ok(mounts) => Ok(mounts),
            Err(e) => {
                let _ = store.remove(key);
                let _ = fs::remove_dir_all(self.snapshot_dir(key));
                Err(e)
            }
        }
    }

    /// Create the snapshot's `fs/` (and, writable, `work/`) directory. Under
    /// an `idmap`, `fs/` (the overlay upper, or the bind-mounted root of a
    /// parentless snapshot) is not idmapped, so it is handed to the
    /// container's root; `work/` stays root's, as in containerd's overlay.
    fn create_snapshot_dirs(&self, key: &str, readonly: bool, idmap: Option<&IdMap>) -> Result<()> {
        let snapshot_dir = self.snapshot_dir(key);
        let fs_dir = self.fs_dir(key);
        fs::create_dir_all(&fs_dir).with_context(|| {
            format!(
                "failed to create snapshot filesystem directory {}",
                snapshot_dir.display()
            )
        })?;
        if let Some(idmap) = idmap {
            let (uid, gid) = idmap.root_pair();
            if let Err(e) = std::os::unix::fs::lchown(&fs_dir, Some(uid), Some(gid)) {
                let _ = fs::remove_dir_all(&snapshot_dir);
                return Err(e).with_context(|| {
                    format!("failed to chown {} to {uid}:{gid}", fs_dir.display())
                });
            }
        }
        if !readonly {
            fs::create_dir_all(self.work_dir(key)).with_context(|| {
                format!(
                    "failed to create snapshot work directory {}",
                    snapshot_dir.display()
                )
            })?;
        }
        Ok(())
    }

    fn snapshot_dir(&self, key: &str) -> PathBuf {
        snapshot_dir(&self.config.snapshotter.root, key)
    }

    fn fs_dir(&self, key: &str) -> PathBuf {
        fs_dir(&self.config.snapshotter.root, key)
    }

    fn work_dir(&self, key: &str) -> PathBuf {
        work_dir(&self.config.snapshotter.root, key)
    }

    fn fs_driver_name(&self) -> &str {
        self.config
            .snapshotter
            .fs_drivers
            .first()
            .map(|driver| driver.driver_type.as_str())
            .unwrap_or("fusedev")
    }
}

/// Information about a Nydus meta (bootstrap) layer that the daemon supervisor
/// needs in order to mount the underlying RAFS filesystem.
#[derive(Clone, Debug)]
pub struct NydusMetaInfo {
    /// Image reference (`docker.io/library/nginx:latest`) passed to the daemon
    /// supervisor to look up registry auth and build the per-image cache dir.
    pub image_ref: String,
    /// On-disk path to `image.boot`, the RAFS bootstrap consumed by nydusd.
    pub bootstrap: PathBuf,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SnapshotterConfig;
    use tempfile::tempdir;

    fn test_engine(root: &Path) -> (OverlayEngine, SnapshotStore) {
        let mut config = SnapshotterConfig::default();
        config.snapshotter.root = root.to_path_buf();
        let store = SnapshotStore::open(&root.join("metadata.fjall")).unwrap();
        (OverlayEngine::new(config), store)
    }

    fn expect_mounts(outcome: PrepareOutcome) -> Vec<Mount> {
        assert!(
            matches!(outcome, PrepareOutcome::Mounts(_)),
            "expected mounts"
        );
        match outcome {
            PrepareOutcome::Mounts(m) => m,
            PrepareOutcome::AlreadyExists { .. } => Vec::new(),
        }
    }

    #[test]
    fn usage_is_cached_for_committed_and_walked_for_active() {
        let dir = tempdir().unwrap();
        let (engine, store) = test_engine(dir.path());
        let labels = HashMap::new();

        engine.prepare(&store, "base-active", "", &labels).unwrap();
        std::fs::write(engine.fs_dir("base-active").join("a"), b"hello").unwrap();
        engine
            .commit(&store, "base", "base-active", &HashMap::new())
            .unwrap();
        let committed = engine.usage(&store, "base").unwrap();
        assert_eq!(store.stat("base").unwrap().usage, Some(committed));

        // A later change on disk is not re-walked: the cached value is served.
        std::fs::write(engine.fs_dir("base").join("b"), vec![0u8; 4096]).unwrap();
        assert_eq!(engine.usage(&store, "base").unwrap(), committed);

        engine.prepare(&store, "child", "base", &labels).unwrap();
        let before = engine.usage(&store, "child").unwrap();
        std::fs::write(engine.fs_dir("child").join("c"), vec![0u8; 4096]).unwrap();
        let after = engine.usage(&store, "child").unwrap();
        assert_eq!(after.1, before.1 + 1);
        assert!(after.0 >= before.0 + 4096);
        assert_eq!(store.stat("child").unwrap().usage, None);
    }

    #[test]
    fn usage_is_not_cached_when_the_fs_dir_is_absent() {
        let dir = tempdir().unwrap();
        let (engine, store) = test_engine(dir.path());

        engine
            .prepare(&store, "base-active", "", &HashMap::new())
            .unwrap();
        engine
            .commit(&store, "base", "base-active", &HashMap::new())
            .unwrap();
        std::fs::remove_dir_all(engine.fs_dir("base")).unwrap();
        assert_eq!(engine.usage(&store, "base").unwrap(), (0, 0));
        assert_eq!(store.stat("base").unwrap().usage, None);

        std::fs::create_dir_all(engine.fs_dir("base")).unwrap();
        std::fs::write(engine.fs_dir("base").join("a"), b"hello").unwrap();
        let usage = engine.usage(&store, "base").unwrap();
        assert_eq!(usage.1, 2);
        assert_eq!(store.stat("base").unwrap().usage, Some(usage));
    }

    #[test]
    fn prepare_empty_parent_returns_bind_mount() {
        let dir = tempdir().unwrap();
        let (engine, store) = test_engine(dir.path());
        let labels = HashMap::new();

        let mounts = expect_mounts(engine.prepare(&store, "active", "", &labels).unwrap());

        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0].r#type, "bind");
        assert!(mounts[0].options.contains(&"rw".to_string()));
        assert!(Path::new(&mounts[0].source).is_dir());
        assert_eq!(
            store.stat("active").unwrap().kind,
            SnapshotKind::Active.as_str()
        );
    }

    #[test]
    fn prepare_with_parent_returns_overlay_mount() {
        let dir = tempdir().unwrap();
        let (engine, store) = test_engine(dir.path());
        let labels = HashMap::new();

        engine.prepare(&store, "base-active", "", &labels).unwrap();
        engine
            .commit(&store, "base", "base-active", &HashMap::new())
            .unwrap();
        let mounts = expect_mounts(engine.prepare(&store, "child", "base", &labels).unwrap());

        assert_eq!(mounts[0].r#type, "overlay");
        let lowerdir = mounts[0]
            .options
            .iter()
            .find(|opt| opt.starts_with("lowerdir="))
            .expect("overlay mount has a lowerdir option");
        // Lowerdirs are the short `l/<16-hex>` links, not the long snapshot
        // dir names — that's what keeps deep chains under the one-page limit.
        let expected_link = dir.path().join("l").join(paths::short_link_name("base"));
        assert_eq!(*lowerdir, format!("lowerdir={}", expected_link.display()));
        assert_eq!(
            std::fs::canonicalize(&expected_link).unwrap(),
            std::fs::canonicalize(engine.fs_dir("base")).unwrap()
        );
        assert!(
            mounts[0]
                .options
                .iter()
                .any(|opt| opt.starts_with("upperdir="))
        );
        assert!(
            mounts[0]
                .options
                .iter()
                .any(|opt| opt.starts_with("workdir="))
        );
    }

    #[test]
    fn view_with_single_parent_returns_readonly_bind_mount() {
        let dir = tempdir().unwrap();
        let (engine, store) = test_engine(dir.path());
        let labels = HashMap::new();

        engine.prepare(&store, "base-active", "", &labels).unwrap();
        engine
            .commit(&store, "base", "base-active", &HashMap::new())
            .unwrap();
        let mounts = engine.view(&store, "view", "base", &labels).unwrap();

        assert_eq!(mounts[0].r#type, "bind");
        assert!(mounts[0].options.contains(&"ro".to_string()));
        assert!(
            !mounts[0]
                .options
                .iter()
                .any(|opt| opt.starts_with("upperdir="))
        );
    }

    #[test]
    fn remove_deletes_snapshot_directory() {
        let dir = tempdir().unwrap();
        let (engine, store) = test_engine(dir.path());
        let labels = HashMap::new();
        engine.prepare(&store, "active", "", &labels).unwrap();
        let snapshot_dir = engine.snapshot_dir("active");
        assert!(snapshot_dir.exists());

        engine.remove(&store, "active").unwrap();

        assert!(!snapshot_dir.exists());
        assert!(store.stat("active").is_err());
    }

    #[test]
    fn remove_deletes_short_link() {
        let dir = tempdir().unwrap();
        let (engine, store) = test_engine(dir.path());
        let labels = HashMap::new();

        engine.prepare(&store, "base-active", "", &labels).unwrap();
        engine
            .commit(&store, "base", "base-active", &HashMap::new())
            .unwrap();
        // Mounting a child materialises base's short link.
        expect_mounts(engine.prepare(&store, "child", "base", &labels).unwrap());
        let link = dir.path().join("l").join(paths::short_link_name("base"));
        assert!(std::fs::symlink_metadata(&link).is_ok());

        engine.remove(&store, "child").unwrap();
        engine.remove(&store, "base").unwrap();

        assert!(std::fs::symlink_metadata(&link).is_err());
    }

    /// The short link is derived state; the snapshot DIRECTORY is not. Its name
    /// is the committed chain id and `commit` refuses an existing destination,
    /// so a directory stranded by a failed unlink makes that layer un-pullable
    /// forever -- and the store row is already gone, so no retry can reach the
    /// cleanup. Removal must therefore survive an un-unlinkable short link.
    #[test]
    fn remove_deletes_the_directory_even_when_the_short_link_cannot_be_unlinked() {
        let dir = tempdir().unwrap();
        let (engine, store) = test_engine(dir.path());
        let labels = HashMap::new();

        engine.prepare(&store, "base-active", "", &labels).unwrap();
        engine
            .commit(&store, "base", "base-active", &HashMap::new())
            .unwrap();
        expect_mounts(engine.prepare(&store, "child", "base", &labels).unwrap());
        engine.remove(&store, "child").unwrap();

        // Make the unlink fail the way a botched restore would: replace the
        // link with a NON-EMPTY directory, which neither remove_file nor
        // remove_dir can delete.
        let link = dir.path().join("l").join(paths::short_link_name("base"));
        std::fs::remove_file(&link).unwrap();
        std::fs::create_dir(&link).unwrap();
        std::fs::write(link.join("occupant"), b"blocks rmdir").unwrap();

        let snapshot_dir = engine.snapshot_dir("base");
        assert!(snapshot_dir.exists());

        engine
            .remove(&store, "base")
            .expect("a stuck short link must not fail the removal");

        assert!(
            !snapshot_dir.exists(),
            "the snapshot directory must be gone"
        );
        assert!(store.stat("base").is_err());
    }

    /// The field failure this scheme fixes: 52 committed layers with realistic
    /// `sha256:<64-hex>` keys (65-char snapshot dir names) overflow the
    /// one-page mount-option budget with long lowerdir paths, but fit easily
    /// as `l/<16-hex>` short links.
    #[test]
    fn deep_layer_chain_stays_within_mount_option_budget() {
        let dir = tempdir().unwrap();
        let (engine, store) = test_engine(dir.path());
        let labels = HashMap::new();

        let mut parent = String::new();
        for i in 0..52 {
            let name = format!("sha256:{i:064x}");
            let active = format!("{name}-active");
            engine.prepare(&store, &active, &parent, &labels).unwrap();
            engine
                .commit(&store, &name, &active, &HashMap::new())
                .unwrap();
            parent = name;
        }

        let mounts = expect_mounts(engine.prepare(&store, "top", &parent, &labels).unwrap());
        assert_eq!(mounts[0].r#type, "overlay");
        let lowerdir = mounts[0]
            .options
            .iter()
            .find(|opt| opt.starts_with("lowerdir="))
            .unwrap();
        let entries: Vec<&str> = lowerdir["lowerdir=".len()..].split(':').collect();
        assert_eq!(entries.len(), 52);
        let link_dir = dir.path().join("l");
        for entry in &entries {
            let path = Path::new(entry);
            assert_eq!(path.parent(), Some(link_dir.as_path()));
            assert_eq!(path.file_name().unwrap().len(), 16);
        }
        // With the 65-char snapshot dir names this chain would have cost
        // ~69 bytes per layer after compaction (the field failure: 3596 >
        // 3584); as short links it compacts to 17 bytes per layer.
        let long_form: Vec<PathBuf> = (0..52)
            .map(|i| engine.fs_dir(&format!("sha256:{i:064x}")))
            .collect();
        assert!(mounts::ensure_lowerdir_budget(&long_form).is_err());
    }

    #[test]
    fn prepare_with_missing_parent_rolls_back() {
        let dir = tempdir().unwrap();
        let (engine, store) = test_engine(dir.path());
        let labels = HashMap::new();

        assert!(
            engine
                .prepare(&store, "child", "missing-parent", &labels)
                .is_err()
        );

        assert!(store.stat("child").is_err());
        assert!(!engine.snapshot_dir("child").exists());
    }

    #[test]
    fn prepare_nydus_blob_layer_returns_already_exists() {
        use crate::source::{NYDUS_DATA_LAYER, TARGET_SNAPSHOT_REF};
        let dir = tempdir().unwrap();
        let (engine, store) = test_engine(dir.path());
        let mut labels = HashMap::new();
        labels.insert(TARGET_SNAPSHOT_REF.to_string(), "sha256:target".to_string());
        labels.insert(NYDUS_DATA_LAYER.to_string(), "true".to_string());
        labels.insert(SNAPSHOT_DIFF_ID.to_string(), "sha256:target".to_string());

        let outcome = engine.prepare(&store, "active", "", &labels).unwrap();
        assert!(
            matches!(outcome, PrepareOutcome::AlreadyExists { .. }),
            "expected AlreadyExists for nydus blob layer"
        );
        if let PrepareOutcome::AlreadyExists {
            target,
            commit_labels,
        } = outcome
        {
            assert_eq!(target, "sha256:target");
            assert_eq!(
                commit_labels.get(NYDUS_DATA_LAYER).map(String::as_str),
                Some("true")
            );
        }
        // Active row was still created so the caller can commit it to the target.
        assert_eq!(
            store.stat("active").unwrap().kind,
            SnapshotKind::Active.as_str()
        );
    }

    #[test]
    fn prepare_nydus_bootstrap_layer_returns_mounts() {
        use crate::source::{NYDUS_META_LAYER, TARGET_SNAPSHOT_REF};
        let dir = tempdir().unwrap();
        let (engine, store) = test_engine(dir.path());
        let mut labels = HashMap::new();
        labels.insert(TARGET_SNAPSHOT_REF.to_string(), "sha256:target".to_string());
        labels.insert(NYDUS_META_LAYER.to_string(), "true".to_string());

        let mounts = expect_mounts(engine.prepare(&store, "active", "", &labels).unwrap());
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0].r#type, "bind");
    }

    #[test]
    fn prepare_plain_oci_layer_with_target_ref_returns_mounts() {
        use crate::source::TARGET_SNAPSHOT_REF;
        let dir = tempdir().unwrap();
        let (engine, store) = test_engine(dir.path());
        let mut labels = HashMap::new();
        labels.insert(TARGET_SNAPSHOT_REF.to_string(), "sha256:target".to_string());

        let mounts = expect_mounts(engine.prepare(&store, "active", "", &labels).unwrap());
        assert_eq!(mounts[0].r#type, "bind");
    }

    /// The chain ID containerd derives for a layer with `diff_id` on the
    /// snapshot `parent` (a `<namespace>/<id>/<chain ID>` key, or empty).
    fn chain_id(parent: &str, diff_id: &str) -> String {
        if parent.is_empty() {
            return diff_id.to_string();
        }
        let parent = parent.rsplit('/').next().unwrap();
        format!(
            "sha256:{}",
            hex::encode(sha2::Sha256::digest(format!("{parent} {diff_id}")))
        )
    }

    /// The name containerd's proxy commits chain `target` under in `k8s.io`.
    fn committed_name(target: &str) -> String {
        static ID: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(1);
        let id = ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        format!("k8s.io/{id}/{target}")
    }

    /// Commit an unpack prepare of the layer with `diff_id` on `parent`, as
    /// containerd's unpacker and the gRPC layer do: a nydus data layer is
    /// committed as prepared, any other layer after containerd applied it.
    /// Returns the committed snapshot's name (`k8s.io/<id>/<chain ID>`, as
    /// containerd's proxy names it).
    fn commit_layer(
        engine: &OverlayEngine,
        store: &SnapshotStore,
        diff_id: &str,
        parent: &str,
        kind: Option<&str>,
    ) -> Result<String> {
        use crate::source::TARGET_SNAPSHOT_REF;
        let target = chain_id(parent, diff_id);
        let mut labels = HashMap::from([
            (TARGET_SNAPSHOT_REF.to_string(), target.clone()),
            (SNAPSHOT_DIFF_ID.to_string(), diff_id.to_string()),
        ]);
        if let Some(kind) = kind {
            labels.insert(kind.to_string(), "true".to_string());
        }
        let key = format!("k8s.io/1/extract-1 {target}");
        let name = committed_name(&target);
        engine.prepare(store, &key, parent, &labels)?;
        engine.commit(store, &name, &key, &labels)?;
        Ok(name)
    }

    /// Put a bootstrap file into committed snapshot `key`, as applying a
    /// nydus meta layer does.
    fn write_bootstrap(engine: &OverlayEngine, key: &str) {
        let dir = engine.fs_dir(key).join("image");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("image.boot"), b"bootstrap").unwrap();
    }

    fn assert_refused(result: Result<impl std::fmt::Debug>) {
        let err = result.expect_err("snapshot on an unapplied nydus data layer must be refused");
        assert!(
            matches!(
                err.downcast_ref(),
                Some(ChainError::UnappliedDataLayer { .. })
            ),
            "{err:#}"
        );
    }

    /// A chain whose base layer is committed as a nydus blob and whose second
    /// layer is labelled a nydus bootstrap.
    fn claimed_chain(engine: &OverlayEngine, store: &SnapshotStore) -> (String, String) {
        use crate::source::{NYDUS_DATA_LAYER, NYDUS_META_LAYER};
        let c1 = commit_layer(engine, store, "sha256:d1", "", Some(NYDUS_DATA_LAYER)).unwrap();
        let c2 = commit_layer(engine, store, "sha256:d2", &c1, Some(NYDUS_META_LAYER)).unwrap();
        (c1, c2)
    }

    #[test]
    fn layer_on_unapplied_nydus_data_layer_without_bootstrap_is_refused() {
        use crate::source::NYDUS_DATA_LAYER;
        let dir = tempdir().unwrap();
        let (engine, store) = test_engine(dir.path());
        // A committed nydus data layer with nothing above it.
        let c1 = commit_layer(&engine, &store, "sha256:d1", "", Some(NYDUS_DATA_LAYER)).unwrap();

        assert_refused(commit_layer(&engine, &store, "sha256:d2", &c1, None));
        assert!(store.list().unwrap().iter().all(|s| s.key == c1));
        assert_refused(engine.prepare(&store, "container", &c1, &HashMap::new()));
        assert_refused(engine.view(&store, "view", &c1, &HashMap::new()));
    }

    #[test]
    fn nydus_image_chain_still_prepares() {
        use crate::source::{NYDUS_DATA_LAYER, NYDUS_META_LAYER};
        let dir = tempdir().unwrap();
        let (engine, store) = test_engine(dir.path());
        let b1 = commit_layer(&engine, &store, "sha256:b1", "", Some(NYDUS_DATA_LAYER)).unwrap();
        let b2 = commit_layer(&engine, &store, "sha256:b2", &b1, Some(NYDUS_DATA_LAYER)).unwrap();
        let meta = commit_layer(&engine, &store, "sha256:m", &b2, Some(NYDUS_META_LAYER)).unwrap();
        write_bootstrap(&engine, &meta);

        expect_mounts(
            engine
                .prepare(&store, "container", &meta, &HashMap::new())
                .unwrap(),
        );
        engine.view(&store, "view", &meta, &HashMap::new()).unwrap();
    }

    #[test]
    fn layer_on_meta_layer_on_unapplied_data_layer_is_refused() {
        let dir = tempdir().unwrap();
        let (engine, store) = test_engine(dir.path());
        let (_, c2) = claimed_chain(&engine, &store);

        assert_refused(commit_layer(&engine, &store, "sha256:d3", &c2, None));
        // Even a meta layer holding a bootstrap vouches only for containers,
        // not for further applied layers.
        write_bootstrap(&engine, &c2);
        assert_refused(commit_layer(&engine, &store, "sha256:d3", &c2, None));
    }

    #[test]
    fn meta_layer_without_bootstrap_file_does_not_vouch_for_data_layers() {
        let dir = tempdir().unwrap();
        let (engine, store) = test_engine(dir.path());
        let (_, c2) = claimed_chain(&engine, &store);

        assert_refused(engine.prepare(&store, "container", &c2, &HashMap::new()));
        assert_refused(engine.view(&store, "view", &c2, &HashMap::new()));

        // A symlinked `image` dir lends the layer a bootstrap it does not hold.
        let elsewhere = dir.path().join("elsewhere");
        fs::create_dir_all(&elsewhere).unwrap();
        fs::write(elsewhere.join("image.boot"), b"bootstrap").unwrap();
        std::os::unix::fs::symlink(&elsewhere, engine.fs_dir(&c2).join("image")).unwrap();
        assert_refused(engine.prepare(&store, "container", &c2, &HashMap::new()));

        // So does a symlinked `image.boot`.
        let image = engine.fs_dir(&c2).join("image");
        fs::remove_file(&image).unwrap();
        fs::create_dir(&image).unwrap();
        std::os::unix::fs::symlink(elsewhere.join("image.boot"), image.join("image.boot")).unwrap();
        assert_refused(engine.prepare(&store, "container", &c2, &HashMap::new()));
    }

    #[test]
    fn nydus_labels_exempt_only_unpack_prepares() {
        use crate::source::NYDUS_DATA_LAYER;
        let dir = tempdir().unwrap();
        let (engine, store) = test_engine(dir.path());
        let c1 = commit_layer(&engine, &store, "sha256:d1", "", Some(NYDUS_DATA_LAYER)).unwrap();

        let labels = HashMap::from([(NYDUS_DATA_LAYER.to_string(), "true".to_string())]);
        assert_refused(engine.prepare(&store, "container", &c1, &labels));
    }

    /// An engine whose lookup memo is `lookup`'s.
    fn with_lookup(engine: OverlayEngine, lookup: &Arc<ContainerdLookup>) -> OverlayEngine {
        engine.with_containerd_lookup(Some(lookup.clone()))
    }

    #[test]
    fn meta_layer_without_image_ref_is_an_error() {
        let dir = tempdir().unwrap();
        let (engine, store) = test_engine(dir.path());
        let (_, c2) = claimed_chain(&engine, &store);
        write_bootstrap(&engine, &c2);

        let err = engine
            .nydus_meta_info(&store, &c2, MetaUse::Serve)
            .expect_err("an overlay over empty data layers is not the image's rootfs");
        assert!(
            matches!(err.downcast_ref(), Some(ChainError::NoImageRef(_))),
            "{err:#}"
        );
    }

    #[test]
    fn meta_label_without_bootstrap_file_is_a_plain_layer() {
        use crate::source::{NYDUS_META_LAYER, TARGET_SNAPSHOT_REF};
        let dir = tempdir().unwrap();
        let (engine, store) = test_engine(dir.path());
        // A layer labelled a nydus bootstrap whose content holds none.
        let c1 = commit_layer(&engine, &store, "sha256:d1", "", None).unwrap();
        let c2 = chain_id(&c1, "sha256:d2");
        let labels = HashMap::from([
            (TARGET_SNAPSHOT_REF.to_string(), c2.clone()),
            (SNAPSHOT_DIFF_ID.to_string(), "sha256:d2".to_string()),
            (NYDUS_META_LAYER.to_string(), "true".to_string()),
            (
                CRI_IMAGE_REF.to_string(),
                "claimant.example/copy:1".to_string(),
            ),
        ]);
        engine.prepare(&store, "extract-2", &c1, &labels).unwrap();
        engine.commit(&store, &c2, "extract-2", &labels).unwrap();

        for usage in [MetaUse::Serve, MetaUse::Account] {
            assert!(
                engine
                    .nydus_meta_info(&store, &c2, usage)
                    .unwrap()
                    .is_none()
            );
        }
        expect_mounts(
            engine
                .prepare(&store, "container", &c2, &HashMap::new())
                .unwrap(),
        );
    }

    /// Serving names the meta layer's image from its claimants in its
    /// namespace: the ref stored by the chain's first committer only while it
    /// names the claiming repository, so a second tag of the same image keeps
    /// the daemon it already has, and never a ref nobody claims.
    #[test]
    fn serving_image_ref_comes_from_the_claim_and_stays_stable() {
        use crate::source::{NYDUS_META_LAYER, TARGET_SNAPSHOT_REF};
        let dir = tempdir().unwrap();
        let (engine, store) = test_engine(dir.path());
        let lookup = Arc::new(ContainerdLookup::new_cli_only());
        let engine = with_lookup(engine, &lookup);
        let labels = HashMap::from([
            (TARGET_SNAPSHOT_REF.to_string(), "sha256:m".to_string()),
            (NYDUS_META_LAYER.to_string(), "true".to_string()),
            (
                CRI_IMAGE_REF.to_string(),
                "first.example/claimant-a:1".to_string(),
            ),
        ]);
        let meta = "k8s.io/7/sha256:m";
        engine
            .prepare(&store, "k8s.io/6/extract-1 sha256:m", "", &labels)
            .unwrap();
        engine
            .commit(&store, meta, "k8s.io/6/extract-1 sha256:m", &labels)
            .unwrap();
        write_bootstrap(&engine, meta);
        let serve = || engine.nydus_meta_info(&store, meta, MetaUse::Serve);
        let account = || {
            engine
                .nydus_meta_info(&store, meta, MetaUse::Account)
                .unwrap()
                .unwrap()
                .image_ref
        };

        // Nobody claims it: the first committer's ref picks no registry.
        let err = serve().expect_err("an unclaimed meta layer is not served");
        assert!(
            matches!(err.downcast_ref(), Some(ChainError::NoImageRef(_))),
            "{err:#}"
        );
        assert_eq!(account(), "first.example/claimant-a:1");

        // Its own image claims it: served and stored under that name.
        lookup.seed("k8s.io", "sha256:t1", &["reg/app:v1"], 1, &["sha256:m"]);
        assert_eq!(serve().unwrap().unwrap().image_ref, "reg/app:v1");
        assert_eq!(account(), "reg/app:v1");

        // A newer tag of the same repository keeps the stored name.
        lookup.seed("k8s.io", "sha256:t2", &["reg/app:latest"], 2, &["sha256:m"]);
        assert_eq!(serve().unwrap().unwrap().image_ref, "reg/app:v1");
        assert_eq!(account(), "reg/app:v1");

        // Another repository claiming it too: nothing is served.
        lookup.seed(
            "k8s.io",
            "sha256:t3",
            &["other.example/b:1"],
            3,
            &["sha256:m"],
        );
        assert!(serve().is_err());
    }

    /// The stored ref is replaced once its repository no longer claims the
    /// layer.
    #[test]
    fn serving_image_ref_is_replaced_when_it_no_longer_qualifies() {
        use crate::source::{NYDUS_META_LAYER, TARGET_SNAPSHOT_REF};
        let dir = tempdir().unwrap();
        let (engine, store) = test_engine(dir.path());
        let lookup = Arc::new(ContainerdLookup::new_cli_only());
        let engine = with_lookup(engine, &lookup);
        let labels = HashMap::from([
            (TARGET_SNAPSHOT_REF.to_string(), "sha256:m".to_string()),
            (NYDUS_META_LAYER.to_string(), "true".to_string()),
        ]);
        let meta = "default/3/sha256:m";
        engine
            .prepare(&store, "default/2/extract sha256:m", "", &labels)
            .unwrap();
        engine
            .commit(&store, meta, "default/2/extract sha256:m", &labels)
            .unwrap();
        write_bootstrap(&engine, meta);
        store.set_image_ref(meta, "old.example/app:1").unwrap();
        // A claim in k8s.io does not serve a meta layer of the `default`
        // namespace.
        lookup.seed("k8s.io", "sha256:t", &["reg/app:1"], 1, &["sha256:m"]);
        assert!(
            engine
                .nydus_meta_info(&store, meta, MetaUse::Serve)
                .is_err()
        );
        lookup.seed("default", "sha256:t", &["reg/app:1"], 1, &["sha256:m"]);
        let served = engine
            .nydus_meta_info(&store, meta, MetaUse::Serve)
            .unwrap()
            .unwrap();
        assert_eq!(served.image_ref, "reg/app:1");
        assert_eq!(
            store.stat(meta).unwrap().image_ref.as_deref(),
            Some("reg/app:1")
        );
    }

    #[test]
    fn nydus_data_layer_diff_id_must_match_when_sent() {
        use crate::source::{NYDUS_DATA_LAYER, TARGET_SNAPSHOT_REF};
        let dir = tempdir().unwrap();
        let (engine, store) = test_engine(dir.path());
        let base = commit_layer(&engine, &store, "sha256:d1", "", None).unwrap();
        let target = chain_id(&base, "sha256:d2");
        let mut labels = HashMap::from([
            (TARGET_SNAPSHOT_REF.to_string(), target.clone()),
            (NYDUS_DATA_LAYER.to_string(), "true".to_string()),
        ]);

        labels.insert(SNAPSHOT_DIFF_ID.to_string(), "sha256:other".to_string());
        assert!(engine.prepare(&store, "k1", &base, &labels).is_err());
        assert!(store.list().unwrap().iter().all(|s| s.key == base));

        labels.insert(SNAPSHOT_DIFF_ID.to_string(), "sha256:d2".to_string());
        assert!(matches!(
            engine.prepare(&store, "k2", &base, &labels).unwrap(),
            PrepareOutcome::AlreadyExists { .. }
        ));

        // Unpackers that send no diff ID (containerd before 2.3, client-side).
        labels.remove(SNAPSHOT_DIFF_ID);
        assert!(matches!(
            engine.prepare(&store, "k3", &base, &labels).unwrap(),
            PrepareOutcome::AlreadyExists { .. }
        ));
    }

    /// A mapping the test may chown to: a shifted range as root, the test's
    /// own IDs otherwise.
    fn remap_labels() -> (HashMap<String, String>, (u32, u32)) {
        let (uid, gid) = if nix::unistd::geteuid().is_root() {
            (100000, 200000)
        } else {
            (
                nix::unistd::geteuid().as_raw(),
                nix::unistd::getegid().as_raw(),
            )
        };
        let labels = HashMap::from([
            (labels::UID_MAPPING.to_string(), format!("0:{uid}:65536")),
            (labels::GID_MAPPING.to_string(), format!("0:{gid}:65536")),
        ]);
        (labels, (uid, gid))
    }

    fn remap_engine(root: &Path) -> (OverlayEngine, SnapshotStore) {
        let (mut engine, store) = test_engine(root);
        engine.config.snapshotter.remap_ids = true;
        (engine, store)
    }

    fn has_idmap(mount: &Mount, (uid, gid): (u32, u32)) -> bool {
        mount.options.contains(&format!("uidmap=0:{uid}:65536"))
            && mount.options.contains(&format!("gidmap=0:{gid}:65536"))
    }

    fn owner(path: &Path) -> (u32, u32) {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::symlink_metadata(path).unwrap();
        (meta.uid(), meta.gid())
    }

    fn commit_base(engine: &OverlayEngine, store: &SnapshotStore, name: &str, parent: &str) {
        let active = format!("{name}-active");
        engine
            .prepare(store, &active, parent, &HashMap::new())
            .unwrap();
        engine
            .commit(store, name, &active, &HashMap::new())
            .unwrap();
    }

    #[test]
    fn remapped_prepare_idmaps_canonical_lowers_and_chowns_the_upper() {
        let dir = tempdir().unwrap();
        let (engine, store) = remap_engine(dir.path());
        let (labels, root) = remap_labels();
        commit_base(&engine, &store, "base", "");
        commit_base(&engine, &store, "mid", "base");

        let mounts = expect_mounts(engine.prepare(&store, "ctr", "mid", &labels).unwrap());
        assert_eq!(mounts[0].r#type, "overlay");
        assert!(has_idmap(&mounts[0], root), "{:?}", mounts[0].options);
        // Canonical lowers: containerd's clone of `<root>/l` would break the
        // relative short links.
        let lowers = format!(
            "lowerdir={}:{}",
            engine.fs_dir("mid").display(),
            engine.fs_dir("base").display()
        );
        assert!(
            mounts[0].options.contains(&lowers),
            "{:?}",
            mounts[0].options
        );
        assert_eq!(owner(&engine.fs_dir("ctr")), root);
        // Mounts of the live snapshot read the mapping from its stored labels.
        assert_eq!(engine.mounts(&store, "ctr").unwrap(), mounts);
    }

    #[test]
    fn remapped_parentless_snapshots_and_views_bind_with_the_mapping() {
        let dir = tempdir().unwrap();
        let (engine, store) = remap_engine(dir.path());
        let (labels, root) = remap_labels();

        let mounts = expect_mounts(engine.prepare(&store, "solo", "", &labels).unwrap());
        assert_eq!(mounts[0].r#type, "bind");
        assert!(has_idmap(&mounts[0], root));
        assert_eq!(owner(&engine.fs_dir("solo")), root);

        commit_base(&engine, &store, "base", "");
        let mounts = engine.view(&store, "view", "base", &labels).unwrap();
        assert_eq!(mounts[0].r#type, "bind");
        assert_eq!(
            mounts[0].source,
            engine.fs_dir("base").display().to_string()
        );
        assert!(has_idmap(&mounts[0], root));

        let daemon = dir.path().join("daemons").join("slug").join("mnt");
        let idmap = engine.idmap(&labels).unwrap();
        for readonly in [false, true] {
            let mount = engine.mount_with_daemon("solo", &daemon, readonly, idmap.as_ref());
            assert!(has_idmap(&mount, root), "{:?}", mount.options);
        }
    }

    #[test]
    fn mapping_labels_are_ignored_without_remap_ids() {
        let dir = tempdir().unwrap();
        let (engine, store) = test_engine(dir.path());
        let (labels, root) = remap_labels();
        commit_base(&engine, &store, "base", "");

        let mounts = expect_mounts(engine.prepare(&store, "ctr", "base", &labels).unwrap());
        assert!(!mounts[0].options.iter().any(|o| o.starts_with("uidmap=")));
        let link = dir.path().join("l").join(paths::short_link_name("base"));
        assert!(
            mounts[0]
                .options
                .contains(&format!("lowerdir={}", link.display()))
        );
        let daemon = dir.path().join("daemons/slug/mnt");
        assert!(engine.idmap(&labels).unwrap().is_none());
        let mount = engine.mount_with_daemon("ctr", &daemon, false, None);
        assert!(!has_idmap(&mount, root));
    }

    #[test]
    fn remapped_prepare_refuses_malformed_mapping_and_leaves_nothing() {
        let dir = tempdir().unwrap();
        let (engine, store) = remap_engine(dir.path());
        let labels = HashMap::from([
            (
                labels::UID_MAPPING.to_string(),
                "0:100000:65536,ro".to_string(),
            ),
            (
                labels::GID_MAPPING.to_string(),
                "0:100000:65536".to_string(),
            ),
        ]);
        assert!(engine.prepare(&store, "ctr", "", &labels).is_err());
        assert!(engine.view(&store, "view", "", &labels).is_err());
        assert!(!store.exists("ctr").unwrap() && !store.exists("view").unwrap());
        assert!(!engine.snapshot_dir("ctr").exists());
        assert!(!engine.snapshot_dir("view").exists());
    }
}
