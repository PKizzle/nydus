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
    CRI_IMAGE_REF, CRI_LAYER_DIGEST, LayerKind, NYDUS_META_LAYER, SNAPSHOT_DIFF_ID, classify_layer,
    target_snapshot_ref, unsupported_fs_version,
};
use crate::store::{SnapshotKind, SnapshotStore, StoreError};
use anyhow::{Context, Result, bail};
use containerd_snapshots::api::types::Mount;
pub use labels::IdMap;
use labels::{bootstrap_digest_from_key, image_ref, is_image_ref_like, normalize_parent};
use mounts::{bind_mount, overlay_mount, with_idmap};
pub use paths::snapshot_dir_name;
use paths::{
    ASIDE_PREFIX, REMOVED_PREFIX, dir_usage, ensure_short_link, fs_dir, is_snapshot_dir_name,
    remove_short_link, snapshot_dir, work_dir,
};
use sha2::Digest as _;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tracing::{debug, info, warn};

/// Why a nydus layer or a snapshot chain holding one cannot be used.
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
    /// A bootstrap layer in a format newer than RAFS v6.
    #[error(
        "nydus image layer {layer} is in the upstream Nydus v3 format or newer (nydus-fs-version {version}), which this snapshotter does not support; it serves RAFS v5 and v6, so convert the image with this project's nydusify"
    )]
    UnsupportedFormat { layer: String, version: String },
}

/// Refuse a bootstrap layer whose builder marked it as a format newer than RAFS
/// v6. Without the marker the format shows only when a daemon loads the bootstrap.
fn check_format(layer: &str, labels: &HashMap<String, String>) -> Result<(), ChainError> {
    match unsupported_fs_version(labels) {
        Some(version) if classify_layer(labels) == LayerKind::NydusMeta => {
            Err(ChainError::UnsupportedFormat {
                layer: layer.to_string(),
                version: version.to_string(),
            })
        }
        _ => Ok(()),
    }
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
    /// Held while a snapshot's directory and record are out of step, so that
    /// one without the other means an interrupted operation, not a running
    /// one. gRPC calls wait for it, so a tree is renamed under it and deleted
    /// after, unless the rename fails.
    dir_lock: Arc<Mutex<()>>,
}

impl OverlayEngine {
    /// Create a new overlay engine.
    pub fn new(config: SnapshotterConfig) -> Self {
        Self {
            config,
            containerd_lookup: None,
            dir_lock: Arc::default(),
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
        self.create_snapshot(
            store,
            key,
            parent,
            SnapshotKind::Active,
            labels,
            idmap.as_ref(),
        )?;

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
        self.create_snapshot(
            store,
            key,
            parent,
            SnapshotKind::View,
            labels,
            idmap.as_ref(),
        )?;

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
    ///
    /// A nydus bootstrap is on the disk before the record is: a record that
    /// survives a power cut without it would name an image no daemon can
    /// serve. Other layers get no such guarantee, as with containerd's own
    /// snapshotters. The sync can take long on a slow disk, so call this off
    /// the reactor for a layer that may hold a bootstrap.
    pub fn commit(
        &self,
        store: &SnapshotStore,
        name: &str,
        key: &str,
        labels: &HashMap<String, String>,
    ) -> Result<()> {
        debug!(name, key, "commit snapshot");
        let bootstrap = self.holds_bootstrap(key);
        if bootstrap {
            let image = self.fs_dir(key).join("image");
            for path in [
                &image.join("image.boot"),
                &image,
                &self.fs_dir(key),
                &self.snapshot_dir(key),
            ] {
                sync_path(path)?;
            }
        }
        let _guard = self.dir_lock.lock().unwrap();
        let info = store.stat(key)?;
        if info.kind != SnapshotKind::Active.as_str() {
            bail!("snapshot {key} is not active and cannot be committed");
        }

        let src = self.snapshot_dir(key);
        let dst = self.snapshot_dir(name);
        if store.exists(name)? {
            return Err(StoreError::AlreadyExists(name.to_string()).into());
        }
        // Without content to commit, a directory at `dst` may be that content.
        fs::symlink_metadata(&src)
            .with_context(|| format!("snapshot directory {} is unusable", src.display()))?;
        self.clear_leftover(name)?;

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

        let synced = if bootstrap {
            sync_path(&self.snapshots_root())
        } else {
            Ok(())
        };
        synced
            .and_then(|()| store.commit(name, key, labels))
            .inspect_err(|_| {
                let _ = fs::rename(&dst, &src);
            })
    }

    /// Remove a snapshot.
    ///
    /// Ordering is load-bearing. `store.remove` commits first and is the point
    /// of no return: once the row is gone, a retry of this Remove fails with
    /// "snapshot does not exist" and can never reach the cleanup below. So
    /// everything after it must either succeed or be survivable. The directory
    /// first gets a name that marks it as removed and that no snapshot can
    /// have: from then on a crash leaves nothing in the way of a snapshot of
    /// the same name, and [`Self::sweep_dirs`] deletes what is left.
    ///
    /// The `l/<hash>` symlink is derived, cheap to recreate, and swept by the
    /// reconciler, so a failure to unlink it is logged rather than propagated.
    pub fn remove(&self, store: &SnapshotStore, key: &str) -> Result<()> {
        debug!(key, "remove snapshot");
        let dir = self.snapshot_dir(key);
        let guard = self.dir_lock.lock().unwrap();
        store.remove(key)?;
        let removed = match self.mark_removed(&snapshot_dir_name(key)) {
            Ok(marked) => {
                drop(guard);
                remove_tree(&marked)
            }
            // A full disk can refuse the rename; deleting needs no space.
            Err(e) => {
                if e.kind() != io::ErrorKind::NotFound {
                    warn!(key, error = %e, "failed to rename a removed snapshot directory; deleting it in place");
                }
                remove_tree(&dir)
            }
        };
        removed
            .with_context(|| format!("failed to remove snapshot directory {}", dir.display()))?;
        if let Err(e) = remove_short_link(&self.config.snapshotter.root, key) {
            warn!(
                key,
                error = %e,
                "failed to remove the snapshot's short link; leaving it for the reconciler"
            );
        }
        Ok(())
    }

    /// The directories in `snapshots/` that no record names and that nothing
    /// can have mounted, because they are from before this boot (`boot_id`).
    ///
    /// Mounts end with the boot they were made in, and this snapshotter hands
    /// out mounts only for recorded snapshots. So in the first run of a boot,
    /// before any call is served, a directory without a record is unused. The
    /// run is the first if the boot ID stored by the last one differs. In a
    /// later run a mount, even a lazily detached one no mount table lists, may
    /// use a directory whose record was lost, so none is returned.
    ///
    /// Must be called once, before the gRPC server accepts calls. An empty
    /// `boot_id` is an unknown one. Fails only if a stale boot ID stays
    /// stored, which would make the next run take itself for the first.
    pub fn leftover_dirs(&self, store: &SnapshotStore, boot_id: &str) -> Result<HashSet<String>> {
        let path = self.config.snapshotter.root.join("boot-id");
        let last = fs::read_to_string(&path).unwrap_or_default();
        if last == boot_id {
            return Ok(HashSet::new());
        }
        if let Err(e) = fs::write(&path, boot_id) {
            warn!(path = %path.display(), error = %e, "failed to store the boot ID");
            match fs::remove_file(&path) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => {
                    return Err(e).with_context(|| format!("remove {}", path.display()));
                }
                _ => return Ok(HashSet::new()),
            }
        }
        if last.is_empty() || boot_id.is_empty() {
            return Ok(HashSet::new());
        }
        let dirs = self.dir_names().and_then(|mut dirs| {
            dirs.retain(|name| is_snapshot_dir_name(name) || name.starts_with(ASIDE_PREFIX));
            let records = store.list()?;
            if records.is_empty() && !dirs.is_empty() {
                bail!("the snapshot store is empty; it may have been lost");
            }
            for snap in records {
                dirs.remove(&snapshot_dir_name(&snap.key));
            }
            Ok(dirs)
        });
        Ok(dirs.unwrap_or_else(|e| {
            warn!(error = %format!("{e:#}"), "cannot tell which snapshot directories are left over; keeping them");
            HashSet::new()
        }))
    }

    /// Delete the directories of removed snapshots, and those of `leftovers`
    /// (from [`Self::leftover_dirs`]) that still have no record. Returns how
    /// many were deleted. May take long; not for the gRPC reactor thread.
    pub fn sweep_dirs(&self, store: &SnapshotStore, leftovers: &HashSet<String>) -> Result<usize> {
        let marked = self.mark_leftovers(store, leftovers);
        let mut deleted = 0;
        for name in self.dir_names()? {
            if !name.starts_with(REMOVED_PREFIX) {
                continue;
            }
            let dir = self.snapshots_root().join(&name);
            match remove_tree(&dir) {
                Ok(()) => deleted += 1,
                Err(e) => {
                    warn!(dir = %dir.display(), error = %e, "failed to delete a removed snapshot directory");
                }
            }
        }
        marked.map(|()| deleted)
    }

    fn mark_leftovers(&self, store: &SnapshotStore, leftovers: &HashSet<String>) -> Result<()> {
        if leftovers.is_empty() {
            return Ok(());
        }
        let _guard = self.dir_lock.lock().unwrap();
        let mut dirs = self.dir_names()?;
        if dirs.is_disjoint(leftovers) {
            return Ok(());
        }
        for snap in store.list()? {
            // An interrupted commit leaves the content of the active snapshot
            // under a name its record does not tell.
            if !dirs.remove(&snapshot_dir_name(&snap.key)) {
                debug!(
                    key = %snap.key,
                    "snapshot has no directory; keeping directories without a record, one may be its content"
                );
                return Ok(());
            }
        }
        for name in dirs.intersection(leftovers) {
            match self.mark_removed(name) {
                Ok(_) => info!(name, "removing a snapshot directory without a record"),
                Err(e) => warn!(name, error = %e, "failed to rename a leftover snapshot directory"),
            }
        }
        Ok(())
    }

    /// Return disk usage `(size, inodes)` for the snapshot's diff directory,
    /// with the values containerd's overlayfs snapshotter reports.
    ///
    /// A view holds no data of its own and counts as zero. An active snapshot
    /// is walked on every call. A committed snapshot is immutable, so its
    /// first walk is cached in the store and later calls -- including the
    /// one-per-snapshot sweep containerd's CRI runs after every restart -- are
    /// a metadata read.
    pub fn usage(&self, store: &SnapshotStore, key: &str) -> Result<(i64, i64)> {
        let info = store.stat(key)?;
        if let Some(usage) = info.usage {
            return Ok(usage);
        }
        if info.kind == SnapshotKind::View.as_str() {
            return Ok((0, 0));
        }
        let fs_dir = self.fs_dir(key);
        let usage = dir_usage(&fs_dir)
            .with_context(|| format!("failed to measure {}", fs_dir.display()))?;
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
    /// may stack on, and that neither is a nydus bootstrap layer in a format
    /// this snapshotter cannot serve ([`check_format`]).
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
        let unpacked = labels.get(CRI_LAYER_DIGEST).map(String::as_str);
        check_format(unpacked.unwrap_or("being unpacked"), labels)?;
        let Some(parent) = parent else {
            return Ok(());
        };
        let chain = store.parent_chain(parent)?;
        for snap in &chain {
            check_format(&snap.key, &snap.labels)?;
        }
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
                let _ = self.remove(store, key);
                Err(e)
            }
        }
    }

    /// Create the directories and the record of an active or view snapshot.
    fn create_snapshot(
        &self,
        store: &SnapshotStore,
        key: &str,
        parent: Option<&str>,
        kind: SnapshotKind,
        labels: &HashMap<String, String>,
        idmap: Option<&IdMap>,
    ) -> Result<()> {
        let _guard = self.dir_lock.lock().unwrap();
        if store.exists(key)? {
            return Err(StoreError::AlreadyExists(key.to_string()).into());
        }
        self.clear_leftover(key)?;
        self.create_snapshot_dirs(key, kind == SnapshotKind::View, idmap)
            .and_then(|()| {
                store.create(
                    key,
                    parent,
                    kind,
                    self.fs_driver_name(),
                    image_ref(labels),
                    labels,
                )
            })
            .inspect_err(|_| {
                // A failed sync can leave the record in place.
                if matches!(store.exists(key), Ok(false)) {
                    let _ = self.clear_leftover(key);
                }
            })
    }

    /// Make way for a snapshot `key` that has no record: an interrupted
    /// operation may have left its directory. An empty one, as every nydus
    /// data layer has, is removed. One with content is renamed: mounts using
    /// it, lazily detached ones too, hold the directory and not its path.
    /// [`Self::leftover_dirs`] finds it later. Call with `dir_lock` held.
    fn clear_leftover(&self, key: &str) -> Result<()> {
        let dir = self.snapshot_dir(key);
        // `work` first: it has content while an overlay uses the directory.
        for path in [self.work_dir(key), self.fs_dir(key), dir.clone()] {
            match fs::remove_dir(&path) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => {
                    return self.set_aside(key).with_context(|| {
                        format!("failed to rename leftover directory {}", dir.display())
                    });
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Rename the directory of `key` to a free name no snapshot can have.
    fn set_aside(&self, key: &str) -> io::Result<()> {
        let name = snapshot_dir_name(key);
        let mut n = 0u64;
        let aside = loop {
            let path = self
                .snapshots_root()
                .join(format!("{ASIDE_PREFIX}{n}-{name}"));
            if !path.try_exists()? {
                break path;
            }
            n += 1;
        };
        fs::rename(self.snapshot_dir(key), &aside)?;
        info!(key, dir = %aside.display(), "set a snapshot directory without a record aside");
        Ok(())
    }

    /// Rename directory `name` of `snapshots/` to mark it as removed, and
    /// return its new path. Call with `dir_lock` held.
    fn mark_removed(&self, name: &str) -> io::Result<PathBuf> {
        let marked = self
            .snapshots_root()
            .join(format!("{REMOVED_PREFIX}{name}"));
        fs::rename(self.snapshots_root().join(name), &marked)?;
        Ok(marked)
    }

    /// Names of the directories in `snapshots/`.
    fn dir_names(&self) -> Result<HashSet<String>> {
        let root = self.snapshots_root();
        let mut names = HashSet::new();
        let entries = match fs::read_dir(&root) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(names),
            entries => entries.with_context(|| format!("read {}", root.display()))?,
        };
        for entry in entries {
            let entry = entry.with_context(|| format!("read {}", root.display()))?;
            if entry.file_type()?.is_dir()
                && let Ok(name) = entry.file_name().into_string()
            {
                names.insert(name);
            }
        }
        Ok(names)
    }

    fn snapshots_root(&self) -> PathBuf {
        self.config.snapshotter.root.join("snapshots")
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

/// Wait until the file or directory `path` is on the disk.
fn sync_path(path: &Path) -> Result<()> {
    fs::File::open(path)
        .and_then(|f| f.sync_all())
        .with_context(|| format!("failed to sync {}", path.display()))
}

/// Delete `dir` with everything in it; an absent one is fine.
fn remove_tree(dir: &Path) -> io::Result<()> {
    match fs::remove_dir_all(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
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

    /// A sparse file costs its allocated blocks, and an inode with several names counts once.
    #[test]
    fn usage_counts_allocated_blocks_and_each_inode_once() {
        const MIB: i64 = 1 << 20;
        let dir = tempdir().unwrap();
        let (engine, store) = test_engine(dir.path());
        engine
            .prepare(&store, "active", "", &HashMap::new())
            .unwrap();
        let fs_dir = engine.fs_dir("active");
        fs::File::create(fs_dir.join("sparse"))
            .unwrap()
            .set_len(10 << 30)
            .unwrap();
        fs::write(fs_dir.join("a"), vec![1u8; 5 << 20]).unwrap();
        fs::hard_link(fs_dir.join("a"), fs_dir.join("b")).unwrap();
        fs::hard_link(fs_dir.join("a"), fs_dir.join("c")).unwrap();
        fs::File::open(fs_dir.join("a"))
            .unwrap()
            .sync_all()
            .unwrap();

        let (size, inodes) = engine.usage(&store, "active").unwrap();
        // The directory, the sparse file and the linked file.
        assert_eq!(inodes, 3);
        assert!((5 * MIB..6 * MIB).contains(&size), "{size}");

        engine
            .commit(&store, "layer", "active", &HashMap::new())
            .unwrap();
        assert_eq!(engine.usage(&store, "layer").unwrap(), (size, inodes));
        engine
            .view(&store, "view", "layer", &HashMap::new())
            .unwrap();
        assert_eq!(engine.usage(&store, "view").unwrap(), (0, 0));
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

    fn dirs_of(engine: &OverlayEngine) -> HashSet<String> {
        engine.dir_names().unwrap()
    }

    fn names(keys: &[&str]) -> HashSet<String> {
        keys.iter().map(|key| snapshot_dir_name(key)).collect()
    }

    /// A committed snapshot with one file in it.
    fn commit_content(engine: &OverlayEngine, store: &SnapshotStore, name: &str) {
        let active = format!("{name}-active");
        engine.prepare(store, &active, "", &HashMap::new()).unwrap();
        fs::write(engine.fs_dir(&active).join("file"), b"content").unwrap();
        engine
            .commit(store, name, &active, &HashMap::new())
            .unwrap();
    }

    /// Commits `NYDUS_E2E_ROOT/bootstrap` as a nydus bootstrap layer below `NYDUS_E2E_ROOT/fs`,
    /// for the script to compare after a power cut.
    #[test]
    #[ignore = "needs root and an ext4 to shut down; run misc/fanotify/power-cut-test.sh"]
    fn commit_a_bootstrap_layer() {
        let root = PathBuf::from(std::env::var_os("NYDUS_E2E_ROOT").unwrap());
        let (engine, store) = test_engine(&root.join("fs"));
        engine
            .prepare(&store, "active", "", &HashMap::new())
            .unwrap();
        let image = engine.fs_dir("active").join("image");
        fs::create_dir(&image).unwrap();
        // Not `fs::copy`, which may share extents already on the disk.
        fs::write(
            image.join("image.boot"),
            fs::read(root.join("bootstrap")).unwrap(),
        )
        .unwrap();
        engine
            .commit(&store, "layer", "active", &HashMap::new())
            .unwrap();
    }

    #[test]
    fn leftovers_with_content_are_deleted_only_from_before_the_boot() {
        let dir = tempdir().unwrap();
        let (engine, store) = test_engine(dir.path());
        for name in ["kept", "lost"] {
            commit_content(&engine, &store, name);
        }
        // Not this snapshotter's: a legacy snapshot directory.
        fs::create_dir(engine.snapshots_root().join("17")).unwrap();
        store.remove("lost").unwrap();
        let all = dirs_of(&engine);

        // Nothing tells when this root was last served, or it was in this boot.
        for boot in ["boot-1", "boot-1", ""] {
            assert!(engine.leftover_dirs(&store, boot).unwrap().is_empty());
        }
        assert!(engine.leftover_dirs(&store, "boot-1").unwrap().is_empty());
        assert_eq!(engine.sweep_dirs(&store, &HashSet::new()).unwrap(), 0);
        assert_eq!(dirs_of(&engine), all);

        let leftovers = engine.leftover_dirs(&store, "boot-2").unwrap();
        assert_eq!(leftovers, names(&["lost"]));
        assert_eq!(engine.sweep_dirs(&store, &leftovers).unwrap(), 1);
        let mut expected = names(&["kept"]);
        expected.insert("17".to_string());
        assert_eq!(dirs_of(&engine), expected);
        assert!(engine.fs_dir("kept").join("file").exists());
    }

    /// A leftover that an interrupted commit renamed holds the content of the
    /// active snapshot until that is removed.
    #[test]
    fn leftovers_are_kept_while_a_snapshot_has_no_directory() {
        let dir = tempdir().unwrap();
        let (engine, store) = test_engine(dir.path());
        engine
            .prepare(&store, "active", "", &HashMap::new())
            .unwrap();
        fs::write(engine.fs_dir("active").join("file"), b"content").unwrap();
        fs::rename(engine.snapshot_dir("active"), engine.snapshot_dir("layer")).unwrap();

        let leftovers = names(&["layer"]);
        assert_eq!(engine.sweep_dirs(&store, &leftovers).unwrap(), 0);
        assert!(engine.fs_dir("layer").join("file").exists());

        engine.remove(&store, "active").unwrap();
        assert_eq!(engine.sweep_dirs(&store, &leftovers).unwrap(), 1);
        assert!(dirs_of(&engine).is_empty());
    }

    #[test]
    fn an_unreadable_record_keeps_leftovers() {
        let dir = tempdir().unwrap();
        let (engine, store) = test_engine(dir.path());
        commit_content(&engine, &store, "lost");
        store.insert_raw("lost", b"not a record");
        assert!(engine.leftover_dirs(&store, "boot-1").unwrap().is_empty());
        assert!(engine.leftover_dirs(&store, "boot-2").unwrap().is_empty());
        assert!(engine.sweep_dirs(&store, &names(&["lost"])).is_err());
        assert_eq!(dirs_of(&engine), names(&["lost"]));
    }

    /// A store that was lost says nothing about the directories.
    #[test]
    fn an_empty_store_keeps_leftovers() {
        let dir = tempdir().unwrap();
        let (engine, store) = test_engine(dir.path());
        commit_content(&engine, &store, "lost");
        store.remove("lost").unwrap();
        assert!(engine.leftover_dirs(&store, "boot-1").unwrap().is_empty());
        assert!(engine.leftover_dirs(&store, "boot-2").unwrap().is_empty());
    }

    /// A leftover that got a record again is a snapshot.
    #[test]
    fn a_leftover_name_in_use_again_is_kept() {
        let dir = tempdir().unwrap();
        let (engine, store) = test_engine(dir.path());
        commit_content(&engine, &store, "layer");
        assert_eq!(engine.sweep_dirs(&store, &names(&["layer"])).unwrap(), 0);
        assert!(engine.fs_dir("layer").join("file").exists());
    }

    /// Its name can be used again at once, and nothing is deleted before the
    /// next boot, however often that happens.
    #[test]
    fn leftovers_with_content_are_set_aside() {
        let dir = tempdir().unwrap();
        let (engine, store) = test_engine(dir.path());
        let no_labels = HashMap::new();
        commit_content(&engine, &store, "kept");
        assert!(engine.leftover_dirs(&store, "boot-1").unwrap().is_empty());
        for _ in 0..3 {
            commit_content(&engine, &store, "layer");
            store.remove("layer").unwrap();
        }
        engine.prepare(&store, "layer", "", &no_labels).unwrap();
        assert_eq!(fs::read_dir(engine.fs_dir("layer")).unwrap().count(), 0);

        let name = snapshot_dir_name("layer");
        let aside: HashSet<_> = (0..3)
            .map(|n| format!("{ASIDE_PREFIX}{n}-{name}"))
            .collect();
        engine.sweep_dirs(&store, &HashSet::new()).unwrap();
        assert!(engine.leftover_dirs(&store, "boot-1").unwrap().is_empty());
        for dir in &aside {
            assert!(engine.snapshots_root().join(dir).join("fs/file").exists());
        }

        let leftovers = engine.leftover_dirs(&store, "boot-2").unwrap();
        assert_eq!(leftovers, aside);
        assert_eq!(engine.sweep_dirs(&store, &leftovers).unwrap(), 3);
        assert_eq!(dirs_of(&engine), names(&["kept", "layer"]));
    }

    /// The content of an interrupted commit survives a retry and another
    /// snapshot taking its name, until its own snapshot is removed.
    #[test]
    fn an_interrupted_commit_keeps_its_content() {
        let dir = tempdir().unwrap();
        let (engine, store) = test_engine(dir.path());
        let no_labels = HashMap::new();
        engine.prepare(&store, "active", "", &no_labels).unwrap();
        fs::write(engine.fs_dir("active").join("file"), b"mine").unwrap();
        fs::rename(engine.snapshot_dir("active"), engine.snapshot_dir("layer")).unwrap();

        assert!(
            engine
                .commit(&store, "layer", "active", &no_labels)
                .is_err()
        );
        assert!(engine.fs_dir("layer").join("file").exists());

        commit_content(&engine, &store, "layer");
        let aside = format!("{ASIDE_PREFIX}0-{}", snapshot_dir_name("layer"));
        let content = engine.snapshots_root().join(&aside).join("fs/file");
        let leftovers = HashSet::from([aside]);
        assert_eq!(engine.sweep_dirs(&store, &leftovers).unwrap(), 0);
        assert_eq!(fs::read(&content).unwrap(), b"mine");

        engine.remove(&store, "active").unwrap();
        assert_eq!(engine.sweep_dirs(&store, &leftovers).unwrap(), 1);
        assert!(engine.fs_dir("layer").join("file").exists());
    }

    #[test]
    fn a_second_prepare_of_a_key_keeps_its_content() {
        let dir = tempdir().unwrap();
        let (engine, store) = test_engine(dir.path());
        engine
            .prepare(&store, "active", "", &HashMap::new())
            .unwrap();
        fs::write(engine.fs_dir("active").join("file"), b"content").unwrap();
        let err = engine
            .prepare(&store, "active", "", &HashMap::new())
            .unwrap_err();
        assert!(matches!(
            err.downcast_ref(),
            Some(StoreError::AlreadyExists(_))
        ));
        assert!(engine.fs_dir("active").join("file").exists());
    }

    /// The sweep runs beside pulls and removals of the very names it was given.
    #[test]
    fn sweeps_do_not_disturb_running_operations() {
        let dir = tempdir().unwrap();
        let (engine, store) = test_engine(dir.path());
        let keys = ["a", "a-active", "b", "b-active"];
        let leftovers = names(&keys);
        std::thread::scope(|scope| {
            let (engine, store) = (&engine, &store);
            let running = ["a", "b"].map(|name| {
                scope.spawn(move || {
                    for _ in 0..200 {
                        commit_content(engine, store, name);
                        assert!(engine.fs_dir(name).join("file").exists());
                        engine.remove(store, name).unwrap();
                    }
                })
            });
            while !running.iter().all(|thread| thread.is_finished()) {
                engine.sweep_dirs(store, &leftovers).unwrap();
            }
        });
        engine.sweep_dirs(&store, &leftovers).unwrap();
        assert!(dirs_of(&engine).is_empty());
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

    /// The short link is derived state, and by the time it is unlinked the
    /// record is gone, so a retry would fail with "does not exist". Removal
    /// must therefore survive an un-unlinkable short link.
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

    /// A bootstrap layer in upstream Nydus v3's format is refused when it is
    /// unpacked, and a chain an older release committed with one when a
    /// container starts on it. RAFS v5 and v6 markers and a missing one pass.
    #[test]
    fn a_nydus_v3_image_is_refused_by_name() {
        use crate::source::{NYDUS_FS_VERSION, NYDUS_META_LAYER, TARGET_SNAPSHOT_REF};
        let dir = tempdir().unwrap();
        let (engine, store) = test_engine(dir.path());
        let unpack = |name: &str, version: Option<&str>| {
            let mut labels = HashMap::from([
                (TARGET_SNAPSHOT_REF.to_string(), name.to_string()),
                (NYDUS_META_LAYER.to_string(), "true".to_string()),
            ]);
            if let Some(version) = version {
                labels.insert(NYDUS_FS_VERSION.to_string(), version.to_string());
            }
            engine
                .prepare(&store, &format!("extract-1 {name}"), "", &labels)
                .map(|_| labels)
        };
        for (name, version) in [("none", None), ("v5", Some("5")), ("v6", Some("6"))] {
            unpack(name, version).unwrap();
        }

        let assert_refused = |e: anyhow::Error| {
            assert!(
                matches!(e.downcast_ref(), Some(ChainError::UnsupportedFormat { version, .. }) if version == "7"),
                "{e:#}"
            );
            assert!(e.to_string().contains("Nydus v3"), "{e:#}");
        };
        assert_refused(unpack("v3", Some("7")).unwrap_err());
        assert!(store.stat("extract-1 v3").is_err());

        let mut labels = unpack("old", None).unwrap();
        labels.insert(NYDUS_FS_VERSION.to_string(), "7".to_string());
        engine
            .commit(&store, "sha256:old", "extract-1 old", &labels)
            .unwrap();
        let none = HashMap::new();
        assert_refused(
            engine
                .prepare(&store, "container", "sha256:old", &none)
                .unwrap_err(),
        );
        assert_refused(
            engine
                .view(&store, "view", "sha256:old", &none)
                .unwrap_err(),
        );
    }
}
