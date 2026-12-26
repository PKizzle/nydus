// Copyright (C) 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: (Apache-2.0 AND BSD-3-Clause)

//! Snapshot metadata store backed by fjall.
//!
//! The Go snapshotter used containerd's bbolt-backed `MetaStore`. The Rust
//! snapshotter keeps the same key/value-shaped persistence model by storing one
//! serialized snapshot record per key in fjall. This avoids a relational schema
//! for inherently bucket-like metadata while still giving us crash-safe,
//! single-writer transactions and straightforward migration tooling.

use anyhow::{Context, Result, bail};
use fjall::{
    KeyspaceCreateOptions, PersistMode, Readable, SingleWriterTxDatabase, SingleWriterTxKeyspace,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::{instrument, warn};

/// The store outcomes containerd tells apart by gRPC status code.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("snapshot {0} does not exist")]
    NotFound(String),
    #[error("snapshot {0} already exists")]
    AlreadyExists(String),
}

const SNAPSHOTS_KEYSPACE: &str = "snapshots";

/// Handle to the fjall snapshot store.
#[derive(Clone)]
pub struct SnapshotStore {
    db: SingleWriterTxDatabase,
    snapshots: SingleWriterTxKeyspace,
    /// Number of records naming each key as their parent; keys without a child
    /// are absent. `None` until every record could be read, since an unreadable
    /// one may be a child. Locked before a transaction that adds or removes a
    /// child starts, until that transaction committed.
    children: Arc<Mutex<Option<HashMap<String, usize>>>>,
}

impl SnapshotStore {
    /// Open (or create) the snapshot store under `store_path`.
    ///
    /// `store_path` is a directory owned by fjall. It intentionally no longer
    /// points at `metadata.db`: older SQLite files can sit next to the new store
    /// until `nydus-migrate` has imported or removed them.
    pub fn open(store_path: &Path) -> Result<Self> {
        if store_path.is_file() {
            bail!(
                "fjall snapshot store path {} is a file; expected a directory",
                store_path.display()
            );
        }
        if let Some(parent) = store_path.parent() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!(
                    "failed to create snapshot store parent {}",
                    parent.display()
                )
            })?;
        }

        // `manual_journal_persist(true)` because every mutating call below
        // (create/commit/remove/update/set_image_ref/import_snapshot) ends with
        // `self.persist(PersistMode::SyncAll)` -- except `record_usage`, whose
        // cached value is only a walk to redo if lost. Without this flag fjall ALSO
        // fdatasyncs after every batch (the default), so each operation incurs
        // two fsyncs — wasted on a Pi where journal writes are the slowest
        // step. Owning the persist decision also lets us pair the durability
        // mode with the operation (SyncAll is justified for snapshot metadata).
        //
        // `max_journaling_size` defaults to 512 MiB — far too generous for our
        // workload (snapshot churn is small, the journal grows unboundedly
        // until a memtable flush rotates it). 64 MiB is the documented minimum
        // and keeps recovery time bounded: a journal that small replays in
        // <1s on a Pi 4 even when it's fully populated. Above 64 MiB fjall
        // panics, so this is also the lowest setting available.
        let db = SingleWriterTxDatabase::builder(store_path)
            .manual_journal_persist(true)
            .max_journaling_size(64 * 1024 * 1024)
            .open()
            .with_context(|| {
                format!(
                    "failed to open fjall snapshot store at {}",
                    store_path.display()
                )
            })?;
        let snapshots = db
            .keyspace(SNAPSHOTS_KEYSPACE, KeyspaceCreateOptions::default)
            .context("failed to open fjall snapshots keyspace")?;

        let store = Self {
            db,
            snapshots,
            children: Arc::default(),
        };
        match store.scan_children() {
            Ok(children) => *store.children.lock().unwrap() = Some(children),
            Err(e) => {
                warn!(error = %format!("{e:#}"), "cannot read every snapshot record; no snapshot can be removed");
            }
        }
        Ok(store)
    }

    /// Explicitly persist the journal to disk. Called by the
    /// `containerd-nydus` binary on graceful shutdown so a kill -9 of the
    /// successor (mid-failover) doesn't lose in-flight metadata. Idempotent
    /// and cheap when there's nothing to flush.
    pub fn persist_now(&self) -> Result<()> {
        self.persist()
    }

    /// Look up a snapshot by key and return basic info.
    //
    // `err(level = "debug")` because NotFound is a routine response on this
    // path — containerd's GC walker polls `Stat` for every snapshot reference
    // it holds in its own metadata.db, including stale ones left over from a
    // store migration (legacy SQLite → fjall). Logging each miss at ERROR
    // floods the journal at ~140 lines/min on a node that's otherwise fine
    // (the gRPC layer converts the result to `tonic::Status::not_found` and
    // containerd handles it correctly). Other write paths (`commit`,
    // `create`, `remove`) keep the default ERROR level because a missing key
    // there is genuinely surprising.
    #[instrument(level = "debug", skip(self), err(level = "debug"))]
    pub fn stat(&self, key: &str) -> Result<SnapshotInfo> {
        let value = self
            .snapshots
            .get(key.as_bytes())
            .with_context(|| format!("failed to read snapshot {key}"))?
            .ok_or_else(|| StoreError::NotFound(key.to_string()))?;
        decode_snapshot(&value).with_context(|| format!("failed to decode snapshot {key}"))
    }

    /// List all snapshots ordered lexicographically by snapshot key.
    #[instrument(level = "debug", skip(self), err)]
    pub fn list(&self) -> Result<Vec<SnapshotInfo>> {
        let read_tx = self.db.read_tx();
        let mut snapshots = Vec::new();
        for item in read_tx.iter(&self.snapshots) {
            let value = item.value().context("failed to read snapshot value")?;
            snapshots.push(decode_snapshot(&value).context("failed to decode snapshot")?);
        }
        Ok(snapshots)
    }

    /// Create a new active or view snapshot.
    #[instrument(level = "debug", skip(self, labels), fields(parent = ?parent, kind = ?kind), err)]
    pub fn create(
        &self,
        key: &str,
        parent: Option<&str>,
        kind: SnapshotKind,
        fs_driver: &str,
        image_ref: Option<&str>,
        labels: &HashMap<String, String>,
    ) -> Result<()> {
        if matches!(kind, SnapshotKind::Committed) {
            bail!("create only supports active or view snapshots");
        }

        let now = now_unix();
        let info = SnapshotInfo {
            key: key.to_string(),
            parent: parent.map(str::to_string),
            kind: kind.as_str().to_string(),
            fs_driver: fs_driver.to_string(),
            image_ref: image_ref.map(str::to_string),
            created_at: now,
            updated_at: now,
            labels: labels.clone(),
            usage: None,
        };
        let encoded = encode_snapshot(&info)?;

        let mut children = self.children.lock().unwrap();
        let mut tx = self.db.write_tx();
        if tx
            .get(&self.snapshots, key.as_bytes())
            .with_context(|| format!("failed to check whether snapshot {key} exists"))?
            .is_some()
        {
            return Err(StoreError::AlreadyExists(key.to_string()).into());
        }
        tx.insert(&self.snapshots, key.as_bytes().to_vec(), encoded);
        tx.commit()
            .with_context(|| format!("failed to create snapshot {key}"))?;
        add_child(&mut children, parent);
        drop(children);
        self.persist()?;

        Ok(())
    }

    /// Commit an active snapshot under a new committed name. The parent keeps
    /// one child, so the child counts stay as they are.
    #[instrument(level = "debug", skip(self, labels), err)]
    pub fn commit(&self, name: &str, key: &str, labels: &HashMap<String, String>) -> Result<()> {
        let mut tx = self.db.write_tx();
        let active_value = tx
            .get(&self.snapshots, key.as_bytes())
            .with_context(|| format!("failed to read active snapshot {key}"))?
            .ok_or_else(|| StoreError::NotFound(key.to_string()))?;
        let active = decode_snapshot(&active_value)
            .with_context(|| format!("failed to decode active snapshot {key}"))?;
        if active.kind != SnapshotKind::Active.as_str() {
            bail!("snapshot {key} is not active and cannot be committed");
        }
        if tx
            .get(&self.snapshots, name.as_bytes())
            .with_context(|| format!("failed to check committed snapshot {name}"))?
            .is_some()
        {
            return Err(StoreError::AlreadyExists(name.to_string()).into());
        }

        let now = now_unix();
        let committed = SnapshotInfo {
            key: name.to_string(),
            parent: active.parent,
            kind: SnapshotKind::Committed.as_str().to_string(),
            fs_driver: active.fs_driver,
            image_ref: active.image_ref,
            created_at: now,
            updated_at: now,
            labels: labels.clone(),
            usage: None,
        };

        tx.insert(
            &self.snapshots,
            name.as_bytes().to_vec(),
            encode_snapshot(&committed)?,
        );
        tx.remove(&self.snapshots, key.as_bytes().to_vec());
        tx.commit()
            .with_context(|| format!("failed to commit snapshot {key} as {name}"))?;
        self.persist()?;

        Ok(())
    }

    /// Remove a snapshot row and its labels.
    #[instrument(level = "debug", skip(self), err)]
    pub fn remove(&self, key: &str) -> Result<()> {
        let mut children = self.children.lock().unwrap();
        if children.is_none() {
            *children = Some(self.scan_children()?);
        }
        if children.as_ref().is_some_and(|c| c.contains_key(key)) {
            bail!("snapshot {key} has child snapshots");
        }
        let mut tx = self.db.write_tx();
        let value = tx
            .get(&self.snapshots, key.as_bytes())
            .with_context(|| format!("failed to read snapshot {key}"))?
            .ok_or_else(|| StoreError::NotFound(key.to_string()))?;
        let parent = decode_snapshot(&value)
            .with_context(|| format!("failed to decode snapshot {key}"))?
            .parent;
        tx.remove(&self.snapshots, key.as_bytes().to_vec());
        tx.commit()
            .with_context(|| format!("failed to remove snapshot {key}"))?;
        remove_child(&mut children, parent.as_deref());
        drop(children);
        self.persist()?;
        Ok(())
    }

    /// Check whether a snapshot exists.
    pub fn exists(&self, key: &str) -> Result<bool> {
        self.snapshots
            .get(key.as_bytes())
            .map(|value| value.is_some())
            .with_context(|| format!("failed to check whether snapshot {key} exists"))
    }

    /// Check whether the store holds zero snapshot records.
    ///
    /// Used by the startup auto-migration gate: a legacy bbolt `metadata.db`
    /// is only imported into a *fresh* store, and `open()` auto-creates an
    /// empty store, so "directory absent" is not a usable signal. This peeks
    /// at the first key of the snapshots keyspace instead of materializing a
    /// full `list()`, so it stays O(1) regardless of store size.
    pub fn is_empty(&self) -> Result<bool> {
        let read_tx = self.db.read_tx();
        Ok(read_tx.iter(&self.snapshots).next().is_none())
    }

    /// Return parent chain from nearest parent to oldest ancestor.
    pub fn parent_chain(&self, parent: &str) -> Result<Vec<SnapshotInfo>> {
        let mut chain = Vec::new();
        let mut next = parent.to_string();
        while !next.is_empty() {
            let info = self.stat(&next)?;
            if info.kind != SnapshotKind::Committed.as_str() {
                bail!("parent snapshot {} is not committed", info.key);
            }
            next = info.parent.clone().unwrap_or_default();
            chain.push(info);
        }
        Ok(chain)
    }

    /// Replace the labels of a snapshot by what `change` makes of them, in one
    /// transaction, and return the updated snapshot.
    pub fn update(
        &self,
        key: &str,
        change: impl FnOnce(HashMap<String, String>) -> HashMap<String, String>,
    ) -> Result<SnapshotInfo> {
        let mut tx = self.db.write_tx();
        let value = tx
            .get(&self.snapshots, key.as_bytes())
            .with_context(|| format!("failed to read snapshot {key}"))?
            .ok_or_else(|| StoreError::NotFound(key.to_string()))?;
        let mut info =
            decode_snapshot(&value).with_context(|| format!("failed to decode snapshot {key}"))?;
        info.labels = change(info.labels);
        info.updated_at = now_unix();
        tx.insert(
            &self.snapshots,
            key.as_bytes().to_vec(),
            encode_snapshot(&info)?,
        );
        tx.commit()
            .with_context(|| format!("failed to update snapshot {key}"))?;
        self.persist()?;
        Ok(info)
    }

    /// Overwrite the persisted `image_ref` for a snapshot. Used to migrate
    /// rows written by an older snapshotter version that stored a blob digest
    /// (e.g. `sha256:…`) in place of a real image reference.
    pub fn set_image_ref(&self, key: &str, image_ref: &str) -> Result<()> {
        let mut tx = self.db.write_tx();
        let value = tx
            .get(&self.snapshots, key.as_bytes())
            .with_context(|| format!("failed to read snapshot {key}"))?
            .ok_or_else(|| StoreError::NotFound(key.to_string()))?;
        let mut info =
            decode_snapshot(&value).with_context(|| format!("failed to decode snapshot {key}"))?;
        info.image_ref = Some(image_ref.to_string());
        info.updated_at = now_unix();
        tx.insert(
            &self.snapshots,
            key.as_bytes().to_vec(),
            encode_snapshot(&info)?,
        );
        tx.commit()
            .with_context(|| format!("failed to update image_ref for snapshot {key}"))?;
        self.persist()?;
        Ok(())
    }

    /// Cache the measured usage of a committed snapshot.
    ///
    /// Not a user-visible change, so `updated_at` is left alone, and the write
    /// is not fsynced: losing it on a crash only costs one more walk.
    pub fn record_usage(&self, key: &str, usage: (i64, i64)) -> Result<()> {
        let mut tx = self.db.write_tx();
        let value = tx
            .get(&self.snapshots, key.as_bytes())
            .with_context(|| format!("failed to read snapshot {key}"))?
            .ok_or_else(|| StoreError::NotFound(key.to_string()))?;
        let mut info =
            decode_snapshot(&value).with_context(|| format!("failed to decode snapshot {key}"))?;
        if info.kind != SnapshotKind::Committed.as_str() {
            bail!("snapshot {key} is not committed; its usage is not cacheable");
        }
        info.usage = Some(usage);
        tx.insert(
            &self.snapshots,
            key.as_bytes().to_vec(),
            encode_snapshot(&info)?,
        );
        tx.commit()
            .with_context(|| format!("failed to record usage for snapshot {key}"))?;
        Ok(())
    }

    /// Import a complete snapshot record from legacy metadata.
    ///
    /// This is intentionally stricter than an upsert: migration/recovery should
    /// be idempotent by checking [`SnapshotStore::exists`] first, and accidental
    /// overwrites would hide real divergence between containerd and nydus state.
    pub fn import_snapshot(&self, info: SnapshotInfo) -> Result<()> {
        SnapshotKind::from_store_str(&info.kind)
            .with_context(|| format!("snapshot {} has unsupported kind {}", info.key, info.kind))?;

        let mut children = self.children.lock().unwrap();
        let mut tx = self.db.write_tx();
        if tx
            .get(&self.snapshots, info.key.as_bytes())
            .with_context(|| format!("failed to check imported snapshot {}", info.key))?
            .is_some()
        {
            return Err(StoreError::AlreadyExists(info.key.clone()).into());
        }
        tx.insert(
            &self.snapshots,
            info.key.as_bytes().to_vec(),
            encode_snapshot(&info)?,
        );
        tx.commit()
            .with_context(|| format!("failed to import snapshot {}", info.key))?;
        add_child(&mut children, info.parent.as_deref());
        drop(children);
        self.persist()?;
        Ok(())
    }

    /// Count the children of every snapshot from the records.
    fn scan_children(&self) -> Result<HashMap<String, usize>> {
        let mut children = Some(HashMap::new());
        for snap in self.list()? {
            add_child(&mut children, snap.parent.as_deref());
        }
        Ok(children.unwrap_or_default())
    }

    fn persist(&self) -> Result<()> {
        // `SyncAll` syncs the journal's *file metadata* too, not just the
        // data pages — without it, some filesystems can leave the journal's
        // file size inconsistent after a power loss, which can truncate or
        // duplicate the last batch on the next mount. The extra cost over
        // `SyncData` is one fdatasync vs. one fsync per write; on a Pi this
        // is dominated by SD-card seek latency, not the metadata sync.
        self.db
            .persist(PersistMode::SyncAll)
            .context("failed to persist snapshot metadata")
    }
}

/// Snapshot lifecycle state stored in fjall.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotKind {
    Active,
    Committed,
    View,
}

impl SnapshotKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SnapshotKind::Active => "kind_active",
            SnapshotKind::Committed => "kind_committed",
            SnapshotKind::View => "kind_view",
        }
    }

    pub fn from_store_str(kind: &str) -> Result<Self> {
        match kind {
            "kind_active" => Ok(SnapshotKind::Active),
            "kind_committed" => Ok(SnapshotKind::Committed),
            "kind_view" => Ok(SnapshotKind::View),
            _ => bail!("unsupported snapshot kind {kind}"),
        }
    }

    pub fn from_containerd_kind(kind: u8) -> Result<Self> {
        match kind {
            1 => Ok(SnapshotKind::View),
            2 => Ok(SnapshotKind::Active),
            3 => Ok(SnapshotKind::Committed),
            _ => bail!("unsupported containerd snapshot kind {kind}"),
        }
    }
}

/// Basic snapshot information returned by `stat`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SnapshotInfo {
    pub key: String,
    pub parent: Option<String>,
    pub kind: String,
    pub fs_driver: String,
    pub image_ref: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    pub labels: HashMap<String, String>,
    /// Cached `(size, inodes)` of a committed snapshot's diff directory.
    /// Committed snapshots are immutable, so the walk is done at most once;
    /// containerd's CRI asks for every snapshot's usage after each restart.
    /// Records may hold a `usage` field with sizes counted differently: ignored.
    #[serde(
        default,
        rename = "disk_usage",
        skip_serializing_if = "Option::is_none"
    )]
    pub usage: Option<(i64, i64)>,
}

fn add_child(children: &mut Option<HashMap<String, usize>>, parent: Option<&str>) {
    if let (Some(children), Some(parent)) = (children, parent) {
        *children.entry(parent.to_string()).or_default() += 1;
    }
}

fn remove_child(children: &mut Option<HashMap<String, usize>>, parent: Option<&str>) {
    if let (Some(children), Some(parent)) = (children, parent)
        && let Some(count) = children.get_mut(parent)
    {
        *count -= 1;
        if *count == 0 {
            children.remove(parent);
        }
    }
}

fn encode_snapshot(info: &SnapshotInfo) -> Result<Vec<u8>> {
    serde_json::to_vec(info).context("failed to serialize snapshot record")
}

fn decode_snapshot(bytes: &[u8]) -> Result<SnapshotInfo> {
    serde_json::from_slice(bytes).context("failed to deserialize snapshot record")
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

#[cfg(test)]
impl SnapshotStore {
    /// Write `value` under `key` as is, bypassing encoding.
    pub(crate) fn insert_raw(&self, key: &str, value: &[u8]) {
        let mut tx = self.db.write_tx();
        tx.insert(&self.snapshots, key.as_bytes().to_vec(), value.to_vec());
        tx.commit().unwrap();
    }

    /// Let every write wait until the returned value is dropped.
    pub(crate) fn block_writes(&self) -> impl Sized + '_ {
        self.db.write_tx()
    }

    /// Delete the record `key` whatever it holds.
    fn delete_raw(&self, key: &str) {
        let mut tx = self.db.write_tx();
        tx.remove(&self.snapshots, key.as_bytes().to_vec());
        tx.commit().unwrap();
    }
}

/// Whether another thread takes `mutex` within ten seconds.
#[cfg(test)]
pub(crate) fn wait_until_locked<T>(mutex: &Mutex<T>) -> bool {
    (0..10_000).any(|_| {
        std::thread::sleep(std::time::Duration::from_millis(1));
        matches!(mutex.try_lock(), Err(std::sync::TryLockError::WouldBlock))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    /// Whatever sequence of calls ran, failed ones included, the counts are
    /// those of the records, and `remove` refuses exactly the parents.
    #[test]
    fn child_counts_match_the_records() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("metadata.fjall");
        let mut store = SnapshotStore::open(&path).unwrap();
        let labels = HashMap::new();
        // xorshift64: the same sequence in every run.
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut below = |n: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % n as u64) as usize
        };
        let (mut removed, mut refused) = (0, 0);
        for step in 0..4000 {
            // Few keys, so calls often hit an existing or a missing one.
            let key = format!("s{}", below(40));
            let other = format!("s{}", below(40));
            let parent = (below(4) > 0).then_some(other.as_str());
            match below(8) {
                0..3 => {
                    let kind = SnapshotKind::Active;
                    let _ = store.create(&key, parent, kind, "fusedev", None, &labels);
                }
                3 => {
                    let _ = store.commit(&other, &key, &labels);
                }
                4 => {
                    if let Ok(mut info) = store.stat(&key) {
                        info.key = other.clone();
                        let _ = store.import_snapshot(info);
                    }
                }
                5 => {
                    let _ = store.update(&key, |mut labels| {
                        labels.insert("a".to_string(), step.to_string());
                        labels
                    });
                }
                _ => {
                    let exists = store.exists(&key).unwrap();
                    let parents = store.scan_children().unwrap();
                    let result = store.remove(&key);
                    assert_eq!(result.is_ok(), exists && !parents.contains_key(&key));
                    removed += usize::from(result.is_ok());
                    refused += usize::from(exists && result.is_err());
                }
            }
            if step % 500 == 499 {
                drop(store);
                store = SnapshotStore::open(&path).unwrap();
            }
            let counts = store.children.lock().unwrap().clone();
            assert_eq!(counts, Some(store.scan_children().unwrap()), "step {step}");
        }
        assert!(removed > 100 && refused > 100, "{removed} {refused}");
    }

    #[test]
    fn child_counts_match_after_concurrent_calls() {
        let dir = tempdir().unwrap();
        let store = SnapshotStore::open(&dir.path().join("metadata.fjall")).unwrap();
        std::thread::scope(|scope| {
            for t in 0..4 {
                let store = &store;
                scope.spawn(move || {
                    let labels = HashMap::new();
                    for i in 0..50 {
                        let key = format!("{t}-{i}");
                        let kind = SnapshotKind::Active;
                        store
                            .create(&key, Some("base"), kind, "fusedev", None, &labels)
                            .unwrap();
                        if i % 2 == 0 {
                            store.remove(&key).unwrap();
                        }
                    }
                });
            }
        });
        let counts = store.children.lock().unwrap().clone().unwrap();
        assert_eq!(counts, HashMap::from([("base".to_string(), 100)]));
        assert_eq!(counts, store.scan_children().unwrap());
    }

    /// The counts are locked before the transaction starts. Taken later, a
    /// `remove` could miss a child whose record is already there.
    #[test]
    fn child_counts_are_locked_while_a_write_waits() {
        let dir = tempdir().unwrap();
        let store = SnapshotStore::open(&dir.path().join("metadata.fjall")).unwrap();
        let create = || {
            let kind = SnapshotKind::Active;
            store.create("k", Some("base"), kind, "fusedev", None, &HashMap::new())
        };
        let remove = || store.remove("k");
        for (name, call) in [
            ("create", &create as &(dyn Fn() -> Result<()> + Sync)),
            ("remove", &remove),
        ] {
            let locked = std::thread::scope(|scope| {
                let blocked = store.block_writes();
                scope.spawn(|| call().unwrap());
                let locked = wait_until_locked(&store.children);
                drop(blocked);
                locked
            });
            assert!(locked, "{name}");
        }
    }

    #[test]
    fn concurrent_updates_keep_each_others_labels() {
        let dir = tempdir().unwrap();
        let store = SnapshotStore::open(&dir.path().join("metadata.fjall")).unwrap();
        let kind = SnapshotKind::Active;
        store
            .create("k", None, kind, "fusedev", None, &HashMap::new())
            .unwrap();
        std::thread::scope(|scope| {
            for t in 0..8 {
                let store = &store;
                scope.spawn(move || {
                    for i in 0..25 {
                        store
                            .update("k", |mut labels| {
                                labels.insert(format!("{t}-{i}"), String::new());
                                labels
                            })
                            .unwrap();
                    }
                });
            }
        });
        assert_eq!(store.stat("k").unwrap().labels.len(), 200);
    }

    /// An unreadable record may be a child of anything: the store opens, but
    /// nothing can be removed.
    #[test]
    fn unreadable_record_blocks_removal() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("metadata.fjall");
        let labels = HashMap::new();
        {
            let store = SnapshotStore::open(&path).unwrap();
            store
                .create("k", None, SnapshotKind::Active, "fusedev", None, &labels)
                .unwrap();
            store.insert_raw("corrupt", b"not json");
        }
        let store = SnapshotStore::open(&path).unwrap();
        assert!(store.remove("k").is_err());
        assert!(store.exists("k").unwrap());
        store
            .create(
                "c",
                Some("k"),
                SnapshotKind::Active,
                "fusedev",
                None,
                &labels,
            )
            .unwrap();

        store.delete_raw("corrupt");
        assert!(store.remove("k").is_err());
        store.remove("c").unwrap();
        store.remove("k").unwrap();
    }

    /// A write the store accepted but could not sync is still visible, and one
    /// it refused is not: the counts follow. Runs in a process of its own, for
    /// a file size limit that makes journal writes fail.
    #[test]
    fn child_counts_match_after_failed_writes() {
        const CHILD: &str = "NYDUS_TEST_FAILED_WRITES";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "store::tests::child_counts_match_after_failed_writes",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(output.status.success(), "{stdout}");
            assert!(stdout.contains("1 passed"), "{stdout}");
            return;
        }

        let dir = tempdir().unwrap();
        let store = SnapshotStore::open(&dir.path().join("metadata.fjall")).unwrap();
        let labels = HashMap::new();
        let create = |key: &str, parent: Option<&str>| {
            store.create(key, parent, SnapshotKind::Active, "fusedev", None, &labels)
        };
        create("base", None).unwrap();
        create("other", None).unwrap();
        create("kept", Some("base")).unwrap();
        let limit_file_size = |rlim_cur| {
            let limit = libc::rlimit {
                rlim_cur,
                rlim_max: libc::RLIM_INFINITY,
            };
            // SAFETY: a plain libc call with valid arguments, in a process running only this test.
            assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &limit) }, 0);
        };
        // SAFETY: as above; an ignored signal runs no handler.
        unsafe { libc::signal(libc::SIGXFSZ, libc::SIG_IGN) };
        limit_file_size(1);

        assert!(create("unsynced", Some("base")).is_err());
        assert!(store.exists("unsynced").unwrap());
        assert!(create("refused", Some("other")).is_err());
        assert!(!store.exists("refused").unwrap());
        assert!(store.remove("kept").is_err());
        assert!(store.exists("kept").unwrap());

        let counts = store.children.lock().unwrap().clone().unwrap();
        assert_eq!(counts, HashMap::from([("base".to_string(), 2)]));
        assert_eq!(counts, store.scan_children().unwrap());
        assert!(store.remove("base").is_err());
        // A coverage build writes its profile at exit.
        limit_file_size(libc::RLIM_INFINITY);
    }

    #[test]
    fn open_creates_empty_store() {
        let dir = tempdir().unwrap();
        let store_path = dir.path().join("metadata.fjall");
        let store = SnapshotStore::open(&store_path).unwrap();
        assert!(store_path.is_dir());
        assert_eq!(store.list().unwrap().len(), 0);
    }

    #[test]
    fn is_empty_reflects_snapshot_records() {
        let dir = tempdir().unwrap();
        let store_path = dir.path().join("metadata.fjall");
        let store = SnapshotStore::open(&store_path).unwrap();
        assert!(store.is_empty().unwrap());

        store
            .create(
                "active-key",
                None,
                SnapshotKind::Active,
                "fusedev",
                None,
                &HashMap::new(),
            )
            .unwrap();
        assert!(!store.is_empty().unwrap());

        store.remove("active-key").unwrap();
        assert!(store.is_empty().unwrap());
    }

    #[test]
    fn stat_returns_not_found() {
        let dir = tempdir().unwrap();
        let store_path = dir.path().join("metadata.fjall");
        let store = SnapshotStore::open(&store_path).unwrap();
        assert!(store.stat("nonexistent").is_err());
    }

    #[test]
    fn create_update_list_commit_remove_snapshot() {
        let dir = tempdir().unwrap();
        let store_path = dir.path().join("metadata.fjall");
        let store = SnapshotStore::open(&store_path).unwrap();

        let labels =
            HashMap::from([("containerd.io/snapshot.ref".to_string(), "test".to_string())]);
        store
            .create(
                "active-key",
                None,
                SnapshotKind::Active,
                "fusedev",
                Some("image-ref"),
                &labels,
            )
            .unwrap();

        let info = store.stat("active-key").unwrap();
        assert_eq!(info.kind, SnapshotKind::Active.as_str());
        assert_eq!(
            info.labels.get("containerd.io/snapshot.ref").unwrap(),
            "test"
        );
        assert_eq!(store.list().unwrap().len(), 1);

        store
            .update("active-key", |_| {
                HashMap::from([("updated".to_string(), "true".to_string())])
            })
            .unwrap();
        let info = store.stat("active-key").unwrap();
        assert_eq!(info.labels.get("updated").unwrap(), "true");
        assert!(!info.labels.contains_key("containerd.io/snapshot.ref"));

        let commit_labels = HashMap::from([("committed".to_string(), "yes".to_string())]);
        store
            .commit("committed-name", "active-key", &commit_labels)
            .unwrap();
        assert!(store.stat("active-key").is_err());
        let committed = store.stat("committed-name").unwrap();
        assert_eq!(committed.kind, SnapshotKind::Committed.as_str());
        assert_eq!(committed.labels.get("committed").unwrap(), "yes");

        store.remove("committed-name").unwrap();
        assert!(store.list().unwrap().is_empty());
    }

    #[test]
    fn committed_snapshot_with_child_cannot_be_removed() {
        let dir = tempdir().unwrap();
        let store_path = dir.path().join("metadata.fjall");
        let store = SnapshotStore::open(&store_path).unwrap();
        let labels = HashMap::new();

        store
            .create(
                "base-active",
                None,
                SnapshotKind::Active,
                "fusedev",
                None,
                &labels,
            )
            .unwrap();
        store.commit("base", "base-active", &labels).unwrap();
        store
            .create(
                "child-active",
                Some("base"),
                SnapshotKind::Active,
                "fusedev",
                None,
                &labels,
            )
            .unwrap();

        assert!(store.remove("base").is_err());
        store.remove("child-active").unwrap();
        store.remove("base").unwrap();
    }

    #[test]
    fn store_persists_across_reopen() {
        let dir = tempdir().unwrap();
        let store_path = dir.path().join("metadata.fjall");
        let labels = HashMap::from([("persisted".to_string(), "true".to_string())]);
        {
            let store = SnapshotStore::open(&store_path).unwrap();
            store
                .create(
                    "active-key",
                    None,
                    SnapshotKind::Active,
                    "fusedev",
                    None,
                    &labels,
                )
                .unwrap();
        }

        let store = SnapshotStore::open(&store_path).unwrap();
        let info = store.stat("active-key").unwrap();
        assert_eq!(info.labels.get("persisted").unwrap(), "true");
    }

    /// Validates the `manual_journal_persist(true)` + `persist_now()` contract
    /// the snapshotter binary relies on across SIGTERM: with manual persist
    /// enabled, fjall does NOT auto-flush after each batch, so we own the
    /// fsync. `create()` already calls `persist()` internally, but
    /// `persist_now()` is the public flush hook the binary invokes in its
    /// shutdown path. This test asserts the explicit hook is sufficient for
    /// durability — i.e. data created and then `persist_now()`'d is readable
    /// after a fresh open, without relying on Drop to flush.
    #[test]
    fn persist_now_flushes_journal_for_failover_path() {
        let dir = tempdir().unwrap();
        let store_path = dir.path().join("metadata.fjall");
        let labels = HashMap::from([("failover".to_string(), "armed".to_string())]);
        {
            let store = SnapshotStore::open(&store_path).unwrap();
            store
                .create(
                    "armed-key",
                    None,
                    SnapshotKind::Active,
                    "fusedev",
                    None,
                    &labels,
                )
                .unwrap();
            // The binary's shutdown path calls this before exiting on the
            // fdstore failover branch. If this is a no-op or wrong, the
            // successor would start with empty state.
            store.persist_now().unwrap();
        }

        let store = SnapshotStore::open(&store_path).unwrap();
        let info = store.stat("armed-key").unwrap();
        assert_eq!(info.labels.get("failover").unwrap(), "armed");
    }

    #[test]
    fn record_without_a_current_usage_field_decodes() {
        for record in [
            &br#"{"key":"k","parent":null,"kind":"kind_committed","fs_driver":"fusedev","image_ref":null,"created_at":1,"updated_at":2,"labels":{}}"#[..],
            br#"{"key":"k","parent":null,"kind":"kind_committed","fs_driver":"fusedev","image_ref":null,"created_at":1,"updated_at":2,"labels":{},"usage":[10737418240,6]}"#,
        ] {
            assert_eq!(decode_snapshot(record).unwrap().usage, None);
        }
    }

    #[test]
    fn import_snapshot_preserves_legacy_record() {
        let dir = tempdir().unwrap();
        let store_path = dir.path().join("metadata.fjall");
        let store = SnapshotStore::open(&store_path).unwrap();
        let info = SnapshotInfo {
            key: "legacy-committed".to_string(),
            parent: None,
            kind: SnapshotKind::Committed.as_str().to_string(),
            fs_driver: "fusedev".to_string(),
            image_ref: Some("docker.io/example/image:nydus".to_string()),
            created_at: 123,
            updated_at: 456,
            labels: HashMap::from([(
                "containerd.io/snapshot.ref".to_string(),
                "docker.io/example/image:nydus".to_string(),
            )]),
            usage: None,
        };

        store.import_snapshot(info.clone()).unwrap();
        let imported = store.stat("legacy-committed").unwrap();
        assert_eq!(imported.parent, info.parent);
        assert_eq!(imported.kind, info.kind);
        assert_eq!(imported.fs_driver, info.fs_driver);
        assert_eq!(imported.image_ref, info.image_ref);
        assert_eq!(imported.created_at, 123);
        assert_eq!(imported.updated_at, 456);
        assert!(store.import_snapshot(info).is_err());
    }
}
