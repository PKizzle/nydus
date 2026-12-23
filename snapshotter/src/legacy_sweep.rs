// Copyright (C) 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: (Apache-2.0 AND BSD-3-Clause)

//! Removal of the snapshot directories the legacy Go snapshotter left behind.
//!
//! The bbolt → fjall migration ([`crate::migrate`]) copies or hardlinks each
//! legacy `snapshots/<numeric-id>/` directory to its stable-key name and never
//! deletes the source. This module finds the sources nothing uses any more and
//! removes them; `nydus-migrate sweep-legacy-dirs` is its only caller, so it
//! never runs automatically.
//!
//! A directory is a candidate only if its name is a legacy id, no fjall record
//! refers to it, no unimported or uncopied bbolt record still needs it, no
//! short link under `l/` points into it, and no mount sits on or beneath it or
//! uses it as an overlay layer. Any check that cannot be carried out fails the
//! whole run.

use crate::overlay::snapshot_dir_name;
use crate::recon::unescape_mount_field;
use crate::store::SnapshotStore;
use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

/// Name prefix a candidate is renamed to before its contents are removed, so
/// an interrupted removal never leaves a partial directory under a valid name.
pub const TRASH_PREFIX: &str = ".nydus-migrate-trash-";

/// Overlay options whose values are layer paths.
const OVERLAY_PATH_OPTIONS: &[&str] = &[
    "lowerdir=",
    "upperdir=",
    "workdir=",
    "lowerdir+=",
    "datadir+=",
];

#[derive(Debug, Default, Serialize)]
pub struct LegacySweepReport {
    pub dry_run: bool,
    pub snapshots_dir: PathBuf,
    pub candidate_count: usize,
    /// Allocated bytes of files with a single link.
    pub single_link_bytes: u64,
    /// Allocated bytes of files with more than one link, once per inode.
    pub multi_link_bytes: u64,
    /// Single-link bytes plus the multi-link inodes whose every link lies
    /// inside the candidates: what removing all candidates frees.
    pub freed_bytes_estimate: u64,
    pub candidates: Vec<Candidate>,
    /// Directories with a legacy id name that are not candidates, and why.
    pub kept: Vec<Kept>,
    /// Trash directories of an interrupted earlier run; removed with the candidates.
    pub leftover_trash: Vec<String>,
    pub deleted: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct Candidate {
    pub name: String,
    pub single_link_bytes: u64,
    /// Multi-link bytes first seen in this directory.
    pub multi_link_bytes: u64,
}

#[derive(Debug, Serialize)]
pub struct Kept {
    pub name: String,
    pub reason: &'static str,
}

/// A legacy Go-snapshotter directory name: the decimal bbolt sequence id,
/// which starts at 1.
pub fn is_legacy_id(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('0')
        && name.bytes().all(|b| b.is_ascii_digit())
        && name.parse::<u64>().is_ok()
}

/// Work out what a sweep of `<root>/snapshots` would remove. Reads only.
///
/// `legacy_db` is read when the file exists; `mountinfo` is the text of
/// `/proc/self/mountinfo`.
pub fn plan(
    root: &Path,
    store: &SnapshotStore,
    legacy_db: &Path,
    mountinfo: &str,
) -> Result<LegacySweepReport> {
    let snapshots_dir = root.join("snapshots");
    let canonical_dir = fs::canonicalize(&snapshots_dir)
        .with_context(|| format!("resolve {}", snapshots_dir.display()))?;
    let snapshots_dev = fs::metadata(&canonical_dir)
        .with_context(|| format!("stat {}", canonical_dir.display()))?
        .dev();

    let records = store.list().context("list fjall snapshot records")?;
    if records.is_empty() {
        bail!(
            "fjall store has no snapshot records; refusing to sweep (the startup migration \
             still needs the legacy directories, or the store path is wrong)"
        );
    }

    let mut keep: HashMap<String, &'static str> = HashMap::new();
    let mut texts = Vec::new();
    for record in &records {
        keep.insert(snapshot_dir_name(&record.key), "fjall record directory");
        texts.extend(key_texts(&record.key));
        texts.extend(record.parent.iter().flat_map(|parent| key_texts(parent)));
        texts.extend(record.image_ref.as_deref());
        texts.extend(record.labels.values().map(String::as_str));
    }
    let store_keys: HashSet<&str> = records.iter().map(|r| r.key.as_str()).collect();

    match fs::symlink_metadata(legacy_db) {
        Ok(_) => {
            let legacy = crate::migrate::legacy_snapshot_ids(legacy_db)
                .with_context(|| format!("read legacy bbolt db {}", legacy_db.display()))?;
            for (key, id) in legacy {
                if !store_keys.contains(key.as_str()) {
                    keep.insert(id.to_string(), "bbolt record not imported into fjall");
                } else if !snapshots_dir.join(snapshot_dir_name(&key)).is_dir() {
                    keep.insert(id.to_string(), "migrated copy is missing");
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(e).with_context(|| format!("stat legacy bbolt db {}", legacy_db.display()));
        }
    }

    let link_dir = root.join("l");
    match fs::read_dir(&link_dir) {
        Ok(entries) => {
            for entry in entries {
                let link = entry
                    .with_context(|| format!("read {}", link_dir.display()))?
                    .path();
                let target = match fs::read_link(&link) {
                    Ok(target) => target,
                    // Not a symlink: points nowhere.
                    Err(e) if e.raw_os_error() == Some(libc::EINVAL) => continue,
                    Err(e) => {
                        return Err(e).with_context(|| format!("read link {}", link.display()));
                    }
                };
                for name in path_names(&target) {
                    keep.insert(name, "short link target");
                }
                if let Ok(resolved) = fs::canonicalize(&link)
                    && let Some(name) = first_name_under(&resolved, &canonical_dir)
                {
                    keep.insert(name, "short link target");
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("read {}", link_dir.display())),
    }

    for line in mountinfo.lines() {
        let (mount_point, super_fields) = parse_mount(line)?;
        for base in [&snapshots_dir, &canonical_dir] {
            if let Some(name) = first_name_under(Path::new(&mount_point), base) {
                keep.insert(name, "mount on or beneath it");
            }
        }
        let mut super_fields = super_fields.split_whitespace();
        if super_fields.next() != Some("overlay") {
            continue;
        }
        let options = super_fields.nth(1).unwrap_or_default();
        for option in options.split(',') {
            let Some(value) = OVERLAY_PATH_OPTIONS
                .iter()
                .find_map(|prefix| option.strip_prefix(prefix))
            else {
                continue;
            };
            for layer in unescape_mount_field(value).split(':') {
                let layer = Path::new(layer);
                // containerd passes layers relative to their common prefix, so
                // any path component may be a directory name.
                for name in path_names(layer) {
                    keep.insert(name, "overlay layer of a live mount");
                }
                if layer.is_absolute()
                    && let Ok(resolved) = fs::canonicalize(layer)
                    && let Some(name) = first_name_under(&resolved, &canonical_dir)
                {
                    keep.insert(name, "overlay layer of a live mount");
                }
            }
        }
    }

    let mut report = LegacySweepReport {
        dry_run: true,
        snapshots_dir: snapshots_dir.clone(),
        ..Default::default()
    };
    let mut inodes: HashMap<(u64, u64), Inode> = HashMap::new();
    let mut entries = fs::read_dir(&snapshots_dir)
        .with_context(|| format!("read {}", snapshots_dir.display()))?
        .map(|entry| entry.with_context(|| format!("read {}", snapshots_dir.display())))
        .collect::<Result<Vec<_>>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let trash = name.starts_with(TRASH_PREFIX);
        if !trash && !is_legacy_id(&name) {
            continue;
        }
        let meta = entry
            .metadata()
            .with_context(|| format!("stat {}", entry.path().display()))?;
        let reason = if !meta.is_dir() {
            Some("not a directory")
        } else if meta.dev() != snapshots_dev {
            Some("mountpoint")
        } else {
            keep.get(&name).copied().or_else(|| {
                texts
                    .iter()
                    .any(|text| refers_to(text, &name))
                    .then_some("named in a fjall record")
            })
        };
        if trash {
            if let Some(reason) = reason {
                bail!("trash directory {name} is in use ({reason}); refusing to sweep");
            }
            report.leftover_trash.push(name);
        } else if let Some(reason) = reason {
            report.kept.push(Kept { name, reason });
        } else {
            let mut candidate = Candidate {
                name,
                single_link_bytes: 0,
                multi_link_bytes: 0,
            };
            measure(&entry.path(), &mut candidate, &mut inodes)?;
            report.single_link_bytes += candidate.single_link_bytes;
            report.multi_link_bytes += candidate.multi_link_bytes;
            report.candidates.push(candidate);
        }
    }
    report.candidate_count = report.candidates.len();
    report.freed_bytes_estimate = report.single_link_bytes
        + inodes
            .values()
            .filter(|inode| inode.links_seen == inode.nlink)
            .map(|inode| inode.bytes)
            .sum::<u64>();
    Ok(report)
}

/// Fail while anything is mounted beneath `<root>/daemons`, where the snapshotter mounts nydus
/// images. A deleting sweep needs the snapshotter stopped, and stopping it drops the parked
/// fanotify and FUSE descriptors of these mounts: containers then read zeros or errors.
pub fn ensure_no_daemon_mounts(root: &Path, mountinfo: &str) -> Result<()> {
    let canonical_root =
        fs::canonicalize(root).with_context(|| format!("resolve {}", root.display()))?;
    for line in mountinfo.lines() {
        let (mount_point, _) = parse_mount(line)?;
        for base in [root, &canonical_root] {
            if Path::new(&mount_point).starts_with(base.join("daemons")) {
                bail!(
                    "nydus mount {mount_point} is live; refusing to delete. Drain the node of \
                     containers on nydus images before the snapshotter is stopped; if it is \
                     stopped already, start it again first"
                );
            }
        }
    }
    Ok(())
}

/// Remove the leftover trash and the candidates of `report`. Each candidate is
/// renamed to a trash name in the same directory first.
pub fn execute(report: &mut LegacySweepReport) -> Result<()> {
    report.dry_run = false;
    let snapshots_dir = &report.snapshots_dir;
    for name in &report.leftover_trash {
        let path = snapshots_dir.join(name);
        fs::remove_dir_all(&path).with_context(|| format!("remove {}", path.display()))?;
    }
    for candidate in &report.candidates {
        let path = snapshots_dir.join(&candidate.name);
        let trash = snapshots_dir.join(format!("{TRASH_PREFIX}{}", candidate.name));
        fs::rename(&path, &trash)
            .with_context(|| format!("rename {} to {}", path.display(), trash.display()))?;
        // std's remove_dir_all never follows symlinks.
        fs::remove_dir_all(&trash).with_context(|| format!("remove {}", trash.display()))?;
        report.deleted.push(candidate.name.clone());
    }
    Ok(())
}

struct Inode {
    bytes: u64,
    nlink: u64,
    links_seen: u64,
}

/// Add the allocated bytes of every non-directory under `dir` to `candidate`,
/// without following symlinks.
fn measure(
    dir: &Path,
    candidate: &mut Candidate,
    inodes: &mut HashMap<(u64, u64), Inode>,
) -> Result<()> {
    for entry in fs::read_dir(dir).with_context(|| format!("read {}", dir.display()))? {
        let entry = entry.with_context(|| format!("read {}", dir.display()))?;
        // DirEntry::metadata is an lstat.
        let meta = entry
            .metadata()
            .with_context(|| format!("stat {}", entry.path().display()))?;
        if meta.is_dir() {
            measure(&entry.path(), candidate, inodes)?;
            continue;
        }
        let bytes = meta.blocks() * 512;
        if meta.nlink() <= 1 {
            candidate.single_link_bytes += bytes;
            continue;
        }
        let inode = inodes.entry((meta.dev(), meta.ino())).or_insert_with(|| {
            candidate.multi_link_bytes += bytes;
            Inode {
                bytes,
                nlink: meta.nlink(),
                links_seen: 0,
            }
        });
        inode.links_seen += 1;
    }
    Ok(())
}

/// The unescaped mount point and the fields after the separator of a mountinfo line.
fn parse_mount(line: &str) -> Result<(String, &str)> {
    let (fields, super_fields) = line
        .split_once(" - ")
        .with_context(|| format!("malformed mountinfo line {line:?}"))?;
    let mount_point = fields
        .split_whitespace()
        .nth(4)
        .with_context(|| format!("malformed mountinfo line {line:?}"))?;
    Ok((unescape_mount_field(mount_point), super_fields))
}

/// The parts of a snapshot key that may name a directory. containerd passes a proxy snapshotter
/// `<namespace>/<sequence>/<name>`, where the sequence counts in containerd's own metadata and is
/// unrelated to the legacy snapshotter's ids. A key of any other shape is returned whole.
fn key_texts(key: &str) -> Vec<&str> {
    match key.split('/').collect::<Vec<_>>()[..] {
        [namespace, sequence, name]
            if !namespace.is_empty() && is_legacy_id(sequence) && !name.is_empty() =>
        {
            vec![namespace, name]
        }
        _ => vec![key],
    }
}

/// The normal components of `path`.
fn path_names(path: &Path) -> impl Iterator<Item = String> + '_ {
    path.components().filter_map(|component| match component {
        Component::Normal(name) => name.to_str().map(str::to_string),
        _ => None,
    })
}

/// The first component of `path` below `base`, if `path` lies under it.
fn first_name_under(path: &Path, base: &Path) -> Option<String> {
    path_names(path.strip_prefix(base).ok()?).next()
}

/// Whether a record string names `name` itself or as a path component.
fn refers_to(text: &str, name: &str) -> bool {
    text.split('/').any(|part| part == name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrate::tests::{FixtureSnapshot, KIND_COMMITTED, write_legacy_fixture};
    use crate::store::SnapshotInfo;
    use std::os::unix::fs::symlink;
    use tempfile::{TempDir, tempdir};

    const LIVE_KEY: &str = "sha256:live";

    struct Fixture {
        root: TempDir,
        store: SnapshotStore,
    }

    impl Fixture {
        fn new() -> Self {
            let root = tempdir().unwrap();
            let store = SnapshotStore::open(&root.path().join("metadata.fjall")).unwrap();
            let fixture = Fixture { root, store };
            fixture.record(LIVE_KEY, HashMap::new());
            fs::create_dir_all(
                fixture
                    .snapshots()
                    .join(snapshot_dir_name(LIVE_KEY))
                    .join("fs"),
            )
            .unwrap();
            fixture
        }

        fn snapshots(&self) -> PathBuf {
            self.root.path().join("snapshots")
        }

        fn record(&self, key: &str, labels: HashMap<String, String>) {
            self.store
                .import_snapshot(SnapshotInfo {
                    key: key.to_string(),
                    parent: None,
                    kind: "kind_committed".to_string(),
                    fs_driver: "fusedev".to_string(),
                    image_ref: None,
                    created_at: 0,
                    updated_at: 0,
                    labels,
                    usage: None,
                })
                .unwrap();
        }

        fn legacy_dir(&self, id: &str) -> PathBuf {
            let fs_dir = self.snapshots().join(id).join("fs");
            fs::create_dir_all(&fs_dir).unwrap();
            fs::write(fs_dir.join("file"), vec![1u8; 8192]).unwrap();
            fs_dir
        }

        fn plan(&self, mountinfo: &str) -> Result<LegacySweepReport> {
            plan(
                self.root.path(),
                &self.store,
                &self.root.path().join("metadata.db"),
                mountinfo,
            )
        }
    }

    const ROOT_MOUNT: &str = "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n";

    fn names(report: &LegacySweepReport) -> Vec<&str> {
        report.candidates.iter().map(|c| c.name.as_str()).collect()
    }

    fn kept(report: &LegacySweepReport, name: &str) -> Option<&'static str> {
        report
            .kept
            .iter()
            .find(|kept| kept.name == name)
            .map(|kept| kept.reason)
    }

    #[test]
    fn legacy_ids_are_decimal_without_leading_zero() {
        for name in ["1", "97", "18446744073709551615"] {
            assert!(is_legacy_id(name), "{name}");
        }
        for name in [
            "",
            "0",
            "012",
            "12a",
            "abc",
            "18446744073709551616",
            "-1",
            TRASH_PREFIX,
        ] {
            assert!(!is_legacy_id(name), "{name}");
        }
    }

    #[test]
    fn non_legacy_names_are_never_candidates() {
        let fx = Fixture::new();
        for name in ["0123", "12a", "abc", "1.migrate-tmp"] {
            fx.legacy_dir(name);
        }
        fx.legacy_dir("5");
        let report = fx.plan(ROOT_MOUNT).unwrap();
        assert_eq!(names(&report), ["5"]);
        assert!(report.kept.is_empty(), "{:?}", report.kept);
    }

    #[test]
    fn a_directory_a_store_record_names_is_kept() {
        let fx = Fixture::new();
        fx.record("7", HashMap::new());
        fx.record(
            "sha256:other",
            HashMap::from([("path".to_string(), "/x/snapshots/8/fs".to_string())]),
        );
        fx.legacy_dir("7");
        fx.legacy_dir("8");
        fx.legacy_dir("9");
        let report = fx.plan(ROOT_MOUNT).unwrap();
        assert_eq!(names(&report), ["9"]);
        assert_eq!(kept(&report, "7"), Some("named in a fjall record"));
        assert_eq!(kept(&report, "8"), Some("named in a fjall record"));
    }

    #[test]
    fn the_sequence_number_of_a_containerd_key_names_no_directory() {
        let fx = Fixture::new();
        fx.store
            .import_snapshot(SnapshotInfo {
                key: "k8s.io/70/sha256:child".to_string(),
                parent: Some("k8s.io/71/sha256:parent".to_string()),
                kind: "kind_committed".to_string(),
                fs_driver: "fusedev".to_string(),
                image_ref: Some("registry.example/72/app".to_string()),
                created_at: 0,
                updated_at: 0,
                labels: HashMap::from([("ref".to_string(), "k8s.io/73/x".to_string())]),
                usage: None,
            })
            .unwrap();
        for key in [
            "k8s.io/1/74",
            "75/1/x",
            "k8s.io/76",
            "k8s.io/77/a/b",
            "/78/x",
            "k8s.io/79/",
        ] {
            fx.record(key, HashMap::new());
        }
        for id in 70..80 {
            fx.legacy_dir(&id.to_string());
        }
        let report = fx.plan(ROOT_MOUNT).unwrap();
        assert_eq!(names(&report), ["70", "71"]);
        for id in 72..80 {
            assert_eq!(
                kept(&report, &id.to_string()),
                Some("named in a fjall record"),
                "{id}"
            );
        }
    }

    #[test]
    fn a_live_daemon_mount_forbids_deleting() {
        let real = tempdir().unwrap();
        let root = real.path().join("root");
        fs::create_dir(&root).unwrap();
        let alias = real.path().join("alias");
        symlink(&root, &alias).unwrap();
        let mounted_at = |path: &Path| {
            format!(
                "{ROOT_MOUNT}30 1 0:40 / {} ro - erofs erofs ro\n",
                path.display()
            )
        };

        let live = mounted_at(&fs::canonicalize(&root).unwrap().join("daemons/slug/mnt"));
        for base in [&root, &alias] {
            let err = ensure_no_daemon_mounts(base, &live).unwrap_err();
            assert!(err.to_string().contains("daemons/slug/mnt"), "{err}");
        }
        for other in ["snapshots/1/fs", "daemons-old/mnt"] {
            ensure_no_daemon_mounts(&root, &mounted_at(&root.join(other))).unwrap();
        }
        assert!(ensure_no_daemon_mounts(&root, "garbage line\n").is_err());
    }

    #[test]
    fn a_bbolt_record_without_a_migrated_copy_keeps_its_directory() {
        let fx = Fixture::new();
        write_legacy_fixture(
            &fx.root.path().join("metadata.db"),
            &[
                FixtureSnapshot {
                    key: LIVE_KEY,
                    id: 3,
                    kind: KIND_COMMITTED,
                    parent: None,
                },
                FixtureSnapshot {
                    key: "sha256:copy-missing",
                    id: 4,
                    kind: KIND_COMMITTED,
                    parent: None,
                },
                FixtureSnapshot {
                    key: "sha256:not-imported",
                    id: 5,
                    kind: KIND_COMMITTED,
                    parent: None,
                },
            ],
        );
        fx.record("sha256:copy-missing", HashMap::new());
        for id in ["3", "4", "5"] {
            fx.legacy_dir(id);
        }
        let report = fx.plan(ROOT_MOUNT).unwrap();
        assert_eq!(names(&report), ["3"]);
        assert_eq!(kept(&report, "4"), Some("migrated copy is missing"));
        assert_eq!(
            kept(&report, "5"),
            Some("bbolt record not imported into fjall")
        );
    }

    #[test]
    fn mounted_and_overlay_layer_directories_are_kept() {
        let fx = Fixture::new();
        for id in ["10", "11", "12", "13", "14"] {
            fx.legacy_dir(id);
        }
        let snapshots = fx.snapshots();
        let mountinfo = format!(
            "{ROOT_MOUNT}\
             30 1 0:40 / {}/10/fs/mnt rw - erofs /dev/loop0 ro\n\
             31 1 0:41 / /run/c/rootfs rw - overlay overlay rw,lowerdir=11/fs:{}/12/fs,upperdir={}/13/fs,workdir=/w\n",
            snapshots.display(),
            snapshots.display(),
            snapshots.display(),
        );
        let report = fx.plan(&mountinfo).unwrap();
        assert_eq!(names(&report), ["14"]);
        assert_eq!(kept(&report, "10"), Some("mount on or beneath it"));
        for id in ["11", "12", "13"] {
            assert_eq!(
                kept(&report, id),
                Some("overlay layer of a live mount"),
                "{id}"
            );
        }
    }

    #[test]
    fn a_short_link_target_is_kept() {
        let fx = Fixture::new();
        fx.legacy_dir("20");
        fx.legacy_dir("21");
        fs::create_dir_all(fx.root.path().join("l")).unwrap();
        symlink(
            "../snapshots/20/fs",
            fx.root.path().join("l/0123456789abcdef"),
        )
        .unwrap();
        let report = fx.plan(ROOT_MOUNT).unwrap();
        assert_eq!(names(&report), ["21"]);
        assert_eq!(kept(&report, "20"), Some("short link target"));
    }

    #[test]
    fn an_unusable_check_fails_the_whole_run() {
        let fx = Fixture::new();
        fx.legacy_dir("30");
        assert!(fx.plan("garbage line\n").is_err());
        fs::write(fx.root.path().join("metadata.db"), b"not bbolt").unwrap();
        assert!(fx.plan(ROOT_MOUNT).is_err());

        let empty = tempdir().unwrap();
        let store = SnapshotStore::open(&empty.path().join("metadata.fjall")).unwrap();
        fs::create_dir_all(empty.path().join("snapshots/31")).unwrap();
        let err = plan(
            empty.path(),
            &store,
            &empty.path().join("metadata.db"),
            ROOT_MOUNT,
        )
        .unwrap_err();
        assert!(err.to_string().contains("no snapshot records"), "{err}");
    }

    #[test]
    fn a_dry_run_deletes_nothing_and_execute_removes_candidates_and_trash() {
        let fx = Fixture::new();
        fx.legacy_dir("40");
        fs::create_dir_all(fx.snapshots().join(format!("{TRASH_PREFIX}39/fs"))).unwrap();
        let mut report = fx.plan(ROOT_MOUNT).unwrap();
        assert_eq!(names(&report), ["40"]);
        assert_eq!(report.leftover_trash, [format!("{TRASH_PREFIX}39")]);
        assert!(fx.snapshots().join("40/fs/file").exists());

        execute(&mut report).unwrap();
        assert_eq!(report.deleted, ["40"]);
        let mut left: Vec<_> = fs::read_dir(fx.snapshots())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert_eq!(left, [snapshot_dir_name(LIVE_KEY)]);
    }

    #[test]
    fn multi_link_bytes_are_counted_once_per_inode() {
        let fx = Fixture::new();
        let a = fx.legacy_dir("50");
        let b = fx.legacy_dir("51");
        let live = fx.snapshots().join(snapshot_dir_name(LIVE_KEY)).join("fs");
        fs::write(a.join("shared"), vec![2u8; 16384]).unwrap();
        fs::hard_link(a.join("shared"), b.join("shared")).unwrap();
        fs::write(a.join("kept"), vec![3u8; 4096]).unwrap();
        fs::hard_link(a.join("kept"), live.join("kept")).unwrap();
        let size = |p: &Path| fs::metadata(p).unwrap().blocks() * 512;
        let single = size(&a.join("file")) + size(&b.join("file"));
        let shared = size(&a.join("shared"));
        let held = size(&a.join("kept"));

        let report = fx.plan(ROOT_MOUNT).unwrap();
        assert_eq!(report.single_link_bytes, single);
        assert_eq!(report.multi_link_bytes, shared + held);
        assert_eq!(report.freed_bytes_estimate, single + shared);
    }

    #[test]
    fn a_symlink_inside_a_candidate_is_not_followed() {
        let fx = Fixture::new();
        let fs_dir = fx.legacy_dir("60");
        let outside = tempdir().unwrap();
        fs::write(outside.path().join("precious"), vec![4u8; 65536]).unwrap();
        symlink(outside.path(), fs_dir.join("escape")).unwrap();
        symlink(outside.path().join("precious"), fs_dir.join("file-link")).unwrap();
        let own = fs::metadata(fs_dir.join("file")).unwrap().blocks() * 512;
        let links = fs::symlink_metadata(fs_dir.join("escape"))
            .unwrap()
            .blocks()
            * 512
            + fs::symlink_metadata(fs_dir.join("file-link"))
                .unwrap()
                .blocks()
                * 512;

        let mut report = fx.plan(ROOT_MOUNT).unwrap();
        assert_eq!(report.single_link_bytes, own + links);
        execute(&mut report).unwrap();
        assert!(!fx.snapshots().join("60").exists());
        assert!(outside.path().join("precious").exists());
    }
}
