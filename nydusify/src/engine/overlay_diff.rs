// Copyright (C) 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: (Apache-2.0 AND BSD-3-Clause)

//! Translate an overlayfs *upper* directory into an OCI layer tar.
//!
//! `nydusify commit` snapshots a running container by taking the read-write
//! layer containerd handed the runtime — the overlay `upperdir` — and publishing
//! it as one more layer on top of the container's nydus image. The upperdir
//! speaks overlayfs' deletion vocabulary; an OCI layer speaks its own. Every
//! entry is translated on the way out:
//!
//! | upperdir                                  | OCI layer                     |
//! |-------------------------------------------|-------------------------------|
//! | character device, rdev 0/0                | `.wh.<name>`, an empty file   |
//! | regular file with an `overlay.whiteout` xattr | `.wh.<name>`, an empty file |
//! | directory with `overlay.opaque` = `y`     | the dir + `.wh..wh..opq` in it |
//! | a file the container named `.wh.<x>`      | skipped with a warning        |
//! | anything else                             | copied through                |
//!
//! A name starting with `.wh.` is a deletion in an OCI layer, so a file the
//! container itself called that cannot be published: copied through, it would
//! delete `<x>` from the image instead of adding a file.
//!
//! The upperdir belongs to a running container, which can rename anything in
//! it at any moment, so the walk never resolves a path through it. Each entry
//! is opened `O_PATH` relative to its parent directory's descriptor with
//! `O_NOFOLLOW` and `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`, classified by
//! `fstat` on that descriptor, and listed, read and asked for xattrs through
//! `/proc/self/fd/<n>`, which names the inode already opened (see
//! `engine::volume_tar`). A directory swapped for a symlink after it was
//! opened is still walked as the directory it was.
//!
//! `overlay.*` xattrs are the kernel's own bookkeeping and never belong in a
//! published layer, so they are stripped; every other xattr is carried across as
//! a `SCHILY.xattr.*` PAX record, which `nydus-image` reads back (see
//! `builder/src/tarball.rs`).
//!
//! ## Deliberately unsupported
//!
//! Two overlayfs features rewrite where a file's *data* lives, and neither can
//! be honoured from the upperdir alone:
//!
//! - `overlay.redirect` — the directory's lower counterpart lives under a
//!   different name (set when a directory is renamed, `redirect_dir=on`).
//!   Emitting the upper contents alone would leave the pre-rename directory
//!   visible in the committed image.
//! - `overlay.metacopy` — the upper entry carries metadata only, and its
//!   contents still live in a lower layer (`metacopy=on`). Copying the upper
//!   file would publish a zero-length file.
//!
//! containerd's overlay snapshotter enables neither, so in practice they do not
//! appear. If one does, [`write_upper_layer_tar`] fails loudly rather than
//! silently committing a wrong layer.

// The walk needs openat2(2); elsewhere only the shared helpers below are used.
#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

use std::collections::BTreeMap;
use std::fs::{self, File, Metadata};
use std::io::{self, BufWriter, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use tar::{Builder, EntryType, Header, HeaderMode};
use tracing::{debug, warn};

#[cfg(target_os = "linux")]
use super::volume_tar::{fd_path, open_beneath, read_link};

use super::idmap::IdMaps;

/// How each upperdir entry is resolved below its parent: one plain name, never
/// through a symlink or a `/proc` magic link, never above the parent.
#[cfg(target_os = "linux")]
const UPPER_RESOLVE: u64 =
    libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS;

/// OCI whiteout prefix: `.wh.<name>` deletes `<name>` from the lower layers.
pub const OCI_WHITEOUT_PREFIX: &str = ".wh.";
/// OCI opaque marker: hides every lower entry of the directory holding it.
pub const OCI_WHITEOUT_OPAQUE: &str = ".wh..wh..opq";

/// The two namespaces overlayfs keeps its bookkeeping xattrs in. `trusted.` is
/// used by privileged mounts, `user.` by unprivileged ones (`userxattr`).
const OVERLAY_XATTR_NAMESPACES: [&str; 2] = ["trusted.overlay.", "user.overlay."];

/// PAX record prefix for a per-entry extended attribute — the convention
/// `nydus-image`'s tar reader keys on.
const PAX_XATTR_PREFIX: &str = "SCHILY.xattr.";

/// The only xattr namespaces RAFS can store — kept in step with
/// `RAFS_XATTR_PREFIXES` in `rafs/src/metadata/layout/mod.rs`. `nydus-image`
/// rejects anything else outright (`RafsXAttrs::add` returns `EINVAL`, and the
/// build fails with a bare "invalid xattr key"), so an attribute outside them is
/// dropped here with a warning rather than taking the whole commit down.
const RAFS_XATTR_PREFIXES: [&str; 5] = [
    "user.",
    "security.",
    "trusted.",
    "system.posix_acl_access",
    "system.posix_acl_default",
];

/// What [`write_upper_layer_tar`] found while walking the upperdir. Logged by
/// the caller so an empty or surprising commit is visible in the output.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DiffStats {
    /// Regular files, symlinks, fifos and device nodes copied through.
    pub files: u64,
    /// Directories copied through.
    pub directories: u64,
    /// `.wh.<name>` markers emitted for overlayfs deletions.
    pub whiteouts: u64,
    /// `.wh..wh..opq` markers emitted for opaque directories.
    pub opaque_dirs: u64,
    /// Unix sockets skipped — they have no tar representation.
    pub skipped_sockets: u64,
    /// Files skipped because their name starts with `.wh.`.
    pub skipped_whiteout_names: u64,
}

impl DiffStats {
    /// Whether the walk produced no layer content at all. A commit of an empty
    /// diff still succeeds (it republishes the base image plus an empty layer),
    /// but it is worth saying out loud.
    pub fn is_empty(&self) -> bool {
        self.files == 0 && self.directories == 0 && self.whiteouts == 0 && self.opaque_dirs == 0
    }
}

/// Write the OCI layer tar for `upper_dir` to `out`, returning what was found.
///
/// The tar is uncompressed and parent-first (a directory is always written
/// before its contents), which is what `nydus-image create --type tar-rafs`
/// expects. Owners are mapped through `ids` (see `engine::idmap`).
pub fn write_upper_layer_tar(upper_dir: &Path, out: &Path, ids: &IdMaps) -> Result<DiffStats> {
    let file =
        File::create(out).with_context(|| format!("create upper-layer tar {}", out.display()))?;
    let mut writer = BufWriter::new(file);
    let stats = write_upper_layer_tar_to(upper_dir, &mut writer, ids)?;
    writer
        .flush()
        .with_context(|| format!("finish upper-layer tar {}", out.display()))?;
    Ok(stats)
}

/// [`write_upper_layer_tar`] into any writer.
#[cfg(target_os = "linux")]
pub fn write_upper_layer_tar_to<W: io::Write>(
    upper_dir: &Path,
    out: W,
    ids: &IdMaps,
) -> Result<DiffStats> {
    use std::os::unix::fs::OpenOptionsExt;

    let root = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_DIRECTORY)
        .open(upper_dir)
        .with_context(|| format!("open upper directory {}", upper_dir.display()))?;
    let mut builder = Builder::new(out);
    let mut stats = DiffStats::default();
    append_dir_contents(&mut builder, &root, Path::new(""), ids, &mut stats)?;

    builder.finish().context("finish the upper-layer tar")?;
    Ok(stats)
}

#[cfg(not(target_os = "linux"))]
pub fn write_upper_layer_tar_to<W: io::Write>(
    upper_dir: &Path,
    _out: W,
    _ids: &IdMaps,
) -> Result<DiffStats> {
    bail!(
        "committing {} needs Linux: the upper directory is walked with openat2(2)",
        upper_dir.display()
    )
}

/// Walk one directory of the upperdir, emitting its entries in sorted order.
///
/// Sorting is not cosmetic: it makes the layer — and therefore the layer digest
/// and the committed image digest — reproducible for an unchanged upperdir,
/// which `readdir` order alone does not give.
#[cfg(target_os = "linux")]
fn append_dir_contents<W: io::Write>(
    builder: &mut Builder<W>,
    dir: &File,
    rel: &Path,
    ids: &IdMaps,
    stats: &mut DiffStats,
) -> Result<()> {
    let mut names: Vec<PathBuf> = fs::read_dir(fd_path(dir))
        .with_context(|| format!("read upper directory /{}", rel.display()))?
        .map(|entry| {
            entry
                .map(|e| PathBuf::from(e.file_name()))
                .with_context(|| format!("read entry of /{}", rel.display()))
        })
        .collect::<Result<_>>()?;
    names.sort();

    for name in names {
        let child_rel = rel.join(&name);
        let entry = open_beneath(dir.as_raw_fd(), name.as_os_str(), UPPER_RESOLVE)
            .with_context(|| format!("open {}", child_rel.display()))?;
        let md = entry
            .metadata()
            .with_context(|| format!("stat {}", child_rel.display()))?;
        // Every xattr is read through the descriptor, from the inode just
        // classified, a symlink's included.
        let xattr_path = fd_path(&entry);

        reject_unsupported_markers(&xattr_path, &child_rel)?;

        if is_oci_whiteout_name(&name) {
            warn!(
                path = %child_rel.display(),
                "skipping a file named like an OCI whiteout: publishing it would delete a lower entry"
            );
            stats.skipped_whiteout_names += 1;
            continue;
        }
        if is_whiteout(&md) || (md.is_file() && has_whiteout_xattr(&xattr_path)?) {
            append_whiteout(builder, &child_rel)?;
            stats.whiteouts += 1;
            continue;
        }
        if md.file_type().is_socket() {
            // A socket has no tar entry type. Nothing downstream can recreate
            // it, and failing the whole commit over one would be worse than
            // dropping it — the container recreates its sockets on start.
            warn!(path = %child_rel.display(), "skipping unix socket: not representable in a tar layer");
            stats.skipped_sockets += 1;
            continue;
        }

        append_entry(builder, &entry, &md, &child_rel, ids)?;

        if md.is_dir() {
            stats.directories += 1;
            if is_opaque_dir(&xattr_path)? {
                append_opaque_marker(builder, &child_rel)?;
                stats.opaque_dirs += 1;
            }
            append_dir_contents(builder, &entry, &child_rel, ids, stats)?;
        } else {
            stats.files += 1;
        }
    }
    Ok(())
}

/// Copy one upperdir entry (an `O_PATH` descriptor) into the layer, xattrs
/// included, keeping uid, gid, mode and mtime. A symlink is recorded, never
/// followed, and only a regular file is ever opened for reading.
#[cfg(target_os = "linux")]
fn append_entry<W: io::Write>(
    builder: &mut Builder<W>,
    entry: &File,
    md: &Metadata,
    rel: &Path,
    ids: &IdMaps,
) -> Result<()> {
    let mut xattrs = collect_xattrs(&fd_path(entry))?;
    ids.map_xattrs(&mut xattrs, rel)?;
    append_pax_xattrs(builder, &xattrs, rel)?;
    let mut header = Header::new_gnu();
    header.set_metadata_in_mode(md, HeaderMode::Complete);
    ids.map_owner(&mut header, rel)?;
    let ft = md.file_type();
    let appended = if ft.is_symlink() {
        let target = read_link(entry).with_context(|| format!("read symlink {}", rel.display()))?;
        append_symlink(builder, &mut header, rel, &target)
    } else if ft.is_file() {
        let file = File::open(fd_path(entry)).with_context(|| format!("open {}", rel.display()))?;
        // The container may grow or shrink the file while it is read: write
        // exactly the size the header promises, zero-padded.
        let size = md.len();
        builder.append_data(
            &mut header,
            rel,
            file.take(size).chain(io::repeat(0)).take(size),
        )
    } else {
        // Directories, fifos and character and block devices.
        if ft.is_char_device() || ft.is_block_device() {
            header.set_device_major(libc::major(md.rdev()))?;
            header.set_device_minor(libc::minor(md.rdev()))?;
        }
        header.set_size(0);
        builder.append_data(&mut header, rel, io::empty())
    };
    appended.with_context(|| format!("append {} to the upper layer", rel.display()))
}

/// Append a symlink whose target is stored byte for byte. `tar` rebuilds a
/// target that fits the header from its path components, which turns `a//b`
/// into `a/b` and drops `.` components, so the target is set literally and a
/// longer one goes out as a GNU long-link record, as `tar` itself writes it.
pub(crate) fn append_symlink<W: io::Write>(
    builder: &mut Builder<W>,
    header: &mut Header,
    name: &Path,
    target: &Path,
) -> io::Result<()> {
    let target = target.as_os_str().as_bytes();
    let slot = header.as_old().linkname.len();
    if target.len() > slot {
        let mut long = Header::new_gnu();
        let long_name = b"././@LongLink";
        long.as_gnu_mut().expect("a GNU header").name[..long_name.len()].copy_from_slice(long_name);
        long.set_mode(0o644);
        long.set_uid(0);
        long.set_gid(0);
        long.set_mtime(0);
        // NUL-terminated, as GNU tar writes it.
        long.set_size(target.len() as u64 + 1);
        long.set_entry_type(EntryType::GNULongLink);
        long.set_cksum();
        builder.append(&long, target.chain(&[0u8][..]))?;
        header.set_link_name_literal(&target[..slot])?;
    } else {
        header.set_link_name_literal(target)?;
    }
    header.set_size(0);
    builder.append_data(header, name, io::empty())
}

/// Emit the entry's non-overlayfs xattrs as a PAX header. PAX extended headers
/// apply to the record that follows, so this must be written immediately before
/// the entry itself.
fn append_pax_xattrs<W: io::Write>(
    builder: &mut Builder<W>,
    xattrs: &BTreeMap<String, Vec<u8>>,
    rel: &Path,
) -> Result<()> {
    if xattrs.is_empty() {
        return Ok(());
    }
    debug!(path = %rel.display(), count = xattrs.len(), "carrying xattrs into the layer");
    builder
        .append_pax_extensions(xattrs.iter().map(|(k, v)| (k.as_str(), v.as_slice())))
        .with_context(|| format!("append xattrs of {}", rel.display()))
}

/// Read every xattr of the entry behind the descriptor path `path`
/// (`/proc/self/fd/<n>`) that belongs in the published layer, keyed by its PAX
/// record name. Following that magic link reaches the inode the descriptor was
/// opened on, a symlink itself for an `O_PATH | O_NOFOLLOW` one.
pub(crate) fn collect_xattrs(path: &Path) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut out = BTreeMap::new();
    let names = match xattr::list_deref(path) {
        Ok(names) => names,
        Err(e) if is_absent_or_unsupported(&e) => return Ok(out),
        Err(e) => return Err(e).with_context(|| format!("list xattrs of {}", path.display())),
    };
    for name in names {
        let Some(key) = name.to_str() else {
            warn!(path = %path.display(), "skipping xattr with a non-UTF-8 name");
            continue;
        };
        if is_overlay_xattr(key) {
            continue;
        }
        if !is_storable_xattr(key) {
            warn!(
                path = %path.display(),
                xattr = key,
                "dropping xattr: RAFS stores only the user./security./trusted./posix_acl namespaces"
            );
            continue;
        }
        match xattr::get_deref(path, &name) {
            Ok(Some(value)) => {
                out.insert(format!("{PAX_XATTR_PREFIX}{key}"), value);
            }
            // Raced with the container removing the attribute between list and
            // get; nothing to carry across.
            Ok(None) => {}
            Err(e) if is_absent_or_unsupported(&e) => {}
            Err(e) => {
                return Err(e).with_context(|| format!("read xattr {key} of {}", path.display()));
            }
        }
    }
    Ok(out)
}

/// `.wh.<name>` — an empty regular file standing in for a deleted lower entry.
fn append_whiteout<W: io::Write>(builder: &mut Builder<W>, rel: &Path) -> Result<()> {
    let name = rel
        .file_name()
        .with_context(|| format!("whiteout {} has no file name", rel.display()))?;
    let mut marker = rel.to_path_buf();
    marker.set_file_name(format!(
        "{OCI_WHITEOUT_PREFIX}{}",
        Path::new(name).display()
    ));
    debug!(path = %rel.display(), "overlayfs deletion -> OCI whiteout");
    append_empty_file(builder, &marker)
}

/// `.wh..wh..opq` inside a directory whose lower contents are all hidden.
fn append_opaque_marker<W: io::Write>(builder: &mut Builder<W>, rel: &Path) -> Result<()> {
    debug!(path = %rel.display(), "opaque directory -> OCI opaque marker");
    append_empty_file(builder, &rel.join(OCI_WHITEOUT_OPAQUE))
}

fn append_empty_file<W: io::Write>(builder: &mut Builder<W>, rel: &Path) -> Result<()> {
    let mut header = Header::new_gnu();
    header.set_entry_type(EntryType::Regular);
    header.set_mode(0o644);
    header.set_size(0);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(0);
    builder
        .append_data(&mut header, rel, io::empty())
        .with_context(|| format!("append marker {}", rel.display()))
}

/// An overlayfs deletion marker: a character device with device number 0/0.
fn is_whiteout(md: &Metadata) -> bool {
    md.file_type().is_char_device() && md.rdev() == 0
}

/// Whether `name` would read as a whiteout or opaque marker in an OCI layer.
pub fn is_oci_whiteout_name(name: &std::path::Path) -> bool {
    name.as_os_str()
        .as_encoded_bytes()
        .starts_with(OCI_WHITEOUT_PREFIX.as_bytes())
}

/// An overlayfs xattr whiteout (kernel 6.7+): an empty regular file carrying
/// `overlay.whiteout`, which overlayfs reads as a deletion just like a 0/0
/// character device.
fn has_whiteout_xattr(path: &Path) -> Result<bool> {
    for namespace in OVERLAY_XATTR_NAMESPACES {
        if read_overlay_xattr(path, namespace, "whiteout")?.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether the directory hides everything below it (`overlay.opaque` = `"y"`).
fn is_opaque_dir(path: &Path) -> Result<bool> {
    for namespace in OVERLAY_XATTR_NAMESPACES {
        if read_overlay_xattr(path, namespace, "opaque")?.as_deref() == Some(b"y") {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Fail on the two overlayfs markers whose meaning cannot be reconstructed from
/// the upperdir alone (see the module docs).
fn reject_unsupported_markers(abs: &Path, rel: &Path) -> Result<()> {
    for namespace in OVERLAY_XATTR_NAMESPACES {
        for (marker, what) in [
            (
                "redirect",
                "was renamed from another path (overlayfs redirect_dir=on)",
            ),
            (
                "metacopy",
                "keeps its contents in a lower layer (overlayfs metacopy=on)",
            ),
        ] {
            if read_overlay_xattr(abs, namespace, marker)?.is_some() {
                bail!(
                    "cannot commit {}: it {what}, which nydusify cannot reconstruct \
                     from the upper directory alone. Remount the container's \
                     snapshotter without that overlayfs option, or commit from a \
                     container that has not triggered it.",
                    rel.display(),
                );
            }
        }
    }
    Ok(())
}

fn read_overlay_xattr(path: &Path, namespace: &str, marker: &str) -> Result<Option<Vec<u8>>> {
    let key = format!("{namespace}{marker}");
    match xattr::get_deref(path, &key) {
        Ok(value) => Ok(value),
        Err(e) if is_absent_or_unsupported(&e) => Ok(None),
        // Anything else — EPERM on the `trusted.` namespace, say — would make
        // us miss a marker and publish a wrong layer, so it is fatal.
        Err(e) => Err(e).with_context(|| format!("read xattr {key} of {}", path.display())),
    }
}

fn is_overlay_xattr(key: &str) -> bool {
    OVERLAY_XATTR_NAMESPACES
        .iter()
        .any(|ns| key.starts_with(ns))
}

/// Whether RAFS can store an attribute under this key at all.
fn is_storable_xattr(key: &str) -> bool {
    RAFS_XATTR_PREFIXES.iter().any(|p| key.starts_with(p))
}

/// Whether an xattr error means "there is nothing there" rather than "the read
/// failed": the attribute is absent (`ENODATA`/`ENOATTR`) or the filesystem has
/// no xattr support at all (`ENOTSUP`).
fn is_absent_or_unsupported(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::ENODATA) | Some(libc::ENOTSUP) | Some(libc::ENOSYS)
    ) || e.kind() == io::ErrorKind::NotFound
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::Read;

    use super::*;

    /// Every entry in the produced tar, as `(path, entry_type, size)`.
    fn read_tar(path: &Path) -> Vec<(String, EntryType, u64)> {
        let mut archive = tar::Archive::new(File::open(path).unwrap());
        archive
            .entries()
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                (
                    e.path().unwrap().to_string_lossy().into_owned(),
                    e.header().entry_type(),
                    e.header().size().unwrap(),
                )
            })
            .collect()
    }

    fn paths(entries: &[(String, EntryType, u64)]) -> Vec<&str> {
        entries.iter().map(|(p, _, _)| p.as_str()).collect()
    }

    /// Maps whose single range starts at the test process's own IDs, so
    /// every file it creates is owned by the range's first host ID.
    #[cfg(target_os = "linux")]
    pub(crate) fn shifted_to(inside: u32) -> IdMaps {
        use super::super::idmap::IdRange;
        let at = |outside| {
            vec![IdRange {
                inside,
                outside,
                count: 1,
            }]
        };
        // SAFETY: getuid/getgid take no arguments and cannot fail.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        IdMaps {
            uid: at(uid),
            gid: at(gid),
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support xattrs")]
    fn owners_are_mapped_into_the_container_namespace() {
        let upper = tempfile::tempdir().unwrap();
        fs::create_dir_all(upper.path().join("etc")).unwrap();
        fs::write(upper.path().join("etc/conf"), b"x").unwrap();
        let out = upper.path().parent().unwrap().join("upper-shifted.tar");

        write_upper_layer_tar(upper.path(), &out, &shifted_to(1234)).unwrap();

        let mut archive = tar::Archive::new(File::open(&out).unwrap());
        let owners: Vec<_> = archive
            .entries()
            .unwrap()
            .map(|e| {
                let h = e.unwrap().header().clone();
                (h.uid().unwrap(), h.gid().unwrap())
            })
            .collect();
        assert_eq!(owners, [(1234, 1234), (1234, 1234)]);

        // A map that leaves out the files' owner fails the commit.
        let mut outside = shifted_to(0);
        outside.uid[0].outside = outside.uid[0].outside.wrapping_add(1);
        let err = write_upper_layer_tar(upper.path(), &out, &outside).unwrap_err();
        assert!(
            format!("{err:#}").contains("outside the container's user namespace"),
            "{err:#}"
        );
        fs::remove_file(&out).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support xattrs")]
    fn copies_files_and_directories_parent_first_in_sorted_order() {
        let upper = tempfile::tempdir().unwrap();
        fs::create_dir_all(upper.path().join("root/sub")).unwrap();
        fs::write(upper.path().join("root/sub/b.txt"), b"second").unwrap();
        fs::write(upper.path().join("root/a.txt"), b"first").unwrap();
        let out = upper.path().parent().unwrap().join("upper-sorted.tar");

        let stats = write_upper_layer_tar(upper.path(), &out, &IdMaps::identity()).unwrap();

        assert_eq!(stats.directories, 2);
        assert_eq!(stats.files, 2);
        assert!(!stats.is_empty());
        let entries = read_tar(&out);
        assert_eq!(
            paths(&entries),
            vec!["root", "root/a.txt", "root/sub", "root/sub/b.txt"],
        );
        // Directories are marked by the header type flag, not a trailing
        // slash -- which is what `nydus-image` keys on (builder/src/tarball.rs).
        assert_eq!(entries[0].1, EntryType::Directory);
        assert_eq!(entries[1].1, EntryType::Regular);
        assert_eq!(entries[1].2, 5);
        fs::remove_file(&out).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support O_PATH")]
    fn an_untouched_upperdir_produces_an_empty_layer() {
        let upper = tempfile::tempdir().unwrap();
        let out = upper.path().parent().unwrap().join("upper-empty.tar");

        let stats = write_upper_layer_tar(upper.path(), &out, &IdMaps::identity()).unwrap();

        assert!(stats.is_empty());
        assert!(read_tar(&out).is_empty());
        fs::remove_file(&out).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support xattrs")]
    fn symlinks_are_recorded_not_followed() {
        let upper = tempfile::tempdir().unwrap();
        fs::write(upper.path().join("target.txt"), b"payload").unwrap();
        std::os::unix::fs::symlink("target.txt", upper.path().join("link")).unwrap();
        // A dangling symlink must not abort the walk either.
        std::os::unix::fs::symlink("/nowhere", upper.path().join("dangling")).unwrap();
        let out = upper.path().parent().unwrap().join("upper-symlink.tar");

        write_upper_layer_tar(upper.path(), &out, &IdMaps::identity()).unwrap();

        let entries = read_tar(&out);
        assert_eq!(paths(&entries), vec!["dangling", "link", "target.txt"]);
        assert_eq!(entries[0].1, EntryType::Symlink);
        assert_eq!(entries[1].1, EntryType::Symlink);
        // A followed symlink would have copied the 7-byte payload.
        assert_eq!(entries[1].2, 0);
        fs::remove_file(&out).unwrap();
    }

    /// A tar sink that, the moment the header of directory `a` is written,
    /// swaps `a` for a symlink to a directory outside the upperdir, the way a
    /// container's `renameat2(RENAME_EXCHANGE)` loop would between the walk's
    /// look at `a` and its listing of `a`.
    struct SwapOnHeader {
        upper: PathBuf,
        outside: PathBuf,
        swapped: bool,
        buf: Vec<u8>,
    }

    impl io::Write for SwapOnHeader {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            let is_dir_a = data.len() == 512 && data.starts_with(b"a\0") && data[156] == b'5';
            if is_dir_a && !self.swapped {
                fs::rename(self.upper.join("a"), self.upper.join("a.real"))?;
                std::os::unix::fs::symlink(&self.outside, self.upper.join("a"))?;
                self.swapped = true;
            }
            self.buf.extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support O_PATH")]
    fn a_directory_swapped_for_a_symlink_mid_walk_is_not_followed() {
        let upper = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("secret"), b"host secret").unwrap();
        fs::create_dir(upper.path().join("a")).unwrap();
        fs::write(upper.path().join("a/inside"), b"container data").unwrap();
        let mut sink = SwapOnHeader {
            upper: upper.path().to_path_buf(),
            outside: outside.path().to_path_buf(),
            swapped: false,
            buf: Vec::new(),
        };

        // The walk may fail or archive what `a` was; it must never archive
        // what the symlink points at.
        let _ = write_upper_layer_tar_to(upper.path(), &mut sink, &IdMaps::identity());

        assert!(sink.swapped, "the walk never wrote a header for `a`");
        let mut archive = tar::Archive::new(sink.buf.as_slice());
        let mut names = Vec::new();
        for entry in archive.entries().unwrap() {
            let Ok(mut entry) = entry else { break };
            let name = entry.path().unwrap().to_string_lossy().into_owned();
            let mut data = Vec::new();
            entry.read_to_end(&mut data).unwrap();
            assert_ne!(
                data, b"host secret",
                "{name} carries a file from outside the upperdir"
            );
            names.push(name);
        }
        assert!(
            !names.contains(&"a/secret".to_string()),
            "walked outside: {names:?}"
        );
    }

    /// Symlink targets that `Path::components` would rewrite, the last one
    /// fitting the 100-byte header only once rewritten.
    pub(crate) fn literal_link_targets() -> Vec<Vec<u8>> {
        let mut long = b"a//".to_vec();
        long.extend([b'x'; 98]);
        vec![
            b"../a/./b/".to_vec(),
            b"a//b".to_vec(),
            b"dir/.".to_vec(),
            b"a/\xff/b".to_vec(),
            long,
        ]
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support xattrs")]
    fn symlink_targets_are_archived_byte_for_byte() {
        let upper = tempfile::tempdir().unwrap();
        let targets = literal_link_targets();
        for (i, target) in targets.iter().enumerate() {
            std::os::unix::fs::symlink(
                std::ffi::OsStr::from_bytes(target),
                upper.path().join(format!("l{i}")),
            )
            .unwrap();
        }
        let out = upper
            .path()
            .parent()
            .unwrap()
            .join("upper-literal-links.tar");

        write_upper_layer_tar(upper.path(), &out, &IdMaps::identity()).unwrap();

        let mut archive = tar::Archive::new(File::open(&out).unwrap());
        let links: Vec<Vec<u8>> = archive
            .entries()
            .unwrap()
            .map(|e| e.unwrap().link_name_bytes().unwrap().into_owned())
            .collect();
        fs::remove_file(&out).unwrap();
        assert_eq!(links, targets);
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support xattrs")]
    fn opaque_directories_get_an_opq_marker_before_their_contents() {
        let upper = tempfile::tempdir().unwrap();
        let opaque = upper.path().join("etc");
        fs::create_dir(&opaque).unwrap();
        fs::write(opaque.join("hosts"), b"127.0.0.1").unwrap();
        // `trusted.` needs privilege; `user.` is the unprivileged namespace and
        // exercises the same code path.
        if xattr::set(&opaque, "user.overlay.opaque", b"y").is_err() {
            eprintln!("skipping: filesystem does not support user xattrs");
            return;
        }
        let out = upper.path().parent().unwrap().join("upper-opaque.tar");

        let stats = write_upper_layer_tar(upper.path(), &out, &IdMaps::identity()).unwrap();

        assert_eq!(stats.opaque_dirs, 1);
        let entries = read_tar(&out);
        assert_eq!(
            paths(&entries),
            vec!["etc", "etc/.wh..wh..opq", "etc/hosts"],
        );
        assert_eq!(entries[1].1, EntryType::Regular);
        assert_eq!(entries[1].2, 0);
        fs::remove_file(&out).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support xattrs")]
    fn xattr_whiteouts_become_oci_whiteouts() {
        let upper = tempfile::tempdir().unwrap();
        let gone = upper.path().join("gone");
        fs::write(&gone, b"").unwrap();
        if xattr::set(&gone, "user.overlay.whiteout", b"").is_err() {
            eprintln!("skipping: filesystem does not support user xattrs");
            return;
        }
        let out = upper
            .path()
            .parent()
            .unwrap()
            .join("upper-xattr-whiteout.tar");

        let stats = write_upper_layer_tar(upper.path(), &out, &IdMaps::identity()).unwrap();

        assert_eq!(stats.whiteouts, 1);
        assert_eq!(paths(&read_tar(&out)), vec![".wh.gone"]);
        fs::remove_file(&out).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support xattrs")]
    fn files_named_like_whiteouts_are_not_published() {
        // Published as is, `.wh.passwd` would delete /etc/passwd from the image.
        let upper = tempfile::tempdir().unwrap();
        fs::create_dir(upper.path().join("etc")).unwrap();
        fs::write(upper.path().join("etc/.wh.passwd"), b"").unwrap();
        fs::write(upper.path().join("etc/.wh..wh..opq"), b"").unwrap();
        fs::write(upper.path().join("etc/hosts"), b"127.0.0.1").unwrap();
        let out = upper.path().parent().unwrap().join("upper-wh-names.tar");

        let stats = write_upper_layer_tar(upper.path(), &out, &IdMaps::identity()).unwrap();

        assert_eq!(stats.skipped_whiteout_names, 2);
        assert_eq!(paths(&read_tar(&out)), vec!["etc", "etc/hosts"]);
        fs::remove_file(&out).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support xattrs")]
    fn overlay_bookkeeping_xattrs_are_stripped_and_the_rest_carried_over() {
        let upper = tempfile::tempdir().unwrap();
        let file = upper.path().join("payload");
        fs::write(&file, b"data").unwrap();
        if xattr::set(&file, "user.mykey", b"myvalue").is_err() {
            eprintln!("skipping: filesystem does not support user xattrs");
            return;
        }
        // `user.overlay.impure` is overlayfs bookkeeping and must not travel.
        xattr::set(&file, "user.overlay.impure", b"y").unwrap();
        let out = upper.path().parent().unwrap().join("upper-xattr.tar");

        write_upper_layer_tar(upper.path(), &out, &IdMaps::identity()).unwrap();

        let mut archive = tar::Archive::new(File::open(&out).unwrap());
        let mut records = Vec::new();
        for entry in archive.entries().unwrap() {
            let mut entry = entry.unwrap();
            if let Some(exts) = entry.pax_extensions().unwrap() {
                for ext in exts {
                    let ext = ext.unwrap();
                    records.push((
                        ext.key().unwrap().to_string(),
                        String::from_utf8_lossy(ext.value_bytes()).into_owned(),
                    ));
                }
            }
        }
        assert!(
            records.contains(&("SCHILY.xattr.user.mykey".to_string(), "myvalue".to_string())),
            "user xattr did not travel: {records:?}",
        );
        assert!(
            !records.iter().any(|(k, _)| k.contains("overlay")),
            "overlayfs bookkeeping leaked into the layer: {records:?}",
        );
        fs::remove_file(&out).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support xattrs")]
    fn a_redirect_marker_fails_the_commit_instead_of_producing_a_wrong_layer() {
        let upper = tempfile::tempdir().unwrap();
        let renamed = upper.path().join("newname");
        fs::create_dir(&renamed).unwrap();
        if xattr::set(&renamed, "user.overlay.redirect", b"/oldname").is_err() {
            eprintln!("skipping: filesystem does not support user xattrs");
            return;
        }
        let out = upper.path().parent().unwrap().join("upper-redirect.tar");

        let err = write_upper_layer_tar(upper.path(), &out, &IdMaps::identity()).unwrap_err();

        assert!(
            err.to_string().contains("newname") && err.to_string().contains("redirect_dir"),
            "unexpected error: {err}",
        );
        let _ = fs::remove_file(&out);
    }

    #[test]
    fn whiteout_names_are_derived_from_the_deleted_entry() {
        // The char-device 0/0 form needs root, so exercise the name derivation
        // directly — it is the part that is easy to get wrong.
        let mut buf = Vec::new();
        {
            let mut builder = Builder::new(&mut buf);
            append_whiteout(&mut builder, Path::new("root/gone.txt")).unwrap();
            append_whiteout(&mut builder, Path::new("top")).unwrap();
            builder.finish().unwrap();
        }
        let mut archive = tar::Archive::new(&buf[..]);
        let found: Vec<String> = archive
            .entries()
            .unwrap()
            .map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(found, vec!["root/.wh.gone.txt", ".wh.top"]);
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri reports st_rdev as 0")]
    fn whiteout_detection_keys_on_a_zero_device_number() {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("plain");
        fs::write(&plain, b"x").unwrap();
        let md = fs::symlink_metadata(&plain).unwrap();
        assert!(!is_whiteout(&md));

        // /dev/null is char 1/3 — a character device that is NOT a whiteout.
        if let Ok(md) = fs::symlink_metadata("/dev/null") {
            assert!(md.file_type().is_char_device());
            assert!(!is_whiteout(&md));
        }
    }

    #[test]
    fn empty_markers_carry_no_payload() {
        let mut buf = Vec::new();
        {
            let mut builder = Builder::new(&mut buf);
            append_opaque_marker(&mut builder, Path::new("var/lib")).unwrap();
            builder.finish().unwrap();
        }
        let mut archive = tar::Archive::new(&buf[..]);
        let mut entries = archive.entries().unwrap();
        let mut entry = entries.next().unwrap().unwrap();
        assert_eq!(
            entry.path().unwrap().to_str().unwrap(),
            "var/lib/.wh..wh..opq"
        );
        let mut content = Vec::new();
        entry.read_to_end(&mut content).unwrap();
        assert!(content.is_empty());
    }

    #[test]
    fn only_xattrs_rafs_can_store_are_carried_over() {
        // Anything outside these namespaces makes `nydus-image` abort the whole
        // build with "invalid xattr key", so it must never reach the tar.
        assert!(is_storable_xattr("user.mykey"));
        assert!(is_storable_xattr("security.capability"));
        assert!(is_storable_xattr("trusted.something"));
        assert!(is_storable_xattr("system.posix_acl_access"));
        assert!(is_storable_xattr("system.posix_acl_default"));
        assert!(!is_storable_xattr("system.nfs4_acl"));
        assert!(!is_storable_xattr("com.apple.provenance"));
        assert!(!is_storable_xattr("btrfs.compression"));
    }

    #[test]
    fn overlay_xattr_classification_covers_both_namespaces() {
        assert!(is_overlay_xattr("trusted.overlay.opaque"));
        assert!(is_overlay_xattr("user.overlay.redirect"));
        assert!(!is_overlay_xattr("user.overlayfsish"));
        assert!(!is_overlay_xattr("security.capability"));
        assert!(!is_overlay_xattr("user.mykey"));
    }
}
