// Copyright 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

//! Writes the files of a v3 image back to a tar: of one layer from its full blob, whiteouts
//! included, or of the merged image from its bootstrap and data blobs.

use std::collections::{HashMap, VecDeque};
use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use anyhow::{Context, Result, bail, ensure};
use nydus_format::blob::{BlobFooter, BlobMetadata};
use nydus_format::erofs::{EROFS_BLOCK_SIZE, ErofsChunkAddr, ErofsDeviceSlot};
use tar::{Builder, EntryType, Header};

use super::blob::blocks_of;
use super::check::{open_blob, verify_group};
use super::merge::parse_blob_id;
use super::reader;
use crate::Tree;
use crate::core::node::Node;
use crate::core::overlay::OCISPEC_WHITEOUT_PREFIX;

/// Size of a tar block.
const TAR_BLOCK: u64 = 512;
/// Longest name and link target a tar header holds.
const TAR_NAME: usize = 100;
/// Largest chunk group unpacked. The format allows 2 GiB, which a few stored bytes can stand for.
const MAX_GROUP: usize = 64 << 20;
/// Unpacked chunk groups kept for the files that follow: neighbours mostly share a group.
const CACHED_BYTES: usize = 64 << 20;

/// Unpacks the full blob of a layer or the bootstrap at `path` to the tar `output`. The data blobs
/// of a bootstrap are the files in `blob_dir` named by their SHA-256. All data is checked against
/// the digests of the image. An image that takes more than `max_output` bytes is refused before
/// anything is written.
///
/// A tar has no place for sockets, and runtimes ignore an entry for the root directory, so neither
/// is written.
pub fn unpack(
    path: &Path,
    blob_dir: Option<&Path>,
    output: &Path,
    max_output: Option<u64>,
) -> Result<()> {
    let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let is_layer = reader::is_blob(&file, path)?;
    let bootstrap = if is_layer {
        ensure!(
            BlobFooter::from_blob_path(path)?.bootstrap_size() > 0,
            "{} is a prefetch blob, which holds no files of its own",
            path.display()
        );
        reader::read_layer(path)?.bootstrap
    } else {
        reader::read_bootstrap(path)?
    };
    let image = reader::parse(&bootstrap, 0)?;
    drop(bootstrap);
    let mut data = Data {
        devices: &image.devices,
        blob_dir,
        blobs: HashMap::new(),
        groups: VecDeque::new(),
    };
    if is_layer {
        ensure!(
            !image.foreign_markers,
            "the layer has merge markers this builder does not know, unpack the merged image"
        );
        ensure!(
            image.devices.len() == 1,
            "the bootstrap inside a blob names {} blobs",
            image.devices.len()
        );
        let id = path.file_name().and_then(OsStr::to_str);
        let data_id = image.devices[0].blob_id()?;
        let (file, metadata) = open_blob(path, id.and_then(parse_blob_id), Some(data_id))?;
        data.blobs.insert(1, (file, metadata));
    }

    // Without the data, for the size.
    let mut size = 2 * TAR_BLOCK;
    walk(&image.tree, &mut HashMap::new(), &mut |_, headers, len| {
        size = size
            .checked_add(headers.len() as u64)
            .and_then(|size| size.checked_add(len.checked_next_multiple_of(TAR_BLOCK)?))
            .context("the files are too large for a tar")?;
        Ok(())
    })?;
    if let Some(max) = max_output
        && size > max
    {
        bail!(
            "the bootstrap declares up to {size} bytes of tar output, more than \
             --max-output-size {max}"
        );
    }

    let out = File::create(output).with_context(|| format!("create {}", output.display()))?;
    let mut out = BufWriter::new(out);
    walk(
        &image.tree,
        &mut HashMap::new(),
        &mut |node, headers, len| {
            out.write_all(headers)?;
            if len > 0 {
                data.write(node, &mut out)?;
                let padding = len.next_multiple_of(TAR_BLOCK) - len;
                io::copy(&mut io::Read::take(io::repeat(0), padding), &mut out)?;
            }
            Ok(())
        },
    )?;
    out.write_all(&[0; 2 * TAR_BLOCK as usize])?;
    out.flush()
        .with_context(|| format!("write {}", output.display()))
}

/// Takes the headers of an entry and the length of its data.
type Emit<'a> = dyn FnMut(&Node, &[u8], u64) -> Result<()> + 'a;

/// Calls `emit` for every entry of the tar.
/// `links` maps the inodes written so far to their first path.
fn walk(dir: &Tree, links: &mut HashMap<u64, PathBuf>, emit: &mut Emit) -> Result<()> {
    // A whiteout comes before a new file of the name it removes, which runtimes rely on.
    let (whiteouts, others): (Vec<_>, Vec<_>) = dir
        .children
        .iter()
        .partition(|child| child.name().starts_with(OCISPEC_WHITEOUT_PREFIX.as_bytes()));
    for child in whiteouts.into_iter().chain(others) {
        {
            let node = child.borrow_mut_node();
            let path = node.target().strip_prefix("/")?.to_path_buf();
            // The layer had no entry for an implicit directory: with one, it would replace the
            // metadata of the directory below.
            let skipped = node.is_dir() && node.inode.is_implicit_dir();
            if node.inode.is_sock() {
                warn!("skipping socket {}: a tar cannot hold one", path.display());
            } else if !skipped {
                let link = links.get(&node.info.src_ino).filter(|_| !node.is_dir());
                let len = if node.is_reg() && link.is_none() {
                    node.inode.size()
                } else {
                    0
                };
                let headers = headers(&node, &path, link.map(PathBuf::as_path), len)
                    .with_context(|| format!("tar entry of {}", path.display()))?;
                emit(&node, &headers, len).with_context(|| format!("unpack {}", path.display()))?;
                links.entry(node.info.src_ino).or_insert(path);
            }
        }
        walk(child, links, emit)?;
    }
    Ok(())
}

/// The header of a file, behind a PAX one for what it cannot hold. `link` is the first path of an
/// inode met before.
fn headers(node: &Node, path: &Path, link: Option<&Path>, len: u64) -> Result<Vec<u8>> {
    let mode = node.inode.mode();
    let (kind, target) = match (link, mode & crate::mode_bits(libc::S_IFMT)) {
        (Some(link), _) => (EntryType::Link, link.as_os_str()),
        (_, m) if m == crate::mode_bits(libc::S_IFLNK) => {
            let target = node.info.symlink.as_ref();
            (EntryType::Symlink, target.context("no target")?.as_os_str())
        }
        (_, m) if m == crate::mode_bits(libc::S_IFDIR) => (EntryType::Directory, OsStr::new("")),
        (_, m) if m == crate::mode_bits(libc::S_IFCHR) => (EntryType::Char, OsStr::new("")),
        (_, m) if m == crate::mode_bits(libc::S_IFBLK) => (EntryType::Block, OsStr::new("")),
        (_, m) if m == crate::mode_bits(libc::S_IFIFO) => (EntryType::Fifo, OsStr::new("")),
        _ => (EntryType::Regular, OsStr::new("")),
    };
    let (path, target) = (path.as_os_str().as_bytes(), target.as_bytes());

    let mut header = Header::new_ustar();
    header.set_entry_type(kind);
    header.set_mode(mode & 0o7777);
    header.set_uid(node.inode.uid().into());
    header.set_gid(node.inode.gid().into());
    header.set_mtime(node.inode.mtime());
    header.set_size(len);
    let is_device = matches!(kind, EntryType::Char | EntryType::Block);
    // The encoding of Linux, whatever the build host.
    let rdev = if is_device { node.inode.rdev() } else { 0 };
    header.set_device_major(rdev >> 8 & 0xfff)?;
    header.set_device_minor(rdev & 0xff | rdev >> 12 & 0xf_ff00)?;

    let mut pax: Vec<(String, Vec<u8>)> = Vec::new();
    let fields = header.as_old_mut();
    for (field, value, key) in [
        (&mut fields.name, path, "path"),
        (&mut fields.linkname, target, "linkpath"),
    ] {
        let fits = value.len().min(TAR_NAME);
        field[..fits].copy_from_slice(&value[..fits]);
        if value.len() > TAR_NAME {
            pax.push((key.to_string(), value.to_vec()));
        }
    }
    if node.inode.mtime_nsec() != 0 {
        let mtime = format!("{}.{:09}", node.inode.mtime(), node.inode.mtime_nsec());
        pax.push(("mtime".to_string(), mtime.into_bytes()));
    }
    for (name, value) in node.info.xattrs.iter() {
        let name = name
            .to_str()
            .filter(|name| !name.contains('='))
            .with_context(|| format!("a tar cannot hold the xattr {name:?}"))?;
        pax.push((format!("SCHILY.xattr.{name}"), value.clone()));
    }
    // The order of the xattrs of a node is random.
    pax.sort();
    header.set_cksum();

    let mut builder = Builder::new(Vec::new());
    builder.append_pax_extensions(pax.iter().map(|(k, v)| (k.as_str(), v.as_slice())))?;
    builder.append(&header, io::empty())?;
    // Leaves the end-of-archive marker, which the builder writes when dropped, behind.
    Ok(std::mem::take(builder.get_mut()))
}

type CachedGroup = ((u16, usize), Rc<Vec<u8>>);

/// The unpacked chunk groups of the data blobs.
struct Data<'a> {
    devices: &'a [ErofsDeviceSlot],
    blob_dir: Option<&'a Path>,
    /// Blobs opened and verified so far, by device ID.
    blobs: HashMap<u16, (File, BlobMetadata)>,
    /// The groups used last, by device ID and index, the latest one at the back.
    groups: VecDeque<CachedGroup>,
}

impl Data<'_> {
    fn write(&mut self, node: &Node, out: &mut dyn Write) -> Result<()> {
        let mut left = node.inode.size();
        for &addr in &node.v3_chunks.addrs {
            let len = left.min(1 << node.v3_chunks.bits);
            if addr.is_hole() {
                io::copy(&mut io::Read::take(io::repeat(0), len), out)?;
            } else {
                self.write_chunk(addr, len, out)?;
            }
            left -= len;
        }
        // The parser made one address for each chunk.
        ensure!(left == 0, "{left} bytes have no chunk");
        Ok(())
    }

    fn write_chunk(&mut self, addr: ErofsChunkAddr, len: u64, out: &mut dyn Write) -> Result<()> {
        if !self.blobs.contains_key(&addr.device_id) {
            // The parser checked the device ID.
            let id = self.devices[usize::from(addr.device_id) - 1].blob_id()?;
            let dir = self.blob_dir.context("--blob-dir is required")?;
            let blob = dir.join(hex::encode(id));
            let (file, metadata) = open_blob(&blob, Some(id), None)
                .with_context(|| format!("verify blob {}", blob.display()))?;
            self.blobs.insert(addr.device_id, (file, metadata));
        }
        let (file, metadata) = &self.blobs[&addr.device_id];
        let index = addr
            .blkaddr
            .checked_mul(EROFS_BLOCK_SIZE.into())
            .and_then(|offset| metadata.chunk_group_index(offset))
            .context("a chunk is outside its blob")?;
        let group = metadata
            .chunk_group(index)
            .context("chunk group out of range")?;

        let mut block = group.logical_block_offset();
        let mut start = 0usize;
        let mut found = None;
        for chunk in group.chunk_range() {
            let chunk_len = metadata.chunk_length(chunk).context("chunk out of range")?;
            if block == addr.blkaddr && u64::from(chunk_len) == len {
                found = Some(start..start + chunk_len as usize);
                break;
            }
            block += u64::from(blocks_of(chunk_len));
            start += chunk_len as usize;
        }
        let range = found.context("a chunk is not in its blob")?;

        let key = (addr.device_id, index);
        let raw = match self.groups.iter().position(|(cached, _)| *cached == key) {
            Some(at) => self.groups.remove(at).map(|(_, raw)| raw),
            None => None,
        };
        let raw = match raw {
            Some(raw) => raw,
            None => {
                let size = group.uncompressed_size().max(group.compressed_size()) as usize;
                ensure!(
                    size <= MAX_GROUP,
                    "chunk group {index} of {size} bytes is larger than {MAX_GROUP}"
                );
                let mut stored = vec![0; group.compressed_size() as usize];
                file.read_exact_at(&mut stored, group.compressed_offset())?;
                let mut raw = Vec::new();
                verify_group(metadata, &group, &stored, &mut raw)?;
                // `verify_group` leaves the buffer alone for a group stored as it is.
                Rc::new(if group.is_uncompressed(metadata) {
                    stored
                } else {
                    raw
                })
            }
        };
        out.write_all(raw.get(range).context("a chunk exceeds its group")?)?;
        self.groups.push_back((key, raw));
        let mut cached: usize = self.groups.iter().map(|(_, raw)| raw.len()).sum();
        while cached > CACHED_BYTES
            && let Some((_, raw)) = self.groups.pop_front()
        {
            cached -= raw.len();
        }
        Ok(())
    }
}
