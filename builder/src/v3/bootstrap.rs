// Copyright 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

//! Writer for v3 bootstraps: EROFS metadata with 4 KiB blocks, chunk-based regular files and a
//! device table naming the data blobs.
//!
//! ```text
//! block 0..          superblock at byte 1024, device table right behind it
//! next block         inodes, 32-byte slots, slot 0 unused so that no inode has nid 0
//! next block         directory blocks, then symlink targets that do not fit their inode's block
//! ```
//!
//! The placement rules are those of the reference writer (`nydus-core/src/build` in
//! dragonflyoss/nydus v3.0.1, Apache-2.0): one tree gives one sequence of bytes in both.

use std::collections::HashMap;
use std::mem::offset_of;
use std::os::unix::ffi::OsStrExt;

use anyhow::{Context, Result, anyhow, bail, ensure};
use nydus_format::erofs::{
    EROFS_BLKSZBITS, EROFS_BLOCK_SIZE, EROFS_CHUNK_INDEX_SIZE, EROFS_DEVICESLOT_SIZE,
    EROFS_DIRENT_SIZE, EROFS_FEATURE_COMPAT_MTIME, EROFS_FEATURE_COMPAT_SB_CHKSUM,
    EROFS_FEATURE_INCOMPAT_CHUNKED_FILE, EROFS_FEATURE_INCOMPAT_DEVICE_TABLE, EROFS_FT_DIR,
    EROFS_INODE_CHUNK_BASED, EROFS_INODE_COMPACT_SIZE, EROFS_INODE_EXTENDED_SIZE,
    EROFS_INODE_FLAT_INLINE, EROFS_INODE_FLAT_PLAIN, EROFS_SB_BASE_SIZE, EROFS_SLOTSIZE,
    EROFS_SUPER_OFFSET, EROFS_XATTR_ENTRY_HEADER_SIZE, EROFS_XATTR_IBODY_HEADER_SIZE,
    ErofsChunkAddr, ErofsChunkIndex, ErofsDeviceSlot, ErofsDirent, ErofsInodeChunkFormat,
    ErofsInodeCompact, ErofsInodeExtended, ErofsSuperblock, NYDUS_XATTR_MERGE_DIR_IMPLICIT,
    NYDUS_XATTR_NO_XATTR, NYDUS_XATTR_PREFETCH_BLOBS, XattrEntry,
};
use sha2::{Digest, Sha256};

use super::blob::FileChunks;
use crate::Tree;
use crate::core::node::Node;

pub(super) const BLOCK: usize = EROFS_BLOCK_SIZE as usize;
const SLOT: usize = EROFS_SLOTSIZE as usize;
/// Byte offset of the device table, right behind the superblock.
const DEVICE_TABLE: usize = EROFS_SUPER_OFFSET as usize + EROFS_SB_BASE_SIZE;
/// Longest file name, `EROFS_NAME_LEN` in the kernel.
pub(super) const MAX_NAME: usize = 255;
/// Linux' `PATH_MAX`. Images are for Linux; the constant of the build host is 1024 on macOS.
pub(super) const PATH_MAX: usize = 4096;
/// The blocks of each device start at a multiple of this in the unified address space of a
/// standalone bootstrap, 512 KiB (`FLATTENED_BLOB_ALIGNMENT`).
const DEVICE_ALIGNMENT: u64 = 0x8_0000 / EROFS_BLOCK_SIZE as u64;
/// Most xattr bytes an inode describes: `i_xattr_icount` is a `u16` count of 4-byte units.
const MAX_XATTR_IBODY: usize = EROFS_XATTR_IBODY_HEADER_SIZE + 4 * (u16::MAX as usize - 1);

/// Maps the layer index of a node and one of its chunk addresses to the address to write.
type Resolve<'a> = dyn Fn(u16, ErofsChunkAddr) -> Result<ErofsChunkAddr> + 'a;

struct Child {
    name: Vec<u8>,
    inode: usize,
}

#[derive(Default)]
struct Directory {
    /// Sorted by name.
    children: Vec<Child>,
    parent: usize,
    /// Bytes of the directory data and how many of them are packed behind the inode.
    len: usize,
    inline: usize,
    /// Block address and offset in the image of the data that is not inline.
    block: u32,
    offset: usize,
}

enum Data {
    File(FileChunks),
    Directory(Box<Directory>),
    Symlink {
        target: Vec<u8>,
        /// Block address and offset in the image, for a target that is not inline.
        placed: Option<(u32, usize)>,
    },
    Device(u32),
    /// FIFO or socket.
    Other,
}

struct Inode {
    mode: u16,
    uid: u32,
    gid: u32,
    size: u64,
    mtime: u64,
    mtime_nsec: u32,
    nlink: u32,
    xattrs: Vec<XattrEntry>,
    data: Data,
    extended: bool,
    nid: u64,
}

impl Inode {
    fn is_dir(&self) -> bool {
        matches!(self.data, Data::Directory(_))
    }

    fn needs_extended(&self) -> bool {
        ErofsInodeExtended::is_needed(self.size, self.uid, self.gid, u64::from(self.nlink))
    }

    /// Size of the inode with its xattrs, without what follows them.
    fn head_len(&self) -> usize {
        let base = if self.extended {
            EROFS_INODE_EXTENDED_SIZE
        } else {
            EROFS_INODE_COMPACT_SIZE
        };
        base + XattrEntry::ibody_size(&self.xattrs)
    }

    fn symlink_is_inline(&self) -> bool {
        matches!(&self.data, Data::Symlink { target, .. } if self.head_len() + target.len() <= BLOCK)
    }

    /// Bytes of file data packed behind the inode.
    fn inline_len(&self) -> usize {
        match &self.data {
            Data::Directory(dir) => dir.inline,
            Data::Symlink { target, .. } if self.symlink_is_inline() => target.len(),
            _ => 0,
        }
    }

    fn len(&self) -> usize {
        match &self.data {
            Data::File(chunks) if !chunks.addrs.is_empty() => {
                self.head_len().next_multiple_of(EROFS_CHUNK_INDEX_SIZE)
                    + chunks.addrs.len() * EROFS_CHUNK_INDEX_SIZE
            }
            _ => self.head_len() + self.inline_len(),
        }
    }

    /// The inode header, xattrs, chunk indexes and symlink target. The inline part of a directory
    /// is left out: it holds the nids of other inodes.
    fn write(&self, ino: u32, out: &mut [u8]) -> Result<()> {
        let (layout, i_u) = match &self.data {
            Data::File(chunks) => (
                EROFS_INODE_CHUNK_BASED,
                u32::from(
                    ErofsInodeChunkFormat::new(chunks.bits, u32::from(EROFS_BLKSZBITS)).bits(),
                ),
            ),
            Data::Directory(dir) if dir.inline > 0 => (EROFS_INODE_FLAT_INLINE, dir.block),
            Data::Directory(dir) => (EROFS_INODE_FLAT_PLAIN, dir.block),
            Data::Symlink { placed: None, .. } => (EROFS_INODE_FLAT_INLINE, 0),
            Data::Symlink {
                placed: Some((block, _)),
                ..
            } => (EROFS_INODE_FLAT_PLAIN, *block),
            Data::Device(rdev) => (EROFS_INODE_FLAT_PLAIN, *rdev),
            Data::Other => (EROFS_INODE_FLAT_PLAIN, 0),
        };
        if self.extended {
            let inode = ErofsInodeExtended::new(
                layout,
                self.mode,
                0,
                self.size,
                i_u,
                ino,
                self.uid,
                self.gid,
                self.mtime,
                self.mtime_nsec,
                self.nlink,
            );
            out[..EROFS_INODE_EXTENDED_SIZE].copy_from_slice(inode.as_bytes());
        } else {
            // `needs_extended` is false, so the fields fit. The mtime field stays 0, a compact
            // inode has the time of the superblock.
            let inode = ErofsInodeCompact::new(
                layout,
                self.mode,
                u16::try_from(self.nlink)?,
                u32::try_from(self.size)?,
                0,
                i_u,
                ino,
                u16::try_from(self.uid)?,
                u16::try_from(self.gid)?,
            );
            out[..EROFS_INODE_COMPACT_SIZE].copy_from_slice(inode.as_bytes());
        }
        // `i_xattr_icount` has the same place in both layouts.
        out[2..4].copy_from_slice(&XattrEntry::icount(&self.xattrs).to_le_bytes());

        let xattr_len = XattrEntry::ibody_size(&self.xattrs);
        write_xattrs(
            &mut out[self.head_len() - xattr_len..][..xattr_len],
            &self.xattrs,
        );
        match &self.data {
            Data::File(chunks) => {
                let start = self.head_len().next_multiple_of(EROFS_CHUNK_INDEX_SIZE);
                for (i, &addr) in chunks.addrs.iter().enumerate() {
                    let index = ErofsChunkIndex::new(addr).context("encode chunk address")?;
                    out[start + i * EROFS_CHUNK_INDEX_SIZE..][..EROFS_CHUNK_INDEX_SIZE]
                        .copy_from_slice(index.as_bytes());
                }
            }
            Data::Symlink {
                target,
                placed: None,
            } => out[self.head_len()..].copy_from_slice(target),
            _ => {}
        }
        Ok(())
    }
}

/// Writes an all-zero ibody header, meaning no shared xattrs, and the entries behind it.
fn write_xattrs(out: &mut [u8], xattrs: &[XattrEntry]) {
    let mut pos = EROFS_XATTR_IBODY_HEADER_SIZE;
    for x in xattrs {
        // The lengths are checked by `node_xattrs`.
        let [lo, hi] = (x.value.len() as u16).to_le_bytes();
        let entry = [
            &[x.suffix.len() as u8, x.name_index, lo, hi],
            x.suffix.as_slice(),
            &x.value,
        ]
        .concat();
        debug_assert_eq!(
            entry.len(),
            EROFS_XATTR_ENTRY_HEADER_SIZE + x.suffix.len() + x.value.len()
        );
        out[pos..pos + entry.len()].copy_from_slice(&entry);
        pos = (pos + entry.len()).next_multiple_of(4);
    }
}

/// Splits the sorted names of a directory into blocks, returning the entry count of each block
/// and the length of the data. Only the last block may be shorter than a block.
fn directory_blocks(names: &[&[u8]]) -> (Vec<usize>, usize) {
    let mut counts = Vec::new();
    let (mut count, mut used) = (0, 0);
    for name in names {
        let len = EROFS_DIRENT_SIZE + name.len();
        if used + len > BLOCK {
            counts.push(count);
            (count, used) = (0, 0);
        }
        count += 1;
        used += len;
    }
    counts.push(count);
    let len = (counts.len() - 1) * BLOCK + used;
    (counts, len)
}

/// The names of a directory's entries with `.` and `..` at their place in the byte order, which
/// is behind names like `-x` and ` `.
fn sorted_names<'a>(dir: &'a Directory) -> Vec<&'a [u8]> {
    let mut names: Vec<&'a [u8]> = dir.children.iter().map(|c| c.name.as_slice()).collect();
    names.extend([b".".as_slice(), b".."]);
    names.sort_unstable();
    names
}

/// A filesystem tree flattened into its inodes, ready to be written as a bootstrap.
pub(crate) struct Inodes {
    inodes: Vec<Inode>,
}

/// Chooses the names an inode can hold: xattrs of the format itself (`trusted.nydus.*`) describe
/// one bootstrap and are never taken over from a source.
fn node_xattrs(node: &Node) -> Result<Vec<XattrEntry>> {
    let mut xattrs = Vec::new();
    for (name, value) in node.info.xattrs.iter() {
        let x = XattrEntry::new(name.as_bytes(), value.as_slice())
            .with_context(|| format!("xattr of {}", node.target().display()))?;
        if x.is_nydus() {
            continue;
        }
        ensure!(
            x.suffix.len() <= usize::from(u8::MAX) && x.value.len() <= usize::from(u16::MAX),
            "xattr {:?} of {} is too long for EROFS",
            name,
            node.target().display()
        );
        xattrs.push(x);
    }
    Ok(xattrs)
}

impl Inodes {
    /// Flattens `tree`. `resolve` gives the addresses to write for those held by the nodes.
    ///
    /// With `mark_implicit`, directories the tar had no entry for are marked for a later merge.
    pub fn from_tree(tree: &Tree, mark_implicit: bool, resolve: &Resolve) -> Result<Self> {
        let mut this = Inodes { inodes: Vec::new() };
        this.add(tree, 0, mark_implicit, resolve, &mut HashMap::new())?;
        // Lets a reader answer xattr lookups without reading inodes.
        let has_xattrs = |inode: &Inode| inode.xattrs.iter().any(|x| !x.is_nydus());
        if !this.inodes.iter().any(has_xattrs) {
            this.inodes[0]
                .xattrs
                .push(XattrEntry::new_nydus(NYDUS_XATTR_NO_XATTR, b"1"));
        }
        Ok(this)
    }

    fn add(
        &mut self,
        tree: &Tree,
        parent: usize,
        mark_implicit: bool,
        resolve: &Resolve,
        links: &mut HashMap<(u16, u64, u64), usize>,
    ) -> Result<usize> {
        let node = tree.borrow_mut_node();
        let path = node.target().display().to_string();
        let link_key = (node.layer_idx, node.info.src_dev, node.info.src_ino);
        if !node.is_dir()
            && let Some(&index) = links.get(&link_key)
        {
            let inode = &mut self.inodes[index];
            inode.nlink = inode
                .nlink
                .checked_add(1)
                .ok_or_else(|| anyhow!("too many hard links to {path}"))?;
            inode.extended |= inode.needs_extended();
            return Ok(index);
        }

        let mut size = 0;
        let data = if node.is_dir() {
            Data::Directory(Box::default())
        } else if node.is_reg() {
            size = node.inode.size();
            let addrs = node
                .v3_chunks
                .addrs
                .iter()
                .map(|&addr| resolve(node.layer_idx, addr));
            Data::File(FileChunks {
                bits: node.v3_chunks.bits,
                addrs: addrs
                    .collect::<Result<_>>()
                    .with_context(|| format!("chunks of {path}"))?,
            })
        } else if node.is_symlink() {
            let target = node
                .info
                .symlink
                .as_ref()
                .context("symlink has no target")?;
            let target = target.as_bytes().to_vec();
            // `symlink(2)` takes a path of up to PATH_MAX bytes including its NUL.
            ensure!(
                (1..PATH_MAX).contains(&target.len()),
                "symlink {path} has a target of {} bytes",
                target.len()
            );
            size = target.len() as u64;
            Data::Symlink {
                target,
                placed: None,
            }
        } else {
            match node.inode.mode() & crate::mode_bits(libc::S_IFMT) {
                m if m == crate::mode_bits(libc::S_IFCHR)
                    || m == crate::mode_bits(libc::S_IFBLK) =>
                {
                    Data::Device(node.inode.rdev())
                }
                m if m == crate::mode_bits(libc::S_IFIFO)
                    || m == crate::mode_bits(libc::S_IFSOCK) =>
                {
                    Data::Other
                }
                m => bail!("{path} has the unknown file type {m:#o}"),
            }
        };
        let mut xattrs = node_xattrs(&node)?;
        if mark_implicit && node.inode.is_implicit_dir() {
            xattrs.push(XattrEntry::new_nydus(NYDUS_XATTR_MERGE_DIR_IMPLICIT, b"1"));
        }
        ensure!(
            XattrEntry::ibody_size(&xattrs) <= MAX_XATTR_IBODY,
            "the xattrs of {path} are too large for EROFS"
        );
        let index = self.inodes.len();
        let mut inode = Inode {
            mode: u16::try_from(node.inode.mode())?,
            uid: node.inode.uid(),
            gid: node.inode.gid(),
            size,
            mtime: node.inode.mtime(),
            mtime_nsec: node.inode.mtime_nsec(),
            nlink: 1,
            xattrs,
            data,
            extended: false,
            nid: 0,
        };
        inode.extended = inode.needs_extended();
        self.inodes.push(inode);
        if !node.is_dir() {
            links.insert(link_key, index);
            return Ok(index);
        }
        drop(node);

        let mut dir = Directory {
            parent,
            ..Default::default()
        };
        let mut subdirs = 0;
        for child in &tree.children {
            let name = child.name();
            ensure!(
                name.len() <= MAX_NAME,
                "a name in {path} is {} bytes long, more than {MAX_NAME}",
                name.len()
            );
            let child_index = self.add(child, index, mark_implicit, resolve, links)?;
            subdirs += u32::from(self.inodes[child_index].is_dir());
            dir.children.push(Child {
                name: name.to_vec(),
                inode: child_index,
            });
        }
        let inode = &mut self.inodes[index];
        inode.nlink = 2 + subdirs;
        inode.extended = inode.needs_extended();
        inode.data = Data::Directory(Box::new(dir));
        Ok(index)
    }

    /// Lists the devices whose data a reader fetches ahead of requests, most wanted first.
    pub fn set_prefetch_devices(&mut self, devices: impl IntoIterator<Item = u16>) {
        let list: Vec<_> = devices.into_iter().map(|d| d.to_string()).collect();
        let root = &mut self.inodes[0].xattrs;
        root.retain(|x| !x.is_nydus_prefetch_blobs());
        if !list.is_empty() {
            root.push(XattrEntry::new_nydus(
                NYDUS_XATTR_PREFETCH_BLOBS,
                list.join(",").into_bytes(),
            ));
        }
    }

    /// The time compact inodes share: the one most of the inodes that can be compact have, the
    /// earlier one of equally common times.
    fn epoch(&self) -> u64 {
        let mut counts = HashMap::<u64, u64>::new();
        for inode in &self.inodes {
            if inode.mtime_nsec == 0 && !inode.needs_extended() {
                *counts.entry(inode.mtime).or_default() += 1;
            }
        }
        counts
            .into_iter()
            .max_by_key(|&(mtime, count)| (count, std::cmp::Reverse(mtime)))
            .map_or(0, |(mtime, _)| mtime)
    }

    /// The root, then for each directory in this same order all its children, so that a lookup
    /// touches few blocks.
    fn placement_order(&self) -> Vec<usize> {
        let mut order = Vec::with_capacity(self.inodes.len());
        let mut placed = vec![false; self.inodes.len()];
        order.push(0);
        placed[0] = true;
        let mut next = 0;
        while next < order.len() {
            if let Data::Directory(dir) = &self.inodes[order[next]].data {
                for child in &dir.children {
                    // An inode with several links is met more than once.
                    if !std::mem::replace(&mut placed[child.inode], true) {
                        order.push(child.inode);
                    }
                }
            }
            next += 1;
        }
        order
    }

    /// Writes the bootstrap. With `flatten`, the devices get addresses behind the bootstrap in
    /// one address space, as a bootstrap mounted on its own has them.
    pub fn write(&mut self, mut devices: Vec<ErofsDeviceSlot>, flatten: bool) -> Result<Vec<u8>> {
        let device_count = u16::try_from(devices.len()).context("too many data blobs")?;
        let meta_start =
            (DEVICE_TABLE + devices.len() * EROFS_DEVICESLOT_SIZE).next_multiple_of(BLOCK);
        let epoch = self.epoch();

        // Place the inodes.
        let mut end = meta_start + SLOT;
        for index in self.placement_order() {
            let inode = &mut self.inodes[index];
            inode.xattrs.sort_by(|a, b| {
                (a.name_index, a.suffix.as_slice()).cmp(&(b.name_index, b.suffix.as_slice()))
            });
            inode.extended |= inode.mtime != epoch || inode.mtime_nsec != 0;
            let head_len = inode.head_len();
            if let Data::Directory(dir) = &mut inode.data {
                dir.len = directory_blocks(&sorted_names(dir)).1;
                let tail = dir.len % BLOCK;
                dir.inline = if head_len + tail <= BLOCK { tail } else { 0 };
                if dir.inline == 0 {
                    dir.len = dir.len.next_multiple_of(BLOCK);
                }
                inode.size = dir.len as u64;
            }
            let len = inode.len();
            // The kernel requires inline data to end in the block its inode starts in.
            if inode.inline_len() > 0 && end % BLOCK + len > BLOCK {
                end = end.next_multiple_of(BLOCK);
            }
            inode.nid = ((end - meta_start) / SLOT) as u64;
            end = (end + len).next_multiple_of(SLOT);
        }
        end = end.next_multiple_of(BLOCK);

        // Place what is not inline: directories, then symlinks.
        let mut place = |len: usize| -> Result<(u32, usize)> {
            let offset = end;
            end = (end + len).next_multiple_of(BLOCK);
            Ok((u32::try_from(offset / BLOCK)?, offset))
        };
        for inode in &mut self.inodes {
            if let Data::Directory(dir) = &mut inode.data
                && dir.len > dir.inline
            {
                (dir.block, dir.offset) = place(dir.len - dir.inline)?;
            }
        }
        for inode in &mut self.inodes {
            let inline = inode.symlink_is_inline();
            if let Data::Symlink { target, placed } = &mut inode.data {
                *placed = if inline {
                    None
                } else {
                    Some(place(target.len())?)
                };
            }
        }

        let mut image = vec![0u8; end];
        for (index, inode) in self.inodes.iter().enumerate() {
            let start = meta_start + inode.nid as usize * SLOT;
            let ino = u32::try_from(index + 1).context("too many inodes")?;
            inode.write(ino, &mut image[start..start + inode.len()])?;
            match &inode.data {
                Data::Directory(dir) => {
                    let data = self.directory_data(index, dir);
                    let (blocks, tail) = data.split_at(dir.len - dir.inline);
                    image[dir.offset..dir.offset + blocks.len()].copy_from_slice(blocks);
                    image[start + inode.head_len()..][..tail.len()].copy_from_slice(tail);
                }
                Data::Symlink {
                    target,
                    placed: Some((_, offset)),
                } => image[*offset..offset + target.len()].copy_from_slice(target),
                _ => {}
            }
        }

        if flatten {
            place_devices(&mut devices, end as u64)?;
        }
        write_device_table(&mut image, &devices);
        let start = EROFS_SUPER_OFFSET as usize;
        let mut write_superblock = |uuid: &[u8; 16]| -> Result<Vec<u8>> {
            let superblock = ErofsSuperblock::new(
                EROFS_FEATURE_COMPAT_MTIME | EROFS_FEATURE_COMPAT_SB_CHKSUM,
                EROFS_FEATURE_INCOMPAT_CHUNKED_FILE | EROFS_FEATURE_INCOMPAT_DEVICE_TABLE,
                u16::try_from(self.inodes[0].nid)?,
                self.inodes.len() as u64,
                epoch,
                (end / BLOCK) as u64,
                u32::try_from(meta_start / BLOCK)?,
                device_count,
                if devices.is_empty() {
                    0
                } else {
                    (DEVICE_TABLE / EROFS_DEVICESLOT_SIZE) as u16
                },
                uuid,
            )?;
            image[start..start + EROFS_SB_BASE_SIZE].copy_from_slice(superblock.as_bytes());
            write_checksum(&mut image);
            Ok(Sha256::digest(&image)[..16].to_vec())
        };
        // The UUID names the content: it is derived from the image with an all-zero UUID.
        let mut uuid = [0; 16];
        uuid.copy_from_slice(&write_superblock(&[0; 16])?);
        // RFC 9562 version 8, "custom", and its variant.
        uuid[6] = uuid[6] & 0x0f | 0x80;
        uuid[8] = uuid[8] & 0x3f | 0x80;
        write_superblock(&uuid)?;
        Ok(image)
    }

    /// Directory entries in blocks of an entry array followed by the names, sorted over the
    /// whole directory because the kernel searches them by bisection.
    fn directory_data(&self, index: usize, dir: &Directory) -> Vec<u8> {
        let names = sorted_names(dir);
        let mut out = vec![0; dir.len];
        let mut children = dir.children.iter();
        let mut names = names.into_iter();
        for (block, count) in directory_blocks(&sorted_names(dir))
            .0
            .into_iter()
            .enumerate()
        {
            let out = &mut out[block * BLOCK..];
            let mut name_at = count * EROFS_DIRENT_SIZE;
            for (i, name) in names.by_ref().take(count).enumerate() {
                let (nid, file_type) = match name {
                    b"." => (self.inodes[index].nid, EROFS_FT_DIR),
                    b".." => (self.inodes[dir.parent].nid, EROFS_FT_DIR),
                    _ => {
                        let child = children.next().expect("a name of each child");
                        let inode = &self.inodes[child.inode];
                        (inode.nid, ErofsDirent::file_type_from_mode(inode.mode))
                    }
                };
                // Offsets are inside a 4 KiB block.
                let entry = ErofsDirent::new(nid, name_at as u16, file_type);
                out[i * EROFS_DIRENT_SIZE..][..EROFS_DIRENT_SIZE].copy_from_slice(entry.as_bytes());
                out[name_at..name_at + name.len()].copy_from_slice(name);
                name_at += name.len();
            }
        }
        out
    }
}

fn write_device_table(image: &mut [u8], devices: &[ErofsDeviceSlot]) {
    for (i, device) in devices.iter().enumerate() {
        image[DEVICE_TABLE + i * EROFS_DEVICESLOT_SIZE..][..EROFS_DEVICESLOT_SIZE]
            .copy_from_slice(device.as_bytes());
    }
}

pub(crate) fn write_checksum(image: &mut [u8]) {
    let start = EROFS_SUPER_OFFSET as usize;
    let field = start + offset_of!(ErofsSuperblock, checksum);
    image[field..field + 4].fill(0);
    let checksum = superblock_checksum(&image[start..BLOCK]);
    image[field..field + 4].copy_from_slice(&checksum.to_le_bytes());
}

/// Turns the bootstrap inside a layer's blob into one that mounts on its own with `device`, which
/// names the whole blob. It describes the same files and keeps its UUID.
pub(crate) fn make_standalone(image: &mut [u8], device: ErofsDeviceSlot) -> Result<()> {
    let mut devices = [device];
    place_devices(&mut devices, image.len() as u64)?;
    write_device_table(image, &devices);
    write_checksum(image);
    Ok(())
}

/// Gives each device a range of its own behind the `image_len` bytes of the bootstrap.
fn place_devices(devices: &mut [ErofsDeviceSlot], image_len: u64) -> Result<()> {
    let mut next = image_len.div_ceil(BLOCK as u64);
    for device in devices {
        let block = next.next_multiple_of(DEVICE_ALIGNMENT);
        device
            .set_mapped_blkaddr(block)
            .context("the data blobs exceed the 32-bit block address space")?;
        next = block + device.blocks();
    }
    Ok(())
}

/// The kernel computes CRC32C from `~0` without the final complement, over the superblock and
/// the rest of its block with the checksum field zeroed.
pub(crate) fn superblock_checksum(block: &[u8]) -> u32 {
    !crc32c::crc32c(block)
}
