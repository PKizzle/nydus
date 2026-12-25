// Copyright 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

//! Reader for v3 bootstraps and full blobs.
//!
//! Images come from registries, so every offset, length and count is checked before use. What a
//! bootstrap decodes to is bounded by its own size: a directory may be entered once, so the
//! directory entries in the tree are at most those stored.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::fs::File;
use std::io::{ErrorKind, Read};
use std::mem::offset_of;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail, ensure};
use nydus_format::blob::{BlobFooter, BlobMetadata};
use nydus_format::erofs::{
    EROFS_BLKSZBITS, EROFS_CHUNK_INDEX_SIZE, EROFS_DEVICESLOT_SIZE, EROFS_DIRENT_SIZE,
    EROFS_FEATURE_COMPAT_SB_CHKSUM, EROFS_INODE_CHUNK_BASED, EROFS_INODE_FLAT_INLINE,
    EROFS_INODE_FLAT_PLAIN, EROFS_SB_BASE_SIZE, EROFS_SLOTSIZE, EROFS_SUPER_MAGIC_V1,
    EROFS_SUPER_OFFSET, EROFS_XATTR_ENTRY_HEADER_SIZE, EROFS_XATTR_IBODY_HEADER_SIZE,
    ErofsChunkIndex, ErofsDeviceSlot, ErofsDirent, ErofsInode, ErofsSuperblock, XattrEntry,
};
use nydus_rafs::metadata::RAFS_MAX_METADATA_SIZE;
use nydus_rafs::metadata::inode::{InodeWrapper, RafsInodeFlags, RafsV6Inode};
use nydus_rafs::metadata::layout::RafsXAttrs;

use super::blob::FileChunks;
use super::bootstrap::{BLOCK, MAX_NAME, PATH_MAX, superblock_checksum};
use crate::Tree;
use crate::core::node::{Node, NodeInfo};
use crate::core::overlay::Overlay;

const SUPER: usize = EROFS_SUPER_OFFSET as usize;
/// Superblock flag every RAFS v6 bootstrap has and no v3 bootstrap has.
const EROFS_FEATURE_COMPAT_RAFS_V6: u32 = 0x4000_0000;

/// A parsed bootstrap.
pub(crate) struct Image {
    pub tree: Tree,
    pub devices: Vec<ErofsDeviceSlot>,
    /// Devices whose data is fetched ahead of requests, most wanted first.
    pub prefetch: Vec<u16>,
    /// Merge markers this builder does not write are present.
    pub foreign_markers: bool,
    pub inodes: u64,
}

/// A full blob with its bootstrap decompressed.
pub(crate) struct Layer {
    pub bootstrap: Vec<u8>,
    pub metadata: BlobMetadata,
}

/// Whether the file at `path` is a full blob, a blob of an optimized image, or a bootstrap in
/// the v3 format.
pub fn is_v3(path: &Path) -> Result<bool> {
    let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut head = [0u8; SUPER + EROFS_SB_BASE_SIZE];
    let read = |buf: &mut [u8], offset| match file.read_exact_at(buf, offset) {
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
        Ok(()) => Ok(true),
    };
    if read(&mut head, 0)? {
        let superblock = ErofsSuperblock::from_bytes(&head[SUPER..])?;
        if superblock.magic() == EROFS_SUPER_MAGIC_V1
            && superblock.feature_compat() & EROFS_FEATURE_COMPAT_RAFS_V6 == 0
        {
            return Ok(true);
        }
    }
    is_blob(&file, path)
}

/// Whether the file ends with the footer of a v3 blob.
pub(crate) fn is_blob(file: &File, path: &Path) -> Result<bool> {
    let len = file
        .metadata()
        .with_context(|| format!("stat {}", path.display()))?
        .len();
    let Some(offset) = len.checked_sub(BlobFooter::SIZE as u64) else {
        return Ok(false);
    };
    let mut magic = [0u8; BlobFooter::MAGIC.len()];
    file.read_exact_at(&mut magic, offset)
        .with_context(|| format!("read {}", path.display()))?;
    Ok(BlobFooter::has_magic(&magic))
}

/// Reads what describes the full blob at `path`: everything but its data region.
pub(crate) fn read_layer(path: &Path) -> Result<Layer> {
    let read = || -> Result<Layer> {
        let footer = BlobFooter::from_blob_path(path)?;
        ensure!(
            !footer.is_raw_device(),
            "layers with native EROFS data are not supported"
        );
        let metadata = BlobMetadata::from_blob_path(path)?.context("the blob has no blob meta")?;
        let stored = footer
            .bootstrap_compressed_size()
            .context("the blob holds no bootstrap")?;
        ensure!(
            stored <= footer.bootstrap_size(),
            "the bootstrap is larger than its region"
        );
        // The footer keeps the region inside the file.
        let mut region = vec![0; usize::try_from(footer.bootstrap_size())?];
        File::open(path)?.read_exact_at(&mut region, footer.bootstrap_offset())?;
        ensure!(
            crc32c::crc32c(&region) == footer.bootstrap_crc32(),
            "the bootstrap does not match its checksum"
        );
        let mut bootstrap = Vec::new();
        zstd::Decoder::with_buffer(&region[..stored as usize])?
            .take(RAFS_MAX_METADATA_SIZE as u64 + 1)
            .read_to_end(&mut bootstrap)
            .context("decompress bootstrap")?;
        ensure!(
            bootstrap.len() <= RAFS_MAX_METADATA_SIZE,
            "the bootstrap exceeds {RAFS_MAX_METADATA_SIZE} bytes"
        );
        Ok(Layer {
            bootstrap,
            metadata,
        })
    };
    read().with_context(|| format!("read v3 blob {}", path.display()))
}

/// Reads the standalone bootstrap at `path`.
pub(crate) fn read_bootstrap(path: &Path) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    File::open(path)
        .with_context(|| format!("open {}", path.display()))?
        .take(RAFS_MAX_METADATA_SIZE as u64 + 1)
        .read_to_end(&mut data)
        .with_context(|| format!("read {}", path.display()))?;
    ensure!(
        data.len() <= RAFS_MAX_METADATA_SIZE,
        "the bootstrap exceeds {RAFS_MAX_METADATA_SIZE} bytes"
    );
    Ok(data)
}

struct Parser<'a> {
    data: &'a [u8],
    /// Byte offset of inode slot 0.
    meta_start: usize,
    epoch: u64,
    fixed_nsec: u32,
    device_count: u16,
    layer_idx: u16,
    dirs: HashSet<u64>,
    /// Chunks of the files met so far, for further names of the same inode.
    files: HashMap<u64, Arc<FileChunks>>,
    /// The other inodes met so far.
    others: HashSet<u64>,
    /// Directory entry bytes and xattr bytes decoded so far.
    dirent_bytes: usize,
    xattr_bytes: usize,
    prefetch: Vec<u16>,
    foreign_markers: bool,
}

/// Parses a bootstrap into a tree whose nodes belong to layer `layer_idx`.
pub(crate) fn parse(data: &[u8], layer_idx: u16) -> Result<Image> {
    let head = data.get(SUPER..).context("bootstrap has no superblock")?;
    let superblock = ErofsSuperblock::from_bytes(head)?;
    superblock.validate()?;
    ensure!(
        superblock.feature_compat() & EROFS_FEATURE_COMPAT_RAFS_V6 == 0,
        "this is a RAFS v6 bootstrap"
    );
    let blocks = usize::try_from(superblock.blocks())?;
    let len = blocks
        .checked_mul(BLOCK)
        .filter(|&len| len >= BLOCK && len <= data.len())
        .with_context(|| {
            format!(
                "the bootstrap has {blocks} blocks but only {} bytes",
                data.len()
            )
        })?;
    let data = &data[..len];
    if superblock.feature_compat() & EROFS_FEATURE_COMPAT_SB_CHKSUM != 0 {
        let mut block = data[SUPER..BLOCK].to_vec();
        let field = offset_of!(ErofsSuperblock, checksum);
        let stored = u32::from_le_bytes(block[field..field + 4].try_into()?);
        block[field..field + 4].fill(0);
        ensure!(
            superblock_checksum(&block) == stored,
            "the superblock does not match its checksum"
        );
    }

    let table = usize::from(superblock.devt_slotoff()) * EROFS_DEVICESLOT_SIZE;
    let mut devices = Vec::new();
    for i in 0..usize::from(superblock.extra_devices()) {
        let slot = data
            .get(table + i * EROFS_DEVICESLOT_SIZE..)
            .context("the device table exceeds the bootstrap")?;
        let slot = *ErofsDeviceSlot::from_bytes(slot)?;
        slot.blob_id()
            .with_context(|| format!("device {} names no blob", i + 1))?;
        devices.push(slot);
    }

    let mut parser = Parser {
        data,
        meta_start: superblock.meta_blkaddr() as usize * BLOCK,
        epoch: superblock.epoch(),
        fixed_nsec: superblock.fixed_nsec(),
        device_count: superblock.extra_devices(),
        layer_idx,
        dirs: HashSet::new(),
        files: HashMap::new(),
        dirent_bytes: 0,
        xattr_bytes: 0,
        prefetch: Vec::new(),
        foreign_markers: false,
        others: HashSet::new(),
    };
    let root = superblock.root_nid();
    let tree = parser.entry(root, root, None, Path::new("/"))?;
    ensure!(
        tree.borrow_mut_node().is_dir(),
        "the root is not a directory"
    );
    let inodes = parser.dirs.len() + parser.files.len() + parser.others.len();
    Ok(Image {
        tree,
        devices,
        prefetch: parser.prefetch,
        foreign_markers: parser.foreign_markers,
        inodes: inodes as u64,
    })
}

impl<'a> Parser<'a> {
    /// Parses the inode `nid` found under `path`, and everything below it.
    fn entry(&mut self, nid: u64, parent: u64, file_type: Option<u8>, path: &Path) -> Result<Tree> {
        let (inode, start) = self.inode(nid)?;
        let context = || format!("inode {nid} at {}", path.display());
        ensure!(
            file_type.is_none_or(|t| t == inode.file_type()),
            "{}: the directory entry names another file type",
            context()
        );
        let is_dir = u32::from(inode.mode()) & crate::mode_bits(libc::S_IFMT)
            == crate::mode_bits(libc::S_IFDIR);
        // Before anything of the directory is decoded, so that a loop ends here.
        ensure!(
            !is_dir || self.dirs.insert(nid),
            "{}: the directory is reachable more than once",
            context()
        );
        let node = self.node(nid, &inode, start, path).with_context(context)?;
        let mut tree = Tree::new(node);
        if is_dir {
            let data = self
                .flat_data(&inode, start, self.data.len())
                .with_context(context)?;
            tree.children = self
                .children(&data, nid, parent, path)
                .with_context(context)?;
        }
        Ok(tree)
    }

    /// Returns the inode and its byte offset.
    fn inode(&self, nid: u64) -> Result<(ErofsInode<'a>, usize)> {
        let start = usize::try_from(nid)
            .ok()
            .and_then(|nid| nid.checked_mul(EROFS_SLOTSIZE as usize))
            .and_then(|offset| offset.checked_add(self.meta_start))
            .filter(|&start| start < self.data.len())
            .ok_or_else(|| anyhow!("inode {nid} is outside the bootstrap"))?;
        let inode =
            ErofsInode::from_bytes(&self.data[start..]).with_context(|| format!("inode {nid}"))?;
        Ok((inode, start))
    }

    /// Bytes `start..start + len` of the bootstrap.
    fn bytes(&self, start: usize, len: usize) -> Result<&'a [u8]> {
        start
            .checked_add(len)
            .and_then(|end| self.data.get(start..end))
            .ok_or_else(|| anyhow!("{len} bytes at {start:#x} are outside the bootstrap"))
    }

    /// Data of a directory or symlink of at most `max` bytes.
    fn flat_data(&self, inode: &ErofsInode, start: usize, max: usize) -> Result<Cow<'a, [u8]>> {
        let size = usize::try_from(inode.size())
            .ok()
            .filter(|&size| size <= max)
            .ok_or_else(|| anyhow!("{} bytes of inline data are too many", inode.size()))?;
        let blocks_at = usize::try_from(inode.startblk())?
            .checked_mul(BLOCK)
            .context("block address overflow")?;
        match inode.data_layout() {
            EROFS_INODE_FLAT_PLAIN => Ok(Cow::Borrowed(self.bytes(blocks_at, size)?)),
            EROFS_INODE_FLAT_INLINE => {
                let tail = size % BLOCK;
                let tail_at = start + inode.header_size() + inode.xattr_size();
                ensure!(
                    tail_at % BLOCK + tail <= BLOCK,
                    "the inline data crosses a block"
                );
                let tail = self.bytes(tail_at, tail)?;
                if tail.len() == size {
                    return Ok(Cow::Borrowed(tail));
                }
                let blocks = self.bytes(blocks_at, size - tail.len())?;
                Ok(Cow::Owned([blocks, tail].concat()))
            }
            layout => bail!("unsupported data layout {layout}"),
        }
    }

    fn children(&mut self, data: &[u8], nid: u64, parent: u64, path: &Path) -> Result<Vec<Tree>> {
        let mut children = Vec::new();
        let mut last: Option<&[u8]> = None;
        let mut dots = 0;
        for block in data.chunks(BLOCK) {
            let first = ErofsDirent::from_bytes(block)?;
            let names_at = usize::from(first.nameoff());
            ensure!(
                names_at >= EROFS_DIRENT_SIZE
                    && names_at.is_multiple_of(EROFS_DIRENT_SIZE)
                    && names_at <= block.len(),
                "malformed directory block"
            );
            let entry = |i| ErofsDirent::from_bytes(&block[i * EROFS_DIRENT_SIZE..names_at]);
            let count = names_at / EROFS_DIRENT_SIZE;
            for i in 0..count {
                let dirent = entry(i)?;
                let from = usize::from(dirent.nameoff());
                let name = if i + 1 < count {
                    block.get(from..usize::from(entry(i + 1)?.nameoff()))
                } else {
                    // The last name ends at a NUL or at the end of the block.
                    block
                        .get(from..)
                        .and_then(|name| name.split(|&b| b == 0).next())
                };
                let name = name.context("a directory entry has its name outside the block")?;
                ensure!(
                    (1..=MAX_NAME).contains(&name.len())
                        && !name.contains(&0)
                        && !name.contains(&b'/'),
                    "malformed name {:?}",
                    String::from_utf8_lossy(name)
                );
                // The kernel looks names up by bisection, and so does `Tree`.
                ensure!(
                    last.is_none_or(|last| last < name),
                    "the entry {:?} is out of order",
                    String::from_utf8_lossy(name)
                );
                last = Some(name);
                self.dirent_bytes += EROFS_DIRENT_SIZE + name.len();
                ensure!(
                    self.dirent_bytes <= self.data.len(),
                    "directories share their entries"
                );
                if name == b"." || name == b".." {
                    let expected = if name == b"." { nid } else { parent };
                    ensure!(
                        dirent.nid() == expected,
                        "the entry {:?} names inode {}, not {expected}",
                        String::from_utf8_lossy(name),
                        dirent.nid()
                    );
                    dots += 1;
                    continue;
                }
                let path = path.join(OsStr::from_bytes(name));
                // Also bounds the recursion.
                ensure!(
                    path.as_os_str().len() < PATH_MAX,
                    "a path is longer than {} bytes",
                    PATH_MAX
                );
                children.push(self.entry(dirent.nid(), nid, Some(dirent.file_type()), &path)?);
            }
        }
        ensure!(dots == 2, "the directory lacks its `.` or `..` entry");
        Ok(children)
    }

    fn node(&mut self, nid: u64, inode: &ErofsInode, start: usize, path: &Path) -> Result<Node> {
        let (xattrs, implicit) = self.xattrs(inode, start, path == Path::new("/"))?;
        let mode = u32::from(inode.mode());
        let mut chunks = Arc::default();
        let mut symlink = None;
        let mut rdev = 0;
        let mut flags = RafsInodeFlags::default();
        match mode & crate::mode_bits(libc::S_IFMT) {
            m if m == crate::mode_bits(libc::S_IFDIR) => {}
            m if m == crate::mode_bits(libc::S_IFREG) => {
                chunks = match self.files.get(&nid) {
                    Some(chunks) => Arc::clone(chunks),
                    None => {
                        let chunks = Arc::new(self.chunks(inode, start)?);
                        self.files.insert(nid, Arc::clone(&chunks));
                        chunks
                    }
                };
            }
            m if m == crate::mode_bits(libc::S_IFLNK) => {
                let target = self.flat_data(inode, start, PATH_MAX - 1)?;
                ensure!(
                    !target.is_empty() && !target.contains(&0),
                    "malformed symlink target"
                );
                self.others.insert(nid);
                flags |= RafsInodeFlags::SYMLINK;
                symlink = Some(OsStr::from_bytes(&target).to_os_string());
            }
            m if [libc::S_IFCHR, libc::S_IFBLK, libc::S_IFIFO, libc::S_IFSOCK]
                .into_iter()
                .any(|t| crate::mode_bits(t) == m) =>
            {
                self.others.insert(nid);
                if m == crate::mode_bits(libc::S_IFCHR) || m == crate::mode_bits(libc::S_IFBLK) {
                    rdev = inode.rdev();
                }
            }
            m => bail!("unknown file type {m:#o}"),
        }

        let name_size = path.file_name().map_or(1, OsStr::len) as u16;
        let mut wrapper = InodeWrapper::V6(RafsV6Inode {
            i_ino: nid,
            i_uid: inode.uid(),
            i_gid: inode.gid(),
            i_projid: 0,
            i_mode: mode,
            i_size: inode.size(),
            i_blocks: 0,
            i_flags: flags,
            i_nlink: inode.nlink(),
            i_child_count: 0,
            i_name_size: name_size,
            i_symlink_size: symlink.as_ref().map_or(0, |s| s.len() as u16),
            i_rdev: rdev,
            i_mtime_nsec: inode.mtime_nsec(self.fixed_nsec),
            i_mtime: inode.mtime(self.epoch),
        });
        wrapper.set_has_xattr(!xattrs.is_empty());
        wrapper.set_implicit_dir(implicit);
        let source = PathBuf::from("/");
        let info = NodeInfo {
            explicit_uidgid: true,
            src_dev: u64::MAX,
            src_ino: nid,
            rdev: u64::from(rdev),
            path: path.to_path_buf(),
            target: path.to_path_buf(),
            target_vec: Node::generate_target_vec(path),
            source,
            symlink,
            xattrs,
            v6_force_extended_inode: false,
        };
        let mut node = Node::new(wrapper, info, self.layer_idx);
        node.overlay = Overlay::UpperAddition;
        node.v3_chunks = chunks;
        Ok(node)
    }

    /// Returns the image's xattrs and whether the inode is a directory its layer only implies.
    fn xattrs(
        &mut self,
        inode: &ErofsInode,
        start: usize,
        is_root: bool,
    ) -> Result<(RafsXAttrs, bool)> {
        let mut xattrs = RafsXAttrs::new();
        let mut implicit = false;
        let len = inode.xattr_size();
        if len == 0 {
            return Ok((xattrs, implicit));
        }
        self.xattr_bytes += len;
        ensure!(
            self.xattr_bytes <= RAFS_MAX_METADATA_SIZE,
            "the xattrs of all files exceed {RAFS_MAX_METADATA_SIZE} bytes"
        );
        let mut rest = self.bytes(start + inode.header_size(), len)?;
        // Byte 4 of the ibody header counts references to shared xattrs.
        ensure!(rest[4] == 0, "shared xattrs are not supported");
        rest = &rest[EROFS_XATTR_IBODY_HEADER_SIZE..];
        while !rest.is_empty() {
            ensure!(
                rest.len() >= EROFS_XATTR_ENTRY_HEADER_SIZE,
                "truncated xattr entry"
            );
            let (header, body) = rest.split_at(EROFS_XATTR_ENTRY_HEADER_SIZE);
            let name_len = usize::from(header[0]);
            let value_len = usize::from(u16::from_le_bytes([header[2], header[3]]));
            ensure!(
                body.len() >= name_len + value_len,
                "an xattr exceeds its inode"
            );
            let entry = XattrEntry {
                name_index: header[1],
                suffix: body[..name_len].to_vec(),
                value: body[name_len..name_len + value_len].to_vec(),
            };
            // The entries are padded to 4 bytes and so is the ibody.
            rest = rest.get(entry.size()..).context("truncated xattr entry")?;
            if entry.is_nydus() {
                if entry.is_nydus_merge_dir_implicit() {
                    implicit = true;
                } else if entry.is_nydus_merge() {
                    self.foreign_markers = true;
                } else if is_root && entry.is_nydus_prefetch_blobs() {
                    self.prefetch = self.prefetch_devices(&entry.value)?;
                }
                continue;
            }
            let name = entry.name();
            // An unknown prefix leaves the bare suffix as the name, which `add` refuses.
            xattrs
                .add(OsStr::from_bytes(&name).to_os_string(), entry.value)
                .with_context(|| format!("xattr {:?}", String::from_utf8_lossy(&name)))?;
        }
        Ok((xattrs, implicit))
    }

    fn prefetch_devices(&self, value: &[u8]) -> Result<Vec<u16>> {
        std::str::from_utf8(value)?
            .split(',')
            .map(|index| {
                index
                    .parse()
                    .ok()
                    .filter(|index| (1..=self.device_count).contains(index))
                    .ok_or_else(|| anyhow!("the prefetch list names the device {index:?}"))
            })
            .collect()
    }

    fn chunks(&self, inode: &ErofsInode, start: usize) -> Result<FileChunks> {
        let size = inode.size();
        // An empty file has no data in any layout.
        if size == 0 && inode.data_layout() != EROFS_INODE_CHUNK_BASED {
            return Ok(FileChunks::default());
        }
        ensure!(
            inode.data_layout() == EROFS_INODE_CHUNK_BASED,
            "regular files with data layout {} are not supported",
            inode.data_layout()
        );
        let bits = inode.chunk_format().chunk_bits(u32::from(EROFS_BLKSZBITS));
        let count = size.div_ceil(1u64 << bits);
        let at = (start + inode.header_size() + inode.xattr_size())
            .next_multiple_of(EROFS_CHUNK_INDEX_SIZE);
        let len = usize::try_from(count)?
            .checked_mul(EROFS_CHUNK_INDEX_SIZE)
            .context("chunk count overflow")?;
        let addrs = self
            .bytes(at, len)?
            .chunks_exact(EROFS_CHUNK_INDEX_SIZE)
            .map(|index| {
                let addr = ErofsChunkIndex::from_bytes(index)?.addr();
                ensure!(
                    addr.is_hole() || (1..=self.device_count).contains(&addr.device_id),
                    "a chunk is on the unknown device {}",
                    addr.device_id
                );
                Ok(addr)
            })
            .collect::<Result<_>>()?;
        Ok(FileChunks { bits, addrs })
    }
}
