// Copyright 2020-2021 Ant Group. All rights reserved.
// Copyright (C) 2020-2021 Alibaba Cloud. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

use std::collections::HashMap;
use std::convert::{TryFrom, TryInto};
use std::ffi::{OsStr, OsString};
use std::fmt::Debug;
use std::io::Read;
use std::mem::size_of;
use std::ops::Range;
use std::os::unix::ffi::OsStrExt;
use std::str::FromStr;
use std::sync::{Arc, LazyLock};

use nydus_storage::device::{BlobFeatures, BlobInfo};
use nydus_storage::meta::{
    BlobChunkInfoV1Ondisk, BlobChunkInfoV2Ondisk, BlobCompressionContextHeader,
};
use nydus_storage::{RAFS_MAX_CHUNK_SIZE, RAFS_MAX_CHUNKS_PER_BLOB};
use nydus_utils::crypt::{self, Cipher, CipherContext};
use nydus_utils::{ByteSize, compress, digest, round_up};

use crate::metadata::inode::InodeWrapper;
use crate::metadata::layout::v5::RafsV5ChunkInfo;
use crate::metadata::layout::{MetaRange, RafsXAttrs};
use crate::metadata::{Inode, RafsBlobExtraInfo, RafsStore, RafsSuperFlags, RafsSuperMeta};
use crate::{
    RafsError, RafsIoReader, RafsIoWrite, RafsResult, impl_bootstrap_converter,
    impl_pub_getter_setter,
};

/// EROFS metadata slot size.
pub const EROFS_INODE_SLOT_SIZE: usize = 1 << EROFS_INODE_SLOT_BITS;
/// Bits of EROFS logical block size (4 KiB).
pub const EROFS_BLOCK_BITS_12: u8 = 12;
/// EROFS logical block size (4 KiB), legacy alias retained for compatibility.
pub const EROFS_BLOCK_SIZE_4096: u64 = 1u64 << EROFS_BLOCK_BITS_12;
/// Bits of EROFS logical block size (512 B), used in tarfs mode.
pub const EROFS_BLOCK_BITS_9: u8 = 9;
/// EROFS logical block size (512 B).
pub const EROFS_BLOCK_SIZE_512: u64 = 1u64 << EROFS_BLOCK_BITS_9;
/// Bits of EROFS logical block size (16 KiB), the page size of e.g. Apple Silicon and
/// Raspberry Pi 5 configured with 16 KiB pages.
pub const EROFS_BLOCK_BITS_14: u8 = 14;
/// EROFS logical block size (16 KiB).
pub const EROFS_BLOCK_SIZE_16384: u64 = 1u64 << EROFS_BLOCK_BITS_14;
/// Bits of EROFS logical block size (64 KiB), required for hosts with 64 KiB pages
/// (e.g. some aarch64 / ppc64le distributions).
pub const EROFS_BLOCK_BITS_16: u8 = 16;
/// EROFS logical block size (64 KiB).
pub const EROFS_BLOCK_SIZE_65536: u64 = 1u64 << EROFS_BLOCK_BITS_16;

/// Convert an EROFS `s_blkszbits` value to its byte block size.
///
/// Returns `None` for unsupported bit values. The kernel EROFS driver mounts block sizes up to
/// the host page size and rejects larger ones, so 4 KiB mounts on every host and a bootstrap
/// built for a specific host may use that host's page size.
#[inline]
pub fn block_size_from_bits(bits: u8) -> Option<u64> {
    match bits {
        EROFS_BLOCK_BITS_9 => Some(EROFS_BLOCK_SIZE_512),
        EROFS_BLOCK_BITS_12 => Some(EROFS_BLOCK_SIZE_4096),
        EROFS_BLOCK_BITS_14 => Some(EROFS_BLOCK_SIZE_16384),
        EROFS_BLOCK_BITS_16 => Some(EROFS_BLOCK_SIZE_65536),
        _ => None,
    }
}

/// Convert a byte block size back to its EROFS `s_blkszbits` encoding.
#[inline]
pub fn block_bits_from_size(size: u64) -> Option<u8> {
    match size {
        EROFS_BLOCK_SIZE_512 => Some(EROFS_BLOCK_BITS_9),
        EROFS_BLOCK_SIZE_4096 => Some(EROFS_BLOCK_BITS_12),
        EROFS_BLOCK_SIZE_16384 => Some(EROFS_BLOCK_BITS_14),
        EROFS_BLOCK_SIZE_65536 => Some(EROFS_BLOCK_BITS_16),
        _ => None,
    }
}

/// Offset of EROFS super block.
pub const EROFS_SUPER_OFFSET: u16 = 1024;
/// Size of EROFS super block.
pub const EROFS_SUPER_BLOCK_SIZE: u16 = 128;
/// Image offset of the superblock's 16-byte `s_uuid`.
///
/// overlayfs records a copied-up file's origin as the lower filesystem's uuid plus an EROFS file
/// handle (a nid), so the builder makes the uuid unique per image: the first 16 bytes of the
/// SHA-256 of the image rendered with an all-zero uuid.
pub const EROFS_SUPER_UUID_OFFSET: u64 =
    EROFS_SUPER_OFFSET as u64 + std::mem::offset_of!(RafsV6SuperBlock, s_uuid) as u64;
/// Size of extended super block, used for rafs v6 specific fields
pub const EROFS_EXT_SUPER_BLOCK_SIZE: u16 = 256;
/// EROFS device table offset.
pub const EROFS_DEVTABLE_OFFSET: u16 =
    EROFS_SUPER_OFFSET + EROFS_SUPER_BLOCK_SIZE + EROFS_EXT_SUPER_BLOCK_SIZE;

/// Offseet for inode format flags: compact or extended.
pub const EROFS_I_VERSION_BIT: u16 = 0;
/// Number of bits for inode format flags.
pub const EROFS_I_VERSION_BITS: u16 = 1;
/// 32-byte on-disk inode
pub const EROFS_INODE_LAYOUT_COMPACT: u16 = 0;
/// 64-byte on-disk inode
pub const EROFS_INODE_LAYOUT_EXTENDED: u16 = 1;
/// Number of bits for inode data layout.
pub const EROFS_I_DATALAYOUT_BITS: u16 = 3;
/// EROFS plain inode.
pub const EROFS_INODE_FLAT_PLAIN: u16 = 0;
/// EROFS inline inode.
pub const EROFS_INODE_FLAT_INLINE: u16 = 2;
/// EROFS chunked inode.
pub const EROFS_INODE_CHUNK_BASED: u16 = 4;

// Magic number for EROFS super block.
const EROFS_SUPER_MAGIC_V1: u32 = 0xE0F5_E1E2;
// Bits of EROFS metadata slot size.
const EROFS_INODE_SLOT_BITS: u8 = 5;
// Bit flag indicating whether the inode is chunked or not.
pub(crate) const EROFS_CHUNK_FORMAT_INDEXES_FLAG: u16 = 0x0020;
// Encoded chunk size (log2(chunk_size) - EROFS_BLOCK_BITS).
pub(crate) const EROFS_CHUNK_FORMAT_SIZE_MASK: u16 = 0x001F;

/// Checksum of superblock, compatible with EROFS versions prior to Linux kernel 5.5.
#[allow(dead_code)]
const EROFS_FEATURE_COMPAT_SB_CHKSUM: u32 = 0x0000_0001;
/// Rafs v6 specific metadata, compatible with EROFS versions since Linux kernel 5.16.
const EROFS_FEATURE_COMPAT_RAFS_V6: u32 = 0x4000_0000;
/// Chunked inode, incompatible with EROFS versions prior to Linux kernel 5.15.
const EROFS_FEATURE_INCOMPAT_CHUNKED_FILE: u32 = 0x0000_0004;
/// Multi-devices, incompatible with EROFS versions prior to Linux kernel 5.16.
const EROFS_FEATURE_INCOMPAT_DEVICE_TABLE: u32 = 0x0000_0008;
/// Long xattr name prefixes are stored plainly on the primary device at `xattr_prefix_start * 4`.
const EROFS_FEATURE_COMPAT_PLAIN_XATTR_PFX: u32 = 0x0000_0010;
/// Regular files carry a content fingerprint xattr for page cache sharing (`inode_share`, 7.0+).
const EROFS_FEATURE_COMPAT_ISHARE_XATTRS: u32 = 0x0000_0020;
/// Xattr name index flag: the low 7 bits select an entry of the long prefix table.
const EROFS_XATTR_LONG_PREFIX: u8 = 0x80;
// Byte offsets inside `s_reserved` of the EROFS superblock fields that follow `devt_slotoff`.
const SB_RESERVED_XATTR_PREFIX_COUNT: usize = 1;
const SB_RESERVED_XATTR_PREFIX_START: usize = 2;
const SB_RESERVED_ISHARE_XATTR_PREFIX_ID: usize = 15;

/// In-memory name of the hidden xattr holding an inode's page cache sharing fingerprint.
///
/// It has no xattr namespace, so `RafsXAttrs::add` can never accept it from a source image, and on
/// disk it is the long prefix with index 0 of the image's prefix table (`EROFS_XATTR_LONG_PREFIX`).
/// The kernel keys shared inodes by the xattr value alone, not its name: what keeps fingerprints
/// of different schemes apart is the scheme tag hashed into [`ishare_fingerprint`].
pub const RAFSV6_ISHARE_XATTR_NAME: &str = "nydus.fingerprint.v2";

/// The page cache sharing fingerprint of a regular file of `size` bytes whose data is `chunks`, in
/// file order, each as its uncompressed size and its content digest under `digester`, the
/// algorithm fills of the chunk are validated with.
///
/// A SHA-256 over a scheme tag, the digest algorithm, the file size and each chunk's size and
/// digest: equal fingerprints mean equal chunk digest sequences under one algorithm, so equal
/// content wherever every chunk's bytes are checked against its digest. `None` for an empty
/// file, a chunk without a digest (all zero), or chunks that do not cover the file end to end:
/// such a file is not identified by its chunks and must not share.
///
/// A change to what this computes must bump `kernel_layout::NODE_VIEW_FORMAT`.
pub fn ishare_fingerprint(
    digester: digest::Algorithm,
    size: u64,
    chunks: impl IntoIterator<Item = (u32, [u8; 32])>,
) -> Option<[u8; 32]> {
    use nydus_utils::digest::DigestHasher;

    if size == 0 {
        return None;
    }
    let mut hasher = digest::RafsDigest::hasher(digest::Algorithm::Sha256);
    hasher.digest_update(b"nydus-rafs-chunks-v2\0");
    hasher.digest_update(&(digester as u32).to_le_bytes());
    hasher.digest_update(&size.to_le_bytes());
    let mut covered = 0u64;
    for (chunk_size, id) in chunks {
        if id == [0u8; 32] {
            return None;
        }
        covered += chunk_size as u64;
        hasher.digest_update(&chunk_size.to_le_bytes());
        hasher.digest_update(&id);
    }
    (covered == size).then(|| hasher.digest_finalize().data)
}

/// Size of SHA256 digest string.
const BLOB_SHA256_LEN: usize = 64;
const BLOB_MAX_SIZE_UNCOMPRESSED: u64 = 1u64 << 44;
const BLOB_MAX_SIZE_COMPRESSED: u64 = 1u64 << 40;

/// RAFS v6 superblock on-disk format, 128 bytes.
///
/// The structure is designed to be compatible with EROFS superblock, so the in kernel EROFS file
/// system driver could be used to mount a RAFS v6 image.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RafsV6SuperBlock {
    /// File system magic number
    s_magic: u32,
    /// Crc32 checksum of the superblock, ignored by Rafs v6.
    s_checksum: u32,
    /// Compatible filesystem features.
    s_feature_compat: u32,
    /// Bits of block size, 4K or 512 bytes.
    s_blkszbits: u8,
    /// Number of extended superblock slots, ignored by Rafs v6.
    /// `superblock size = 128(size of RafsV6SuperBlock) + s_extslots * 16`.
    s_extslots: u8,
    /// Nid of the root directory.
    /// `root inode offset = s_meta_blkaddr * 4096 + s_root_nid * 32`.
    s_root_nid: u16,
    /// Total valid ino #
    s_inos: u64,
    /// Timestamp of filesystem creation.
    s_build_time: u64,
    /// Timestamp of filesystem creation.
    s_build_time_nsec: u32,
    /// Total size of file system in blocks, used for statfs
    s_blocks: u32,
    /// Start block address of the metadata area.
    s_meta_blkaddr: u32,
    /// Start block address of the shared xattr area.
    s_xattr_blkaddr: u32,
    /// 128-bit uuid for volume
    s_uuid: [u8; 16],
    /// Volume name.
    s_volume_name: [u8; 16],
    /// Incompatible filesystem feature flags.
    s_feature_incompat: u32,
    /// A union of `u16` for miscellaneous usage.
    s_u: u16,
    /// # of devices besides the primary device.
    s_extra_devices: u16,
    /// Offset of the device table, `startoff = s_devt_slotoff * 128`.
    s_devt_slotoff: u16,
    /// Padding.
    s_reserved: [u8; 38],
}

impl_bootstrap_converter!(RafsV6SuperBlock);

impl RafsV6SuperBlock {
    /// Create a new instance of `RafsV6SuperBlock`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Load a `RafsV6SuperBlock` from a reader.
    pub fn load(&mut self, r: &mut RafsIoReader) -> RafsResult<()> {
        let mut buf1 = [0u8; EROFS_SUPER_OFFSET as usize];

        r.read_exact(&mut buf1)?;
        Ok(r.read_exact(self.as_mut())?)
    }

    /// Validate the Rafs v6 super block, returning its block size.
    pub fn validate(&self, meta_size: u64) -> RafsResult<u64> {
        let block_size = block_size_from_bits(self.s_blkszbits).ok_or_else(|| {
            RafsError::InvalidMetadata(format!(
                "unsupported block size bits {} in Rafsv6 superblock",
                self.s_blkszbits
            ))
        })?;
        if meta_size < block_size {
            return Err(RafsError::InvalidMetadata(format!(
                "invalid Rafs v6 metadata size: {}",
                meta_size
            )));
        }
        if meta_size & (block_size - 1) != 0 {
            return Err(RafsError::InvalidMetadata(format!(
                "invalid Rafs v6 metadata size: bootstrap size {} is not aligned",
                meta_size
            )));
        }
        let meta_addr = u32::from_le(self.s_meta_blkaddr) as u64 * block_size;
        if meta_addr > meta_size {
            return Err(RafsError::InvalidMetadata(format!(
                "invalid Rafs v6 meta block address 0x{:x}, meta file size 0x{:x}",
                meta_addr, meta_size
            )));
        }

        if u32::from_le(self.s_magic) != EROFS_SUPER_MAGIC_V1 {
            return Err(RafsError::InvalidMetadata(format!(
                "invalid EROFS magic number 0x{:x} in Rafsv6 superblock",
                u32::from_le(self.s_magic)
            )));
        }

        if self.s_checksum != 0 {
            return Err(RafsError::InvalidMetadata(format!(
                "invalid checksum {} in Rafsv6 superblock",
                u32::from_le(self.s_checksum)
            )));
        }

        if self.s_extslots != 0 {
            return Err(RafsError::InvalidMetadata(
                "invalid extended slots in Rafsv6 superblock".to_string(),
            ));
        }

        if self.s_inos == 0 {
            return Err(RafsError::InvalidMetadata(
                "invalid inode number in Rafsv6 superblock".to_string(),
            ));
        }

        if self.s_u != 0 {
            return Err(RafsError::InvalidMetadata(
                "invalid union field in Rafsv6 superblock".to_string(),
            ));
        }

        if self.s_reserved[SB_RESERVED_XATTR_PREFIX_COUNT] > 1 {
            return Err(RafsError::InvalidMetadata(
                "unsupported long xattr prefix count in Rafsv6 superblock".to_string(),
            ));
        }

        if self.s_xattr_blkaddr != 0 {
            return Err(RafsError::InvalidMetadata(
                "unsupported shared extended attribute namespace in Rafsv6 superblock".to_string(),
            ));
        }

        // There's a bug in old RAFS v6 images, which has set s_blocks to a fixed value 4096.
        if self.s_extra_devices == 0 && self.s_blocks != 0 && u32::from_le(self.s_blocks) != 4096 {
            warn!(
                "rafs v6 extra devices {}, blocks {}",
                self.s_extra_devices, self.s_blocks
            );
            return Err(RafsError::InvalidMetadata(
                "invalid extra device count in Rafsv6 superblock".to_string(),
            ));
        }

        if self.device_table_offset() != EROFS_DEVTABLE_OFFSET as u64 {
            return Err(RafsError::InvalidMetadata(format!(
                "invalid device table slot offset {} in Rafsv6 superblock",
                u16::from_le(self.s_devt_slotoff)
            )));
        }
        let devtable_end = self.device_table_end();
        if devtable_end > meta_size {
            return Err(RafsError::InvalidMetadata(format!(
                "invalid device table slot count {} in Rafsv6 superblock",
                u16::from_le(self.s_extra_devices)
            )));
        }
        // Inodes live at `meta_addr + 32 * nid`, so a metadata area starting inside the
        // superblocks or device slots would parse them as inodes. The builder puts the area at
        // block 0 only in images without devices or metadata tables.
        let root_offset = meta_addr + self.root_nid() as u64 * EROFS_INODE_SLOT_SIZE as u64;
        if (meta_addr < devtable_end && !(meta_addr == 0 && self.s_extra_devices == 0))
            || root_offset < rafsv6_inode_area_start(meta_addr, devtable_end)
        {
            return Err(RafsError::InvalidMetadata(format!(
                "Rafs v6 meta block address 0x{:x} / root inode 0x{:x} overlap the device table ending at 0x{:x}",
                meta_addr, root_offset, devtable_end
            )));
        }

        // s_build_time may be used as compact_inode's timestamp in the future.
        // if u64::from_le(self.s_build_time) != 0 || u32::from_le(self.s_build_time_nsec) != 0 {
        //     return Err(RafsError::InvalidMetadata("invalid build time in Rafsv6 superblock".to_string()));
        // }

        if u32::from_le(self.s_feature_incompat)
            != EROFS_FEATURE_INCOMPAT_CHUNKED_FILE | EROFS_FEATURE_INCOMPAT_DEVICE_TABLE
        {
            return Err(RafsError::InvalidMetadata(
                "invalid incompatible feature bits in Rafsv6 superblock".to_string(),
            ));
        }

        if u32::from_le(self.s_feature_compat) & EROFS_FEATURE_COMPAT_RAFS_V6
            != EROFS_FEATURE_COMPAT_RAFS_V6
        {
            return Err(RafsError::InvalidMetadata(
                "invalid compatible feature bits in Rafsv6 superblock".to_string(),
            ));
        }

        Ok(block_size)
    }

    /// Check whether it's super block for Rafs v6.
    pub fn is_rafs_v6(&self) -> bool {
        self.magic() == EROFS_SUPER_MAGIC_V1
    }

    /// Set number of inodes.
    pub fn set_inos(&mut self, inos: u64) {
        self.s_inos = inos.to_le();
    }

    /// Get total inodes count of this Rafs
    pub fn inodes_count(&self) -> u64 {
        u64::from_le(self.s_inos)
    }

    /// Set number of logical blocks.
    pub fn set_blocks(&mut self, blocks: u32) {
        self.s_blocks = blocks.to_le();
    }

    /// Get root nid.
    pub fn root_nid(&self) -> u16 {
        u16::from_le(self.s_root_nid)
    }

    /// Set EROFS root nid.
    pub fn set_root_nid(&mut self, nid: u16) {
        self.s_root_nid = nid.to_le();
    }

    /// Get meta block address.
    pub fn meta_addr(&self) -> u32 {
        u32::from_le(self.s_meta_blkaddr)
    }

    /// Set EROFS meta block address.
    pub fn set_meta_addr(&mut self, meta_addr: u64) {
        match block_size_from_bits(self.s_blkszbits) {
            Some(block_size) => {
                assert!((meta_addr / block_size) <= u32::MAX as u64);
                self.s_meta_blkaddr = u32::to_le((meta_addr / block_size) as u32);
            }
            None => error!("v6: unsupported block bits {}", self.s_blkszbits),
        }
    }

    /// Get the filesystem block size in bytes, derived from `s_blkszbits`.
    ///
    /// Returns `None` if the superblock encodes an unsupported block size; callers
    /// should treat that as a corrupt/unsupported image.
    #[inline]
    pub fn block_size(&self) -> Option<u64> {
        block_size_from_bits(self.s_blkszbits)
    }

    /// Get the raw `s_blkszbits` field (12 = 4 KiB, 14 = 16 KiB, 16 = 64 KiB, 9 = 512 B).
    #[inline]
    pub fn blkszbits(&self) -> u8 {
        self.s_blkszbits
    }

    /// Get device table offset.
    pub fn device_table_offset(&self) -> u64 {
        u16::from_le(self.s_devt_slotoff) as u64 * size_of::<RafsV6Device>() as u64
    }

    /// Get the offset just past the device table.
    pub fn device_table_end(&self) -> u64 {
        self.device_table_offset() + self.extra_devices() as u64 * size_of::<RafsV6Device>() as u64
    }

    /// Set bits of block size. Panics if `block_bits` does not encode a supported
    /// EROFS block size (see `block_size_from_bits`).
    pub fn set_block_bits(&mut self, block_bits: u8) {
        assert!(
            block_size_from_bits(block_bits).is_some(),
            "unsupported EROFS block size bits {}",
            block_bits
        );
        self.s_blkszbits = block_bits;
    }

    impl_pub_getter_setter!(magic, set_magic, s_magic, u32);
    impl_pub_getter_setter!(extra_devices, set_extra_devices, s_extra_devices, u16);

    /// Declare a one-entry long xattr prefix table at byte offset `table_offset` of the bootstrap
    /// and make its entry the inode fingerprint xattr the kernel's `inode_share` mode reads.
    pub fn set_ishare_xattr_prefix(&mut self, table_offset: u64) -> RafsResult<()> {
        if !table_offset.is_multiple_of(4) || table_offset >> 2 > u32::MAX as u64 {
            return Err(RafsError::InvalidMetadata(format!(
                "invalid xattr prefix table offset 0x{table_offset:x}"
            )));
        }
        let start = ((table_offset >> 2) as u32).to_le_bytes();
        self.s_reserved[SB_RESERVED_XATTR_PREFIX_COUNT] = 1;
        self.s_reserved[SB_RESERVED_XATTR_PREFIX_START..SB_RESERVED_XATTR_PREFIX_START + 4]
            .copy_from_slice(&start);
        self.s_reserved[SB_RESERVED_ISHARE_XATTR_PREFIX_ID] = 0;
        let compat = u32::from_le(self.s_feature_compat)
            | EROFS_FEATURE_COMPAT_PLAIN_XATTR_PFX
            | EROFS_FEATURE_COMPAT_ISHARE_XATTRS;
        self.s_feature_compat = compat.to_le();
        Ok(())
    }

    /// Offset of the long xattr prefix table, if the image has one. `validate` admits at most
    /// one entry, as the builder writes.
    pub fn xattr_prefix_table_offset(&self) -> Option<u64> {
        if self.s_reserved[SB_RESERVED_XATTR_PREFIX_COUNT] == 0 {
            return None;
        }
        let mut start = [0u8; 4];
        start.copy_from_slice(
            &self.s_reserved[SB_RESERVED_XATTR_PREFIX_START..SB_RESERVED_XATTR_PREFIX_START + 4],
        );
        Some(u32::from_le_bytes(start) as u64 * 4)
    }

    /// Size of the long xattr prefix table as the kernel reads it: its single entry's stored
    /// `__le16` length plus the length field itself, 0 without a table. `meta_size` is the size
    /// of the bootstrap `r` reads.
    pub fn load_xattr_prefix_table_size(
        &self,
        r: &mut RafsIoReader,
        meta_size: u64,
    ) -> RafsResult<u64> {
        let Some(offset) = self.xattr_prefix_table_offset() else {
            return Ok(0);
        };
        if offset.checked_add(2).is_none_or(|end| end > meta_size) {
            return Err(RafsError::InvalidMetadata(format!(
                "Rafs v6 xattr prefix table offset 0x{offset:x} lies past the bootstrap end 0x{meta_size:x}"
            )));
        }
        let mut len = [0u8; 2];
        r.seek_to_offset(offset)?;
        r.read_exact(&mut len)?;
        Ok(2 + u16::from_le_bytes(len) as u64)
    }

    /// Whether the long xattr prefix table is stored plainly on the primary device, where the
    /// superblock's `xattr_prefix_start` points.
    pub fn has_plain_xattr_prefixes(&self) -> bool {
        u32::from_le(self.s_feature_compat) & EROFS_FEATURE_COMPAT_PLAIN_XATTR_PFX != 0
    }

    /// Number of long xattr prefixes the superblock declares.
    pub fn xattr_prefix_count(&self) -> u8 {
        self.s_reserved[SB_RESERVED_XATTR_PREFIX_COUNT]
    }

    /// Index of the long prefix the kernel reads inode fingerprints under.
    pub fn ishare_xattr_prefix_id(&self) -> u8 {
        self.s_reserved[SB_RESERVED_ISHARE_XATTR_PREFIX_ID]
    }

    /// Whether the image carries inode fingerprints for the kernel's `inode_share` mode.
    pub fn has_ishare_xattrs(&self) -> bool {
        u32::from_le(self.s_feature_compat) & EROFS_FEATURE_COMPAT_ISHARE_XATTRS != 0
    }
}

/// Encode the long xattr prefix table holding [`RAFSV6_ISHARE_XATTR_NAME`]: one record of a
/// `__le16` length, then `erofs_xattr_long_prefix { base_index = 0, infix }`. Base index 0 is no
/// xattr namespace, so the kernel never lists the xattr to user space.
pub fn ishare_xattr_prefix_table() -> Vec<u8> {
    let infix = RAFSV6_ISHARE_XATTR_NAME.as_bytes();
    let mut table = Vec::with_capacity(3 + infix.len());
    table.extend_from_slice(&(1 + infix.len() as u16).to_le_bytes());
    table.push(0);
    table.extend_from_slice(infix);
    table
}

impl RafsStore for RafsV6SuperBlock {
    // This method must be called before RafsV6SuperBlockExt::store(), otherwise data written by
    // RafsV6SuperBlockExt::store() will be overwritten.
    fn store(&self, w: &mut dyn RafsIoWrite) -> RafsResult<usize> {
        debug_assert!(
            ((EROFS_SUPER_OFFSET + EROFS_SUPER_BLOCK_SIZE) as u64) < EROFS_BLOCK_SIZE_4096
        );
        w.write_all(&[0u8; EROFS_SUPER_OFFSET as usize])?;
        w.write_all(self.as_ref())?;
        w.write_all(
            &[0u8; (EROFS_BLOCK_SIZE_4096 as usize
                - (EROFS_SUPER_OFFSET + EROFS_SUPER_BLOCK_SIZE) as usize)],
        )?;

        Ok(EROFS_BLOCK_SIZE_4096 as usize)
    }
}

impl Default for RafsV6SuperBlock {
    fn default() -> Self {
        debug_assert!(size_of::<RafsV6Device>() == 128);
        Self {
            s_magic: u32::to_le(EROFS_SUPER_MAGIC_V1),
            s_checksum: 0,
            s_feature_compat: u32::to_le(EROFS_FEATURE_COMPAT_RAFS_V6),
            s_blkszbits: EROFS_BLOCK_BITS_12,
            s_extslots: 0u8,
            s_root_nid: 0,
            s_inos: 0,
            s_build_time: 0,
            s_build_time_nsec: 0,
            s_blocks: u32::to_le(1),
            s_meta_blkaddr: 0,
            s_xattr_blkaddr: 0,
            s_uuid: [0u8; 16],
            s_volume_name: [0u8; 16],
            s_feature_incompat: u32::to_le(
                EROFS_FEATURE_INCOMPAT_CHUNKED_FILE | EROFS_FEATURE_INCOMPAT_DEVICE_TABLE,
            ),
            s_u: 0,
            s_extra_devices: 0,
            s_devt_slotoff: u16::to_le(EROFS_DEVTABLE_OFFSET / size_of::<RafsV6Device>() as u16),
            s_reserved: [0u8; 38],
        }
    }
}

/// Extended superblock for RAFS v6, 256 bytes
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RafsV6SuperBlockExt {
    /// superblock flags
    s_flags: u64,
    /// offset of blob table
    s_blob_table_offset: u64,
    /// size of blob table
    s_blob_table_size: u32,
    /// chunk size
    s_chunk_size: u32,
    /// offset of chunk table
    s_chunk_table_offset: u64,
    /// size of chunk table
    s_chunk_table_size: u64,
    s_prefetch_table_offset: u64,
    s_prefetch_table_size: u32,
    s_padding: u32,
    /// Absolute offset of the implicit-directory nid table (8-aligned, 0 = none). The table is
    /// nydus-private: the kernel reads only the EROFS superblock.
    s_implicit_dir_table_offset: u64,
    /// Size of the implicit-directory nid table in bytes (multiple of 4, 0 = none).
    s_implicit_dir_table_size: u32,
    /// Reserved
    s_reserved: [u8; 188],
}

impl_bootstrap_converter!(RafsV6SuperBlockExt);

/// A metadata table referenced by the extended superblock, as `RafsV6SuperBlockExt::validate`
/// checks it.
struct MetaTable {
    name: &'static str,
    offset: u64,
    size: u64,
    /// Alignment of `offset`.
    align: u64,
    /// `size` is a multiple of this record size.
    unit: u64,
    /// Whether the builder writes the table before the inode area rather than after it.
    before_inodes: bool,
}

impl RafsV6SuperBlockExt {
    /// Create a new instance `RafsV6SuperBlockExt`.
    pub fn new() -> Self {
        debug_assert!(size_of::<Self>() == 256);
        Self::default()
    }

    /// Load an `RafsV6SuperBlockExt` from a reader.
    pub fn load(&mut self, r: &mut RafsIoReader) -> RafsResult<()> {
        r.seek_to_offset((EROFS_SUPER_OFFSET + EROFS_SUPER_BLOCK_SIZE) as u64)?;
        r.read_exact(self.as_mut())?;
        r.seek_to_offset(EROFS_BLOCK_SIZE_4096)?;

        Ok(())
    }

    /// Offset and size of the prefetch table. Legacy builders left the offset 0 with a non-zero
    /// size in empty filesystems; such a table is absent and reported as `(0, 0)`.
    pub fn prefetch_table(&self) -> (u64, u32) {
        match self.prefetch_table_offset() {
            0 => (0, 0),
            offset => (offset, self.prefetch_table_size()),
        }
    }

    /// Byte range the inodes of a validated image may occupy: from
    /// [`rafsv6_inode_area_start`] up to the first table the builder writes after the inodes,
    /// or the end of the `meta_size` bytes long bootstrap.
    pub fn inode_area(&self, sb: &RafsV6SuperBlock, block_size: u64, meta_size: u64) -> Range<u64> {
        let meta_addr = sb.meta_addr() as u64 * block_size;
        let start = rafsv6_inode_area_start(meta_addr, sb.device_table_end());
        // `validate` rejects a chunk table at offset 0 that has records.
        let chunk_table = (self.chunk_table_offset() != 0).then_some(self.chunk_table_offset());
        let end = [chunk_table, sb.xattr_prefix_table_offset()]
            .into_iter()
            .flatten()
            .fold(meta_size, u64::min);
        start..end
    }

    /// Validate the Rafs v6 extended super block against the primary super block `sb`, the
    /// `block_size` its [`RafsV6SuperBlock::validate`] returned, and the size of its long xattr
    /// prefix table from [`RafsV6SuperBlock::load_xattr_prefix_table_size`].
    pub fn validate(
        &self,
        meta_size: u64,
        sb: &RafsV6SuperBlock,
        block_size: u64,
        xattr_prefix_size: u64,
    ) -> RafsResult<()> {
        let mut flags = self.flags();
        flags &= RafsSuperFlags::COMPRESSION_NONE.bits()
            | RafsSuperFlags::COMPRESSION_LZ4.bits()
            | RafsSuperFlags::COMPRESSION_GZIP.bits()
            | RafsSuperFlags::COMPRESSION_ZSTD.bits();
        if flags.count_ones() != 1 {
            return Err(RafsError::InvalidMetadata(format!(
                "invalid flags {:#x} related to compression algorithm in Rafs v6 extended superblock",
                flags
            )));
        }

        let mut flags = self.flags();
        flags &= RafsSuperFlags::HASH_BLAKE3.bits()
            | RafsSuperFlags::HASH_SHA256.bits()
            | RafsSuperFlags::HASH_KANGAROOTWELVE.bits();
        if flags.count_ones() != 1 {
            return Err(RafsError::InvalidMetadata(format!(
                "invalid flags {:#x} related to digest algorithm in Rafs v6 extended superblock",
                flags
            )));
        }

        let chunk_size = u32::from_le(self.s_chunk_size) as u64;
        if !chunk_size.is_power_of_two()
            || !(block_size..=RAFS_MAX_CHUNK_SIZE).contains(&chunk_size)
        {
            return Err(RafsError::InvalidMetadata(
                "invalid chunk size in Rafs v6 extended superblock".to_string(),
            ));
        }

        // The builder writes one device slot per blob table entry, in the same order.
        let blob_size = self.blob_table_size() as u64;
        let blob_count = blob_size / size_of::<RafsV6Blob>() as u64;
        if blob_count != sb.extra_devices() as u64 {
            return Err(RafsError::InvalidMetadata(format!(
                "Rafs v6 blob table has {} entries but the device table has {} slots",
                blob_count,
                sb.extra_devices()
            )));
        }

        // Layout written by the builder: superblocks and device slots, then the blob, prefetch
        // and implicit-dir tables, then the inode area from `meta_addr`, then the chunk and
        // xattr prefix tables. A later table must start past the root inode at least.
        let devslot_end = sb.device_table_end();
        let meta_addr = sb.meta_addr() as u64 * block_size;
        let root_end = meta_addr + (sb.root_nid() as u64 + 1) * EROFS_INODE_SLOT_SIZE as u64;
        let (prefetch_offset, prefetch_size) = self.prefetch_table();
        let tables = [
            MetaTable {
                name: "blob",
                offset: self.blob_table_offset(),
                size: blob_size,
                align: block_size,
                unit: size_of::<RafsV6Blob>() as u64,
                before_inodes: true,
            },
            MetaTable {
                name: "prefetch",
                offset: prefetch_offset,
                size: prefetch_size as u64,
                align: 8,
                unit: size_of::<u32>() as u64,
                before_inodes: true,
            },
            MetaTable {
                name: "implicit directory",
                offset: self.implicit_dir_table_offset(),
                size: self.implicit_dir_table_size() as u64,
                align: 8,
                unit: size_of::<u32>() as u64,
                before_inodes: true,
            },
            MetaTable {
                name: "chunk",
                offset: self.chunk_table_offset(),
                size: self.chunk_table_size(),
                align: block_size,
                unit: size_of::<RafsV5ChunkInfo>() as u64,
                before_inodes: false,
            },
            MetaTable {
                name: "xattr prefix",
                offset: sb.xattr_prefix_table_offset().unwrap_or(0),
                size: xattr_prefix_size,
                // The kernel reads it at `xattr_prefix_start * 4`.
                align: 4,
                unit: 1,
                before_inodes: false,
            },
        ];

        let invalid = |t: &MetaTable| {
            RafsError::InvalidMetadata(format!(
                "invalid {} table offset 0x{:x}/size 0x{:x} in Rafs v6 extended superblock, device table end 0x{devslot_end:x}, inode area 0x{meta_addr:x}",
                t.name, t.offset, t.size
            ))
        };
        let after_devslots = meta_size
            .checked_sub(devslot_end)
            .and_then(|size| MetaRange::new_unaligned(devslot_end, size))
            .ok_or_else(|| {
                RafsError::InvalidMetadata(format!(
                    "Rafs v6 device table end 0x{devslot_end:x} lies past the bootstrap end 0x{meta_size:x}"
                ))
            })?;
        // The ranges accepted so far, by table index.
        let mut ranges = tables.each_ref().map(|_| None::<MetaRange>);
        for (i, t) in tables.iter().enumerate() {
            if t.offset == 0 && t.size == 0 {
                continue;
            }
            let range = MetaRange::new_unaligned(t.offset, t.size).ok_or_else(|| invalid(t))?;
            // An empty table placed before the inodes may point anywhere past the device table:
            // without blobs the builder leaves the blob table offset after a `meta_addr` of 0.
            let placed = if t.before_inodes {
                t.size == 0 || range.end() <= meta_addr
            } else {
                t.offset >= root_end
            };
            if !t.offset.is_multiple_of(t.align)
                || !t.size.is_multiple_of(t.unit)
                || !range.is_subrange_of(&after_devslots)
                || !placed
            {
                return Err(invalid(t));
            }
            if let Some(other) =
                (0..i).find(|&j| ranges[j].as_ref().is_some_and(|r| r.intersect_with(&range)))
            {
                return Err(RafsError::InvalidMetadata(format!(
                    "{} table intersects with {} table in Rafs v6 extended superblock",
                    t.name, tables[other].name
                )));
            }
            ranges[i] = Some(range);
        }

        Ok(())
    }

    /// Set compression algorithm to handle chunk of the Rafs filesystem.
    pub fn set_compressor(&mut self, compressor: compress::Algorithm) {
        let c: RafsSuperFlags = compressor.into();

        self.s_flags &= !RafsSuperFlags::COMPRESSION_NONE.bits();
        self.s_flags &= !RafsSuperFlags::COMPRESSION_LZ4.bits();
        self.s_flags &= !RafsSuperFlags::COMPRESSION_GZIP.bits();
        self.s_flags &= !RafsSuperFlags::COMPRESSION_ZSTD.bits();
        self.s_flags |= c.bits();
    }

    /// Set the `has_xattr` flag for the RAFS filesystem.
    pub fn set_has_xattr(&mut self) {
        self.s_flags |= RafsSuperFlags::HAS_XATTR.bits();
    }

    /// Enable explicit Uid/Gid feature.
    pub fn set_explicit_uidgid(&mut self) {
        self.s_flags |= RafsSuperFlags::EXPLICIT_UID_GID.bits();
    }

    /// Set flag indicating that chunk digest is inlined in the data blob.
    pub fn set_inlined_chunk_digest(&mut self) {
        self.s_flags |= RafsSuperFlags::INLINED_CHUNK_DIGEST.bits();
    }

    /// Enable `tarfs` mode, which directly use a tar stream/file as RAFS data blob and do not
    /// generate any blob meta data.
    pub fn set_tarfs_mode(&mut self) {
        self.s_flags |= RafsSuperFlags::TARTFS_MODE.bits();
    }

    /// Set message digest algorithm to handle chunk of the Rafs filesystem.
    pub fn set_digester(&mut self, digester: digest::Algorithm) {
        let c: RafsSuperFlags = digester.into();

        self.s_flags &= !RafsSuperFlags::HASH_BLAKE3.bits();
        self.s_flags &= !RafsSuperFlags::HASH_SHA256.bits();
        self.s_flags &= !RafsSuperFlags::HASH_KANGAROOTWELVE.bits();
        self.s_flags |= c.bits();
    }

    /// Set offset and size of chunk information table.
    pub fn set_chunk_table(&mut self, offset: u64, size: u64) {
        self.set_chunk_table_offset(offset);
        self.set_chunk_table_size(size);
    }

    /// Set encryption algorithm to encrypt chunks of the Rafs filesystem.
    pub fn set_cipher(&mut self, cipher: crypt::Algorithm) {
        let c: RafsSuperFlags = cipher.into();

        self.s_flags &= !RafsSuperFlags::ENCRYPTION_NONE.bits();
        self.s_flags &= !RafsSuperFlags::ENCRYPTION_ASE_128_XTS.bits();
        self.s_flags |= c.bits();
    }

    impl_pub_getter_setter!(
        chunk_table_offset,
        set_chunk_table_offset,
        s_chunk_table_offset,
        u64
    );
    impl_pub_getter_setter!(
        chunk_table_size,
        set_chunk_table_size,
        s_chunk_table_size,
        u64
    );
    impl_pub_getter_setter!(chunk_size, set_chunk_size, s_chunk_size, u32);
    impl_pub_getter_setter!(flags, set_flags, s_flags, u64);
    impl_pub_getter_setter!(
        blob_table_offset,
        set_blob_table_offset,
        s_blob_table_offset,
        u64
    );
    impl_pub_getter_setter!(blob_table_size, set_blob_table_size, s_blob_table_size, u32);
    impl_pub_getter_setter!(
        prefetch_table_size,
        set_prefetch_table_size,
        s_prefetch_table_size,
        u32
    );
    impl_pub_getter_setter!(
        prefetch_table_offset,
        set_prefetch_table_offset,
        s_prefetch_table_offset,
        u64
    );
    impl_pub_getter_setter!(
        implicit_dir_table_offset,
        set_implicit_dir_table_offset,
        s_implicit_dir_table_offset,
        u64
    );
    impl_pub_getter_setter!(
        implicit_dir_table_size,
        set_implicit_dir_table_size,
        s_implicit_dir_table_size,
        u32
    );
}

impl RafsStore for RafsV6SuperBlockExt {
    fn store(&self, w: &mut dyn RafsIoWrite) -> RafsResult<usize> {
        w.write_all(self.as_ref())?;
        w.seek_offset(EROFS_BLOCK_SIZE_4096)?;

        Ok(EROFS_BLOCK_SIZE_4096 as usize - (EROFS_SUPER_OFFSET + EROFS_SUPER_BLOCK_SIZE) as usize)
    }
}

impl Default for RafsV6SuperBlockExt {
    fn default() -> Self {
        Self {
            s_flags: 0,
            s_blob_table_offset: 0,
            s_blob_table_size: 0,
            s_chunk_size: 0,
            s_chunk_table_offset: 0,
            s_chunk_table_size: 0,
            s_prefetch_table_offset: 0,
            s_prefetch_table_size: 0,
            s_padding: u32::to_le(0),
            s_implicit_dir_table_offset: 0,
            s_implicit_dir_table_size: 0,
            s_reserved: [0u8; 188],
        }
    }
}

/// Type of EROFS inodes.
#[repr(u8)]
#[allow(non_camel_case_types, dead_code)]
enum EROFS_FILE_TYPE {
    /// Unknown file type.
    EROFS_FT_UNKNOWN,
    /// Regular file.
    EROFS_FT_REG_FILE,
    /// Directory.
    EROFS_FT_DIR,
    /// Character device.
    EROFS_FT_CHRDEV,
    /// Block device.
    EROFS_FT_BLKDEV,
    /// FIFO pipe.
    EROFS_FT_FIFO,
    /// Socket.
    EROFS_FT_SOCK,
    /// Symlink.
    EROFS_FT_SYMLINK,
    /// Maximum value of file type.
    EROFS_FT_MAX,
}

/// Trait to manipulate data fields of on-disk RAFS v6 inodes.
///
/// There are two types of on disk inode formats defined by EROFS:
/// - compact inode with 32-byte data
/// - extended inode with 64-byte data
pub trait RafsV6OndiskInode: RafsStore {
    fn set_size(&mut self, size: u64);
    fn set_ino(&mut self, ino: u32);
    fn set_nlink(&mut self, nlinks: u32);
    fn set_mode(&mut self, mode: u16);
    fn set_u(&mut self, u: u32);
    fn set_uidgid(&mut self, uid: u32, gid: u32);
    fn set_mtime(&mut self, _sec: u64, _nsec: u32);
    fn set_rdev(&mut self, rdev: u32);
    fn set_xattr_inline_count(&mut self, count: u16);
    fn set_data_layout(&mut self, data_layout: u16);

    /// Set inode data layout format to be PLAIN.
    #[inline]
    fn set_inline_plain_layout(&mut self) {
        self.set_data_layout(EROFS_INODE_FLAT_PLAIN);
    }

    /// Set inode data layout format to be INLINE.
    #[inline]
    fn set_inline_inline_layout(&mut self) {
        self.set_data_layout(EROFS_INODE_FLAT_INLINE);
    }

    /// Set inode data layout format to be CHUNKED.
    #[inline]
    fn set_chunk_based_layout(&mut self) {
        self.set_data_layout(EROFS_INODE_CHUNK_BASED);
    }

    fn format(&self) -> u16;
    fn mode(&self) -> u16;
    fn size(&self) -> u64;
    fn union(&self) -> u32;
    fn ino(&self) -> u32;
    fn ugid(&self) -> (u32, u32);
    fn mtime_s_ns(&self) -> (u64, u32);
    fn nlink(&self) -> u32;
    fn rdev(&self) -> u32;
    fn xattr_inline_count(&self) -> u16;

    fn load(&mut self, r: &mut RafsIoReader) -> RafsResult<()>;
}

impl Debug for &dyn RafsV6OndiskInode {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.debug_struct("RafsV6OndiskInode")
            .field("format", &self.format())
            .field("ino", &self.ino())
            .field("mode", &self.mode())
            .field("size", &self.size())
            .field("union", &self.union())
            .field("nlink", &self.nlink())
            .field("xattr count", &self.xattr_inline_count())
            .finish()
    }
}

/// RAFS v6 inode on-disk format, 32 bytes.
///
/// This structure is designed to be compatible with EROFS compact inode format.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct RafsV6InodeCompact {
    /// inode format hints
    pub i_format: u16,
    pub i_xattr_icount: u16,
    pub i_mode: u16,
    pub i_nlink: u16,
    pub i_size: u32,
    pub i_reserved: u32,
    /// raw_blkaddr or rdev or rafs_v6_inode_chunk_info
    pub i_u: u32,
    pub i_ino: u32,
    pub i_uid: u16,
    pub i_gid: u16,
    pub i_reserved2: [u8; 4],
}

impl RafsV6InodeCompact {
    pub fn new() -> Self {
        Self {
            i_format: u16::to_le(EROFS_INODE_LAYOUT_COMPACT | (EROFS_INODE_FLAT_PLAIN << 1)),
            i_xattr_icount: 0,
            i_mode: 0,
            i_nlink: 0,
            i_size: 0,
            i_reserved: 0,
            i_u: 0,
            i_ino: 0,
            i_uid: 0,
            i_gid: 0,
            i_reserved2: [0u8; 4],
        }
    }
}

impl RafsV6OndiskInode for RafsV6InodeCompact {
    /// Set file size for inode.
    fn set_size(&mut self, size: u64) {
        self.i_size = u32::to_le(size as u32);
    }

    /// Set ino for inode.
    fn set_ino(&mut self, ino: u32) {
        self.i_ino = ino.to_le();
    }

    /// Set number of hardlink.
    fn set_nlink(&mut self, nlinks: u32) {
        self.i_nlink = u16::to_le(nlinks as u16);
    }

    /// Set file protection mode.
    fn set_mode(&mut self, mode: u16) {
        self.i_mode = mode.to_le();
    }

    /// Set the union field.
    fn set_u(&mut self, u: u32) {
        self.i_u = u.to_le();
    }

    /// Set uid and gid for the inode.
    fn set_uidgid(&mut self, uid: u32, gid: u32) {
        self.i_uid = u16::to_le(uid as u16);
        self.i_gid = u16::to_le(gid as u16);
    }

    /// Set last modification time for the inode.
    fn set_mtime(&mut self, _sec: u64, _nsec: u32) {}

    /// Set real device id.
    fn set_rdev(&mut self, _rdev: u32) {}

    /// Set xattr inline count.
    fn set_xattr_inline_count(&mut self, count: u16) {
        self.i_xattr_icount = count.to_le();
    }

    /// Set inode data layout format.
    fn set_data_layout(&mut self, data_layout: u16) {
        self.i_format = u16::to_le(EROFS_INODE_LAYOUT_COMPACT | (data_layout << 1));
    }

    fn format(&self) -> u16 {
        u16::from_le(self.i_format)
    }

    fn mode(&self) -> u16 {
        u16::from_le(self.i_mode)
    }

    fn size(&self) -> u64 {
        u32::from_le(self.i_size) as u64
    }

    fn union(&self) -> u32 {
        u32::from_le(self.i_u)
    }

    fn ino(&self) -> u32 {
        u32::from_le(self.i_ino)
    }

    fn ugid(&self) -> (u32, u32) {
        (
            u16::from_le(self.i_uid) as u32,
            u16::from_le(self.i_gid) as u32,
        )
    }

    fn mtime_s_ns(&self) -> (u64, u32) {
        (0, 0)
    }

    fn nlink(&self) -> u32 {
        u16::from_le(self.i_nlink) as u32
    }

    fn rdev(&self) -> u32 {
        0
    }

    fn xattr_inline_count(&self) -> u16 {
        u16::from_le(self.i_xattr_icount)
    }

    /// Load a `RafsV6InodeCompact` from a reader.
    fn load(&mut self, r: &mut RafsIoReader) -> RafsResult<()> {
        Ok(r.read_exact(self.as_mut())?)
    }
}

impl_bootstrap_converter!(RafsV6InodeCompact);

impl RafsStore for RafsV6InodeCompact {
    fn store(&self, w: &mut dyn RafsIoWrite) -> RafsResult<usize> {
        // Fixed-size inode only, by design. EROFS stores inline xattrs in the bytes that
        // follow the inode, and the caller owns that: `Node::dump_bootstrap_v6` sizes the
        // record with `v6_size_with_xattr()` and appends them via `v6_store_xattrs()`
        // (builder/src/core/v6.rs). Writing them here too would double them.
        w.write_all(self.as_ref())?;
        Ok(self.as_ref().len())
    }
}

/// RAFS v6 inode on-disk format, 64 bytes.
///
/// This structure is designed to be compatible with EROFS extended inode format.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct RafsV6InodeExtended {
    /// Layout format for of the inode.
    pub i_format: u16,
    /// Size of extended attributes, in unit of 4Byte
    pub i_xattr_icount: u16,
    /// Protection mode.
    pub i_mode: u16,
    i_reserved: u16,
    /// Size of the file content.
    pub i_size: u64,
    /// A `u32` union: raw_blkaddr or `rdev` or `rafs_v6_inode_chunk_info`
    pub i_u: u32,
    /// Inode number.
    pub i_ino: u32,
    /// User ID of owner.
    pub i_uid: u32,
    /// Group ID of owner
    pub i_gid: u32,
    /// Time of last modification - second part.
    pub i_mtime: u64,
    /// Time of last modification - nanoseconds part.
    pub i_mtime_nsec: u32,
    /// Number of links.
    pub i_nlink: u32,
    i_reserved2: [u8; 16],
}

impl RafsV6InodeExtended {
    /// Create a new instance of `RafsV6InodeExtended`.
    pub fn new() -> Self {
        Self {
            i_format: u16::to_le(EROFS_INODE_LAYOUT_EXTENDED | (EROFS_INODE_FLAT_PLAIN << 1)),
            i_xattr_icount: 0,
            i_mode: 0,
            i_reserved: 0,
            i_size: 0,
            i_u: 0,
            i_ino: 0,
            i_uid: 0,
            i_gid: 0,
            i_mtime: 0,
            i_mtime_nsec: 0,
            i_nlink: 0,
            i_reserved2: [0u8; 16],
        }
    }
}

impl RafsV6OndiskInode for RafsV6InodeExtended {
    /// Set file size for inode.
    fn set_size(&mut self, size: u64) {
        self.i_size = size.to_le();
    }

    /// Set ino for inode.
    fn set_ino(&mut self, ino: u32) {
        self.i_ino = ino.to_le();
    }

    /// Set number of hardlink.
    fn set_nlink(&mut self, nlinks: u32) {
        self.i_nlink = nlinks.to_le();
    }

    /// Set file protection mode.
    fn set_mode(&mut self, mode: u16) {
        self.i_mode = mode.to_le();
    }

    /// Set the union field.
    fn set_u(&mut self, u: u32) {
        self.i_u = u.to_le();
    }

    /// Set uid and gid for the inode.
    fn set_uidgid(&mut self, uid: u32, gid: u32) {
        self.i_uid = u32::to_le(uid);
        self.i_gid = u32::to_le(gid);
    }

    /// Set last modification time for the inode.
    fn set_mtime(&mut self, sec: u64, nsec: u32) {
        self.i_mtime = u64::to_le(sec);
        self.i_mtime_nsec = u32::to_le(nsec);
    }

    fn set_rdev(&mut self, rdev: u32) {
        self.i_u = rdev.to_le()
    }

    /// Set xattr inline count.
    fn set_xattr_inline_count(&mut self, count: u16) {
        self.i_xattr_icount = count.to_le();
    }

    /// Set inode data layout format.
    fn set_data_layout(&mut self, data_layout: u16) {
        self.i_format = u16::to_le(EROFS_INODE_LAYOUT_EXTENDED | (data_layout << 1));
    }

    fn format(&self) -> u16 {
        u16::from_le(self.i_format)
    }

    fn mode(&self) -> u16 {
        u16::from_le(self.i_mode)
    }

    fn size(&self) -> u64 {
        u64::from_le(self.i_size)
    }

    fn union(&self) -> u32 {
        u32::from_le(self.i_u)
    }

    fn ino(&self) -> u32 {
        u32::from_le(self.i_ino)
    }

    fn ugid(&self) -> (u32, u32) {
        (u32::from_le(self.i_uid), u32::from_le(self.i_gid))
    }

    fn mtime_s_ns(&self) -> (u64, u32) {
        (u64::from_le(self.i_mtime), u32::from_le(self.i_mtime_nsec))
    }

    fn nlink(&self) -> u32 {
        u32::from_le(self.i_nlink)
    }

    fn rdev(&self) -> u32 {
        u32::from_le(self.i_u)
    }

    fn xattr_inline_count(&self) -> u16 {
        u16::from_le(self.i_xattr_icount)
    }

    /// Load a `RafsV6InodeExtended` from a reader.
    fn load(&mut self, r: &mut RafsIoReader) -> RafsResult<()> {
        Ok(r.read_exact(self.as_mut())?)
    }
}

impl_bootstrap_converter!(RafsV6InodeExtended);

impl RafsStore for RafsV6InodeExtended {
    fn store(&self, w: &mut dyn RafsIoWrite) -> RafsResult<usize> {
        // Fixed-size inode only, by design. EROFS stores inline xattrs in the bytes that
        // follow the inode, and the caller owns that: `Node::dump_bootstrap_v6` sizes the
        // record with `v6_size_with_xattr()` and appends them via `v6_store_xattrs()`
        // (builder/src/core/v6.rs). Writing them here too would double them.
        w.write_all(self.as_ref())?;
        Ok(self.as_ref().len())
    }
}

/// Create RAFS v6 on-disk inode object.
pub fn new_v6_inode(
    inode: &InodeWrapper,
    datalayout: u16,
    xattr_inline_count: u16,
    compact: bool,
) -> Box<dyn RafsV6OndiskInode> {
    let mut i: Box<dyn RafsV6OndiskInode> = match compact {
        true => Box::new(RafsV6InodeCompact::new()),
        false => Box::new(RafsV6InodeExtended::new()),
    };

    assert!(inode.ino() <= i32::MAX as Inode);
    i.set_ino(inode.ino() as u32);
    i.set_size(inode.size());
    i.set_uidgid(inode.uid(), inode.gid());
    i.set_mtime(inode.mtime(), inode.mtime_nsec());
    i.set_nlink(inode.nlink());
    i.set_mode(inode.mode() as u16);
    i.set_data_layout(datalayout);
    i.set_xattr_inline_count(xattr_inline_count);
    if inode.is_special() {
        i.set_rdev(inode.rdev());
    }

    i
}

/// Dirent sorted in alphabet order to improve performance by binary search.
#[repr(C, packed(2))]
#[derive(Default, Clone, Copy, Debug)]
pub struct RafsV6Dirent {
    /// Node number, inode offset = s_meta_blkaddr * 4096 + nid * 32
    pub e_nid: u64,
    /// start offset of file name in the block
    pub e_nameoff: u16,
    /// file type
    pub e_file_type: u8,
    /// reserved
    e_reserved: u8,
}

impl_bootstrap_converter!(RafsV6Dirent);

impl RafsV6Dirent {
    /// Create a new instance of `RafsV6Dirent`.
    pub fn new(nid: u64, nameoff: u16, file_type: u8) -> Self {
        Self {
            e_nid: u64::to_le(nid),
            e_nameoff: u16::to_le(nameoff),
            e_file_type: u8::to_le(file_type),
            e_reserved: 0,
        }
    }

    /// Get file type from file mode.
    pub fn file_type(mode: u32) -> u8 {
        let val = match mode & crate::metadata::mode_bits(libc::S_IFMT) {
            x if x == crate::metadata::mode_bits(libc::S_IFREG) => {
                EROFS_FILE_TYPE::EROFS_FT_REG_FILE
            }
            x if x == crate::metadata::mode_bits(libc::S_IFDIR) => EROFS_FILE_TYPE::EROFS_FT_DIR,
            x if x == crate::metadata::mode_bits(libc::S_IFCHR) => EROFS_FILE_TYPE::EROFS_FT_CHRDEV,
            x if x == crate::metadata::mode_bits(libc::S_IFBLK) => EROFS_FILE_TYPE::EROFS_FT_BLKDEV,
            x if x == crate::metadata::mode_bits(libc::S_IFIFO) => EROFS_FILE_TYPE::EROFS_FT_FIFO,
            x if x == crate::metadata::mode_bits(libc::S_IFSOCK) => EROFS_FILE_TYPE::EROFS_FT_SOCK,
            x if x == crate::metadata::mode_bits(libc::S_IFLNK) => {
                EROFS_FILE_TYPE::EROFS_FT_SYMLINK
            }
            _ => EROFS_FILE_TYPE::EROFS_FT_UNKNOWN,
        };

        val as u8
    }

    /// Set name offset of the dirent, relative to the start of its directory block.
    pub fn set_name_offset(&mut self, offset: u16) {
        self.e_nameoff = u16::to_le(offset);
    }

    /// Load a `RafsV6Dirent` from a reader.
    pub fn load(&mut self, r: &mut RafsIoReader) -> RafsResult<()> {
        Ok(r.read_exact(self.as_mut())?)
    }
}

impl RafsStore for RafsV6Dirent {
    fn store(&self, w: &mut dyn RafsIoWrite) -> RafsResult<usize> {
        w.write_all(self.as_ref())?;
        Ok(self.as_ref().len())
    }
}

/// Rafs v6 ChunkHeader on-disk format.
#[repr(C)]
#[derive(Default, Clone, Copy, Debug)]
pub struct RafsV6InodeChunkHeader {
    /// Chunk layout format.
    format: u16,
    reserved: u16,
}

impl RafsV6InodeChunkHeader {
    /// Create a new instance of `RafsV6InodeChunkHeader`.
    ///
    /// If all chunks are continous in uncompressed cache file, the `chunk_size` will set to
    /// `inode.size().next_power_of_two()`, so EROFS can optimize page cache in this case.
    /// Otherwise `chunk_size` is set to RAFS filesystem's chunk size.
    pub fn new(chunk_size: u64, block_size: u64) -> Self {
        assert!(chunk_size.is_power_of_two());
        // EROFS encodes the chunk size as `log2(chunk_size) - log2(block_size)`, so any
        // supported block size (512 B / 4 K / 16 K / 64 K) works as long as the chunk is at
        // least one block large and the encoded delta fits in `EROFS_CHUNK_FORMAT_SIZE_MASK`.
        let block_bits = block_bits_from_size(block_size).unwrap_or_else(|| {
            panic!(
                "unsupported EROFS block size {} for chunk header",
                block_size
            )
        }) as u16;
        let chunk_bits = chunk_size.trailing_zeros() as u16;
        assert!(chunk_bits >= block_bits);
        let chunk_bits = chunk_bits - block_bits;
        assert!(chunk_bits <= EROFS_CHUNK_FORMAT_SIZE_MASK);
        let format = EROFS_CHUNK_FORMAT_INDEXES_FLAG | chunk_bits;

        Self {
            format: u16::to_le(format),
            reserved: 0,
        }
    }

    /// Convert to a u32 value.
    pub fn to_u32(&self) -> u32 {
        (u16::from_le(self.format) as u32) | ((u16::from_le(self.reserved) as u32) << 16)
    }

    /// Convert a u32 value to `RafsV6InodeChunkHeader`.
    pub fn from_u32(val: u32) -> Self {
        Self {
            format: (val as u16).to_le(),
            reserved: ((val >> 16) as u16).to_le(),
        }
    }
}

impl_bootstrap_converter!(RafsV6InodeChunkHeader);

/// Rafs v6 chunk address on-disk format, 8 bytes.
#[repr(C)]
#[derive(Default, Clone, Copy, Debug, Hash, Eq, PartialEq)]
pub struct RafsV6InodeChunkAddr {
    /// Lower part of encoded blob address.
    c_blob_addr_lo: u16,
    /// Higher part of encoded blob address.
    c_blob_addr_hi: u16,
    /// start block address of this inode chunk
    /// decompressed offset must be aligned, in unit of block
    c_blk_addr: u32,
}

impl RafsV6InodeChunkAddr {
    /// Create a new instance of `RafsV6InodeChunkIndex`.
    pub fn new() -> Self {
        Self {
            c_blob_addr_lo: 0,
            c_blob_addr_hi: 0,
            c_blk_addr: 0,
        }
    }

    /// Get the blob index associated with the chunk.
    ///
    /// Note: for erofs, bump id by 1 since device id 0 is bootstrap.
    /// The index in BlobInfo grows from 0, so when using this method to index the corresponding blob,
    /// the index always needs to be minus 1
    /// Get the blob index of the chunk.
    pub fn blob_index(&self) -> RafsResult<u32> {
        let idx = (u16::from_le(self.c_blob_addr_hi) & 0x00ff) as u32;
        if idx == 0 {
            Err(RafsError::InvalidMetadata(
                "invalid zero blob index from RafsV6InodeChunkAddr".to_string(),
            ))
        } else {
            Ok(idx - 1)
        }
    }

    /// Set the blob index of the chunk.
    pub fn set_blob_index(&mut self, blob_idx: u32) {
        assert!(blob_idx < u8::MAX as u32);
        let mut val = u16::from_le(self.c_blob_addr_hi);
        val &= 0xff00;
        val |= (blob_idx + 1) as u16;
        self.c_blob_addr_hi = val.to_le();
    }

    /// The raw `device_id` word the kernel reads, before masking it with the device id mask:
    /// the blob index plus one in the low byte, the top bits of the ci index in the high byte.
    pub fn device_id(&self) -> u16 {
        u16::from_le(self.c_blob_addr_hi)
    }

    /// Get the 24-bits index into the blob compression information array.
    pub fn blob_ci_index(&self) -> u32 {
        let val = (u16::from_le(self.c_blob_addr_hi) as u32) >> 8;
        (val << 16) | (u16::from_le(self.c_blob_addr_lo) as u32)
    }

    /// Set the index into the blob compression information array.
    pub fn set_blob_ci_index(&mut self, ci_index: u32) {
        assert!(ci_index <= 0x00ff_ffff);
        let val = (ci_index >> 8) as u16 & 0xff00 | (u16::from_le(self.c_blob_addr_hi) & 0x00ff);
        self.c_blob_addr_hi = val.to_le();
        self.c_blob_addr_lo = u16::to_le(ci_index as u16);
    }

    /// Get block address.
    pub fn block_addr(&self) -> u32 {
        u32::from_le(self.c_blk_addr)
    }

    /// Set block address.
    pub fn set_block_addr(&mut self, addr: u32) {
        self.c_blk_addr = addr.to_le();
    }

    /// Validate the 'RafsV6InodeChunkAddr' object.
    pub fn validate(&self, max_blob_index: u32) -> bool {
        let blob_idx = (u16::from_le(self.c_blob_addr_hi) & 0x00ff) as u32;
        blob_idx > 0 && blob_idx - 1 <= max_blob_index
    }

    /// Load a `RafsV6InodeChunkAddr` from a reader.
    pub fn load(&mut self, r: &mut RafsIoReader) -> RafsResult<()> {
        Ok(r.read_exact(self.as_mut())?)
    }
}

impl_bootstrap_converter!(RafsV6InodeChunkAddr);

impl RafsStore for RafsV6InodeChunkAddr {
    fn store(&self, w: &mut dyn RafsIoWrite) -> RafsResult<usize> {
        w.write_all(self.as_ref())?;
        Ok(self.as_ref().len())
    }
}

/// Rafs v6 device information on-disk format, 128 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RafsV6Device {
    /// Blob id of sha256.
    blob_id: [u8; BLOB_SHA256_LEN],
    /// Number of blocks on the device.
    blocks: u32,
    /// Mapping start address.
    mapped_blkaddr: u32,
    reserved2: [u8; 56],
}

impl Default for RafsV6Device {
    fn default() -> Self {
        Self {
            blob_id: [0u8; 64],
            blocks: 0,
            mapped_blkaddr: 0,
            reserved2: [0u8; 56],
        }
    }
}

impl RafsV6Device {
    /// Create a new instance of `RafsV6DeviceSlot`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Get blob id.
    pub fn blob_id(&self) -> &[u8] {
        &self.blob_id
    }

    /// Set blob id.
    pub fn set_blob_id(&mut self, id: &[u8; 64]) {
        self.blob_id.copy_from_slice(id);
    }

    /// Load a `RafsV6Device` from a reader.
    pub fn load(&mut self, r: &mut RafsIoReader) -> RafsResult<()> {
        Ok(r.read_exact(self.as_mut())?)
    }

    /// Validate the Rafs v6 Device slot.
    pub fn validate(&self) -> RafsResult<()> {
        if !BlobInfo::is_valid_blob_id(&self.blob_id) {
            return Err(RafsError::InvalidMetadata(format!(
                "invalid blob id {:?} in RAFS v6 device entry",
                String::from_utf8_lossy(&self.blob_id)
            )));
        }

        if self.blocks() == 0 {
            let msg = format!("invalid blocks {} in Rafs v6 device entry", self.blocks());
            return Err(RafsError::InvalidMetadata(msg.to_string()));
        }

        Ok(())
    }

    impl_pub_getter_setter!(blocks, set_blocks, blocks, u32);
    impl_pub_getter_setter!(mapped_blkaddr, set_mapped_blkaddr, mapped_blkaddr, u32);
}

impl_bootstrap_converter!(RafsV6Device);

impl RafsStore for RafsV6Device {
    fn store(&self, w: &mut dyn RafsIoWrite) -> RafsResult<usize> {
        w.write_all(self.as_ref())?;

        Ok(self.as_ref().len())
    }
}

/// Lowest byte offset any RAFS v6 inode may occupy: past the superblocks and the device table
/// ending at `device_table_end`, and past `meta_addr`. With a `meta_addr` of 0 every builder puts
/// the first inode at 4 KiB or later.
pub fn rafsv6_inode_area_start(meta_addr: u64, device_table_end: u64) -> u64 {
    let start = if meta_addr == 0 {
        EROFS_BLOCK_SIZE_4096
    } else {
        meta_addr
    };
    start.max(device_table_end)
}

/// Load blob information table from a reader.
///
/// The device table holds one slot per blob table entry, as `RafsV6SuperBlockExt::validate`
/// requires, and slot `i` must name the blob of entry `i`: EROFS selects a device by slot
/// position while chunks name their blob by table index.
pub fn rafsv6_load_blob_extra_info(
    meta: &RafsSuperMeta,
    blob_table: &RafsV6BlobTable,
    r: &mut RafsIoReader,
) -> RafsResult<HashMap<String, RafsBlobExtraInfo>> {
    let mut infos = HashMap::new();
    if blob_table.entries.is_empty() {
        return Ok(infos);
    }
    r.seek_to_offset(meta.blob_device_table_offset)?;
    for (idx, blob) in blob_table.entries.iter().enumerate() {
        let mut devslot = RafsV6Device::new();
        r.read_exact(devslot.as_mut())?;
        devslot.validate()?;
        let id = String::from_utf8(devslot.blob_id.to_vec())
            .map_err(|e| RafsError::InvalidMetadata(format!("invalid blob id, {}", e)))?;
        let table_id = blob.blob_id();
        if table_id != id {
            return Err(RafsError::InvalidMetadata(format!(
                "RAFS v6 device slot {idx} names blob {id} but blob table entry {idx} is {table_id}"
            )));
        }
        let info = RafsBlobExtraInfo {
            mapped_blkaddr: devslot.mapped_blkaddr(),
        };
        if infos.contains_key(&id) {
            return Err(RafsError::InvalidMetadata(
                "duplicated blob id in RAFS v6 device table".to_string(),
            ));
        }
        infos.insert(id, info);
    }

    Ok(infos)
}

#[inline]
pub fn align_offset(offset: u64, aligned_size: u64) -> u64 {
    round_up(offset, aligned_size)
}

/// Generate EROFS `nid` from `offset`.
pub fn calculate_nid(offset: u64, meta_size: u64) -> u64 {
    (offset - meta_size) >> EROFS_INODE_SLOT_BITS
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct RafsV6Blob {
    // SHA256 digest of the blob containing chunk data.
    blob_id: [u8; BLOB_SHA256_LEN],
    // Index in the blob table.
    blob_index: u32,
    // Chunk size of the blob.
    chunk_size: u32,
    // Number of chunks in the blob.
    chunk_count: u32,
    // Compression algorithm for chunks in the blob.
    compression_algo: u32,
    // Digest algorithm for chunks in the blob.
    digest_algo: u32,
    // Feature flags.
    features: u32,
    // Size of the compressed blob, not including CI array and header.
    compressed_size: u64,
    // Size of the uncompressed blob, not including CI array and header.
    uncompressed_size: u64,

    // Size of blob ToC content, it's zero for blobs with inlined-meta.
    blob_toc_size: u32,
    // Compression algorithm for the compression information array.
    ci_compressor: u32,
    // Offset into the compressed blob for the compression information array.
    ci_offset: u64,
    // Size of the compressed compression information array.
    ci_compressed_size: u64,
    // Size of the uncompressed compression information array.
    ci_uncompressed_size: u64,

    // SHA256 digest of blob ToC content, including the toc tar header.
    // It's all zero for blobs with inlined-meta.
    blob_toc_digest: [u8; 32],
    // SHA256 digest of RAFS blob for ZRAN, containing `blob.meta`, `blob.digest` `blob.toc` and
    // optionally 'image.boot`. It's all zero for ZRAN blobs with inlined-meta, so need special
    // handling.
    // When using encryption mod, it's reused for saving encryption key.
    blob_meta_digest: [u8; 32],
    // Size of RAFS blob for ZRAN. It's zero ZRAN blobs with inlined-meta.
    // When using encryption mod, it's reused for saving encryption iv first 8 bytes.
    blob_meta_size: u64,
    // When using encryption mod, used for cipher_iv last 8 bytes.
    // 0                  7                 15
    // +------------------+------------------+
    // |  blob_meta_size  | cipher_iv[8..16] |
    // |     8bytes       |      8bytes      |
    // +------------------+------------------+
    //  \_         cipher_iv[0..16]        _/
    cipher_iv: [u8; 8],
    // Crypt algorithm for chunks in the blob.
    cipher_algo: u32,

    reserved2: [u8; 36],
}

impl Default for RafsV6Blob {
    fn default() -> Self {
        RafsV6Blob {
            blob_id: [0u8; BLOB_SHA256_LEN],
            blob_index: 0u32,
            chunk_size: 0u32,
            chunk_count: 0u32,
            compression_algo: (compress::Algorithm::None as u32).to_le(),
            digest_algo: (digest::Algorithm::Blake3 as u32).to_le(),
            features: 0u32,
            compressed_size: 0u64,
            uncompressed_size: 0u64,
            ci_compressor: (compress::Algorithm::None as u32).to_le(),
            ci_offset: 0u64,
            ci_compressed_size: 0u64,
            ci_uncompressed_size: 0u64,

            blob_toc_digest: [0u8; 32],
            blob_meta_digest: [0u8; 32],
            blob_meta_size: 0,
            blob_toc_size: 0u32,
            cipher_iv: [0u8; 8],
            cipher_algo: (crypt::Algorithm::None as u32).to_le(),

            reserved2: [0u8; 36],
        }
    }
}

impl_bootstrap_converter!(RafsV6Blob);

impl RafsV6Blob {
    #[allow(clippy::wrong_self_convention)]
    fn to_blob_info(&self) -> RafsResult<BlobInfo> {
        // debug_assert!(RAFS_DIGEST_LENGTH == 32);
        debug_assert!(size_of::<RafsV6Blob>() == 256);

        let blob_id = String::from_utf8(self.blob_id.to_vec())
            .map_err(|e| RafsError::InvalidMetadata(format!("invalid blob id, {}", e)))?;
        let blob_features = BlobFeatures::try_from(u32::from_le(self.features))?;
        let mut blob_info = BlobInfo::new(
            u32::from_le(self.blob_index),
            blob_id,
            u64::from_le(self.uncompressed_size),
            u64::from_le(self.compressed_size),
            u32::from_le(self.chunk_size),
            u32::from_le(self.chunk_count),
            blob_features,
        );

        let comp =
            compress::Algorithm::try_from(u32::from_le(self.compression_algo)).map_err(|_| {
                RafsError::InvalidMetadata(
                    "invalid compression algorithm in Rafs v6 blob entry".to_string(),
                )
            })?;
        blob_info.set_compressor(comp);
        let digest = digest::Algorithm::try_from(u32::from_le(self.digest_algo)).map_err(|_| {
            RafsError::InvalidMetadata("invalid digest algorithm in Rafs v6 blob entry".to_string())
        })?;
        blob_info.set_digester(digest);
        let cipher = crypt::Algorithm::try_from(u32::from_le(self.cipher_algo)).map_err(|_| {
            RafsError::InvalidMetadata("invalid cipher algorithm in Rafs v6 blob entry".to_string())
        })?;
        let cipher_object = cipher.new_cipher().map_err(|e| {
            RafsError::InvalidMetadata(format!("failed to create new cipher object {}", e))
        })?;
        let cipher_context = match cipher {
            crypt::Algorithm::None => None,
            crypt::Algorithm::Aes128Xts => {
                let mut cipher_iv = [0u8; 16];
                cipher_iv[..8].copy_from_slice(&self.blob_meta_size.to_le_bytes());
                cipher_iv[8..].copy_from_slice(&self.cipher_iv);
                Some(CipherContext::new(
                    self.blob_meta_digest.to_vec(),
                    cipher_iv.to_vec(),
                    false,
                    cipher,
                )?)
            }
            _ => {
                return Err(RafsError::InvalidMetadata(format!(
                    "invalid cipher algorithm {:?} when creating cipher context",
                    cipher
                )));
            }
        };
        blob_info.set_cipher_info(cipher, Arc::new(cipher_object), cipher_context);
        blob_info.set_blob_meta_info(
            u64::from_le(self.ci_offset),
            u64::from_le(self.ci_compressed_size),
            u64::from_le(self.ci_uncompressed_size),
            u32::from_le(self.ci_compressor),
        );
        blob_info.set_blob_toc_digest(self.blob_toc_digest);
        blob_info.set_blob_meta_digest(self.blob_meta_digest);
        blob_info.set_blob_meta_size(self.blob_meta_size);
        blob_info.set_blob_toc_size(self.blob_toc_size);

        Ok(blob_info)
    }

    fn from_blob_info(blob_info: &BlobInfo) -> RafsResult<Self> {
        if blob_info.blob_id().len() > BLOB_SHA256_LEN || blob_info.blob_id().is_empty() {
            let msg = format!("invalid blob id in blob info, {}", blob_info.blob_id());
            return Err(RafsError::InvalidMetadata(msg.to_string()));
        }

        let blob_id = blob_info.blob_id();
        let id = blob_id.as_bytes();
        let mut blob_id = [0u8; BLOB_SHA256_LEN];
        blob_id[..id.len()].copy_from_slice(id);

        let (blob_meta_digest, blob_meta_size, cipher_iv) = match blob_info.cipher() {
            crypt::Algorithm::None => (
                *blob_info.blob_meta_digest(),
                blob_info.blob_meta_size(),
                [0u8; 8],
            ),
            crypt::Algorithm::Aes128Xts => {
                let cipher_ctx = match blob_info.cipher_context() {
                    Some(ctx) => ctx,
                    None => {
                        return Err(RafsError::InvalidMetadata(
                            "cipher context is unset while using Aes128Xts encryption algorithm"
                                .to_string(),
                        ));
                    }
                };
                let cipher_key: [u8; 32] = cipher_ctx.get_cipher_meta().0.try_into().unwrap();
                let (cipher_iv_top_half, cipher_iv_bottom_half) =
                    cipher_ctx.get_cipher_meta().1.split_at(8);
                (
                    cipher_key,
                    u64::from_le_bytes(cipher_iv_top_half.try_into().unwrap()),
                    cipher_iv_bottom_half.try_into().unwrap(),
                )
            }
            _ => {
                return Err(RafsError::InvalidMetadata(format!(
                    "invalid cipher algorithm type {:?} in blob info",
                    blob_info.cipher()
                )));
            }
        };

        Ok(RafsV6Blob {
            blob_id,
            blob_index: blob_info.blob_index().to_le(),
            chunk_size: blob_info.chunk_size().to_le(),
            chunk_count: blob_info.chunk_count().to_le(),
            compression_algo: (blob_info.compressor() as u32).to_le(),
            digest_algo: (blob_info.digester() as u32).to_le(),
            compressed_size: blob_info.compressed_size().to_le(),
            uncompressed_size: blob_info.uncompressed_size().to_le(),
            features: blob_info.features().bits().to_le(),
            ci_compressor: (blob_info.meta_ci_compressor() as u32).to_le(),
            ci_offset: blob_info.meta_ci_offset().to_le(),
            ci_compressed_size: blob_info.meta_ci_compressed_size().to_le(),
            ci_uncompressed_size: blob_info.meta_ci_uncompressed_size().to_le(),

            blob_toc_digest: *blob_info.blob_toc_digest(),
            blob_meta_digest,
            blob_meta_size,
            blob_toc_size: blob_info.blob_toc_size(),
            cipher_iv,
            cipher_algo: (blob_info.cipher() as u32).to_le(),

            reserved2: [0u8; 36],
        })
    }

    fn validate(&self, blob_index: u32, chunk_size: u32, flags: RafsSuperFlags) -> bool {
        if !BlobInfo::is_valid_blob_id(&self.blob_id) {
            error!(
                "RafsV6Blob: idx {} blob id {:?} is invalid",
                blob_index,
                String::from_utf8_lossy(&self.blob_id)
            );
            return false;
        }

        if u32::from_le(self.blob_index) != blob_index {
            error!(
                "RafsV6Blob: blob_index doesn't match {} {}",
                u32::from_le(self.blob_index),
                blob_index
            );
            return false;
        }

        let c_size = u32::from_le(self.chunk_size) as u64;
        if c_size.count_ones() != 1
            || !(EROFS_BLOCK_SIZE_4096..=RAFS_MAX_CHUNK_SIZE).contains(&c_size)
            || c_size != chunk_size as u64
        {
            error!(
                "RafsV6Blob: idx {} invalid chunk_size 0x{:x}, expect 0x{:x}",
                blob_index, c_size, chunk_size
            );
            return false;
        }

        let chunk_count = u32::from_le(self.chunk_count);
        if chunk_count > RAFS_MAX_CHUNKS_PER_BLOB {
            error!(
                "RafsV6Blob: idx {} invalid chunk_count {:x}",
                blob_index, chunk_count
            );
            return false;
        }

        if compress::Algorithm::try_from(u32::from_le(self.compression_algo)).is_err()
            || compress::Algorithm::try_from(u32::from_le(self.ci_compressor)).is_err()
            || digest::Algorithm::try_from(u32::from_le(self.digest_algo)).is_err()
            || crypt::Algorithm::try_from(self.cipher_algo).is_err()
        {
            error!(
                "RafsV6Blob: idx {} invalid compression_algo {} ci_compressor {} digest_algo {} cipher_algo {}",
                blob_index,
                self.compression_algo,
                self.ci_compressor,
                self.digest_algo,
                self.cipher_algo,
            );
            return false;
        }

        let uncompressed_blob_size = u64::from_le(self.uncompressed_size);
        let compressed_blob_size = u64::from_le(self.compressed_size);
        if uncompressed_blob_size > BLOB_MAX_SIZE_UNCOMPRESSED {
            error!(
                "RafsV6Blob: idx {} invalid uncompressed_size {:x}",
                blob_index, uncompressed_blob_size
            );
            return false;
        }
        if compressed_blob_size > BLOB_MAX_SIZE_COMPRESSED {
            error!(
                "RafsV6Blob: idx {} invalid compressed_size {:x}",
                blob_index, compressed_blob_size
            );
            return false;
        }
        let blob_features = match BlobFeatures::try_from(self.features) {
            Ok(v) => v,
            Err(_) => return false,
        };
        let tarfs_mode = flags.contains(RafsSuperFlags::TARTFS_MODE);
        match (blob_features.contains(BlobFeatures::ALIGNED), tarfs_mode) {
            (false, false) => {
                error!(
                    "RafsV6Blob: idx {} should have `ALIGNED` feature bit set",
                    blob_index
                );
                return false;
            }
            (true, true) => {
                error!("RafsV6Blob: `ALIGNED` flag should not be set for `TARFS` mode");
                return false;
            }
            _ => {}
        }

        let ci_offset = u64::from_le(self.ci_offset);
        let ci_compr_size = u64::from_le(self.ci_compressed_size);
        let ci_uncompr_size = u64::from_le(self.ci_uncompressed_size);
        if ci_offset.checked_add(ci_compr_size).is_none() {
            error!(
                "RafsV6Blob: idx {} invalid fields, ci_compressed_size {:x} + ci_offset {:x} wraps around",
                blob_index, ci_compr_size, ci_offset
            );
            return false;
        } else if ci_compr_size > ci_uncompr_size {
            error!(
                "RafsV6Blob: idx {} invalid fields, ci_compressed_size {:x} is greater than ci_uncompressed_size {:x}",
                blob_index, ci_compr_size, ci_uncompr_size
            );
            return false;
        }

        let count = chunk_count as u64;
        if blob_features.contains(BlobFeatures::CHUNK_INFO_V2)
            && (blob_features.contains(BlobFeatures::BATCH)
                || blob_features.contains(BlobFeatures::ZRAN)
                || blob_features.contains(BlobFeatures::ENCRYPTED))
        {
            if ci_uncompr_size < count * size_of::<BlobChunkInfoV2Ondisk>() as u64 {
                error!(
                    "RafsV6Blob: idx {} invalid ci_d_size {}",
                    blob_index, ci_uncompr_size
                );
                return false;
            }
        } else if blob_features.contains(BlobFeatures::CHUNK_INFO_V2) {
            if ci_uncompr_size != count * size_of::<BlobChunkInfoV2Ondisk>() as u64 {
                error!(
                    "RafsV6Blob: idx {} invalid ci_d_size {}",
                    blob_index, ci_uncompr_size
                );
                return false;
            }
        } else if blob_features.contains(BlobFeatures::BATCH)
            || blob_features.contains(BlobFeatures::ZRAN)
            || blob_features.contains(BlobFeatures::ENCRYPTED)
        {
            error!(
                "RafsV6Blob: idx {} invalid feature bits {}",
                blob_index,
                blob_features.bits()
            );
            return false;
        } else if !blob_features.contains(BlobFeatures::IS_CHUNKDICT_GENERATED)
            && !tarfs_mode
            && ci_uncompr_size != count * size_of::<BlobChunkInfoV1Ondisk>() as u64
        {
            error!(
                "RafsV6Blob: idx {} invalid fields, ci_d_size {:x}, chunk_count {:x}",
                blob_index, ci_uncompr_size, chunk_count
            );
            return false;
        }

        true
    }
}

/// Rafs v6 blob description table.
#[derive(Clone, Debug, Default)]
pub struct RafsV6BlobTable {
    /// Base blob information array.
    pub entries: Vec<Arc<BlobInfo>>,
}

impl RafsV6BlobTable {
    /// Create a new instance of `RafsV6BlobTable`.
    pub fn new() -> Self {
        RafsV6BlobTable {
            entries: Vec::new(),
        }
    }

    /// Get blob table size.
    pub fn size(&self) -> usize {
        self.entries.len() * size_of::<RafsV6Blob>()
    }

    /// Get base information for a blob.
    #[inline]
    pub fn get(&self, blob_index: u32) -> RafsResult<Arc<BlobInfo>> {
        if blob_index >= self.entries.len() as u32 {
            Err(RafsError::NotFound("blob not found".to_string()))
        } else {
            Ok(self.entries[blob_index as usize].clone())
        }
    }

    /// Get the base blob information array.
    pub fn get_all(&self) -> Vec<Arc<BlobInfo>> {
        self.entries.clone()
    }

    /// Add information for new blob into the blob information table.
    #[allow(clippy::too_many_arguments)]
    pub fn add(
        &mut self,
        blob_id: String,
        prefetch_offset: u32,
        prefetch_size: u32,
        chunk_size: u32,
        chunk_count: u32,
        uncompressed_size: u64,
        compressed_size: u64,
        flags: RafsSuperFlags,
        blob_meta_digest: [u8; 32],
        blob_toc_digest: [u8; 32],
        blob_meta_size: u64,
        blob_toc_size: u32,
        is_chunkdict: bool,
        header: BlobCompressionContextHeader,
        cipher_object: Arc<Cipher>,
        cipher_context: Option<CipherContext>,
    ) -> u32 {
        let blob_index = self.entries.len() as u32;
        let blob_features = BlobFeatures::try_from(header.features()).unwrap();
        let mut blob_info = BlobInfo::new(
            blob_index,
            blob_id,
            uncompressed_size,
            compressed_size,
            chunk_size,
            chunk_count,
            blob_features,
        );

        blob_info.set_compressor(flags.into());
        blob_info.set_digester(flags.into());
        blob_info.set_cipher(flags.into());
        blob_info.set_prefetch_info(prefetch_offset as u64, prefetch_size as u64);
        blob_info.set_blob_meta_info(
            header.ci_compressed_offset(),
            header.ci_compressed_size(),
            header.ci_uncompressed_size(),
            header.ci_compressor() as u32,
        );
        blob_info.set_blob_meta_digest(blob_meta_digest);
        blob_info.set_blob_toc_digest(blob_toc_digest);
        blob_info.set_blob_meta_size(blob_meta_size);
        blob_info.set_blob_toc_size(blob_toc_size);
        blob_info.set_cipher_info(flags.into(), cipher_object, cipher_context);

        blob_info.set_chunkdict_generated(is_chunkdict);

        self.entries.push(Arc::new(blob_info));

        blob_index
    }

    /// Load blob information table from a reader.
    pub fn load(
        &mut self,
        r: &mut RafsIoReader,
        blob_table_size: u32,
        chunk_size: u32,
        flags: RafsSuperFlags,
        block_size: u64,
    ) -> RafsResult<()> {
        if blob_table_size == 0 {
            return Ok(());
        }
        if !(blob_table_size as usize).is_multiple_of(size_of::<RafsV6Blob>()) {
            let msg = format!("invalid Rafs v6 blob table size {}", blob_table_size);
            return Err(RafsError::InvalidMetadata(msg.to_string()));
        }

        for idx in 0..(blob_table_size as usize / size_of::<RafsV6Blob>()) {
            let mut blob = RafsV6Blob::default();
            r.read_exact(blob.as_mut())?;
            if !blob.validate(idx as u32, chunk_size, flags) {
                return Err(RafsError::InvalidMetadata(
                    "invalid Rafs v6 blob entry".to_string(),
                ));
            }
            let mut blob_info = blob.to_blob_info()?;
            blob_info.set_block_size(block_size);
            self.entries.push(Arc::new(blob_info));
        }

        Ok(())
    }
}

impl RafsStore for RafsV6BlobTable {
    fn store(&self, w: &mut dyn RafsIoWrite) -> RafsResult<usize> {
        for blob_info in self.entries.iter() {
            let blob: RafsV6Blob = RafsV6Blob::from_blob_info(blob_info)?;
            trace!(
                "blob_info index {}, chunk_count {} blob_id {:?}",
                blob_info.blob_index(),
                blob_info.chunk_count(),
                blob_info.blob_id(),
            );
            w.write_all(blob.as_ref())?;
        }

        Ok(self.entries.len() * size_of::<RafsV6Blob>())
    }
}

// RafsV6 xattr
const EROFS_XATTR_INDEX_USER: u8 = 1;
const EROFS_XATTR_INDEX_POSIX_ACL_ACCESS: u8 = 2;
const EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT: u8 = 3;
const EROFS_XATTR_INDEX_TRUSTED: u8 = 4;
// const EROFS_XATTR_INDEX_LUSTRE: u8 = 5;
const EROFS_XATTR_INDEX_SECURITY: u8 = 6;

const XATTR_USER_PREFIX: &str = "user.";
const XATTR_SECURITY_PREFIX: &str = "security.";
const XATTR_TRUSTED_PREFIX: &str = "trusted.";
const XATTR_NAME_POSIX_ACL_ACCESS: &str = "system.posix_acl_access";
const XATTR_NAME_POSIX_ACL_DEFAULT: &str = "system.posix_acl_default";

struct RafsV6XattrPrefix {
    index: u8,
    prefix: &'static str,
    prefix_len: usize,
}

impl RafsV6XattrPrefix {
    fn new(prefix: &'static str, index: u8, prefix_len: usize) -> Self {
        RafsV6XattrPrefix {
            index,
            prefix,
            prefix_len,
        }
    }
}

static RAFSV6_XATTR_TYPES: LazyLock<Vec<RafsV6XattrPrefix>> = LazyLock::new(|| {
    vec![
        RafsV6XattrPrefix::new(
            XATTR_USER_PREFIX,
            EROFS_XATTR_INDEX_USER,
            XATTR_USER_PREFIX.len(),
        ),
        RafsV6XattrPrefix::new(
            XATTR_NAME_POSIX_ACL_ACCESS,
            EROFS_XATTR_INDEX_POSIX_ACL_ACCESS,
            XATTR_NAME_POSIX_ACL_ACCESS.len(),
        ),
        RafsV6XattrPrefix::new(
            XATTR_NAME_POSIX_ACL_DEFAULT,
            EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT,
            XATTR_NAME_POSIX_ACL_DEFAULT.len(),
        ),
        RafsV6XattrPrefix::new(
            XATTR_TRUSTED_PREFIX,
            EROFS_XATTR_INDEX_TRUSTED,
            XATTR_TRUSTED_PREFIX.len(),
        ),
        RafsV6XattrPrefix::new(
            XATTR_SECURITY_PREFIX,
            EROFS_XATTR_INDEX_SECURITY,
            XATTR_SECURITY_PREFIX.len(),
        ),
    ]
});

// inline xattrs (n == i_xattr_icount):
// erofs_xattr_ibody_header(1) + (n - 1) * 4 bytes
//          12 bytes           /                   \
//                            /                     \
//                           /-----------------------\
//                           |  erofs_xattr_entries+ |
//                           +-----------------------+
// inline xattrs must starts with erofs_xattr_ibody_header.
#[repr(C)]
#[derive(Default)]
pub struct RafsV6XattrIbodyHeader {
    h_reserved: u32,
    h_shared_count: u8,
    h_reserved2: [u8; 7],
    // may be followed by shared xattr id array
}

impl_bootstrap_converter!(RafsV6XattrIbodyHeader);

impl RafsV6XattrIbodyHeader {
    pub fn new() -> Self {
        RafsV6XattrIbodyHeader::default()
    }

    /// Load a `RafsV6XattrIbodyHeader` from a reader.
    pub fn load(&mut self, r: &mut RafsIoReader) -> RafsResult<()> {
        Ok(r.read_exact(self.as_mut())?)
    }

    /// Number of shared xattr ids following the header; RAFS never writes any.
    pub fn shared_count(&self) -> u8 {
        self.h_shared_count
    }
}

// RafsV6 xattr entry (for both inline & shared xattrs)
#[repr(C)]
#[derive(Default, PartialEq)]
pub struct RafsV6XattrEntry {
    // length of name
    e_name_len: u8,
    // attribute name index
    e_name_index: u8,
    // size of attribute value
    e_value_size: u16,
    // followed by e_name and e_value
}

impl_bootstrap_converter!(RafsV6XattrEntry);

impl RafsV6XattrEntry {
    fn new() -> Self {
        RafsV6XattrEntry::default()
    }

    pub fn name_len(&self) -> u32 {
        self.e_name_len as u32
    }

    pub fn name_index(&self) -> u8 {
        self.e_name_index
    }

    pub fn value_size(&self) -> u32 {
        u16::from_le(self.e_value_size) as u32
    }

    fn set_name_len(&mut self, v: u8) {
        self.e_name_len = v;
    }

    fn set_name_index(&mut self, v: u8) {
        self.e_name_index = v;
    }

    fn set_value_size(&mut self, v: u16) {
        self.e_value_size = v.to_le();
    }
}

/// Whether an on-disk xattr entry names a long prefix. RAFS only ever writes the hidden inode
/// fingerprint that way, so readers skip these entries: they are not user-visible xattrs.
pub(crate) fn is_long_prefix_xattr(index: u8) -> bool {
    index & EROFS_XATTR_LONG_PREFIX != 0
}

pub(crate) fn recover_namespace(index: u8) -> RafsResult<OsString> {
    let pos = RAFSV6_XATTR_TYPES
        .iter()
        .position(|x| x.index == index)
        .ok_or_else(|| RafsError::InvalidMetadata(format!("invalid xattr name index {}", index)))?;
    OsString::from_str(RAFSV6_XATTR_TYPES[pos].prefix)
        .map_err(|_e| RafsError::InvalidMetadata("invalid xattr name prefix".to_string()))
}

impl RafsXAttrs {
    /// Get the number of xattr pairs.
    pub fn count_v6(&self) -> usize {
        if self.is_empty() {
            0
        } else {
            let size = self.aligned_size_v6();
            (size - size_of::<RafsV6XattrIbodyHeader>()) / size_of::<RafsV6XattrEntry>() + 1
        }
    }

    /// Get aligned size of all xattr pairs.
    pub fn aligned_size_v6(&self) -> usize {
        if self.is_empty() {
            0
        } else {
            let mut size: usize = size_of::<RafsV6XattrIbodyHeader>();
            for (key, value) in self.pairs.iter() {
                // Safe to unwrap() because RafsXAttrs.add()/adds() has validated the prefix.
                let (_, prefix_len) = Self::match_prefix(key).expect("xattr is not valid");

                size += size_of::<RafsV6XattrEntry>();
                size += key.byte_size() - prefix_len + value.len();
                size = round_up(size as u64, size_of::<RafsV6XattrEntry>() as u64) as usize;
            }
            size
        }
    }

    /// Write Xattr to rafsv6 ondisk inode.
    pub fn store_v6(&self, w: &mut dyn RafsIoWrite) -> RafsResult<usize> {
        let header = RafsV6XattrIbodyHeader::new();
        w.write_all(header.as_ref())?;

        if !self.pairs.is_empty() {
            for (key, value) in self.pairs.iter() {
                let (index, prefix_len) = Self::match_prefix(key).map_err(|_| {
                    RafsError::InvalidMetadata(format!("invalid xattr key {:?}", key))
                })?;
                if key.len() < prefix_len {
                    return Err(RafsError::InvalidMetadata(format!(
                        "invalid xattr key {:?}",
                        key
                    )));
                }
                if value.len() > u16::MAX as usize {
                    return Err(RafsError::InvalidMetadata(
                        "xattr value size is too big".to_string(),
                    ));
                }

                let mut entry = RafsV6XattrEntry::new();
                entry.set_name_len((key.byte_size() - prefix_len) as u8);
                entry.set_name_index(index);
                entry.set_value_size(value.len() as u16);

                w.write_all(entry.as_ref())?;
                w.write_all(&key.as_bytes()[prefix_len..])?;
                w.write_all(value.as_ref())?;

                let size =
                    size_of::<RafsV6XattrEntry>() + key.byte_size() - prefix_len + value.len();
                let padding =
                    round_up(size as u64, size_of::<RafsV6XattrEntry>() as u64) as usize - size;
                w.write_padding(padding)?;
            }
        }

        Ok(0)
    }

    /// Set the page cache sharing fingerprint stored under [`RAFSV6_ISHARE_XATTR_NAME`].
    pub fn set_ishare_fingerprint(&mut self, value: Vec<u8>) {
        self.pairs
            .insert(OsString::from(RAFSV6_ISHARE_XATTR_NAME), value);
    }

    fn match_prefix(key: &OsStr) -> RafsResult<(u8, usize)> {
        if key == RAFSV6_ISHARE_XATTR_NAME {
            return Ok((EROFS_XATTR_LONG_PREFIX, key.len()));
        }
        let key_str = key.to_string_lossy();
        let pos = RAFSV6_XATTR_TYPES
            .iter()
            .position(|x| key_str.starts_with(x.prefix))
            .ok_or_else(|| {
                RafsError::InvalidMetadata(format!("xattr prefix {:?} is not valid", key))
            })?;
        Ok((
            RAFSV6_XATTR_TYPES[pos].index,
            RAFSV6_XATTR_TYPES[pos].prefix_len,
        ))
    }
}

#[derive(Clone, Default, Debug)]
pub struct RafsV6PrefetchTable {
    /// List of inode numbers for prefetch.
    /// Note: It's not inode index of inodes table being stored here.
    pub inodes: Vec<u32>,
}

impl RafsV6PrefetchTable {
    /// Create a new instance of `RafsV6PrefetchTable`.
    pub fn new() -> RafsV6PrefetchTable {
        RafsV6PrefetchTable { inodes: vec![] }
    }

    /// Get content size of the inode prefetch table.
    pub fn size(&self) -> usize {
        self.len() * size_of::<u32>()
    }

    /// Get number of entries in the prefetch table.
    pub fn len(&self) -> usize {
        self.inodes.len()
    }

    /// Check whether the inode prefetch table is empty.
    pub fn is_empty(&self) -> bool {
        self.inodes.is_empty()
    }

    /// Add an inode into the inode prefetch table.
    pub fn add_entry(&mut self, ino: u32) {
        self.inodes.push(ino);
    }

    /// Store the inode prefetch table to a writer.
    pub fn store(&mut self, w: &mut dyn RafsIoWrite) -> RafsResult<usize> {
        // SAFETY: `u32` has no padding, so its bytes are initialized; `u8` has alignment 1, so the
        // middle slice covers the whole table.
        let (_, data, _) = unsafe { self.inodes.align_to::<u8>() };
        w.write_all(data.as_ref())?;

        // OK. Let's see if we have to align... :-(
        // let cur_len = self.inodes.len() * size_of::<u32>();

        Ok(data.len())
    }

    /// Load a inode prefetch table from a reader.
    ///
    /// Note: Generally, prefetch happens after loading bootstrap, so with methods operating
    /// files with changing their offset won't bring errors. But we still use `pread` now so as
    /// to make this method more stable and robust. Even dup(2) can't give us a separated file struct.
    pub fn load_prefetch_table_from(
        &mut self,
        r: &mut RafsIoReader,
        offset: u64,
        entries: usize,
    ) -> RafsResult<usize> {
        // `entries` comes from the superblock: check it against the file before allocating.
        let end = r.seek_to_end(0)?;
        if (entries as u64)
            .checked_mul(size_of::<u32>() as u64)
            .and_then(|size| offset.checked_add(size))
            .is_none_or(|table_end| table_end > end)
        {
            return Err(RafsError::InvalidMetadata(format!(
                "prefetch table at offset {} with {} entries exceeds the bootstrap size {}",
                offset, entries, end
            )));
        }
        self.inodes = vec![0u32; entries];

        // SAFETY: `u32` has no padding and every byte pattern is a valid `u32`, so the table can be
        // filled as bytes; `u8` has alignment 1, so the middle slice covers the whole table.
        let (_, data, _) = unsafe { self.inodes.align_to_mut::<u8>() };
        r.seek_to_offset(offset)?;
        r.read_exact(data)?;

        Ok(data.len())
    }
}

#[cfg(kani)]
mod verification {
    use super::*;

    /// Error messages are not under test, and formatting them dominates the solver's time.
    fn no_format(_args: std::fmt::Arguments<'_>) -> String {
        String::new()
    }

    /// Whether validation accepted the image. The error is leaked: `RafsError` can hold an
    /// `io::Error`, whose boxed `dyn Error` the solver cannot bound, so dropping one unwinds
    /// forever.
    fn accepted<T>(result: RafsResult<T>) -> Option<T> {
        match result {
            Ok(v) => Some(v),
            Err(e) => {
                std::mem::forget(e);
                None
            }
        }
    }

    /// Validating an untrusted primary superblock the way `try_load_v6` does never panics, and an
    /// accepted one places the metadata area inside the bootstrap.
    #[kani::proof]
    #[kani::stub(std::fmt::format, no_format)]
    fn superblock_decides_every_image() {
        let meta_size: u64 = kani::any();
        let mut sb = RafsV6SuperBlock::new();
        sb.as_mut()
            .copy_from_slice(&kani::any::<[u8; size_of::<RafsV6SuperBlock>()]>());
        let Some(block_size) = accepted(sb.validate(meta_size)) else {
            return;
        };
        assert!(sb.meta_addr() as u64 * block_size <= meta_size);
        assert!(sb.device_table_end() <= meta_size);
    }

    /// Validating an untrusted superblock pair the way `try_load_v6` does never panics, and an
    /// accepted pair places every table after the device table and inside the bootstrap.
    #[kani::proof]
    // validate loops only over the extended superblock's few tables; CBMC cannot see that bound.
    #[kani::unwind(8)]
    #[kani::stub(std::fmt::format, no_format)]
    fn extended_superblock_decides_every_image() {
        let meta_size: u64 = kani::any();
        let mut sb = RafsV6SuperBlock::new();
        sb.as_mut()
            .copy_from_slice(&kani::any::<[u8; size_of::<RafsV6SuperBlock>()]>());
        let Some(block_size) = accepted(sb.validate(meta_size)) else {
            return;
        };

        let mut ext = RafsV6SuperBlockExt::new();
        ext.as_mut()
            .copy_from_slice(&kani::any::<[u8; size_of::<RafsV6SuperBlockExt>()]>());
        if accepted(ext.validate(meta_size, &sb, block_size, kani::any())).is_none() {
            return;
        }
        if ext.blob_table_size() > 0 {
            assert!(ext.blob_table_offset() >= sb.device_table_end());
        }
        assert!(ext.blob_table_offset() + ext.blob_table_size() as u64 <= meta_size);
        if ext.chunk_table_size() > 0 {
            assert!(ext.chunk_table_offset() + ext.chunk_table_size() <= meta_size);
        }
    }
}

#[cfg(test)]
pub(crate) mod test_util {
    use super::*;

    /// Bootstrap size for the device table tests: 32 blocks of 4 KiB.
    pub(crate) const DEVSLOT_TEST_END: u64 = 32 * EROFS_BLOCK_SIZE_4096;

    /// An extended superblock with valid flags and a blob table of `blobs` entries at `offset`.
    pub(crate) fn test_ext_sb(blob_table_offset: u64, blobs: u16) -> RafsV6SuperBlockExt {
        let mut ext = RafsV6SuperBlockExt::new();
        ext.set_compressor(compress::Algorithm::None);
        ext.set_digester(digest::Algorithm::Sha256);
        ext.set_chunk_size(0x10_0000);
        ext.set_blob_table_offset(blob_table_offset);
        ext.set_blob_table_size(blobs as u32 * size_of::<RafsV6Blob>() as u32);
        ext
    }

    /// A primary superblock with `devices` device slots and its metadata area at `meta_addr`.
    pub(crate) fn test_sb(devices: u16, meta_addr: u64) -> RafsV6SuperBlock {
        let mut sb = RafsV6SuperBlock::new();
        sb.set_inos(1);
        sb.set_extra_devices(devices);
        if devices == 0 {
            // Images without devices must carry 0 (or the legacy 4096) blocks.
            sb.set_blocks(0);
        }
        sb.set_meta_addr(meta_addr);
        if meta_addr == 0 {
            // The builder puts the root inode at the first block past the superblocks.
            sb.set_root_nid((EROFS_BLOCK_SIZE_4096 / EROFS_INODE_SLOT_SIZE as u64) as u16);
        }
        sb
    }
}

#[cfg(test)]
mod tests {
    use super::test_util::*;
    use super::*;
    use crate::metadata::RafsVersion;
    use crate::{BufWriter, RafsIoRead};
    use std::fs::OpenOptions;
    use std::io::Write;
    use vmm_sys_util::tempfile::TempFile;

    #[test]
    fn test_super_block_load_store() {
        let mut sb = RafsV6SuperBlock::new();
        let temp = TempFile::new().unwrap();
        let w = OpenOptions::new()
            .read(true)
            .write(true)
            .open(temp.as_path())
            .unwrap();
        let r = OpenOptions::new()
            .read(true)
            .write(false)
            .open(temp.as_path())
            .unwrap();
        let mut writer = BufWriter::new(w);
        let mut reader: Box<dyn RafsIoRead> = Box::new(r);

        sb.s_blocks = 0x1000;
        sb.s_extra_devices = 5;
        sb.s_inos = 0x200;
        sb.store(&mut writer).unwrap();
        writer.flush().unwrap();

        let mut sb2 = RafsV6SuperBlock::new();
        sb2.load(&mut reader).unwrap();
        assert_eq!(sb2.s_magic, EROFS_SUPER_MAGIC_V1.to_le());
        assert_eq!(sb2.s_blocks, 0x1000u32.to_le());
        assert_eq!(sb2.s_extra_devices, 5u16.to_le());
        assert_eq!(sb2.s_inos, 0x200u64.to_le());
        assert_eq!(sb2.s_feature_compat, EROFS_FEATURE_COMPAT_RAFS_V6.to_le());
        assert_eq!(
            sb2.s_feature_incompat,
            (EROFS_FEATURE_INCOMPAT_CHUNKED_FILE | EROFS_FEATURE_INCOMPAT_DEVICE_TABLE).to_le()
        );
    }

    #[test]
    fn test_rafs_v6_inode_extended() {
        let temp = TempFile::new().unwrap();
        let w = OpenOptions::new()
            .read(true)
            .write(true)
            .open(temp.as_path())
            .unwrap();
        let r = OpenOptions::new()
            .read(true)
            .write(false)
            .open(temp.as_path())
            .unwrap();
        let mut writer = BufWriter::new(w);
        let mut reader: Box<dyn RafsIoRead> = Box::new(r);

        let mut inode = RafsV6InodeExtended::new();
        assert_eq!(
            inode.i_format,
            u16::to_le(EROFS_INODE_LAYOUT_EXTENDED | (EROFS_INODE_FLAT_PLAIN << 1))
        );
        inode.set_data_layout(EROFS_INODE_FLAT_INLINE);
        assert_eq!(
            inode.i_format,
            u16::to_le(EROFS_INODE_LAYOUT_EXTENDED | (EROFS_INODE_FLAT_INLINE << 1))
        );
        inode.set_inline_plain_layout();
        assert_eq!(
            inode.i_format,
            u16::to_le(EROFS_INODE_LAYOUT_EXTENDED | (EROFS_INODE_FLAT_PLAIN << 1))
        );
        inode.set_inline_inline_layout();
        assert_eq!(
            inode.i_format,
            u16::to_le(EROFS_INODE_LAYOUT_EXTENDED | (EROFS_INODE_FLAT_INLINE << 1))
        );
        inode.set_chunk_based_layout();
        assert_eq!(
            inode.i_format,
            u16::to_le(EROFS_INODE_LAYOUT_EXTENDED | (EROFS_INODE_CHUNK_BASED << 1))
        );
        inode.set_uidgid(1, 2);
        inode.set_mtime(3, 4);
        inode.store(&mut writer).unwrap();
        writer.flush().unwrap();

        let mut inode2 = RafsV6InodeExtended::new();
        inode2.load(&mut reader).unwrap();
        assert_eq!(inode2.i_uid, 1u32.to_le());
        assert_eq!(inode2.i_gid, 2u32.to_le());
        assert_eq!(inode2.i_mtime, 3u64.to_le());
        assert_eq!(inode2.i_mtime_nsec, 4u32.to_le());
        assert_eq!(
            inode2.i_format,
            u16::to_le(EROFS_INODE_LAYOUT_EXTENDED | (EROFS_INODE_CHUNK_BASED << 1))
        );
    }

    #[test]
    fn test_rafs_v6_chunk_header() {
        let chunk_size: u32 = 1024 * 1024;
        let header = RafsV6InodeChunkHeader::new(chunk_size as u64, EROFS_BLOCK_SIZE_4096);
        let target = EROFS_CHUNK_FORMAT_INDEXES_FLAG | (20 - 12) as u16;
        assert_eq!(u16::from_le(header.format), target);
    }

    #[test]
    fn test_rafs_v6_chunk_header_block_sizes() {
        // A 1 MiB chunk (20 bits) must encode `log2(chunk) - log2(block)` for every supported
        // EROFS block size without panicking — this guards the 16 KiB / 64 KiB build path.
        let chunk_size: u64 = 1024 * 1024;
        for (block_size, block_bits) in [
            (EROFS_BLOCK_SIZE_512, EROFS_BLOCK_BITS_9),
            (EROFS_BLOCK_SIZE_4096, EROFS_BLOCK_BITS_12),
            (EROFS_BLOCK_SIZE_16384, EROFS_BLOCK_BITS_14),
            (EROFS_BLOCK_SIZE_65536, EROFS_BLOCK_BITS_16),
        ] {
            let header = RafsV6InodeChunkHeader::new(chunk_size, block_size);
            let target = EROFS_CHUNK_FORMAT_INDEXES_FLAG | (20 - block_bits as u16);
            assert_eq!(
                u16::from_le(header.format),
                target,
                "unexpected chunk format for block size {}",
                block_size
            );
        }
    }

    #[test]
    fn test_rafs_v6_super_block_block_sizes() {
        // The superblock must round-trip its block-size encoding and validate for 4 K / 16 K / 64 K.
        for (block_size, block_bits) in [
            (EROFS_BLOCK_SIZE_4096, EROFS_BLOCK_BITS_12),
            (EROFS_BLOCK_SIZE_16384, EROFS_BLOCK_BITS_14),
            (EROFS_BLOCK_SIZE_65536, EROFS_BLOCK_BITS_16),
        ] {
            let mut sb = RafsV6SuperBlock::new();
            sb.set_block_bits(block_bits);
            assert_eq!(sb.blkszbits(), block_bits);
            assert_eq!(sb.block_size(), Some(block_size));

            // A bootstrap must be at least one logical block; a sub-block size is rejected up
            // front, using the image's real block size rather than a hardcoded 4 KiB.
            assert!(
                sb.validate(block_size - 1).is_err(),
                "sub-block metadata size must be rejected for block size {}",
                block_size
            );
        }
    }

    #[test]
    fn test_rafs_v6_chunk_addr() {
        let temp = TempFile::new().unwrap();
        let w = OpenOptions::new()
            .read(true)
            .write(true)
            .open(temp.as_path())
            .unwrap();
        let r = OpenOptions::new()
            .read(true)
            .write(false)
            .open(temp.as_path())
            .unwrap();
        let mut writer = BufWriter::new(w);
        let mut reader: Box<dyn RafsIoRead> = Box::new(r);

        let mut chunk = RafsV6InodeChunkAddr::new();
        chunk.set_blob_index(3);
        chunk.set_blob_ci_index(0x123456);
        chunk.set_block_addr(0xa5a53412);
        chunk.store(&mut writer).unwrap();
        writer.flush().unwrap();
        let mut chunk2 = RafsV6InodeChunkAddr::new();
        chunk2.load(&mut reader).unwrap();
        assert_eq!(chunk2.blob_index().unwrap(), 3);
        assert_eq!(chunk2.blob_ci_index(), 0x123456);
        assert_eq!(chunk2.block_addr(), 0xa5a53412);
        assert!(chunk2.validate(4));
        assert!(chunk2.validate(3));
        assert!(!chunk2.validate(2));
    }

    #[test]
    fn test_rafs_v6_device() {
        let temp = TempFile::new().unwrap();
        let w = OpenOptions::new()
            .read(true)
            .write(true)
            .open(temp.as_path())
            .unwrap();
        let r = OpenOptions::new()
            .read(true)
            .write(false)
            .open(temp.as_path())
            .unwrap();
        let mut writer = BufWriter::new(w);
        let mut reader: Box<dyn RafsIoRead> = Box::new(r);

        let id = [0xa5u8; 64];
        let mut device = RafsV6Device::new();
        device.set_blocks(0x1234);
        device.set_blob_id(&id);
        device.store(&mut writer).unwrap();
        writer.flush().unwrap();
        let mut device2 = RafsV6Device::new();
        device2.load(&mut reader).unwrap();
        assert_eq!(device2.blocks(), 0x1234);
        assert_eq!(device.blob_id(), &id);
    }

    #[test]
    fn test_rafs_v6_device_blob_id_must_be_hex() {
        let mut device = RafsV6Device::new();
        device.set_blocks(1);
        device.set_blob_id(&[b'a'; 64]);
        device.validate().unwrap();
        device.set_blob_id(&[b'x'; 64]);
        device.validate().unwrap();

        let mut id = [b'a'; 64];
        id[..18].copy_from_slice(b"../../../etc/shado");
        device.set_blob_id(&id);
        assert!(device.validate().is_err());
        device.set_blob_id(&[b'A'; 64]);
        assert!(device.validate().is_err());
        let mut id = [0u8; 64];
        id[..4].copy_from_slice(b"abcd");
        device.set_blob_id(&id);
        assert!(device.validate().is_err());
    }

    #[test]
    fn test_rafs_xattr_count_v6() {
        let mut xattrs = RafsXAttrs::new();
        xattrs.add(OsString::from("user.a"), vec![1u8]).unwrap();
        xattrs.add(OsString::from("trusted.b"), vec![2u8]).unwrap();

        assert_eq!(xattrs.count_v6(), 5);

        let xattrs2 = RafsXAttrs::new();
        assert_eq!(xattrs2.count_v6(), 0);
    }

    #[test]
    fn test_rafs_xattr_size_v6() {
        let mut xattrs = RafsXAttrs::new();
        xattrs.add(OsString::from("user.a"), vec![1u8]).unwrap();
        xattrs.add(OsString::from("trusted.b"), vec![2u8]).unwrap();

        let size = 12 + 8 + 8;
        assert_eq!(xattrs.aligned_size_v6(), size);

        let xattrs2 = RafsXAttrs::new();
        assert_eq!(xattrs2.aligned_size_v6(), 0);

        let mut xattrs2 = RafsXAttrs::new();
        xattrs2.add(OsString::from("user.a"), vec![1u8]).unwrap();
        xattrs2
            .add(OsString::from("unknown.b"), vec![2u8])
            .unwrap_err();
    }

    #[test]
    fn test_rafs_xattr_store_v6() {
        let temp = TempFile::new().unwrap();
        let w = OpenOptions::new()
            .read(true)
            .write(true)
            .open(temp.as_path())
            .unwrap();
        let r = OpenOptions::new()
            .read(true)
            .write(false)
            .open(temp.as_path())
            .unwrap();
        let mut writer = BufWriter::new(w);
        let mut reader: Box<dyn RafsIoRead> = Box::new(r);

        let mut xattrs = RafsXAttrs::new();
        xattrs.add(OsString::from("user.nydus"), vec![1u8]).unwrap();
        xattrs
            .add(
                OsString::from("trusted.abc"),
                vec![11u8, 12u8, 13u8, 14u8, 15u8],
            )
            .unwrap();
        xattrs
            .add(
                OsString::from("system.posix_acl_default"),
                vec![7u8, 8u8, 9u8, 10u8],
            )
            .unwrap();
        xattrs
            .add(
                OsString::from("system.posix_acl_access"),
                vec![4u8, 5u8, 6u8],
            )
            .unwrap();
        xattrs
            .add(OsString::from("security.rafs"), vec![2u8, 3u8])
            .unwrap();
        xattrs.store_v6(&mut writer).unwrap();
        writer.flush().unwrap();

        let mut header = RafsV6XattrIbodyHeader::new();
        header.load(&mut reader).unwrap();
        let mut size = size_of::<RafsV6XattrIbodyHeader>();

        assert_eq!(header.h_shared_count, 0u8);

        let target1 = RafsV6XattrEntry {
            e_name_len: 5u8,   // "nydus"
            e_name_index: 1u8, // EROFS_XATTR_INDEX_USER
            e_value_size: u16::to_le(1u16),
        };

        let target2 = RafsV6XattrEntry {
            e_name_len: 0u8,   // ""
            e_name_index: 2u8, // EROFS_XATTR_INDEX_POSIX_ACL_ACCESS
            e_value_size: u16::to_le(3u16),
        };

        let target3 = RafsV6XattrEntry {
            e_name_len: 0u8,   // ""
            e_name_index: 3u8, // EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT
            e_value_size: u16::to_le(4u16),
        };

        let target4 = RafsV6XattrEntry {
            e_name_len: 3u8,   // "abc"
            e_name_index: 4u8, // EROFS_XATTR_INDEX_TRUSTED
            e_value_size: u16::to_le(5u16),
        };

        let target5 = RafsV6XattrEntry {
            e_name_len: 4u8,   // "rafs"
            e_name_index: 6u8, // EROFS_XATTR_INDEX_SECURITY
            e_value_size: u16::to_le(2u16),
        };

        let targets = [target5, target2, target3, target4, target1];

        let mut entries: Vec<RafsV6XattrEntry> = Vec::with_capacity(targets.len());
        for _i in 0..targets.len() {
            let mut entry = RafsV6XattrEntry::new();
            reader.read_exact(entry.as_mut()).unwrap();
            size += round_up(
                (size_of::<RafsV6XattrEntry>()
                    + entry.e_name_len as usize
                    + entry.e_value_size as usize) as u64,
                size_of::<RafsV6XattrEntry>() as u64,
            ) as usize;
            reader.seek_to_offset(size as u64).unwrap();
            entries.push(entry);
        }

        assert!(entries == targets);
    }

    #[test]
    fn test_invalid_blob_idx_from_chunk_addr() {
        let mut addr = RafsV6InodeChunkAddr::new();
        assert!(addr.blob_index().is_err());
        addr.set_blob_index(8);
        assert_eq!(addr.blob_index().unwrap(), 8);

        assert_eq!(addr.blob_ci_index(), 0);
        addr.set_blob_ci_index(131);
        assert_eq!(addr.blob_ci_index(), 131);

        assert_eq!(addr.block_addr(), 0);
        addr.set_block_addr(179);
        assert_eq!(addr.block_addr(), 179);
    }

    #[test]
    fn test_rsfs_v6_super_block() {
        let mut blk = RafsV6SuperBlock::new();
        assert!(blk.validate(0).is_err());

        blk.set_inos(10);
        blk.set_blocks(100);
        blk.set_root_nid(1000);
        assert_eq!(blk.s_inos, 10);
        assert_eq!(blk.s_blocks, 100);
        assert_eq!(blk.s_root_nid, 1000);

        blk.set_block_bits(EROFS_BLOCK_BITS_9);
        blk.set_meta_addr(1024 * 1024);
        assert_eq!(
            blk.s_meta_blkaddr,
            (1024 * 1024) / EROFS_BLOCK_SIZE_512 as u32
        );

        blk.set_block_bits(EROFS_BLOCK_BITS_12);
        blk.set_meta_addr(1024 * 1024);
        assert_eq!(
            blk.s_meta_blkaddr,
            (1024 * 1024) / EROFS_BLOCK_SIZE_4096 as u32
        );
    }

    #[test]
    fn test_rafs_v6_super_block_ext() {
        let mut ext = RafsV6SuperBlockExt::new();
        ext.set_compressor(compress::Algorithm::GZip);
        ext.set_has_xattr();
        ext.set_explicit_uidgid();
        ext.set_inlined_chunk_digest();
        ext.set_tarfs_mode();
        ext.set_digester(digest::Algorithm::Blake3);
        ext.set_chunk_table(1024, 1024);
        ext.set_cipher(crypt::Algorithm::Aes128Xts);

        assert_ne!(ext.s_flags & RafsSuperFlags::COMPRESSION_GZIP.bits(), 0);
        assert_ne!(ext.s_flags & RafsSuperFlags::HAS_XATTR.bits(), 0);
        assert_ne!(ext.s_flags & RafsSuperFlags::EXPLICIT_UID_GID.bits(), 0);
        assert_ne!(ext.s_flags & RafsSuperFlags::INLINED_CHUNK_DIGEST.bits(), 0);
        assert_ne!(ext.s_flags & RafsSuperFlags::TARTFS_MODE.bits(), 0);
        assert_ne!(ext.s_flags & RafsSuperFlags::HASH_BLAKE3.bits(), 0);
        assert_eq!(ext.chunk_table_size(), 1024);
        assert_eq!(ext.chunk_table_offset(), 1024);
        assert_ne!(
            ext.s_flags & RafsSuperFlags::ENCRYPTION_ASE_128_XTS.bits(),
            0
        );
    }

    /// The superblock names exactly one digest algorithm; changing it leaves no other bit behind.
    #[test]
    fn test_rafs_v6_super_block_ext_digester() {
        use digest::Algorithm::{Blake3, KangarooTwelve, Sha256};
        let end = DEVSLOT_TEST_END;
        let bs = EROFS_BLOCK_SIZE_4096;
        let sb = test_sb(2, 4 * bs);
        let mut ext = test_ext_sb(2 * bs, 2);
        let hashes = RafsSuperFlags::HASH_BLAKE3
            | RafsSuperFlags::HASH_SHA256
            | RafsSuperFlags::HASH_KANGAROOTWELVE;
        for algorithm in [KangarooTwelve, Sha256, KangarooTwelve, Blake3] {
            ext.set_digester(algorithm);
            assert_eq!(
                ext.s_flags & hashes.bits(),
                RafsSuperFlags::from(algorithm).bits()
            );
            ext.validate(end, &sb, bs, 0).unwrap();
        }
        ext.s_flags |= RafsSuperFlags::HASH_KANGAROOTWELVE.bits();
        assert!(ext.validate(end, &sb, bs, 0).is_err());
        ext.s_flags &= !hashes.bits();
        assert!(ext.validate(end, &sb, bs, 0).is_err());
    }

    #[test]
    fn test_rafs_v6_super_block_ext_implicit_dir_table() {
        let mut ext = test_ext_sb(EROFS_BLOCK_SIZE_4096, 0);
        ext.set_implicit_dir_table_offset(EROFS_BLOCK_SIZE_4096 + 8);
        ext.set_implicit_dir_table_size(8);
        assert_eq!(ext.implicit_dir_table_offset(), EROFS_BLOCK_SIZE_4096 + 8);
        assert_eq!(ext.implicit_dir_table_size(), 8);

        let sb = test_sb(0, 2 * EROFS_BLOCK_SIZE_4096);
        let end = 3 * EROFS_BLOCK_SIZE_4096;
        let bs = sb.validate(end).unwrap();
        ext.validate(end, &sb, bs, 0).unwrap();

        let (mut reader, mut writer) = get_streams();
        writer
            .seek_offset((EROFS_SUPER_OFFSET + EROFS_SUPER_BLOCK_SIZE) as u64)
            .unwrap();
        ext.store(&mut writer).unwrap();
        writer.flush().unwrap();
        let mut loaded = RafsV6SuperBlockExt::new();
        loaded.load(&mut reader).unwrap();
        assert_eq!(
            loaded.implicit_dir_table_offset(),
            EROFS_BLOCK_SIZE_4096 + 8
        );
        assert_eq!(loaded.implicit_dir_table_size(), 8);

        // Misaligned size, table past the end, and table inside the superblocks are rejected.
        ext.set_implicit_dir_table_size(6);
        assert!(ext.validate(end, &sb, bs, 0).is_err());
        ext.set_implicit_dir_table_size(8);
        ext.set_implicit_dir_table_offset(end - 8);
        assert!(ext.validate(end, &sb, bs, 0).is_err());
        let past_end = 2 * EROFS_BLOCK_SIZE_4096;
        ext.set_implicit_dir_table_offset(past_end - 4);
        assert!(ext.validate(past_end, &sb, bs, 0).is_err());
        ext.set_implicit_dir_table_offset(EROFS_DEVTABLE_OFFSET as u64 - 8);
        assert!(ext.validate(end, &sb, bs, 0).is_err());
    }

    #[test]
    fn test_rafs_v6_super_block_ext_rejects_tables_in_devslots() {
        // 53 device slots end exactly at 8 KiB, the second 4 KiB block boundary; 54 overlap it.
        let at = 2 * EROFS_BLOCK_SIZE_4096;
        let far = 16 * EROFS_BLOCK_SIZE_4096;
        let end = DEVSLOT_TEST_END;
        let fits = test_sb(53, 24 * EROFS_BLOCK_SIZE_4096);
        let overlaps = test_sb(54, 24 * EROFS_BLOCK_SIZE_4096);
        let bs = fits.validate(end).unwrap();
        overlaps.validate(end).unwrap();
        assert_eq!(fits.device_table_end(), at);

        // Each table at the 8 KiB boundary: accepted after 53 slots, rejected after 54.
        // The chunk table follows the inode area, which already starts past the slots.
        let blob_table = |devices| test_ext_sb(at, devices);
        let prefetch_table = |devices| {
            let mut ext = test_ext_sb(far, devices);
            ext.set_prefetch_table_size(4);
            ext.set_prefetch_table_offset(at);
            ext
        };
        let implicit_dir_table = |devices| {
            let mut ext = test_ext_sb(far, devices);
            ext.set_implicit_dir_table_size(4);
            ext.set_implicit_dir_table_offset(at);
            ext
        };
        let cases: [(&str, &dyn Fn(u16) -> RafsV6SuperBlockExt); 3] = [
            ("blob", &blob_table),
            ("prefetch", &prefetch_table),
            ("implicit dir", &implicit_dir_table),
        ];
        for (name, ext) in cases {
            ext(53).validate(end, &fits, bs, 0).unwrap();
            assert!(
                ext(54).validate(end, &overlaps, bs, 0).is_err(),
                "{name} table"
            );
        }

        // A prefetch table need not be block aligned: 4 bytes into the slots is rejected.
        let mut ext = prefetch_table(53);
        ext.set_prefetch_table_offset(at - 4);
        assert!(ext.validate(end, &fits, bs, 0).is_err());
    }

    #[test]
    fn test_rafs_v6_super_block_rejects_device_table_overlaps() {
        // The device table itself must fit in the bootstrap.
        let block = EROFS_BLOCK_SIZE_4096;
        test_sb(21, block).validate(block).unwrap();
        assert!(test_sb(22, block).validate(block).is_err());

        // The metadata area must not start inside the device table (54 slots end at 0x2080),
        // except in an image with no devices, whose area starts at block 0.
        let end = DEVSLOT_TEST_END;
        test_sb(54, 3 * block).validate(end).unwrap();
        assert!(test_sb(54, 2 * block).validate(end).is_err());
        assert!(test_sb(54, block).validate(end).is_err());
        test_sb(0, 0).validate(end).unwrap();
        assert!(test_sb(2, 0).validate(end).is_err());

        // At block 0 the root inode itself must start at 4 KiB or later.
        let mut sb = test_sb(0, 0);
        sb.set_root_nid((EROFS_SUPER_OFFSET as usize / EROFS_INODE_SLOT_SIZE) as u16);
        assert!(sb.validate(end).is_err());
        let first = (EROFS_BLOCK_SIZE_4096 as usize / EROFS_INODE_SLOT_SIZE) as u16;
        sb.set_root_nid(first - 1);
        assert!(sb.validate(end).is_err());
        sb.set_root_nid(first);
        sb.validate(end).unwrap();

        // Without devices the area may sit at block 0 or past the device table offset, but not
        // inside the superblocks: with 512-byte blocks, block 1 starts inside the superblock.
        let small = |meta_addr| {
            let mut sb = test_sb(0, 0);
            sb.set_block_bits(EROFS_BLOCK_BITS_9);
            sb.set_meta_addr(meta_addr);
            sb.validate(end)
        };
        small(0).unwrap();
        small(3 * EROFS_BLOCK_SIZE_512).unwrap();
        assert!(small(EROFS_BLOCK_SIZE_512).is_err());
        assert!(small(2 * EROFS_BLOCK_SIZE_512).is_err());
    }

    #[test]
    fn test_rafs_v6_super_block_ext_rejects_tables_in_inode_area() {
        // 2 slots end at 0x680; the blob table fills 0x2000..0x2200.
        let end = DEVSLOT_TEST_END;
        let bs = EROFS_BLOCK_SIZE_4096;
        let blob_end = 2 * bs + 2 * size_of::<RafsV6Blob>() as u64;
        let at_meta = |meta_addr: u64, ext: &RafsV6SuperBlockExt| {
            let sb = test_sb(2, meta_addr);
            sb.validate(end).unwrap();
            ext.validate(end, &sb, bs, 0)
        };

        let mut ext = test_ext_sb(2 * bs, 2);
        at_meta(3 * bs, &ext).unwrap();
        assert!(at_meta(2 * bs, &ext).is_err());

        ext.set_prefetch_table_offset(blob_end);
        ext.set_prefetch_table_size(4);
        at_meta(3 * bs, &ext).unwrap();
        ext.set_prefetch_table_offset(3 * bs - 8);
        ext.set_prefetch_table_size(8);
        at_meta(3 * bs, &ext).unwrap();
        ext.set_prefetch_table_size(12);
        assert!(at_meta(3 * bs, &ext).is_err());
        ext.set_prefetch_table_size(0);

        ext.set_implicit_dir_table_offset(3 * bs - 8);
        ext.set_implicit_dir_table_size(8);
        at_meta(3 * bs, &ext).unwrap();
        ext.set_implicit_dir_table_size(12);
        assert!(at_meta(3 * bs, &ext).is_err());
        ext.set_implicit_dir_table_size(0);

        // The chunk table and the xattr prefix table follow the root inode (nid 0, 32 bytes).
        let chunk = size_of::<RafsV5ChunkInfo>() as u64;
        ext.set_chunk_table(4 * bs, chunk);
        at_meta(3 * bs, &ext).unwrap();
        ext.set_chunk_table(3 * bs, chunk);
        assert!(at_meta(3 * bs, &ext).is_err());
        ext.set_chunk_table(2 * bs, chunk);
        assert!(at_meta(3 * bs, &ext).is_err());
        ext.set_chunk_table(4 * bs, chunk);

        let prefix_size = ishare_xattr_prefix_table().len() as u64;
        let with_prefix = |prefix: u64, size: u64| {
            let mut sb = test_sb(2, 3 * bs);
            sb.set_ishare_xattr_prefix(prefix).unwrap();
            sb.validate(end).unwrap();
            ext.validate(end, &sb, bs, size)
        };
        with_prefix(3 * bs + 32, prefix_size).unwrap();
        // 4-byte aligned is enough: the kernel reads it at `xattr_prefix_start * 4`.
        with_prefix(3 * bs + 36, prefix_size).unwrap();
        with_prefix(4 * bs + chunk, prefix_size).unwrap();
        assert!(with_prefix(3 * bs + 28, prefix_size).is_err());
        assert!(with_prefix(4 * bs + 8, prefix_size).is_err());
        // The kernel reads the stored entry length, so a longer entry can reach the chunk table.
        let tight = (4 * bs - prefix_size) & !3;
        with_prefix(tight, prefix_size).unwrap();
        assert!(with_prefix(tight, prefix_size + 8).is_err());
        assert!(with_prefix(end - 4, prefix_size).is_err());
    }

    #[test]
    fn test_rafs_v6_super_block_ext_table_presence_and_overlap() {
        let end = DEVSLOT_TEST_END;
        let bs = EROFS_BLOCK_SIZE_4096;
        let sb = test_sb(2, 4 * bs);
        sb.validate(end).unwrap();
        let ext = || test_ext_sb(2 * bs, 2);
        ext().validate(end, &sb, bs, 0).unwrap();

        // A table with a size but offset 0 is not absent: it would be read from the superblock.
        let mut e = ext();
        e.set_chunk_table(0, size_of::<RafsV5ChunkInfo>() as u64);
        assert!(e.validate(end, &sb, bs, 0).is_err());
        let mut e = ext();
        e.set_implicit_dir_table_size(4);
        assert!(e.validate(end, &sb, bs, 0).is_err());
        // Except the legacy prefetch table, which is treated as absent.
        let mut e = ext();
        e.set_prefetch_table_size(4);
        e.validate(end, &sb, bs, 0).unwrap();

        // Tables before the inodes must not overlap each other.
        let blob_end = 2 * bs + 2 * size_of::<RafsV6Blob>() as u64;
        let mut e = ext();
        e.set_prefetch_table_offset(blob_end);
        e.set_prefetch_table_size(16);
        e.set_implicit_dir_table_offset(blob_end + 16);
        e.set_implicit_dir_table_size(8);
        e.validate(end, &sb, bs, 0).unwrap();
        e.set_implicit_dir_table_offset(blob_end + 8);
        assert!(e.validate(end, &sb, bs, 0).is_err());
        e.set_implicit_dir_table_offset(blob_end - 8);
        assert!(e.validate(end, &sb, bs, 0).is_err());

        // Tables are aligned as the builder aligns them.
        assert!(
            test_ext_sb(2 * bs + 512, 2)
                .validate(end, &sb, bs, 0)
                .is_err()
        );
        let mut e = ext();
        e.set_chunk_table(5 * bs + 8, size_of::<RafsV5ChunkInfo>() as u64);
        assert!(e.validate(end, &sb, bs, 0).is_err());
        let mut e = ext();
        e.set_prefetch_table_offset(blob_end + 4);
        e.set_prefetch_table_size(4);
        assert!(e.validate(end, &sb, bs, 0).is_err());

        // Without devices or blobs, the empty blob table may lie past a `meta_addr` of 0, but
        // an empty table with an offset is still placed: aligned and past the device table.
        let none = test_sb(0, 0);
        none.validate(end).unwrap();
        let mut e = test_ext_sb(bs, 0);
        e.set_chunk_table(2 * bs, 0);
        e.validate(end, &none, bs, 0).unwrap();
        assert!(test_ext_sb(512, 0).validate(end, &none, bs, 0).is_err());
        e.set_chunk_table(2 * bs + 8, 0);
        assert!(e.validate(end, &none, bs, 0).is_err());
    }

    #[test]
    fn test_rafs_v6_load_xattr_prefix_table_size_reads_stored_length() {
        let (mut reader, mut writer) = get_streams();
        let end = 3 * EROFS_BLOCK_SIZE_4096;
        let mut sb = test_sb(0, 0);
        assert_eq!(
            sb.load_xattr_prefix_table_size(&mut reader, end).unwrap(),
            0
        );
        let offset = 2 * EROFS_BLOCK_SIZE_4096;
        sb.set_ishare_xattr_prefix(offset).unwrap();
        writer.seek_offset(offset).unwrap();
        writer.write_all(&300u16.to_le_bytes()).unwrap();
        writer.flush().unwrap();
        assert_eq!(
            sb.load_xattr_prefix_table_size(&mut reader, end).unwrap(),
            302
        );

        // An offset past the bootstrap is invalid metadata, not a short read.
        sb.set_ishare_xattr_prefix(end).unwrap();
        assert!(matches!(
            sb.load_xattr_prefix_table_size(&mut reader, end),
            Err(RafsError::InvalidMetadata(_))
        ));
    }

    #[test]
    fn test_rafs_v6_super_block_ext_rejects_device_table_past_the_end() {
        // A superblock that did not pass `validate` must not make the extended one underflow.
        let sb = test_sb(54, 24 * EROFS_BLOCK_SIZE_4096);
        let ext = test_ext_sb(EROFS_BLOCK_SIZE_4096, 54);
        assert!(matches!(
            ext.validate(EROFS_BLOCK_SIZE_4096, &sb, EROFS_BLOCK_SIZE_4096, 0),
            Err(RafsError::InvalidMetadata(_))
        ));
    }

    #[test]
    fn test_rafs_v6_super_block_rejects_xattr_prefix_count() {
        let mut sb = test_sb(0, 0);
        sb.set_ishare_xattr_prefix(2 * EROFS_BLOCK_SIZE_4096)
            .unwrap();
        sb.validate(DEVSLOT_TEST_END).unwrap();
        sb.s_reserved[SB_RESERVED_XATTR_PREFIX_COUNT] = 2;
        assert!(sb.validate(DEVSLOT_TEST_END).is_err());
    }

    #[test]
    fn test_rafsv6_load_blob_extra_info_matches_slots_to_blob_table() {
        let id = |c: char| c.to_string().repeat(64);
        let temp = TempFile::new().unwrap();
        let mut w = BufWriter::new(OpenOptions::new().write(true).open(temp.as_path()).unwrap());
        for c in ['a', 'b'] {
            let mut slot = RafsV6Device::new();
            slot.set_blob_id(id(c).as_bytes().try_into().unwrap());
            slot.set_blocks(1);
            slot.store(&mut w).unwrap();
        }
        w.flush().unwrap();
        let meta = RafsSuperMeta {
            blob_device_table_count: 2,
            ..RafsSuperMeta::default()
        };
        let load = |ids: &[char]| {
            let table = RafsV6BlobTable {
                entries: ids
                    .iter()
                    .enumerate()
                    .map(|(i, c)| {
                        Arc::new(BlobInfo::new(
                            i as u32,
                            id(*c),
                            0,
                            0,
                            0x10_0000,
                            0,
                            BlobFeatures::empty(),
                        ))
                    })
                    .collect(),
            };
            let mut r = Box::new(std::fs::File::open(temp.as_path()).unwrap()) as RafsIoReader;
            rafsv6_load_blob_extra_info(&meta, &table, &mut r)
        };
        assert_eq!(load(&['a', 'b']).unwrap().len(), 2);
        assert!(load(&['b', 'a']).is_err());
        assert!(load(&['a', 'c']).is_err());
    }

    #[test]
    fn test_rafs_v6_super_block_ext_rejects_device_count_mismatch() {
        let end = DEVSLOT_TEST_END;
        let sb = test_sb(2, 8 * EROFS_BLOCK_SIZE_4096);
        let bs = sb.validate(end).unwrap();
        test_ext_sb(EROFS_BLOCK_SIZE_4096, 2)
            .validate(end, &sb, bs, 0)
            .unwrap();
        for blobs in [0, 1, 3] {
            assert!(
                test_ext_sb(EROFS_BLOCK_SIZE_4096, blobs)
                    .validate(end, &sb, bs, 0)
                    .is_err()
            );
        }
        assert!(
            test_ext_sb(EROFS_BLOCK_SIZE_4096, 2)
                .validate(end, &test_sb(0, 8 * EROFS_BLOCK_SIZE_4096), bs, 0)
                .is_err()
        );
    }

    #[test]
    fn test_rafs_v6_inode_compact() {
        let mut cpt = RafsV6InodeCompact::new();
        cpt.set_size(1024);
        cpt.set_ino(10);
        cpt.set_nlink(2048);
        cpt.set_mode(1);
        cpt.set_u(8);
        cpt.set_uidgid(1, 1);
        cpt.set_mtime(1, 1000);
        cpt.set_rdev(20);
        cpt.set_xattr_inline_count(10);
        cpt.set_data_layout(1);
        assert_eq!(cpt.format().to_le(), 2);
        assert_eq!(cpt.mode(), 1);
        assert_eq!(cpt.size(), 1024);
        assert_eq!(cpt.union(), 8);
        assert_eq!(cpt.ino(), 10);
        assert_eq!(cpt.ugid(), (1, 1));
        assert_eq!(cpt.mtime_s_ns(), (0, 0));
        assert_eq!(cpt.nlink(), 2048);
        assert_eq!(cpt.rdev(), 0);
        assert_eq!(cpt.xattr_inline_count(), 10);
    }

    #[test]
    fn test_rafs_v6_inode_extended_inode() {
        let mut ext = RafsV6InodeExtended::new();
        ext.set_size(1024);
        ext.set_ino(1024);
        ext.set_nlink(1024);
        ext.set_mode(1024);
        ext.set_u(1024);
        ext.set_rdev(1024);
        ext.set_xattr_inline_count(1024);

        assert_eq!(ext.format(), 1);
        assert_eq!(ext.mode(), 1024);
        assert_eq!(ext.size(), 1024);
        assert_eq!(ext.union(), 1024);
        assert_eq!(ext.ino(), 1024);
        assert_eq!(ext.ugid(), (0, 0));
        assert_eq!(ext.mtime_s_ns(), (0, 0));
        assert_eq!(ext.nlink(), 1024);
        assert_eq!(ext.rdev(), 1024);
        assert_eq!(ext.xattr_inline_count(), 1024);
    }

    #[test]
    fn test_v6_inode() {
        let i = new_v6_inode(
            &InodeWrapper::new(RafsVersion::V6),
            EROFS_INODE_FLAT_INLINE,
            1024,
            true,
        );
        assert_eq!(i.ino(), 0);
        assert_eq!(i.size(), 0);
        assert_eq!(i.mtime_s_ns(), (0, 0));
        assert_eq!(i.nlink(), 0);
    }

    #[test]
    fn test_rafs_v6_dirent() {
        let mut dir = RafsV6Dirent::new(0, 1024, EROFS_FILE_TYPE::EROFS_FT_BLKDEV as u8);
        dir.set_name_offset(2048);
        assert_eq!(dir.e_nameoff, 2048);
        // Offsets are relative to a directory block of up to 64 KiB.
        dir.set_name_offset(65000);
        assert_eq!(u16::from_le(dir.e_nameoff), 65000);

        assert_eq!(
            RafsV6Dirent::file_type(crate::metadata::mode_bits(libc::S_IFREG)),
            EROFS_FILE_TYPE::EROFS_FT_REG_FILE as u8
        );
        assert_eq!(
            RafsV6Dirent::file_type(crate::metadata::mode_bits(libc::S_IFDIR)),
            EROFS_FILE_TYPE::EROFS_FT_DIR as u8
        );
        assert_eq!(
            RafsV6Dirent::file_type(crate::metadata::mode_bits(libc::S_IFCHR)),
            EROFS_FILE_TYPE::EROFS_FT_CHRDEV as u8
        );
        assert_eq!(
            RafsV6Dirent::file_type(crate::metadata::mode_bits(libc::S_IFBLK)),
            EROFS_FILE_TYPE::EROFS_FT_BLKDEV as u8
        );
        assert_eq!(
            RafsV6Dirent::file_type(crate::metadata::mode_bits(libc::S_IFIFO)),
            EROFS_FILE_TYPE::EROFS_FT_FIFO as u8
        );
        assert_eq!(
            RafsV6Dirent::file_type(crate::metadata::mode_bits(libc::S_IFSOCK)),
            EROFS_FILE_TYPE::EROFS_FT_SOCK as u8
        );
        assert_eq!(
            RafsV6Dirent::file_type(crate::metadata::mode_bits(libc::S_IFLNK)),
            EROFS_FILE_TYPE::EROFS_FT_SYMLINK as u8
        );
    }

    #[test]
    fn test_rafs_v6_inode_chunk_header() {
        let hdr = RafsV6InodeChunkHeader::new(0x1000_0000, EROFS_BLOCK_SIZE_4096);
        let val = hdr.to_u32();
        let newhdr = RafsV6InodeChunkHeader::from_u32(val);
        assert_eq!(newhdr.format, hdr.format);
        assert_eq!(newhdr.reserved, hdr.reserved);
    }
    #[test]
    fn test_align_offset() {
        assert_eq!(align_offset(1099, 8), 1104);
        assert_eq!(align_offset(1099, 16), 1104);
        assert_eq!(align_offset(1099, 32), 1120);
    }
    #[test]
    fn test_calculate_nid() {
        assert_eq!(calculate_nid(1024, 512), 16);
        assert_eq!(calculate_nid(1024, 768), 8);
        assert_eq!(calculate_nid(2048, 768), 40);
    }

    #[test]
    fn test_rafs_v6_blob() {
        let mut blob = RafsV6Blob {
            cipher_algo: crypt::Algorithm::Aes256Gcm as u32,
            ..RafsV6Blob::default()
        };
        assert!(blob.to_blob_info().is_err());

        blob.blob_id = [0x1u8; BLOB_SHA256_LEN];
        blob.blob_meta_digest = [0xcu8; 32];
        blob.blob_meta_digest[31] = 0xau8;

        blob.cipher_algo = crypt::Algorithm::Aes128Xts as u32;
        let info: BlobInfo = blob.to_blob_info().unwrap();
        RafsV6Blob::from_blob_info(&info).unwrap();
        assert!(RafsV6Blob::from_blob_info(&info).is_ok());

        blob.cipher_algo = crypt::Algorithm::None as u32;
        let info: BlobInfo = blob.to_blob_info().unwrap();
        RafsV6Blob::from_blob_info(&info).unwrap();
        assert!(RafsV6Blob::from_blob_info(&info).is_ok());
    }

    #[test]
    fn test_rafs_v6_blob_table() {
        let mut table = RafsV6BlobTable::new();
        assert_eq!(table.size(), 0);
        table.add(
            "0".to_string(),
            0,
            0,
            1024,
            10,
            0,
            0,
            RafsSuperFlags::empty(),
            [0; 32],
            [0; 32],
            0,
            0,
            false,
            BlobCompressionContextHeader::default(),
            Arc::new(crypt::Algorithm::Aes128Xts.new_cipher().unwrap()),
            Some(CipherContext::default()),
        );
        assert_eq!(table.size(), size_of::<RafsV6Blob>());
        assert!(table.get(0).is_ok());
        assert!(table.get(1).is_err());
    }

    fn get_streams() -> (Box<dyn RafsIoRead>, BufWriter<std::fs::File>) {
        let temp = TempFile::new().unwrap();
        let w = OpenOptions::new()
            .read(true)
            .write(true)
            .open(temp.as_path())
            .unwrap();
        let r = OpenOptions::new()
            .read(true)
            .write(false)
            .open(temp.as_path())
            .unwrap();
        let writer: BufWriter<std::fs::File> = BufWriter::new(w);
        let reader: Box<dyn RafsIoRead> = Box::new(r);
        (reader, writer)
    }

    #[test]
    fn test_rafs_v6_blob_table_store() {
        let mut table = RafsV6BlobTable::new();
        table.add(
            "0".to_string(),
            0,
            0,
            1024,
            10,
            0,
            0,
            RafsSuperFlags::empty(),
            [0; 32],
            [0; 32],
            0,
            0,
            false,
            BlobCompressionContextHeader::default(),
            Arc::new(crypt::Algorithm::Aes128Xts.new_cipher().unwrap()),
            Some(CipherContext::default()),
        );

        let (_reader, mut writer) = get_streams();
        table.store(&mut writer).unwrap();
        writer.flush().unwrap();
    }

    #[test]
    fn test_rafs_v6_xattr_entry() {
        let ent = RafsV6XattrEntry::new();
        assert_eq!(ent.name_index(), 0);
        assert_eq!(ent.name_len(), 0);
        assert_eq!(ent.value_size(), 0);
    }

    #[test]
    fn test_rafs_prefetch_table() {
        let mut table = RafsV6PrefetchTable::new();
        assert_eq!(table.size(), 0);
        assert_eq!(table.len(), 0);
        assert!(table.is_empty());
        table.add_entry(0);
        table.add_entry(1);
        assert_eq!(table.len(), 2);
        assert!(!table.is_empty());

        let (mut reader, mut writer) = get_streams();
        table.store(&mut writer).unwrap();
        writer.flush().unwrap();
        table.inodes.clear();
        assert_eq!(table.len(), 0);
        assert!(table.load_prefetch_table_from(&mut reader, 0, 2).is_ok());
        assert_eq!(table.len(), 2);
        // An entry count from a corrupt superblock is refused before anything is allocated.
        assert!(matches!(
            table.load_prefetch_table_from(&mut reader, 0, 1 << 30),
            Err(RafsError::InvalidMetadata(_))
        ));
        assert!(matches!(
            table.load_prefetch_table_from(&mut reader, u64::MAX, 1),
            Err(RafsError::InvalidMetadata(_))
        ));
    }
}
