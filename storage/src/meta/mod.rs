// Copyright (C) 2021-2023 Alibaba Cloud. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

//! Generate, manage and access blob meta information for RAFS v6 data blobs.
//!
//! RAFS v6 filesystem includes three types of data:
//! - fs meta: contain filesystem meta data including super block, inode table, dirent etc.
//! - blob meta: contain digest and compression context for data chunks.
//! - chunk data: contain chunked file data in compressed or uncompressed form.
//!
//! There are different ways to packing above three types of data into blobs:
//! - meta blob/bootstrap: `fs meta`
//! - native data blob: `chunk data` | `compression context table` | [`chunk digest table`] | [`table of context`]
//! - native data blob with inlined fs meta: `chunk data` | `compression context table` | [`chunk digest table`] | `fs meta` | [`table of content`]
//! - ZRan data blob: `compression context table` | [`chunk digest table`] | [`table of content`]
//! - ZRan data blob with inlined fs meta: `compression context table` | [`chunk digest table`] | `fs meta` | [`table of content`]
//!
//! The blob compression context table contains following information:
//! - chunk compression information table: to locate compressed/uncompressed chunks in the data blob
//! - optional ZRan context table: to support randomly access/decompress gzip file
//! - optional ZRan dictionary table: to support randomly access/decompress gzip file
//!
//! The blob compression context table is laid as below:
//! | `chunk compression info table` | [`ZRan context table`] | [`ZRan dictionary table`]

use std::any::Any;
use std::borrow::Cow;
use std::fs::{File, OpenOptions};
use std::io;
use std::mem::size_of;
use std::ops::{Add, BitAnd, Not};
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use std::sync::Arc;

use nydus_api::MetadataSource;
use nydus_utils::compress::zlib_random::ZranContext;
use nydus_utils::crypt::decrypt_with_context;
use nydus_utils::digest::{DigestData, RafsDigest};
use nydus_utils::filemap::FromMapped;
use nydus_utils::filemap::{FileMapState, MappedOrOwned, MappedSlice};
use nydus_utils::{compress, crypt, round_up};

use crate::backend::BlobReader;
use crate::device::v5::BlobV5ChunkInfo;
use crate::device::{BlobChunkFlags, BlobChunkInfo, BlobFeatures, BlobInfo};
use crate::meta::toc::{TocEntryList, TocLocation};
use crate::utils::alloc_buf;
use crate::{RAFS_MAX_CHUNK_SIZE, RAFS_MAX_CHUNKS_PER_BLOB};

/// Errors reported while reading or interpreting a blob's compression context table.
///
/// The blob metadata is read from a file the daemon does not control -- it is produced by an
/// image build and fetched from a registry -- so "the header is wrong" is an expected outcome,
/// not a bug, and callers need to be able to tell it apart from "the disk is full" or "the
/// index you asked for does not exist".
#[derive(Debug, thiserror::Error)]
pub enum MetaError {
    /// A field in the blob compression context header is not usable.
    #[error("invalid blob metadata: {0}")]
    InvalidMetadata(String),

    /// The caller asked for a byte range the blob does not describe.
    #[error("invalid range: {0}")]
    InvalidRange(String),

    /// The caller asked for an index past the end of a table.
    #[error("{kind} index {index} is out of range, max {max}")]
    IndexOutOfRange {
        /// Which table the index is for, e.g. `chunk` or `zran`.
        kind: &'static str,
        /// The index requested.
        index: u64,
        /// The largest index the table holds.
        max: u64,
    },

    /// The metadata the caller needs is not present.
    #[error("{0}")]
    NotFound(String),

    /// The metadata is internally inconsistent -- chunks that do not cover the range they claim,
    /// a digest that does not match, a table that contradicts the header.
    #[error("{0}")]
    Corrupted(String),

    /// The metadata could not be fetched from the storage backend.
    #[error("{0}")]
    Backend(String),

    /// The configuration needed to reach the metadata is missing or unusable.
    #[error("{0}")]
    Config(#[from] nydus_api::ConfigError),

    /// A filesystem operation on the metadata file failed.
    ///
    /// The OS error is kept as the source rather than folded into the message, so
    /// `nydus_utils::source_errno` can still recover the errno at a boundary.
    #[error("{context}")]
    Io {
        /// What was being attempted.
        context: String,
        /// The underlying OS error.
        #[source]
        source: io::Error,
    },
}

impl MetaError {
    /// Build a [`MetaError::Io`] describing `context`.
    pub(crate) fn io(context: impl Into<String>, source: io::Error) -> Self {
        MetaError::Io {
            context: context.into(),
            source,
        }
    }
}

/// Compatibility conversion for callers still pinned to `std::io::Error`.
///
/// Temporary: dropped once every caller in `storage` speaks `StorageError`. The errno of an
/// underlying OS failure is preserved so nothing downstream regresses in the meantime.
impl From<MetaError> for io::Error {
    fn from(e: MetaError) -> Self {
        let kind = match &e {
            MetaError::Io { source, .. } => source.kind(),
            MetaError::NotFound(_) => io::ErrorKind::NotFound,
            MetaError::InvalidMetadata(_)
            | MetaError::InvalidRange(_)
            | MetaError::IndexOutOfRange { .. } => io::ErrorKind::InvalidInput,
            MetaError::Corrupted(_) | MetaError::Backend(_) => io::ErrorKind::Other,
            // Defer to the config layer's own mapping rather than second-guessing it.
            MetaError::Config(_) => io::ErrorKind::InvalidData,
        };
        io::Error::new(kind, e)
    }
}

/// Result of a blob-metadata operation.
pub type MetaResult<T> = std::result::Result<T, MetaError>;

mod chunk_info_v1;
pub use chunk_info_v1::BlobChunkInfoV1Ondisk;
mod chunk_info_v2;
pub use chunk_info_v2::BlobChunkInfoV2Ondisk;

pub mod toc;

mod zran;
pub use zran::{ZranContextGenerator, ZranInflateContext, ZstdContextGenerator};

mod batch;
pub use batch::{BatchContextGenerator, BatchInflateContext};

const BLOB_CCT_MAGIC: u32 = 0xb10bb10bu32;
const BLOB_CCT_HEADER_SIZE: u64 = 0x1000u64;
const BLOB_CCT_CHUNK_SIZE_MASK: u64 = 0xff_ffff;

const BLOB_CCT_V1_MAX_SIZE: u64 = RAFS_MAX_CHUNK_SIZE * 16;
const BLOB_CCT_V2_MAX_SIZE: u64 = RAFS_MAX_CHUNK_SIZE * 24;
//const BLOB_CCT_V1_RESERVED_SIZE: u64 = BLOB_METADATA_HEADER_SIZE - 44;
const BLOB_CCT_V2_RESERVED_SIZE: u64 = BLOB_CCT_HEADER_SIZE - 64;

/// File suffix for blob meta file.
const BLOB_CCT_FILE_SUFFIX: &str = "blob.meta";

/// Path of the cached blob meta file of the blob cached at `blob_path`.
pub(crate) fn blob_meta_file_path(blob_path: &str) -> String {
    format!("{}.{}", blob_path, BLOB_CCT_FILE_SUFFIX)
}

/// File suffix for blob chunk digests.
const BLOB_DIGEST_FILE_SUFFIX: &str = "blob.digest";
/// File suffix for blob ToC.
const BLOB_TOC_FILE_SUFFIX: &str = "blob.toc";

/// On disk format for blob compression context table header.
///
/// Blob compression context table contains compression information for all chunks in the blob.
/// The compression context table header will be written into the data blob in plaintext mode,
/// and can be used as marker to locate the compression context table. All fields of compression
/// context table header should be encoded in little-endian format.
///
/// The compression context table and header are arranged in the data blob as follows:
///
/// `chunk data`  |  `compression context table`  |  `[ZRan context table | ZRan dictionary]`  |  `compression context table header`
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct BlobCompressionContextHeader {
    /// Magic number to identify the header.
    s_magic: u32,
    /// Feature flags for the data blob.
    s_features: u32,
    /// Compression algorithm to process the compression context table.
    s_ci_compressor: u32,
    /// Number of entries in compression context table.
    s_ci_entries: u32,
    /// File offset to get the compression context table.
    s_ci_offset: u64,
    /// Size of compressed compression context table.
    s_ci_compressed_size: u64,
    /// Size of uncompressed compression context table.
    s_ci_uncompressed_size: u64,
    /// File offset to get the optional ZRan context data.
    s_ci_zran_offset: u64,
    /// Size of ZRan context data, including the ZRan context table and dictionary table.
    s_ci_zran_size: u64,
    /// Number of entries in the ZRan context table.
    s_ci_zran_count: u32,

    s_reserved: [u8; BLOB_CCT_V2_RESERVED_SIZE as usize],
    /// Second magic number to identify the blob meta data header.
    s_magic2: u32,
}

// SAFETY: `BlobCompressionContextHeader` is `#[repr(C)]` integers and a byte array laid out to
// exactly 4096 bytes with no padding, so every bit pattern is valid and it has no interior
// mutability.
unsafe impl FromMapped for BlobCompressionContextHeader {}

impl Default for BlobCompressionContextHeader {
    fn default() -> Self {
        BlobCompressionContextHeader {
            s_magic: BLOB_CCT_MAGIC,
            s_features: 0,
            s_ci_compressor: compress::Algorithm::Lz4Block as u32,
            s_ci_entries: 0,
            s_ci_offset: 0,
            s_ci_compressed_size: 0,
            s_ci_uncompressed_size: 0,
            s_ci_zran_offset: 0,
            s_ci_zran_size: 0,
            s_ci_zran_count: 0,
            s_reserved: [0u8; BLOB_CCT_V2_RESERVED_SIZE as usize],
            s_magic2: BLOB_CCT_MAGIC,
        }
    }
}

impl BlobCompressionContextHeader {
    /// Check whether a blob feature is set or not.
    pub fn has_feature(&self, feature: BlobFeatures) -> bool {
        self.s_features & feature.bits() != 0
    }

    /// Get compression algorithm to process chunk compression information array.
    pub fn ci_compressor(&self) -> compress::Algorithm {
        if self.s_ci_compressor == compress::Algorithm::Lz4Block as u32 {
            compress::Algorithm::Lz4Block
        } else if self.s_ci_compressor == compress::Algorithm::GZip as u32 {
            compress::Algorithm::GZip
        } else if self.s_ci_compressor == compress::Algorithm::Zstd as u32 {
            compress::Algorithm::Zstd
        } else {
            compress::Algorithm::None
        }
    }

    /// Set compression algorithm to process chunk compression information array.
    pub fn set_ci_compressor(&mut self, algo: compress::Algorithm) {
        self.s_ci_compressor = algo as u32;
    }

    /// Get number of entries in chunk compression information array.
    pub fn ci_entries(&self) -> u32 {
        self.s_ci_entries
    }

    /// Set number of entries in chunk compression information array.
    pub fn set_ci_entries(&mut self, entries: u32) {
        self.s_ci_entries = entries;
    }

    /// Get offset of compressed chunk compression information array.
    pub fn ci_compressed_offset(&self) -> u64 {
        self.s_ci_offset
    }

    /// Set offset of compressed chunk compression information array.
    pub fn set_ci_compressed_offset(&mut self, offset: u64) {
        self.s_ci_offset = offset;
    }

    /// Get size of compressed chunk compression information array.
    pub fn ci_compressed_size(&self) -> u64 {
        self.s_ci_compressed_size
    }

    /// Set size of compressed chunk compression information array.
    pub fn set_ci_compressed_size(&mut self, size: u64) {
        self.s_ci_compressed_size = size;
    }

    /// Get size of uncompressed chunk compression information array.
    pub fn ci_uncompressed_size(&self) -> u64 {
        self.s_ci_uncompressed_size
    }

    /// Set size of uncompressed chunk compression information array.
    pub fn set_ci_uncompressed_size(&mut self, size: u64) {
        self.s_ci_uncompressed_size = size;
    }

    /// Get ZRan context information entry count.
    pub fn ci_zran_count(&self) -> u32 {
        self.s_ci_zran_count
    }

    /// Set ZRan context information entry count.
    pub fn set_ci_zran_count(&mut self, count: u32) {
        self.s_ci_zran_count = count;
    }

    /// Get offset of ZRan context information table.
    pub fn ci_zran_offset(&self) -> u64 {
        self.s_ci_zran_offset
    }

    /// Set offset of ZRan context information table.
    pub fn set_ci_zran_offset(&mut self, offset: u64) {
        self.s_ci_zran_offset = offset;
    }

    /// Get size of ZRan context information table and dictionary table.
    pub fn ci_zran_size(&self) -> u64 {
        self.s_ci_zran_size
    }

    /// Set size of ZRan context information table and dictionary table.
    pub fn set_ci_zran_size(&mut self, size: u64) {
        self.s_ci_zran_size = size;
    }

    /// Check whether uncompressed chunks are 4k aligned.
    pub fn is_4k_aligned(&self) -> bool {
        self.has_feature(BlobFeatures::ALIGNED)
    }

    /// Set flag indicating whether uncompressed chunks are aligned.
    pub fn set_aligned(&mut self, aligned: bool) {
        if aligned {
            self.s_features |= BlobFeatures::ALIGNED.bits();
        } else {
            self.s_features &= !BlobFeatures::ALIGNED.bits();
        }
    }

    /// Set flag indicating whether RAFS meta is inlined in the data blob.
    pub fn set_inlined_fs_meta(&mut self, inlined: bool) {
        if inlined {
            self.s_features |= BlobFeatures::INLINED_FS_META.bits();
        } else {
            self.s_features &= !BlobFeatures::INLINED_FS_META.bits();
        }
    }

    /// Set flag indicating whether chunk compression information format v2 is used or not.
    pub fn set_chunk_info_v2(&mut self, enable: bool) {
        if enable {
            self.s_features |= BlobFeatures::CHUNK_INFO_V2.bits();
        } else {
            self.s_features &= !BlobFeatures::CHUNK_INFO_V2.bits();
        }
    }

    /// Set flag indicating whether it's a ZRan blob or not.
    pub fn set_ci_zran(&mut self, enable: bool) {
        if enable {
            self.s_features |= BlobFeatures::ZRAN.bits();
        } else {
            self.s_features &= !BlobFeatures::ZRAN.bits();
        }
    }

    /// Set flag indicating whether blob.data and blob.meta are stored in separated blobs.
    pub fn set_separate_blob(&mut self, enable: bool) {
        if enable {
            self.s_features |= BlobFeatures::SEPARATE.bits();
        } else {
            self.s_features &= !BlobFeatures::SEPARATE.bits();
        }
    }

    /// Set flag indicating whether it's a blob for batch chunk or not.
    pub fn set_ci_batch(&mut self, enable: bool) {
        if enable {
            self.s_features |= BlobFeatures::BATCH.bits();
        } else {
            self.s_features &= !BlobFeatures::BATCH.bits();
        }
    }

    /// Set flag indicating whether chunk digest is inlined in the data blob or not.
    pub fn set_inlined_chunk_digest(&mut self, enable: bool) {
        if enable {
            self.s_features |= BlobFeatures::INLINED_CHUNK_DIGEST.bits();
        } else {
            self.s_features &= !BlobFeatures::INLINED_CHUNK_DIGEST.bits();
        }
    }

    /// Set flag indicating new blob format with tar headers.
    pub fn set_has_tar_header(&mut self, enable: bool) {
        if enable {
            self.s_features |= BlobFeatures::HAS_TAR_HEADER.bits();
        } else {
            self.s_features &= !BlobFeatures::HAS_TAR_HEADER.bits();
        }
    }

    /// Set flag indicating new blob format with toc headers.
    pub fn set_has_toc(&mut self, enable: bool) {
        if enable {
            self.s_features |= BlobFeatures::HAS_TOC.bits();
        } else {
            self.s_features &= !BlobFeatures::HAS_TOC.bits();
        }
    }

    /// Set flag indicating having inlined-meta capability.
    pub fn set_cap_tar_toc(&mut self, enable: bool) {
        if enable {
            self.s_features |= BlobFeatures::CAP_TAR_TOC.bits();
        } else {
            self.s_features &= !BlobFeatures::CAP_TAR_TOC.bits();
        }
    }

    /// Set flag indicating the blob is for RAFS filesystem in TARFS mode.
    pub fn set_tarfs(&mut self, enable: bool) {
        if enable {
            self.s_features |= BlobFeatures::TARFS.bits();
        } else {
            self.s_features &= !BlobFeatures::TARFS.bits();
        }
    }

    /// Set flag indicating the blob is encrypted.
    pub fn set_encrypted(&mut self, enable: bool) {
        if enable {
            self.s_features |= BlobFeatures::ENCRYPTED.bits();
        } else {
            self.s_features &= !BlobFeatures::ENCRYPTED.bits();
        }
    }

    /// Set flag indicating the blob is external.
    pub fn set_external(&mut self, external: bool) {
        if external {
            self.s_features |= BlobFeatures::EXTERNAL.bits();
        } else {
            self.s_features &= !BlobFeatures::EXTERNAL.bits();
        }
    }

    /// Get blob meta feature flags.
    pub fn features(&self) -> u32 {
        self.s_features
    }

    /// Convert the header as an `&[u8]`.
    pub fn as_bytes(&self) -> &[u8] {
        // SAFETY: the header has no padding (see the `FromMapped` impl), so all its bytes are
        // initialized; the slice borrows `self`.
        unsafe {
            std::slice::from_raw_parts(
                self as *const BlobCompressionContextHeader as *const u8,
                size_of::<BlobCompressionContextHeader>(),
            )
        }
    }

    /// Set flag indicating whether it's a blob for batch chunk or not.
    pub fn set_is_chunkdict_generated(&mut self, enable: bool) {
        if enable {
            self.s_features |= BlobFeatures::IS_CHUNKDICT_GENERATED.bits();
        } else {
            self.s_features &= !BlobFeatures::IS_CHUNKDICT_GENERATED.bits();
        }
    }
}

/// Struct to manage blob chunk compression information, a wrapper over [BlobCompressionContext].
///
/// A [BlobCompressionContextInfo] object is loaded from on disk [BlobCompressionContextHeader]
/// object, and provides methods to query compression information about chunks in the blob.
#[derive(Clone)]
pub struct BlobCompressionContextInfo {
    pub(crate) state: Arc<BlobCompressionContext>,
}

impl BlobCompressionContextInfo {
    /// Create a new instance of [BlobCompressionContextInfo].
    ///
    /// If a blob compression context cache file is present and is valid, it will be reused.
    /// Otherwise download compression context content from backend if `reader` is valid.
    ///
    /// The downloaded compression context table will be cached into a file named as
    /// `[blob_id].blob.meta`. The cache file is readonly once created and may be accessed
    /// concurrently by multiple clients.
    ///
    /// `source` chooses how the cache file and the chunk digest file are brought into memory.
    pub fn new(
        blob_path: &str,
        blob_info: &BlobInfo,
        reader: Option<&Arc<dyn BlobReader>>,
        load_chunk_digest: bool,
        source: MetadataSource,
    ) -> MetaResult<Self> {
        assert_eq!(
            size_of::<BlobCompressionContextHeader>() as u64,
            BLOB_CCT_HEADER_SIZE
        );
        assert_eq!(size_of::<BlobChunkInfoV1Ondisk>(), 16);
        assert_eq!(size_of::<BlobChunkInfoV2Ondisk>(), 24);
        assert_eq!(size_of::<ZranInflateContext>(), 40);

        let chunk_count = blob_info.chunk_count();
        if chunk_count == 0 || chunk_count > RAFS_MAX_CHUNKS_PER_BLOB {
            return Err(MetaError::InvalidMetadata(
                "invalid chunk count in blob meta header".to_string(),
            ));
        }
        // Both sizes come from the bootstrap and are rounded up to 4 KiB (plus the header) below.
        let size_limit = u64::MAX - BLOB_CCT_HEADER_SIZE - 0xfff;
        if blob_info.uncompressed_size() > size_limit
            || blob_info.meta_ci_uncompressed_size() > size_limit
        {
            return Err(MetaError::InvalidMetadata(format!(
                "invalid blob size {} / blob meta size {}",
                blob_info.uncompressed_size(),
                blob_info.meta_ci_uncompressed_size()
            )));
        }

        let uncompressed_size = blob_info.meta_ci_uncompressed_size() as usize;
        let meta_path = blob_meta_file_path(blob_path);
        trace!(
            "try to open blob meta file: path {:?} uncompressed_size {} chunk_count {}",
            meta_path, uncompressed_size, chunk_count
        );
        let enable_write = reader.is_some();
        let file = OpenOptions::new()
            .read(true)
            .write(enable_write)
            .create(enable_write)
            .open(&meta_path)
            .map_err(|err| {
                MetaError::io(
                    format!("failed to open/create blob meta file {}", meta_path),
                    err,
                )
            })?;
        // Other processes sharing the cache directory may open the same file, so create, fill, and
        // check it under a file lock. Once its header is valid, openers stop writing it.
        if enable_write {
            file.lock()
        } else {
            file.lock_shared()
        }
        .map_err(|err| {
            MetaError::io(format!("failed to lock blob meta file {}", meta_path), err)
        })?;

        let aligned_uncompressed_size = round_up_4k(uncompressed_size);
        let expected_size = BLOB_CCT_HEADER_SIZE as usize + aligned_uncompressed_size;
        let mut file_size = file
            .metadata()
            .map_err(|e| MetaError::io(format!("failed to stat blob meta file {}", meta_path), e))?
            .len();
        if file_size == 0 && enable_write {
            file.set_len(expected_size as u64).map_err(|e| {
                MetaError::io(format!("failed to size blob meta file {}", meta_path), e)
            })?;
            file_size = expected_size as u64;
        }
        if file_size != expected_size as u64 {
            return Err(MetaError::InvalidMetadata(format!(
                "size of blob meta file '{}' doesn't match, expect {:x}, got {:x}",
                meta_path, expected_size, file_size
            )));
        }

        // The tables below borrow these bytes, so a mapping stays read-only, and downloaded
        // metadata is written through the file instead. Safe because each header reference ends
        // with its validate_header call, so none is alive while read_metadata writes the file, the
        // file lock keeps other openers from writing it meanwhile, and no opener writes it once its
        // header is valid.
        let load = || -> MetaResult<Arc<FileMapState>> {
            let map_file = file
                .try_clone()
                .map_err(|e| MetaError::io("failed to dup the blob meta file", e))?;
            // SAFETY: a mapping is read-only, and the header references taken from it end with
            // each `validate_header` call; the file is written only through `file` while none is
            // alive (see the comment above). A copy has no contract.
            let filemap = unsafe { FileMapState::load(source, map_file, 0, expected_size) }
                .map_err(|e| {
                    MetaError::io(format!("failed to load blob meta file {}", meta_path), e)
                })?;
            Ok(Arc::new(filemap))
        };
        let header_is_valid = |filemap: &FileMapState| {
            let header = filemap
                .get_ref::<BlobCompressionContextHeader>(aligned_uncompressed_size)
                .map_err(|e| MetaError::io("failed to reach the blob meta header", e))?;
            Self::validate_header(blob_info, header)
        };
        let mut filemap = load()?;
        if !header_is_valid(&filemap)? {
            if let Some(reader) = reader {
                Self::read_metadata(blob_info, reader, &file)?;
                // A copy taken before the download does not see it; for a mapping the reload is a harmless remap.
                filemap = load()?;
                if !header_is_valid(&filemap)? {
                    return Err(MetaError::NotFound(
                        "blob meta header is still invalid after re-reading it".to_string(),
                    ));
                }
            } else {
                return Err(MetaError::NotFound(format!(
                    "blob meta header from file '{}' is invalid",
                    meta_path
                )));
            }
        }
        // The loaded bytes hold a duplicate of `file`, which shares the lock, so release it
        // explicitly.
        file.unlock()
            .map_err(|e| MetaError::io("failed to unlock the blob meta file", e))?;

        let chunk_infos = BlobMetaChunkArray::from_file_map(&filemap, blob_info)?;
        let mut state = BlobCompressionContext {
            blob_index: blob_info.blob_index(),
            blob_features: blob_info.features().bits(),
            compressed_size: blob_info.compressed_data_size(),
            uncompressed_size: round_up_4k(blob_info.uncompressed_size()),
            block_size: blob_info.block_size(),
            chunk_info_array: chunk_infos,
            ..Default::default()
        };

        let header = filemap
            .get_ref::<BlobCompressionContextHeader>(aligned_uncompressed_size)
            .map_err(|e| MetaError::io("failed to reach the blob meta header", e))?;
        if blob_info.has_feature(BlobFeatures::BATCH) {
            state.batch_info_array = MappedOrOwned::Mapped(
                MappedSlice::new(
                    filemap.clone(),
                    header.s_ci_zran_offset as usize,
                    header.s_ci_zran_count as usize,
                )
                .map_err(|e| MetaError::io("batch inflate table is outside the meta file", e))?,
            );
        } else if blob_info.has_feature(BlobFeatures::ZRAN) {
            let (zran_offset, zran_count) = (
                header.s_ci_zran_offset as usize,
                header.s_ci_zran_count as usize,
            );
            let dict_size = Self::zran_dict_size(zran_count, header.s_ci_zran_size)?;
            state.zran_info_array = MappedOrOwned::Mapped(
                MappedSlice::new(filemap.clone(), zran_offset, zran_count)
                    .map_err(|e| MetaError::io("ZRan context table is outside the meta file", e))?,
            );
            let dict_offset = zran_offset
                .checked_add(zran_count * size_of::<ZranInflateContext>())
                .ok_or_else(|| {
                    MetaError::InvalidMetadata("ZRan dictionary offset overflows".to_string())
                })?;
            state.zran_dict_table = MappedOrOwned::Mapped(
                MappedSlice::new(filemap.clone(), dict_offset, dict_size)
                    .map_err(|e| MetaError::io("ZRan dictionary is outside the meta file", e))?,
            );
        }

        if load_chunk_digest && blob_info.has_feature(BlobFeatures::INLINED_CHUNK_DIGEST) {
            let digest_path = PathBuf::from(format!("{}.{}", blob_path, BLOB_DIGEST_FILE_SUFFIX));
            if let Some(reader) = reader {
                let toc_path = format!("{}.{}", blob_path, BLOB_TOC_FILE_SUFFIX);
                let location = if blob_info.blob_toc_size() != 0 {
                    let blob_size = reader.blob_size().map_err(|e| {
                        MetaError::Backend(format!("failed to get blob size: {}", e))
                    })?;
                    let offset = blob_size - blob_info.blob_toc_size() as u64;
                    let mut location = TocLocation::new(offset, blob_info.blob_toc_size() as u64);
                    let digest = blob_info.blob_toc_digest();
                    for c in digest {
                        if *c != 0 {
                            location.validate_digest = true;
                            location.digest.data = *digest;
                            break;
                        }
                    }
                    location
                } else {
                    TocLocation::default()
                };
                let toc_list =
                    TocEntryList::read_from_cache_file(toc_path, reader.as_ref(), &location)?;
                toc_list.extract_from_blob(reader.clone(), None, Some(&digest_path))?;
            }
            if !digest_path.exists() {
                return Err(MetaError::Backend(
                    "failed to download chunk digest file from blob".to_string(),
                ));
            }

            let file = OpenOptions::new()
                .read(true)
                .open(&digest_path)
                .map_err(|e| {
                    MetaError::io(
                        format!("failed to open chunk digest file {:?}", digest_path),
                        e,
                    )
                })?;
            let md = file
                .metadata()
                .map_err(|e| MetaError::io("failed to stat the chunk digest file", e))?;
            let size = 32 * blob_info.chunk_count() as usize;
            if md.len() != size as u64 {
                return Err(MetaError::Backend(format!(
                    "size of chunk digest file doesn't match, expect {}, got {}",
                    size,
                    md.len()
                )));
            }

            let file_map = Arc::new(
                // SAFETY: the digest file isn't written once it exists.
                unsafe { FileMapState::load(source, file, 0, size) }
                    .map_err(|e| MetaError::io("failed to load the chunk digest file", e))?,
            );
            state.chunk_digest_array = MappedOrOwned::Mapped(
                MappedSlice::new(file_map, 0, chunk_count as usize)
                    .map_err(|e| MetaError::io("chunk digest file is shorter than expected", e))?,
            );
        }

        Ok(BlobCompressionContextInfo {
            state: Arc::new(state),
        })
    }

    /// Get data chunks covering uncompressed data range `[start, start + size)`.
    ///
    /// For block-aligned uncompressed data chunks, there may be padding areas between data chunks
    /// and after the last one, each shorter than the blob's EROFS block size.
    ///
    /// The method returns error if any of following condition is true:
    /// - range [start, start + size) is invalid.
    /// - `start` is bigger than blob size.
    /// - some portions of the range [start, start + size) is not covered by chunks.
    /// - blob meta is invalid.
    pub fn get_chunks_uncompressed(
        &self,
        start: u64,
        size: u64,
        batch_size: u64,
    ) -> MetaResult<Vec<Arc<dyn BlobChunkInfo>>> {
        let end = start.checked_add(size).ok_or_else(|| {
            MetaError::InvalidRange(format!(
                "get_chunks_uncompressed: invalid start {}/size {}",
                start, size
            ))
        })?;
        if end > self.state.uncompressed_size {
            return Err(MetaError::InvalidRange(format!(
                "get_chunks_uncompressed: invalid end {}/uncompressed_size {}",
                end, self.state.uncompressed_size
            )));
        }
        let batch_end = if batch_size <= size {
            end
        } else {
            std::cmp::min(
                start.checked_add(batch_size).unwrap_or(end),
                self.state.uncompressed_size,
            )
        };
        let batch_size = if batch_size < size { size } else { batch_size };

        self.state
            .get_chunks_uncompressed(start, end, batch_end, batch_size)
    }

    /// Get data chunks covering compressed data range `[start, start + size)`.
    ///
    /// The method returns error if any of following condition is true:
    /// - range [start, start + size) is invalid.
    /// - `start` is bigger than blob size.
    /// - some portions of the range [start, start + size) is not covered by chunks.
    /// - blob meta is invalid.
    pub fn get_chunks_compressed(
        &self,
        start: u64,
        size: u64,
        batch_size: u64,
        prefetch: bool,
    ) -> MetaResult<Vec<Arc<dyn BlobChunkInfo>>> {
        let end = start.checked_add(size).ok_or_else(|| {
            MetaError::InvalidRange(format!(
                "get_chunks_compressed: invalid start {}/size {}",
                start, size
            ))
        })?;
        if end > self.state.compressed_size {
            return Err(MetaError::InvalidRange(format!(
                "get_chunks_compressed: invalid end {}/compressed_size {}",
                end, self.state.compressed_size
            )));
        }
        let batch_end = if batch_size <= size {
            end
        } else {
            std::cmp::min(
                start.checked_add(batch_size).unwrap_or(end),
                self.state.compressed_size,
            )
        };

        self.state
            .get_chunks_compressed(start, end, batch_end, batch_size, prefetch)
    }

    /// Amplify the request by appending more continuous chunks to the chunk array.
    pub fn add_more_chunks(
        &self,
        chunks: &[Arc<dyn BlobChunkInfo>],
        max_size: u64,
    ) -> MetaResult<Vec<Arc<dyn BlobChunkInfo>>> {
        self.state.add_more_chunks(chunks, max_size)
    }

    /// Get number of chunks in the data blob.
    pub fn get_chunk_count(&self) -> usize {
        self.state.chunk_info_array.len()
    }

    /// Get index of chunk covering uncompressed `addr`.
    pub fn get_chunk_index(&self, addr: u64) -> MetaResult<usize> {
        self.state.get_chunk_index(addr)
    }

    /// Get uncompressed offset of the chunk at `chunk_index`.
    pub fn get_uncompressed_offset(&self, chunk_index: usize) -> u64 {
        self.state.get_uncompressed_offset(chunk_index)
    }

    /// Get chunk digest for the chunk at `chunk_index`.
    pub fn get_chunk_digest(&self, chunk_index: usize) -> Option<&[u8]> {
        self.state.get_chunk_digest(chunk_index)
    }

    /// Get `BlobChunkInfo` object for the chunk at `chunk_index`.
    pub fn get_chunk_info(&self, chunk_index: usize) -> Arc<dyn BlobChunkInfo> {
        BlobMetaChunk::new(chunk_index, &self.state)
    }

    /// Get whether chunk at `chunk_index` is batch chunk.
    /// Some chunks build in batch mode can also be non-batch chunks,
    /// that they are too big to be put into a batch.
    pub fn is_batch_chunk(&self, chunk_index: u32) -> bool {
        self.state.is_batch_chunk(chunk_index as usize)
    }

    /// Get Batch index associated with the chunk at `chunk_index`.
    pub fn get_batch_index(&self, chunk_index: u32) -> MetaResult<u32> {
        self.state.get_batch_index(chunk_index as usize)
    }

    /// Get uncompressed batch offset associated with the chunk at `chunk_index`.
    pub fn get_uncompressed_offset_in_batch_buf(&self, chunk_index: u32) -> MetaResult<u32> {
        self.state
            .get_uncompressed_offset_in_batch_buf(chunk_index as usize)
    }

    /// Get Batch context information at `batch_index`.
    pub fn get_batch_context(&self, batch_index: u32) -> MetaResult<&BatchInflateContext> {
        self.state.get_batch_context(batch_index as usize)
    }

    /// Get compressed size associated with the chunk at `chunk_index`.
    /// Capable of handling both batch and non-batch chunks.
    pub fn get_compressed_size(&self, chunk_index: u32) -> MetaResult<u32> {
        self.state.get_compressed_size(chunk_index as usize)
    }

    /// Get ZRan index associated with the chunk at `chunk_index`.
    pub fn get_zran_index(&self, chunk_index: u32) -> MetaResult<u32> {
        self.state.get_zran_index(chunk_index as usize)
    }

    /// Get ZRan offset associated with the chunk at `chunk_index`.
    pub fn get_zran_offset(&self, chunk_index: u32) -> MetaResult<u32> {
        self.state.get_zran_offset(chunk_index as usize)
    }

    /// Get ZRan context information at `zran_index`.
    pub fn get_zran_context(&self, zran_index: u32) -> MetaResult<(ZranContext, &[u8])> {
        self.state.get_zran_context(zran_index as usize)
    }

    fn read_metadata(
        blob_info: &BlobInfo,
        reader: &Arc<dyn BlobReader>,
        file: &File,
    ) -> MetaResult<()> {
        trace!(
            "blob_info compressor {} ci_compressor {} ci_compressed_size {} ci_uncompressed_size {}",
            blob_info.compressor(),
            blob_info.meta_ci_compressor(),
            blob_info.meta_ci_compressed_size(),
            blob_info.meta_ci_uncompressed_size(),
        );

        let compressed_size = blob_info.meta_ci_compressed_size();
        let uncompressed_size = blob_info.meta_ci_uncompressed_size();
        let aligned_uncompressed_size = round_up_4k(uncompressed_size);
        let expected_raw_size = (compressed_size + BLOB_CCT_HEADER_SIZE) as usize;
        let mut raw_data = alloc_buf(expected_raw_size);

        let read_size = (|| {
            // The maximum retry times
            let mut retry_count = 3;

            loop {
                match reader.read_all(&mut raw_data, blob_info.meta_ci_offset()) {
                    Ok(size) => return Ok(size),
                    Err(e) => {
                        // Handle BackendError, retry a maximum of three times.
                        if retry_count > 0 {
                            warn!(
                                "failed to read metadata for blob {} from backend, {}, retry read metadata",
                                blob_info.blob_id(),
                                e
                            );
                            retry_count -= 1;
                            continue;
                        }

                        return Err(MetaError::Corrupted(format!(
                            "failed to read metadata for blob {} from backend, {}",
                            blob_info.blob_id(),
                            e
                        )));
                    }
                }
            }
        })()?;

        if read_size != expected_raw_size {
            return Err(MetaError::Corrupted(format!(
                "failed to read metadata for blob {} from backend, compressor {}, got {} bytes, expect {} bytes",
                blob_info.blob_id(),
                blob_info.meta_ci_compressor(),
                read_size,
                expected_raw_size
            )));
        }

        let decrypted = match decrypt_with_context(
            &raw_data[0..compressed_size as usize],
            &blob_info.cipher_object(),
            &blob_info.cipher_context(),
            blob_info.cipher() != crypt::Algorithm::None,
        ) {
            Ok(data) => data,
            Err(e) => {
                return Err(MetaError::Corrupted(format!(
                    "failed to decrypt metadata for blob {} from backend, cipher {}, encrypted data size {}, {}",
                    blob_info.blob_id(),
                    blob_info.cipher(),
                    compressed_size,
                    e
                )));
            }
        };
        let header = match decrypt_with_context(
            &raw_data[compressed_size as usize..expected_raw_size],
            &blob_info.cipher_object(),
            &blob_info.cipher_context(),
            blob_info.cipher() != crypt::Algorithm::None,
        ) {
            Ok(data) => data,
            Err(e) => {
                return Err(MetaError::Corrupted(format!(
                    "failed to decrypt meta header for blob {} from backend, cipher {}, encrypted data size {}, {}",
                    blob_info.blob_id(),
                    blob_info.cipher(),
                    compressed_size,
                    e
                )));
            }
        };

        let uncompressed = if blob_info.meta_ci_compressor() != compress::Algorithm::None {
            // Lz4 does not support concurrent decompression of the same data into
            // the same piece of memory. There will be multiple containers mmap the
            // same file, causing the buffer to be shared between different
            // processes. This will cause data errors due to race issues when
            // decompressing with lz4. We solve this problem by creating a temporary
            // memory to hold the decompressed data.
            //
            // Because this process will only be executed when the blob.meta file is
            // created for the first time, which means that a machine will only
            // execute the process once when the blob.meta is created for the first
            // time, the memory consumption and performance impact are relatively
            // small.
            let mut uncompressed = vec![0u8; uncompressed_size as usize];
            let decompressed_size = compress::decompress(
                &decrypted,
                &mut uncompressed,
                blob_info.meta_ci_compressor(),
            )
            .map_err(|e| MetaError::io("failed to decompress the blob meta data", e))?;
            // LZ4 and zstd report a short output as success; the zero-filled tail would read as
            // empty chunk info entries.
            if decompressed_size != uncompressed.len() {
                return Err(MetaError::Corrupted(format!(
                    "blob meta for blob {} decompressed to {} bytes, expect {}",
                    blob_info.blob_id(),
                    decompressed_size,
                    uncompressed.len()
                )));
            }
            Cow::Owned(uncompressed)
        } else {
            decrypted
        };
        if uncompressed.len() != uncompressed_size as usize
            || header.len() != BLOB_CCT_HEADER_SIZE as usize
        {
            return Err(MetaError::Corrupted(format!(
                "blob meta for blob {} has {} table and {} header bytes, expect {} and {}",
                blob_info.blob_id(),
                uncompressed.len(),
                header.len(),
                uncompressed_size,
                BLOB_CCT_HEADER_SIZE
            )));
        }
        file.write_all_at(&uncompressed, 0)
            .map_err(|e| MetaError::io("failed to write the blob meta table", e))?;
        // The header goes last, so a reader that finds a valid header also finds the table.
        // Header-last only orders page-cache visibility; the table must be durable before the
        // header is written, or a power loss can persist a valid header over a missing table.
        file.sync_data()
            .map_err(|e| MetaError::io("failed to flush the blob meta table", e))?;
        file.write_all_at(&header, aligned_uncompressed_size)
            .map_err(|e| MetaError::io("failed to write the blob meta header", e))?;
        file.sync_data()
            .map_err(|e| MetaError::io("failed to flush the blob meta file", e))
    }

    /// Size of the ZRan dictionary table: what the header's ZRan area holds after the
    /// `zran_count` inflate contexts.
    fn zran_dict_size(zran_count: usize, ci_zran_size: u64) -> MetaResult<usize> {
        zran_count
            .checked_mul(size_of::<ZranInflateContext>())
            .and_then(|ctx_size| usize::try_from(ci_zran_size).ok()?.checked_sub(ctx_size))
            .ok_or_else(|| {
                MetaError::InvalidMetadata(format!(
                    "ZRan area of {ci_zran_size} bytes cannot hold {zran_count} inflate contexts"
                ))
            })
    }

    fn validate_header(
        blob_info: &BlobInfo,
        header: &BlobCompressionContextHeader,
    ) -> MetaResult<bool> {
        trace!(
            "blob meta header magic {:x}/{:x}, entries {:x}/{:x}, features {:x}/{:x}, compressor {:x}/{:x}, ci_offset {:x}/{:x}, compressed_size {:x}/{:x}, uncompressed_size {:x}/{:x}",
            u32::from_le(header.s_magic),
            BLOB_CCT_MAGIC,
            u32::from_le(header.s_ci_entries),
            blob_info.chunk_count(),
            u32::from_le(header.s_features),
            blob_info.features().bits(),
            u32::from_le(header.s_ci_compressor),
            blob_info.meta_ci_compressor() as u32,
            u64::from_le(header.s_ci_offset),
            blob_info.meta_ci_offset(),
            u64::from_le(header.s_ci_compressed_size),
            blob_info.meta_ci_compressed_size(),
            u64::from_le(header.s_ci_uncompressed_size),
            blob_info.meta_ci_uncompressed_size()
        );

        if u32::from_le(header.s_magic) != BLOB_CCT_MAGIC
            || u32::from_le(header.s_magic2) != BLOB_CCT_MAGIC
            || (!blob_info.has_feature(BlobFeatures::IS_CHUNKDICT_GENERATED)
                && u32::from_le(header.s_ci_entries) != blob_info.chunk_count())
            || u32::from_le(header.s_ci_compressor) != blob_info.meta_ci_compressor() as u32
            || u64::from_le(header.s_ci_offset) != blob_info.meta_ci_offset()
            || u64::from_le(header.s_ci_compressed_size) != blob_info.meta_ci_compressed_size()
            || u64::from_le(header.s_ci_uncompressed_size) != blob_info.meta_ci_uncompressed_size()
        {
            return Ok(false);
        }

        let chunk_count = blob_info.chunk_count();
        if chunk_count == 0 || chunk_count > RAFS_MAX_CHUNKS_PER_BLOB {
            return Err(MetaError::InvalidMetadata(format!(
                "chunk count {:x} in blob meta header is invalid!",
                chunk_count
            )));
        }

        let info_size = u64::from_le(header.s_ci_uncompressed_size) as usize;
        let aligned_info_size = round_up_4k(info_size);
        if blob_info.has_feature(BlobFeatures::CHUNK_INFO_V2)
            && (blob_info.has_feature(BlobFeatures::ZRAN)
                || blob_info.has_feature(BlobFeatures::BATCH))
        {
            if info_size < (chunk_count as usize) * (size_of::<BlobChunkInfoV2Ondisk>()) {
                return Err(MetaError::InvalidMetadata(
                    "uncompressed size in blob meta header is invalid!".to_string(),
                ));
            }
        } else if blob_info.has_feature(BlobFeatures::CHUNK_INFO_V2) {
            if info_size != (chunk_count as usize) * (size_of::<BlobChunkInfoV2Ondisk>())
                || (aligned_info_size as u64) > BLOB_CCT_V2_MAX_SIZE
            {
                return Err(MetaError::InvalidMetadata(
                    "uncompressed size in blob meta header is invalid!".to_string(),
                ));
            }
        } else if blob_info.has_feature(BlobFeatures::ZRAN)
            || blob_info.has_feature(BlobFeatures::BATCH)
        {
            return Err(MetaError::InvalidMetadata(
                "invalid feature flags in blob meta header!".to_string(),
            ));
        } else if !blob_info.has_feature(BlobFeatures::IS_CHUNKDICT_GENERATED)
            && (info_size != (chunk_count as usize) * (size_of::<BlobChunkInfoV1Ondisk>())
                || (aligned_info_size as u64) > BLOB_CCT_V1_MAX_SIZE)
        {
            return Err(MetaError::InvalidMetadata(
                "uncompressed size in blob meta header is invalid!".to_string(),
            ));
        }

        if blob_info.has_feature(BlobFeatures::ZRAN) {
            let offset = header.s_ci_zran_offset;
            if offset != (chunk_count as u64) * (size_of::<BlobChunkInfoV2Ondisk>() as u64) {
                return Ok(false);
            }
            if offset
                .checked_add(header.s_ci_zran_size)
                .is_none_or(|end| end > info_size as u64)
            {
                return Ok(false);
            }
            let zran_count = header.s_ci_zran_count as u64;
            let size = zran_count * size_of::<ZranInflateContext>() as u64;
            // Contexts are generated before chunk deduplication, so unused contexts may
            // remain and the context count can exceed the number of unique chunks.
            if size > header.s_ci_zran_size {
                return Ok(false);
            }
        }

        Ok(true)
    }
}

/// Struct to maintain compression context information for all chunks in a blob.
#[derive(Default)]
pub struct BlobCompressionContext {
    pub(crate) blob_index: u32,
    pub(crate) blob_features: u32,
    pub(crate) compressed_size: u64,
    pub(crate) uncompressed_size: u64,
    pub(crate) chunk_info_array: BlobMetaChunkArray,
    pub(crate) chunk_digest_array: MappedOrOwned<DigestData>,
    pub(crate) batch_info_array: MappedOrOwned<BatchInflateContext>,
    pub(crate) zran_info_array: MappedOrOwned<ZranInflateContext>,
    pub(crate) zran_dict_table: MappedOrOwned<u8>,
    pub(crate) chunk_digest_default: RafsDigest,
    /// EROFS block size the blob's chunk starts are aligned to (see [BlobInfo::block_size]).
    pub(crate) block_size: u64,
}

impl BlobCompressionContext {
    /// Alignment of chunk starts in an aligned blob: the filesystem's EROFS block size, and at
    /// least the 4 KiB that `aligned_uncompressed_end` already rounds to. Padding after a chunk
    /// never reaches past its end rounded up to this, so a larger gap means a missing entry.
    fn chunk_alignment(&self) -> u64 {
        self.block_size.max(0x1000)
    }

    fn get_chunks_uncompressed(
        self: &Arc<BlobCompressionContext>,
        start: u64,
        end: u64,
        batch_end: u64,
        batch_size: u64,
    ) -> MetaResult<Vec<Arc<dyn BlobChunkInfo>>> {
        self.chunk_info_array
            .get_chunks_uncompressed(self, start, end, batch_end, batch_size)
    }

    fn get_chunks_compressed(
        self: &Arc<BlobCompressionContext>,
        start: u64,
        end: u64,
        batch_end: u64,
        batch_size: u64,
        prefetch: bool,
    ) -> MetaResult<Vec<Arc<dyn BlobChunkInfo>>> {
        self.chunk_info_array
            .get_chunks_compressed(self, start, end, batch_end, batch_size, prefetch)
    }

    fn add_more_chunks(
        self: &Arc<BlobCompressionContext>,
        chunks: &[Arc<dyn BlobChunkInfo>],
        max_size: u64,
    ) -> MetaResult<Vec<Arc<dyn BlobChunkInfo>>> {
        self.chunk_info_array
            .add_more_chunks(self, chunks, max_size)
    }

    fn get_uncompressed_offset(&self, chunk_index: usize) -> u64 {
        self.chunk_info_array.uncompressed_offset(chunk_index)
    }

    fn get_chunk_digest(&self, chunk_index: usize) -> Option<&[u8]> {
        if chunk_index < self.chunk_digest_array.len() {
            Some(&self.chunk_digest_array[chunk_index])
        } else {
            None
        }
    }

    fn get_chunk_index(&self, addr: u64) -> MetaResult<usize> {
        self.chunk_info_array
            .get_chunk_index_nocheck(self, addr, false)
    }

    /// Get whether chunk at `chunk_index` is batch chunk.
    /// Some chunks build in batch mode can also be non-batch chunks,
    /// that they are too big to be put into a batch.
    fn is_batch_chunk(&self, chunk_index: usize) -> bool {
        self.chunk_info_array.is_batch(chunk_index)
    }

    fn get_batch_index(&self, chunk_index: usize) -> MetaResult<u32> {
        self.chunk_info_array.batch_index(chunk_index)
    }

    fn get_uncompressed_offset_in_batch_buf(&self, chunk_index: usize) -> MetaResult<u32> {
        self.chunk_info_array
            .uncompressed_offset_in_batch_buf(chunk_index)
    }

    /// Get Batch context information for decoding.
    fn get_batch_context(&self, batch_index: usize) -> MetaResult<&BatchInflateContext> {
        if batch_index < self.batch_info_array.len() {
            let ctx = &self.batch_info_array[batch_index];
            Ok(ctx)
        } else {
            Err(MetaError::IndexOutOfRange {
                kind: "batch",
                index: batch_index as u64,
                max: self.batch_info_array.len() as u64,
            })
        }
    }

    /// Get compressed size associated with the chunk at `chunk_index`.
    /// Capable of handling both batch and non-batch chunks.
    pub fn get_compressed_size(&self, chunk_index: usize) -> MetaResult<u32> {
        if self.is_batch_chunk(chunk_index) {
            let ctx = self.get_batch_context(self.get_batch_index(chunk_index)? as usize)?;
            Ok(ctx.compressed_size())
        } else {
            Ok(self.chunk_info_array.compressed_size(chunk_index))
        }
    }

    fn get_zran_index(&self, chunk_index: usize) -> MetaResult<u32> {
        self.chunk_info_array.zran_index(chunk_index)
    }

    fn get_zran_offset(&self, chunk_index: usize) -> MetaResult<u32> {
        self.chunk_info_array.zran_offset(chunk_index)
    }

    /// Get ZRan context information for decoding.
    fn get_zran_context(&self, zran_index: usize) -> MetaResult<(ZranContext, &[u8])> {
        if zran_index < self.zran_info_array.len() {
            let entry = &self.zran_info_array[zran_index];
            let dict_off = entry.dict_offset() as usize;
            let dict_size = entry.dict_size() as usize;
            if dict_off.checked_add(dict_size).is_none()
                || dict_off + dict_size > self.zran_dict_table.len()
            {
                return Err(MetaError::InvalidMetadata(format!(
                    "Invalid ZRan context, dict_off: {}, dict_size: {}, max: {}",
                    dict_off,
                    dict_size,
                    self.zran_dict_table.len()
                )));
            };
            let dict = &self.zran_dict_table[dict_off..dict_off + dict_size];
            let ctx = ZranContext::from(entry);
            Ok((ctx, dict))
        } else {
            Err(MetaError::IndexOutOfRange {
                kind: "ZRan",
                index: zran_index as u64,
                max: self.zran_info_array.len() as u64,
            })
        }
    }

    /// Get a ZRan context by an index read from a chunk entry, which may be out of range.
    fn zran_info(&self, zran_index: u32) -> MetaResult<&ZranInflateContext> {
        self.zran_info_array
            .get(zran_index as usize)
            .ok_or(MetaError::IndexOutOfRange {
                kind: "ZRan",
                index: zran_index as u64,
                max: self.zran_info_array.len() as u64,
            })
    }

    pub(crate) fn is_separate(&self) -> bool {
        self.blob_features & BlobFeatures::SEPARATE.bits() != 0
    }

    pub(crate) fn is_encrypted(&self) -> bool {
        self.blob_features & BlobFeatures::ENCRYPTED.bits() != 0
    }
}

#[derive(Clone)]
/// A customized array to host chunk information table for a blob.
pub enum BlobMetaChunkArray {
    /// V1 chunk compression information array.
    V1(MappedOrOwned<BlobChunkInfoV1Ondisk>),
    /// V2 chunk compression information array.
    V2(MappedOrOwned<BlobChunkInfoV2Ondisk>),
}

impl Default for BlobMetaChunkArray {
    fn default() -> Self {
        BlobMetaChunkArray::new_v2()
    }
}

// Methods for RAFS filesystem builder.
impl BlobMetaChunkArray {
    /// Create a [BlobMetaChunkArray] with v1 chunk compression information format.
    pub fn new_v1() -> Self {
        BlobMetaChunkArray::V1(MappedOrOwned::default())
    }

    /// Create a [BlobMetaChunkArray] with v2 chunk compression information format.
    pub fn new_v2() -> Self {
        BlobMetaChunkArray::V2(MappedOrOwned::default())
    }

    /// Get number of entries in the chunk compression information array.
    pub fn len(&self) -> usize {
        match self {
            BlobMetaChunkArray::V1(v) => v.len(),
            BlobMetaChunkArray::V2(v) => v.len(),
        }
    }

    /// Check whether the chunk compression information array is empty or not.
    pub fn is_empty(&self) -> bool {
        match self {
            BlobMetaChunkArray::V1(v) => v.is_empty(),
            BlobMetaChunkArray::V2(v) => v.is_empty(),
        }
    }

    /// Convert the chunk compression information array as a u8 slice.
    pub fn as_byte_slice(&self) -> &[u8] {
        match self {
            // SAFETY: `BlobChunkInfoV1Ondisk` is `#[repr(C, packed)]` integers, so the array's
            // bytes are initialized and the length is the array's exact byte size; the slice
            // borrows `v`.
            BlobMetaChunkArray::V1(v) => unsafe {
                std::slice::from_raw_parts(
                    v.as_ptr() as *const u8,
                    v.len() * size_of::<BlobChunkInfoV1Ondisk>(),
                )
            },
            // SAFETY: `BlobChunkInfoV2Ondisk` is `#[repr(C, packed)]` integers, so the array's
            // bytes are initialized and the length is the array's exact byte size; the slice
            // borrows `v`.
            BlobMetaChunkArray::V2(v) => unsafe {
                std::slice::from_raw_parts(
                    v.as_ptr() as *const u8,
                    v.len() * size_of::<BlobChunkInfoV2Ondisk>(),
                )
            },
        }
    }

    /// Add an entry of v1 chunk compression information into the array.
    pub fn add_v1(
        &mut self,
        compressed_offset: u64,
        compressed_size: u32,
        uncompressed_offset: u64,
        uncompressed_size: u32,
    ) {
        match self {
            BlobMetaChunkArray::V1(v) => {
                let mut meta = BlobChunkInfoV1Ondisk::default();
                meta.set_compressed_offset(compressed_offset);
                meta.set_compressed_size(compressed_size);
                meta.set_uncompressed_offset(uncompressed_offset);
                meta.set_uncompressed_size(uncompressed_size);
                v.to_mut().push(meta);
            }
            BlobMetaChunkArray::V2(_v) => unimplemented!(),
        }
    }

    /// Add an entry of v2 chunk compression information into the array.
    #[allow(clippy::too_many_arguments)]
    pub fn add_v2(
        &mut self,
        compressed_offset: u64,
        compressed_size: u32,
        uncompressed_offset: u64,
        uncompressed_size: u32,
        compressed: bool,
        encrypted: bool,
        has_crc32: bool,
        has_xxh3: bool,
        is_batch: bool,
        data: u64,
    ) {
        match self {
            BlobMetaChunkArray::V2(v) => {
                let mut meta = BlobChunkInfoV2Ondisk::default();
                meta.set_compressed_offset(compressed_offset);
                meta.set_compressed_size(compressed_size);
                meta.set_uncompressed_offset(uncompressed_offset);
                meta.set_uncompressed_size(uncompressed_size);
                meta.set_compressed(compressed);
                meta.set_encrypted(encrypted);
                meta.set_has_crc32(has_crc32);
                meta.set_has_xxh3(has_xxh3);
                meta.set_batch(is_batch);
                meta.set_data(data);
                v.to_mut().push(meta);
            }
            BlobMetaChunkArray::V1(_v) => unimplemented!(),
        }
    }

    /// Add an entry of pre-built v2 chunk compression information into the array.
    pub fn add_v2_info(&mut self, chunk_info: BlobChunkInfoV2Ondisk) {
        match self {
            BlobMetaChunkArray::V2(v) => v.to_mut().push(chunk_info),
            BlobMetaChunkArray::V1(_v) => unimplemented!(),
        }
    }
}

impl BlobMetaChunkArray {
    fn from_file_map(filemap: &Arc<FileMapState>, blob_info: &BlobInfo) -> MetaResult<Self> {
        let chunk_count = blob_info.chunk_count() as usize;
        let outside = |e| MetaError::io("chunk info table is outside the meta file", e);
        if blob_info.has_feature(BlobFeatures::CHUNK_INFO_V2) {
            let chunks = MappedSlice::new(filemap.clone(), 0, chunk_count).map_err(outside)?;
            Ok(BlobMetaChunkArray::V2(MappedOrOwned::Mapped(chunks)))
        } else {
            let chunks = MappedSlice::new(filemap.clone(), 0, chunk_count).map_err(outside)?;
            Ok(BlobMetaChunkArray::V1(MappedOrOwned::Mapped(chunks)))
        }
    }

    fn get_chunk_index_nocheck(
        &self,
        state: &BlobCompressionContext,
        addr: u64,
        compressed: bool,
    ) -> MetaResult<usize> {
        match self {
            BlobMetaChunkArray::V1(v) => {
                Self::_get_chunk_index_nocheck(state, v, addr, compressed, false)
            }
            BlobMetaChunkArray::V2(v) => {
                Self::_get_chunk_index_nocheck(state, v, addr, compressed, false)
            }
        }
    }

    fn get_chunks_compressed(
        &self,
        state: &Arc<BlobCompressionContext>,
        start: u64,
        end: u64,
        batch_end: u64,
        batch_size: u64,
        prefetch: bool,
    ) -> MetaResult<Vec<Arc<dyn BlobChunkInfo>>> {
        match self {
            BlobMetaChunkArray::V1(v) => {
                Self::_get_chunks_compressed(state, v, start, end, batch_end, batch_size, prefetch)
            }
            BlobMetaChunkArray::V2(v) => {
                Self::_get_chunks_compressed(state, v, start, end, batch_end, batch_size, prefetch)
            }
        }
    }

    fn get_chunks_uncompressed(
        &self,
        state: &Arc<BlobCompressionContext>,
        start: u64,
        end: u64,
        batch_end: u64,
        batch_size: u64,
    ) -> MetaResult<Vec<Arc<dyn BlobChunkInfo>>> {
        match self {
            BlobMetaChunkArray::V1(v) => {
                Self::_get_chunks_uncompressed(state, v, start, end, batch_end, batch_size)
            }
            BlobMetaChunkArray::V2(v) => {
                Self::_get_chunks_uncompressed(state, v, start, end, batch_end, batch_size)
            }
        }
    }

    fn add_more_chunks(
        &self,
        state: &Arc<BlobCompressionContext>,
        chunks: &[Arc<dyn BlobChunkInfo>],
        max_size: u64,
    ) -> MetaResult<Vec<Arc<dyn BlobChunkInfo>>> {
        match self {
            BlobMetaChunkArray::V1(v) => Self::_add_more_chunks(state, v, chunks, max_size),
            BlobMetaChunkArray::V2(v) => Self::_add_more_chunks(state, v, chunks, max_size),
        }
    }

    fn compressed_offset(&self, index: usize) -> u64 {
        match self {
            BlobMetaChunkArray::V1(v) => v[index].compressed_offset(),
            BlobMetaChunkArray::V2(v) => v[index].compressed_offset(),
        }
    }

    fn compressed_size(&self, index: usize) -> u32 {
        match self {
            BlobMetaChunkArray::V1(v) => v[index].compressed_size(),
            BlobMetaChunkArray::V2(v) => v[index].compressed_size(),
        }
    }

    fn uncompressed_offset(&self, index: usize) -> u64 {
        match self {
            BlobMetaChunkArray::V1(v) => v[index].uncompressed_offset(),
            BlobMetaChunkArray::V2(v) => v[index].uncompressed_offset(),
        }
    }

    fn uncompressed_size(&self, index: usize) -> u32 {
        match self {
            BlobMetaChunkArray::V1(v) => v[index].uncompressed_size(),
            BlobMetaChunkArray::V2(v) => v[index].uncompressed_size(),
        }
    }

    fn is_batch(&self, index: usize) -> bool {
        match self {
            BlobMetaChunkArray::V1(v) => v[index].is_batch(),
            BlobMetaChunkArray::V2(v) => v[index].is_batch(),
        }
    }

    fn batch_index(&self, index: usize) -> MetaResult<u32> {
        match self {
            BlobMetaChunkArray::V1(v) => v[index].get_batch_index(),
            BlobMetaChunkArray::V2(v) => v[index].get_batch_index(),
        }
    }

    fn uncompressed_offset_in_batch_buf(&self, index: usize) -> MetaResult<u32> {
        match self {
            BlobMetaChunkArray::V1(v) => v[index].get_uncompressed_offset_in_batch_buf(),
            BlobMetaChunkArray::V2(v) => v[index].get_uncompressed_offset_in_batch_buf(),
        }
    }

    fn zran_index(&self, index: usize) -> MetaResult<u32> {
        match self {
            BlobMetaChunkArray::V1(v) => v[index].get_zran_index(),
            BlobMetaChunkArray::V2(v) => v[index].get_zran_index(),
        }
    }

    fn zran_offset(&self, index: usize) -> MetaResult<u32> {
        match self {
            BlobMetaChunkArray::V1(v) => v[index].get_zran_offset(),
            BlobMetaChunkArray::V2(v) => v[index].get_zran_offset(),
        }
    }

    fn is_compressed(&self, index: usize) -> bool {
        match self {
            BlobMetaChunkArray::V1(v) => v[index].is_compressed(),
            BlobMetaChunkArray::V2(v) => v[index].is_compressed(),
        }
    }

    fn is_encrypted(&self, index: usize) -> bool {
        match self {
            BlobMetaChunkArray::V1(v) => v[index].is_encrypted(),
            BlobMetaChunkArray::V2(v) => v[index].is_encrypted(),
        }
    }

    fn has_crc32(&self, index: usize) -> bool {
        match self {
            BlobMetaChunkArray::V1(v) => v[index].has_crc32(),
            BlobMetaChunkArray::V2(v) => v[index].has_crc32(),
        }
    }

    fn has_xxh3(&self, index: usize) -> bool {
        match self {
            BlobMetaChunkArray::V1(v) => v[index].has_xxh3(),
            BlobMetaChunkArray::V2(v) => v[index].has_xxh3(),
        }
    }

    fn crc32(&self, index: usize) -> u32 {
        match self {
            BlobMetaChunkArray::V1(v) => v[index].crc32(),
            BlobMetaChunkArray::V2(v) => v[index].crc32(),
        }
    }

    fn xxh3(&self, index: usize) -> u64 {
        match self {
            BlobMetaChunkArray::V1(v) => v[index].xxh3(),
            BlobMetaChunkArray::V2(v) => v[index].xxh3(),
        }
    }

    fn _get_chunk_index_nocheck<T: BlobMetaChunkInfo>(
        state: &BlobCompressionContext,
        chunks: &[T],
        addr: u64,
        compressed: bool,
        prefetch: bool,
    ) -> MetaResult<usize> {
        let mut size = chunks.len();
        let mut left = 0;
        let mut right = size;
        let mut start = 0;
        let mut end = 0;

        while left < right {
            let mid = left + size / 2;
            // SAFETY: the call is made safe by the following invariants:
            // - `mid >= 0`
            // - `mid < size`: `mid` is limited by `[left; right)` bound.
            let entry = &chunks[mid];
            if compressed {
                // Capable of handling both batch and non-batch chunks.
                let c_offset = entry.compressed_offset();
                let c_size = state.get_compressed_size(mid)?;
                (start, end) = (c_offset, c_offset + c_size as u64);
            } else {
                start = entry.uncompressed_offset();
                end = entry.uncompressed_end();
            };

            if start > addr {
                right = mid;
            } else if end <= addr {
                left = mid + 1;
            } else {
                // The chunks of a batch share one compressed range: find the first of them.
                if compressed && Self::continues_batch(entry)? {
                    right = mid;
                } else {
                    return Ok(mid);
                }
            }

            size = right - left;
        }

        // Special handling prefetch for ZRan blobs because they may have holes.
        if prefetch {
            if right < chunks.len() {
                let entry = &chunks[right];
                if entry.compressed_offset() > addr {
                    return Ok(right);
                }
            }
            if left < chunks.len() {
                let entry = &chunks[left];
                if entry.compressed_offset() > addr {
                    return Ok(left);
                }
            }
        }

        // if addr == self.chunks[last].compressed_offset, return einval with error msg.
        Err(MetaError::InvalidMetadata(format!(
            "failed to get chunk index, prefetch {}, left {}, right {}, start: {}, end: {}, addr: {}",
            prefetch, left, right, start, end, addr
        )))
    }

    /// Whether `entry` is in the same batch as the chunk before it.
    fn continues_batch<T: BlobMetaChunkInfo>(entry: &T) -> MetaResult<bool> {
        Ok(entry.is_batch() && entry.get_uncompressed_offset_in_batch_buf()? > 0)
    }

    fn _get_chunks_uncompressed<T: BlobMetaChunkInfo>(
        state: &Arc<BlobCompressionContext>,
        chunk_info_array: &[T],
        start: u64,
        end: u64,
        batch_end: u64,
        batch_size: u64,
    ) -> MetaResult<Vec<Arc<dyn BlobChunkInfo>>> {
        let mut vec = Vec::with_capacity(512);
        let mut index =
            Self::_get_chunk_index_nocheck(state, chunk_info_array, start, false, false)?;
        // A batch is compressed as one frame: return all its chunks, or the ones left out cost
        // another fetch of the whole frame.
        while index > 0 && Self::continues_batch(&chunk_info_array[index])? {
            index -= 1;
        }
        let entry = Self::get_chunk_entry(state, chunk_info_array, index)?;
        trace!(
            "get_chunks_uncompressed: entry {} {}",
            entry.uncompressed_offset(),
            entry.uncompressed_end()
        );

        // Special handling of ZRan chunks
        if entry.is_zran() {
            let zran_index = entry.get_zran_index()?;
            let mut count = state.zran_info(zran_index)?.out_size() as u64;
            let mut zran_last = zran_index;
            let mut zran_end = entry.aligned_uncompressed_end();

            while index > 0 {
                let entry = Self::get_chunk_entry(state, chunk_info_array, index - 1)?;
                if !entry.is_zran() {
                    return Err(MetaError::InvalidMetadata(
                        "inconsistent ZRan and non-ZRan chunk compression information entries"
                            .to_string(),
                    ));
                } else if entry.get_zran_index()? != zran_index {
                    // reach the header chunk associated with the same ZRan context.
                    break;
                } else {
                    index -= 1;
                }
            }

            for entry in &chunk_info_array[index..] {
                entry.validate(state)?;
                if !entry.is_zran() {
                    return Err(MetaError::InvalidMetadata(
                        "inconsistent ZRan and non-ZRan chunk compression information entries"
                            .to_string(),
                    ));
                }
                if entry.get_zran_index()? != zran_last {
                    let ctx = state.zran_info(entry.get_zran_index()?)?;
                    if count + ctx.out_size() as u64 >= batch_size
                        && entry.uncompressed_offset() >= end
                    {
                        return Ok(vec);
                    }
                    count += ctx.out_size() as u64;
                    zran_last = entry.get_zran_index()?;
                }
                zran_end = entry.aligned_uncompressed_end();
                vec.push(BlobMetaChunk::new(index, state));
                index += 1;
            }

            if round_up(zran_end, state.chunk_alignment()) >= end {
                return Ok(vec);
            }
            return Err(MetaError::InvalidMetadata(format!(
                "entry not found index {} chunk_info_array.len {}, end 0x{:x}, range [0x{:x}-0x{:x}]",
                index,
                chunk_info_array.len(),
                vec.last().map(|v| v.uncompressed_end()).unwrap_or_default(),
                start,
                end,
            )));
        }

        vec.push(BlobMetaChunk::new(index, state));
        let mut last_end = entry.aligned_uncompressed_end();
        let in_batch = |index: usize| match chunk_info_array.get(index) {
            Some(entry) => Self::continues_batch(entry),
            None => Ok(false),
        };
        if last_end >= batch_end && !in_batch(index + 1)? {
            Ok(vec)
        } else {
            while index + 1 < chunk_info_array.len() {
                index += 1;

                let entry = Self::get_chunk_entry(state, chunk_info_array, index)?;
                let offset = entry.uncompressed_offset();
                if offset < last_end || offset > round_up(last_end, state.chunk_alignment()) {
                    return Err(MetaError::InvalidMetadata(format!(
                        "mismatch uncompressed {} size {} last_end {}",
                        offset,
                        entry.uncompressed_size(),
                        last_end
                    )));
                }
                // `[last_end, offset)` is block padding in front of this chunk.
                last_end = offset;
                if last_end >= end
                    && entry.aligned_uncompressed_end() >= batch_end
                    && !in_batch(index)?
                {
                    // Avoid read amplify if next chunk is too big.
                    return Ok(vec);
                }

                vec.push(BlobMetaChunk::new(index, state));
                last_end = entry.aligned_uncompressed_end();
                if last_end >= batch_end && !in_batch(index + 1)? {
                    return Ok(vec);
                }
            }

            if round_up(last_end, state.chunk_alignment()) >= end {
                Ok(vec)
            } else {
                Err(MetaError::InvalidMetadata(format!(
                    "entry not found index {} chunk_info_array.len {}, last_end 0x{:x}, end 0x{:x}, blob compressed size 0x{:x}",
                    index,
                    chunk_info_array.len(),
                    last_end,
                    end,
                    state.uncompressed_size,
                )))
            }
        }
    }

    fn _get_chunks_compressed<T: BlobMetaChunkInfo>(
        state: &Arc<BlobCompressionContext>,
        chunk_info_array: &[T],
        start: u64,
        end: u64,
        batch_end: u64,
        batch_size: u64,
        prefetch: bool,
    ) -> MetaResult<Vec<Arc<dyn BlobChunkInfo>>> {
        let mut vec = Vec::with_capacity(512);
        let mut index =
            Self::_get_chunk_index_nocheck(state, chunk_info_array, start, true, prefetch)?;
        let entry = Self::get_chunk_entry(state, chunk_info_array, index)?;

        // Special handling of ZRan chunks
        if entry.is_zran() {
            let zran_index = entry.get_zran_index()?;
            let pos = state.zran_info(zran_index)?.in_offset();
            let mut zran_last = zran_index;

            while index > 0 {
                let entry = Self::get_chunk_entry(state, chunk_info_array, index - 1)?;
                if !entry.is_zran() {
                    return Err(MetaError::InvalidMetadata(
                        "inconsistent ZRan and non-ZRan chunk compression information entries"
                            .to_string(),
                    ));
                } else if entry.get_zran_index()? != zran_index {
                    // reach the header chunk associated with the same ZRan context.
                    break;
                } else {
                    index -= 1;
                }
            }

            for entry in &chunk_info_array[index..] {
                entry.validate(state)?;
                if !entry.is_zran() {
                    return Err(MetaError::InvalidMetadata(
                        "inconsistent ZRan and non-ZRan chunk compression information entries"
                            .to_string(),
                    ));
                }
                if entry.get_zran_index()? != zran_last {
                    let ctx = state.zran_info(entry.get_zran_index()?)?;
                    if ctx.in_offset() + ctx.in_size() as u64 - pos > batch_size
                        && entry.compressed_offset() > end
                    {
                        return Ok(vec);
                    }
                    zran_last = entry.get_zran_index()?;
                }
                vec.push(BlobMetaChunk::new(index, state));
                index += 1;
            }

            if let Some(c) = vec.last() {
                if c.uncompressed_end() >= end {
                    return Ok(vec);
                }
                // Special handling prefetch for ZRan blobs
                if prefetch && index >= chunk_info_array.len() {
                    return Ok(vec);
                }
            }
            return Err(MetaError::InvalidMetadata(format!(
                "entry not found index {} chunk_info_array.len {}",
                index,
                chunk_info_array.len(),
            )));
        }

        vec.push(BlobMetaChunk::new(index, state));
        let mut last_end = entry.compressed_end();
        if last_end >= batch_end {
            Ok(vec)
        } else {
            while index + 1 < chunk_info_array.len() {
                index += 1;

                let entry = Self::get_chunk_entry(state, chunk_info_array, index)?;
                // Avoid read amplify if next chunk is too big.
                if last_end >= end && entry.compressed_end() > batch_end {
                    return Ok(vec);
                }

                vec.push(BlobMetaChunk::new(index, state));
                last_end = entry.compressed_end();
                if last_end >= batch_end {
                    return Ok(vec);
                }
            }

            if last_end >= end || (prefetch && !vec.is_empty()) {
                Ok(vec)
            } else {
                Err(MetaError::InvalidMetadata(format!(
                    "entry not found index {} chunk_info_array.len {}, last_end 0x{:x}, end 0x{:x}, blob compressed size 0x{:x}",
                    index,
                    chunk_info_array.len(),
                    last_end,
                    end,
                    state.compressed_size,
                )))
            }
        }
    }

    fn _add_more_chunks<T: BlobMetaChunkInfo>(
        state: &Arc<BlobCompressionContext>,
        chunk_info_array: &[T],
        chunks: &[Arc<dyn BlobChunkInfo>],
        max_size: u64,
    ) -> MetaResult<Vec<Arc<dyn BlobChunkInfo>>> {
        let first_idx = chunks[0].id() as usize;
        let first_entry = Self::get_chunk_entry(state, chunk_info_array, first_idx)?;
        let last_idx = chunks[chunks.len() - 1].id() as usize;
        let last_entry = Self::get_chunk_entry(state, chunk_info_array, last_idx)?;

        // The maximum size to be amplified in the current fetch request.
        let fetch_end = max_size + chunks[0].compressed_offset();

        let mut vec = Vec::with_capacity(128);

        // Special handling of ZRan chunks
        if first_entry.is_zran() {
            let first_zran_idx = first_entry.get_zran_index()?;
            let mut last_zran_idx = last_entry.get_zran_index()?;
            let mut index = first_idx;
            while index > 0 {
                let entry = Self::get_chunk_entry(state, chunk_info_array, index - 1)?;
                if !entry.is_zran() {
                    // All chunks should be ZRan chunks.
                    return Err(MetaError::Corrupted(
                        "invalid ZRan compression information data".to_string(),
                    ));
                } else if entry.get_zran_index()? != first_zran_idx {
                    // reach the header chunk associated with the same ZRan context.
                    break;
                } else {
                    index -= 1;
                }
            }

            for entry in &chunk_info_array[index..] {
                if entry.validate(state).is_err() || !entry.is_zran() {
                    return Err(MetaError::Corrupted(
                        "invalid ZRan compression information data".to_string(),
                    ));
                } else if entry.get_zran_index()? > last_zran_idx {
                    if entry.compressed_end() + RAFS_MAX_CHUNK_SIZE <= fetch_end
                        && entry.get_zran_index()? == last_zran_idx + 1
                    {
                        vec.push(BlobMetaChunk::new(index, state));
                        last_zran_idx += 1;
                    } else {
                        return Ok(vec);
                    }
                } else {
                    vec.push(BlobMetaChunk::new(index, state));
                }
                index += 1;
            }
        } else {
            // Handling of Batch chunks and normal chunks
            let mut entry_idx = first_idx;
            let mut curr_batch_idx = u32::MAX;

            // Search the first chunk of the current Batch.
            if first_entry.is_batch() {
                curr_batch_idx = first_entry.get_batch_index()?;
                while entry_idx > 0 {
                    let entry = Self::get_chunk_entry(state, chunk_info_array, entry_idx - 1)?;
                    if !entry.is_batch() || entry.get_batch_index()? != curr_batch_idx {
                        // Reach the previous non-batch or batch chunk.
                        break;
                    } else {
                        entry_idx -= 1;
                    }
                }
            }

            // Iterate and add chunks.
            let mut idx_chunks = 0;
            for (idx, entry) in chunk_info_array.iter().enumerate().skip(entry_idx) {
                entry.validate(state)?;

                // Add chunk if it is in the `chunks` array.
                if idx_chunks < chunks.len() && idx == chunks[idx_chunks].id() as usize {
                    vec.push(chunks[idx_chunks].clone());
                    idx_chunks += 1;
                    if entry.is_batch() {
                        curr_batch_idx = entry.get_batch_index()?;
                    }
                    continue;
                }

                // If chunk is not in the `chunks` array, add it if in the current Batch,
                // or can be amplified.
                if entry.is_batch() {
                    if curr_batch_idx == entry.get_batch_index()? {
                        vec.push(BlobMetaChunk::new(idx, state));
                        continue;
                    }

                    let batch_ctx = state.get_batch_context(entry.get_batch_index()? as usize)?;
                    if entry.compressed_offset() + batch_ctx.compressed_size() as u64 <= fetch_end {
                        vec.push(BlobMetaChunk::new(idx, state));
                        curr_batch_idx = entry.get_batch_index()?;
                    } else {
                        break;
                    }
                    continue;
                }
                if entry.compressed_end() <= fetch_end {
                    vec.push(BlobMetaChunk::new(idx, state));
                } else {
                    break;
                }
            }
        }

        Ok(vec)
    }

    fn get_chunk_entry<'a, T: BlobMetaChunkInfo>(
        state: &Arc<BlobCompressionContext>,
        chunk_info_array: &'a [T],
        index: usize,
    ) -> MetaResult<&'a T> {
        assert!(index < chunk_info_array.len());
        let entry = &chunk_info_array[index];
        // If the chunk belongs to a chunkdict, skip the validation check.
        if state.blob_features & BlobFeatures::IS_CHUNKDICT_GENERATED.bits() == 0 {
            entry.validate(state)?;
        }
        Ok(entry)
    }
}

/// An implementation of `trait BlobChunkInfo` based on blob meta information.
#[derive(Clone)]
pub struct BlobMetaChunk {
    chunk_index: usize,
    meta: Arc<BlobCompressionContext>,
}

impl BlobMetaChunk {
    #[allow(clippy::new_ret_no_self)]
    pub(crate) fn new(
        chunk_index: usize,
        meta: &Arc<BlobCompressionContext>,
    ) -> Arc<dyn BlobChunkInfo> {
        assert!(chunk_index <= RAFS_MAX_CHUNKS_PER_BLOB as usize);
        Arc::new(BlobMetaChunk {
            chunk_index,
            meta: meta.clone(),
        }) as Arc<dyn BlobChunkInfo>
    }
}

impl BlobChunkInfo for BlobMetaChunk {
    fn chunk_id(&self) -> &RafsDigest {
        if self.chunk_index < self.meta.chunk_digest_array.len() {
            let digest = &self.meta.chunk_digest_array[self.chunk_index];
            digest.into()
        } else {
            &self.meta.chunk_digest_default
        }
    }

    fn id(&self) -> u32 {
        self.chunk_index as u32
    }

    fn blob_index(&self) -> u32 {
        self.meta.blob_index
    }

    fn compressed_offset(&self) -> u64 {
        self.meta
            .chunk_info_array
            .compressed_offset(self.chunk_index)
    }

    fn compressed_size(&self) -> u32 {
        self.meta.chunk_info_array.compressed_size(self.chunk_index)
    }

    fn uncompressed_offset(&self) -> u64 {
        self.meta
            .chunk_info_array
            .uncompressed_offset(self.chunk_index)
    }

    fn uncompressed_size(&self) -> u32 {
        self.meta
            .chunk_info_array
            .uncompressed_size(self.chunk_index)
    }

    fn is_batch(&self) -> bool {
        self.meta.chunk_info_array.is_batch(self.chunk_index)
    }

    fn is_compressed(&self) -> bool {
        self.meta.chunk_info_array.is_compressed(self.chunk_index)
    }

    fn is_encrypted(&self) -> bool {
        self.meta.chunk_info_array.is_encrypted(self.chunk_index)
    }

    fn has_crc32(&self) -> bool {
        self.meta.chunk_info_array.has_crc32(self.chunk_index)
    }

    fn crc32(&self) -> u32 {
        self.meta.chunk_info_array.crc32(self.chunk_index)
    }

    fn has_xxh3(&self) -> bool {
        self.meta.chunk_info_array.has_xxh3(self.chunk_index)
    }

    fn xxh3(&self) -> u64 {
        self.meta.chunk_info_array.xxh3(self.chunk_index)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl BlobV5ChunkInfo for BlobMetaChunk {
    fn index(&self) -> u32 {
        self.chunk_index as u32
    }

    fn file_offset(&self) -> u64 {
        // Not used for RAFS v6
        0
    }

    fn flags(&self) -> BlobChunkFlags {
        let mut flags = BlobChunkFlags::empty();
        if self.is_compressed() {
            flags |= BlobChunkFlags::COMPRESSED;
        }
        flags
    }

    fn as_base(&self) -> &dyn BlobChunkInfo {
        self
    }
}

/// Trait to manage compression information about chunks based on blob meta.
pub trait BlobMetaChunkInfo {
    /// Get compressed offset of the chunk.
    fn compressed_offset(&self) -> u64;

    /// Set compressed offset of the chunk.
    fn set_compressed_offset(&mut self, offset: u64);

    /// Get compressed size of the chunk.
    fn compressed_size(&self) -> u32;

    /// Set compressed size of the chunk.
    fn set_compressed_size(&mut self, size: u32);

    /// Get end of compressed data of the chunk.
    fn compressed_end(&self) -> u64 {
        self.compressed_offset() + self.compressed_size() as u64
    }

    /// Get uncompressed offset of the chunk.
    fn uncompressed_offset(&self) -> u64;

    /// Set uncompressed offset of the chunk.
    fn set_uncompressed_offset(&mut self, offset: u64);

    /// Get uncompressed end of the chunk.
    fn uncompressed_size(&self) -> u32;

    /// Set uncompressed end of the chunk.
    fn set_uncompressed_size(&mut self, size: u32);

    /// Get end of uncompressed data of the chunk.
    fn uncompressed_end(&self) -> u64 {
        self.uncompressed_offset() + self.uncompressed_size() as u64
    }

    /// Get 4K-aligned end of uncompressed data of the chunk.
    fn aligned_uncompressed_end(&self) -> u64 {
        round_up_4k(self.uncompressed_end())
    }

    /// Check whether chunk data is encrypted or not.
    fn is_encrypted(&self) -> bool;

    /// Check whether chunk data has CRC or not.
    fn has_crc32(&self) -> bool;

    /// Check whether the blob chunk is compressed or not.
    ///
    /// Assume the image builder guarantee that compress_size < uncompress_size if the chunk is
    /// compressed.
    fn is_compressed(&self) -> bool;

    /// Check whether the chunk has associated Batch context data.
    fn is_batch(&self) -> bool;

    /// Check whether the chunk has associated ZRan context data.
    fn is_zran(&self) -> bool;

    /// Get index of the ZRan context data associated with the chunk.
    fn get_zran_index(&self) -> MetaResult<u32>;

    /// Get offset to get context data from the associated ZRan context.
    fn get_zran_offset(&self) -> MetaResult<u32>;

    /// Get index of the Batch context data associated with the chunk.
    fn get_batch_index(&self) -> MetaResult<u32>;

    /// Get offset of uncompressed chunk data inside the batch chunk.
    fn get_uncompressed_offset_in_batch_buf(&self) -> MetaResult<u32>;

    /// Get CRC32 of the chunk.
    fn crc32(&self) -> u32;

    /// Check whether the chunk has XXH3-64 checksum or not.
    fn has_xxh3(&self) -> bool {
        false
    }

    /// Get XXH3-64 checksum of the chunk.
    fn xxh3(&self) -> u64 {
        0
    }

    /// Get data associated with the entry. V2 only, V1 just returns zero.
    fn get_data(&self) -> u64;

    /// Check whether the chunk compression information is valid or not.
    fn validate(&self, state: &BlobCompressionContext) -> MetaResult<()>;
}

/// Generate description string for blob meta features.
pub fn format_blob_features(features: BlobFeatures) -> String {
    let mut output = String::new();
    if features.contains(BlobFeatures::ALIGNED) {
        output += "aligned ";
    }
    if features.contains(BlobFeatures::BATCH) {
        output += "batch ";
    }
    if features.contains(BlobFeatures::CAP_TAR_TOC) {
        output += "cap_toc ";
    }
    if features.contains(BlobFeatures::INLINED_CHUNK_DIGEST) {
        output += "chunk-digest ";
    }
    if features.contains(BlobFeatures::CHUNK_INFO_V2) {
        output += "chunk-v2 ";
    }
    if features.contains(BlobFeatures::INLINED_FS_META) {
        output += "fs-meta ";
    }
    if features.contains(BlobFeatures::SEPARATE) {
        output += "separate ";
    }
    if features.contains(BlobFeatures::HAS_TAR_HEADER) {
        output += "tar-header ";
    }
    if features.contains(BlobFeatures::HAS_TOC) {
        output += "toc ";
    }
    if features.contains(BlobFeatures::ZRAN) {
        output += "zran ";
    }
    if features.contains(BlobFeatures::ENCRYPTED) {
        output += "encrypted ";
    }
    if features.contains(BlobFeatures::IS_CHUNKDICT_GENERATED) {
        output += "is-chunkdict-generated ";
    }
    output.trim_end().to_string()
}

fn round_up_4k<T: Add<Output = T> + BitAnd<Output = T> + Not<Output = T> + From<u16>>(val: T) -> T {
    (val + T::from(0xfff)) & !T::from(0xfff)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::RAFS_DEFAULT_CHUNK_SIZE;
    use crate::backend::{BackendResult, BlobReader};
    use crate::device::BlobFeatures;
    use nix::sys::uio;
    use nydus_utils::digest::{self, DigestHasher};
    use nydus_utils::metrics::BackendMetrics;
    use std::fs::File;
    use std::path::PathBuf;

    /// Miri cannot map files, so tests run under it load metadata through a copy.
    pub(crate) fn test_source() -> MetadataSource {
        if cfg!(miri) {
            MetadataSource::Read
        } else {
            MetadataSource::Mmap
        }
    }

    pub(crate) struct DummyBlobReader {
        pub metrics: Arc<BackendMetrics>,
        pub file: File,
    }

    impl BlobReader for DummyBlobReader {
        fn blob_size(&self) -> BackendResult<u64> {
            Ok(0)
        }

        fn try_read(&self, buf: &mut [u8], offset: u64) -> BackendResult<usize> {
            let ret = uio::pread(&self.file, buf, offset as i64).unwrap();
            Ok(ret)
        }

        fn metrics(&self) -> &BackendMetrics {
            &self.metrics
        }
    }

    #[test]
    fn chunk_tables_keep_their_mapping_alive() {
        use vmm_sys_util::tempfile::TempFile;

        for (features, entry_size) in [
            (BlobFeatures::empty(), size_of::<BlobChunkInfoV1Ondisk>()),
            (
                BlobFeatures::CHUNK_INFO_V2,
                size_of::<BlobChunkInfoV2Ondisk>(),
            ),
        ] {
            let file = TempFile::new().unwrap();
            let bytes = vec![0x12; 2 * entry_size];
            std::fs::write(file.as_path(), &bytes).unwrap();
            let mapping = Arc::new(
                // SAFETY: the temp file is private to this test and is not written while mapped.
                unsafe {
                    FileMapState::load(
                        test_source(),
                        file.as_file().try_clone().unwrap(),
                        0,
                        bytes.len(),
                    )
                }
                .unwrap(),
            );
            let info = BlobInfo::new(0, "test".to_owned(), 4096, 4096, 4096, 2, features);
            let mut chunks = BlobMetaChunkArray::from_file_map(&mapping, &info).unwrap();
            drop(mapping);
            assert_eq!(chunks.as_byte_slice(), bytes);

            if let BlobMetaChunkArray::V2(table) = &mut chunks {
                table.to_mut().push(BlobChunkInfoV2Ondisk::default());
                assert_eq!(table.len(), 3);
                assert_eq!(std::fs::read(file.as_path()).unwrap(), bytes);
            }
        }
    }

    #[test]
    fn zran_dict_size_rejects_underflow() {
        let ctx = size_of::<ZranInflateContext>();
        assert_eq!(
            BlobCompressionContextInfo::zran_dict_size(2, (2 * ctx + 7) as u64).unwrap(),
            7
        );
        assert_eq!(
            BlobCompressionContextInfo::zran_dict_size(2, (2 * ctx) as u64).unwrap(),
            0
        );
        assert!(matches!(
            BlobCompressionContextInfo::zran_dict_size(2, (2 * ctx - 1) as u64),
            Err(MetaError::InvalidMetadata(_))
        ));
        assert!(matches!(
            BlobCompressionContextInfo::zran_dict_size(usize::MAX, u64::MAX),
            Err(MetaError::InvalidMetadata(_))
        ));
    }

    #[test]
    fn test_zran_header_after_chunk_deduplication() {
        let chunk_size = size_of::<BlobChunkInfoV2Ondisk>() as u64;
        let zran_size = 2 * size_of::<ZranInflateContext>() as u64;
        let ci_size = chunk_size + zran_size;
        let mut blob_info = BlobInfo::new(
            0,
            "deduplicated-zran".to_owned(),
            4096,
            4096,
            RAFS_DEFAULT_CHUNK_SIZE as u32,
            1,
            BlobFeatures::CHUNK_INFO_V2 | BlobFeatures::ZRAN,
        );
        blob_info.set_blob_meta_info(0, ci_size, ci_size, compress::Algorithm::None as u32);
        let mut header = BlobCompressionContextHeader::default();
        header.set_chunk_info_v2(true);
        header.set_ci_zran(true);
        header.set_ci_entries(1);
        header.set_ci_compressor(compress::Algorithm::None);
        header.set_ci_compressed_size(ci_size);
        header.set_ci_uncompressed_size(ci_size);
        header.set_ci_zran_offset(chunk_size);
        header.set_ci_zran_size(zran_size);
        header.set_ci_zran_count(2);

        assert!(BlobCompressionContextInfo::validate_header(&blob_info, &header).unwrap());

        // More contexts are legal only when the complete table fits in the metadata area.
        header.set_ci_zran_count(3);
        assert!(!BlobCompressionContextInfo::validate_header(&blob_info, &header).unwrap());
        header.set_ci_zran_count(2);
        header.set_ci_zran_size(zran_size + 1);
        assert!(!BlobCompressionContextInfo::validate_header(&blob_info, &header).unwrap());
        header.set_ci_zran_size(zran_size);
        header.set_ci_zran_offset(chunk_size + 1);
        assert!(!BlobCompressionContextInfo::validate_header(&blob_info, &header).unwrap());
    }

    #[test]
    fn test_load_meta_ci_zran_from_reader() {
        if !cfg!(miri) {
            load_meta_ci_zran_from_reader(MetadataSource::Mmap);
        }
        // A copy taken before the download is stale, so this checks that the bytes are loaded
        // again after it.
        load_meta_ci_zran_from_reader(MetadataSource::Read);
    }

    fn load_meta_ci_zran_from_reader(source: MetadataSource) {
        let root_dir = &std::env::var("CARGO_MANIFEST_DIR").expect("$CARGO_MANIFEST_DIR");
        let id = "233c72f2b6b698c07021c4da367cfe2dff4f049efbaa885ca0ff760ea297865a";
        let meta_file =
            PathBuf::from(root_dir).join(format!("../tests/texture/zran/{}.blob.meta", id));
        let meta_data = std::fs::read(meta_file).unwrap();
        let ci_size = 0xa1290;
        let header_offset = round_up_4k(ci_size) as usize;
        let mut blob_data = meta_data[..ci_size as usize].to_vec();
        blob_data.extend_from_slice(
            &meta_data[header_offset..header_offset + BLOB_CCT_HEADER_SIZE as usize],
        );
        let dir = tempfile::TempDir::new().unwrap();
        let blob_path = dir.path().join(id);
        std::fs::write(&blob_path, &blob_data).unwrap();
        let reader: Arc<dyn BlobReader> = Arc::new(DummyBlobReader {
            metrics: BackendMetrics::new(id, "localfs"),
            file: File::open(&blob_path).unwrap(),
        });

        let features = BlobFeatures::ALIGNED
            | BlobFeatures::INLINED_FS_META
            | BlobFeatures::CHUNK_INFO_V2
            | BlobFeatures::ZRAN;
        let mut blob_info = BlobInfo::new(
            0,
            id.to_string(),
            0x16c6000,
            9839040,
            RAFS_DEFAULT_CHUNK_SIZE as u32,
            0xa3,
            features,
        );
        blob_info.set_blob_meta_info(0, ci_size, ci_size, compress::Algorithm::None as u32);

        // The first load downloads the metadata. The second finds it already valid, so it must not
        // read the blob, which is emptied after the first pass.
        for pass in 0..2 {
            if pass == 1 {
                std::fs::write(&blob_path, b"").unwrap();
            }
            let meta = BlobCompressionContextInfo::new(
                &blob_path.display().to_string(),
                &blob_info,
                Some(&reader),
                false,
                source,
            )
            .unwrap();
            assert_eq!(meta.state.chunk_info_array.len(), 0xa3);
            assert_eq!(meta.state.zran_info_array.len(), 0x15);
            assert_eq!(meta.state.zran_dict_table.len(), 0xa0348 - 0x15 * 40);
            assert_eq!(
                meta.state.chunk_info_array.as_byte_slice(),
                &meta_data[..0xa3 * size_of::<BlobChunkInfoV2Ondisk>()]
            );
        }
    }

    #[test]
    fn test_round_up_4k() {
        assert_eq!(round_up_4k(0), 0x0u32);
        assert_eq!(round_up_4k(1), 0x1000u32);
        assert_eq!(round_up_4k(0xfff), 0x1000u32);
        assert_eq!(round_up_4k(0x1000), 0x1000u32);
        assert_eq!(round_up_4k(0x1001), 0x2000u32);
        assert_eq!(round_up_4k(0x1fff), 0x2000u64);
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support blocking flock")]
    fn test_load_meta_waits_for_initializing_process() {
        let root_dir = &std::env::var("CARGO_MANIFEST_DIR").expect("$CARGO_MANIFEST_DIR");
        let id = "233c72f2b6b698c07021c4da367cfe2dff4f049efbaa885ca0ff760ea297865a";
        let meta_data = std::fs::read(
            PathBuf::from(root_dir).join(format!("../tests/texture/zran/{}.blob.meta", id)),
        )
        .unwrap();
        let dir = tempfile::TempDir::new().unwrap();
        let blob_path = dir.path().join(id).display().to_string();
        let meta_path = format!("{}.{}", blob_path, BLOB_CCT_FILE_SUFFIX);

        // Act as another process that has created the meta file and is still downloading it.
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&meta_path)
            .unwrap();
        file.set_len(meta_data.len() as u64).unwrap();
        file.lock().unwrap();

        let features = BlobFeatures::ALIGNED
            | BlobFeatures::INLINED_FS_META
            | BlobFeatures::CHUNK_INFO_V2
            | BlobFeatures::ZRAN;
        let mut blob_info = BlobInfo::new(
            0,
            id.to_string(),
            0x16c6000,
            9839040,
            RAFS_DEFAULT_CHUNK_SIZE as u32,
            0xa3,
            features,
        );
        blob_info.set_blob_meta_info(0, 0xa1290, 0xa1290, compress::Algorithm::None as u32);
        // Any download from this empty blob fails, so the opener can only succeed by waiting.
        let empty_blob = vmm_sys_util::tempfile::TempFile::new().unwrap();
        let reader: Arc<dyn BlobReader> = Arc::new(DummyBlobReader {
            metrics: BackendMetrics::new(id, "localfs"),
            file: empty_blob.into_file(),
        });
        let (tx, rx) = std::sync::mpsc::channel();
        let opener = std::thread::spawn(move || {
            let meta = BlobCompressionContextInfo::new(
                &blob_path,
                &blob_info,
                Some(&reader),
                false,
                test_source(),
            );
            tx.send(meta.map(|m| m.state.chunk_info_array.len()))
                .unwrap();
        });

        // A second creator must wait for the first one's download instead of downloading the
        // metadata again or reading it halfway through.
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(200))
                .is_err()
        );
        file.write_all_at(&meta_data, 0).unwrap();
        file.unlock().unwrap();
        assert_eq!(rx.recv().unwrap().unwrap(), 0xa3);
        opener.join().unwrap();
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support file-backed mmap")]
    fn mapped_and_copied_meta_parse_identically() {
        let root_dir = &std::env::var("CARGO_MANIFEST_DIR").expect("$CARGO_MANIFEST_DIR");
        let id = "233c72f2b6b698c07021c4da367cfe2dff4f049efbaa885ca0ff760ea297865a";
        let path = PathBuf::from(root_dir).join(format!("../tests/texture/zran/{}", id));
        let features = BlobFeatures::ALIGNED
            | BlobFeatures::INLINED_FS_META
            | BlobFeatures::CHUNK_INFO_V2
            | BlobFeatures::ZRAN;
        let mut blob_info = BlobInfo::new(
            0,
            id.to_string(),
            0x16c6000,
            9839040,
            RAFS_DEFAULT_CHUNK_SIZE as u32,
            0xa3,
            features,
        );
        blob_info.set_blob_meta_info(0, 0xa1290, 0xa1290, compress::Algorithm::None as u32);
        let [mapped, copied] = [MetadataSource::Mmap, MetadataSource::Read].map(|source| {
            BlobCompressionContextInfo::new(
                &path.display().to_string(),
                &blob_info,
                None,
                false,
                source,
            )
            .unwrap()
        });

        let (m, c) = (&mapped.state, &copied.state);
        assert_eq!(
            m.chunk_info_array.as_byte_slice(),
            c.chunk_info_array.as_byte_slice()
        );
        assert_eq!(m.zran_info_array.len(), 0x15);
        let zran_bytes = |s: &BlobCompressionContext| {
            s.zran_info_array
                .iter()
                .flat_map(|z| z.as_slice().to_vec())
                .collect::<Vec<_>>()
        };
        assert_eq!(zran_bytes(m), zran_bytes(c));
        assert_eq!(&m.zran_dict_table[..], &c.zran_dict_table[..]);
        let chunks = |meta: &BlobCompressionContextInfo| {
            meta.get_chunks_uncompressed(0x112000, 0x10000, RAFS_DEFAULT_CHUNK_SIZE)
                .unwrap()
                .iter()
                .map(|c| {
                    (
                        c.id(),
                        c.compressed_offset(),
                        c.compressed_size(),
                        c.uncompressed_offset(),
                        c.uncompressed_size(),
                    )
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(chunks(&mapped).len(), 116);
        assert_eq!(chunks(&mapped), chunks(&copied));
    }

    /// A local chunk digest file loads through either source, and one of the wrong size is refused.
    #[test]
    fn chunk_digest_file_loads_from_either_source() {
        let root_dir = &std::env::var("CARGO_MANIFEST_DIR").expect("$CARGO_MANIFEST_DIR");
        let id = "233c72f2b6b698c07021c4da367cfe2dff4f049efbaa885ca0ff760ea297865a";
        let fixture =
            PathBuf::from(root_dir).join(format!("../tests/texture/zran/{}.blob.meta", id));
        let dir = tempfile::TempDir::new().unwrap();
        let blob_path = dir.path().join(id).display().to_string();
        std::fs::write(
            format!("{}.{}", blob_path, BLOB_CCT_FILE_SUFFIX),
            std::fs::read(fixture).unwrap(),
        )
        .unwrap();
        let chunk_count = 0xa3usize;
        let mut blob_info = BlobInfo::new(
            0,
            id.to_string(),
            0x16c6000,
            9839040,
            RAFS_DEFAULT_CHUNK_SIZE as u32,
            chunk_count as u32,
            BlobFeatures::ALIGNED
                | BlobFeatures::INLINED_FS_META
                | BlobFeatures::CHUNK_INFO_V2
                | BlobFeatures::ZRAN
                | BlobFeatures::INLINED_CHUNK_DIGEST,
        );
        blob_info.set_blob_meta_info(0, 0xa1290, 0xa1290, compress::Algorithm::None as u32);
        let digest_path = format!("{}.{}", blob_path, BLOB_DIGEST_FILE_SUFFIX);
        let digests: Vec<u8> = (0..32 * chunk_count).map(|i| i as u8).collect();
        std::fs::write(&digest_path, &digests).unwrap();

        let sources = if cfg!(miri) {
            vec![MetadataSource::Read]
        } else {
            vec![MetadataSource::Mmap, MetadataSource::Read]
        };
        for source in sources {
            let meta = BlobCompressionContextInfo::new(&blob_path, &blob_info, None, true, source)
                .unwrap();
            for i in [0, chunk_count - 1] {
                assert_eq!(
                    meta.get_chunk_digest(i).unwrap(),
                    &digests[32 * i..32 * (i + 1)]
                );
            }
        }

        std::fs::write(&digest_path, &digests[32..]).unwrap();
        assert!(
            BlobCompressionContextInfo::new(&blob_path, &blob_info, None, true, test_source())
                .is_err()
        );
    }

    #[test]
    fn test_load_meta_ci_zran_add_more_chunks() {
        let root_dir = &std::env::var("CARGO_MANIFEST_DIR").expect("$CARGO_MANIFEST_DIR");
        let path = PathBuf::from(root_dir).join("../tests/texture/zran/233c72f2b6b698c07021c4da367cfe2dff4f049efbaa885ca0ff760ea297865a");

        let features = BlobFeatures::ALIGNED
            | BlobFeatures::INLINED_FS_META
            | BlobFeatures::CHUNK_INFO_V2
            | BlobFeatures::ZRAN;
        let mut blob_info = BlobInfo::new(
            0,
            "233c72f2b6b698c07021c4da367cfe2dff4f049efbaa885ca0ff760ea297865a".to_string(),
            0x16c6000,
            9839040,
            RAFS_DEFAULT_CHUNK_SIZE as u32,
            0xa3,
            features,
        );
        blob_info.set_blob_meta_info(0, 0xa1290, 0xa1290, compress::Algorithm::None as u32);
        let meta = BlobCompressionContextInfo::new(
            &path.display().to_string(),
            &blob_info,
            None,
            false,
            test_source(),
        )
        .unwrap();
        assert_eq!(meta.state.chunk_info_array.len(), 0xa3);
        assert_eq!(meta.state.zran_info_array.len(), 0x15);
        assert_eq!(meta.state.zran_dict_table.len(), 0xa0348 - 0x15 * 40);

        let chunks = vec![BlobMetaChunk::new(0, &meta.state)];
        let chunks = meta.add_more_chunks(chunks.as_slice(), 0x30000).unwrap();
        assert_eq!(chunks.len(), 67);

        let chunks = vec![BlobMetaChunk::new(0, &meta.state)];
        let chunks = meta
            .add_more_chunks(chunks.as_slice(), RAFS_DEFAULT_CHUNK_SIZE)
            .unwrap();
        assert_eq!(chunks.len(), 67);

        let chunks = vec![BlobMetaChunk::new(66, &meta.state)];
        let chunks = meta
            .add_more_chunks(chunks.as_slice(), RAFS_DEFAULT_CHUNK_SIZE)
            .unwrap();
        assert_eq!(chunks.len(), 67);

        let chunks = vec![BlobMetaChunk::new(116, &meta.state)];
        let chunks = meta
            .add_more_chunks(chunks.as_slice(), RAFS_DEFAULT_CHUNK_SIZE)
            .unwrap();
        assert_eq!(chunks.len(), 1);

        let chunks = vec![BlobMetaChunk::new(162, &meta.state)];
        let chunks = meta
            .add_more_chunks(chunks.as_slice(), RAFS_DEFAULT_CHUNK_SIZE)
            .unwrap();
        assert_eq!(chunks.len(), 12);
    }

    #[test]
    fn test_load_meta_ci_zran_get_chunks_uncompressed() {
        let root_dir = &std::env::var("CARGO_MANIFEST_DIR").expect("$CARGO_MANIFEST_DIR");
        let path = PathBuf::from(root_dir).join("../tests/texture/zran/233c72f2b6b698c07021c4da367cfe2dff4f049efbaa885ca0ff760ea297865a");

        let features = BlobFeatures::ALIGNED
            | BlobFeatures::INLINED_FS_META
            | BlobFeatures::CHUNK_INFO_V2
            | BlobFeatures::ZRAN;
        let mut blob_info = BlobInfo::new(
            0,
            "233c72f2b6b698c07021c4da367cfe2dff4f049efbaa885ca0ff760ea297865a".to_string(),
            0x16c6000,
            9839040,
            RAFS_DEFAULT_CHUNK_SIZE as u32,
            0xa3,
            features,
        );
        blob_info.set_blob_meta_info(0, 0xa1290, 0xa1290, compress::Algorithm::None as u32);
        let meta = BlobCompressionContextInfo::new(
            &path.display().to_string(),
            &blob_info,
            None,
            false,
            test_source(),
        )
        .unwrap();
        assert_eq!(meta.state.chunk_info_array.len(), 0xa3);
        assert_eq!(meta.state.zran_info_array.len(), 0x15);
        assert_eq!(meta.state.zran_dict_table.len(), 0xa0348 - 0x15 * 40);

        let chunks = meta.get_chunks_uncompressed(0, 1, 0x30000).unwrap();
        assert_eq!(chunks.len(), 67);

        let chunks = meta
            .get_chunks_uncompressed(0, 1, RAFS_DEFAULT_CHUNK_SIZE)
            .unwrap();
        assert_eq!(chunks.len(), 67);

        let chunks = meta
            .get_chunks_uncompressed(0x112000, 0x10000, RAFS_DEFAULT_CHUNK_SIZE)
            .unwrap();
        assert_eq!(chunks.len(), 116);

        let chunks = meta
            .get_chunks_uncompressed(0xf9b000, 0x100, RAFS_DEFAULT_CHUNK_SIZE)
            .unwrap();
        assert_eq!(chunks.len(), 12);

        let chunks = meta
            .get_chunks_uncompressed(0xf9b000, 0x100, 4 * RAFS_DEFAULT_CHUNK_SIZE)
            .unwrap();
        assert_eq!(chunks.len(), 13);

        let chunks = meta
            .get_chunks_uncompressed(0x16c5000, 0x100, 4 * RAFS_DEFAULT_CHUNK_SIZE)
            .unwrap();
        assert_eq!(chunks.len(), 12);

        assert!(
            meta.get_chunks_uncompressed(0x2000000, 0x100, 4 * RAFS_DEFAULT_CHUNK_SIZE)
                .is_err()
        );
    }

    #[test]
    fn test_load_meta_ci_zran_get_chunks_compressed() {
        let root_dir = &std::env::var("CARGO_MANIFEST_DIR").expect("$CARGO_MANIFEST_DIR");
        let path = PathBuf::from(root_dir).join("../tests/texture/zran/233c72f2b6b698c07021c4da367cfe2dff4f049efbaa885ca0ff760ea297865a");

        let features = BlobFeatures::ALIGNED
            | BlobFeatures::INLINED_FS_META
            | BlobFeatures::CHUNK_INFO_V2
            | BlobFeatures::ZRAN;
        let mut blob_info = BlobInfo::new(
            0,
            "233c72f2b6b698c07021c4da367cfe2dff4f049efbaa885ca0ff760ea297865a".to_string(),
            0x16c6000,
            9839040,
            RAFS_DEFAULT_CHUNK_SIZE as u32,
            0xa3,
            features,
        );
        blob_info.set_blob_meta_info(0, 0xa1290, 0xa1290, compress::Algorithm::None as u32);
        let meta = BlobCompressionContextInfo::new(
            &path.display().to_string(),
            &blob_info,
            None,
            false,
            test_source(),
        )
        .unwrap();
        assert_eq!(meta.state.chunk_info_array.len(), 0xa3);
        assert_eq!(meta.state.zran_info_array.len(), 0x15);
        assert_eq!(meta.state.zran_dict_table.len(), 0xa0348 - 0x15 * 40);

        let chunks = meta.get_chunks_compressed(0xb8, 1, 0x30000, false).unwrap();
        assert_eq!(chunks.len(), 67);

        let chunks = meta
            .get_chunks_compressed(0xb8, 1, RAFS_DEFAULT_CHUNK_SIZE, false)
            .unwrap();
        assert_eq!(chunks.len(), 116);

        let chunks = meta
            .get_chunks_compressed(0xb8, 1, 2 * RAFS_DEFAULT_CHUNK_SIZE, false)
            .unwrap();
        assert_eq!(chunks.len(), 120);

        let chunks = meta
            .get_chunks_compressed(0x5fd41e, 1, RAFS_DEFAULT_CHUNK_SIZE / 2, false)
            .unwrap();
        assert_eq!(chunks.len(), 3);

        let chunks = meta
            .get_chunks_compressed(0x95d55d, 0x20, RAFS_DEFAULT_CHUNK_SIZE, false)
            .unwrap();
        assert_eq!(chunks.len(), 12);

        assert!(
            meta.get_chunks_compressed(0x0, 0x1, RAFS_DEFAULT_CHUNK_SIZE, false)
                .is_err()
        );
        assert!(
            meta.get_chunks_compressed(0x1000000, 0x1, RAFS_DEFAULT_CHUNK_SIZE, false)
                .is_err()
        );
    }

    #[test]
    fn test_blob_compression_context_header_getters_and_setters() {
        let mut header = BlobCompressionContextHeader::default();

        assert_eq!(header.features(), 0);
        header.set_aligned(true);
        assert!(header.is_4k_aligned());
        header.set_aligned(false);

        header.set_inlined_fs_meta(true);
        assert!(header.has_feature(BlobFeatures::INLINED_FS_META));
        header.set_inlined_fs_meta(false);

        header.set_chunk_info_v2(true);
        assert!(header.has_feature(BlobFeatures::CHUNK_INFO_V2));
        header.set_chunk_info_v2(false);

        header.set_ci_zran(true);
        assert!(header.has_feature(BlobFeatures::ZRAN));
        header.set_ci_zran(false);

        header.set_separate_blob(true);
        assert!(header.has_feature(BlobFeatures::SEPARATE));
        header.set_separate_blob(false);

        header.set_ci_batch(true);
        assert!(header.has_feature(BlobFeatures::BATCH));
        header.set_ci_batch(false);

        header.set_inlined_chunk_digest(true);
        assert!(header.has_feature(BlobFeatures::INLINED_CHUNK_DIGEST));
        header.set_inlined_chunk_digest(false);

        header.set_has_tar_header(true);
        assert!(header.has_feature(BlobFeatures::HAS_TAR_HEADER));
        header.set_has_tar_header(false);

        header.set_has_toc(true);
        assert!(header.has_feature(BlobFeatures::HAS_TOC));
        header.set_has_toc(false);

        header.set_cap_tar_toc(true);
        assert!(header.has_feature(BlobFeatures::CAP_TAR_TOC));
        header.set_cap_tar_toc(false);

        header.set_tarfs(true);
        assert!(header.has_feature(BlobFeatures::TARFS));
        header.set_tarfs(false);

        header.set_encrypted(true);
        assert!(header.has_feature(BlobFeatures::ENCRYPTED));
        header.set_encrypted(false);

        assert_eq!(header.features(), 0);

        assert_eq!(header.ci_compressor(), compress::Algorithm::Lz4Block);
        header.set_ci_compressor(compress::Algorithm::GZip);
        assert_eq!(header.ci_compressor(), compress::Algorithm::GZip);
        header.set_ci_compressor(compress::Algorithm::Zstd);
        assert_eq!(header.ci_compressor(), compress::Algorithm::Zstd);

        let mut hasher = RafsDigest::hasher(digest::Algorithm::Sha256);
        hasher.digest_update(header.as_bytes());
        let hash: String = hasher.digest_finalize().into();
        assert_eq!(
            hash,
            String::from("f56a1129d3df9fc7d60b26dbf495a60bda3dfc265f4f37854e4a36b826b660fc")
        );

        assert_eq!(header.ci_entries(), 0);
        header.set_ci_entries(1);
        assert_eq!(header.ci_entries(), 1);

        assert_eq!(header.ci_compressed_offset(), 0);
        header.set_ci_compressed_offset(1);
        assert_eq!(header.ci_compressed_offset(), 1);

        assert_eq!(header.ci_compressed_size(), 0);
        header.set_ci_compressed_size(1);
        assert_eq!(header.ci_compressed_size(), 1);

        assert_eq!(header.ci_uncompressed_size(), 0);
        header.set_ci_uncompressed_size(1);
        assert_eq!(header.ci_uncompressed_size(), 1);

        assert_eq!(header.ci_zran_count(), 0);
        header.set_ci_zran_count(1);
        assert_eq!(header.ci_zran_count(), 1);

        assert_eq!(header.ci_zran_offset(), 0);
        header.set_ci_zran_offset(1);
        assert_eq!(header.ci_zran_offset(), 1);

        assert_eq!(header.ci_zran_size(), 0);
        header.set_ci_zran_size(1);
        assert_eq!(header.ci_zran_size(), 1);
    }

    #[test]
    fn test_format_blob_features() {
        let features = !BlobFeatures::default();
        let content = format_blob_features(features);
        assert!(content.contains("aligned"));
        assert!(content.contains("fs-meta"));
    }

    /// Batch chunks: [chunk0, chunk1], chunk2, [chunk3, chunk4]
    fn batch_blob_meta() -> BlobCompressionContextInfo {
        let mut chunk0 = BlobChunkInfoV2Ondisk::default();
        chunk0.set_batch(true);
        chunk0.set_compressed(true);
        chunk0.set_batch_index(0);
        chunk0.set_uncompressed_offset_in_batch_buf(0);
        chunk0.set_uncompressed_offset(0);
        chunk0.set_uncompressed_size(0x2000);
        chunk0.set_compressed_offset(0);

        let mut chunk1 = BlobChunkInfoV2Ondisk::default();
        chunk1.set_batch(true);
        chunk1.set_compressed(true);
        chunk1.set_batch_index(0);
        chunk1.set_uncompressed_offset_in_batch_buf(0x2000);
        chunk1.set_uncompressed_offset(0x2000);
        chunk1.set_uncompressed_size(0x1000);
        chunk1.set_compressed_offset(0);

        let mut batch_ctx0 = BatchInflateContext::default();
        batch_ctx0.set_uncompressed_batch_size(0x3000);
        batch_ctx0.set_compressed_size(0x2000);

        let mut chunk2 = BlobChunkInfoV2Ondisk::default();
        chunk2.set_batch(false);
        chunk2.set_compressed(true);
        chunk2.set_uncompressed_offset(0x3000);
        chunk2.set_compressed_offset(0x2000);
        chunk2.set_uncompressed_size(0x4000);
        chunk2.set_compressed_size(0x3000);

        let mut chunk3 = BlobChunkInfoV2Ondisk::default();
        chunk3.set_batch(true);
        chunk3.set_compressed(true);
        chunk3.set_batch_index(1);
        chunk3.set_uncompressed_offset_in_batch_buf(0);
        chunk3.set_uncompressed_offset(0x7000);
        chunk3.set_uncompressed_size(0x2000);
        chunk3.set_compressed_offset(0x5000);

        let mut chunk4 = BlobChunkInfoV2Ondisk::default();
        chunk4.set_batch(true);
        chunk4.set_compressed(true);
        chunk4.set_batch_index(1);
        chunk4.set_uncompressed_offset_in_batch_buf(0x2000);
        chunk4.set_uncompressed_offset(0x9000);
        chunk4.set_uncompressed_size(0x2000);
        chunk4.set_compressed_offset(0x5000);

        let mut batch_ctx1 = BatchInflateContext::default();
        batch_ctx1.set_compressed_size(0x3000);
        batch_ctx1.set_uncompressed_batch_size(0x4000);

        let chunk_info_array = vec![chunk0, chunk1, chunk2, chunk3, chunk4];
        let chunk_infos = BlobMetaChunkArray::V2(chunk_info_array.into());

        let batch_ctxes = vec![batch_ctx0, batch_ctx1];

        let state = BlobCompressionContext {
            chunk_info_array: chunk_infos,
            batch_info_array: batch_ctxes.into(),
            compressed_size: 0x8000,
            uncompressed_size: 0xB000,
            blob_features: (BlobFeatures::BATCH
                | BlobFeatures::ALIGNED
                | BlobFeatures::INLINED_FS_META
                | BlobFeatures::CHUNK_INFO_V2)
                .bits(),
            ..Default::default()
        };

        BlobCompressionContextInfo {
            state: Arc::new(state),
        }
    }

    /// Every address of a batch is found by its uncompressed offset, and returns the whole
    /// batch, whose chunks can only be decoded together.
    #[test]
    fn get_chunks_uncompressed_returns_whole_batches() {
        let meta = batch_blob_meta();
        for (index, addr) in [0, 0x2000, 0x3000, 0x7000, 0x9000].into_iter().enumerate() {
            assert_eq!(meta.get_chunk_index(addr).unwrap(), index);
            assert_eq!(meta.get_chunk_index(addr + 0xfff).unwrap(), index);
        }
        assert_eq!(chunk_ids(&meta, 0, 1).unwrap(), vec![0, 1]);
        assert_eq!(chunk_ids(&meta, 0x2000, 0x1000).unwrap(), vec![0, 1]);
        assert_eq!(chunk_ids(&meta, 0x3000, 0x4000).unwrap(), vec![2]);
        assert_eq!(
            chunk_ids(&meta, 0x2000, 0x5001).unwrap(),
            vec![0, 1, 2, 3, 4]
        );
        assert_eq!(chunk_ids(&meta, 0xa000, 0x1000).unwrap(), vec![3, 4]);

        // The compressed range of a batch belongs to all of its chunks.
        let ids = |start| -> Vec<u32> {
            let chunks = meta.get_chunks_compressed(start, 1, 0, true).unwrap();
            chunks.iter().map(|c| c.id()).collect()
        };
        assert_eq!(ids(0x1fff)[..2], [0, 1]);
        assert_eq!(ids(0x7fff), vec![3, 4]);
    }

    #[test]
    fn test_add_more_chunks() {
        let meta = batch_blob_meta();

        // test read amplification
        let chunks = vec![BlobMetaChunk::new(0, &meta.state)];
        let chunks = meta
            .add_more_chunks(&chunks, RAFS_DEFAULT_CHUNK_SIZE)
            .unwrap();
        let chunk_ids: Vec<_> = chunks.iter().map(|c| c.id()).collect();
        assert_eq!(chunk_ids, vec![0, 1, 2, 3, 4]);

        // test read the chunk in the middle of the batch chunk
        let chunks = vec![BlobMetaChunk::new(1, &meta.state)];
        let chunks = meta
            .add_more_chunks(&chunks, RAFS_DEFAULT_CHUNK_SIZE)
            .unwrap();
        let chunk_ids: Vec<_> = chunks.iter().map(|c| c.id()).collect();
        assert_eq!(chunk_ids, vec![0, 1, 2, 3, 4]);

        // test no read amplification
        let chunks = vec![BlobMetaChunk::new(1, &meta.state)];
        let chunks = meta.add_more_chunks(&chunks, 0).unwrap();
        let chunk_ids: Vec<_> = chunks.iter().map(|c| c.id()).collect();
        assert_eq!(chunk_ids, vec![0, 1]);

        // test read non-batch chunk
        let chunks = vec![BlobMetaChunk::new(2, &meta.state)];
        let chunks = meta.add_more_chunks(&chunks, 0).unwrap();
        let chunk_ids: Vec<_> = chunks.iter().map(|c| c.id()).collect();
        assert_eq!(chunk_ids, vec![2]);

        // test small read amplification
        let chunks = vec![BlobMetaChunk::new(1, &meta.state)];
        let chunks = meta.add_more_chunks(&chunks, 0x6000).unwrap();
        let chunk_ids: Vec<_> = chunks.iter().map(|c| c.id()).collect();
        assert_eq!(chunk_ids, vec![0, 1, 2]);
    }

    /// Blob meta for an aligned blob of `block_size` with uncompressed `(offset, size)` chunks.
    fn aligned_blob_meta(
        block_size: u64,
        chunks: &[(u64, u32)],
        uncompressed_size: u64,
    ) -> BlobCompressionContextInfo {
        let mut compressed_offset = 0;
        let chunks: Vec<_> = chunks
            .iter()
            .map(|&(offset, size)| {
                let mut chunk = BlobChunkInfoV2Ondisk::default();
                chunk.set_uncompressed_offset(offset);
                chunk.set_uncompressed_size(size);
                chunk.set_compressed_offset(compressed_offset);
                chunk.set_compressed_size(size);
                compressed_offset += size as u64;
                chunk
            })
            .collect();
        let state = BlobCompressionContext {
            chunk_info_array: BlobMetaChunkArray::V2(chunks.into()),
            compressed_size: compressed_offset,
            uncompressed_size,
            blob_features: (BlobFeatures::ALIGNED | BlobFeatures::CHUNK_INFO_V2).bits(),
            block_size,
            ..Default::default()
        };
        BlobCompressionContextInfo {
            state: Arc::new(state),
        }
    }

    fn chunk_ids(meta: &BlobCompressionContextInfo, start: u64, size: u64) -> MetaResult<Vec<u32>> {
        let chunks = meta.get_chunks_uncompressed(start, size, 0)?;
        Ok(chunks.iter().map(|c| c.id()).collect())
    }

    /// With a 16 KiB EROFS block size, chunks start on 16 KiB boundaries, so the padding after a
    /// chunk extends past its 4 KiB-aligned end and the blob ends in a partially filled block.
    #[test]
    fn test_get_chunks_uncompressed_with_block_padding() {
        let meta = aligned_blob_meta(0x4000, &[(0, 5000), (0x4000, 200_000)], 0x38000);
        // A block-sized read of chunk 0 also covers its padding up to chunk 1.
        assert_eq!(chunk_ids(&meta, 0, 0x4000).unwrap(), vec![0]);
        // A read spanning the padding between the chunks.
        assert_eq!(chunk_ids(&meta, 0, 0x8000).unwrap(), vec![0, 1]);
        // The blob's last block ends in padding past chunk 1's 4 KiB-aligned end.
        assert_eq!(chunk_ids(&meta, 0x34000, 0x4000).unwrap(), vec![1]);
    }

    /// A gap the blob's block size does not explain means a chunk entry is missing, and the
    /// range must fail rather than be served from an unfilled hole.
    #[test]
    fn test_get_chunks_uncompressed_rejects_gap_beyond_block_padding() {
        // 4 KiB blob: a 0x1000-byte chunk followed by one at 0x4000.
        let meta = aligned_blob_meta(0x1000, &[(0, 0x1000), (0x4000, 0x1000)], 0x5000);
        assert!(matches!(
            chunk_ids(&meta, 0, 0x5000),
            Err(MetaError::InvalidMetadata(_))
        ));
        // 4 KiB blob: the range runs past the last chunk.
        let meta = aligned_blob_meta(0x1000, &[(0, 0x1000)], 0x5000);
        assert!(matches!(
            chunk_ids(&meta, 0, 0x4000),
            Err(MetaError::InvalidMetadata(_))
        ));

        // 16 KiB blob: the gap after chunk 0 exceeds its block padding.
        let meta = aligned_blob_meta(0x4000, &[(0, 5000), (0x8000, 0x1000)], 0xc000);
        assert!(matches!(
            chunk_ids(&meta, 0, 0xc000),
            Err(MetaError::InvalidMetadata(_))
        ));
        // 16 KiB blob: the range runs a block past the last chunk's padding.
        let meta = aligned_blob_meta(0x4000, &[(0, 5000)], 0x8000);
        assert!(matches!(
            chunk_ids(&meta, 0, 0x8000),
            Err(MetaError::InvalidMetadata(_))
        ));
    }

    /// Blob meta for an aligned ZRan blob of `block_size`: every chunk decompresses from the one
    /// inflate context, as the chunks of a small targz-ref layer do.
    fn aligned_zran_blob_meta(
        block_size: u64,
        chunks: &[(u64, u32)],
        uncompressed_size: u64,
    ) -> BlobCompressionContextInfo {
        let mut zran_offset = 0;
        let chunks: Vec<_> = chunks
            .iter()
            .map(|&(offset, size)| {
                let mut chunk = BlobChunkInfoV2Ondisk::default();
                chunk.set_zran(true);
                chunk.set_zran_index(0);
                chunk.set_zran_offset(zran_offset);
                zran_offset += size;
                chunk.set_compressed(true);
                chunk.set_compressed_offset(0);
                chunk.set_compressed_size(0x100);
                chunk.set_uncompressed_offset(offset);
                chunk.set_uncompressed_size(size);
                chunk
            })
            .collect();
        let state = BlobCompressionContext {
            chunk_info_array: BlobMetaChunkArray::V2(chunks.into()),
            zran_info_array: vec![ZranInflateContext::with_out_len(zran_offset)].into(),
            compressed_size: 0x100,
            uncompressed_size,
            blob_features: (BlobFeatures::ALIGNED
                | BlobFeatures::ZRAN
                | BlobFeatures::CHUNK_INFO_V2)
                .bits(),
            block_size,
            ..Default::default()
        };
        BlobCompressionContextInfo {
            state: Arc::new(state),
        }
    }

    /// A chunkdict-generated blob skips per-entry validation on lookup, so the ZRan index of the
    /// first chunk in a range reaches the context table unchecked.
    #[test]
    fn test_get_chunks_zran_index_out_of_range() {
        let meta = aligned_zran_blob_meta(0x1000, &[(0, 0x1000)], 0x1000);
        let mut state = Arc::try_unwrap(meta.state).ok().unwrap();
        state.blob_features |= BlobFeatures::IS_CHUNKDICT_GENERATED.bits();
        if let BlobMetaChunkArray::V2(chunks) = &mut state.chunk_info_array {
            let mut v = chunks.to_vec();
            v[0].set_zran_index(0xffff);
            *chunks = v.into();
        }
        let meta = BlobCompressionContextInfo {
            state: Arc::new(state),
        };
        assert!(matches!(
            chunk_ids(&meta, 0, 0x1000),
            Err(MetaError::IndexOutOfRange { kind: "ZRan", .. })
        ));
        assert!(matches!(
            meta.get_chunks_compressed(0, 0x100, 0, false),
            Err(MetaError::IndexOutOfRange { kind: "ZRan", .. })
        ));
    }

    /// The ZRan path ends a range at the last chunk's end rounded up to the blob's block size:
    /// the block padding there resolves, anything beyond it is a missing chunk entry.
    #[test]
    fn test_get_chunks_uncompressed_zran_tail_follows_block_size() {
        // 16 KiB blob: chunk 1 ends at 0x34d40, its block padding runs to 0x38000.
        let meta = aligned_zran_blob_meta(0x4000, &[(0, 5000), (0x4000, 200_000)], 0x3c000);
        assert_eq!(chunk_ids(&meta, 0x34000, 0x4000).unwrap(), vec![0, 1]);
        assert!(matches!(
            chunk_ids(&meta, 0x34000, 0x8000),
            Err(MetaError::InvalidMetadata(_))
        ));

        // 4 KiB blob: chunk 1 ends at 0x3000, so nothing past it is padding.
        let meta = aligned_zran_blob_meta(0x1000, &[(0, 0x1000), (0x1000, 0x2000)], 0x5000);
        assert_eq!(chunk_ids(&meta, 0x2000, 0x1000).unwrap(), vec![0, 1]);
        assert!(matches!(
            chunk_ids(&meta, 0x2000, 0x2000),
            Err(MetaError::InvalidMetadata(_))
        ));
    }
}
