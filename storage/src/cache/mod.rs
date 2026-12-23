// Copyright 2020 Ant Group. All rights reserved.
// Copyright (C) 2021 Alibaba Cloud. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

//! A blob cache layer over storage backend to improve performance.
//!
//! One of Rafs filesystem's goal is to support "on demand data loading". On demand loading may
//! help to speed up application/container startup, but it may also cause serious performance
//! penalty if all data chunks are retrieved from remoted backend storage. So cache layer is
//! introduced between Rafs filesystem and backend storage, which caches remote data onto local
//! storage and merge small data request into bigger request to improve network performance.
//!
//! There are several cache drivers implemented:
//! - [DummyCacheMgr](dummycache/struct.DummyCacheMgr.html): a dummy implementation of
//!   `BlobCacheMgr`, simply reporting each chunk as cached or not cached according to
//!   configuration.

use std::cmp;
use std::io::Result;
use std::sync::Arc;
use std::time::Instant;

use fuse_backend_rs::file_buf::FileVolatileSlice;
use nydus_utils::compress;
use nydus_utils::compress::zlib_random::ZranDecoder;
use nydus_utils::compress::zstd_frames::{self, ZstdCursorPool};
use nydus_utils::crypt::{self, Cipher, CipherContext};
use nydus_utils::digest::{self, RafsDigest};

use crate::backend::{BlobBackend, BlobReader, RequestSource};
use crate::cache::state::ChunkMap;
use crate::device::{
    BlobChunkInfo, BlobInfo, BlobIoDesc, BlobIoRange, BlobIoVec, BlobObject, BlobPrefetchRequest,
    ChunkDigestEntry,
};
use crate::meta::BlobCompressionContextInfo;
use crate::utils::{AlignedBuf, alloc_buf, check_crc, check_hash, check_xxh3};
use crate::{RAFS_MAX_CHUNK_SIZE, StorageError, StorageResult};

mod borrow;
mod cachedfile;
#[cfg(feature = "dedup")]
mod dedup;
mod dummycache;
mod filecache;
mod worker;

pub mod state;

pub use borrow::{BORROW_IDENTITY_FILE, BorrowCounters, borrow_counters, release_lenders_under};
pub use dummycache::DummyCacheMgr;
pub use filecache::{BLOB_DATA_FILE_SUFFIX, BLOB_RAW_FILE_SUFFIX, FileCacheMgr};

/// Default longest time in milliseconds a reader waits for another thread's fill of the chunks it
/// needs; `pending_fill_timeout_secs` in the file cache config overrides it.
///
/// Every way a fill ends (data cached, an error, an unwind) clears its pending marks and wakes
/// its waiters at once, so this bounds only a fill stuck in the backend. It stays far above a
/// normal fill, which a slow backend or a large decode can stretch to many seconds, and finite,
/// so a reader on the fanotify path still gets its permission event answered.
pub const SINGLE_INFLIGHT_WAIT_TIMEOUT: u64 = 120_000;

struct BlobIoMergeState<'a, F: FnMut(BlobIoRange)> {
    cb: F,
    // size of compressed data
    size: u32,
    bios: Vec<&'a BlobIoDesc>,
}

impl<'a, F: FnMut(BlobIoRange)> BlobIoMergeState<'a, F> {
    /// Create a new instance of 'IoMergeState`.
    pub fn new(bio: &'a BlobIoDesc, cb: F) -> Self {
        let size = bio.chunkinfo.compressed_size();

        BlobIoMergeState {
            cb,
            size,
            bios: vec![bio],
        }
    }

    /// Get size of pending compressed data.
    #[inline]
    fn size(&self) -> usize {
        self.size as usize
    }

    /// Push a new io descriptor into the pending list.
    #[inline]
    fn push(&mut self, bio: &'a BlobIoDesc) {
        let start = bio.chunkinfo.compressed_offset();
        let size = if !self.bios.is_empty() {
            let last = &self.bios[self.bios.len() - 1].chunkinfo;
            let prev = last.compressed_offset() + last.compressed_size() as u64;
            assert!(prev <= start);
            assert!(start - prev < u32::MAX as u64);
            (start - prev) as u32 + bio.chunkinfo.compressed_size()
        } else {
            bio.chunkinfo.compressed_size()
        };
        assert!(self.size.checked_add(size).is_some());
        self.size += size;
        self.bios.push(bio);
    }

    /// Issue all pending io descriptors.
    #[inline]
    pub fn issue(&mut self, max_gap: u64) {
        if !self.bios.is_empty() {
            let mut mr = BlobIoRange::new(self.bios[0], self.bios.len());
            for bio in self.bios[1..].iter() {
                mr.merge(bio, max_gap);
            }
            (self.cb)(mr);

            self.bios.truncate(0);
            self.size = 0;
        }
    }

    /// Merge adjacent chunks into bigger request with compressed size no bigger than `max_size`
    /// and issue all blob IO descriptors.
    pub fn merge_and_issue(bios: &[BlobIoDesc], max_comp_size: u64, max_gap: u64, op: F) {
        if !bios.is_empty() {
            let mut state = BlobIoMergeState::new(&bios[0], op);

            // `index` enumerates `bios[1..]`, so `bios[index]` is the chunk just
            // before `cur_bio` (the previous element in the full slice).
            for (index, cur_bio) in bios[1..].iter().enumerate() {
                // Issue pending descriptors when next chunk is not continuous with current chunk
                // or the accumulated compressed data size is big enough.
                if !bios[index].is_continuous(cur_bio, max_gap)
                    || state.size() as u64 >= max_comp_size
                {
                    state.issue(max_gap);
                }
                state.push(cur_bio);
            }
            state.issue(max_gap);
        }
    }
}

/// Trait representing a cache object for a blob on backend storage.
///
/// The caller may use the `BlobCache` trait to access blob data on backend storage, with an
/// optional intermediate cache layer to improve performance.
pub trait BlobCache: Send + Sync {
    /// Get id of the blob object.
    fn blob_id(&self) -> &str;

    /// Get size of the decompressed blob object.
    fn blob_uncompressed_size(&self) -> StorageResult<u64>;

    /// Get size of the compressed blob object.
    fn blob_compressed_size(&self) -> StorageResult<u64>;

    /// Get data compression algorithm to handle chunks in the blob.
    fn blob_compressor(&self) -> compress::Algorithm;

    /// Get data encryption algorithm to handle chunks in the blob.
    fn blob_cipher(&self) -> crypt::Algorithm;

    /// Cipher object to encrypt/decrypt chunk data.
    fn blob_cipher_object(&self) -> Arc<Cipher>;

    /// Cipher context to encrypt/decrypt chunk data.
    fn blob_cipher_context(&self) -> Option<CipherContext>;

    /// Get message digest algorithm to handle chunks in the blob.
    fn blob_digester(&self) -> digest::Algorithm;

    /// Check whether the cache object is for an stargz image with legacy chunk format.
    fn is_legacy_stargz(&self) -> bool;

    /// Get maximum size of gzip compressed data.
    fn get_legacy_stargz_size(&self, offset: u64, uncomp_size: usize) -> StorageResult<usize> {
        let blob_size = self.blob_compressed_size()?;
        let max_size = blob_size.checked_sub(offset).ok_or_else(|| {
            StorageError::InvalidArgument(format!(
                "chunk compressed offset {:x} is bigger than blob file size {:x}",
                offset, blob_size
            ))
        })?;
        let max_size = cmp::min(max_size, usize::MAX as u64) as usize;
        Ok(compress::compute_compressed_gzip_size(
            uncomp_size,
            max_size,
        ))
    }

    /// Check whether the blob is ZRan based.
    fn is_zran(&self) -> bool {
        false
    }

    /// Check whether the blob is Batch based.
    fn is_batch(&self) -> bool {
        false
    }

    /// The forward decoding cursors for zstd contexts too large to decode in memory, for caches
    /// that serve them.
    fn zstd_cursors(&self) -> Option<&ZstdCursorPool> {
        None
    }

    /// Check whether need to validate the data chunk by digest value.
    fn need_validation(&self) -> bool;

    /// The digest chunk data is validated against, or `None` when the cache has none for it.
    fn expected_chunk_digest(&self, chunk: &dyn BlobChunkInfo) -> Option<RafsDigest> {
        Some(*chunk.chunk_id())
    }

    /// Account for `chunk` failing validation against its digest.
    fn report_digest_mismatch(&self, _chunk: &dyn BlobChunkInfo) {}

    /// Supply the digest and extent of chunks by chunk index, from a bootstrap's chunk table, so
    /// the cache validates their data against the bootstrap rather than against digests in the
    /// blob meta. `None` marks a chunk the bootstrap does not reference. Fails when an extent
    /// disagrees with the blob meta or a digest disagrees with one supplied before.
    fn add_chunk_digests(&self, _digests: &[Option<ChunkDigestEntry>]) -> StorageResult<()> {
        Err(StorageError::Unsupported)
    }

    /// Get the [BlobReader](../backend/trait.BlobReader.html) to read data from storage backend.
    fn reader(&self) -> &dyn BlobReader;

    /// Get the underlying `ChunkMap` object.
    fn get_chunk_map(&self) -> &Arc<dyn ChunkMap>;

    /// Get the `BlobChunkInfo` object corresponding to `chunk_index`.
    fn get_chunk_info(&self, chunk_index: u32) -> Option<Arc<dyn BlobChunkInfo>>;

    /// Get a `BlobObject` instance to directly access uncompressed blob file.
    fn get_blob_object(&self) -> Option<&dyn BlobObject> {
        None
    }

    /// Enable prefetching blob data in background.
    ///
    /// It should be paired with stop_prefetch().
    fn start_prefetch(&self) -> StorageResult<()>;

    /// Stop prefetching blob data in background.
    ///
    /// It should be paired with start_prefetch().
    fn stop_prefetch(&self) -> StorageResult<()>;

    // Check whether data prefetch is still active.
    fn is_prefetch_active(&self) -> bool;

    /// Start to prefetch requested data in background.
    fn prefetch(
        &self,
        cache: Arc<dyn BlobCache>,
        prefetches: &[BlobPrefetchRequest],
        bios: &[BlobIoDesc],
    ) -> StorageResult<usize>;

    /// Execute filesystem data prefetch.
    fn prefetch_range(&self, _range: &BlobIoRange) -> StorageResult<usize> {
        Err(StorageError::Unsupported)
    }

    /// Read chunk data described by the blob Io descriptors from the blob cache into the buffer.
    fn read(&self, iovec: &mut BlobIoVec, buffers: &[FileVolatileSlice]) -> StorageResult<usize>;

    /// Read multiple chunks from the blob cache in batch mode.
    ///
    /// This is an interface to optimize chunk data fetch performance by merging multiple continuous
    /// chunks into one backend request. Callers must ensure that chunks in `chunks` covers a
    /// continuous range, and the range exactly matches [`blob_offset`..`blob_offset` + `blob_size`].
    /// Function `read_chunks_from_backend()` returns one buffer containing decompressed chunk data
    /// for each entry in the `chunks` array in corresponding order.
    ///
    /// This method returns success only if all requested data are successfully fetched.
    fn read_chunks_from_backend<'a, 'b>(
        &'a self,
        blob_offset: u64,
        blob_size: usize,
        chunks: &'b [Arc<dyn BlobChunkInfo>],
        prefetch: bool,
    ) -> StorageResult<ChunkDecompressState<'a, 'b>>
    where
        Self: Sized,
    {
        let chunk_refs: Vec<&dyn BlobChunkInfo> = chunks.iter().map(|v| v.as_ref()).collect();
        if zstd_streamed(self, &chunk_refs)? {
            return Ok(ChunkDecompressState::new_zstd_stream(
                blob_offset,
                self,
                chunk_refs,
            ));
        }

        // Read requested data from the backend by altogether.
        let mut c_buf = alloc_buf(blob_size);
        let start = Instant::now();
        let source = if prefetch {
            RequestSource::Prefetch
        } else {
            RequestSource::OnDemand
        };
        let nr_read = self
            .reader()
            .read_with_source(c_buf.as_mut_slice(), blob_offset, source)
            .map_err(StorageError::backend)?;
        if nr_read != blob_size {
            return Err(StorageError::InvalidData(format!(
                "request for {} bytes but got {} bytes",
                blob_size, nr_read
            )));
        }
        let duration = Instant::now().duration_since(start).as_millis();
        debug!(
            "read_chunks_from_backend: {} {} {} bytes at {}, duration {}ms",
            std::thread::current().name().unwrap_or_default(),
            if prefetch { "prefetch" } else { "fetch" },
            blob_size,
            blob_offset,
            duration
        );

        let chunks = chunks.iter().map(|v| v.as_ref()).collect();
        Ok(ChunkDecompressState::new(blob_offset, self, chunks, c_buf))
    }

    /// Async version of `read_chunks_from_backend` for the P5 storage I/O
    /// migration. Remote backends can override `BlobReader::read_with_source_async`
    /// to avoid blocking storage worker threads on network I/O.
    ///
    // The returned future is intentionally `!Send`: this path runs on the
    // `current_thread` tokio-uring runtime (`BlockDevice` is `!Send`), so the
    // compiler's suggested `-> impl Future + Send` desugar does not apply. The
    // trait is internal to nydus, so suppressing the auto-trait lint is correct.
    #[allow(async_fn_in_trait)]
    async fn read_chunks_from_backend_async<'a, 'b>(
        &'a self,
        blob_offset: u64,
        blob_size: usize,
        chunks: &'b [Arc<dyn BlobChunkInfo>],
        prefetch: bool,
    ) -> StorageResult<ChunkDecompressState<'a, 'b>>
    where
        Self: Sized,
    {
        let chunk_refs: Vec<&dyn BlobChunkInfo> = chunks.iter().map(|v| v.as_ref()).collect();
        if zstd_streamed(self, &chunk_refs)? {
            return Ok(ChunkDecompressState::new_zstd_stream(
                blob_offset,
                self,
                chunk_refs,
            ));
        }

        let mut c_buf = alloc_buf(blob_size);
        let start = Instant::now();
        let source = if prefetch {
            RequestSource::Prefetch
        } else {
            RequestSource::OnDemand
        };
        let nr_read = self
            .reader()
            .read_with_source_async(c_buf.as_mut_slice(), blob_offset, source)
            .await
            .map_err(StorageError::backend)?;
        if nr_read != blob_size {
            return Err(StorageError::InvalidData(format!(
                "request for {} bytes but got {} bytes",
                blob_size, nr_read
            )));
        }
        let duration = Instant::now().duration_since(start).as_millis();
        debug!(
            "read_chunks_from_backend_async: {} {} {} bytes at {}, duration {}ms",
            std::thread::current().name().unwrap_or_default(),
            if prefetch { "prefetch" } else { "fetch" },
            blob_size,
            blob_offset,
            duration
        );

        let chunks = chunks.iter().map(|v| v.as_ref()).collect();
        Ok(ChunkDecompressState::new(blob_offset, self, chunks, c_buf))
    }

    /// Read a whole chunk directly from the storage backend.
    ///
    /// The fetched chunk data may be compressed or encrypted or not, which depends on chunk information
    /// from `chunk`. Moreover, chunk data from backend storage may be validated per user's configuration.
    fn read_chunk_from_backend(
        &self,
        chunk: &dyn BlobChunkInfo,
        buffer: &mut [u8],
    ) -> StorageResult<Option<AlignedBuf>> {
        let start = Instant::now();
        let offset = chunk.compressed_offset();
        let mut c_buf = None;

        if self.is_zran() || self.is_batch() {
            return Err(StorageError::Unsupported);
        } else if !chunk.is_compressed() && !chunk.is_encrypted() {
            let size = self
                .reader()
                .read(buffer, offset)
                .map_err(StorageError::backend)?;
            if size != buffer.len() {
                return Err(StorageError::InvalidData(
                    "storage backend returns less data than requested".to_string(),
                ));
            }
        } else {
            let c_size = if self.is_legacy_stargz() {
                self.get_legacy_stargz_size(offset, buffer.len())?
            } else {
                chunk.compressed_size() as usize
            };
            let mut raw_buffer = alloc_buf(c_size);
            let size = self
                .reader()
                .read(raw_buffer.as_mut_slice(), offset)
                .map_err(StorageError::backend)?;
            if size != raw_buffer.len() {
                return Err(StorageError::InvalidData(
                    "storage backend returns less data than requested".to_string(),
                ));
            }
            let decrypted_buffer = crypt::decrypt_with_context(
                &raw_buffer,
                &self.blob_cipher_object(),
                &self.blob_cipher_context(),
                chunk.is_encrypted(),
            )
            .map_err(|e| StorageError::InvalidData(format!("failed to decrypt chunk, {}", e)))?;
            self.decompress_chunk_data(&decrypted_buffer, buffer, chunk.is_compressed())?;
            c_buf = Some(raw_buffer);
        }

        let duration = Instant::now().duration_since(start).as_millis();
        debug!(
            "read_chunk_from_backend: {} {} bytes at {}, duration {}ms",
            std::thread::current().name().unwrap_or_default(),
            chunk.compressed_size(),
            chunk.compressed_offset(),
            duration
        );
        self.validate_chunk_data(chunk, buffer).map_err(|e| {
            warn!("failed to read data from backend, {}", e);
            e
        })?;

        Ok(c_buf)
    }

    /// Decompress chunk data.
    fn decompress_chunk_data(
        &self,
        raw_buffer: &[u8],
        buffer: &mut [u8],
        is_compressed: bool,
    ) -> StorageResult<()> {
        if is_compressed {
            let compressor = self.blob_compressor();
            let ret = compress::decompress(raw_buffer, buffer, compressor).map_err(|e| {
                error!("failed to decompress chunk: {}", e);
                StorageError::InvalidData(format!("failed to decompress chunk, {}", e))
            })?;
            if ret != buffer.len() {
                return Err(StorageError::InvalidArgument(format!(
                    "size of decompressed data doesn't match expected, {} vs {}, raw_buffer: {}",
                    ret,
                    buffer.len(),
                    raw_buffer.len()
                )));
            }
        } else if raw_buffer.as_ptr() != buffer.as_ptr() {
            // raw_chunk and chunk may point to the same buffer, so only copy data when needed.
            buffer.copy_from_slice(raw_buffer);
        }
        Ok(())
    }

    /// Validate chunk data.
    ///
    /// When digest validation is enabled, the chunk data is always verified against its
    /// cryptographic digest. Chunk digests inlined in the blob meta are only trustworthy when
    /// the bootstrap carries `blob_toc_digest`, which anchors that meta. The xxh3/CRC32
    /// checksums are only a lightweight transport check when digest validation is disabled:
    /// their flags and values come from the blob meta, which is fetched from the backend
    /// and not authenticated, so they must never decide whether the digest gets checked.
    fn validate_chunk_data(
        &self,
        chunk: &dyn BlobChunkInfo,
        buffer: &[u8],
    ) -> StorageResult<usize> {
        let d_size = chunk.uncompressed_size() as usize;
        if buffer.len() != d_size {
            return Err(StorageError::InvalidData(
                "uncompressed size and buffer size doesn't match".to_string(),
            ));
        }
        if self.is_legacy_stargz() {
            return Ok(d_size);
        }

        if self.need_validation() {
            match self.expected_chunk_digest(chunk) {
                Some(digest) if check_hash(buffer, &digest, self.blob_digester()) => {}
                Some(_) => {
                    self.report_digest_mismatch(chunk);
                    return Err(StorageError::InvalidData(format!(
                        "blob {}: data digest value of chunk {} doesn't match",
                        self.blob_id(),
                        chunk.id()
                    )));
                }
                None => {
                    return Err(StorageError::InvalidData(format!(
                        "blob {}: no digest to validate chunk {} against",
                        self.blob_id(),
                        chunk.id()
                    )));
                }
            }
        } else if chunk.has_xxh3() {
            if !check_xxh3(buffer, chunk.xxh3()) {
                return Err(StorageError::InvalidData(
                    "chunk xxh3 value doesn't match".to_string(),
                ));
            }
        } else if chunk.has_crc32() && !check_crc(buffer, chunk.crc32()) {
            return Err(StorageError::InvalidData(
                "chunk crc32 value doesn't match".to_string(),
            ));
        }

        Ok(d_size)
    }

    /// Cache pre-read compressed chunk data from a streaming source.
    ///
    /// Used by the streaming blob prefetcher which reads data via `stream_read()`
    /// and needs to persist matched chunks. The data is compressed blob data that
    /// gets decompressed before caching (when the cache stores uncompressed data).
    ///
    /// Returns `Ok(true)` if the chunk was newly cached, `Ok(false)` if already
    /// cached, or `Err` on failure.
    fn cache_chunk_data(
        &self,
        _chunk: &dyn BlobChunkInfo,
        _compressed_data: &[u8],
    ) -> StorageResult<bool> {
        Err(StorageError::Unsupported)
    }

    fn get_blob_meta_info(&self) -> StorageResult<Option<Arc<BlobCompressionContextInfo>>> {
        Ok(None)
    }
}

/// Whether `chunks` include one in a zstd context too large to decode in memory. Such requests
/// are decoded chunk by chunk through the cache's [ZstdCursorPool] instead of reading the
/// whole compressed range up front.
fn zstd_streamed(cache: &dyn BlobCache, chunks: &[&dyn BlobChunkInfo]) -> StorageResult<bool> {
    if !cache.is_zran() || cache.blob_compressor() != compress::Algorithm::Zstd {
        return Ok(false);
    }
    let meta = cache.get_blob_meta_info()?.ok_or_else(|| {
        StorageError::InvalidState("failed to get blob meta object for zstd".to_string())
    })?;
    for chunk in chunks {
        let (ctx, _) = meta.get_zran_context(meta.get_zran_index(chunk.id())?)?;
        if ctx.out_len as u64 > RAFS_MAX_CHUNK_SIZE {
            return Ok(true);
        }
    }
    Ok(false)
}

/// An iterator to enumerate decompressed data for chunks.
pub struct ChunkDecompressState<'a, 'b> {
    blob_offset: u64,
    chunk_idx: usize,
    batch_idx: u32,
    zran_idx: u32,
    zstd_stream: bool,
    cache: &'a dyn BlobCache,
    chunks: Vec<&'b dyn BlobChunkInfo>,
    c_buf: AlignedBuf,
    d_buf: AlignedBuf,
}

impl<'a, 'b> ChunkDecompressState<'a, 'b> {
    fn new(
        blob_offset: u64,
        cache: &'a dyn BlobCache,
        chunks: Vec<&'b dyn BlobChunkInfo>,
        c_buf: AlignedBuf,
    ) -> Self {
        ChunkDecompressState {
            blob_offset,
            chunk_idx: 0,
            batch_idx: u32::MAX,
            zran_idx: u32::MAX,
            zstd_stream: false,
            cache,
            chunks,
            c_buf,
            d_buf: AlignedBuf::default(),
        }
    }

    fn new_zstd_stream(
        blob_offset: u64,
        cache: &'a dyn BlobCache,
        chunks: Vec<&'b dyn BlobChunkInfo>,
    ) -> Self {
        ChunkDecompressState {
            zstd_stream: true,
            ..Self::new(blob_offset, cache, chunks, AlignedBuf::default())
        }
    }

    fn decompress_batch(
        &mut self,
        meta: &Arc<BlobCompressionContextInfo>,
        c_offset: u64,
    ) -> StorageResult<()> {
        let ctx = meta.get_batch_context(self.batch_idx)?;
        let c_size = ctx.compressed_size() as u64;
        let d_size = ctx.uncompressed_batch_size() as u64;
        if c_offset < self.blob_offset
            || c_offset.checked_add(c_size).is_none()
            || c_offset + c_size > self.blob_offset + self.c_buf.len() as u64
            || d_size > RAFS_MAX_CHUNK_SIZE
        {
            let msg = format!(
                "invalid chunk: z_offset 0x{:x}, z_size 0x{:x}, c_offset 0x{:x}, c_size 0x{:x}, d_size 0x{:x}",
                self.blob_offset,
                self.c_buf.len(),
                c_offset,
                c_size,
                d_size
            );
            return Err(StorageError::InvalidData(msg));
        }

        let c_offset = (c_offset - self.blob_offset) as usize;
        let input = &self.c_buf[c_offset..c_offset + c_size as usize];
        let decrypted_buffer = crypt::decrypt_with_context(
            input,
            &self.cache.blob_cipher_object(),
            &self.cache.blob_cipher_context(),
            meta.state.is_encrypted(),
        )
        .map_err(|e| StorageError::InvalidData(format!("failed to decrypt chunk, {}", e)))?;
        let mut output = alloc_buf(d_size as usize);

        self.cache
            .decompress_chunk_data(&decrypted_buffer, &mut output, c_size != d_size)?;

        if output.len() != d_size as usize {
            return Err(StorageError::InvalidArgument(format!(
                "decompressed data size doesn't match: {} vs {}",
                output.len(),
                d_size
            )));
        }

        self.d_buf = output;

        Ok(())
    }

    fn decompress_zran(&mut self, meta: &Arc<BlobCompressionContextInfo>) -> StorageResult<()> {
        let (ctx, dict) = meta.get_zran_context(self.zran_idx)?;
        let c_offset = ctx.in_offset;
        let c_size = ctx.in_len as u64;
        if c_offset < self.blob_offset
            || c_offset.checked_add(c_size).is_none()
            || c_offset + c_size > self.blob_offset + self.c_buf.len() as u64
            || ctx.out_len as u64 > RAFS_MAX_CHUNK_SIZE
        {
            let msg = format!(
                "invalid chunk: z_offset 0x{:x}, z_size 0x{:x}, c_offset 0x{:x}, c_size 0x{:x}, d_size 0x{:x}",
                self.blob_offset,
                self.c_buf.len(),
                c_offset,
                c_size,
                ctx.out_len
            );
            return Err(StorageError::InvalidData(msg));
        }

        let c_offset = (c_offset - self.blob_offset) as usize;
        let input = &self.c_buf[c_offset..c_offset + c_size as usize];
        let mut output = alloc_buf(ctx.out_len as usize);
        if self.cache.blob_compressor() == compress::Algorithm::Zstd {
            zstd_frames::decompress_context(input, &mut output).map_err(|e| {
                StorageError::InvalidData(format!("failed to zstd-decompress, {}", e))
            })?;
        } else {
            let mut decoder = ZranDecoder::new().map_err(|e| {
                StorageError::InvalidData(format!("failed to build zran decoder, {}", e))
            })?;
            decoder
                .uncompress(&ctx, Some(dict), input, &mut output)
                .map_err(|e| {
                    StorageError::InvalidData(format!("failed to zran-decompress, {}", e))
                })?;
        }
        self.d_buf = output;

        Ok(())
    }

    fn next_batch(&mut self, chunk: &dyn BlobChunkInfo) -> StorageResult<AlignedBuf> {
        // If the chunk is not a batch chunk, decompress it as normal.
        if !chunk.is_batch() {
            return self.next_buf(chunk);
        }

        let meta = self.cache.get_blob_meta_info()?.ok_or_else(|| {
            StorageError::InvalidState("failed to get blob meta object for Batch".to_string())
        })?;

        let batch_idx = meta.get_batch_index(chunk.id())?;
        if batch_idx != self.batch_idx {
            self.batch_idx = batch_idx;
            self.decompress_batch(&meta, chunk.compressed_offset())?;
        }
        let offset = meta.get_uncompressed_offset_in_batch_buf(chunk.id())? as usize;
        let end = offset + chunk.uncompressed_size() as usize;
        if end > self.d_buf.len() {
            return Err(StorageError::InvalidArgument(format!(
                "invalid Batch decompression status, end: {}, len: {}",
                end,
                self.d_buf.len()
            )));
        }

        // Use alloc_buf here to ensure 4k alignment for later use
        // in adjust_buffer_for_dio.
        let mut buffer = alloc_buf(chunk.uncompressed_size() as usize);
        buffer.copy_from_slice(&self.d_buf[offset..end]);
        Ok(buffer)
    }

    fn next_zran(&mut self, chunk: &dyn BlobChunkInfo) -> StorageResult<AlignedBuf> {
        let meta = self.cache.get_blob_meta_info()?.ok_or_else(|| {
            StorageError::InvalidState("failed to get blob meta object for ZRan".to_string())
        })?;
        let zran_idx = meta.get_zran_index(chunk.id())?;
        if zran_idx != self.zran_idx {
            self.zran_idx = zran_idx;
            self.decompress_zran(&meta)?;
        }
        let offset = meta.get_zran_offset(chunk.id())? as usize;
        let end = offset + chunk.uncompressed_size() as usize;
        if end > self.d_buf.len() {
            return Err(StorageError::InvalidState(
                "invalid ZRan decompression status".to_string(),
            ));
        }
        // Use alloc_buf here to ensure 4k alignment for later use
        // in adjust_buffer_for_dio.
        let mut buffer = alloc_buf(chunk.uncompressed_size() as usize);
        buffer.copy_from_slice(&self.d_buf[offset..end]);
        Ok(buffer)
    }

    fn next_zstd_stream(&mut self, chunk: &dyn BlobChunkInfo) -> StorageResult<AlignedBuf> {
        let meta = self.cache.get_blob_meta_info()?.ok_or_else(|| {
            StorageError::InvalidState("failed to get blob meta object for zstd".to_string())
        })?;
        let (ctx, _) = meta.get_zran_context(meta.get_zran_index(chunk.id())?)?;
        let offset = meta.get_zran_offset(chunk.id())? as u64;
        let cursors = self.cache.zstd_cursors().ok_or(StorageError::Unsupported)?;
        let reader = self.cache.reader();
        // Use alloc_buf here to ensure 4k alignment for later use
        // in adjust_buffer_for_dio.
        let mut buffer = alloc_buf(chunk.uncompressed_size() as usize);
        cursors
            .read(&ctx, offset, &mut buffer, |buf, off| {
                reader.read(buf, off).map_err(std::io::Error::other)
            })
            .map_err(StorageError::Decompress)?;
        Ok(buffer)
    }

    fn next_buf(&mut self, chunk: &dyn BlobChunkInfo) -> StorageResult<AlignedBuf> {
        let c_offset = chunk.compressed_offset();
        let c_size = chunk.compressed_size();
        let d_size = chunk.uncompressed_size() as usize;
        if c_offset < self.blob_offset
            || c_offset - self.blob_offset > usize::MAX as u64
            || c_offset.checked_add(c_size as u64).is_none()
            || c_offset + c_size as u64 > self.blob_offset + self.c_buf.len() as u64
            || d_size as u64 > RAFS_MAX_CHUNK_SIZE
        {
            let msg = format!(
                "invalid chunk info: c_offset 0x{:x}, c_size 0x{:x}, d_size 0x{:x}, blob_offset 0x{:x}",
                c_offset, c_size, d_size, self.blob_offset
            );
            return Err(StorageError::InvalidData(msg));
        }

        let offset_merged = (c_offset - self.blob_offset) as usize;
        let end_merged = offset_merged + c_size as usize;
        let decrypted_buffer = crypt::decrypt_with_context(
            &self.c_buf[offset_merged..end_merged],
            &self.cache.blob_cipher_object(),
            &self.cache.blob_cipher_context(),
            chunk.is_encrypted(),
        )
        .map_err(|e| StorageError::InvalidData(format!("failed to decrypt chunk, {}", e)))?;
        let mut buffer = alloc_buf(d_size);
        self.cache
            .decompress_chunk_data(&decrypted_buffer, &mut buffer, chunk.is_compressed())?;
        Ok(buffer)
    }

    /// Get an immutable reference to the compressed data buffer.
    pub fn compressed_buf(&self) -> &[u8] {
        &self.c_buf
    }
}

impl Iterator for ChunkDecompressState<'_, '_> {
    type Item = Result<AlignedBuf>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.chunk_idx >= self.chunks.len() {
            return None;
        }

        let cache = self.cache;
        let chunk = self.chunks[self.chunk_idx];
        self.chunk_idx += 1;
        let res = if self.zstd_stream {
            self.next_zstd_stream(chunk)
        } else if cache.is_batch() {
            self.next_batch(chunk)
        } else if cache.is_zran() {
            self.next_zran(chunk)
        } else {
            self.next_buf(chunk)
        };
        let res = res.and_then(|buffer| {
            cache.validate_chunk_data(chunk, &buffer).map_err(|e| {
                warn!("failed to read data from backend, {}", e);
                e
            })?;
            Ok(buffer)
        });
        Some(res.map_err(std::io::Error::from))
    }
}

/// Trait representing blob manager to manage a group of [BlobCache](trait.BlobCache.html) objects.
///
/// The main responsibility of the blob cache manager is to create blob cache objects for blobs,
/// all IO requests should be issued to the blob cache object directly.
pub(crate) trait BlobCacheMgr: Send + Sync {
    /// Initialize the blob cache manager.
    fn init(&self) -> StorageResult<()>;

    /// Tear down the blob cache manager.
    fn destroy(&self);

    /// Garbage-collect unused resources.
    ///
    /// Return true if the blob cache manager itself should be garbage-collected.
    ///
    /// **This return value is the only thing keeping a manager alive.** When it is true,
    /// [`BlobFactory::gc`] removes the manager from its map, which drops the last `Arc` to it
    /// and runs `Drop` -> [`BlobCacheMgr::destroy`] -> `backend().shutdown()`. Blob caches
    /// handed out earlier are *not* counted anywhere: `BlobFactory`'s `active_users` only pins
    /// the entry for the duration of a `new_blob_cache` call, not for the lifetime of what
    /// that call returned. So an implementation that answers true while any of its blob caches
    /// is still live tears the backend out from under a running filesystem.
    ///
    /// Both implementations are conservative today -- `FileCacheMgr` reports whether its blob
    /// map is empty, and only removes entries whose `Arc::strong_count` is 1, so a live cache
    /// keeps it non-empty; `DummyCacheMgr` never asks to be collected at all. A new
    /// implementation has to be equally careful.
    ///
    /// [`BlobFactory::gc`]: crate::factory::BlobFactory::gc
    fn gc(&self, _id: Option<&str>) -> bool;

    /// Get the underlying `BlobBackend` object of the blob cache object.
    fn backend(&self) -> &dyn BlobBackend;

    /// Get the blob cache to provide access to the `blob` object.
    fn get_blob_cache(&self, blob_info: &Arc<BlobInfo>) -> StorageResult<Arc<dyn BlobCache>>;

    /// Check the blob cache data status, if data all ready stop prefetch workers.
    fn check_stat(&self);
}

#[cfg(feature = "dedup")]
pub use dedup::CasMgr;

#[cfg(not(feature = "dedup"))]
pub struct CasMgr {}

#[cfg(test)]
mod tests {
    use crate::device::{BlobChunkFlags, BlobFeatures};
    use crate::test::MockChunkInfo;

    use super::*;

    mod zran {
        use nydus_utils::digest::RafsDigest;
        use nydus_utils::metrics::BackendMetrics;

        use super::*;
        use crate::backend::{BackendError, BackendResult};
        use crate::cache::state::NoopChunkMap;
        use crate::device::BlobPrefetchRequest;
        use crate::meta::{
            BlobChunkInfoV2Ondisk, BlobCompressionContext, BlobMetaChunkArray, ZranInflateContext,
        };

        /// Serves `data`, or fails every read with `errno`.
        struct MemReader {
            data: Vec<u8>,
            errno: Option<i32>,
            metrics: Arc<BackendMetrics>,
            reads: std::sync::atomic::AtomicUsize,
        }

        impl BlobReader for MemReader {
            fn blob_size(&self) -> BackendResult<u64> {
                Ok(self.data.len() as u64)
            }

            fn try_read(&self, buf: &mut [u8], offset: u64) -> BackendResult<usize> {
                if let Some(errno) = self.errno {
                    let e = std::io::Error::from_raw_os_error(errno);
                    return Err(BackendError::CopyData(StorageError::cache_io("pread", e)));
                }
                self.reads
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let data = &self.data[offset as usize..];
                let n = buf.len().min(data.len());
                buf[..n].copy_from_slice(&data[..n]);
                Ok(n)
            }

            fn metrics(&self) -> &BackendMetrics {
                &self.metrics
            }
        }

        /// A zstd zran blob with one context holding one zstd frame, cut into 0x1000-byte chunks.
        struct ZstdBlob {
            meta: Arc<BlobCompressionContextInfo>,
            reader: MemReader,
            chunk_map: Arc<dyn ChunkMap>,
            cursors: ZstdCursorPool,
        }

        impl ZstdBlob {
            /// `ctx_len` decoded bytes of `byte`; a context over `RAFS_MAX_CHUNK_SIZE` is streamed.
            fn new(byte: u8, ctx_len: usize, errno: Option<i32>) -> Self {
                let data = vec![byte; ctx_len];
                let (frame, compressed) =
                    compress::compress(&data, compress::Algorithm::Zstd).unwrap();
                assert!(compressed);
                let chunks: Vec<_> = (0..ctx_len / 0x1000)
                    .map(|i| {
                        let mut chunk = BlobChunkInfoV2Ondisk::default();
                        chunk.set_zran(true);
                        chunk.set_zran_index(0);
                        chunk.set_zran_offset(i as u32 * 0x1000);
                        chunk
                    })
                    .collect();
                let state = BlobCompressionContext {
                    chunk_info_array: BlobMetaChunkArray::V2(chunks.into()),
                    zran_info_array: vec![
                        ZranInflateContext::with_out_len(ctx_len as u32)
                            .with_in_len(frame.len() as u32),
                    ]
                    .into(),
                    ..Default::default()
                };
                ZstdBlob {
                    meta: Arc::new(BlobCompressionContextInfo {
                        state: Arc::new(state),
                    }),
                    reader: MemReader {
                        data: frame.into_owned(),
                        errno,
                        metrics: BackendMetrics::new("zstd-zran-test", "mock"),
                        reads: Default::default(),
                    },
                    chunk_map: Arc::new(NoopChunkMap::new(false)),
                    cursors: Default::default(),
                }
            }

            /// Decode the first chunk, whose digest says it holds 0x1000 bytes of `b'a'`.
            fn read_chunk(&self) -> StorageResult<std::io::Result<AlignedBuf>> {
                self.read_chunk_at(0)
            }

            /// Decode chunk `index`, whose digest says it holds 0x1000 bytes of `b'a'`.
            fn read_chunk_at(&self, index: u32) -> StorageResult<std::io::Result<AlignedBuf>> {
                let chunk: Arc<dyn BlobChunkInfo> = Arc::new(MockChunkInfo {
                    block_id: RafsDigest::from_buf(&[b'a'; 0x1000], digest::Algorithm::Sha256),
                    uncompress_size: 0x1000,
                    index,
                    ..Default::default()
                });
                let chunks = [chunk];
                let mut bufs =
                    self.read_chunks_from_backend(0, self.reader.data.len(), &chunks, false)?;
                Ok(bufs.next().unwrap())
            }
        }

        impl BlobCache for ZstdBlob {
            fn blob_id(&self) -> &str {
                "zstd-zran-test"
            }
            fn blob_uncompressed_size(&self) -> StorageResult<u64> {
                Ok(0)
            }
            fn blob_compressed_size(&self) -> StorageResult<u64> {
                Ok(self.reader.data.len() as u64)
            }
            fn blob_compressor(&self) -> compress::Algorithm {
                compress::Algorithm::Zstd
            }
            fn blob_cipher(&self) -> crypt::Algorithm {
                crypt::Algorithm::None
            }
            fn blob_cipher_object(&self) -> Arc<Cipher> {
                Default::default()
            }
            fn blob_cipher_context(&self) -> Option<CipherContext> {
                None
            }
            fn blob_digester(&self) -> digest::Algorithm {
                digest::Algorithm::Sha256
            }
            fn is_legacy_stargz(&self) -> bool {
                false
            }
            fn is_zran(&self) -> bool {
                true
            }
            fn zstd_cursors(&self) -> Option<&ZstdCursorPool> {
                Some(&self.cursors)
            }
            fn need_validation(&self) -> bool {
                true
            }
            fn reader(&self) -> &dyn BlobReader {
                &self.reader
            }
            fn get_chunk_map(&self) -> &Arc<dyn ChunkMap> {
                &self.chunk_map
            }
            fn get_chunk_info(&self, _chunk_index: u32) -> Option<Arc<dyn BlobChunkInfo>> {
                None
            }
            fn start_prefetch(&self) -> StorageResult<()> {
                Ok(())
            }
            fn stop_prefetch(&self) -> StorageResult<()> {
                Ok(())
            }
            fn is_prefetch_active(&self) -> bool {
                false
            }
            fn prefetch(
                &self,
                _cache: Arc<dyn BlobCache>,
                _prefetches: &[BlobPrefetchRequest],
                _bios: &[BlobIoDesc],
            ) -> StorageResult<usize> {
                Err(StorageError::Unsupported)
            }
            fn read(
                &self,
                _iovec: &mut BlobIoVec,
                _buffers: &[FileVolatileSlice],
            ) -> StorageResult<usize> {
                Err(StorageError::Unsupported)
            }
            fn get_blob_meta_info(&self) -> StorageResult<Option<Arc<BlobCompressionContextInfo>>> {
                Ok(Some(self.meta.clone()))
            }
        }

        const STREAMED: usize = RAFS_MAX_CHUNK_SIZE as usize + 0x1000;

        /// `cache.validate = true` must check the digest of zran chunks, both those decoded in
        /// memory and those decoded by the zstd stream cursor.
        #[test]
        #[cfg_attr(miri, ignore = "calls the C zstd library")]
        fn test_zran_chunks_are_validated() {
            for ctx_len in [0x2000, STREAMED] {
                let genuine = ZstdBlob::new(b'a', ctx_len, None);
                assert_eq!(&genuine.read_chunk().unwrap().unwrap()[..], &[b'a'; 0x1000]);

                // A blob that decodes cleanly to data other than the chunk's.
                let tampered = ZstdBlob::new(b'b', ctx_len, None);
                let err = tampered.read_chunk().unwrap().unwrap_err();
                assert_eq!(
                    err.kind(),
                    std::io::ErrorKind::InvalidData,
                    "{ctx_len}: {err}"
                );
            }
        }

        /// Two readers walking forward through different parts of one single-frame context, one
        /// chunk each in turn, decode it with one decoder each instead of restarting each other.
        #[test]
        #[cfg_attr(miri, ignore = "calls the C zstd library")]
        fn test_interleaved_zstd_readers_do_not_restart_each_other() {
            // As the snapshotter runs: a memory pressure monitor (no event ever arrives here), and
            // a blob gets one cursor per CPU.
            zstd_frames::start_memory_pressure(std::time::Duration::from_secs(2));
            assert!(std::thread::available_parallelism().unwrap().get() >= 2);
            let blob = ZstdBlob::new(b'a', STREAMED, None);
            let half = (STREAMED / 0x1000 / 2) as u32;
            for i in 0..8 {
                for index in [i, half + i] {
                    let data = blob.read_chunk_at(index).unwrap().unwrap();
                    assert_eq!(&data[..], &[b'a'; 0x1000]);
                }
            }
            // The compressed frame fits one backend read, so each decoder start reads once.
            let reads = blob.reader.reads.load(std::sync::atomic::Ordering::Relaxed);
            assert_eq!(reads, 2, "decoders started");
        }

        /// A backend read failure keeps its errno, whether the read fetched the compressed range
        /// up front or was issued by the zstd stream decoder.
        #[test]
        #[cfg_attr(miri, ignore = "calls the C zstd library")]
        fn test_backend_errno_survives_zran_reads() {
            let blob = ZstdBlob::new(b'a', 0x2000, Some(libc::ENOSPC));
            let Err(err) = blob.read_chunk() else {
                panic!("the read must fail");
            };
            assert_eq!(nydus_utils::source_errno(&err), Some(libc::ENOSPC), "{err}");

            let blob = ZstdBlob::new(b'a', STREAMED, Some(libc::ENOSPC));
            let err = blob.read_chunk().unwrap().unwrap_err();
            assert_eq!(nydus_utils::source_errno(&err), Some(libc::ENOSPC), "{err}");
            assert_eq!(err.raw_os_error(), Some(libc::ENOSPC));
        }
    }

    #[test]
    fn test_io_merge_state_new() {
        let blob_info = Arc::new(BlobInfo::new(
            1,
            "test1".to_owned(),
            0x200000,
            0x100000,
            0x100000,
            512,
            BlobFeatures::_V5_NO_EXT_BLOB_TABLE,
        ));
        let chunk1 = Arc::new(MockChunkInfo {
            block_id: Default::default(),
            blob_index: 1,
            flags: BlobChunkFlags::empty(),
            compress_size: 0x800,
            uncompress_size: 0x1000,
            compress_offset: 0,
            uncompress_offset: 0,
            file_offset: 0,
            index: 0,
            crc32: 0,
            ..Default::default()
        }) as Arc<dyn BlobChunkInfo>;
        let chunk2 = Arc::new(MockChunkInfo {
            block_id: Default::default(),
            blob_index: 1,
            flags: BlobChunkFlags::empty(),
            compress_size: 0x800,
            uncompress_size: 0x1000,
            compress_offset: 0x800,
            uncompress_offset: 0x1000,
            file_offset: 0x1000,
            index: 1,
            crc32: 0,
            ..Default::default()
        }) as Arc<dyn BlobChunkInfo>;
        let chunk3 = Arc::new(MockChunkInfo {
            block_id: Default::default(),
            blob_index: 1,
            flags: BlobChunkFlags::empty(),
            compress_size: 0x800,
            uncompress_size: 0x1000,
            compress_offset: 0x1000,
            uncompress_offset: 0x1000,
            file_offset: 0x1000,
            index: 1,
            crc32: 0,
            ..Default::default()
        }) as Arc<dyn BlobChunkInfo>;

        let cb = |_merged| {};
        let desc1 = BlobIoDesc {
            blob: blob_info.clone(),
            chunkinfo: chunk1.into(),
            offset: 0,
            size: 0x1000,
            user_io: true,
        };
        let mut state = BlobIoMergeState::new(&desc1, cb);
        assert_eq!(state.size(), 0x800);
        assert_eq!(state.bios.len(), 1);

        let desc2 = BlobIoDesc {
            blob: blob_info.clone(),
            chunkinfo: chunk2.into(),
            offset: 0,
            size: 0x1000,
            user_io: true,
        };
        state.push(&desc2);
        assert_eq!(state.size, 0x1000);
        assert_eq!(state.bios.len(), 2);

        state.issue(0);
        assert_eq!(state.size(), 0x0);
        assert_eq!(state.bios.len(), 0);

        let desc3 = BlobIoDesc {
            blob: blob_info,
            chunkinfo: chunk3.into(),
            offset: 0,
            size: 0x1000,
            user_io: true,
        };
        state.push(&desc3);
        assert_eq!(state.size, 0x800);
        assert_eq!(state.bios.len(), 1);

        state.issue(0);
        assert_eq!(state.size(), 0x0);
        assert_eq!(state.bios.len(), 0);

        let mut count = 0;
        BlobIoMergeState::merge_and_issue(
            &[desc1.clone(), desc2.clone(), desc3.clone()],
            0x4000,
            0x0,
            |_v| count += 1,
        );
        assert_eq!(count, 1);

        let mut count = 0;
        BlobIoMergeState::merge_and_issue(
            &[desc1.clone(), desc2.clone(), desc3.clone()],
            0x1000,
            0x0,
            |_v| count += 1,
        );
        assert_eq!(count, 2);

        let mut count = 0;
        BlobIoMergeState::merge_and_issue(&[desc1.clone(), desc3.clone()], 0x4000, 0x0, |_v| {
            count += 1
        });
        assert_eq!(count, 2);

        assert!(desc1.is_continuous(&desc2, 0));
        assert!(!desc1.is_continuous(&desc3, 0));
    }
}
