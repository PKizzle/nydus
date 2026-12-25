// Copyright 2020 Ant Group. All rights reserved.
// Copyright (C) 2021 Alibaba Cloud. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

//! Common cached file object for blob cache managers.
//!
//! The `FileCacheEntry` manages local cached blob objects from remote backends to improve
//! performance. It may be used by the userspace `FileCacheMgr` or other cache managers based
//! on the in-kernel fscache system.

use std::collections::HashSet;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{ErrorKind, Read};
use std::mem::ManuallyDrop;
#[cfg(feature = "dedup")]
use std::ops::Deref;
use std::os::unix::io::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use fuse_backend_rs::file_buf::FileVolatileSlice;
use nix::sys::uio;
use nydus_api::MetadataSource;
use nydus_utils::compress::Decoder;
use nydus_utils::compress::zstd_frames::ZstdStreamCursor;
use nydus_utils::crypt::{self, Cipher, CipherContext};
use nydus_utils::digest::{self, RafsDigest};
use nydus_utils::metrics::{BlobcacheMetrics, Metric};
use nydus_utils::{DelayType, Delayer, FileRangeReader, compress, round_up_usize};

use crate::backend::BlobReader;
use crate::cache::borrow::{Lender, count_borrowed, has_data};
use crate::cache::state::{ChunkMap, PendingOwner, RangeMap};
use crate::cache::worker::{AsyncPrefetchConfig, AsyncPrefetchMessage, AsyncWorkerMgr};
use crate::cache::{BlobCache, BlobIoMergeState, CasMgr};
use crate::device::{
    BlobChunkInfo, BlobInfo, BlobIoDesc, BlobIoRange, BlobIoSegment, BlobIoTag, BlobIoVec,
    BlobObject, BlobPrefetchRequest, ChunkDigestEntry, FillOutcome,
};
use crate::meta::{BlobCompressionContextInfo, BlobMetaChunk, MetaResult};
use crate::utils::{AlignedBuf, MemSliceCursor, alloc_buf, copyv, readv};
use crate::{
    RAFS_BATCH_SIZE_TO_GAP_SHIFT, RAFS_DEFAULT_CHUNK_SIZE, RAFS_MAX_CHUNK_SIZE, StorageError,
    StorageResult,
};

const DOWNLOAD_META_RETRY_COUNT: u32 = 5;
const DOWNLOAD_META_RETRY_DELAY: u64 = 400;
/// The sum of the waits between the attempts. An attempt on a remote backend also waits between
/// its own retries, so the load ends once this much time has passed, whatever attempts are left:
/// a read of an unreachable backend fails only after the load gave up.
const DOWNLOAD_META_RETRY_BUDGET: Duration =
    Duration::from_millis(DOWNLOAD_META_RETRY_DELAY * ((1 << DOWNLOAD_META_RETRY_COUNT) - 1));
const RELOAD_META_COOLDOWN: Duration = Duration::from_secs(5);
const ENCRYPTION_PAGE_SIZE: usize = 4096;

#[derive(Default, Clone)]
pub(crate) struct FileCacheMeta {
    has_error: Arc<AtomicBool>,
    meta: Arc<Mutex<Option<Arc<BlobCompressionContextInfo>>>>,
    // Kept after the background load gives up so later reads can reload the metadata.
    loader: Option<Arc<FileCacheMetaLoader>>,
    // The background loader's thread, for tests that wait for it to end.
    #[cfg(test)]
    loader_thread: Arc<Mutex<Option<std::thread::JoinHandle<()>>>>,
}

struct FileCacheMetaLoader {
    blob_file: String,
    blob_info: Arc<BlobInfo>,
    reader: Option<Arc<dyn BlobReader>>,
    validation: bool,
    source: MetadataSource,
    next_retry: Mutex<Instant>,
}

impl FileCacheMetaLoader {
    fn load(&self) -> MetaResult<BlobCompressionContextInfo> {
        BlobCompressionContextInfo::new(
            &self.blob_file,
            &self.blob_info,
            self.reader.as_ref(),
            self.validation,
            self.source,
        )
    }
}

impl FileCacheMeta {
    pub(crate) fn new(
        blob_file: String,
        blob_info: Arc<BlobInfo>,
        reader: Option<Arc<dyn BlobReader>>,
        sync: bool,
        validation: bool,
        source: MetadataSource,
    ) -> StorageResult<Self> {
        if sync {
            match BlobCompressionContextInfo::new(
                &blob_file,
                &blob_info,
                reader.as_ref(),
                validation,
                source,
            ) {
                Ok(m) => Ok(FileCacheMeta {
                    has_error: Arc::new(AtomicBool::new(false)),
                    meta: Arc::new(Mutex::new(Some(Arc::new(m)))),
                    loader: None,
                    #[cfg(test)]
                    loader_thread: Default::default(),
                }),
                Err(e) => Err(e.into()),
            }
        } else {
            let loader = Arc::new(FileCacheMetaLoader {
                blob_file,
                blob_info,
                reader,
                validation,
                source,
                next_retry: Mutex::new(Instant::now()),
            });
            let meta = FileCacheMeta {
                has_error: Arc::new(AtomicBool::new(false)),
                meta: Arc::new(Mutex::new(None)),
                loader: Some(loader.clone()),
                #[cfg(test)]
                loader_thread: Default::default(),
            };
            // Weak: once the blob cache that wants the metadata is gone (its filesystem
            // unmounted), the load stops instead of retrying for nobody, taking the meta
            // file's exclusive lock on every attempt and stalling the next load of the blob.
            let slot = Arc::downgrade(&meta.meta);
            let has_error = Arc::downgrade(&meta.has_error);

            // Download blob meta off the calling thread, on a thread of its own that ends
            // with the load.
            let spawned = std::thread::Builder::new()
                .name("blob-meta-loader".to_string())
                .spawn(move || {
                    let started = Instant::now();
                    let mut retry = 0;
                    let mut delayer = Delayer::new(
                        DelayType::BackOff,
                        Duration::from_millis(DOWNLOAD_META_RETRY_DELAY),
                    );
                    while retry < DOWNLOAD_META_RETRY_COUNT {
                        if slot.strong_count() == 0 {
                            return;
                        }
                        match loader.load() {
                            Ok(m) => {
                                if let Some(slot) = slot.upgrade() {
                                    *slot.lock().unwrap() = Some(Arc::new(m));
                                }
                                return;
                            }
                            Err(e) => {
                                info!("temporarily failed to get blob.meta, {}", e);
                                if started.elapsed() >= DOWNLOAD_META_RETRY_BUDGET {
                                    break;
                                }
                                delayer.delay();
                                retry += 1;
                            }
                        }
                    }
                    warn!("failed to get blob.meta");
                    if let Some(has_error) = has_error.upgrade() {
                        has_error.store(true, Ordering::Release);
                    }
                });
            match spawned {
                Ok(_handle) => {
                    #[cfg(test)]
                    {
                        *meta.loader_thread.lock().unwrap() = Some(_handle);
                    }
                }
                // Readers then load the metadata themselves (`reload_blob_meta`).
                Err(e) => {
                    warn!("failed to start the blob.meta loader thread, {}", e);
                    meta.has_error.store(true, Ordering::Release);
                }
            }

            Ok(meta)
        }
    }

    pub(crate) fn get_blob_meta(&self) -> Option<Arc<BlobCompressionContextInfo>> {
        loop {
            let meta = self.meta.lock().unwrap();
            if meta.is_some() {
                return meta.clone();
            }
            drop(meta);
            if self.has_error.load(Ordering::Acquire) {
                return self.reload_blob_meta();
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    // Serialize reloads after background failure, with a fixed cooldown on reload errors.
    // Readers arriving during a reload wait for it: a `None` here fails their read.
    fn reload_blob_meta(&self) -> Option<Arc<BlobCompressionContextInfo>> {
        let loader = self.loader.as_ref()?;
        let mut next_retry = loader.next_retry.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(m) = self.meta.lock().unwrap().as_ref() {
            return Some(m.clone());
        }
        if Instant::now() < *next_retry {
            return None;
        }
        match loader.load() {
            Ok(m) => {
                let m = Arc::new(m);
                *self.meta.lock().unwrap() = Some(m.clone());
                Some(m)
            }
            Err(e) => {
                *next_retry = Instant::now() + RELOAD_META_COOLDOWN;
                warn!("failed to reload blob.meta, {}", e);
                None
            }
        }
    }
}

/// Helper struct to manage and call BlobCompressionContextInfo.
struct BlobCCI {
    meta: Option<Arc<BlobCompressionContextInfo>>,
}

impl BlobCCI {
    fn new() -> Self {
        BlobCCI { meta: None }
    }

    fn is_none(&self) -> bool {
        self.meta.is_none()
    }

    fn set_meta(&mut self, meta: Option<Arc<BlobCompressionContextInfo>>) -> StorageResult<&Self> {
        if meta.is_none() {
            return Err(StorageError::InvalidState(
                "failed to get blob meta info".to_string(),
            ));
        }
        self.meta = meta;
        Ok(self)
    }

    fn get_compressed_offset(&self, chunk: &Arc<dyn BlobChunkInfo>) -> StorageResult<u64> {
        Ok(chunk.compressed_offset())
    }

    fn get_compressed_size(&self, chunk: &Arc<dyn BlobChunkInfo>) -> StorageResult<u32> {
        let size = if chunk.is_batch() {
            self.meta
                .as_ref()
                .unwrap()
                .get_compressed_size(chunk.id())?
        } else {
            chunk.compressed_size()
        };
        Ok(size)
    }

    fn get_compressed_info(&self, chunk: &Arc<dyn BlobChunkInfo>) -> StorageResult<(u64, u32)> {
        Ok((
            self.get_compressed_offset(chunk)?,
            self.get_compressed_size(chunk)?,
        ))
    }

    fn get_compressed_end(&self, chunk: &Arc<dyn BlobChunkInfo>) -> StorageResult<u64> {
        let (offset, size) = self.get_compressed_info(chunk)?;
        Ok(offset + size as u64)
    }
}

pub(crate) struct FileCacheEntry {
    pub(crate) blob_id: String,
    pub(crate) blob_info: Arc<BlobInfo>,
    pub(crate) cache_cipher_object: Arc<Cipher>,
    pub(crate) cache_cipher_context: Arc<CipherContext>,
    pub(crate) cas_mgr: Option<Arc<CasMgr>>,
    pub(crate) chunk_map: Arc<dyn ChunkMap>,
    pub(crate) file: Arc<File>,
    pub(crate) file_path: Arc<String>,
    pub(crate) meta: Option<FileCacheMeta>,
    pub(crate) metrics: Arc<BlobcacheMetrics>,
    pub(crate) prefetch_state: Arc<AtomicU32>,
    pub(crate) reader: Arc<dyn BlobReader>,
    pub(crate) workers: Arc<AsyncWorkerMgr>,

    pub(crate) blob_compressed_size: u64,
    pub(crate) blob_uncompressed_size: u64,
    // Whether `get_blob_object()` is supported.
    pub(crate) is_get_blob_object_supported: bool,
    // Cache raw data from backend instead of decompressed/decrypted plaintext.
    pub(crate) is_raw_data: bool,
    // The data in cache file is uncompressed and encrypted.
    pub(crate) is_cache_encrypted: bool,
    // Whether direct chunkmap is used.
    pub(crate) is_direct_chunkmap: bool,
    // The blob is for an stargz image.
    pub(crate) is_legacy_stargz: bool,
    // The blob is for an RAFS filesystem in `TARFS` mode.
    pub(crate) is_tarfs: bool,
    // The blob contains batch chunks.
    pub(crate) is_batch: bool,
    // The blob is based on ZRan decompression algorithm.
    pub(crate) is_zran: bool,
    // Forward decoder for zstd contexts too large to decode in memory.
    pub(crate) zstd_stream_cursor: Mutex<Option<ZstdStreamCursor>>,
    // True if direct IO is enabled for the `self.file`, supported for fscache only.
    pub(crate) dio_enabled: bool,
    // Data from the file cache should be validated before use.
    pub(crate) need_validation: bool,
    // For a fanotify cache, the digests chunk data is validated against; `None` for every
    // other cache.
    pub(crate) bootstrap_digests: Option<BootstrapDigests>,
    // Chunks of this blob that failed validation, for escalating the log.
    pub(crate) digest_mismatches: AtomicU32,
    // Cache files of other images to borrow chunks of this blob from.
    pub(crate) lenders: Vec<Lender>,
    // Whether this entry's own backend has served chunk data: until then nothing is borrowed,
    // so an image that cannot read the blob itself gets no bytes from other images' caches.
    pub(crate) backend_served: AtomicBool,
    // Runs when persisting a borrowed chunk failed, for tests to act in that window.
    #[cfg(test)]
    #[allow(clippy::type_complexity)]
    pub(crate) after_failed_borrow: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    // The latest data file change time seen after a write of this entry: a later one at seal
    // time means something else wrote the file.
    pub(crate) own_ctime: AtomicU64,
    // Amplified user IO request batch size to read data from remote storage backend / local cache.
    pub(crate) user_io_batch_size: u32,
    pub(crate) prefetch_config: Arc<AsyncPrefetchConfig>,
    // How long one request waits for other threads' fills, the same limit `chunk_map` applies.
    pub(crate) fill_wait: Duration,
}

/// Whether chunk `index` of `count`, as `get` returns them, starts after the previous chunk ends
/// and ends before the next one starts: then it is the only chunk covering its bytes.
fn chunk_is_alone(
    count: usize,
    get: impl Fn(usize) -> Arc<dyn BlobChunkInfo>,
    index: usize,
) -> bool {
    let disjoint = |a: &dyn BlobChunkInfo, b: &dyn BlobChunkInfo| {
        a.uncompressed_end() <= b.uncompressed_offset()
            && a.uncompressed_offset() < b.uncompressed_offset()
    };
    let chunk = get(index);
    index
        .checked_sub(1)
        .is_none_or(|i| disjoint(get(i).as_ref(), chunk.as_ref()))
        && (index + 1 >= count || disjoint(chunk.as_ref(), get(index + 1).as_ref()))
}

/// Deallocate `[offset, offset + len)` of `file`, keeping its size.
#[cfg(target_os = "linux")]
fn punch_hole(file: &File, offset: u64, len: u64) -> std::io::Result<()> {
    // SAFETY: `fallocate` only takes integers; `file` is open for the call.
    let ret = unsafe {
        libc::fallocate(
            file.as_raw_fd(),
            libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
            offset as libc::off_t,
            len as libc::off_t,
        )
    };
    if ret != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn punch_hole(_file: &File, _offset: u64, _len: u64) -> std::io::Result<()> {
    Err(std::io::Error::from(ErrorKind::Unsupported))
}

/// The digests a fanotify cache validates chunk data against, by chunk index, as the bootstraps
/// served from it supplied them, with the extent each bootstrap gave the chunk.
///
/// The digests are persisted next to the cache file, so that every later bootstrap, in this
/// daemon or the next, is held to the digest a ready chunk was validated against: one that names
/// another digest for a ready chunk is refused rather than served bytes it does not describe,
/// unless it names it by another algorithm; then the ready chunks are forgotten and checked again
/// ([`FileCacheEntry::add_chunk_digests`]). A chunk that is not ready binds nothing, so a later
/// bootstrap may replace its digest. Either needs a cache no other opener uses: all openers share
/// the ready bits, which vouch for one digest per chunk. Extents
/// are kept in memory only: a chunk is validated only while a bootstrap of this daemon
/// references it, and only if the blob meta places it where that bootstrap does.
///
/// File format: [DIGESTS_MAGIC], the chunk count as a little-endian `u32`, 32 bytes per chunk
/// (zero for none), then the SHA-256 of everything before it.
pub(crate) struct BootstrapDigests {
    path: String,
    table: RwLock<DigestTable>,
    /// The data file, locked shared while this opener may rely on the recorded digests.
    in_use: File,
}

const DIGESTS_MAGIC: &[u8; 8] = b"NYDDGST1";

/// Mismatches on one blob after which each further one is logged as an error.
const DIGEST_MISMATCHES_TO_ESCALATE: u32 = 3;

#[derive(Clone, Default, PartialEq)]
struct DigestTable {
    digests: Vec<Option<RafsDigest>>,
    extents: Vec<Option<(u64, u32)>>,
}

impl BootstrapDigests {
    /// Load the digests persisted next to `data_file` for a blob of `chunk_count` chunks. The flag
    /// tells whether there were any: without them, nothing records what the cached data was checked
    /// against. A file that fails its own checksum is discarded, as if there were none.
    pub(crate) fn open(data_file: &str, chunk_count: usize) -> StorageResult<(Self, bool)> {
        // A descriptor of its own: the fanotify handler replaces the cache's, which would drop
        // the lock. Taken before the digests are read, so nobody replaces them afterwards.
        let in_use = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(data_file)
            .map_err(|e| StorageError::cache_io("open the blob data file", e))?;
        in_use
            .lock_shared()
            .map_err(|e| StorageError::cache_io("lock the blob data file", e))?;
        let path = format!("{data_file}.digests");
        let data = match std::fs::read(&path) {
            Ok(data) => Self::decode(&data, chunk_count).or_else(|| {
                warn!("chunk digest file {path} is corrupt or for another blob; discarding it");
                None
            }),
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            Err(e) => return Err(StorageError::cache_io("read the chunk digest file", e)),
        };
        let found = data.is_some();
        let table = DigestTable {
            digests: data.unwrap_or_default(),
            extents: Vec::new(),
        };
        Ok((
            BootstrapDigests {
                path,
                table: RwLock::new(table),
                in_use,
            },
            found,
        ))
    }

    fn encode(digests: &[Option<RafsDigest>]) -> Vec<u8> {
        let mut data = Vec::with_capacity(DIGESTS_MAGIC.len() + 4 + digests.len() * 32 + 32);
        data.extend_from_slice(DIGESTS_MAGIC);
        data.extend_from_slice(&(digests.len() as u32).to_le_bytes());
        for digest in digests {
            data.extend_from_slice(&digest.unwrap_or_default().data);
        }
        let sum = RafsDigest::from_buf(&data, digest::Algorithm::Sha256);
        data.extend_from_slice(&sum.data);
        data
    }

    fn decode(data: &[u8], chunk_count: usize) -> Option<Vec<Option<RafsDigest>>> {
        let header = DIGESTS_MAGIC.len() + 4;
        if data.len() != header + chunk_count * 32 + 32
            || &data[..DIGESTS_MAGIC.len()] != DIGESTS_MAGIC
        {
            return None;
        }
        let (body, sum) = data.split_at(data.len() - 32);
        if RafsDigest::from_buf(body, digest::Algorithm::Sha256).data != sum
            || u32::from_le_bytes(body[DIGESTS_MAGIC.len()..header].try_into().unwrap()) as usize
                != chunk_count
        {
            return None;
        }
        Some(
            body[header..]
                .chunks_exact(32)
                .map(|d| {
                    let digest = RafsDigest {
                        data: d.try_into().unwrap(),
                    };
                    (digest != RafsDigest::default()).then_some(digest)
                })
                .collect(),
        )
    }

    /// The digest of `chunk`, if a bootstrap of this daemon references it at the extent the
    /// chunk has.
    fn get(&self, chunk: &dyn BlobChunkInfo) -> Option<RafsDigest> {
        let table = self.table.read().unwrap();
        let index = chunk.id() as usize;
        let extent = (chunk.uncompressed_offset(), chunk.uncompressed_size());
        if table.extents.get(index).copied().flatten() != Some(extent) {
            return None;
        }
        table.digests.get(index).copied().flatten()
    }

    /// Whether no bootstrap of this daemon references chunk `index`, which is known only once
    /// one has supplied its digests.
    fn is_unreferenced(&self, index: u32) -> bool {
        let table = self.table.read().unwrap();
        !table.extents.is_empty()
            && table
                .extents
                .get(index as usize)
                .is_none_or(Option::is_none)
    }

    /// The first chunk `is_ready` reports whose recorded digest `entries` would replace, with
    /// that digest.
    fn first_replaced(
        &self,
        entries: &[Option<ChunkDigestEntry>],
        is_ready: &dyn Fn(u32) -> bool,
    ) -> Option<(ChunkDigestEntry, RafsDigest)> {
        let table = self.table.read().unwrap();
        entries
            .iter()
            .zip(&table.digests)
            .enumerate()
            .find_map(|(index, pair)| match pair {
                (Some(entry), Some(known)) if entry.digest != *known && is_ready(index as u32) => {
                    Some((*entry, *known))
                }
                _ => None,
            })
    }

    /// Whether no bootstrap of this daemon has supplied digests.
    fn is_unused(&self) -> bool {
        self.table.read().unwrap().extents.is_empty()
    }

    /// Run `f` while no other opener, in this process or another, uses the cache; fail if one does.
    fn while_alone(&self, f: impl FnOnce() -> StorageResult<()>) -> StorageResult<()> {
        let res = match self.in_use.try_lock() {
            Ok(()) => f(),
            Err(TryLockError::WouldBlock) => Err(StorageError::InvalidData(format!(
                "{}: the bootstrap names other chunk digests than the ones in use",
                self.path
            ))),
            Err(TryLockError::Error(e)) => {
                Err(StorageError::cache_io("lock the blob data file", e))
            }
        };
        // A failed conversion drops the shared lock too, so it is taken again either way.
        self.in_use
            .lock_shared()
            .map_err(|e| StorageError::cache_io("lock the blob data file", e))?;
        res
    }

    /// Add `entries`, refusing all of them if one contradicts the digest or extent recorded for
    /// a chunk `is_ready` reports ready, and persist the digests before returning.
    fn merge(
        &self,
        blob_id: &str,
        entries: &[Option<ChunkDigestEntry>],
        is_ready: &dyn Fn(u32) -> bool,
    ) -> StorageResult<()> {
        let mut table = self.table.write().unwrap();
        let mut merged = table.clone();
        merged.digests.resize(entries.len(), None);
        merged.extents.resize(entries.len(), None);
        for (index, entry) in entries.iter().enumerate() {
            let Some(entry) = entry else { continue };
            let extent = (entry.uncompressed_offset, entry.uncompressed_size);
            let differs = merged.digests[index].is_some_and(|d| d != entry.digest)
                || merged.extents[index].is_some_and(|e| e != extent);
            if differs && is_ready(index as u32) {
                return Err(StorageError::InvalidData(format!(
                    "blob {blob_id} chunk {index}: the bootstrap describes a cached chunk \
                     differently from the digest it was validated against"
                )));
            }
            merged.digests[index] = Some(entry.digest);
            merged.extents[index] = Some(extent);
        }
        if merged == *table {
            return Ok(());
        }
        if merged.digests != table.digests {
            let data = Self::encode(&merged.digests);
            let tmp = format!("{}.tmp", self.path);
            let write = || -> std::io::Result<()> {
                let mut f = File::create(&tmp)?;
                std::io::Write::write_all(&mut f, &data)?;
                f.sync_all()?;
                std::fs::rename(&tmp, &self.path)
            };
            write().map_err(|e| StorageError::cache_io("write the chunk digest file", e))?;
        }
        *table = merged;
        Ok(())
    }
}

/// A data file's change time and size as one value, for [RangeMap::is_verified].
pub(crate) fn data_file_stamp(file: &File) -> StorageResult<u64> {
    data_file_times(file).map(|(_, stamp)| stamp)
}

/// A data file's change time in nanoseconds, and its [data_file_stamp].
fn data_file_times(file: &File) -> StorageResult<(u64, u64)> {
    let md = file
        .metadata()
        .map_err(|e| StorageError::cache_io("stat the blob data file", e))?;
    use std::os::unix::fs::MetadataExt;
    let ctime = (md.ctime() as u64)
        .wrapping_mul(1_000_000_000)
        .wrapping_add(md.ctime_nsec() as u64);
    Ok((ctime, ctime ^ md.len().rotate_left(32)))
}

impl FileCacheEntry {
    /// The deadline for the waits on other threads' fills of one run of adjacent chunks,
    /// however many of them it waits for. Each run of a request takes its own: its own fetches
    /// before a later run must not eat into that run's wait.
    fn fill_wait_deadline(&self) -> Instant {
        Instant::now() + self.fill_wait
    }

    fn data_stamp(&self) -> StorageResult<u64> {
        data_file_stamp(&self.file)
    }

    /// Whether `chunk` is one no bootstrap served from this cache references. No file maps such
    /// a chunk, and EROFS copies into a file's pages only the device blocks its chunk indexes
    /// name, so its bytes (a hole, or an older fill nobody validated) are never served as file
    /// data, though a large page or a readahead window may span it next to a referenced chunk.
    fn is_unreferenced(&self, chunk: &dyn BlobChunkInfo) -> bool {
        self.bootstrap_digests
            .as_ref()
            .is_some_and(|t| t.is_unreferenced(chunk.id()))
    }

    /// Fail unless `chunk` and its neighbours in the blob meta cover disjoint, increasing
    /// uncompressed ranges.
    fn check_chunk_alone(
        &self,
        meta: &BlobCompressionContextInfo,
        chunk: &dyn BlobChunkInfo,
    ) -> StorageResult<()> {
        let index = chunk.id() as usize;
        if chunk_is_alone(meta.get_chunk_count(), |i| meta.get_chunk_info(i), index) {
            Ok(())
        } else {
            Err(StorageError::InvalidData(format!(
                "blob {} chunk {index} overlaps a neighbour in the blob meta",
                self.blob_id
            )))
        }
    }

    /// Fail unless every chunk of the blob meta passes [`Self::check_chunk_alone`].
    fn check_chunk_order(&self, meta: &BlobCompressionContextInfo) -> StorageResult<()> {
        for index in 0..meta.get_chunk_count() {
            self.check_chunk_alone(meta, meta.get_chunk_info(index).as_ref())?;
        }
        Ok(())
    }

    /// Record the data file's stamp after this cache wrote it. Best effort: a stale stamp only
    /// reads as unverified.
    fn update_data_stamp(&self) {
        if self.bootstrap_digests.is_none() {
            return;
        }
        if let (Some(map), Ok((ctime, stamp))) =
            (self.chunk_map.as_range_map(), data_file_times(&self.file))
        {
            let _ = map.update_data_stamp(stamp);
            self.own_ctime.fetch_max(ctime, Ordering::AcqRel);
        }
    }

    pub(crate) fn get_blob_size(
        reader: &Arc<dyn BlobReader>,
        blob_info: &BlobInfo,
    ) -> StorageResult<u64> {
        // Stargz needs blob size information, so hacky!
        let size = if blob_info.is_legacy_stargz() {
            reader.blob_size().map_err(|e| {
                StorageError::InvalidState(format!("failed to get blob size, {}", e))
            })?
        } else {
            blob_info.compressed_size()
        };

        Ok(size)
    }

    fn delay_persist_chunk_data(
        &self,
        chunk: Arc<dyn BlobChunkInfo>,
        buffer: Arc<DataBuffer>,
        owner: PendingOwner,
    ) {
        let _blob_info = self.blob_info.clone();
        let delayed_chunk_map = self.chunk_map.clone();
        let file = self.file.clone();
        let _file_path = self.file_path.clone();
        let metrics = self.metrics.clone();
        let is_raw_data = self.is_raw_data;
        let is_cache_encrypted = self.is_cache_encrypted;
        let cipher_object = self.cache_cipher_object.clone();
        let cipher_context = self.cache_cipher_context.clone();
        let _cas_mgr = self.cas_mgr.clone();

        metrics.buffered_backend_size.add(buffer.size() as u64);
        blocking::unblock(move || {
            metrics.buffered_backend_size.sub(buffer.size() as u64);
            let mut t_buf;
            let buf = if !is_raw_data && is_cache_encrypted {
                let (key, iv) = cipher_context.generate_cipher_meta(&chunk.chunk_id().data);
                let buf = buffer.slice();
                t_buf = alloc_buf(round_up_usize(buf.len(), ENCRYPTION_PAGE_SIZE));

                let mut pos = 0;
                while pos < buf.len() {
                    let mut s_buf;
                    // Padding to buffer to 4096 bytes if needed.
                    let buf = if pos + ENCRYPTION_PAGE_SIZE > buf.len() {
                        s_buf = buf[pos..].to_vec();
                        s_buf.resize(ENCRYPTION_PAGE_SIZE, 0);
                        &s_buf
                    } else {
                        &buf[pos..pos + ENCRYPTION_PAGE_SIZE]
                    };

                    assert_eq!(buf.len(), ENCRYPTION_PAGE_SIZE);
                    match cipher_object.encrypt(key, Some(&iv), buf) {
                        Ok(buf2) => {
                            assert_eq!(buf2.len(), ENCRYPTION_PAGE_SIZE);
                            t_buf[pos..pos + ENCRYPTION_PAGE_SIZE].copy_from_slice(buf2.as_ref());
                            pos += ENCRYPTION_PAGE_SIZE;
                        }
                        Err(_) => {
                            Self::_update_chunk_pending_status(
                                &delayed_chunk_map,
                                chunk.as_ref(),
                                false,
                                &metrics,
                                None,
                                owner,
                            );
                            return;
                        }
                    }
                }
                &t_buf
            } else {
                buffer.slice()
            };

            let offset = if is_raw_data {
                chunk.compressed_offset()
            } else {
                chunk.uncompressed_offset()
            };
            let res = Self::persist_cached_data(&file, offset, buf);
            Self::_update_chunk_pending_status(
                &delayed_chunk_map,
                chunk.as_ref(),
                res.is_ok(),
                &metrics,
                res.as_ref().err(),
                owner,
            );
            #[cfg(feature = "dedup")]
            if let Some(mgr) = _cas_mgr
                && let Err(e) = mgr.record_chunk(&_blob_info, chunk.deref(), _file_path.as_ref())
            {
                warn!(
                    "failed to record chunk state for dedup in delay_persist_chunk_data, {}",
                    e
                );
            }
        })
        .detach();
    }

    /// Persist one chunk's uncompressed bytes into the cache file, returning
    /// the write result so callers on a terminal path can propagate it: a
    /// swallowed ENOSPC there would turn into FAN_ALLOW over an unfilled
    /// sparse hole — the consumer silently reads zeros. Chunk pending-state
    /// is updated on both paths exactly as before.
    ///
    /// The remaining `let _ =` call sites are deliberate, not swallows: on
    /// failure `update_chunk_pending_status(false)` clears pending WITHOUT
    /// marking the chunk ready, so `wait_for_range_ready` reports it not ready
    /// and `do_fetch_chunks` falls into its terminal retry, which re-fetches and propagates the
    /// real errno via `?`. Only that terminal retry must (and does) return
    /// this result.
    fn persist_chunk_data(
        &self,
        chunk: &dyn BlobChunkInfo,
        buf: &[u8],
        owner: PendingOwner,
    ) -> StorageResult<()> {
        let offset = chunk.uncompressed_offset();
        let res = Self::persist_cached_data(&self.file, offset, buf);
        self.update_chunk_persist_status(chunk, &res, owner);
        if res.is_ok() {
            self.update_data_stamp();
        }
        #[cfg(feature = "dedup")]
        if let Some(mgr) = &self.cas_mgr
            && let Err(e) = mgr.record_chunk(&self.blob_info, chunk, self.file_path.as_ref())
        {
            warn!(
                "failed to record chunk state for dedup in persist_chunk_data, {}",
                e
            );
        }
        res
    }

    fn persist_cached_data(file: &Arc<File>, offset: u64, buffer: &[u8]) -> StorageResult<()> {
        let n = loop {
            let ret =
                uio::pwrite(file.as_ref(), buffer, offset as i64).map_err(std::io::Error::from);
            match ret {
                Ok(nr_write) => {
                    trace!("write {}(offset={}) bytes to cache file", nr_write, offset);
                    break nr_write;
                }
                Err(err) => {
                    // Retry if the IO is interrupted by signal.
                    if err.kind() != ErrorKind::Interrupted {
                        // The raw `Os` error goes in as the source and is never re-wrapped:
                        // the fanotify deny path recovers its errno with `source_errno` and
                        // answers the kernel's permission event with ENOSPC/EDQUOT/EIO as
                        // appropriate. A `Custom` error here would report `None` and a full
                        // disk would be answered with a generic EIO -- losing the distinction
                        // at the last point that still holds it. (A container reading through
                        // the EROFS mount sees EIO either way; EROFS flattens the denial
                        // errno. What is lost is the daemon's own diagnosis of a full disk.)
                        return Err(StorageError::cache_io("pwrite", err));
                    }
                }
            }
        };

        if n != buffer.len() {
            Err(StorageError::ShortWrite {
                expected: buffer.len(),
                written: n,
            })
        } else {
            Ok(())
        }
    }

    fn update_chunk_pending_status(
        &self,
        chunk: &dyn BlobChunkInfo,
        success: bool,
        owner: PendingOwner,
    ) {
        Self::_update_chunk_pending_status(
            &self.chunk_map,
            chunk,
            success,
            &self.metrics,
            None,
            owner,
        )
    }

    /// Update pending state after a *cache write*, naming the failure.
    ///
    /// [`Self::update_chunk_pending_status`] takes a `bool`, so it throws the error away
    /// and the errno with it: a full disk and a read-only cache directory both log as a
    /// bare "Failed to persist data". On the fusedev path that log line is the only
    /// signal there is -- the read itself succeeds from the in-memory buffer
    /// (`delay_persist_chunk_data` writes the cache from a detached task), so nothing
    /// else tells an operator that the cache has silently stopped absorbing writes.
    fn update_chunk_persist_status(
        &self,
        chunk: &dyn BlobChunkInfo,
        res: &StorageResult<()>,
        owner: PendingOwner,
    ) {
        Self::_update_chunk_pending_status(
            &self.chunk_map,
            chunk,
            res.is_ok(),
            &self.metrics,
            res.as_ref().err(),
            owner,
        )
    }

    fn _update_chunk_pending_status(
        chunk_map: &Arc<dyn ChunkMap>,
        chunk: &dyn BlobChunkInfo,
        success: bool,
        metrics: &Arc<BlobcacheMetrics>,
        // Why the chunk is not ready, where the caller knows. `None` at the sites that
        // clear pending after a failure already reported elsewhere (a backend read, a
        // decompress); `Some` wherever a cache *write* failed, because that error is the
        // one carrying an errno worth reporting.
        cause: Option<&StorageError>,
        // Whose mark a failure clears: `owner` claimed the chunk, and success sets it ready
        // for every waiter whoever marked it.
        owner: PendingOwner,
    ) {
        if success {
            // Unowned on purpose: the bytes are cached, so any mark standing, a successor's too,
            // is resolved, and its waiters find the chunk ready.
            if let Err(e) = chunk_map.set_ready_and_clear_pending(chunk) {
                error!(
                    "Failed change caching state for chunk of offset {}, {:?}",
                    chunk.compressed_offset(),
                    e
                )
            } else {
                // Increment the entries_count metric when a chunk becomes ready
                metrics.entries_count.inc();
            }
        } else {
            match cause {
                Some(e) => error!(
                    "Failed to persist data for chunk at offset {}: {}",
                    chunk.compressed_offset(),
                    e
                ),
                None => error!(
                    "Failed to persist data for chunk at offset {}",
                    chunk.compressed_offset()
                ),
            }
            chunk_map.clear_pending(chunk, owner);
        }
    }

    fn prefetch_batch_size(&self) -> u64 {
        if self.prefetch_config.batch_size < 0x2_0000 {
            0x2_0000
        } else {
            self.prefetch_config.batch_size as u64
        }
    }

    fn user_io_batch_size(&self) -> u64 {
        if self.user_io_batch_size < 0x2_0000 {
            0x2_0000
        } else {
            self.user_io_batch_size as u64
        }
    }

    fn extend_pending_chunks(
        &self,
        chunks: &[Arc<dyn BlobChunkInfo>],
        batch_size: u64,
    ) -> StorageResult<Option<Vec<Arc<dyn BlobChunkInfo>>>> {
        assert!(!chunks.is_empty());
        match self.get_blob_meta_info() {
            Err(e) => Err(e),
            Ok(None) => Ok(None),
            Ok(Some(bm)) => {
                let v = bm.add_more_chunks(chunks, batch_size)?;
                Ok(Some(self.strip_ready_chunks(bm, Some(chunks), v)))
            }
        }
    }

    fn strip_ready_chunks(
        &self,
        meta: Arc<BlobCompressionContextInfo>,
        old_chunks: Option<&[Arc<dyn BlobChunkInfo>]>,
        mut extended_chunks: Vec<Arc<dyn BlobChunkInfo>>,
    ) -> Vec<Arc<dyn BlobChunkInfo>> {
        if self.is_zran {
            // Special handling for zran chunk.
            // Because zran chunk has not been deduplicated at build time.
            // So zran index is used to check if chunk is ready.
            let mut set = HashSet::new();
            for c in extended_chunks.iter() {
                if !matches!(self.chunk_map.is_ready(c.as_ref()), Ok(true)) {
                    let zran_idx = meta
                        .get_zran_index(c.id())
                        .map_err(|e| error!("Failed to get zran index for chunk {}: {}", c.id(), e))
                        .unwrap_or(u32::MAX);
                    set.insert(zran_idx);
                }
            }

            let first = old_chunks.as_ref().map(|v| v[0].id()).unwrap_or(u32::MAX);
            let mut start = 0;
            while start < extended_chunks.len() - 1 {
                let id = extended_chunks[start].id();
                if id == first {
                    break;
                }
                match &meta.get_zran_index(id) {
                    Ok(i) => {
                        if set.contains(i) {
                            break;
                        }
                    }
                    Err(_e) => break,
                }
                start += 1;
            }

            let last = old_chunks
                .as_ref()
                .map(|v| v[v.len() - 1].id())
                .unwrap_or(u32::MAX);
            let mut end = extended_chunks.len() - 1;
            while end > start {
                let id = extended_chunks[end].id();
                if id == last {
                    break;
                }
                match &meta.get_zran_index(id) {
                    Ok(i) => {
                        if set.contains(i) {
                            break;
                        }
                    }
                    Err(_e) => break,
                }
                end -= 1;
            }

            assert!(end >= start, "start 0x{:x}, end 0x{:x}", start, end);
            if start == 0 && end == extended_chunks.len() - 1 {
                extended_chunks
            } else {
                extended_chunks[start..=end].to_vec()
            }
        } else {
            // For normal chunks and batch chunks.
            // No special handling for batch chunk.
            // Because batch chunk has been deduplicated at build time.
            // It is enough to just check if chunk is ready.
            while !extended_chunks.is_empty() {
                let chunk = &extended_chunks[extended_chunks.len() - 1];
                if matches!(self.chunk_map.is_ready(chunk.as_ref()), Ok(true)) {
                    extended_chunks.pop();
                } else {
                    break;
                }
            }
            extended_chunks
        }
    }

    fn get_blob_range(
        &self,
        chunks: &[Arc<dyn BlobChunkInfo>],
    ) -> StorageResult<(u64, u64, usize)> {
        assert!(!chunks.is_empty());
        let (start, end) = if self.is_zran {
            let meta = self.get_blob_meta_info()?.ok_or_else(|| {
                StorageError::InvalidState("failed to get blob meta object".to_string())
            })?;
            let zran_index = meta.get_zran_index(chunks[0].id())?;
            let (ctx, _) = meta.get_zran_context(zran_index)?;
            let blob_start = ctx.in_offset;
            let zran_index = meta.get_zran_index(chunks[chunks.len() - 1].id())?;
            let (ctx, _) = meta.get_zran_context(zran_index)?;
            let blob_end = ctx.in_offset + ctx.in_len as u64;
            (blob_start, blob_end)
        } else if self.is_batch {
            let first_chunk = &chunks[0];
            let last_chunk = &chunks[chunks.len() - 1];

            let mut blob_cci = BlobCCI::new();

            // Get blob meta info iff the chunk is batch chunk.
            if first_chunk.is_batch() || last_chunk.is_batch() {
                blob_cci.set_meta(self.get_blob_meta_info()?)?;
            }

            let blob_start = blob_cci.get_compressed_offset(first_chunk)?;
            let blob_end = blob_cci.get_compressed_end(last_chunk)?;

            (blob_start, blob_end)
        } else {
            let last = chunks.len() - 1;
            (chunks[0].compressed_offset(), chunks[last].compressed_end())
        };

        let size = end - start;
        if end - start > u32::MAX as u64 {
            Err(StorageError::InvalidArgument(
                "requested blob range is too bigger, larger than u32::MAX".to_string(),
            ))
        } else {
            Ok((start, end, size as usize))
        }
    }
}

impl AsRawFd for FileCacheEntry {
    fn as_raw_fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }
}

impl BlobCache for FileCacheEntry {
    fn blob_id(&self) -> &str {
        &self.blob_id
    }

    fn blob_uncompressed_size(&self) -> StorageResult<u64> {
        Ok(self.blob_uncompressed_size)
    }

    fn blob_compressed_size(&self) -> StorageResult<u64> {
        Ok(self.blob_compressed_size)
    }

    fn blob_compressor(&self) -> compress::Algorithm {
        self.blob_info.compressor()
    }

    fn blob_cipher(&self) -> crypt::Algorithm {
        self.blob_info.cipher()
    }

    fn blob_cipher_object(&self) -> Arc<Cipher> {
        self.blob_info.cipher_object()
    }

    fn blob_cipher_context(&self) -> Option<CipherContext> {
        self.blob_info.cipher_context()
    }

    fn blob_digester(&self) -> digest::Algorithm {
        self.blob_info.digester()
    }

    fn is_legacy_stargz(&self) -> bool {
        self.is_legacy_stargz
    }

    fn is_batch(&self) -> bool {
        self.is_batch
    }

    fn is_zran(&self) -> bool {
        self.is_zran
    }

    fn zstd_stream_cursor(&self) -> Option<&Mutex<Option<ZstdStreamCursor>>> {
        Some(&self.zstd_stream_cursor)
    }

    fn need_validation(&self) -> bool {
        self.need_validation
    }

    fn expected_chunk_digest(&self, chunk: &dyn BlobChunkInfo) -> Option<RafsDigest> {
        match &self.bootstrap_digests {
            None => Some(*chunk.chunk_id()),
            Some(table) => table.get(chunk),
        }
    }

    fn report_digest_mismatch(&self, chunk: &dyn BlobChunkInfo) {
        self.metrics.digest_mismatches.inc();
        let seen = self.digest_mismatches.fetch_add(1, Ordering::AcqRel) + 1;
        if seen > DIGEST_MISMATCHES_TO_ESCALATE {
            error!(
                "blob {}: chunk {} fails validation, {seen} mismatches on this blob so far; \
                 its backend data or cache file is corrupt",
                self.blob_id,
                chunk.id()
            );
        } else {
            warn!(
                "blob {}: chunk {} fails validation against its digest",
                self.blob_id,
                chunk.id()
            );
        }
    }

    fn add_chunk_digests(&self, digests: &[Option<ChunkDigestEntry>]) -> StorageResult<()> {
        let Some(table) = &self.bootstrap_digests else {
            return Err(StorageError::Unsupported);
        };
        let count = self.blob_info.chunk_count() as usize;
        if digests.len() != count {
            return Err(StorageError::InvalidData(format!(
                "blob {}: bootstrap names {} chunks, its blob table {}",
                self.blob_id,
                digests.len(),
                count
            )));
        }
        // Compared with the blob meta here when it is already loaded, which needs no backend
        // round trip; every fill compares each chunk's extent again before trusting its digest.
        let loaded = self
            .meta
            .as_ref()
            .and_then(|m| m.meta.lock().unwrap().clone());
        if let Some(meta) = &loaded {
            if meta.get_chunk_count() != count {
                return Err(StorageError::InvalidData(format!(
                    "blob {}: blob table names {count} chunks, the blob meta {}",
                    self.blob_id,
                    meta.get_chunk_count()
                )));
            }
            self.check_chunk_order(meta)?;
        }
        for (index, entry) in digests.iter().enumerate() {
            let Some(meta) = &loaded else { break };
            let Some(entry) = entry else { continue };
            let chunk = meta.get_chunk_info(index);
            if entry.uncompressed_offset != chunk.uncompressed_offset()
                || entry.uncompressed_size != chunk.uncompressed_size()
            {
                return Err(StorageError::InvalidData(format!(
                    "blob {} chunk {index}: bootstrap extent 0x{:x}+0x{:x}, blob meta 0x{:x}+0x{:x}",
                    self.blob_id,
                    entry.uncompressed_offset,
                    entry.uncompressed_size,
                    chunk.uncompressed_offset(),
                    chunk.uncompressed_size()
                )));
            }
        }
        let map = self.chunk_map.as_range_map();
        let is_ready =
            |index: u32| map.is_some_and(|m| !matches!(m.is_range_ready(index, 1), Ok(false)));
        if table.first_replaced(digests, &|_| true).is_none() {
            return table.merge(&self.blob_id, digests, &is_ready);
        }
        table.while_alone(|| {
            // Cached bytes that match the recorded digest under this blob's algorithm show that
            // `digests` contradicts it, which `merge` refuses. Otherwise it was recorded under
            // another algorithm (or the bytes are corrupt), and says nothing about `digests`: no
            // chunk is served before a fill has checked its bytes against the new digest. The
            // bytes stay, so a mount left by an earlier daemon, which may raise no events for
            // them, reads no hole.
            if let Some(map) = map
                && table.is_unused()
                && let Some((entry, known)) = table.first_replaced(digests, &is_ready)
                && !self.cached_data_matches(
                    entry.uncompressed_offset,
                    entry.uncompressed_size as usize,
                    &known,
                )
            {
                info!(
                    "blob {}: cached chunks were checked against digests of another algorithm; \
                     checking them against {} digests as they are read",
                    self.blob_id,
                    self.blob_digester()
                );
                map.forget_ready()?;
            }
            table.merge(&self.blob_id, digests, &is_ready)
        })
    }

    fn reader(&self) -> &dyn BlobReader {
        &*self.reader
    }

    fn get_chunk_map(&self) -> &Arc<dyn ChunkMap> {
        &self.chunk_map
    }

    fn get_chunk_info(&self, chunk_index: u32) -> Option<Arc<dyn BlobChunkInfo>> {
        self.meta
            .as_ref()
            .and_then(|v| v.get_blob_meta())
            .map(|v| BlobMetaChunk::new(chunk_index as usize, &v.state))
    }

    fn get_blob_object(&self) -> Option<&dyn BlobObject> {
        if self.is_get_blob_object_supported {
            Some(self)
        } else {
            None
        }
    }

    fn start_prefetch(&self) -> StorageResult<()> {
        self.prefetch_state.fetch_add(1, Ordering::Release);
        Ok(())
    }

    fn stop_prefetch(&self) -> StorageResult<()> {
        let previous =
            self.prefetch_state
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |val| {
                    val.checked_sub(1)
                });
        match previous {
            Ok(1) => self.workers.flush_pending_prefetch_requests(&self.blob_id),
            // Another mount sharing the blob still prefetches.
            Ok(_) => {}
            Err(_) => warn!("storage: inaccurate prefetch status"),
        }
        Ok(())
    }

    fn is_prefetch_active(&self) -> bool {
        self.prefetch_state.load(Ordering::Acquire) > 0
    }

    fn prefetch(
        &self,
        blob_cache: Arc<dyn BlobCache>,
        prefetches: &[BlobPrefetchRequest],
        bios: &[BlobIoDesc],
    ) -> StorageResult<usize> {
        // Handle blob prefetch request first, it may help performance.
        for req in prefetches {
            let msg =
                AsyncPrefetchMessage::new_blob_prefetch(blob_cache.clone(), req.offset, req.len);
            let _ = self.workers.send_prefetch_message(msg);
        }

        // Then handle fs prefetch
        let max_comp_size = self.prefetch_batch_size();
        let mut bios = bios.to_vec();
        bios.sort_by_key(|entry| entry.chunkinfo.compressed_offset());
        self.metrics.prefetch_unmerged_chunks.add(bios.len() as u64);
        BlobIoMergeState::merge_and_issue(
            &bios,
            max_comp_size,
            max_comp_size >> RAFS_BATCH_SIZE_TO_GAP_SHIFT,
            |req: BlobIoRange| {
                let msg = AsyncPrefetchMessage::new_fs_prefetch(blob_cache.clone(), req);
                let _ = self.workers.send_prefetch_message(msg);
            },
        );

        Ok(0)
    }

    fn prefetch_range(&self, range: &BlobIoRange) -> StorageResult<usize> {
        let mut pending = Vec::with_capacity(range.chunks.len());
        let owner = PendingOwner::new();
        let deadline = self.fill_wait_deadline();
        if !self.chunk_map.is_persist() {
            let mut d_size = 0;
            for c in range.chunks.iter() {
                d_size = std::cmp::max(d_size, c.uncompressed_size() as usize);
            }
            let mut buf = alloc_buf(d_size);

            for c in range.chunks.iter() {
                // Only a chunk this call marked is its to fill: one that is ready, or still in
                // another thread's fill at the deadline, is skipped, never filled or released here.
                if !matches!(
                    self.chunk_map
                        .check_ready_and_mark_pending_until(c.as_ref(), deadline, owner),
                    Ok(false)
                ) {
                    continue;
                }

                // For digested chunk map, we must check whether the cached data is valid because
                // the digested chunk map cannot persist readiness state.
                let d_size = c.uncompressed_size() as usize;
                match self.read_file_cache(c.as_ref(), &mut buf[0..d_size]) {
                    // The cached data is valid, set the chunk as ready.
                    Ok(_v) => self.update_chunk_pending_status(c.as_ref(), true, owner),
                    // The cached data is invalid, queue the chunk for reading from backend.
                    Err(_e) => pending.push(c.clone()),
                }
            }
        } else {
            for c in range.chunks.iter() {
                // As above: fill only the chunks this call marked.
                if matches!(
                    self.chunk_map
                        .check_ready_and_mark_pending_until(c.as_ref(), deadline, owner),
                    Ok(false)
                ) {
                    pending.push(c.clone());
                }
            }
        }

        // Readers of a chunk whose mark nobody clears wait for a fill that never comes.
        let mut marks = PendingMarks::new(
            self.chunk_map.as_ref(),
            pending.iter().map(|c| c.as_ref()).collect(),
            owner,
        );
        let mut total_size = 0;
        let mut start = 0;
        while start < pending.len() {
            marks.resolved = start;
            // Figure out the range with continuous chunk ids, be careful that `end` is inclusive.
            let mut end = start;
            while end < pending.len() - 1 && pending[end + 1].id() == pending[end].id() + 1 {
                end += 1;
            }

            let (blob_offset, _blob_end, blob_size) = self.get_blob_range(&pending[start..=end])?;
            match self.read_chunks_from_backend(blob_offset, blob_size, &pending[start..=end], true)
            {
                Ok(mut bufs) => {
                    total_size += blob_size;
                    if self.is_raw_data {
                        let res = Self::persist_cached_data(
                            &self.file,
                            blob_offset,
                            bufs.compressed_buf(),
                        );
                        for c in pending.iter().take(end + 1).skip(start) {
                            self.update_chunk_persist_status(c.as_ref(), &res, owner);
                        }
                    } else {
                        for (idx, chunk) in pending.iter().enumerate().take(end + 1).skip(start) {
                            marks.resolved = idx;
                            let buf = match bufs.next() {
                                None => {
                                    return Err(StorageError::InvalidData(
                                        "invalid chunk decompressed status".to_string(),
                                    ));
                                }
                                Some(Err(e)) => {
                                    return Err(StorageError::cache_io("decompress a chunk", e));
                                }
                                Some(Ok(v)) => v,
                            };
                            self.backend_served.store(true, Ordering::Release);
                            let _ = self.persist_chunk_data(chunk.as_ref(), &buf, owner);
                        }
                    }
                }
                Err(_e) => {
                    // Clear the pending flag for all chunks in processing.
                    for chunk in &pending[start..=end] {
                        self.update_chunk_pending_status(chunk.as_ref(), false, owner);
                    }
                }
            }

            start = end + 1;
        }
        marks.resolve_all();

        Ok(total_size)
    }

    fn read(&self, iovec: &mut BlobIoVec, buffers: &[FileVolatileSlice]) -> StorageResult<usize> {
        self.metrics.total.inc();
        self.workers.consume_prefetch_budget(iovec.size());

        if iovec.is_empty() {
            Ok(0)
        } else if iovec.len() == 1 {
            let mut state = FileIoMergeState::new();
            let mut cursor = MemSliceCursor::new(buffers);
            let req = BlobIoRange::new(&iovec.bi_vec[0], 1);
            let owner = PendingOwner::new();
            // As in `read_iter`: a failed dispatch leaves none of this read's marks behind, or
            // every later reader of those chunks waits out the fill timeout.
            self.dispatch_one_range(&req, &mut cursor, &mut state, owner)
                .inspect_err(|_e| {
                    for chunk in &req.chunks {
                        self.chunk_map.clear_pending(chunk.as_ref(), owner);
                    }
                })
        } else {
            self.read_iter(&mut iovec.bi_vec, buffers)
        }
    }

    fn get_blob_meta_info(&self) -> StorageResult<Option<Arc<BlobCompressionContextInfo>>> {
        if let Some(meta) = self.meta.as_ref() {
            if let Some(bm) = meta.get_blob_meta() {
                Ok(Some(bm))
            } else {
                Err(StorageError::InvalidState(
                    "failed to get blob meta object for cache file".to_string(),
                ))
            }
        } else {
            Ok(None)
        }
    }

    fn cache_chunk_data(
        &self,
        chunk: &dyn BlobChunkInfo,
        compressed_data: &[u8],
    ) -> StorageResult<bool> {
        // Check if already cached
        if matches!(self.chunk_map.is_ready(chunk), Ok(true)) {
            return Ok(false);
        }

        // Mark as pending (returns true if already ready, false if now pending)
        let owner = PendingOwner::new();
        match self.chunk_map.check_ready_and_mark_pending(chunk, owner) {
            Ok(true) => return Ok(false), // Already ready
            Ok(false) => {}               // Marked pending, proceed
            Err(e) => {
                return Err(StorageError::InvalidState(format!(
                    "failed to mark chunk pending: {:?}",
                    e
                )));
            }
        }

        // All fallible operations are inside this closure so that
        // update_chunk_pending_status is always called on any error path,
        // preventing chunks from being permanently stuck in pending state;
        // the guard covers an unwind.
        let mark = PendingMarks::new(self.chunk_map.as_ref(), vec![chunk], owner);
        let result = (|| -> StorageResult<()> {
            if self.is_raw_data {
                // Cache stores compressed data directly
                Self::persist_cached_data(&self.file, chunk.compressed_offset(), compressed_data)
            } else {
                // Decrypt blob-level encryption if needed
                let decrypted = crypt::decrypt_with_context(
                    compressed_data,
                    &self.blob_cipher_object(),
                    &self.blob_cipher_context(),
                    chunk.is_encrypted(),
                )
                .map_err(|e| {
                    StorageError::InvalidData(format!("failed to decrypt chunk: {:?}", e))
                })?;

                // Decompress if needed
                let mut decompressed;
                let data: &[u8] = if chunk.is_compressed() {
                    decompressed = alloc_buf(chunk.uncompressed_size() as usize);
                    self.decompress_chunk_data(&decrypted, &mut decompressed, true)?;
                    &decompressed
                } else {
                    &decrypted
                };

                // Encrypt for cache-level at-rest encryption if configured
                if !self.is_cache_encrypted {
                    Self::persist_cached_data(&self.file, chunk.uncompressed_offset(), data)
                } else {
                    let (key, iv) = self
                        .cache_cipher_context
                        .generate_cipher_meta(&chunk.chunk_id().data);
                    let mut encrypted = alloc_buf(round_up_usize(data.len(), ENCRYPTION_PAGE_SIZE));
                    let mut pos = 0;
                    while pos < data.len() {
                        let mut s_buf;
                        let block = if pos + ENCRYPTION_PAGE_SIZE > data.len() {
                            s_buf = data[pos..].to_vec();
                            s_buf.resize(ENCRYPTION_PAGE_SIZE, 0);
                            &s_buf
                        } else {
                            &data[pos..pos + ENCRYPTION_PAGE_SIZE]
                        };
                        let enc = self
                            .cache_cipher_object
                            .encrypt(key, Some(&iv), block)
                            .map_err(|e| {
                                StorageError::InvalidData(format!(
                                    "cache encryption failed: {:?}",
                                    e
                                ))
                            })?;
                        encrypted[pos..pos + ENCRYPTION_PAGE_SIZE].copy_from_slice(enc.as_ref());
                        pos += ENCRYPTION_PAGE_SIZE;
                    }
                    Self::persist_cached_data(&self.file, chunk.uncompressed_offset(), &encrypted)
                }
            }
        })();

        mark.resolve_all();
        self.update_chunk_persist_status(chunk, &result, owner);
        result.map(|_| true)
    }
}

impl BlobObject for FileCacheEntry {
    fn base_offset(&self) -> u64 {
        0
    }

    fn is_all_data_ready(&self) -> bool {
        // Assume data from tar file is always ready.
        if self.is_tarfs {
            true
        } else if let Some(b) = self.chunk_map.as_range_map() {
            b.is_range_all_ready()
        } else {
            false
        }
    }

    fn is_data_verified(&self) -> bool {
        self.bootstrap_digests.is_some()
            && match (self.chunk_map.as_range_map(), self.data_stamp()) {
                (Some(map), Ok(stamp)) => map.is_verified(stamp),
                _ => false,
            }
    }

    fn is_served_data_verified(&self) -> bool {
        self.bootstrap_digests.is_some()
            && self.need_validation
            && (self.is_data_verified()
                || self
                    .chunk_map
                    .as_range_map()
                    .is_some_and(|map| map.is_none_ready()))
    }

    fn verify_ready_chunks(
        &self,
        stop: &dyn Fn() -> bool,
        on_mismatch: &mut dyn FnMut(&dyn BlobChunkInfo) -> StorageResult<bool>,
    ) -> StorageResult<bool> {
        if self.bootstrap_digests.is_none() || !self.need_validation {
            return Err(StorageError::Unsupported);
        }
        let map = self
            .chunk_map
            .as_range_map()
            .ok_or(StorageError::Unsupported)?;
        let meta = self.get_blob_meta_info()?.ok_or_else(|| {
            StorageError::InvalidState(format!("blob {} has no chunk table", self.blob_id))
        })?;
        let mut complete = true;
        let mut buf = Vec::new();
        for index in 0..meta.get_chunk_count() {
            if stop() {
                return Ok(false);
            }
            if !map.is_range_ready(index as u32, 1)? {
                continue;
            }
            let chunk = meta.get_chunk_info(index);
            // A chunk without a digest here is left alone rather than discarded on no evidence,
            // and keeps the file unverified: the verified stamp outlives this daemon, and a later
            // bootstrap may reference the chunk and then trust the stamp without checking it.
            if self.expected_chunk_digest(chunk.as_ref()).is_none() {
                complete = false;
                continue;
            }
            buf.resize(chunk.uncompressed_size() as usize, 0);
            std::os::unix::fs::FileExt::read_exact_at(
                self.file.as_ref(),
                &mut buf,
                chunk.uncompressed_offset(),
            )
            .map_err(|e| StorageError::cache_io("read a cached chunk to verify it", e))?;
            if self.validate_chunk_data(chunk.as_ref(), &buf).is_err()
                && !on_mismatch(chunk.as_ref())?
            {
                self.metrics.unrevoked_chunks.inc();
                error!(
                    "blob {}: cached chunk {index} fails validation and cannot be revoked; it \
                     stays served until the blob is mounted again",
                    self.blob_id
                );
                complete = false;
            }
        }
        if complete {
            map.set_verified(Some(self.data_stamp()?))?;
        } else {
            map.set_verified(None)?;
        }
        Ok(complete)
    }

    fn revoke_chunk(&self, chunk_index: u32) -> StorageResult<()> {
        let map = self
            .chunk_map
            .as_range_map()
            .ok_or(StorageError::Unsupported)?;
        let chunk = self.get_chunk_info(chunk_index).ok_or_else(|| {
            StorageError::InvalidState(format!("blob {} has no chunk table", self.blob_id))
        })?;
        map.revoke(chunk_index, &mut || {
            punch_hole(
                &self.file,
                chunk.uncompressed_offset(),
                chunk.uncompressed_size() as u64,
            )
            .map_err(|e| StorageError::cache_io("punch a revoked chunk out of the cache file", e))
        })?;
        self.update_data_stamp();
        Ok(())
    }

    fn seal(&self) -> StorageResult<()> {
        if self.bootstrap_digests.is_none() {
            return Err(StorageError::Unsupported);
        }
        let map = self
            .chunk_map
            .as_range_map()
            .ok_or(StorageError::Unsupported)?;
        map.seal(&mut || {
            self.file
                .sync_data()
                .map_err(|e| StorageError::cache_io("flush the blob data file", e))?;
            let (ctime, stamp) = data_file_times(&self.file)?;
            // Concurrent fills may have stored their stamps out of order; a change time no
            // write of this entry saw means another writer, whose bytes nobody checked.
            Ok((ctime == self.own_ctime.load(Ordering::Acquire)).then_some(stamp))
        })?;
        Ok(())
    }

    fn reset_data_ready(&self) -> StorageResult<()> {
        // A tarfs blob is the tar itself rather than a populated cache; there is no readiness
        // bookkeeping to revoke and nothing that could be re-fetched.
        if self.is_tarfs {
            return Err(StorageError::Unsupported);
        }
        // `as_range_map` only resolves for `BlobStateMap<IndexedChunkMap, _>`. A legacy RAFS v5
        // blob on the `DigestedChunkMap` fallback yields `None` and so reports "unsupported"
        // rather than silently doing nothing — which is the direction that keeps callers safe,
        // since a caller that cannot revoke readiness must not discard the data either.
        match self.chunk_map.as_range_map() {
            Some(b) => b.reset_range_ready(),
            None => Err(StorageError::Unsupported),
        }
    }

    fn fetch_range_compressed(&self, offset: u64, size: u64, prefetch: bool) -> StorageResult<()> {
        // Assume data from tar file is always ready.
        if self.is_tarfs {
            return Ok(());
        }

        let meta = self
            .meta
            .as_ref()
            .ok_or_else(|| StorageError::InvalidState("blob meta is not available".to_string()))?;
        let meta = meta
            .get_blob_meta()
            .ok_or_else(|| StorageError::InvalidState("blob meta is not loaded".to_string()))?;
        let mut chunks =
            meta.get_chunks_compressed(offset, size, self.prefetch_batch_size(), prefetch)?;
        if !chunks.is_empty() {
            if let Some(meta) = self.get_blob_meta_info()? {
                chunks = self.strip_ready_chunks(meta, None, chunks);
            }
        } else {
            return Err(StorageError::InvalidArgument(format!(
                "fetch_range_compressed offset 0x{:x}, size 0x{:x}",
                offset, size
            )));
        }
        if chunks.is_empty() {
            Ok(())
        } else {
            self.do_fetch_chunks(&chunks, true).map(|_| ())
        }
    }

    fn fetch_range_uncompressed(&self, offset: u64, size: u64) -> StorageResult<FillOutcome> {
        // Assume data from tar file is always ready.
        if self.is_tarfs {
            return Ok(FillOutcome::Ready);
        }

        let meta = self
            .meta
            .as_ref()
            .ok_or_else(|| StorageError::InvalidState("blob meta is not available".to_string()))?;
        let meta = meta
            .get_blob_meta()
            .ok_or_else(|| StorageError::InvalidState("blob meta is not loaded".to_string()))?;
        let mut chunks = meta.get_chunks_uncompressed(offset, size, self.user_io_batch_size())?;
        let end = offset + size;
        // The kernel reads by offset and the fill validates by chunk: each chunk filled must be
        // the only one covering its bytes, or a file using another chunk over the same bytes
        // would be served data validated against a digest it does not name.
        if self.bootstrap_digests.is_some() {
            for c in &chunks {
                self.check_chunk_alone(&meta, c.as_ref())?;
            }
        }
        // A requested chunk a bootstrap references but without a digest could never be filled,
        // and allowing the read would serve its hole. Unreferenced chunks stay unfilled, inside
        // the request too: a large page or a readahead window spans them next to referenced
        // ones, and no file data is read from them (`is_unreferenced`).
        let mut requested = chunks.iter().filter(|c| {
            c.uncompressed_offset() < end
                && c.uncompressed_end() > offset
                && !self.is_unreferenced(c.as_ref())
        });
        if let Some(c) = requested
            .clone()
            .find(|c| self.expected_chunk_digest(c.as_ref()).is_none())
        {
            return Err(StorageError::InvalidData(format!(
                "blob {} chunk {} has no digest to validate it against",
                self.blob_id,
                c.id()
            )));
        }
        // The chunks behind the request only widen a fetch it needs anyway: a reader of cached
        // data must neither wait for them nor fail with them.
        if requested.all(|c| matches!(self.chunk_map.is_ready(c.as_ref()), Ok(true))) {
            return Ok(FillOutcome::Ready);
        }
        if let Some(meta) = self.get_blob_meta_info()? {
            chunks = self.strip_ready_chunks(meta, None, chunks);
        }
        if chunks.is_empty() {
            Ok(FillOutcome::Ready)
        } else {
            self.do_fetch_chunks(&chunks, false)
        }
    }

    fn prefetch_chunks(&self, range: &BlobIoRange) -> StorageResult<()> {
        // Assume data from tar file is always ready.
        if self.is_tarfs {
            return Ok(());
        }

        let chunks_extended;
        let mut chunks = &range.chunks;
        if let Some(v) = self.extend_pending_chunks(chunks, self.prefetch_batch_size())? {
            chunks_extended = v;
            chunks = &chunks_extended;
        }

        let mut start = 0;
        while start < chunks.len() {
            // Figure out the range with continuous chunk ids, be careful that `end` is inclusive.
            let mut end = start;
            while end < chunks.len() - 1 && chunks[end + 1].id() == chunks[end].id() + 1 {
                end += 1;
            }
            self.do_fetch_chunks(&chunks[start..=end], true)?;
            start = end + 1;
        }

        Ok(())
    }
}

/// What a fill that claimed none of the `count` chunks from `start` did: nothing when they are
/// all ready, or wait for the fills of others that hold them.
fn unclaimed_outcome(
    bitmap: &dyn RangeMap<I = u32>,
    start: u32,
    count: u32,
) -> StorageResult<FillOutcome> {
    Ok(if bitmap.is_range_ready(start, count)? {
        FillOutcome::Ready
    } else {
        FillOutcome::Waited
    })
}

impl FileCacheEntry {
    /// Fetch `chunks`, which have consecutive indexes. With bootstrap digests, chunks no
    /// bootstrap references are left out: they would fail validation, and a fill must not fail
    /// over chunks a batch only added around the requested ones.
    fn do_fetch_chunks(
        &self,
        chunks: &[Arc<dyn BlobChunkInfo>],
        prefetch: bool,
    ) -> StorageResult<FillOutcome> {
        if self.bootstrap_digests.is_none() {
            return self.fetch_chunk_run(chunks, prefetch);
        }
        let mut outcome = FillOutcome::Ready;
        for run in chunks.split(|c| self.expected_chunk_digest(c.as_ref()).is_none()) {
            if !run.is_empty() {
                outcome = outcome.and(self.fetch_chunk_run(run, prefetch)?);
            }
        }
        Ok(outcome)
    }

    fn fetch_chunk_run(
        &self,
        chunks: &[Arc<dyn BlobChunkInfo>],
        prefetch: bool,
    ) -> StorageResult<FillOutcome> {
        // Validate input parameters.
        assert!(!chunks.is_empty());

        // Get chunks not ready yet, also marking them as in-flight.
        let bitmap = self.chunk_map.as_range_map().ok_or_else(|| {
            StorageError::InvalidState("invalid chunk_map for do_fetch_chunks()".to_string())
        })?;
        let chunk_index = chunks[0].id();
        let count = chunks.len() as u32;
        let owner = PendingOwner::new();
        let pending = match bitmap.check_range_ready_and_mark_pending(chunk_index, count, owner)? {
            None => return unclaimed_outcome(bitmap, chunk_index, count),
            Some(v) => v,
        };

        // Whichever way this returns or unwinds, the chunks it marked and did not resolve are
        // cleared, or every later read of them waits out the in-flight timeout and fails.
        let mut status = PendingChunks {
            bitmap,
            chunks,
            pending: vec![false; count as usize],
            owner,
        };
        for chunk_id in pending.iter() {
            status.pending[(*chunk_id - chunk_index) as usize] = true;
        }
        // Chunks this call claimed are its own fill.
        let mut outcome = if pending.is_empty() {
            unclaimed_outcome(bitmap, chunk_index, count)?
        } else {
            FillOutcome::Filled { bytes: 0 }
        };
        if self.bootstrap_digests.is_some() {
            // Before anything is fetched; fails the fill, its errno intact, if the map cannot
            // record that it is unsealed. Each ready bit checks again.
            bitmap.mark_unsealed()?;
        }
        if self.bootstrap_digests.is_some() && bitmap.is_rechecking() {
            for (chunk, pending) in chunks.iter().zip(status.pending.iter_mut()) {
                if *pending && self.cached_chunk_is_intact(chunk.as_ref()) {
                    self.update_chunk_pending_status(chunk.as_ref(), true, owner);
                    *pending = false;
                }
            }
        }
        for (chunk, pending) in chunks.iter().zip(status.pending.iter_mut()) {
            if *pending && self.borrow_chunk(chunk.as_ref(), owner).is_some() {
                *pending = false;
            }
        }
        let (start_idx, end_idx) = (
            status.pending.iter().position(|p| *p).unwrap_or(usize::MAX),
            status.pending.iter().rposition(|p| *p).unwrap_or(0),
        );

        if start_idx <= end_idx {
            let start_chunk = &chunks[start_idx];
            let end_chunk = &chunks[end_idx];
            let (blob_offset, blob_end, blob_size) =
                self.get_blob_range(&chunks[start_idx..=end_idx])?;
            trace!(
                "fetch data range {:x}-{:x} for chunk {}-{} from blob {:x}",
                blob_offset,
                blob_end,
                start_chunk.id(),
                end_chunk.id(),
                chunks[0].blob_index()
            );

            match self.read_chunks_from_backend(
                blob_offset,
                blob_size,
                &chunks[start_idx..=end_idx],
                prefetch,
            ) {
                Ok(mut bufs) => {
                    if self.is_raw_data {
                        let res = Self::persist_cached_data(
                            &self.file,
                            blob_offset,
                            bufs.compressed_buf(),
                        );
                        for (chunk, pending) in chunks[start_idx..=end_idx]
                            .iter()
                            .zip(&mut status.pending[start_idx..=end_idx])
                        {
                            // Read from the backend whether this call claimed it or not.
                            outcome = outcome.and(FillOutcome::Filled {
                                bytes: chunk.uncompressed_size() as u64,
                            });
                            if *pending {
                                self.update_chunk_persist_status(chunk.as_ref(), &res, owner);
                                *pending = false;
                            }
                        }
                    } else {
                        for (chunk, pending) in chunks[start_idx..=end_idx]
                            .iter()
                            .zip(&mut status.pending[start_idx..=end_idx])
                        {
                            let mut buf = match bufs.next() {
                                None => {
                                    return Err(StorageError::InvalidData(
                                        "invalid chunk decompressed status".to_string(),
                                    ));
                                }
                                Some(Err(e)) => {
                                    return Err(StorageError::cache_io("decompress a chunk", e));
                                }
                                Some(Ok(v)) => v,
                            };
                            self.backend_served.store(true, Ordering::Release);
                            // Decoded from the backend whether this call claimed it or not.
                            outcome = outcome.and(FillOutcome::Filled {
                                bytes: chunk.uncompressed_size() as u64,
                            });

                            if *pending {
                                if self.dio_enabled {
                                    self.adjust_buffer_for_dio(&mut buf)
                                }
                                let _ =
                                    self.persist_chunk_data(chunk.as_ref(), buf.as_ref(), owner);
                                *pending = false;
                            }
                        }
                    }
                }
                Err(e) => return Err(e),
            }
        }

        // One deadline for every wait on other threads' fills below.
        let deadline = self.fill_wait_deadline();
        if !bitmap.wait_for_range_ready_until(chunk_index, count, deadline)? {
            if prefetch {
                return Err(StorageError::InvalidData(format!(
                    "failed to prefetch data from storage backend for chunk {}/{}",
                    chunk_index, count
                )));
            }

            // On demand, fetch the chunks whose fill by another thread failed.
            for chunk in chunks {
                match self.chunk_map.check_ready_and_mark_pending_until(
                    chunk.as_ref(),
                    deadline,
                    owner,
                ) {
                    Err(e) => return Err(e),
                    Ok(true) => {}
                    Ok(false) => {
                        info!("retry for failed chunk, {}", chunk.id());
                        let mark =
                            PendingMarks::new(self.chunk_map.as_ref(), vec![chunk.as_ref()], owner);
                        let mut buf = alloc_buf(chunk.uncompressed_size() as usize);
                        self.read_chunk_from_backend(chunk.as_ref(), &mut buf)?;
                        self.backend_served.store(true, Ordering::Release);
                        if self.dio_enabled {
                            self.adjust_buffer_for_dio(&mut buf)
                        }
                        // Terminal path: this chunk's fill already failed once and
                        // was re-read from the backend. If the cache write
                        // fails again (ENOSPC, EDQUOT, I/O error), the range
                        // cannot be materialized — propagate so the fanotify
                        // handler denies the read instead of allowing zeros.
                        // `persist_chunk_data` resolves the mark either way.
                        let res = self.persist_chunk_data(chunk.as_ref(), &buf, owner);
                        mark.resolve_all();
                        res?;
                        outcome = outcome.and(FillOutcome::Filled {
                            bytes: chunk.uncompressed_size() as u64,
                        });
                    }
                }
            }
        }

        Ok(outcome)
    }

    /// Fill `chunk`, which `owner` marked pending, from a lender's cache file of this blob,
    /// if one holds bytes matching this cache's own digest for it. `None` leaves the mark as it
    /// was; otherwise the mark is resolved and the result says whether the chunk is ready.
    fn borrow_chunk(&self, chunk: &dyn BlobChunkInfo, owner: PendingOwner) -> Option<bool> {
        if self.lenders.is_empty()
            || self.is_raw_data
            || self.is_cache_encrypted
            || !self.backend_served.load(Ordering::Acquire)
        {
            return None;
        }
        // Chunks from a blob meta without inlined digests carry the default one, which no data
        // matches: trying it would only strike good lenders.
        let digest = self
            .expected_chunk_digest(chunk)
            .filter(|d| *d != RafsDigest::default())?;
        let offset = chunk.uncompressed_offset();
        let size = chunk.uncompressed_size() as usize;
        let mut buf = alloc_buf(size);
        for lender in &self.lenders {
            let Some(file) = lender.file() else {
                continue;
            };
            if !has_data(&file, offset, size as u64)
                || std::os::unix::fs::FileExt::read_exact_at(file.as_ref(), &mut buf, offset)
                    .is_err()
            {
                continue;
            }
            if !crate::utils::check_hash(&buf, &digest, self.blob_digester()) {
                if lender.strike() {
                    warn!(
                        "blob {}: no longer borrowing from {}, whose data fails validation",
                        self.blob_id,
                        lender.path().display()
                    );
                }
                continue;
            }
            if self.dio_enabled {
                self.adjust_buffer_for_dio(&mut buf);
            }
            let ready = self.persist_chunk_data(chunk, &buf, owner).is_ok();
            if ready {
                count_borrowed(size as u64);
                debug!(
                    "blob {}: borrowed chunk {} from {}",
                    self.blob_id,
                    chunk.id(),
                    lender.path().display()
                );
            }
            #[cfg(test)]
            if !ready && let Some(hook) = self.after_failed_borrow.lock().unwrap().as_ref() {
                hook();
            }
            return Some(ready);
        }
        None
    }

    /// Whether the bytes the data file already holds at `chunk`'s extent match the digest a
    /// bootstrap gives it, so a chunk the map forgot can be marked ready without fetching it. A
    /// chunk without a digest, or an extent that is all hole, is fetched.
    fn cached_chunk_is_intact(&self, chunk: &dyn BlobChunkInfo) -> bool {
        if self.is_raw_data || self.is_cache_encrypted || !self.need_validation {
            return false;
        }
        let Some(digest) = self.expected_chunk_digest(chunk) else {
            return false;
        };
        let intact = self.cached_data_matches(
            chunk.uncompressed_offset(),
            chunk.uncompressed_size() as usize,
            &digest,
        );
        debug!(
            "blob {}: rechecked cached chunk {}: {}",
            self.blob_id,
            chunk.id(),
            if intact { "intact" } else { "refetching" }
        );
        intact
    }

    /// Whether the `size` bytes the data file holds at `offset` match `digest`; never for a range
    /// that is all hole.
    fn cached_data_matches(&self, offset: u64, size: usize, digest: &RafsDigest) -> bool {
        // The extent may be an untrusted bootstrap's, not yet compared with the blob meta.
        if size as u64 > RAFS_MAX_CHUNK_SIZE {
            return false;
        }
        #[cfg(target_os = "linux")]
        {
            // SAFETY: `lseek` only takes integers; the file is open for the call.
            let data = unsafe {
                libc::lseek(
                    self.file.as_raw_fd(),
                    offset as libc::off_t,
                    libc::SEEK_DATA,
                )
            };
            if data < 0 || data as u64 >= offset + size as u64 {
                return false;
            }
        }
        let mut buf = alloc_buf(size);
        if std::os::unix::fs::FileExt::read_exact_at(self.file.as_ref(), buf.as_mut_slice(), offset)
            .is_err()
        {
            return false;
        }
        crate::utils::check_hash(buf.as_slice(), digest, self.blob_digester())
    }

    fn adjust_buffer_for_dio(&self, buf: &mut AlignedBuf) {
        assert_eq!(buf.capacity() % 0x1000, 0);
        if buf.len() != buf.capacity() {
            // Padding with 0 for direct IO.
            buf.resize(buf.capacity(), 0);
        }
    }
}

impl FileCacheEntry {
    // There are some assumption applied to the `bios` passed to `read_iter()`.
    // - The blob address of chunks in `bios` are continuous.
    // - There is at most one user io request in the `bios`.
    // - The user io request may not be aligned on chunk boundary.
    // - The user io request may partially consume data from the first and last chunk of user io
    //   request.
    // - Optionally there may be some prefetch/read amplify requests following the user io request.
    // - The optional prefetch/read amplify requests may be silently dropped.
    fn read_iter(
        &self,
        bios: &mut [BlobIoDesc],
        buffers: &[FileVolatileSlice],
    ) -> StorageResult<usize> {
        // Every mark this read makes, and every one it clears.
        let owner = PendingOwner::new();
        // Merge requests with continuous blob addresses.
        let requests = self
            .merge_requests_for_user(bios, self.user_io_batch_size())
            .ok_or_else(|| {
                for bio in bios.iter() {
                    self.update_chunk_pending_status(&bio.chunkinfo, false, owner);
                }
                StorageError::InvalidArgument("Empty bios list".to_string())
            })?;

        let mut state = FileIoMergeState::new();
        let mut cursor = MemSliceCursor::new(buffers);
        let mut total_read: usize = 0;
        for (idx, req) in requests.iter().enumerate() {
            total_read += self
                .dispatch_one_range(req, &mut cursor, &mut state, owner)
                .inspect_err(|_e| {
                    for req in requests.iter().skip(idx) {
                        for chunk in req.chunks.iter() {
                            self.update_chunk_pending_status(chunk.as_ref(), false, owner);
                        }
                    }
                })?;
            state.reset();
        }

        Ok(total_read)
    }

    fn dispatch_one_range(
        &self,
        req: &BlobIoRange,
        cursor: &mut MemSliceCursor,
        state: &mut FileIoMergeState,
        owner: PendingOwner,
    ) -> StorageResult<usize> {
        let mut total_read: usize = 0;

        trace!("dispatch single io range {:?}", req);
        let mut blob_cci = BlobCCI::new();
        let deadline = self.fill_wait_deadline();
        for (i, chunk) in req.chunks.iter().enumerate() {
            // The reassignment lives behind `dedup` (a default feature, but disableable —
            // e.g. clib's feature set), so the `mut` is unused in some builds only.
            #[cfg_attr(not(feature = "dedup"), allow(unused_mut))]
            let mut is_ready = match self.chunk_map.check_ready_and_mark_pending_until(
                chunk.as_ref(),
                deadline,
                owner,
            ) {
                Ok(true) => true,
                Ok(false) => match self.borrow_chunk(chunk.as_ref(), owner) {
                    None => false,
                    Some(true) => true,
                    // The failed write cleared the mark this read held: take it again.
                    Some(false) => match self.chunk_map.check_ready_and_mark_pending_until(
                        chunk.as_ref(),
                        deadline,
                        owner,
                    ) {
                        Ok(ready) => ready,
                        Err(StorageError::Timeout) => false,
                        Err(e) => return Err(StorageError::InvalidArgument(e.to_string())),
                    },
                },
                Err(StorageError::Timeout) => false, // Retry if waiting for inflight IO timeouts
                Err(e) => return Err(StorageError::InvalidArgument(e.to_string())),
            };

            #[cfg(feature = "dedup")]
            if !is_ready && let Some(mgr) = self.cas_mgr.as_ref() {
                is_ready = mgr.dedup_chunk(&self.blob_info, chunk.deref(), &self.file);
                if is_ready {
                    self.update_chunk_pending_status(chunk.deref(), true, owner);
                }
            }
            // Directly read chunk data from file cache into user buffer iff:
            // - the chunk is ready in the file cache
            // - data in the file cache is plaintext.
            // - data validation is disabled
            if is_ready && !self.is_raw_data && !self.is_cache_encrypted && !self.need_validation()
            {
                // Internal IO should not be committed to local cache region, just
                // commit this region without pushing any chunk to avoid discontinuous
                // chunks in a region.
                if req.tags[i].is_user_io() {
                    state.push(
                        RegionType::CacheFast,
                        chunk.uncompressed_offset(),
                        chunk.uncompressed_size(),
                        chunk.uncompressed_offset(),
                        req.tags[i].clone(),
                        None,
                    )?;
                } else {
                    state.commit()
                }
            } else if !self.is_direct_chunkmap || is_ready {
                // Case to try loading data from cache
                // - chunk is ready but data validation is needed.
                // - direct chunk map is not used, so there may be data in the file cache but
                //   the readiness flag has been lost.
                if req.tags[i].is_user_io() {
                    state.push(
                        RegionType::CacheSlow,
                        chunk.uncompressed_offset(),
                        chunk.uncompressed_size(),
                        chunk.uncompressed_offset(),
                        req.tags[i].clone(),
                        Some(req.chunks[i].clone()),
                    )?;
                } else {
                    state.commit();
                    // On slow path, don't try to handle internal(read amplification) IO.
                    if !is_ready {
                        self.chunk_map.clear_pending(chunk.as_ref(), owner);
                    }
                }
            } else {
                let tag = if let BlobIoTag::User(ref s) = req.tags[i] {
                    BlobIoTag::User(s.clone())
                } else {
                    BlobIoTag::Internal
                };

                // Lazy load blob meta info if needed.
                if chunk.is_batch() && blob_cci.is_none() {
                    blob_cci.set_meta(self.get_blob_meta_info()?)?;
                }

                let (start, len) = blob_cci.get_compressed_info(chunk)?;

                // NOTE: Only this request region can read more chunks from backend with user io.
                state.push(
                    RegionType::Backend,
                    start,
                    len,
                    chunk.uncompressed_offset(),
                    tag,
                    Some(chunk.clone()),
                )?;
            }
        }

        for r in &state.regions {
            use RegionType::*;

            total_read += match r.r#type {
                CacheFast => self.dispatch_cache_fast(cursor, r)?,
                CacheSlow => self.dispatch_cache_slow(cursor, r, owner)?,
                Backend => self.dispatch_backend(cursor, r, owner)?,
            }
        }

        Ok(total_read)
    }

    // Directly read data requested by user from the file cache into the user memory buffer.
    fn dispatch_cache_fast(
        &self,
        cursor: &mut MemSliceCursor,
        region: &Region,
    ) -> StorageResult<usize> {
        let offset = region.blob_address + region.seg.offset as u64;
        let size = region.seg.len as usize;
        let mut iovec = cursor.consume(size);

        self.metrics.partial_hits.inc();
        readv(self.file.as_raw_fd(), &mut iovec, offset)
            .map_err(|e| StorageError::cache_io("readv the cache file", e))
    }

    // Try to read data from blob cache and validate it, fallback to storage backend.
    fn dispatch_cache_slow(
        &self,
        cursor: &mut MemSliceCursor,
        region: &Region,
        owner: PendingOwner,
    ) -> StorageResult<usize> {
        let mut total_read = 0;

        for (i, c) in region.chunks.iter().enumerate() {
            let user_offset = if i == 0 { region.seg.offset } else { 0 };
            let size = std::cmp::min(
                c.uncompressed_size() - user_offset,
                region.seg.len - total_read as u32,
            );
            total_read += self.read_single_chunk(c.clone(), user_offset, size, cursor, owner)?;
        }

        Ok(total_read)
    }

    fn dispatch_backend(
        &self,
        mem_cursor: &mut MemSliceCursor,
        r: &Region,
        owner: PendingOwner,
    ) -> StorageResult<usize> {
        let mut region = r;
        debug!(
            "{} try to read {} bytes of {} chunks from backend",
            std::thread::current().name().unwrap_or_default(),
            region.blob_len,
            region.chunks.len()
        );

        if region.chunks.is_empty() {
            return Ok(0);
        } else if !region.has_user_io() {
            debug!("No user data");
            for c in &region.chunks {
                self.chunk_map.clear_pending(c.as_ref(), owner);
            }
            return Ok(0);
        }
        if region.chunks.len() > 1 {
            let mut blob_cci = BlobCCI::new();
            // Validate the chunk order.
            for idx in 0..region.chunks.len() - 1 {
                let pre_chunk = &region.chunks[idx];
                let next_chunk = &region.chunks[idx + 1];

                // Lazy load blob meta info if needed.
                if (pre_chunk.is_batch() || next_chunk.is_batch()) && blob_cci.is_none() {
                    blob_cci.set_meta(self.get_blob_meta_info()?)?;
                }

                let (pre_offset, pre_size) = blob_cci.get_compressed_info(pre_chunk)?;
                let end = pre_offset + pre_size as u64;

                let start = blob_cci.get_compressed_offset(next_chunk)?;

                assert!(end <= start);
                assert!(start - end <= self.user_io_batch_size() >> RAFS_BATCH_SIZE_TO_GAP_SHIFT);
                assert!(region.chunks[idx].id() < region.chunks[idx + 1].id());
            }
        }

        // Try to extend requests.
        let mut region_hold;
        if let Some(v) = self.extend_pending_chunks(&region.chunks, self.user_io_batch_size())?
            && v.len() > r.chunks.len()
        {
            let mut tag_set = HashSet::new();
            for (idx, chunk) in region.chunks.iter().enumerate() {
                if region.tags[idx] {
                    tag_set.insert(chunk.id());
                }
            }

            region_hold = Region::with(self, region, v)?;
            for (idx, c) in region_hold.chunks.iter().enumerate() {
                if tag_set.contains(&c.id()) {
                    region_hold.tags[idx] = true;
                }
            }
            region = &region_hold;
            trace!(
                "extended blob request from 0x{:x}/0x{:x} to 0x{:x}/0x{:x} with {} chunks",
                r.blob_address,
                r.blob_len,
                region_hold.blob_address,
                region_hold.blob_len,
                region_hold.chunks.len(),
            );
        }

        if self.is_zran() {
            let mut r = region.clone();
            let (blob_offset, _blob_end, blob_size) = self.get_blob_range(&r.chunks)?;
            r.blob_address = blob_offset;
            r.blob_len = blob_size as u32;
            region_hold = r;
            region = &region_hold;
        }

        let bufs = self
            .read_chunks_from_backend(
                region.blob_address,
                region.blob_len as usize,
                &region.chunks,
                false,
            )
            .inspect_err(|_e| {
                for c in &region.chunks {
                    self.chunk_map.clear_pending(c.as_ref(), owner);
                }
            })?;

        if self.is_raw_data {
            let res =
                Self::persist_cached_data(&self.file, region.blob_address, bufs.compressed_buf());
            for chunk in region.chunks.iter() {
                self.update_chunk_persist_status(chunk.as_ref(), &res, owner);
            }
            res?;
        }

        let mut chunk_buffers = Vec::with_capacity(region.chunks.len());
        let mut buffer_holder = Vec::with_capacity(region.chunks.len());
        for (i, v) in bufs.enumerate() {
            let d =
                Arc::new(DataBuffer::Allocated(v.map_err(|e| {
                    StorageError::cache_io("allocate a chunk buffer", e)
                })?));
            self.backend_served.store(true, Ordering::Release);
            if region.tags[i] {
                buffer_holder.push(d.clone());
            }
            if !self.is_raw_data {
                self.delay_persist_chunk_data(region.chunks[i].clone(), d, owner);
            }
        }
        for d in buffer_holder.iter() {
            chunk_buffers.push(d.as_ref().slice());
        }

        let total_read = copyv(
            &chunk_buffers,
            mem_cursor.mem_slice,
            region.seg.offset as usize,
            region.seg.len as usize,
            mem_cursor.index,
            mem_cursor.offset,
        )
        .map(|(n, _)| n)
        .map_err(|e| {
            error!("failed to copy from chunk buf to buf: {:?}", e);
            StorageError::InvalidData(e.to_string())
        })?;
        mem_cursor.move_cursor(total_read);

        Ok(total_read)
    }

    // Called with chunk in READY or PENDING state, exit with chunk set to READY or PENDING cleared.
    fn read_single_chunk(
        &self,
        chunk: Arc<dyn BlobChunkInfo>,
        user_offset: u32,
        size: u32,
        mem_cursor: &mut MemSliceCursor,
        owner: PendingOwner,
    ) -> StorageResult<usize> {
        trace!(
            "read_single_chunk {:x}:{:x}:{:x}/@{}",
            chunk.compressed_offset(),
            user_offset,
            size,
            chunk.blob_index()
        );

        let buffer_holder;
        let d_size = chunk.uncompressed_size() as usize;
        let mut d = DataBuffer::Allocated(alloc_buf(d_size));

        // Try to read and validate data from cache if:
        // - it's an stargz image and the chunk is ready.
        // - chunk data validation is enabled.
        // - digested or dummy chunk map is used.
        let is_ready = self.chunk_map.is_ready(chunk.as_ref())?;
        let try_cache = is_ready || !self.is_direct_chunkmap;
        let buffer = if try_cache && self.read_file_cache(chunk.as_ref(), d.mut_slice()).is_ok() {
            self.metrics.whole_hits.inc();
            // Unowned on purpose: the cached bytes just read back are valid, so any mark standing
            // is resolved, and its waiters find the chunk ready.
            self.chunk_map.set_ready_and_clear_pending(chunk.as_ref())?;
            // Increment the entries_count metric when recovering a chunk from cache
            self.metrics.entries_count.inc();
            trace!(
                "recover blob cache {} {} offset {} size {}",
                chunk.id(),
                d_size,
                user_offset,
                size,
            );
            &d
        } else {
            let c = self
                .read_chunk_from_backend(chunk.as_ref(), d.mut_slice())
                .inspect_err(|_e| {
                    self.chunk_map.clear_pending(chunk.as_ref(), owner);
                })?;
            self.backend_served.store(true, Ordering::Release);
            if self.is_raw_data {
                match c {
                    Some(v) => {
                        let buf = Arc::new(DataBuffer::Allocated(v));
                        self.delay_persist_chunk_data(chunk.clone(), buf, owner);
                        &d
                    }
                    None => {
                        buffer_holder = Arc::new(d.convert_to_owned_buffer());
                        self.delay_persist_chunk_data(chunk.clone(), buffer_holder.clone(), owner);
                        buffer_holder.as_ref()
                    }
                }
            } else {
                buffer_holder = Arc::new(d.convert_to_owned_buffer());
                self.delay_persist_chunk_data(chunk.clone(), buffer_holder.clone(), owner);
                buffer_holder.as_ref()
            }
        };

        let dst_buffers = mem_cursor.inner_slice();
        let read_size = copyv(
            &[buffer.slice()],
            dst_buffers,
            user_offset as usize,
            size as usize,
            mem_cursor.index,
            mem_cursor.offset,
        )
        .map(|r| r.0)
        .map_err(|e| {
            error!("failed to copy from chunk buf to buf: {:?}", e);
            StorageError::InvalidData(e.to_string())
        })?;
        mem_cursor.move_cursor(read_size);

        Ok(read_size)
    }

    fn read_file_cache(&self, chunk: &dyn BlobChunkInfo, buffer: &mut [u8]) -> StorageResult<()> {
        if self.is_raw_data {
            let offset = chunk.compressed_offset();
            let size = if self.is_legacy_stargz() {
                self.get_legacy_stargz_size(offset, chunk.uncompressed_size() as usize)? as u64
            } else {
                chunk.compressed_size() as u64
            };
            let mut reader = FileRangeReader::new(&self.file, offset, size);
            if !chunk.is_compressed() {
                reader
                    .read_exact(buffer)
                    .map_err(|e| StorageError::cache_io("read the cache file", e))?;
            } else if self.blob_compressor() == compress::Algorithm::Lz4Block {
                let mut buf = alloc_buf(size as usize);
                reader
                    .read_exact(&mut buf)
                    .map_err(|e| StorageError::cache_io("read the cache file", e))?;
                let size = compress::decompress(&buf, buffer, self.blob_compressor())
                    .map_err(|e| StorageError::cache_io("decompress the cached chunk", e))?;
                if size != buffer.len() {
                    return Err(StorageError::InvalidArgument(
                        "data size decoded by lz4_block doesn't match expected".to_string(),
                    ));
                }
            } else {
                let mut decoder = Decoder::new(reader, self.blob_compressor())
                    .map_err(|e| StorageError::cache_io("build the cache decoder", e))?;
                decoder
                    .read_exact(buffer)
                    .map_err(|e| StorageError::cache_io("read the cache file", e))?;
            }
        } else if self.is_cache_encrypted {
            let offset = chunk.uncompressed_offset();
            let size = chunk.uncompressed_size() as usize;
            let cipher_object = self.cache_cipher_object.clone();
            let cipher_context = self.cache_cipher_context.clone();
            let (key, iv) = cipher_context.generate_cipher_meta(&chunk.chunk_id().data);

            let align_size = round_up_usize(size, ENCRYPTION_PAGE_SIZE);
            let mut buf = alloc_buf(align_size);
            FileRangeReader::new(&self.file, offset, align_size as u64)
                .read_exact(&mut buf)
                .map_err(|e| StorageError::cache_io("read the cache file", e))?;

            let mut pos = 0;
            while pos < buffer.len() {
                assert!(pos + ENCRYPTION_PAGE_SIZE <= buf.len());
                match cipher_object.decrypt(key, Some(&iv), &buf[pos..pos + ENCRYPTION_PAGE_SIZE]) {
                    Ok(buf2) => {
                        let len = std::cmp::min(buffer.len() - pos, ENCRYPTION_PAGE_SIZE);
                        buffer[pos..pos + len].copy_from_slice(&buf2[..len]);
                        pos += ENCRYPTION_PAGE_SIZE;
                    }
                    Err(_) => {
                        return Err(StorageError::InvalidData(
                            "failed to decrypt data from cache file".to_string(),
                        ));
                    }
                }
            }
        } else {
            let offset = chunk.uncompressed_offset();
            let size = chunk.uncompressed_size() as u64;
            FileRangeReader::new(&self.file, offset, size)
                .read_exact(buffer)
                .map_err(|e| StorageError::cache_io("read the cache file", e))?;
        }
        self.validate_chunk_data(chunk, buffer)?;
        Ok(())
    }

    fn merge_requests_for_user(
        &self,
        bios: &[BlobIoDesc],
        max_comp_size: u64,
    ) -> Option<Vec<BlobIoRange>> {
        let mut requests: Vec<BlobIoRange> = Vec::with_capacity(bios.len());

        BlobIoMergeState::merge_and_issue(
            bios,
            max_comp_size,
            max_comp_size >> RAFS_BATCH_SIZE_TO_GAP_SHIFT,
            |mr: BlobIoRange| {
                requests.push(mr);
            },
        );

        if requests.is_empty() {
            None
        } else {
            Some(requests)
        }
    }
}

#[cfg(feature = "dedup")]
impl Drop for FileCacheEntry {
    fn drop(&mut self) {
        if let Some(cas_mgr) = &self.cas_mgr
            && let Err(e) = cas_mgr.gc()
        {
            warn!("cas_mgr gc failed: {}", e);
        }
    }
}

/// An enum to reuse existing buffers for IO operations, and CoW on demand.
enum DataBuffer {
    #[allow(dead_code)]
    Reuse(ManuallyDrop<Vec<u8>>),
    Allocated(AlignedBuf),
}

impl DataBuffer {
    fn slice(&self) -> &[u8] {
        match self {
            Self::Reuse(data) => data.as_slice(),
            Self::Allocated(data) => data.as_slice(),
        }
    }

    fn mut_slice(&mut self) -> &mut [u8] {
        match self {
            Self::Reuse(data) => data.as_mut_slice(),
            Self::Allocated(data) => data.as_mut_slice(),
        }
    }

    fn size(&self) -> usize {
        match self {
            Self::Reuse(_) => 0,
            Self::Allocated(data) => data.capacity(),
        }
    }

    /// Make sure it owns the underlying memory buffer.
    fn convert_to_owned_buffer(self) -> Self {
        if let DataBuffer::Reuse(data) = self {
            let mut owned = alloc_buf(data.len());
            owned.copy_from_slice(&data);
            DataBuffer::Allocated(owned)
        } else {
            self
        }
    }

    #[allow(dead_code)]
    unsafe fn from_mut_slice(buf: &mut [u8]) -> Self {
        // SAFETY: NOT a sound general-purpose constructor: `Vec::from_raw_parts` requires a pointer
        // from a global-allocator allocation of exactly `buf.len()` capacity, and the result does
        // not borrow `buf`. `ManuallyDrop` keeps it from being freed, so it is only usable, as in
        // its single test, on a whole `Vec` whose length equals its capacity and which outlives the
        // `DataBuffer`, and only if the buffer is never grown.
        unsafe {
            DataBuffer::Reuse(ManuallyDrop::new(Vec::from_raw_parts(
                buf.as_mut_ptr(),
                buf.len(),
                buf.len(),
            )))
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum RegionStatus {
    Init,
    Open,
    Committed,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum RegionType {
    // Fast path to read data from the cache directly, no decompression and validation needed.
    CacheFast,
    // Slow path to read data from the cache, due to decompression or validation.
    CacheSlow,
    // Need to read data from storage backend.
    Backend,
}

impl RegionType {
    fn joinable(&self, other: Self) -> bool {
        *self == other
    }
}

/// A continuous region in cache file or backend storage/blob, it may contain several chunks.
#[derive(Clone)]
struct Region {
    r#type: RegionType,
    status: RegionStatus,
    // For debug and trace purpose implying how many chunks are concatenated
    count: u32,

    chunks: Vec<Arc<dyn BlobChunkInfo>>,
    tags: Vec<bool>,

    // The range [blob_address, blob_address + blob_len) specifies data to be read from backend.
    blob_address: u64,
    blob_len: u32,
    // Base uncompressed address for the user visible IO range.
    user_io_address: u64,
    // The range specifying data to return to user.
    seg: BlobIoSegment,
}

impl Region {
    fn new(region_type: RegionType) -> Self {
        Region {
            r#type: region_type,
            status: RegionStatus::Init,
            count: 0,
            chunks: Vec::with_capacity(8),
            tags: Vec::with_capacity(8),
            blob_address: 0,
            blob_len: 0,
            user_io_address: 0,
            seg: Default::default(),
        }
    }

    fn with(
        ctx: &FileCacheEntry,
        region: &Region,
        chunks: Vec<Arc<dyn BlobChunkInfo>>,
    ) -> StorageResult<Self> {
        assert!(!chunks.is_empty());
        let len = chunks.len();
        let first_chunk = &chunks[0];
        let last_chunk = &chunks[len - 1];

        let mut blob_cci = BlobCCI::new();
        if first_chunk.is_batch() || last_chunk.is_batch() {
            blob_cci.set_meta(ctx.get_blob_meta_info()?)?;
        }

        let (blob_address, blob_len) = {
            let first_offset = blob_cci.get_compressed_offset(first_chunk)?;
            let (last_offset, last_size) = blob_cci.get_compressed_info(last_chunk)?;
            let size_between = last_offset - first_offset;
            assert!(size_between < u32::MAX as u64);
            (first_offset, size_between as u32 + last_size)
        };

        Ok(Region {
            r#type: region.r#type,
            status: region.status,
            count: len as u32,
            chunks,
            tags: vec![false; len],
            blob_address,
            blob_len,
            user_io_address: region.user_io_address,
            seg: region.seg.clone(),
        })
    }

    fn append(
        &mut self,
        start: u64,
        len: u32,
        user_start: u64,
        tag: BlobIoTag,
        chunk: Option<Arc<dyn BlobChunkInfo>>,
    ) -> StorageResult<()> {
        assert_ne!(self.status, RegionStatus::Committed);

        if self.status == RegionStatus::Init {
            self.status = RegionStatus::Open;
            self.blob_address = start;
            self.blob_len = len;
            self.count = 1;
        } else {
            assert_eq!(self.status, RegionStatus::Open);
            let end = self.blob_address + self.blob_len as u64;
            if end + RAFS_DEFAULT_CHUNK_SIZE < start || start.checked_add(len as u64).is_none() {
                return Err(StorageError::NotContinuous);
            }
            let sz = start + len as u64 - end;
            self.blob_len += sz as u32;
            self.count += 1;
        }

        // Maintain information for user triggered IO requests.
        if let BlobIoTag::User(ref s) = tag {
            if self.seg.is_empty() {
                self.user_io_address = user_start;
                self.seg = BlobIoSegment::new(s.offset, s.len);
            } else {
                self.seg.append(s.offset, s.len);
            }
        }

        if let Some(c) = chunk {
            self.chunks.push(c);
            self.tags.push(tag.is_user_io());
        }

        Ok(())
    }

    fn has_user_io(&self) -> bool {
        !self.seg.is_empty()
    }
}

struct FileIoMergeState {
    regions: Vec<Region>,
    // Whether last region can take in more io chunks. If not, a new region has to be
    // created for following chunks.
    last_region_joinable: bool,
}

impl FileIoMergeState {
    fn new() -> Self {
        FileIoMergeState {
            regions: Vec::with_capacity(8),
            last_region_joinable: true,
        }
    }

    fn push(
        &mut self,
        region_type: RegionType,
        start: u64,
        len: u32,
        user_start: u64,
        tag: BlobIoTag,
        chunk: Option<Arc<dyn BlobChunkInfo>>,
    ) -> StorageResult<()> {
        // Make sure user io of same region continuous
        if !self.regions.is_empty() && self.joinable(region_type) {
            let region = &self.regions[self.regions.len() - 1];
            if !region.seg.is_empty()
                && tag.is_user_io()
                && let BlobIoTag::User(ref seg) = tag
                && seg.offset as u64 + user_start
                    != region.user_io_address + region.seg.offset as u64 + region.seg.len as u64
            {
                self.commit();
            }
        }

        if self.regions.is_empty() || !self.joinable(region_type) {
            self.regions.push(Region::new(region_type));
            self.last_region_joinable = true;
        }

        let idx = self.regions.len() - 1;
        self.regions[idx]
            .append(start, len, user_start, tag, chunk)
            .map_err(|e| StorageError::InvalidArgument(e.to_string()))
    }

    // Committing current region ensures a new region will be created when more
    // chunks has to be added since `push` checks if newly pushed chunk is continuous
    // After committing, following `push` will create a new region.
    fn commit(&mut self) {
        self.last_region_joinable = false;
    }

    fn reset(&mut self) {
        self.regions.truncate(0);
        self.last_region_joinable = true;
    }

    #[inline]
    fn joinable(&self, region_type: RegionType) -> bool {
        assert!(!self.regions.is_empty());
        let idx = self.regions.len() - 1;

        self.regions[idx].r#type.joinable(region_type) && self.last_region_joinable
    }
}

/// The chunks one `do_fetch_chunks` call marked in flight, until it resolves each one.
///
/// Dropping it clears the marks still standing: an early return or a panic would otherwise
/// leave them for every later read of those chunks to wait on until the in-flight timeout.
/// Only `owner`'s marks are cleared, so a chunk resolved behind its back and marked again by
/// another reader keeps that reader's mark.
struct PendingChunks<'a> {
    bitmap: &'a dyn RangeMap<I = u32>,
    chunks: &'a [Arc<dyn BlobChunkInfo>],
    pending: Vec<bool>,
    owner: PendingOwner,
}

impl Drop for PendingChunks<'_> {
    fn drop(&mut self) {
        for (chunk, pending) in self.chunks.iter().zip(&self.pending) {
            if *pending {
                self.bitmap.clear_range_pending(chunk.id(), 1, self.owner);
            }
        }
    }
}

/// Chunks `owner` marked in flight through [ChunkMap::check_ready_and_mark_pending], of which
/// the first `resolved` are cached or released by their filler.
///
/// Dropping it clears the marks of the rest that are still `owner`'s, however the fill ends,
/// an unwind included.
struct PendingMarks<'a> {
    map: &'a dyn ChunkMap,
    chunks: Vec<&'a dyn BlobChunkInfo>,
    owner: PendingOwner,
    resolved: usize,
}

impl<'a> PendingMarks<'a> {
    fn new(map: &'a dyn ChunkMap, chunks: Vec<&'a dyn BlobChunkInfo>, owner: PendingOwner) -> Self {
        Self {
            map,
            chunks,
            owner,
            resolved: 0,
        }
    }

    /// Every mark is resolved: drop without clearing any.
    fn resolve_all(mut self) {
        self.resolved = self.chunks.len();
    }
}

impl Drop for PendingMarks<'_> {
    fn drop(&mut self) {
        for chunk in &self.chunks[self.resolved.min(self.chunks.len())..] {
            self.map.clear_pending(*chunk, self.owner);
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn pending_chunks_clears_only_unresolved_marks_on_unwind() {
        use super::{BlobChunkInfo, PendingChunks, PendingOwner, RangeMap};
        use crate::test::MockChunkInfo;
        use std::sync::{Arc, Mutex};

        #[derive(Default)]
        struct Cleared(Mutex<Vec<u32>>);
        impl RangeMap for Cleared {
            type I = u32;
            fn clear_range_pending(&self, start: u32, _count: u32, _owner: PendingOwner) {
                self.0.lock().unwrap().push(start);
            }
        }

        let cleared = Cleared::default();
        let chunks: Vec<Arc<dyn BlobChunkInfo>> = (10..13)
            .map(|index| {
                Arc::new(MockChunkInfo {
                    index,
                    ..Default::default()
                }) as Arc<dyn BlobChunkInfo>
            })
            .collect();
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut status = PendingChunks {
                bitmap: &cleared,
                chunks: &chunks,
                pending: vec![true, true, false],
                owner: PendingOwner::new(),
            };
            status.pending[0] = false; // resolved before the failure
            panic!("fill failed");
        }));
        assert!(unwound.is_err());
        assert_eq!(*cleared.0.lock().unwrap(), vec![11]);
    }

    /// A fill that unwinds after marking chunks in flight one by one leaves no mark of its own
    /// behind, and touches none it already resolved; a fill that resolved them all clears none.
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support file-backed mmap")]
    fn pending_marks_clear_unresolved_marks_on_unwind() {
        use super::{ChunkMap, PendingMarks, PendingOwner};
        use crate::cache::state::{BlobStateMap, IndexedChunkMap};
        use crate::test::MockChunkInfo;

        let tmp = vmm_sys_util::tempfile::TempFile::new().unwrap();
        let map = BlobStateMap::from(
            IndexedChunkMap::new(tmp.as_path().to_str().unwrap(), 8, true).unwrap(),
        );
        let chunks: Vec<MockChunkInfo> = (0..3)
            .map(|index| MockChunkInfo {
                index,
                ..Default::default()
            })
            .collect();
        let owner = PendingOwner::new();
        for chunk in &chunks {
            assert!(!map.check_ready_and_mark_pending(chunk, owner).unwrap());
        }
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut marks = PendingMarks::new(&map, chunks.iter().map(|c| c as _).collect(), owner);
            marks.resolved = 1;
            panic!("decoder panicked");
        }));
        assert!(unwound.is_err());
        let pending: Vec<bool> = chunks.iter().map(|c| map.is_pending(c).unwrap()).collect();
        assert_eq!(pending, vec![true, false, false]);

        assert!(!map.check_ready_and_mark_pending(&chunks[1], owner).unwrap());
        PendingMarks::new(&map, vec![&chunks[1]], owner).resolve_all();
        assert!(map.is_pending(&chunks[1]).unwrap());
    }

    /// A fill whose mark is already resolved, and claimed again by another reader, leaves that
    /// reader's mark standing however it clears again: its guard dropping, or its failure path.
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support file-backed mmap")]
    fn a_fill_never_clears_a_successors_mark() {
        use super::{
            BlobChunkInfo, BlobcacheMetrics, ChunkMap, FileCacheEntry, PendingChunks, PendingMarks,
            PendingOwner, RangeMap,
        };
        use crate::cache::state::{BlobStateMap, IndexedChunkMap};
        use crate::test::MockChunkInfo;
        use std::sync::Arc;

        let tmp = vmm_sys_util::tempfile::TempFile::new().unwrap();
        let map = Arc::new(BlobStateMap::from(
            IndexedChunkMap::new(tmp.as_path().to_str().unwrap(), 8, true).unwrap(),
        ));
        let dyn_map: Arc<dyn ChunkMap> = map.clone();
        let metrics = BlobcacheMetrics::new("successor-mark", tmp.as_path().to_str().unwrap());
        let chunks: Vec<Arc<dyn BlobChunkInfo>> = (0..3)
            .map(|index| {
                Arc::new(MockChunkInfo {
                    index,
                    ..Default::default()
                }) as Arc<dyn BlobChunkInfo>
            })
            .collect();
        let (a, b) = (PendingOwner::new(), PendingOwner::new());
        // A marks the chunk and clears its mark once; B marks it again.
        let hand_over = |chunk: &dyn BlobChunkInfo| {
            assert!(!map.check_ready_and_mark_pending(chunk, a).unwrap());
            map.clear_pending(chunk, a);
            assert!(!map.check_ready_and_mark_pending(chunk, b).unwrap());
        };

        // A's guard drops.
        hand_over(chunks[0].as_ref());
        drop(PendingMarks::new(map.as_ref(), vec![chunks[0].as_ref()], a));
        assert!(map.is_pending(chunks[0].as_ref()).unwrap());

        // A's failed fill clears through the failure path.
        hand_over(chunks[1].as_ref());
        FileCacheEntry::_update_chunk_pending_status(
            &dyn_map,
            chunks[1].as_ref(),
            false,
            &metrics,
            None,
            a,
        );
        assert!(map.is_pending(chunks[1].as_ref()).unwrap());

        // A's range guard drops.
        assert_eq!(
            map.check_range_ready_and_mark_pending(2, 1, a).unwrap(),
            Some(vec![2])
        );
        map.clear_range_pending(2, 1, a);
        assert_eq!(
            map.check_range_ready_and_mark_pending(2, 1, b).unwrap(),
            Some(vec![2])
        );
        drop(PendingChunks {
            bitmap: map.as_ref(),
            chunks: &chunks[2..],
            pending: vec![true],
            owner: a,
        });
        assert!(map.is_pending(chunks[2].as_ref()).unwrap());

        // B's own clears still work.
        for chunk in &chunks {
            map.clear_pending(chunk.as_ref(), b);
            assert!(!map.is_pending(chunk.as_ref()).unwrap());
        }
    }

    /// A chunk overlapping or sharing a start with a neighbour is not the only one covering its
    /// bytes.
    #[test]
    fn chunks_must_cover_disjoint_increasing_ranges() {
        let chunks = |extents: &[(u64, u32)]| -> Vec<Arc<dyn BlobChunkInfo>> {
            extents
                .iter()
                .enumerate()
                .map(|(i, &(offset, size))| {
                    Arc::new(MockChunkInfo {
                        index: i as u32,
                        uncompress_offset: offset,
                        uncompress_size: size,
                        ..Default::default()
                    }) as Arc<dyn BlobChunkInfo>
                })
                .collect()
        };
        let alone = |c: &[Arc<dyn BlobChunkInfo>]| {
            (0..c.len())
                .map(|i| chunk_is_alone(c.len(), |j| c[j].clone(), i))
                .collect::<Vec<_>>()
        };
        // Padding between chunks is fine.
        let ok = chunks(&[(0, 0x1000), (0x2000, 0x800), (0x3000, 0x1000)]);
        assert_eq!(alone(&ok), vec![true, true, true]);
        let same_start = chunks(&[(0, 0x1000), (0x1000, 0x1000), (0x1000, 0x1000)]);
        assert_eq!(alone(&same_start), vec![true, false, false]);
        let overlap = chunks(&[(0, 0x1800), (0x1000, 0x1000), (0x3000, 0x1000)]);
        assert_eq!(alone(&overlap), vec![false, false, true]);
        let backwards = chunks(&[(0x2000, 0x1000), (0, 0x1000)]);
        assert_eq!(alone(&backwards), vec![false, false]);
    }

    /// Digests recorded once bind every later bootstrap, across reopening the cache too.
    #[test]
    fn bootstrap_digests_persist_and_refuse_contradictions() {
        let dir = tempfile::tempdir().unwrap();
        let data_file = dir.path().join("blob").to_str().unwrap().to_string();
        let path = format!("{data_file}.digests");
        let d = |b: u8| Some(RafsDigest { data: [b; 32] });
        let e = |b: u8, block: u64| {
            Some(ChunkDigestEntry {
                digest: RafsDigest { data: [b; 32] },
                uncompressed_offset: block * 0x1000,
                uncompressed_size: 0x1000,
            })
        };
        let chunk = |index: u32, block: u64| MockChunkInfo {
            index,
            uncompress_offset: block * 0x1000,
            uncompress_size: 0x1000,
            ..Default::default()
        };

        let all = |_: u32| true;
        let none = |_: u32| false;
        let (digests, found) = BootstrapDigests::open(&data_file, 3).unwrap();
        assert!(!found);
        digests.merge("b", &[e(1, 0), None, e(3, 2)], &all).unwrap();
        // Agreeing entries and new ones for unknown chunks are fine.
        digests.merge("b", &[e(1, 0), e(2, 1), None], &all).unwrap();
        // An extent contradicting the one recorded for a ready chunk is not.
        assert!(digests.merge("b", &[e(1, 5), None, None], &all).is_err());

        let (digests, found) = BootstrapDigests::open(&data_file, 3).unwrap();
        assert!(found);
        // Persisted digests count only for chunks a bootstrap of this daemon places.
        assert_eq!(digests.get(&chunk(0, 0)), None);
        digests
            .merge("b", &[e(1, 0), e(2, 1), e(3, 2)], &all)
            .unwrap();
        assert_eq!(
            (0..3)
                .map(|i| digests.get(&chunk(i, i as u64)))
                .collect::<Vec<_>>(),
            vec![d(1), d(2), d(3)]
        );
        // A chunk the blob meta places elsewhere has no digest.
        assert_eq!(digests.get(&chunk(2, 7)), None);
        // A ready chunk binds its digest, also for the next daemon.
        assert!(digests.merge("b", &[None, None, e(4, 2)], &all).is_err());
        assert_eq!(digests.get(&chunk(2, 2)), d(3));
        let (digests, _) = BootstrapDigests::open(&data_file, 3).unwrap();
        assert!(digests.merge("b", &[None, None, e(4, 2)], &all).is_err());
        // A chunk that is not ready binds nothing.
        digests.merge("b", &[None, None, e(4, 2)], &none).unwrap();
        assert_eq!(digests.get(&chunk(2, 2)), d(4));

        // A corrupted file is discarded rather than trusted or fatal.
        let mut data = std::fs::read(&path).unwrap();
        let mid = data.len() / 2;
        data[mid] ^= 1;
        std::fs::write(&path, &data).unwrap();
        assert!(!BootstrapDigests::open(&data_file, 3).unwrap().1);
        let (digests, _) = BootstrapDigests::open(&data_file, 3).unwrap();
        digests.merge("b", &[e(5, 0), None, None], &all).unwrap();
        assert!(BootstrapDigests::open(&data_file, 3).unwrap().1);

        // A file for another chunk count is not trusted.
        assert!(!BootstrapDigests::open(&data_file, 4).unwrap().1);
    }

    #[test]
    fn persist_cached_data_preserves_write_errno() {
        use std::sync::Arc;
        use tempfile::TempDir;
        // A read-only file makes pwrite fail deterministically; the raw OS errno must survive
        // so fanotify can deny with it (EBADF/EACCES here, ENOSPC in the disk-full case this
        // guards). The error is now a `StorageError`, so the errno lives one layer down and is
        // recovered by walking the source chain rather than read off the top.
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("cache.blob.data");
        std::fs::write(&path, b"seed").unwrap();
        let ro = Arc::new(std::fs::File::open(&path).unwrap());
        let err = super::FileCacheEntry::persist_cached_data(&ro, 0, b"data").unwrap_err();

        assert!(
            matches!(err, StorageError::CacheIo { op: "pwrite", .. }),
            "expected a pwrite CacheIo, got {err:?}"
        );
        assert!(
            nydus_utils::source_errno(&err).is_some(),
            "raw errno lost: {err:?}"
        );
    }

    #[test]
    fn enospc_reaches_the_fanotify_deny_path() {
        // The invariant the on-demand path rests on: a full disk must reach the kernel as
        // ENOSPC, not as a generic EIO. `persist_cached_data` captures the errno once at the
        // syscall and wraps it; every layer above recovers it by walking `source`.
        let err = StorageError::cache_io("pwrite", std::io::Error::from_raw_os_error(libc::ENOSPC));
        assert_eq!(nydus_utils::source_errno(&err), Some(libc::ENOSPC));

        // ...and through the boundary conversion the FUSE/fanotify layers actually use.
        let as_io: std::io::Error = err.into();
        assert_eq!(as_io.raw_os_error(), Some(libc::ENOSPC));

        // A failure with no syscall behind it must not invent one; the deny path defaults it
        // to EIO, which is what the old EIO error macro produced.
        let short = StorageError::ShortWrite {
            expected: 4096,
            written: 10,
        };
        assert_eq!(nydus_utils::source_errno(&short), None);
    }

    use super::*;
    use crate::device::{BlobChunkFlags, BlobFeatures};
    use crate::meta::*;
    use crate::test::MockChunkInfo;

    #[test]
    fn test_data_buffer() {
        let mut buf1 = vec![0x1u8; 8];
        // SAFETY: `buf1` is a whole `Vec` with length equal to capacity that outlives `buf2`, and
        // `buf2` is only read and copied, never grown.
        let buf2 = unsafe { DataBuffer::from_mut_slice(buf1.as_mut_slice()) };

        assert_eq!(buf2.slice()[1], 0x1);
        assert_eq!(buf2.size(), 0);
        let mut buf2 = buf2.convert_to_owned_buffer();
        buf2.mut_slice()[1] = 0x2;
        assert_eq!(buf1[1], 0x1);
        assert!(buf2.size() >= buf2.slice().len());
    }

    #[test]
    fn test_data_buffer_already_allocated() {
        // Covers the `else` branch of convert_to_owned_buffer (Allocated passthrough)
        let mut data = alloc_buf(16);
        data.fill(0x42);
        let buf = DataBuffer::Allocated(data);
        assert_eq!(buf.size(), 4096);
        let converted = buf.convert_to_owned_buffer();
        assert_eq!(converted.slice()[0], 0x42);
        assert!(converted.size() >= 16);
    }

    #[test]
    fn test_region_type() {
        assert!(RegionType::CacheFast.joinable(RegionType::CacheFast));
        assert!(RegionType::CacheSlow.joinable(RegionType::CacheSlow));
        assert!(RegionType::Backend.joinable(RegionType::Backend));

        assert!(!RegionType::CacheFast.joinable(RegionType::CacheSlow));
        assert!(!RegionType::CacheFast.joinable(RegionType::Backend));
        assert!(!RegionType::CacheSlow.joinable(RegionType::CacheFast));
        assert!(!RegionType::CacheSlow.joinable(RegionType::Backend));
        assert!(!RegionType::Backend.joinable(RegionType::CacheFast));
        assert!(!RegionType::Backend.joinable(RegionType::CacheSlow));
    }

    #[test]
    fn test_region_new() {
        let region = Region::new(RegionType::CacheFast);

        assert_eq!(region.status, RegionStatus::Init);
        assert!(!region.has_user_io());
        assert!(region.seg.is_empty());
        assert_eq!(region.chunks.len(), 0);
        assert_eq!(region.tags.len(), 0);
        assert_eq!(region.blob_address, 0);
        assert_eq!(region.blob_len, 0);
        assert_eq!(region.user_io_address, 0);
    }

    #[test]
    fn test_region_append() {
        let mut region = Region::new(RegionType::CacheFast);

        let tag = BlobIoTag::User(BlobIoSegment {
            offset: 0x1800,
            len: 0x1800,
        });
        region.append(0x1000, 0x2000, 0x1000, tag, None).unwrap();
        assert_eq!(region.status, RegionStatus::Open);
        assert_eq!(region.blob_address, 0x1000);
        assert_eq!(region.blob_len, 0x2000);
        assert_eq!(region.user_io_address, 0x1000);
        assert_eq!(region.chunks.len(), 0);
        assert_eq!(region.tags.len(), 0);
        assert!(!region.seg.is_empty());
        assert!(region.has_user_io());

        let tag = BlobIoTag::User(BlobIoSegment {
            offset: 0x0000,
            len: 0x2000,
        });
        region
            .append(0x100004000, 0x2000, 0x100004000, tag, None)
            .unwrap_err();
        assert_eq!(region.status, RegionStatus::Open);
        assert_eq!(region.blob_address, 0x1000);
        assert_eq!(region.blob_len, 0x2000);
        assert_eq!(region.user_io_address, 0x1000);
        assert_eq!(region.seg.offset, 0x1800);
        assert_eq!(region.seg.len, 0x1800);
        assert_eq!(region.chunks.len(), 0);
        assert_eq!(region.tags.len(), 0);
        assert!(region.has_user_io());

        let tag = BlobIoTag::User(BlobIoSegment {
            offset: 0x0000,
            len: 0x2000,
        });
        region.append(0x4000, 0x2000, 0x4000, tag, None).unwrap();
        assert_eq!(region.status, RegionStatus::Open);
        assert_eq!(region.blob_address, 0x1000);
        assert_eq!(region.blob_len, 0x5000);
        assert_eq!(region.user_io_address, 0x1000);
        assert_eq!(region.seg.offset, 0x1800);
        assert_eq!(region.seg.len, 0x3800);
        assert_eq!(region.chunks.len(), 0);
        assert_eq!(region.tags.len(), 0);
        assert!(!region.seg.is_empty());
        assert!(region.has_user_io());

        let chunk: Arc<dyn BlobChunkInfo> = Arc::new(MockChunkInfo {
            index: 1,
            ..Default::default()
        });
        region
            .append(
                0x6000,
                0x1000,
                0x6000,
                BlobIoTag::Internal,
                Some(chunk.clone()),
            )
            .unwrap();
        assert_eq!(region.chunks.len(), 1);
        assert_eq!(region.tags, vec![false]);
        assert_eq!(region.chunks[0].id(), chunk.id());
    }

    #[test]
    fn test_file_io_merge_state() {
        let mut state = FileIoMergeState::new();
        assert_eq!(state.regions.len(), 0);

        let tag = BlobIoTag::User(BlobIoSegment {
            offset: 0x1800,
            len: 0x800,
        });
        state
            .push(RegionType::CacheFast, 0x1000, 0x2000, 0x1000, tag, None)
            .unwrap();
        assert_eq!(state.regions.len(), 1);

        let tag = BlobIoTag::User(BlobIoSegment {
            offset: 0x0000,
            len: 0x2000,
        });
        state
            .push(RegionType::CacheFast, 0x3000, 0x2000, 0x3000, tag, None)
            .unwrap();
        assert_eq!(state.regions.len(), 1);

        let tag = BlobIoTag::User(BlobIoSegment {
            offset: 0x0001,
            len: 0x1fff,
        });
        state
            .push(RegionType::CacheSlow, 0x5000, 0x2000, 0x5000, tag, None)
            .unwrap();
        assert_eq!(state.regions.len(), 2);

        state.commit();
        let tag = BlobIoTag::User(BlobIoSegment {
            offset: 0x2000,
            len: 0x1000,
        });
        state
            .push(RegionType::CacheSlow, 0x7000, 0x1000, 0x7000, tag, None)
            .unwrap();
        assert_eq!(state.regions.len(), 3);

        state.reset();
        assert!(state.regions.is_empty());
    }

    #[test]
    fn test_file_io_merge_state_splits_non_contiguous_user_io_uncompressed() {
        let mut state = FileIoMergeState::new();

        state
            .push(
                RegionType::Backend,
                0x1000,
                0x1000,
                0x1000,
                BlobIoTag::User(BlobIoSegment {
                    offset: 0,
                    len: 0x800,
                }),
                None,
            )
            .unwrap();
        state
            .push(
                RegionType::Backend,
                0x2000,
                0x1000,
                0x2000,
                BlobIoTag::User(BlobIoSegment {
                    offset: 0x100,
                    len: 0x800,
                }),
                None,
            )
            .unwrap();

        assert_eq!(state.regions.len(), 2);
        assert_eq!(state.regions[0].r#type, RegionType::Backend);
        assert_eq!(state.regions[1].r#type, RegionType::Backend);
    }

    #[test]
    fn test_file_io_merge_state_merges_contiguous_user_io_compressed() {
        let mut state = FileIoMergeState::new();

        state
            .push(
                RegionType::Backend,
                0x1000,
                0x800,
                0x4000,
                BlobIoTag::User(BlobIoSegment {
                    offset: 0,
                    len: 0x1000,
                }),
                None,
            )
            .unwrap();
        state
            .push(
                RegionType::Backend,
                0x1900,
                0x800,
                0x5000,
                BlobIoTag::User(BlobIoSegment {
                    offset: 0,
                    len: 0x1000,
                }),
                None,
            )
            .unwrap();

        assert_eq!(state.regions.len(), 1);
        assert_eq!(state.regions[0].r#type, RegionType::Backend);
        assert_eq!(state.regions[0].blob_address, 0x1000);
        assert_eq!(state.regions[0].blob_len, 0x1100);
        assert_eq!(state.regions[0].user_io_address, 0x4000);
        assert_eq!(state.regions[0].seg.offset, 0);
        assert_eq!(state.regions[0].seg.len, 0x2000);

        let mut state = FileIoMergeState::new();

        state
            .push(
                RegionType::Backend,
                0x1000,
                0x800,
                0x4000,
                BlobIoTag::User(BlobIoSegment {
                    offset: 0,
                    len: 0x800,
                }),
                None,
            )
            .unwrap();
        state
            .push(
                RegionType::Backend,
                0x1800,
                0x800,
                0x5000,
                BlobIoTag::User(BlobIoSegment {
                    offset: 0,
                    len: 0x800,
                }),
                None,
            )
            .unwrap();

        assert_eq!(state.regions.len(), 2);
        assert_eq!(state.regions[0].r#type, RegionType::Backend);
        assert_eq!(state.regions[1].r#type, RegionType::Backend);
        assert_eq!(state.regions[0].user_io_address, 0x4000);
        assert_eq!(state.regions[1].user_io_address, 0x5000);
    }

    #[test]
    fn test_blob_cci() {
        // Batch chunks: [chunk0, chunk1]
        let mut chunk0 = BlobChunkInfoV2Ondisk::default();
        chunk0.set_batch(true);
        chunk0.set_compressed(true);
        chunk0.set_batch_index(0);
        chunk0.set_uncompressed_offset_in_batch_buf(0);
        chunk0.set_uncompressed_offset(0);
        chunk0.set_uncompressed_size(0x2000);

        let mut chunk1 = BlobChunkInfoV2Ondisk::default();
        chunk1.set_batch(true);
        chunk1.set_compressed(true);
        chunk1.set_batch_index(0);
        chunk1.set_uncompressed_offset_in_batch_buf(0x2000);
        chunk1.set_uncompressed_offset(0x2000);
        chunk1.set_uncompressed_size(0x1000);

        let mut batch_ctx0 = BatchInflateContext::default();
        batch_ctx0.set_uncompressed_batch_size(0x3000);
        batch_ctx0.set_compressed_size(0x2000);

        let chunk_info_array = vec![chunk0, chunk1];
        let chunk_infos = BlobMetaChunkArray::V2(chunk_info_array.into());

        let batch_ctxes = vec![batch_ctx0];

        let state = BlobCompressionContext {
            chunk_info_array: chunk_infos,
            batch_info_array: batch_ctxes.into(),
            compressed_size: 0x2000,
            uncompressed_size: 0x3000,
            blob_features: (BlobFeatures::BATCH
                | BlobFeatures::ALIGNED
                | BlobFeatures::INLINED_FS_META
                | BlobFeatures::CHUNK_INFO_V2)
                .bits(),
            ..Default::default()
        };

        let state = Arc::new(state);
        let meta = BlobCompressionContextInfo { state };

        let mut blob_cci = BlobCCI::new();
        assert!(blob_cci.set_meta(None).is_err());

        blob_cci.set_meta(Some(Arc::new(meta))).unwrap();
        assert!(!blob_cci.is_none());

        let normal_chunk: Arc<dyn BlobChunkInfo> = Arc::new(MockChunkInfo {
            compress_size: 0x100,
            compress_offset: 0x1000,
            ..Default::default()
        });
        // For normal chunk, just read the BlobChunkInfo.
        let c_offset = blob_cci.get_compressed_offset(&normal_chunk).unwrap();
        assert_eq!(c_offset, 0x1000);

        let (c_offset, c_size) = blob_cci.get_compressed_info(&normal_chunk).unwrap();
        assert_eq!(c_offset, 0x1000);
        assert_eq!(c_size, 0x100);

        let c_end = blob_cci.get_compressed_end(&normal_chunk).unwrap();
        assert_eq!(c_end, 0x1100);

        let batch_chunk: Arc<dyn BlobChunkInfo> = Arc::new(MockChunkInfo {
            index: 1,
            blob_index: 0,
            flags: BlobChunkFlags::BATCH,
            ..Default::default()
        });
        assert!(batch_chunk.is_batch());
        // For batch chunk, read from BlobCompressionContext.
        let c_offset = blob_cci.get_compressed_offset(&batch_chunk).unwrap();
        assert_eq!(c_offset, 0);

        let (c_offset, c_size) = blob_cci.get_compressed_info(&batch_chunk).unwrap();
        assert_eq!(c_offset, 0);
        assert_eq!(c_size, 0x2000);

        let c_end = blob_cci.get_compressed_end(&batch_chunk).unwrap();
        assert_eq!(c_end, 0x2000);
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support file-backed mmap")]
    fn a_fill_that_claims_nothing_found_its_chunks_ready_or_waited() {
        use crate::cache::state::{BlobStateMap, IndexedChunkMap};
        use tempfile::TempDir;

        let tmpdir = TempDir::new().unwrap();
        let path = tmpdir.path().join("blob-state");
        let map = BlobStateMap::from(
            IndexedChunkMap::new(path.as_os_str().to_str().unwrap(), 4, false).unwrap(),
        );
        map.set_range_ready_and_clear_pending(0, 2).unwrap();
        assert_eq!(unclaimed_outcome(&map, 0, 2).unwrap(), FillOutcome::Ready);
        // Chunks another fill holds are waited for.
        map.check_range_ready_and_mark_pending(2, 2, PendingOwner::new())
            .unwrap();
        assert_eq!(unclaimed_outcome(&map, 0, 4).unwrap(), FillOutcome::Waited);
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support file-backed mmap")]
    fn test_entries_count_metric_increment() {
        use crate::cache::state::{BlobStateMap, IndexedChunkMap};
        use std::sync::Arc;
        use tempfile::TempDir;

        // Create temporary directory and metrics
        let tmpdir = TempDir::new().unwrap();
        let metrics = BlobcacheMetrics::new("test", tmpdir.path().to_str().unwrap());

        // Create a chunk map for testing
        let chunk_count = 10;
        let blob_path = tmpdir.path().join("blob-state");
        let indexed_map =
            IndexedChunkMap::new(blob_path.as_os_str().to_str().unwrap(), chunk_count, false)
                .unwrap();
        let chunk_map: Arc<dyn ChunkMap> = Arc::new(BlobStateMap::from(indexed_map));

        // Verify initial entries_count is 0
        assert_eq!(metrics.entries_count.count(), 0);

        // Create mock chunk info
        let chunk = MockChunkInfo {
            index: 0,
            ..Default::default()
        };

        // Test successful update increments the metric
        FileCacheEntry::_update_chunk_pending_status(
            &chunk_map,
            &chunk,
            true,
            &metrics,
            None,
            PendingOwner::new(),
        );
        assert_eq!(
            metrics.entries_count.count(),
            1,
            "entries_count should be incremented to 1 after successful chunk update"
        );

        // Test another successful update
        let chunk2 = MockChunkInfo {
            index: 1,
            ..Default::default()
        };
        FileCacheEntry::_update_chunk_pending_status(
            &chunk_map,
            &chunk2,
            true,
            &metrics,
            None,
            PendingOwner::new(),
        );
        assert_eq!(
            metrics.entries_count.count(),
            2,
            "entries_count should be incremented to 2 after second successful chunk update"
        );

        // Test failed update does NOT increment the metric
        let chunk3 = MockChunkInfo {
            index: 2,
            ..Default::default()
        };
        FileCacheEntry::_update_chunk_pending_status(
            &chunk_map,
            &chunk3,
            false,
            &metrics,
            None,
            PendingOwner::new(),
        );
        assert_eq!(
            metrics.entries_count.count(),
            2,
            "entries_count should remain 2 after failed chunk update"
        );

        // Test multiple successful updates
        for idx in 3..6 {
            let chunk = MockChunkInfo {
                index: idx,
                ..Default::default()
            };
            FileCacheEntry::_update_chunk_pending_status(
                &chunk_map,
                &chunk,
                true,
                &metrics,
                None,
                PendingOwner::new(),
            );
        }
        assert_eq!(
            metrics.entries_count.count(),
            5,
            "entries_count should be incremented to 5 after multiple successful updates"
        );
    }

    #[test]
    fn test_background_meta_load_stops_once_its_cache_is_gone() {
        use crate::backend::{BackendError, BackendResult};
        use nydus_utils::metrics::BackendMetrics;
        use std::sync::atomic::AtomicUsize;
        use std::sync::mpsc::{Receiver, Sender, channel};
        use tempfile::TempDir;

        /// A backend that is down: every metadata read fails and is counted. The first read
        /// waits for the test, and dropping the reader (when the loader ends) is reported.
        struct FailingReader {
            metrics: Arc<BackendMetrics>,
            reads: Arc<AtomicUsize>,
            entered: Sender<()>,
            release: Mutex<Receiver<()>>,
            dropped: Sender<()>,
        }
        impl BlobReader for FailingReader {
            fn blob_size(&self) -> BackendResult<u64> {
                Ok(0)
            }
            fn try_read(&self, _buf: &mut [u8], _offset: u64) -> BackendResult<usize> {
                unreachable!("read_all is overridden")
            }
            fn read_all(&self, _buf: &mut [u8], _offset: u64) -> BackendResult<usize> {
                if self.reads.fetch_add(1, Ordering::SeqCst) == 0 {
                    self.entered.send(()).unwrap();
                    self.release.lock().unwrap().recv().unwrap();
                }
                Err(BackendError::Unsupported("backend is down".to_string()))
            }
            fn metrics(&self) -> &BackendMetrics {
                &self.metrics
            }
        }
        impl Drop for FailingReader {
            fn drop(&mut self) {
                let _ = self.dropped.send(());
            }
        }

        let dir = TempDir::new().unwrap();
        let mut blob_info = BlobInfo::new(
            0,
            "blob".to_string(),
            0x16c6000,
            9839040,
            RAFS_DEFAULT_CHUNK_SIZE as u32,
            0xa3,
            BlobFeatures::ALIGNED | BlobFeatures::INLINED_FS_META | BlobFeatures::CHUNK_INFO_V2,
        );
        blob_info.set_blob_meta_info(0, 0xa1290, 0xa1290, compress::Algorithm::None as u32);
        let reads = Arc::new(AtomicUsize::new(0));
        let (entered_tx, entered) = channel();
        let (release, release_rx) = channel();
        let (dropped_tx, dropped) = channel();
        let reader: Arc<dyn BlobReader> = Arc::new(FailingReader {
            metrics: BackendMetrics::new("test-meta-load-stops", "test"),
            reads: reads.clone(),
            entered: entered_tx,
            release: Mutex::new(release_rx),
            dropped: dropped_tx,
        });
        let meta = FileCacheMeta::new(
            dir.path().join("blob").display().to_string(),
            Arc::new(blob_info),
            Some(reader),
            false,
            false,
            crate::meta::tests::test_source(),
        )
        .unwrap();

        // Drop the cache while the first load attempt is in flight, as an unmount does.
        entered.recv_timeout(Duration::from_secs(30)).unwrap();
        drop(meta);
        release.send(()).unwrap();

        // The reader is dropped when the loader ends. That attempt reads the metadata once; a
        // loader that kept going after the cache was gone would have made its further attempts
        // first.
        dropped
            .recv_timeout(Duration::from_secs(60))
            .expect("the loader never ended");
        assert_eq!(
            reads.load(Ordering::SeqCst),
            1,
            "the load kept retrying for a cache that was gone"
        );
    }

    #[test]
    fn test_file_cache_meta_reloads_after_background_load_failed() {
        use tempfile::TempDir;

        let root_dir = &std::env::var("CARGO_MANIFEST_DIR").expect("$CARGO_MANIFEST_DIR");
        let fixture = std::path::PathBuf::from(root_dir).join(
            "../tests/texture/zran/233c72f2b6b698c07021c4da367cfe2dff4f049efbaa885ca0ff760ea297865a.blob.meta",
        );
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("cached");
        let mut blob_info = BlobInfo::new(
            0,
            "233c72f2b6b698c07021c4da367cfe2dff4f049efbaa885ca0ff760ea297865a".to_string(),
            0x16c6000,
            9839040,
            RAFS_DEFAULT_CHUNK_SIZE as u32,
            0xa3,
            BlobFeatures::ALIGNED
                | BlobFeatures::INLINED_FS_META
                | BlobFeatures::CHUNK_INFO_V2
                | BlobFeatures::ZRAN,
        );
        blob_info.set_blob_meta_info(0, 0xa1290, 0xa1290, compress::Algorithm::None as u32);

        // Simulate the background loader having exhausted its retries.
        let file_cache_meta = FileCacheMeta {
            has_error: Arc::new(AtomicBool::new(true)),
            meta: Arc::new(Mutex::new(None)),
            loader: Some(Arc::new(FileCacheMetaLoader {
                blob_file: path.display().to_string(),
                blob_info: Arc::new(blob_info),
                reader: None,
                validation: false,
                source: crate::meta::tests::test_source(),
                next_retry: Mutex::new(Instant::now()),
            })),
            loader_thread: Default::default(),
        };

        // The reload fails (no blob.meta yet) and arms the cooldown.
        let started = Instant::now();
        assert!(file_cache_meta.get_blob_meta().is_none());
        let loader = file_cache_meta.loader.as_ref().unwrap();
        let deadline = *loader.next_retry.lock().unwrap();
        assert!(deadline >= started + RELOAD_META_COOLDOWN);
        assert!(deadline <= Instant::now() + RELOAD_META_COOLDOWN);

        std::fs::write(
            path.with_extension("blob.meta"),
            std::fs::read(fixture).unwrap(),
        )
        .unwrap();
        // Within the cooldown no reload is attempted, even though the metadata is now there.
        let deadline = Instant::now() + Duration::from_secs(60);
        *loader.next_retry.lock().unwrap() = deadline;
        assert!(file_cache_meta.clone().get_blob_meta().is_none());
        assert_eq!(*loader.next_retry.lock().unwrap(), deadline);
        *loader.next_retry.lock().unwrap() = Instant::now();

        let reloaded = file_cache_meta
            .get_blob_meta()
            .expect("a later read must reload blob.meta instead of failing forever");
        assert_eq!(reloaded.state.chunk_info_array.len(), 0xa3);
        assert!(Arc::ptr_eq(
            &reloaded,
            &file_cache_meta.get_blob_meta().unwrap()
        ));
    }

    #[test]
    fn test_file_cache_meta_reload_under_contention_waits_for_the_in_flight_reload() {
        use tempfile::TempDir;

        let root_dir = &std::env::var("CARGO_MANIFEST_DIR").expect("$CARGO_MANIFEST_DIR");
        let fixture = std::path::PathBuf::from(root_dir).join(
            "../tests/texture/zran/233c72f2b6b698c07021c4da367cfe2dff4f049efbaa885ca0ff760ea297865a.blob.meta",
        );
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("cached");
        std::fs::write(
            path.with_extension("blob.meta"),
            std::fs::read(fixture).unwrap(),
        )
        .unwrap();
        let mut blob_info = BlobInfo::new(
            0,
            "233c72f2b6b698c07021c4da367cfe2dff4f049efbaa885ca0ff760ea297865a".to_string(),
            0x16c6000,
            9839040,
            RAFS_DEFAULT_CHUNK_SIZE as u32,
            0xa3,
            BlobFeatures::ALIGNED
                | BlobFeatures::INLINED_FS_META
                | BlobFeatures::CHUNK_INFO_V2
                | BlobFeatures::ZRAN,
        );
        blob_info.set_blob_meta_info(0, 0xa1290, 0xa1290, compress::Algorithm::None as u32);
        let file_cache_meta = FileCacheMeta {
            has_error: Arc::new(AtomicBool::new(true)),
            meta: Arc::new(Mutex::new(None)),
            loader: Some(Arc::new(FileCacheMetaLoader {
                blob_file: path.display().to_string(),
                blob_info: Arc::new(blob_info),
                reader: None,
                validation: false,
                source: crate::meta::tests::test_source(),
                next_retry: Mutex::new(Instant::now()),
            })),
            loader_thread: Default::default(),
        };

        // A reload in flight holds `next_retry`; a concurrent reader must wait for it
        // and get the metadata instead of failing the read.
        let loader = file_cache_meta.loader.clone().unwrap();
        let guard = loader.next_retry.lock().unwrap();
        let reader = std::thread::spawn({
            let meta = file_cache_meta.clone();
            move || meta.get_blob_meta()
        });
        std::thread::sleep(Duration::from_millis(50));
        drop(guard);
        let reloaded = reader
            .join()
            .unwrap()
            .expect("a reader arriving during a reload must get the metadata");
        assert_eq!(reloaded.state.chunk_info_array.len(), 0xa3);
    }

    #[test]
    fn test_file_cache_meta_get_blob_meta_immediate_success() {
        let meta = Arc::new(BlobCompressionContextInfo {
            state: Arc::new(BlobCompressionContext::default()),
        });
        let file_cache_meta = FileCacheMeta {
            has_error: Arc::new(AtomicBool::new(false)),
            meta: Arc::new(Mutex::new(Some(meta.clone()))),
            loader: None,
            loader_thread: Default::default(),
        };

        let result = file_cache_meta.get_blob_meta();
        assert!(result.is_some());
        assert!(Arc::ptr_eq(&result.unwrap(), &meta));
    }

    #[test]
    fn test_file_cache_meta_get_blob_meta_waits_until_meta_ready() {
        let file_cache_meta = FileCacheMeta {
            has_error: Arc::new(AtomicBool::new(false)),
            meta: Arc::new(Mutex::new(None)),
            loader: None,
            loader_thread: Default::default(),
        };
        let meta_clone = file_cache_meta.clone();
        let expected = Arc::new(BlobCompressionContextInfo {
            state: Arc::new(BlobCompressionContext::default()),
        });
        let expected_clone = expected.clone();

        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(10));
            *meta_clone.meta.lock().unwrap() = Some(expected_clone);
        });

        let result = file_cache_meta.get_blob_meta();
        assert!(result.is_some());
        assert!(Arc::ptr_eq(&result.unwrap(), &expected));
    }

    #[test]
    fn test_file_cache_meta_get_blob_meta_returns_none_on_error() {
        let file_cache_meta = FileCacheMeta {
            has_error: Arc::new(AtomicBool::new(true)),
            meta: Arc::new(Mutex::new(None)),
            loader: None,
            loader_thread: Default::default(),
        };

        assert!(file_cache_meta.get_blob_meta().is_none());
    }

    #[test]
    fn test_file_cache_meta_clone_shares_state() {
        let file_cache_meta = FileCacheMeta {
            has_error: Arc::new(AtomicBool::new(false)),
            meta: Arc::new(Mutex::new(None)),
            loader: None,
            loader_thread: Default::default(),
        };
        let cloned = file_cache_meta.clone();
        let shared = Arc::new(BlobCompressionContextInfo {
            state: Arc::new(BlobCompressionContext::default()),
        });

        *cloned.meta.lock().unwrap() = Some(shared.clone());
        assert!(Arc::ptr_eq(
            &file_cache_meta.get_blob_meta().unwrap(),
            &shared,
        ));
    }
}

#[cfg(test)]
mod borrow_tests {
    use std::os::unix::fs::FileExt;
    use std::path::Path;
    use std::sync::atomic::AtomicUsize;

    use nydus_api::{CacheConfigV2, FileCacheConfig, RedactedString};
    use nydus_utils::metrics::BackendMetrics;
    use tempfile::TempDir;

    use super::*;
    use crate::backend::{BackendResult, BlobBackend};
    #[cfg(target_os = "linux")]
    use crate::cache::borrow::release_lenders_under;
    use crate::cache::{BLOB_DATA_FILE_SUFFIX, BORROW_IDENTITY_FILE, FileCacheMgr};
    use crate::device::BlobFeatures;
    use crate::test::MockChunkInfo;

    const CHUNK: u64 = 4096;
    const CHUNKS: u32 = 8;
    const BLOB: &str = "borrowblob";

    fn byte(offset: u64) -> u8 {
        (offset.wrapping_mul(31) % 251) as u8
    }

    /// A backend serving `byte(offset)` that counts its reads.
    #[derive(Clone)]
    struct CountingBackend {
        reads: Arc<AtomicUsize>,
        metrics: Arc<BackendMetrics>,
    }

    impl BlobReader for CountingBackend {
        fn blob_size(&self) -> BackendResult<u64> {
            Ok(CHUNK * CHUNKS as u64)
        }

        fn try_read(&self, buf: &mut [u8], offset: u64) -> BackendResult<usize> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            for (i, b) in buf.iter_mut().enumerate() {
                *b = byte(offset + i as u64);
            }
            Ok(buf.len())
        }

        fn metrics(&self) -> &BackendMetrics {
            &self.metrics
        }
    }

    impl BlobBackend for CountingBackend {
        fn shutdown(&self) {}

        fn metrics(&self) -> &BackendMetrics {
            &self.metrics
        }

        fn get_reader(&self, _blob_id: &str) -> BackendResult<Arc<dyn BlobReader>> {
            Ok(Arc::new(self.clone()))
        }
    }

    fn blob_info() -> Arc<BlobInfo> {
        let size = CHUNK * CHUNKS as u64;
        Arc::new(BlobInfo::new(
            0,
            BLOB.to_string(),
            size,
            size,
            CHUNK as u32,
            CHUNKS,
            BlobFeatures::empty(),
        ))
    }

    fn chunks(info: &BlobInfo) -> Vec<Arc<dyn BlobChunkInfo>> {
        (0..CHUNKS)
            .map(|i| {
                let offset = i as u64 * CHUNK;
                let data: Vec<u8> = (offset..offset + CHUNK).map(byte).collect();
                Arc::new(MockChunkInfo {
                    block_id: RafsDigest::from_buf(&data, info.digester()),
                    index: i,
                    compress_size: CHUNK as u32,
                    uncompress_size: CHUNK as u32,
                    compress_offset: offset,
                    uncompress_offset: offset,
                    ..Default::default()
                }) as Arc<dyn BlobChunkInfo>
            })
            .collect()
    }

    /// The digests a bootstrap naming `chunks` supplies.
    fn digests_of(chunks: &[Arc<dyn BlobChunkInfo>]) -> Vec<Option<ChunkDigestEntry>> {
        chunks
            .iter()
            .map(|c| {
                Some(ChunkDigestEntry {
                    digest: *c.chunk_id(),
                    uncompressed_offset: c.uncompressed_offset(),
                    uncompressed_size: c.uncompressed_size(),
                })
            })
            .collect()
    }

    /// The backend identity of the test images unless a test names another.
    const IDENTITY: &str = "https://registry.test/app";

    /// One image's cache of the blob in `<root>/<name>`, borrowing from `<root>/*`.
    struct Image {
        _mgr: FileCacheMgr,
        entry: Arc<FileCacheEntry>,
        reads: Arc<AtomicUsize>,
        dir: std::path::PathBuf,
    }

    impl Image {
        fn open(root: &Path, name: &str, tweak: impl FnOnce(&mut CacheConfigV2)) -> Image {
            Image::open_as(root, name, Some(IDENTITY), tweak)
        }

        /// An image whose cache dir names the backend identity `identity`, or none.
        fn open_as(
            root: &Path,
            name: &str,
            identity: Option<&str>,
            tweak: impl FnOnce(&mut CacheConfigV2),
        ) -> Image {
            Image::open_blob(root, name, identity, &blob_info(), tweak)
        }

        /// A fanotify cache of the blob, whose chunks are named by `digester` digests.
        fn fanotify(root: &Path, name: &str, digester: digest::Algorithm) -> Image {
            let mut info = BlobInfo::clone(&blob_info());
            info.set_digester(digester);
            Image::open_blob(root, name, None, &Arc::new(info), |c| {
                c.cache_type = "fanotify".to_string()
            })
        }

        fn open_blob(
            root: &Path,
            name: &str,
            identity: Option<&str>,
            info: &Arc<BlobInfo>,
            tweak: impl FnOnce(&mut CacheConfigV2),
        ) -> Image {
            static IDS: AtomicUsize = AtomicUsize::new(0);
            let id = format!("borrow-test-{}", IDS.fetch_add(1, Ordering::SeqCst));
            let dir = root.join(name);
            std::fs::create_dir_all(&dir).unwrap();
            if let Some(identity) = identity {
                std::fs::write(dir.join(BORROW_IDENTITY_FILE), identity).unwrap();
            }
            let mut config = CacheConfigV2 {
                cache_type: "filecache".to_string(),
                file_cache: Some(FileCacheConfig {
                    work_dir: dir.display().to_string(),
                    borrow_from: vec![format!("{}/*", root.display())],
                    ..Default::default()
                }),
                ..Default::default()
            };
            tweak(&mut config);
            let reads = Arc::new(AtomicUsize::new(0));
            let backend = Arc::new(CountingBackend {
                reads: reads.clone(),
                metrics: BackendMetrics::new(&id, "mock"),
            });
            let mgr =
                FileCacheMgr::new(&config, backend, &id, 0, MetadataSource::default()).unwrap();
            let entry = mgr.get_or_create_cache_entry(info).unwrap();
            Image {
                _mgr: mgr,
                entry,
                reads,
                dir,
            }
        }

        fn plain(root: &Path, name: &str) -> Image {
            Image::open(root, name, |_| {})
        }

        fn fetch(&self, chunks: &[Arc<dyn BlobChunkInfo>]) {
            self.entry.fetch_chunk_run(chunks, false).unwrap();
        }

        fn reads(&self) -> usize {
            self.reads.load(Ordering::SeqCst)
        }

        fn data_file(&self) -> std::path::PathBuf {
            self.dir.join(format!("{BLOB}{BLOB_DATA_FILE_SUFFIX}"))
        }

        fn assert_holds(&self, chunks: &[Arc<dyn BlobChunkInfo>]) {
            let mut buf = vec![0u8; CHUNK as usize];
            for c in chunks {
                assert!(self.entry.chunk_map.is_ready(c.as_ref()).unwrap());
                self.entry
                    .file
                    .read_exact_at(&mut buf, c.uncompressed_offset())
                    .unwrap();
                assert!(
                    buf.iter()
                        .enumerate()
                        .all(|(i, b)| *b == byte(c.uncompressed_offset() + i as u64))
                );
            }
        }
    }

    /// Mounts sharing a blob each start its prefetch; one of them stopping leaves it running.
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support file-backed mmap")]
    fn prefetch_stops_with_the_last_of_its_users() {
        let root = TempDir::new().unwrap();
        let entry = Image::plain(root.path(), "a").entry;
        entry.start_prefetch().unwrap();
        entry.start_prefetch().unwrap();
        entry.stop_prefetch().unwrap();
        assert!(entry.is_prefetch_active());
        entry.stop_prefetch().unwrap();
        assert!(!entry.is_prefetch_active());
        entry.stop_prefetch().unwrap();
        assert!(!entry.is_prefetch_active());
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support file-backed mmap")]
    fn borrows_what_a_lender_holds_after_one_own_read() {
        let root = TempDir::new().unwrap();
        let chunks = chunks(&blob_info());
        let a = Image::plain(root.path(), "a");
        a.fetch(&chunks);
        assert_eq!(a.reads(), 1);

        let b = Image::plain(root.path(), "b");
        assert_eq!(
            b.entry.lenders.len(),
            1,
            "a is b's only lender, b is not its own"
        );
        b.fetch(&chunks[..1]);
        assert_eq!(b.reads(), 1, "the gate needs one read of b's own");
        for c in &chunks[1..] {
            b.fetch(std::slice::from_ref(c));
        }
        assert_eq!(b.reads(), 1, "b fetched chunks a holds");
        b.assert_holds(&chunks);
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support file-backed mmap")]
    fn nothing_is_borrowed_before_an_own_backend_read() {
        let root = TempDir::new().unwrap();
        let chunks = chunks(&blob_info());
        Image::plain(root.path(), "a").fetch(&chunks);
        let b = Image::plain(root.path(), "b");
        b.fetch(&chunks[1..2]);
        assert_eq!(b.reads(), 1, "b borrowed before its own backend served it");
        b.assert_holds(&chunks[1..2]);
    }

    /// Holes are skipped before reading, so they are no strike against the lender.
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support file-backed mmap")]
    #[cfg(target_os = "linux")]
    fn a_hole_in_the_lender_is_fetched() {
        let root = TempDir::new().unwrap();
        let chunks = chunks(&blob_info());
        let a = Image::plain(root.path(), "a");
        a.fetch(&chunks[..2]);
        a.fetch(&chunks[5..6]);
        let b = Image::plain(root.path(), "b");
        b.fetch(&chunks[..1]);
        b.fetch(&chunks[1..2]);
        assert_eq!(b.reads(), 1);
        for c in &chunks[2..5] {
            b.fetch(std::slice::from_ref(c));
        }
        assert_eq!(b.reads(), 4, "chunks 2 to 4 are holes in a");
        b.fetch(&chunks[5..6]);
        assert_eq!(b.reads(), 4, "holes struck a off");
        b.assert_holds(&chunks[..6]);
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support file-backed mmap")]
    fn a_lender_failing_validation_is_dropped_after_three_strikes() {
        let root = TempDir::new().unwrap();
        let chunks = chunks(&blob_info());
        let a = Image::plain(root.path(), "a");
        a.fetch(&chunks);
        a.entry
            .file
            .write_all_at(&[0xa5; CHUNK as usize * 3], CHUNK)
            .unwrap();
        let b = Image::plain(root.path(), "b");
        b.fetch(&chunks[..1]);
        for (i, c) in chunks[1..4].iter().enumerate() {
            b.fetch(std::slice::from_ref(c));
            assert_eq!(b.reads(), 2 + i, "garbage in a was not fetched again");
        }
        assert!(b.entry.lenders[0].file().is_none(), "a was not dropped");
        b.fetch(&chunks[4..5]);
        assert_eq!(b.reads(), 5, "b borrowed from a dropped lender");
        b.assert_holds(&chunks[..5]);
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support file-backed mmap")]
    fn a_chunk_without_a_digest_is_not_borrowed() {
        let root = TempDir::new().unwrap();
        let info = blob_info();
        let chunks = chunks(&info);
        Image::plain(root.path(), "a").fetch(&chunks);
        let fanotify = |c: &mut CacheConfigV2| c.cache_type = "fanotify".to_string();
        let b = Image::open(root.path(), "b", fanotify);
        let mut digests = digests_of(&chunks);
        digests[2] = None;
        b.entry.add_chunk_digests(&digests).unwrap();
        b.fetch(&chunks[..1]);
        b.fetch(&chunks[1..2]);
        assert_eq!(b.reads(), 1, "a chunk with a digest is borrowed");
        assert!(
            b.entry
                .chunk_map
                .check_ready_and_mark_pending(chunks[2].as_ref(), PendingOwner::new())
                .is_ok()
        );
        assert_eq!(
            b.entry
                .borrow_chunk(chunks[2].as_ref(), PendingOwner::new()),
            None
        );
    }

    /// A bootstrap naming the chunks of a filled cache by another algorithm is served from it:
    /// intact chunks without a fetch, corrupt ones fetched again, none before it matched the new
    /// digest. One contradicting the recorded digests under the same algorithm is refused.
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support file-backed mmap")]
    fn another_digest_algorithm_rechecks_the_cached_chunks() {
        use digest::Algorithm::{Blake3, KangarooTwelve, Sha256};
        for (old, new) in [
            (Sha256, Blake3),
            (Blake3, Sha256),
            (Sha256, KangarooTwelve),
            (KangarooTwelve, Blake3),
        ] {
            let root = TempDir::new().unwrap();
            let a = Image::fanotify(root.path(), "a", old);
            let old_chunks = chunks(&a.entry.blob_info);
            a.entry.add_chunk_digests(&digests_of(&old_chunks)).unwrap();
            a.fetch(&old_chunks[..4]);
            let file = a.data_file();
            drop(a);

            let same = Image::fanotify(root.path(), "a", old);
            let mut wrong = digests_of(&old_chunks);
            wrong[2].as_mut().unwrap().digest.data[0] ^= 1;
            assert!(same.entry.add_chunk_digests(&wrong).is_err());
            same.entry
                .add_chunk_digests(&digests_of(&old_chunks))
                .unwrap();
            same.assert_holds(&old_chunks[..4]);
            drop(same);

            // Digests of the other algorithm that the data does not match get nothing served.
            let b = Image::fanotify(root.path(), "a", new);
            let new_chunks = chunks(&b.entry.blob_info);
            let mut wrong = digests_of(&new_chunks);
            wrong[0].as_mut().unwrap().digest.data[0] ^= 1;
            b.entry.add_chunk_digests(&wrong).unwrap();
            assert!(b.entry.fetch_chunk_run(&new_chunks[..1], false).is_err());
            assert!(!b.entry.chunk_map.is_ready(new_chunks[0].as_ref()).unwrap());
            drop(b);

            File::options()
                .write(true)
                .open(&file)
                .unwrap()
                .write_all_at(&[0xa5; 8], CHUNK)
                .unwrap();
            let b = Image::fanotify(root.path(), "a", new);
            b.entry.add_chunk_digests(&digests_of(&new_chunks)).unwrap();
            for c in &new_chunks {
                assert!(!b.entry.chunk_map.is_ready(c.as_ref()).unwrap());
            }
            assert!(!b.entry.is_data_verified());
            b.fetch(&new_chunks[..1]);
            b.fetch(&new_chunks[2..4]);
            assert_eq!(b.reads(), 0, "intact chunks were fetched again");
            b.fetch(&new_chunks[1..2]);
            assert_eq!(b.reads(), 1, "the corrupt chunk was not fetched again");
            b.assert_holds(&new_chunks[..4]);
        }
    }

    /// Openers of one cache share its ready bits, so while one serves it, digests replacing the
    /// recorded ones are refused, whether a chunk is ready or not, and leave it as it was.
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support file-backed mmap")]
    fn a_cache_in_use_keeps_its_digest_algorithm() {
        use digest::Algorithm::{Blake3, Sha256};
        for filled in [0, 3] {
            let root = TempDir::new().unwrap();
            let a = Image::fanotify(root.path(), "a", Sha256);
            let a_chunks = chunks(&a.entry.blob_info);
            a.entry.add_chunk_digests(&digests_of(&a_chunks)).unwrap();
            if filled > 0 {
                a.fetch(&a_chunks[..filled]);
            }

            let b = Image::fanotify(root.path(), "a", Blake3);
            let b_digests = digests_of(&chunks(&b.entry.blob_info));
            assert!(b.entry.add_chunk_digests(&b_digests).is_err());
            // Agreeing openers still share it, a refused one does not hold on to it.
            let same = Image::fanotify(root.path(), "a", Sha256);
            same.entry
                .add_chunk_digests(&digests_of(&a_chunks))
                .unwrap();
            drop(same);
            a.assert_holds(&a_chunks[..filled]);
            a.fetch(&a_chunks);
            a.assert_holds(&a_chunks);
            drop(a);
            // Alone, it is served.
            b.entry.add_chunk_digests(&b_digests).unwrap();
            drop(b);

            // Its own cache dir serves the other algorithm at the same time.
            let a = Image::fanotify(root.path(), "a", Sha256);
            a.entry.add_chunk_digests(&digests_of(&a_chunks)).unwrap();
            a.fetch(&a_chunks);
            assert_eq!(a.reads(), 0);
            let c = Image::fanotify(root.path(), "c", Blake3);
            let c_chunks = chunks(&c.entry.blob_info);
            c.entry.add_chunk_digests(&b_digests).unwrap();
            c.fetch(&c_chunks);
            c.assert_holds(&c_chunks);
            a.assert_holds(&a_chunks);
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support file-backed mmap")]
    fn raw_and_encrypted_caches_do_not_borrow() {
        let root = TempDir::new().unwrap();
        let chunks = chunks(&blob_info());
        Image::plain(root.path(), "a").fetch(&chunks);
        let raw = Image::open(root.path(), "raw", |c| c.cache_compressed = true);
        let encrypted = Image::open(root.path(), "enc", |c| {
            let f = c.file_cache.as_mut().unwrap();
            f.enable_encryption = true;
            f.encryption_key = RedactedString::new("01".repeat(16) + &"02".repeat(16));
        });
        for image in [raw, encrypted] {
            assert!(image.entry.lenders.is_empty());
            image.entry.backend_served.store(true, Ordering::Release);
            assert_eq!(
                image
                    .entry
                    .borrow_chunk(chunks[1].as_ref(), PendingOwner::new()),
                None
            );
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support file-backed mmap")]
    fn an_unlinked_lender_is_dropped() {
        let root = TempDir::new().unwrap();
        let chunks = chunks(&blob_info());
        let a = Image::plain(root.path(), "a");
        a.fetch(&chunks);
        let b = Image::plain(root.path(), "b");
        b.fetch(&chunks[..1]);
        b.fetch(&chunks[1..2]);
        assert_eq!(b.reads(), 1);
        std::fs::remove_file(a.data_file()).unwrap();
        b.fetch(&chunks[2..3]);
        assert_eq!(b.reads(), 2, "b borrowed from an unlinked file");
        assert!(b.entry.lenders[0].file().is_none());
    }

    /// A lender shrunk, or with a hole punched, after it was listed lends nothing there: those
    /// chunks are fetched, and what b holds is right.
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support file-backed mmap")]
    #[cfg(target_os = "linux")]
    fn a_truncated_or_punched_lender_is_fetched() {
        use std::os::unix::io::AsRawFd;

        let root = TempDir::new().unwrap();
        let chunks = chunks(&blob_info());
        let a = Image::plain(root.path(), "a");
        a.fetch(&chunks);
        let b = Image::plain(root.path(), "b");
        b.fetch(&chunks[..1]);
        b.fetch(&chunks[1..2]);
        assert_eq!(b.reads(), 1);
        // Chunk 2 punched out, chunk 3 cut short, the rest gone.
        // SAFETY: `fallocate` only takes integers; the file is open for the call.
        let punched = unsafe {
            libc::fallocate(
                a.entry.file.as_raw_fd(),
                libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                2 * CHUNK as libc::off_t,
                CHUNK as libc::off_t,
            )
        };
        assert_eq!(punched, 0, "{}", std::io::Error::last_os_error());
        a.entry.file.set_len(3 * CHUNK + 100).unwrap();
        for c in &chunks[2..] {
            b.fetch(std::slice::from_ref(c));
        }
        assert_eq!(b.reads(), 1 + chunks.len() - 2, "b borrowed what a lost");
        b.assert_holds(&chunks);
    }

    /// Borrowing reads a lender through a descriptor that cannot write it.
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support file-backed mmap")]
    fn a_lender_is_opened_read_only() {
        use std::os::unix::io::AsRawFd;

        let root = TempDir::new().unwrap();
        let chunks = chunks(&blob_info());
        Image::plain(root.path(), "a").fetch(&chunks);
        let b = Image::plain(root.path(), "b");
        b.fetch(&chunks[..1]);
        b.fetch(&chunks[1..2]);
        assert_eq!(b.reads(), 1);
        let file = b.entry.lenders[0].file().unwrap();
        // SAFETY: `fcntl(F_GETFL)` only reads the flags of the open descriptor.
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
        assert!(flags >= 0, "{}", std::io::Error::last_os_error());
        assert_eq!(flags & libc::O_ACCMODE, libc::O_RDONLY);
    }

    /// A user read, the FUSE and block device path, borrows too.
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support file-backed mmap")]
    fn a_user_read_borrows() {
        use crate::device::{BlobIoChunk, BlobIoDesc, BlobIoVec};

        let root = TempDir::new().unwrap();
        let info = blob_info();
        let chunks = chunks(&info);
        Image::plain(root.path(), "a").fetch(&chunks);
        let b = Image::plain(root.path(), "b");
        let read = |c: &Arc<dyn BlobChunkInfo>| {
            let mut iovec = BlobIoVec::new(info.clone());
            iovec.push(BlobIoDesc::new(
                info.clone(),
                BlobIoChunk::from(c.clone()),
                0,
                CHUNK as u32,
                true,
            ));
            let mut buf = vec![0u8; CHUNK as usize];
            // SAFETY: `buf` outlives the read and is not otherwise accessed during it.
            let slice = unsafe { FileVolatileSlice::from_raw_ptr(buf.as_mut_ptr(), buf.len()) };
            assert_eq!(b.entry.read(&mut iovec, &[slice]).unwrap(), CHUNK as usize);
            let offset = c.uncompressed_offset();
            assert!(
                buf.iter()
                    .enumerate()
                    .all(|(i, v)| *v == byte(offset + i as u64))
            );
        };
        read(&chunks[0]);
        assert_eq!(b.reads(), 1);
        read(&chunks[1]);
        assert_eq!(b.reads(), 1, "the user read fetched a chunk a holds");
        assert!(b.entry.chunk_map.is_ready(chunks[1].as_ref()).unwrap());
    }

    /// Only a cache dir naming the same backend identity lends: an image whose own backend is
    /// another registry, or that names none, borrows nothing even though it can read the blob.
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support file-backed mmap")]
    fn only_a_cache_of_the_same_backend_lends() {
        let root = TempDir::new().unwrap();
        let chunks = chunks(&blob_info());
        Image::plain(root.path(), "a").fetch(&chunks);
        for (name, identity) in [("other", Some("https://attacker.test/app")), ("none", None)] {
            let b = Image::open_as(root.path(), name, identity, |_| {});
            assert!(b.entry.lenders.is_empty(), "{name} lists a lender");
            b.fetch(&chunks[..1]);
            b.fetch(&chunks[1..2]);
            assert_eq!(b.reads(), 2, "{name} borrowed");
        }
        let b = Image::plain(root.path(), "same");
        b.fetch(&chunks[..1]);
        b.fetch(&chunks[1..2]);
        assert_eq!(b.reads(), 1, "the same backend did not borrow");
    }

    /// A chunk carrying the default digest (blob meta without inlined digests) is not borrowed,
    /// and trying it is no strike against the lender.
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support file-backed mmap")]
    fn a_default_digest_chunk_is_not_borrowed() {
        let root = TempDir::new().unwrap();
        let chunks = chunks(&blob_info());
        Image::plain(root.path(), "a").fetch(&chunks);
        let b = Image::plain(root.path(), "b");
        b.fetch(&chunks[..1]);
        let undigested = MockChunkInfo {
            block_id: RafsDigest::default(),
            index: 1,
            compress_size: CHUNK as u32,
            uncompress_size: CHUNK as u32,
            compress_offset: CHUNK,
            uncompress_offset: CHUNK,
            ..Default::default()
        };
        for _ in 0..4 {
            assert_eq!(b.entry.borrow_chunk(&undigested, PendingOwner::new()), None);
        }
        b.fetch(&chunks[2..3]);
        assert_eq!(b.reads(), 1, "the default digest struck the lender off");
    }

    /// A user read whose borrowed chunk cannot be written takes the chunk's pending mark again
    /// before fetching it, so it waits for another reader that marked the chunk meanwhile and
    /// never clears that reader's mark.
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support file-backed mmap")]
    fn a_user_read_whose_borrowed_write_fails_holds_its_mark() {
        use crate::device::{BlobIoChunk, BlobIoDesc, BlobIoVec};
        use std::os::unix::io::AsRawFd;

        let root = TempDir::new().unwrap();
        let info = blob_info();
        let chunks = chunks(&info);
        Image::plain(root.path(), "a").fetch(&chunks);
        let b = Image::plain(root.path(), "b");
        b.fetch(&chunks[..1]);
        // Every later write of b's cache fails: its descriptor now reads only.
        let read_only = std::fs::File::open(b.data_file()).unwrap();
        // SAFETY: both descriptors are open; the cache's number now names a read-only file.
        assert!(unsafe { libc::dup2(read_only.as_raw_fd(), b.entry.file.as_raw_fd()) } >= 0);
        // Another reader marks the chunk in the window the failed write opens, and checks its
        // mark is still its own before giving it up.
        let other_kept_its_mark = Arc::new(Mutex::new(None));
        {
            let (entry, chunk, kept) = (
                Arc::downgrade(&b.entry),
                chunks[1].clone(),
                other_kept_its_mark.clone(),
            );
            *b.entry.after_failed_borrow.lock().unwrap() = Some(Box::new(move || {
                let entry = entry.upgrade().unwrap();
                let other = PendingOwner::new();
                assert!(
                    !entry
                        .chunk_map
                        .check_ready_and_mark_pending(chunk.as_ref(), other)
                        .unwrap()
                );
                let (chunk, kept) = (chunk.clone(), kept.clone());
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(300));
                    *kept.lock().unwrap() =
                        Some(entry.chunk_map.is_pending(chunk.as_ref()).unwrap());
                    entry.chunk_map.clear_pending(chunk.as_ref(), other);
                });
            }));
        }
        let mut iovec = BlobIoVec::new(info.clone());
        iovec.push(BlobIoDesc::new(
            info.clone(),
            BlobIoChunk::from(chunks[1].clone()),
            0,
            CHUNK as u32,
            true,
        ));
        let mut buf = vec![0u8; CHUNK as usize];
        // SAFETY: `buf` outlives the read and is not otherwise accessed during it.
        let slice = unsafe { FileVolatileSlice::from_raw_ptr(buf.as_mut_ptr(), buf.len()) };
        assert_eq!(b.entry.read(&mut iovec, &[slice]).unwrap(), CHUNK as usize);
        assert!(
            buf.iter()
                .enumerate()
                .all(|(i, v)| *v == byte(CHUNK + i as u64))
        );
        assert_eq!(
            b.reads(),
            2,
            "the chunk was not fetched after the failed borrow"
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        while other_kept_its_mark.lock().unwrap().is_none()
            || b.entry.chunk_map.is_pending(chunks[1].as_ref()).unwrap()
        {
            assert!(Instant::now() < deadline, "a mark was left pending");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            *other_kept_its_mark.lock().unwrap(),
            Some(true),
            "the read cleared another reader's mark"
        );
    }

    /// A single-bio read that fails after marking its chunk leaves no mark behind, so the next
    /// reader takes the chunk at once instead of waiting out the fill timeout.
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support file-backed mmap")]
    fn a_failed_read_leaves_no_mark() {
        use crate::device::{BlobChunkFlags, BlobIoChunk, BlobIoDesc, BlobIoVec};

        let root = TempDir::new().unwrap();
        let info = blob_info();
        let a = Image::plain(root.path(), "a");
        // A batch chunk without blob meta: the dispatch fails after the chunk is marked.
        let chunk: Arc<dyn BlobChunkInfo> = Arc::new(MockChunkInfo {
            index: 1,
            flags: BlobChunkFlags::BATCH,
            compress_size: CHUNK as u32,
            uncompress_size: CHUNK as u32,
            compress_offset: CHUNK,
            uncompress_offset: CHUNK,
            ..Default::default()
        });
        let mut iovec = BlobIoVec::new(info.clone());
        iovec.push(BlobIoDesc::new(
            info.clone(),
            BlobIoChunk::from(chunk.clone()),
            0,
            CHUNK as u32,
            true,
        ));
        let mut buf = vec![0u8; CHUNK as usize];
        // SAFETY: `buf` outlives the read and is not otherwise accessed during it.
        let slice = unsafe { FileVolatileSlice::from_raw_ptr(buf.as_mut_ptr(), buf.len()) };
        assert!(a.entry.read(&mut iovec, &[slice]).is_err());
        assert!(
            !a.entry.chunk_map.is_pending(chunk.as_ref()).unwrap(),
            "the failed read left its mark"
        );
        let started = Instant::now();
        let next = PendingOwner::new();
        assert!(
            !a.entry
                .chunk_map
                .check_ready_and_mark_pending(chunk.as_ref(), next)
                .unwrap()
        );
        assert!(started.elapsed() < Duration::from_secs(1));
        a.entry.chunk_map.clear_pending(chunk.as_ref(), next);
    }

    /// Descriptors of this process open on `path`.
    #[cfg(target_os = "linux")]
    fn fds_on(path: &Path) -> usize {
        std::fs::read_dir("/proc/self/fd")
            .unwrap()
            .flatten()
            .filter(|e| std::fs::read_link(e.path()).is_ok_and(|l| l == path))
            .count()
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support file-backed mmap")]
    #[cfg(target_os = "linux")]
    fn releasing_a_dir_closes_its_lender_descriptors() {
        let root = TempDir::new().unwrap();
        let chunks = chunks(&blob_info());
        let a = Image::plain(root.path(), "a");
        a.fetch(&chunks);
        let path = a.data_file();
        let own = fds_on(&path);
        let b = Image::plain(root.path(), "b");
        b.fetch(&chunks[..2]);
        b.fetch(&chunks[2..3]);
        assert_eq!(b.reads(), 1);
        assert_eq!(fds_on(&path), own + 1, "b holds one descriptor of a");
        release_lenders_under(&root.path().join("a"));
        assert_eq!(
            fds_on(&path),
            own,
            "the lender descriptor outlived its release"
        );
    }
}
