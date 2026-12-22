// Copyright 2020 Ant Group. All rights reserved.
// Copyright (C) 2021 Alibaba Cloud. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use nydus_api::{CacheConfigV2, MetadataSource};
use nydus_utils::crypt;
use nydus_utils::metrics::BlobcacheMetrics;

use crate::backend::BlobBackend;
#[cfg(feature = "dedup")]
use crate::cache::CasMgr;
use crate::cache::borrow::find_lenders;
use crate::cache::cachedfile::{BootstrapDigests, FileCacheEntry, FileCacheMeta, data_file_stamp};
use crate::cache::state::{
    BlobStateMap, ChunkMap, DigestedChunkMap, IndexedChunkMap, NoopChunkMap,
};
use crate::cache::worker::{AsyncPrefetchConfig, AsyncWorkerMgr};
use crate::cache::{BlobCache, BlobCacheMgr, SINGLE_INFLIGHT_WAIT_TIMEOUT};
use crate::device::{BlobFeatures, BlobInfo};
use crate::utils::get_path_from_file;
use crate::{StorageError, StorageResult};

pub const BLOB_RAW_FILE_SUFFIX: &str = ".blob.raw";
pub const BLOB_DATA_FILE_SUFFIX: &str = ".blob.data";

/// An implementation of [BlobCacheMgr](../trait.BlobCacheMgr.html) to improve performance by
/// caching uncompressed blob with local storage.
#[derive(Clone)]
pub struct FileCacheMgr {
    blobs: Arc<RwLock<HashMap<String, Arc<FileCacheEntry>>>>,
    backend: Arc<dyn BlobBackend>,
    metrics: Arc<BlobcacheMetrics>,
    prefetch_config: Arc<AsyncPrefetchConfig>,
    worker_mgr: Arc<AsyncWorkerMgr>,
    work_dir: String,
    validate: bool,
    // The cache file is the EROFS device the kernel reads; see `FileCacheEntry::new_file_cache`.
    fanotify: bool,
    disable_indexed_map: bool,
    cache_raw_data: bool,
    cache_encrypted: bool,
    cache_convergent_encryption: bool,
    cache_encryption_key: String,
    closed: Arc<AtomicBool>,
    user_io_batch_size: u32,
    metadata_source: MetadataSource,
    borrow_from: Vec<String>,
    fill_wait: Duration,
    reopen_wait: Duration,
}

impl FileCacheMgr {
    /// Create a new instance of `FileCacheMgr`.
    pub fn new(
        config: &CacheConfigV2,
        backend: Arc<dyn BlobBackend>,
        id: &str,
        user_io_batch_size: u32,
        metadata_source: MetadataSource,
    ) -> StorageResult<FileCacheMgr> {
        let blob_cfg = config
            .get_filecache_config()
            .map_err(|e| StorageError::InvalidArgument(e.to_string()))?;
        let work_dir = blob_cfg
            .get_work_dir()
            .map_err(|e| StorageError::InvalidArgument(e.to_string()))?;
        let fill_wait = blob_cfg
            .pending_fill_timeout()
            .map_err(|e| StorageError::InvalidArgument(e.to_string()))?
            .unwrap_or(Duration::from_millis(SINGLE_INFLIGHT_WAIT_TIMEOUT));
        let reopen_wait = blob_cfg
            .reopen_timeout()
            .map_err(|e| StorageError::InvalidArgument(e.to_string()))?;
        let metrics = BlobcacheMetrics::new(id, work_dir);
        let prefetch_config: Arc<AsyncPrefetchConfig> = Arc::new((&config.prefetch).into());
        let worker_mgr = AsyncWorkerMgr::new(metrics.clone(), prefetch_config.clone())
            .map_err(|e| StorageError::cache_io("start the prefetch workers", e))?;

        Ok(FileCacheMgr {
            blobs: Arc::new(RwLock::new(HashMap::new())),
            backend,
            metrics,
            prefetch_config,
            worker_mgr: Arc::new(worker_mgr),
            work_dir: work_dir.to_owned(),
            disable_indexed_map: blob_cfg.disable_indexed_map,
            validate: config.cache_validate,
            fanotify: config.is_fanotify(),
            cache_raw_data: config.cache_compressed,
            cache_encrypted: blob_cfg.enable_encryption,
            cache_convergent_encryption: blob_cfg.enable_convergent_encryption,
            cache_encryption_key: blob_cfg.encryption_key.expose().to_string(),
            closed: Arc::new(AtomicBool::new(false)),
            user_io_batch_size,
            metadata_source,
            borrow_from: blob_cfg.borrow_from.clone(),
            fill_wait,
            reopen_wait,
        })
    }

    // Get the file cache entry for the specified blob object.
    fn get(&self, blob: &Arc<BlobInfo>) -> Option<Arc<FileCacheEntry>> {
        self.blobs.read().unwrap().get(&blob.blob_id()).cloned()
    }

    // Create a file cache entry for the specified blob object if not present, otherwise
    // return the existing one.
    pub(crate) fn get_or_create_cache_entry(
        &self,
        blob: &Arc<BlobInfo>,
    ) -> StorageResult<Arc<FileCacheEntry>> {
        if let Some(entry) = self.get(blob) {
            return Ok(entry);
        }

        // Unserialized: a racing opener's drop_stale_chunk_map can unlink this map; restart re-fetches.
        let entry = FileCacheEntry::new_file_cache(
            self,
            blob.clone(),
            self.prefetch_config.clone(),
            self.worker_mgr.clone(),
        )?;
        let entry = Arc::new(entry);
        let mut guard = self.blobs.write().unwrap();
        if let Some(entry) = guard.get(&blob.blob_id()) {
            Ok(entry.clone())
        } else {
            let blob_id = blob.blob_id();
            guard.insert(blob_id.clone(), entry.clone());
            self.metrics
                .underlying_files
                .lock()
                .unwrap()
                .insert(blob_id + BLOB_DATA_FILE_SUFFIX);
            Ok(entry)
        }
    }
}

impl BlobCacheMgr for FileCacheMgr {
    fn init(&self) -> StorageResult<()> {
        AsyncWorkerMgr::start(self.worker_mgr.clone())
            .map_err(|e| StorageError::cache_io("start the prefetch workers", e))
    }

    fn destroy(&self) {
        if !self.closed.load(Ordering::Acquire) {
            self.closed.store(true, Ordering::Release);
            self.worker_mgr.stop();
            self.backend().shutdown();
            self.metrics.release();
        }
    }

    fn gc(&self, id: Option<&str>) -> bool {
        let mut reclaim = Vec::new();

        if let Some(blob_id) = id {
            reclaim.push(blob_id.to_string());
        } else {
            let guard = self.blobs.write().unwrap();
            for (id, entry) in guard.iter() {
                if Arc::strong_count(entry) == 1 {
                    reclaim.push(id.to_owned());
                }
            }
        }

        for key in reclaim.iter() {
            let mut guard = self.blobs.write().unwrap();
            if let Some(entry) = guard.get(key)
                && Arc::strong_count(entry) == 1
            {
                guard.remove(key);
            }
        }

        self.blobs.read().unwrap().is_empty()
    }

    fn backend(&self) -> &dyn BlobBackend {
        self.backend.as_ref()
    }

    fn get_blob_cache(&self, blob_info: &Arc<BlobInfo>) -> StorageResult<Arc<dyn BlobCache>> {
        self.get_or_create_cache_entry(blob_info)
            .map(|v| v as Arc<dyn BlobCache>)
    }

    fn check_stat(&self) {}
}

impl Drop for FileCacheMgr {
    fn drop(&mut self) {
        self.destroy();
    }
}

impl FileCacheEntry {
    fn new_file_cache(
        mgr: &FileCacheMgr,
        blob_info: Arc<BlobInfo>,
        prefetch_config: Arc<AsyncPrefetchConfig>,
        workers: Arc<AsyncWorkerMgr>,
    ) -> StorageResult<Self> {
        let is_separate_meta = blob_info.has_feature(BlobFeatures::SEPARATE);
        let is_tarfs = blob_info.features().is_tarfs();
        let is_batch = blob_info.has_feature(BlobFeatures::BATCH);
        let is_zran = blob_info.has_feature(BlobFeatures::ZRAN);
        let blob_id = blob_info.blob_id();
        if !crate::utils::is_plain_file_name(&blob_id) {
            return Err(StorageError::InvalidArgument(format!(
                "blob id {:?} is not a plain file name",
                blob_id
            )));
        }
        let blob_meta_id = if is_separate_meta {
            blob_info
                .get_blob_meta_id()
                .map_err(|e| StorageError::InvalidState(e.to_string()))?
        } else {
            blob_id.clone()
        };
        let reader = mgr.backend.get_reader(&blob_id).map_err(|e| {
            StorageError::InvalidData(format!("failed to get reader for blob {}, {}", blob_id, e))
        })?;
        let blob_file_path = format!("{}/{}", mgr.work_dir, blob_id);
        let blob_meta_reader = if is_separate_meta {
            match mgr.backend.get_reader(&blob_meta_id) {
                Ok(reader) => Some(reader),
                // The meta blob is only the source of the cached blob meta file, so a cached copy
                // serves without it (an auto-accel zran index collected from containerd's content
                // store, say). That copy is loaded and checked against the bootstrap below.
                Err(e)
                    if Path::new(&crate::meta::blob_meta_file_path(&blob_file_path)).is_file() =>
                {
                    warn!(
                        "blob {blob_id}: meta blob {blob_meta_id} unavailable ({e}); serving its cached copy"
                    );
                    None
                }
                Err(e) => {
                    return Err(StorageError::InvalidData(format!(
                        "failed to get reader for blob.meta {}, {}",
                        blob_id, e
                    )));
                }
            }
        } else {
            Some(reader.clone())
        };

        // Turn off chunk deduplication in case of cache data encryption is enabled or is tarfs, and
        // for fanotify, whose chunks must not become ready by a copy that skips validation.
        let cas_mgr = if mgr.cache_encrypted || mgr.cache_raw_data || is_tarfs || mgr.fanotify {
            if !mgr.fanotify {
                warn!("chunk deduplication trun off");
            }
            None
        } else {
            #[cfg(feature = "dedup")]
            {
                CasMgr::get_singleton()
            }
            #[cfg(not(feature = "dedup"))]
            None
        };

        let blob_compressed_size = Self::get_blob_size(&reader, &blob_info)?;
        let blob_uncompressed_size = blob_info.uncompressed_size();
        let is_legacy_stargz = blob_info.is_legacy_stargz();

        let (
            file,
            meta,
            chunk_map,
            is_direct_chunkmap,
            is_get_blob_object_supported,
            need_validation,
            bootstrap_digests,
        ) = if is_tarfs {
            let file = OpenOptions::new()
                .create(false)
                .write(false)
                .read(true)
                .open(blob_file_path)
                .map_err(|e| StorageError::cache_io("open the blob cache file", e))?;
            let chunk_map = Arc::new(
                BlobStateMap::from(NoopChunkMap::new(true)).with_wait_limit(mgr.fill_wait),
            ) as Arc<dyn ChunkMap>;
            (file, None, chunk_map, true, true, false, None)
        } else {
            let suffix = if mgr.cache_raw_data {
                BLOB_RAW_FILE_SUFFIX
            } else {
                BLOB_DATA_FILE_SUFFIX
            };
            let blob_data_file_path = blob_file_path.clone() + suffix;
            let cached_file_size = if mgr.cache_raw_data {
                blob_info.compressed_data_size()
            } else {
                blob_info.uncompressed_size()
            };
            Self::drop_stale_chunk_map(&blob_file_path, &blob_data_file_path, cached_file_size)?;
            let (chunk_map, is_direct_chunkmap) =
                Self::create_chunk_map(mgr, &blob_info, &blob_file_path)?;
            // Validation is supported by RAFS v5 (which has no meta_ci) or v6 with chunk digest array.
            // External blobs carry no chunk digest, so they can't be validated by digest.
            let validation_supported = !blob_info.meta_ci_is_valid()
                || blob_info.has_feature(BlobFeatures::INLINED_CHUNK_DIGEST);
            // The kernel reads a fanotify cache file directly, with nothing to check it on the
            // way, so every fill is validated whatever the configuration says. Its digests come
            // from the bootstrap (`add_chunk_digests`), so the blob meta need not carry any.
            let need_validation =
                (mgr.fanotify || (mgr.validate && validation_supported) || !is_direct_chunkmap)
                    && !is_legacy_stargz
                    && !blob_info.is_external();
            // Neither carries digests to validate a fill against.
            if mgr.fanotify && (is_legacy_stargz || blob_info.is_external()) {
                return Err(StorageError::InvalidArgument(format!(
                    "blob {blob_id}: a fanotify cache cannot serve a legacy stargz or external \
                     blob, whose fills cannot be validated"
                )));
            }
            let bootstrap_digests = if mgr.fanotify {
                Some(BootstrapDigests::open(
                    format!("{}.digests", blob_data_file_path),
                    blob_info.chunk_count() as usize,
                )?)
            } else {
                None
            };
            // Chunks a non-fanotify opener fills are not checked against digests, and without
            // the digest file nothing records what the ready chunks were checked against; either
            // way the file can no longer claim that all of them were.
            if !bootstrap_digests.as_ref().is_some_and(|(_, found)| *found)
                && let Some(map) = chunk_map.as_range_map()
            {
                map.set_verified(None).or_else(|e| match e {
                    StorageError::Unsupported => Ok(()),
                    e => Err(e),
                })?;
            }
            // Every opener records its boot before a ready bit, since a fanotify daemon may
            // serve these files next. The kernel reads a fanotify cache's ready chunks unchecked,
            // and after a crash their bytes may have been lost with the page cache: a map
            // another boot left unsealed, or an older release filled, forgets them, keeping the
            // data file for the fills to recheck.
            if let Some(map) = chunk_map.as_range_map() {
                match map.adopt_boot(crate::utils::boot_id(), mgr.fanotify) {
                    Ok(true) => warn!(
                        "blob {blob_id}: cache not known to be on stable storage (not sealed \
                         before the last reboot, or filled by an older release); rechecking its \
                         cached chunks as they are read"
                    ),
                    Ok(false) | Err(StorageError::Unsupported) => {}
                    Err(e) => return Err(e),
                }
            }
            // Set cache file to its expected size.
            let file = OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .read(true)
                .open(blob_data_file_path)
                .map_err(|e| StorageError::cache_io("open the blob data file", e))?;
            let file_size = file
                .metadata()
                .map_err(|e| StorageError::cache_io("stat the blob cache file", e))?
                .len();
            if file_size == 0 || file_size < cached_file_size {
                file.set_len(cached_file_size)
                    .map_err(|e| StorageError::cache_io("size the blob cache file", e))?;
            } else if cached_file_size != 0 && file_size != cached_file_size {
                let msg = format!(
                    "blob data file size doesn't match: got 0x{:x}, expect 0x{:x}",
                    file_size, cached_file_size
                );
                return Err(StorageError::InvalidArgument(msg));
            }
            // A verified map vouches for the data file only at the stamp it recorded. Drop the
            // record of a file changed since, before a fill stores the current stamp over it
            // and makes the unchecked chunks read as verified again.
            if bootstrap_digests.is_some()
                && let Some(map) = chunk_map.as_range_map()
                && !map.is_verified(data_file_stamp(&file)?)
            {
                map.set_verified(None)?;
            }
            // A fanotify cache validates against the bootstrap, never the blob's own digests.
            let load_chunk_digest = (need_validation && !mgr.fanotify) || cas_mgr.is_some();
            // A chunkdict-generated blob carries no valid chunk info, so building a
            // `FileCacheMeta` over it reads garbage; only `meta_ci_is_valid()` gates this.
            let meta = if blob_info.meta_ci_is_valid() {
                // Without a reader the cached copy is all there is: load it now, so a bad copy
                // fails the entry instead of every read.
                let sync = blob_meta_reader.is_none();
                let meta = FileCacheMeta::new(
                    blob_file_path,
                    blob_info.clone(),
                    blob_meta_reader,
                    sync,
                    load_chunk_digest,
                    mgr.metadata_source,
                )?;
                Some(meta)
            } else {
                None
            };
            let is_get_blob_object_supported = meta.is_some() && is_direct_chunkmap;
            (
                file,
                meta,
                chunk_map,
                is_direct_chunkmap,
                is_get_blob_object_supported,
                need_validation,
                bootstrap_digests.map(|(digests, _)| digests),
            )
        };

        let (cache_cipher_object, cache_cipher_context) = if mgr.cache_encrypted {
            let key = hex::decode(mgr.cache_encryption_key.clone()).map_err(|_e| {
                StorageError::InvalidArgument("invalid cache file encryption key".to_string())
            })?;
            let cipher = crypt::Algorithm::Aes128Xts.new_cipher().map_err(|e| {
                StorageError::InvalidState(format!("failed to create cipher, {}", e))
            })?;
            let ctx = crypt::CipherContext::new(
                key,
                [0u8; 16].to_vec(),
                mgr.cache_convergent_encryption,
                crypt::Algorithm::Aes128Xts,
            )
            .map_err(|e| {
                StorageError::InvalidState(format!("failed to create cipher context, {}", e))
            })?;
            (Arc::new(cipher), Arc::new(ctx))
        } else {
            (Default::default(), Default::default())
        };

        let lenders = if mgr.cache_encrypted || mgr.cache_raw_data || is_tarfs {
            Vec::new()
        } else {
            find_lenders(
                &mgr.borrow_from,
                std::path::Path::new(&mgr.work_dir),
                &format!("{blob_id}{BLOB_DATA_FILE_SUFFIX}"),
                &file,
                mgr.reopen_wait,
            )
        };

        let mut blob_data_file_path = String::new();
        if cas_mgr.is_some() {
            blob_data_file_path = if let Some(path) = get_path_from_file(&file) {
                path
            } else {
                warn!("can't get path from file");
                "".to_string()
            }
        }

        trace!(
            "filecache entry: is_raw_data {}, direct {}, legacy_stargz {}, separate_meta {}, tarfs {}, batch {}, zran {}",
            mgr.cache_raw_data,
            is_direct_chunkmap,
            is_legacy_stargz,
            is_separate_meta,
            is_tarfs,
            is_batch,
            is_zran,
        );
        Ok(FileCacheEntry {
            blob_id,
            blob_info,
            cache_cipher_object,
            cache_cipher_context,
            cas_mgr,
            chunk_map,
            file: Arc::new(file),
            file_path: Arc::new(blob_data_file_path),
            meta,
            metrics: mgr.metrics.clone(),
            prefetch_state: Arc::new(AtomicU32::new(0)),
            reader,
            workers,

            blob_compressed_size,
            blob_uncompressed_size,
            is_get_blob_object_supported,
            is_raw_data: mgr.cache_raw_data,
            is_cache_encrypted: mgr.cache_encrypted,
            is_direct_chunkmap,
            is_legacy_stargz,
            is_tarfs,
            is_batch,
            is_zran,
            zstd_cursors: Default::default(),
            dio_enabled: false,
            need_validation,
            bootstrap_digests,
            digest_mismatches: AtomicU32::new(0),
            lenders,
            backend_served: AtomicBool::new(false),
            #[cfg(test)]
            after_failed_borrow: std::sync::Mutex::new(None),
            own_ctime: AtomicU64::new(0),
            user_io_batch_size: mgr.user_io_batch_size,
            prefetch_config,
            fill_wait: mgr.fill_wait,
        })
    }

    /// Remove a persisted chunk map whose data file is missing or shorter than expected.
    ///
    /// The map and the data file are separate files that can be deleted independently (cache
    /// GC, manual cleanup). A map that marks chunks ready over a freshly created sparse data
    /// file would serve its holes as zeros, and on the fanotify path an all-ready blob is not
    /// even armed, so the kernel would read those holes without an event.
    fn drop_stale_chunk_map(
        blob_file: &str,
        data_file: &str,
        expected_size: u64,
    ) -> StorageResult<()> {
        let intact = match std::fs::metadata(data_file) {
            Ok(m) => m.len() >= expected_size,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(StorageError::cache_io("stat the blob data file", e)),
        };
        if intact {
            return Ok(());
        }
        let map_file = format!("{}{}.chunk_map", blob_file, BLOB_DATA_FILE_SUFFIX);
        match std::fs::remove_file(&map_file) {
            Ok(()) => {
                warn!(
                    "blob data file {data_file} is missing or truncated, reset chunk map {map_file}"
                );
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(StorageError::cache_io("remove the stale chunk map", e)),
        }
    }

    fn create_chunk_map(
        mgr: &FileCacheMgr,
        blob_info: &BlobInfo,
        blob_file: &str,
    ) -> StorageResult<(Arc<dyn ChunkMap>, bool)> {
        // The builder now records the number of chunks in the blob table, so we can
        // use IndexedChunkMap as a chunk map, but for the old Nydus bootstrap, we
        // need downgrade to use DigestedChunkMap as a compatible solution.
        let is_v5 = !blob_info.meta_ci_is_valid();
        let mut direct_chunkmap = true;
        let chunk_map: Arc<dyn ChunkMap> = if (is_v5 && mgr.disable_indexed_map)
            || blob_info.has_feature(BlobFeatures::_V5_NO_EXT_BLOB_TABLE)
        {
            direct_chunkmap = false;
            Arc::new(BlobStateMap::from(DigestedChunkMap::new()).with_wait_limit(mgr.fill_wait))
        } else {
            Arc::new(
                BlobStateMap::from(IndexedChunkMap::new(
                    &format!("{}{}", blob_file, BLOB_DATA_FILE_SUFFIX),
                    blob_info.chunk_count(),
                    true,
                )?)
                .with_wait_limit(mgr.fill_wait),
            )
        };

        Ok((chunk_map, direct_chunkmap))
    }
}

#[cfg(test)]
pub mod blob_cache_tests {
    use nydus_api::FileCacheConfig;
    use tempfile::TempDir;
    use vmm_sys_util::tempfile::TempFile;

    #[test]
    fn test_blob_cache_config() {
        // new blob cache
        let tmp_dir = TempDir::new().unwrap();
        let dir = tmp_dir.path().to_path_buf();
        let s = format!(
            r###"
        {{
            "work_dir": {:?}
        }}
        "###,
            dir
        );

        let mut blob_config: FileCacheConfig = serde_json::from_str(&s).unwrap();
        assert!(!blob_config.disable_indexed_map);
        assert_eq!(blob_config.work_dir, dir.to_str().unwrap());

        let tmp_file = TempFile::new().unwrap();
        let file = tmp_file.as_path().to_path_buf();
        blob_config.work_dir = file.to_str().unwrap().to_owned();
        assert!(blob_config.get_work_dir().is_err());
    }

    /*
       #[test]
       fn test_add() {
           // new blob cache
           let tmp_dir = TempDir::new().unwrap();
           let s = format!(
               r###"
           {{
               "work_dir": {:?}
           }}
           "###,
               tmp_dir.as_path().to_path_buf().join("cache"),
           );

           let cache_config = CacheConfig {
               cache_validate: true,
               cache_compressed: false,
               cache_type: String::from("blobcache"),
               cache_config: serde_json::from_str(&s).unwrap(),
               prefetch_config: BlobPrefetchConfig::default(),
           };
           let blob_cache = filecache::new(
               cache_config,
               Arc::new(MockBackend {
                   metrics: BackendMetrics::new("id", "mock"),
               }) as Arc<dyn BlobBackend + Send + Sync>,
               compress::Algorithm::Lz4Block,
               digest::Algorithm::Blake3,
               "id",
           )
           .unwrap();

           // generate backend data
           let mut expect = vec![1u8; 100];
           let blob_id = "blobcache";
           blob_cache
               .backend
               .read(blob_id, expect.as_mut(), 0)
               .unwrap();

           // generate chunk and bio
           let mut chunk = MockChunkInfo::new();
           chunk.block_id = RafsDigest::from_buf(&expect, digest::Algorithm::Blake3);
           chunk.file_offset = 0;
           chunk.compress_offset = 0;
           chunk.compress_size = 100;
           chunk.decompress_offset = 0;
           chunk.decompress_size = 100;
           let bio = BlobIoDesc::new(
               Arc::new(chunk),
               Arc::new(BlobInfo {
                   chunk_count: 0,
                   readahead_offset: 0,
                   readahead_size: 0,
                   blob_id: blob_id.to_string(),
                   blob_index: 0,
                   blob_decompressed_size: 0,
                   blob_compressed_size: 0,
               }),
               50,
               50,
               RAFS_DEFAULT_BLOCK_SIZE as u32,
               true,
           );

           // read from cache
           // SAFETY: `alloc_zeroed` returns a 50-byte, initialized allocation (the test would fault
           // on the impossible NULL), which the volatile slice covers exactly and which is only
           // read back after `read` returns. It is leaked, never freed.
           let r1 = unsafe {
               let layout = Layout::from_size_align(50, 1).unwrap();
               let ptr = alloc_zeroed(layout);
               let vs = VolatileSlice::new(ptr, 50);
               blob_cache.read(&mut [bio.clone()], &[vs]).unwrap();
               Vec::from(from_raw_parts(ptr, 50))
           };

           // SAFETY: as for `r1` above.
           let r2 = unsafe {
               let layout = Layout::from_size_align(50, 1).unwrap();
               let ptr = alloc_zeroed(layout);
               let vs = VolatileSlice::new(ptr, 50);
               blob_cache.read(&mut [bio], &[vs]).unwrap();
               Vec::from(from_raw_parts(ptr, 50))
           };

           assert_eq!(r1, &expect[50..]);
           assert_eq!(r2, &expect[50..]);
       }

       #[test]
       fn test_merge_bio() {
           let tmp_dir = TempDir::new().unwrap();
           let s = format!(
               r###"
           {{
               "work_dir": {:?}
           }}
           "###,
               tmp_dir.as_path().to_path_buf().join("cache"),
           );

           let cache_config = CacheConfig {
               cache_validate: true,
               cache_compressed: false,
               cache_type: String::from("blobcache"),
               cache_config: serde_json::from_str(&s).unwrap(),
               prefetch_worker: BlobPrefetchConfig::default(),
           };

           let blob_cache = filecache::new(
               cache_config,
               Arc::new(MockBackend {
                   metrics: BackendMetrics::new("id", "mock"),
               }) as Arc<dyn BlobBackend + Send + Sync>,
               compress::Algorithm::Lz4Block,
               digest::Algorithm::Blake3,
               "id",
           )
           .unwrap();

           let merging_size: u64 = 128 * 1024 * 1024;

           let single_chunk = MockChunkInfo {
               compress_offset: 1000,
               compress_size: merging_size as u32 - 1,
               ..Default::default()
           };

           let bio = BlobIoDesc::new(
               Arc::new(single_chunk.clone()),
               Arc::new(BlobInfo {
                   chunk_count: 0,
                   readahead_offset: 0,
                   readahead_size: 0,
                   blob_id: "1".to_string(),
                   blob_index: 0,
                   blob_decompressed_size: 0,
                   blob_compressed_size: 0,
               }),
               50,
               50,
               RAFS_DEFAULT_BLOCK_SIZE as u32,
               true,
           );

           let (mut send, recv) = spmc::channel::<MergedBackendRequest>();
           let mut bios = vec![bio];

           blob_cache.generate_merged_requests_for_prefetch(
               &mut bios,
               &mut send,
               merging_size as usize,
           );
           let mr = recv.recv().unwrap();

           assert_eq!(mr.blob_offset, single_chunk.compress_offset());
           assert_eq!(mr.blob_size, single_chunk.compress_size());

           // ---
           let chunk1 = MockChunkInfo {
               compress_offset: 1000,
               compress_size: merging_size as u32 - 2000,
               ..Default::default()
           };

           let bio1 = BlobIoDesc::new(
               Arc::new(chunk1.clone()),
               Arc::new(BlobInfo {
                   chunk_count: 0,
                   readahead_offset: 0,
                   readahead_size: 0,
                   blob_id: "1".to_string(),
                   blob_index: 0,
                   blob_decompressed_size: 0,
                   blob_compressed_size: 0,
               }),
               50,
               50,
               RAFS_DEFAULT_BLOCK_SIZE as u32,
               true,
           );

           let chunk2 = MockChunkInfo {
               compress_offset: 1000 + merging_size - 2000,
               compress_size: 200,
               ..Default::default()
           };

           let bio2 = BlobIoDesc::new(
               Arc::new(chunk2.clone()),
               Arc::new(BlobInfo {
                   chunk_count: 0,
                   readahead_offset: 0,
                   readahead_size: 0,
                   blob_id: "1".to_string(),
                   blob_index: 0,
                   blob_decompressed_size: 0,
                   blob_compressed_size: 0,
               }),
               50,
               50,
               RAFS_DEFAULT_BLOCK_SIZE as u32,
               true,
           );

           let mut bios = vec![bio1, bio2];
           let (mut send, recv) = spmc::channel::<MergedBackendRequest>();
           blob_cache.generate_merged_requests_for_prefetch(
               &mut bios,
               &mut send,
               merging_size as usize,
           );
           let mr = recv.recv().unwrap();

           assert_eq!(mr.blob_offset, chunk1.compress_offset());
           assert_eq!(
               mr.blob_size,
               chunk1.compress_size() + chunk2.compress_size()
           );

           // ---
           let chunk1 = MockChunkInfo {
               compress_offset: 1000,
               compress_size: merging_size as u32 - 2000,
               ..Default::default()
           };

           let bio1 = BlobIoDesc::new(
               Arc::new(chunk1.clone()),
               Arc::new(BlobInfo {
                   chunk_count: 0,
                   readahead_offset: 0,
                   readahead_size: 0,
                   blob_id: "1".to_string(),
                   blob_index: 0,
                   blob_decompressed_size: 0,
                   blob_compressed_size: 0,
               }),
               50,
               50,
               RAFS_DEFAULT_BLOCK_SIZE as u32,
               true,
           );

           let chunk2 = MockChunkInfo {
               compress_offset: 1000 + merging_size - 2000 + 1,
               compress_size: 200,
               ..Default::default()
           };

           let bio2 = BlobIoDesc::new(
               Arc::new(chunk2.clone()),
               Arc::new(BlobInfo {
                   chunk_count: 0,
                   readahead_offset: 0,
                   readahead_size: 0,
                   blob_id: "1".to_string(),
                   blob_index: 0,
                   blob_decompressed_size: 0,
                   blob_compressed_size: 0,
               }),
               50,
               50,
               RAFS_DEFAULT_BLOCK_SIZE as u32,
               true,
           );

           let mut bios = vec![bio1, bio2];
           let (mut send, recv) = spmc::channel::<MergedBackendRequest>();
           blob_cache.generate_merged_requests_for_prefetch(
               &mut bios,
               &mut send,
               merging_size as usize,
           );

           let mr = recv.recv().unwrap();
           assert_eq!(mr.blob_offset, chunk1.compress_offset());
           assert_eq!(mr.blob_size, chunk1.compress_size());

           let mr = recv.recv().unwrap();
           assert_eq!(mr.blob_offset, chunk2.compress_offset());
           assert_eq!(mr.blob_size, chunk2.compress_size());

           // ---
           let chunk1 = MockChunkInfo {
               compress_offset: 1000,
               compress_size: merging_size as u32 - 2000,
               ..Default::default()
           };

           let bio1 = BlobIoDesc::new(
               Arc::new(chunk1.clone()),
               Arc::new(BlobInfo {
                   chunk_count: 0,
                   readahead_offset: 0,
                   readahead_size: 0,
                   blob_id: "1".to_string(),
                   blob_index: 0,
                   blob_decompressed_size: 0,
                   blob_compressed_size: 0,
               }),
               50,
               50,
               RAFS_DEFAULT_BLOCK_SIZE as u32,
               true,
           );

           let chunk2 = MockChunkInfo {
               compress_offset: 1000 + merging_size - 2000,
               compress_size: 200,
               ..Default::default()
           };

           let bio2 = BlobIoDesc::new(
               Arc::new(chunk2.clone()),
               Arc::new(BlobInfo {
                   chunk_count: 0,
                   readahead_offset: 0,
                   readahead_size: 0,
                   blob_id: "2".to_string(),
                   blob_index: 0,
                   blob_decompressed_size: 0,
                   blob_compressed_size: 0,
               }),
               50,
               50,
               RAFS_DEFAULT_BLOCK_SIZE as u32,
               true,
           );

           let mut bios = vec![bio1, bio2];
           let (mut send, recv) = spmc::channel::<MergedBackendRequest>();
           blob_cache.generate_merged_requests_for_prefetch(
               &mut bios,
               &mut send,
               merging_size as usize,
           );

           let mr = recv.recv().unwrap();
           assert_eq!(mr.blob_offset, chunk1.compress_offset());
           assert_eq!(mr.blob_size, chunk1.compress_size());

           let mr = recv.recv().unwrap();
           assert_eq!(mr.blob_offset, chunk2.compress_offset());
           assert_eq!(mr.blob_size, chunk2.compress_size());

           // ---
           let chunk1 = MockChunkInfo {
               compress_offset: 1000,
               compress_size: merging_size as u32 - 2000,
               ..Default::default()
           };

           let bio1 = BlobIoDesc::new(
               Arc::new(chunk1.clone()),
               Arc::new(BlobInfo {
                   chunk_count: 0,
                   readahead_offset: 0,
                   readahead_size: 0,
                   blob_id: "1".to_string(),
                   blob_index: 0,
                   blob_decompressed_size: 0,
                   blob_compressed_size: 0,
               }),
               50,
               50,
               RAFS_DEFAULT_BLOCK_SIZE as u32,
               true,
           );

           let chunk2 = MockChunkInfo {
               compress_offset: 1000 + merging_size - 2000,
               compress_size: 200,
               ..Default::default()
           };

           let bio2 = BlobIoDesc::new(
               Arc::new(chunk2.clone()),
               Arc::new(BlobInfo {
                   chunk_count: 0,
                   readahead_offset: 0,
                   readahead_size: 0,
                   blob_id: "1".to_string(),
                   blob_index: 0,
                   blob_decompressed_size: 0,
                   blob_compressed_size: 0,
               }),
               50,
               50,
               RAFS_DEFAULT_BLOCK_SIZE as u32,
               true,
           );

           let chunk3 = MockChunkInfo {
               compress_offset: 1000 + merging_size - 2000,
               compress_size: 200,
               ..Default::default()
           };

           let bio3 = BlobIoDesc::new(
               Arc::new(chunk3.clone()),
               Arc::new(BlobInfo {
                   chunk_count: 0,
                   readahead_offset: 0,
                   readahead_size: 0,
                   blob_id: "2".to_string(),
                   blob_index: 0,
                   blob_decompressed_size: 0,
                   blob_compressed_size: 0,
               }),
               50,
               50,
               RAFS_DEFAULT_BLOCK_SIZE as u32,
               true,
           );

           let mut bios = vec![bio1, bio2, bio3];
           let (mut send, recv) = spmc::channel::<MergedBackendRequest>();
           blob_cache.generate_merged_requests_for_prefetch(
               &mut bios,
               &mut send,
               merging_size as usize,
           );

           let mr = recv.recv().unwrap();
           assert_eq!(mr.blob_offset, chunk1.compress_offset());
           assert_eq!(
               mr.blob_size,
               chunk1.compress_size() + chunk2.compress_size()
           );

           let mr = recv.recv().unwrap();
           assert_eq!(mr.blob_offset, chunk3.compress_offset());
           assert_eq!(mr.blob_size, chunk3.compress_size());
       }
    */
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A live blob cache must keep its manager from asking to be garbage-collected.
    ///
    /// `BlobFactory::gc` drops -- and therefore `destroy()`s -- a manager the moment its `gc`
    /// answers true, and the caches it handed out are not counted anywhere: the factory's
    /// `active_users` pin only spans a `new_blob_cache` call, not the lifetime of its result.
    /// So this invariant is the whole of what stops a running filesystem having its backend
    /// shut down underneath it, and it lives here rather than in the factory.
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support file-backed mmap")]
    fn gc_keeps_the_manager_while_a_blob_cache_is_live() {
        use crate::device::BlobFeatures;
        use crate::test::MockBackend;
        use nydus_api::CacheConfigV2;
        use nydus_utils::metrics::BackendMetrics;
        use tempfile::TempDir;

        let tmp_dir = TempDir::new().unwrap();
        let config = CacheConfigV2 {
            cache_type: "filecache".to_string(),
            file_cache: Some(nydus_api::FileCacheConfig {
                work_dir: tmp_dir.path().to_str().unwrap().to_owned(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let backend = Arc::new(MockBackend {
            metrics: BackendMetrics::new("gc-liveness-test", "mock"),
        });
        let mgr = FileCacheMgr::new(
            &config,
            backend,
            "gc-liveness-test",
            0,
            MetadataSource::default(),
        )
        .unwrap();
        mgr.init().unwrap();

        // An empty manager is collectable -- that is the state the factory may reclaim.
        assert!(mgr.gc(None), "an empty manager should be collectable");

        let blob_info = Arc::new(BlobInfo::new(
            0,
            "gc-liveness-blob".to_string(),
            8192,
            8192,
            4096,
            2,
            BlobFeatures::empty(),
        ));
        let cache = mgr.get_blob_cache(&blob_info).unwrap();

        // ... but not while something still holds a cache it produced, whether the sweep is
        // targeted at that blob or untargeted.
        assert!(
            !mgr.gc(Some("gc-liveness-blob")),
            "a manager with a live blob cache must not ask to be collected"
        );
        assert!(!mgr.gc(None));

        // Once the last reference goes, it becomes collectable again.
        drop(cache);
        assert!(mgr.gc(None), "the manager should be collectable once idle");
    }

    /// A blob whose separate meta blob is gone from the backend opens from the blob meta file an
    /// earlier opener cached, and without one fails as before.
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support file-backed mmap")]
    fn separate_meta_blob_opens_from_its_cached_meta_file_without_the_meta_blob() {
        use crate::backend::{BackendError, BackendResult, BlobReader};
        use crate::test::MockBackend;
        use nydus_api::CacheConfigV2;
        use nydus_utils::compress;
        use nydus_utils::metrics::BackendMetrics;
        use std::path::Path;
        use tempfile::TempDir;

        use crate::RAFS_DEFAULT_CHUNK_SIZE;

        const DATA: &str = "233c72f2b6b698c07021c4da367cfe2dff4f049efbaa885ca0ff760ea297865a";
        /// Holds the data blob only.
        struct DataOnly(Arc<BackendMetrics>);
        impl BlobBackend for DataOnly {
            fn shutdown(&self) {}
            fn metrics(&self) -> &BackendMetrics {
                &self.0
            }
            fn get_reader(&self, blob_id: &str) -> BackendResult<Arc<dyn BlobReader>> {
                if blob_id != DATA {
                    return Err(BackendError::Unsupported(format!("no blob {blob_id}")));
                }
                Ok(Arc::new(MockBackend {
                    metrics: self.0.clone(),
                }))
            }
        }

        let tmp_dir = TempDir::new().unwrap();
        let config = CacheConfigV2 {
            cache_type: "filecache".to_string(),
            file_cache: Some(nydus_api::FileCacheConfig {
                work_dir: tmp_dir.path().to_str().unwrap().to_owned(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let backend = Arc::new(DataOnly(BackendMetrics::new("meta-gone-test", "mock")));
        let mgr = FileCacheMgr::new(
            &config,
            backend,
            "meta-gone-test",
            0,
            MetadataSource::default(),
        )
        .unwrap();
        mgr.init().unwrap();
        let mut blob_info = BlobInfo::new(
            0,
            DATA.to_string(),
            0x16c6000,
            9839040,
            RAFS_DEFAULT_CHUNK_SIZE as u32,
            0xa3,
            // As `nydus-image create --type targz-ref` writes a zran layer.
            BlobFeatures::ALIGNED
                | BlobFeatures::CHUNK_INFO_V2
                | BlobFeatures::ZRAN
                | BlobFeatures::SEPARATE
                | BlobFeatures::CAP_TAR_TOC,
        );
        blob_info.set_blob_meta_info(0, 0xa1290, 0xa1290, compress::Algorithm::None as u32);
        blob_info.set_blob_meta_digest([0x5a; 32]);
        let blob_info = Arc::new(blob_info);

        let err = mgr
            .get_or_create_cache_entry(&blob_info)
            .err()
            .expect("nothing to read the blob meta from");
        assert!(err.to_string().contains("blob.meta"), "{err}");

        let root_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
        let fixture = Path::new(&root_dir).join(format!("../tests/texture/zran/{DATA}.blob.meta"));
        std::fs::copy(fixture, tmp_dir.path().join(format!("{DATA}.blob.meta"))).unwrap();
        let entry = mgr
            .get_or_create_cache_entry(&blob_info)
            .expect("the cached blob meta serves without the meta blob");
        let meta = entry.meta.as_ref().unwrap().get_blob_meta().unwrap();
        assert_eq!(meta.state.chunk_info_array.len(), 0xa3);
    }

    /// `pending_fill_timeout_secs` bounds a reader's wait on another reader's fill, in the chunk
    /// map and in the entry's own request deadline; an out-of-range value fails the manager.
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support file-backed mmap")]
    fn configured_pending_fill_timeout_is_honoured() {
        use crate::cache::state::PendingOwner;
        use crate::device::BlobFeatures;
        use crate::test::{MockBackend, MockChunkInfo};
        use nydus_api::CacheConfigV2;
        use nydus_utils::metrics::BackendMetrics;
        use std::time::Instant;
        use tempfile::TempDir;

        let tmp_dir = TempDir::new().unwrap();
        let config = |secs| CacheConfigV2 {
            cache_type: "filecache".to_string(),
            file_cache: Some(nydus_api::FileCacheConfig {
                work_dir: tmp_dir.path().to_str().unwrap().to_owned(),
                pending_fill_timeout_secs: secs,
                ..Default::default()
            }),
            ..Default::default()
        };
        let mgr = |secs| {
            let backend = Arc::new(MockBackend {
                metrics: BackendMetrics::new("fill-timeout-test", "mock"),
            });
            FileCacheMgr::new(
                &config(secs),
                backend,
                "fill-timeout-test",
                0,
                MetadataSource::default(),
            )
        };
        assert!(mgr(Some(0)).is_err());
        assert_eq!(
            mgr(None).unwrap().fill_wait,
            Duration::from_millis(SINGLE_INFLIGHT_WAIT_TIMEOUT)
        );

        let mgr = mgr(Some(1)).unwrap();
        mgr.init().unwrap();
        let blob_info = Arc::new(BlobInfo::new(
            0,
            "fill-timeout-blob".to_string(),
            8192,
            8192,
            4096,
            2,
            BlobFeatures::empty(),
        ));
        let entry = mgr.get_or_create_cache_entry(&blob_info).unwrap();
        assert_eq!(entry.fill_wait, Duration::from_secs(1));

        let chunk = MockChunkInfo {
            index: 0,
            ..Default::default()
        };
        let map = entry.get_chunk_map();
        let (filler, waiter) = (PendingOwner::new(), PendingOwner::new());
        assert!(!map.check_ready_and_mark_pending(&chunk, filler).unwrap());
        let started = Instant::now();
        assert!(matches!(
            map.check_ready_and_mark_pending(&chunk, waiter),
            Err(StorageError::Timeout)
        ));
        let waited = started.elapsed();
        assert!(
            waited >= Duration::from_secs(1) && waited < Duration::from_secs(10),
            "waited {waited:?}"
        );
        map.clear_pending(&chunk, filler);
    }

    /// `reopen_timeout_secs` is the wait the manager hands its lenders' quiet opens; unset is
    /// ten seconds, and an out-of-range value fails the manager.
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support file-backed mmap")]
    fn configured_reopen_timeout_is_honoured() {
        use crate::test::MockBackend;
        use nydus_api::CacheConfigV2;
        use nydus_utils::metrics::BackendMetrics;

        let tmp_dir = tempfile::TempDir::new().unwrap();
        let mgr = |secs| {
            let config = CacheConfigV2 {
                cache_type: "filecache".to_string(),
                file_cache: Some(nydus_api::FileCacheConfig {
                    work_dir: tmp_dir.path().to_str().unwrap().to_owned(),
                    reopen_timeout_secs: secs,
                    ..Default::default()
                }),
                ..Default::default()
            };
            let backend = Arc::new(MockBackend {
                metrics: BackendMetrics::new("reopen-timeout-test", "mock"),
            });
            FileCacheMgr::new(
                &config,
                backend,
                "reopen-timeout-test",
                0,
                MetadataSource::default(),
            )
        };
        assert_eq!(mgr(None).unwrap().reopen_wait, Duration::from_secs(10));
        assert_eq!(mgr(Some(60)).unwrap().reopen_wait, Duration::from_secs(60));
        assert!(mgr(Some(0)).is_err());
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support file-backed mmap")]
    fn test_stale_chunk_map_is_dropped_with_its_data_file() {
        use crate::cache::state::IndexedChunkMap;
        use crate::test::MockChunkInfo;

        let dir = tempfile::TempDir::new().unwrap();
        let blob = dir.path().join("blob").display().to_string();
        let data = format!("{blob}{BLOB_DATA_FILE_SUFFIX}");
        let chunk = MockChunkInfo {
            index: 1,
            ..Default::default()
        };
        let ready_after_reopen = |expected_size: u64| {
            FileCacheEntry::drop_stale_chunk_map(&blob, &data, expected_size).unwrap();
            let map = IndexedChunkMap::new(&data, 4, true).unwrap();
            map.is_ready(&chunk).unwrap()
        };

        std::fs::write(&data, vec![0u8; 8192]).unwrap();
        IndexedChunkMap::new(&data, 4, true)
            .unwrap()
            .set_ready_and_clear_pending(&chunk)
            .unwrap();
        // Intact data file: the map is kept.
        assert!(ready_after_reopen(8192));
        // Data file shorter than expected: the ready bits cover holes, so the map goes.
        assert!(!ready_after_reopen(16384));

        IndexedChunkMap::new(&data, 4, true)
            .unwrap()
            .set_ready_and_clear_pending(&chunk)
            .unwrap();
        // Data file deleted (cache GC, manual cleanup) while the map survived.
        std::fs::remove_file(&data).unwrap();
        assert!(!ready_after_reopen(8192));
    }

    #[test]
    fn test_blob_raw_file_suffix() {
        assert_eq!(BLOB_RAW_FILE_SUFFIX, ".blob.raw");
        assert!(BLOB_RAW_FILE_SUFFIX.starts_with('.'));
        assert!(BLOB_RAW_FILE_SUFFIX.contains("blob"));
    }

    #[test]
    fn test_blob_data_file_suffix() {
        assert_eq!(BLOB_DATA_FILE_SUFFIX, ".blob.data");
        assert!(BLOB_DATA_FILE_SUFFIX.starts_with('.'));
        assert!(BLOB_DATA_FILE_SUFFIX.contains("blob"));
    }

    #[test]
    fn test_blob_suffixes_are_distinct() {
        assert_ne!(BLOB_RAW_FILE_SUFFIX, BLOB_DATA_FILE_SUFFIX);
    }

    #[test]
    fn test_blob_suffix_path_composition() {
        let blob_id = "teststestblob123";
        let work_dir = "/tmp/cache";
        let raw_path = format!("{}/{}{}", work_dir, blob_id, BLOB_RAW_FILE_SUFFIX);
        let data_path = format!("{}/{}{}", work_dir, blob_id, BLOB_DATA_FILE_SUFFIX);
        assert!(raw_path.ends_with(BLOB_RAW_FILE_SUFFIX));
        assert!(data_path.ends_with(BLOB_DATA_FILE_SUFFIX));
        assert!(raw_path.contains(blob_id));
        assert!(data_path.contains(blob_id));
        assert_ne!(raw_path, data_path);
    }

    #[test]
    fn test_filecache_config_work_dir_file_path_is_invalid() {
        use nydus_api::FileCacheConfig;
        use vmm_sys_util::tempfile::TempFile;

        let tmp_file = TempFile::new().unwrap();
        let file_path = tmp_file.as_path().to_path_buf();
        let config = FileCacheConfig {
            work_dir: file_path.to_str().unwrap().to_owned(),
            ..Default::default()
        };
        // A regular file is not a valid work_dir (must be a directory).
        assert!(config.get_work_dir().is_err());
    }
}
