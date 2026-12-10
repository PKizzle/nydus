// Copyright 2021 Ant Group. All rights reserved.
// Copyright (C) 2021 Alibaba Cloud. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

use std::any::Any;
use std::collections::HashMap;
use std::fmt::Display;
use std::hash::Hash;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(not(all(test, nydus_loom)))]
use std::sync::{Condvar, Mutex, WaitTimeoutResult};
use std::time::{Duration, Instant};

#[cfg(all(test, nydus_loom))]
use loom::sync::{Condvar, Mutex, WaitTimeoutResult};

use crate::cache::SINGLE_INFLIGHT_WAIT_TIMEOUT;
use crate::cache::state::{
    BlobRangeMap, ChunkIndexGetter, ChunkMap, IndexedChunkMap, PendingOwner, RangeMap,
};
use crate::device::BlobChunkInfo;
use crate::{StorageError, StorageResult};

#[derive(PartialEq, Copy, Clone)]
enum Status {
    Inflight,
    Complete,
}

struct Slot {
    state: Mutex<Status>,
    condvar: Condvar,
    owner: PendingOwner,
}

/// A process-wide unique owner for a new mark; never [PendingOwner::UNTRACKED].
fn new_owner() -> PendingOwner {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    PendingOwner(NEXT.fetch_add(1, Ordering::Relaxed))
}

impl Slot {
    fn new(owner: PendingOwner) -> Self {
        Slot {
            state: Mutex::new(Status::Inflight),
            condvar: Condvar::new(),
            owner,
        }
    }

    fn notify(&self) {
        self.condvar.notify_all();
    }

    fn done(&self) {
        // Not expect poisoned lock here
        *self.state.lock().unwrap() = Status::Complete;
        self.notify();
    }

    /// Wait until the fill completes or gives up, failing with `Timeout` at `deadline`.
    fn wait_for_inflight(&self, deadline: Instant) -> StorageResult<Status> {
        let mut state = self.state.lock().unwrap();
        let mut tor: WaitTimeoutResult;

        while *state == Status::Inflight {
            let timeout = deadline.saturating_duration_since(Instant::now());
            // Do not expect poisoned lock, so unwrap here.
            let r = self.condvar.wait_timeout(state, timeout).unwrap();
            state = r.0;
            tor = r.1;
            if tor.timed_out() && *state == Status::Inflight {
                return Err(StorageError::Timeout);
            }
        }

        Ok(*state)
    }
}

/// Adapter structure to enable concurrent chunk readiness manipulating based on a base [ChunkMap]
/// object.
///
/// A base [ChunkMap], such as [IndexedChunkMap](../chunk_indexed/struct.IndexedChunkMap.html), only
/// tracks chunk readiness state, but doesn't support concurrent manipulating of the chunk readiness
/// state. The `BlobStateMap` structure acts as an adapter to enable concurrent chunk readiness
/// state manipulation.
pub struct BlobStateMap<C, I> {
    c: C,
    inflight_tracer: Mutex<HashMap<I, Arc<Slot>>>,
    /// How long a reader waits for another thread's fill, [SINGLE_INFLIGHT_WAIT_TIMEOUT] unless
    /// set by [Self::with_wait_limit].
    wait_limit: Duration,
}

impl<C, I> BlobStateMap<C, I> {
    /// Wait at most `limit` for another thread's fill of the chunks a request needs.
    pub fn with_wait_limit(mut self, limit: Duration) -> Self {
        self.wait_limit = limit;
        self
    }

    /// The deadline of a wait for in-flight fills starting now.
    fn wait_deadline(&self) -> Instant {
        Instant::now() + self.wait_limit
    }
}

impl<C, I: Eq + Hash> BlobStateMap<C, I> {
    /// Remove the marks of `indices` and wake their waiters: all of them for `owner`
    /// [PendingOwner::UNTRACKED], else only those `owner` made.
    fn clear_slots(&self, indices: impl Iterator<Item = I>, owner: PendingOwner) {
        let mut guard = self.inflight_tracer.lock().unwrap();
        for index in indices {
            let owned = guard
                .get(&index)
                .is_some_and(|s| owner == PendingOwner::UNTRACKED || s.owner == owner);
            if owned && let Some(slot) = guard.remove(&index) {
                slot.done();
            }
        }
    }
}

impl<C, I> BlobStateMap<C, I>
where
    C: RangeMap<I = I>,
    I: Copy + Eq + Hash + From<u8>,
{
    /// Mark the entries of the range that are neither ready nor in flight, all under one owner.
    #[allow(clippy::type_complexity)]
    fn claim_range(&self, start: I, count: I) -> StorageResult<Option<(Vec<I>, PendingOwner)>> {
        let pending = match self.c.check_range_ready_and_mark_pending(start, count)? {
            None => return Ok(None),
            Some(v) if v.is_empty() => return Ok(None),
            Some(v) => v,
        };

        let owner = new_owner();
        let mut res = Vec::with_capacity(pending.len());
        let mut guard = self.inflight_tracer.lock().unwrap();
        for index in pending {
            // Double check to close the window where prior slot was just removed after backend
            // IO returned.
            if !guard.contains_key(&index) && !self.c.is_range_ready(index, I::from(1))? {
                guard.insert(index, Arc::new(Slot::new(owner)));
                res.push(index);
            }
        }

        Ok(Some((res, owner)))
    }
}

impl<C, I> From<C> for BlobStateMap<C, I>
where
    C: ChunkMap + ChunkIndexGetter<Index = I>,
    I: Eq + Hash + Display,
{
    fn from(c: C) -> Self {
        Self {
            c,
            inflight_tracer: Mutex::new(HashMap::new()),
            wait_limit: Duration::from_millis(SINGLE_INFLIGHT_WAIT_TIMEOUT),
        }
    }
}

impl<C, I> ChunkMap for BlobStateMap<C, I>
where
    C: ChunkMap + ChunkIndexGetter<Index = I>,
    I: Eq + Hash + Display + Send + 'static,
{
    fn is_ready(&self, chunk: &dyn BlobChunkInfo) -> StorageResult<bool> {
        self.c.is_ready(chunk)
    }

    fn is_pending(&self, chunk: &dyn BlobChunkInfo) -> StorageResult<bool> {
        let index = C::get_index(chunk);
        Ok(self.inflight_tracer.lock().unwrap().get(&index).is_some())
    }

    fn check_ready_and_mark_pending(&self, chunk: &dyn BlobChunkInfo) -> StorageResult<bool> {
        self.check_ready_and_mark_pending_until(chunk, self.wait_deadline())
    }

    fn check_ready_and_mark_pending_until(
        &self,
        chunk: &dyn BlobChunkInfo,
        deadline: Instant,
    ) -> StorageResult<bool> {
        self.check_ready_and_claim_until(chunk, deadline)
            .map(|owner| owner.is_none())
    }

    fn check_ready_and_claim_until(
        &self,
        chunk: &dyn BlobChunkInfo,
        deadline: Instant,
    ) -> StorageResult<Option<PendingOwner>> {
        if self.c.is_ready(chunk)? {
            return Ok(None);
        }

        let index = C::get_index(chunk);
        let mut guard = self.inflight_tracer.lock().unwrap();

        if let Some(i) = guard.get(&index).cloned() {
            drop(guard);
            let result = i.wait_for_inflight(deadline);
            if let Err(StorageError::Timeout) = result {
                warn!(
                    "Waiting for backend IO expires. chunk index {}, compressed offset {}",
                    index,
                    chunk.compressed_offset()
                );

                Err(StorageError::Timeout)
            } else {
                // Check if the chunk is ready in local cache again. It should be READY
                // since wait_for_inflight must return OK in this branch by one more check.
                self.check_ready_and_claim_until(chunk, deadline)
            }
        } else if self.c.is_ready(chunk)? {
            // Double check to close the window where prior slot was just removed after backend IO
            // returned.
            Ok(None)
        } else {
            let owner = new_owner();
            guard.insert(index, Arc::new(Slot::new(owner)));
            Ok(Some(owner))
        }
    }

    fn set_ready_and_clear_pending(&self, chunk: &dyn BlobChunkInfo) -> StorageResult<()> {
        let res = self.c.set_ready_and_clear_pending(chunk);
        self.clear_pending(chunk);
        res
    }

    fn clear_pending(&self, chunk: &dyn BlobChunkInfo) {
        self.clear_pending_owned(chunk, PendingOwner::UNTRACKED)
    }

    fn clear_pending_owned(&self, chunk: &dyn BlobChunkInfo, owner: PendingOwner) {
        self.clear_slots(std::iter::once(C::get_index(chunk)), owner)
    }

    fn is_persist(&self) -> bool {
        self.c.is_persist()
    }

    fn as_range_map(&self) -> Option<&dyn RangeMap<I = u32>> {
        let any = self as &dyn Any;

        any.downcast_ref::<BlobStateMap<IndexedChunkMap, u32>>()
            .map(|v| v as &dyn RangeMap<I = u32>)
    }
}

impl RangeMap for BlobStateMap<IndexedChunkMap, u32> {
    type I = u32;

    fn is_range_all_ready(&self) -> bool {
        self.c.is_range_all_ready()
    }

    fn reset_range_ready(&self) -> StorageResult<()> {
        // Deliberately leaves `inflight_tracer` alone: a slot in there is a fetch another
        // thread is still running, and dropping it would let a second fetch of the same chunk
        // start in parallel. The caller is responsible for excluding in-flight fetches (the
        // fanotify path holds a per-blob write lock across invalidation).
        self.c.reset_range_ready()
    }

    fn clear_ready(&self, index: u32) -> StorageResult<()> {
        self.c.clear_ready(index)
    }

    fn revoke(
        &self,
        index: u32,
        discard: &mut dyn FnMut() -> StorageResult<()>,
    ) -> StorageResult<()> {
        let owner = new_owner();
        {
            let mut guard = self.inflight_tracer.lock().unwrap();
            if guard.contains_key(&index) {
                // Only a fill holds a chunk pending, and a fill only takes a chunk not ready:
                // there is nothing cached to revoke.
                return Ok(());
            }
            guard.insert(index, Arc::new(Slot::new(owner)));
        }
        let result = self.c.clear_ready(index).and_then(|()| discard());
        self.clear_range_pending_owned(index, 1, owner);
        result
    }

    fn is_verified(&self, data_stamp: u64) -> bool {
        self.c.is_verified(data_stamp)
    }

    fn is_none_ready(&self) -> bool {
        self.c.is_none_ready()
    }

    fn set_verified(&self, data_stamp: Option<u64>) -> StorageResult<()> {
        self.c.set_verified(data_stamp)
    }

    fn update_data_stamp(&self, data_stamp: u64) -> StorageResult<()> {
        self.c.update_data_stamp(data_stamp)
    }

    fn adopt_boot(&self, boot: u64, forget_untrusted: bool) -> StorageResult<bool> {
        self.c.adopt_boot(boot, forget_untrusted)
    }

    fn mark_unsealed(&self) -> StorageResult<()> {
        self.c.mark_unsealed()
    }

    fn seal(&self, flush: &mut dyn FnMut() -> StorageResult<Option<u64>>) -> StorageResult<bool> {
        self.c.seal(flush)
    }

    fn is_rechecking(&self) -> bool {
        self.c.is_rechecking()
    }

    fn is_range_ready(&self, start: Self::I, count: Self::I) -> StorageResult<bool> {
        self.c.is_range_ready(start, count)
    }

    fn check_range_ready_and_mark_pending(
        &self,
        start: Self::I,
        count: Self::I,
    ) -> StorageResult<Option<Vec<Self::I>>> {
        Ok(self.claim_range(start, count)?.map(|(marked, _)| marked))
    }

    fn check_range_ready_and_claim(
        &self,
        start: Self::I,
        count: Self::I,
    ) -> StorageResult<Option<(Vec<Self::I>, PendingOwner)>> {
        self.claim_range(start, count)
    }

    fn set_range_ready_and_clear_pending(
        &self,
        start: Self::I,
        count: Self::I,
    ) -> StorageResult<()> {
        let res = self.c.set_range_ready_and_clear_pending(start, count);
        self.clear_range_pending(start, count);
        res
    }

    fn clear_range_pending(&self, start: Self::I, count: Self::I) {
        self.clear_range_pending_owned(start, count, PendingOwner::UNTRACKED)
    }

    fn clear_range_pending_owned(&self, start: Self::I, count: Self::I, owner: PendingOwner) {
        let count = std::cmp::min(count, u32::MAX - start);
        self.clear_slots(start..start + count, owner)
    }

    fn wait_for_range_ready(&self, start: Self::I, count: Self::I) -> StorageResult<bool> {
        self.wait_for_range_ready_until(start, count, self.wait_deadline())
    }

    // One deadline for the whole range, so waiting on its fills one by one stays bounded.
    fn wait_for_range_ready_until(
        &self,
        start: Self::I,
        count: Self::I,
        deadline: Instant,
    ) -> StorageResult<bool> {
        let count = std::cmp::min(count, u32::MAX - start);
        let end = start + count;
        if self.is_range_ready(start, count)? {
            return Ok(true);
        }

        let mut guard = self.inflight_tracer.lock().unwrap();
        for index in start..end {
            if let Some(i) = guard.get(&index).cloned() {
                drop(guard);
                if let Err(e) = i.wait_for_inflight(deadline) {
                    warn!(
                        "Waiting for range backend IO expires. chunk index {}. range[{}, {}]",
                        index, start, count
                    );
                    return Err(e);
                };
                if !self.c.is_range_ready(index, 1)? {
                    return Ok(false);
                }
                guard = self.inflight_tracer.lock().unwrap();
            }
        }

        self.is_range_ready(start, count)
    }
}

impl RangeMap for BlobStateMap<BlobRangeMap, u64> {
    type I = u64;

    fn is_range_all_ready(&self) -> bool {
        self.c.is_range_all_ready()
    }

    fn is_range_ready(&self, start: Self::I, count: Self::I) -> StorageResult<bool> {
        self.c.is_range_ready(start, count)
    }

    fn check_range_ready_and_mark_pending(
        &self,
        start: Self::I,
        count: Self::I,
    ) -> StorageResult<Option<Vec<Self::I>>> {
        Ok(self.claim_range(start, count)?.map(|(marked, _)| marked))
    }

    fn check_range_ready_and_claim(
        &self,
        start: Self::I,
        count: Self::I,
    ) -> StorageResult<Option<(Vec<Self::I>, PendingOwner)>> {
        self.claim_range(start, count)
    }

    fn set_range_ready_and_clear_pending(
        &self,
        start: Self::I,
        count: Self::I,
    ) -> StorageResult<()> {
        let res = self.c.set_range_ready_and_clear_pending(start, count);
        self.clear_range_pending(start, count);
        res
    }

    fn clear_range_pending(&self, start: Self::I, count: Self::I) {
        self.clear_range_pending_owned(start, count, PendingOwner::UNTRACKED)
    }

    fn clear_range_pending_owned(&self, start: Self::I, count: Self::I, owner: PendingOwner) {
        let (start_index, end_index) = match self.c.get_range(start, count) {
            Ok(v) => v,
            Err(_) => {
                debug_assert!(false);
                return;
            }
        };

        let shift = self.c.shift;
        self.clear_slots(
            (start_index..end_index).map(|index| (index as u64) << shift),
            owner,
        )
    }

    fn wait_for_range_ready(&self, start: Self::I, count: Self::I) -> StorageResult<bool> {
        self.wait_for_range_ready_until(start, count, self.wait_deadline())
    }

    // One deadline for the whole range, so waiting on its fills one by one stays bounded.
    fn wait_for_range_ready_until(
        &self,
        start: Self::I,
        count: Self::I,
        deadline: Instant,
    ) -> StorageResult<bool> {
        if self.c.is_range_ready(start, count)? {
            return Ok(true);
        }

        let (start_index, end_index) = self.c.get_range(start, count)?;
        let mut guard = self.inflight_tracer.lock().unwrap();
        for index in start_index..end_index {
            let idx = (index as u64) << self.c.shift;
            if let Some(i) = guard.get(&idx).cloned() {
                drop(guard);
                if let Err(e) = i.wait_for_inflight(deadline) {
                    warn!(
                        "Waiting for range backend IO expires. chunk index {}. range[{}, {}]",
                        index, start, count
                    );
                    return Err(e);
                };
                if !self.c.is_range_ready(idx, 1)? {
                    return Ok(false);
                }
                guard = self.inflight_tracer.lock().unwrap();
            }
        }

        self.c.is_range_ready(start, count)
    }
}

impl BlobStateMap<BlobRangeMap, u64> {
    /// Create a new instance of `BlobStateMap` from a `BlobRangeMap` object.
    pub fn from_range_map(map: BlobRangeMap) -> Self {
        Self {
            c: map,
            inflight_tracer: Mutex::new(HashMap::new()),
            wait_limit: Duration::from_millis(SINGLE_INFLIGHT_WAIT_TIMEOUT),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Arc;
    use std::thread;
    use std::time::Instant;

    use nydus_utils::digest::Algorithm::Blake3;
    use nydus_utils::digest::{Algorithm, RafsDigest};
    use tempfile::TempDir;
    use vmm_sys_util::tempfile::TempFile;

    use super::*;
    use crate::cache::state::DigestedChunkMap;
    use crate::device::BlobChunkInfo;
    use crate::test::MockChunkInfo;

    struct Chunk {
        index: u32,
        digest: RafsDigest,
    }

    impl Chunk {
        fn new(index: u32) -> Arc<Self> {
            Arc::new(Self {
                index,
                digest: RafsDigest::from_buf(
                    // SAFETY: `index` is a live `u32`, so its 4 bytes are initialized and readable
                    // for this call.
                    unsafe { std::slice::from_raw_parts(&index as *const u32 as *const u8, 4) },
                    Algorithm::Blake3,
                ),
            })
        }
    }

    impl BlobChunkInfo for Chunk {
        fn chunk_id(&self) -> &RafsDigest {
            &self.digest
        }

        fn id(&self) -> u32 {
            self.index
        }

        fn blob_index(&self) -> u32 {
            0
        }

        fn compressed_offset(&self) -> u64 {
            unimplemented!();
        }

        fn compressed_size(&self) -> u32 {
            unimplemented!();
        }

        fn uncompressed_offset(&self) -> u64 {
            unimplemented!();
        }

        fn uncompressed_size(&self) -> u32 {
            unimplemented!();
        }

        fn is_batch(&self) -> bool {
            unimplemented!();
        }

        fn is_compressed(&self) -> bool {
            unimplemented!();
        }

        fn is_encrypted(&self) -> bool {
            false
        }

        fn has_crc32(&self) -> bool {
            unimplemented!();
        }

        fn crc32(&self) -> u32 {
            unimplemented!();
        }

        fn as_any(&self) -> &dyn Any {
            self
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support file-backed mmap")]
    fn test_chunk_map() {
        let dir = TempDir::new().unwrap();
        let blob_path = dir.path().join("blob-1");
        let blob_path = blob_path.as_os_str().to_str().unwrap().to_string();
        let chunk_count = 1000000;
        let skip_index = 77;

        let indexed_chunk_map1 = Arc::new(BlobStateMap::from(
            IndexedChunkMap::new(&blob_path, chunk_count, true).unwrap(),
        ));
        let indexed_chunk_map2 = Arc::new(BlobStateMap::from(
            IndexedChunkMap::new(&blob_path, chunk_count, true).unwrap(),
        ));
        let indexed_chunk_map3 = Arc::new(BlobStateMap::from(
            IndexedChunkMap::new(&blob_path, chunk_count, true).unwrap(),
        ));

        let now = Instant::now();

        let h1 = thread::spawn(move || {
            for idx in 0..chunk_count {
                let chunk = Chunk::new(idx);
                if idx % skip_index != 0 {
                    indexed_chunk_map1
                        .set_ready_and_clear_pending(chunk.as_ref())
                        .unwrap();
                }
            }
        });

        let h2 = thread::spawn(move || {
            for idx in 0..chunk_count {
                let chunk = Chunk::new(idx);
                if idx % skip_index != 0 {
                    indexed_chunk_map2
                        .set_ready_and_clear_pending(chunk.as_ref())
                        .unwrap();
                }
            }
        });

        h1.join()
            .map_err(|e| {
                error!("Join error {:?}", e);
                e
            })
            .unwrap();
        h2.join()
            .map_err(|e| {
                error!("Join error {:?}", e);
                e
            })
            .unwrap();

        println!(
            "IndexedChunkMap Concurrency: {}ms",
            now.elapsed().as_millis()
        );

        for idx in 0..chunk_count {
            let chunk = Chunk::new(idx);

            let has_ready = indexed_chunk_map3
                .check_ready_and_mark_pending(chunk.as_ref())
                .unwrap();
            if idx % skip_index == 0 {
                if has_ready {
                    panic!("indexed chunk map: index {} shouldn't be ready", idx);
                }
            } else if !has_ready {
                panic!("indexed chunk map: index {} should be ready", idx);
            }
        }
    }

    fn iterate(chunks: &[Arc<Chunk>], chunk_map: &dyn ChunkMap, chunk_count: u32) {
        for idx in 0..chunk_count {
            chunk_map
                .set_ready_and_clear_pending(chunks[idx as usize].as_ref())
                .unwrap();
        }
        for idx in 0..chunk_count {
            assert!(
                chunk_map
                    .check_ready_and_mark_pending(chunks[idx as usize].as_ref())
                    .unwrap(),
            );
        }
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "runs millions of chunk-map operations; under Miri it does not finish"
    )]
    fn test_chunk_map_perf() {
        let dir = TempDir::new().unwrap();
        let blob_path = dir.path().join("blob-1");
        let blob_path = blob_path.as_os_str().to_str().unwrap().to_string();
        let chunk_count = 1000000;

        let mut chunks = Vec::new();
        for idx in 0..chunk_count {
            chunks.push(Chunk::new(idx))
        }

        let indexed_chunk_map =
            BlobStateMap::from(IndexedChunkMap::new(&blob_path, chunk_count, true).unwrap());
        let now = Instant::now();
        iterate(&chunks, &indexed_chunk_map as &dyn ChunkMap, chunk_count);
        let elapsed1 = now.elapsed().as_millis();

        let digested_chunk_map = BlobStateMap::from(DigestedChunkMap::new());
        let now = Instant::now();
        iterate(&chunks, &digested_chunk_map as &dyn ChunkMap, chunk_count);
        let elapsed2 = now.elapsed().as_millis();

        println!(
            "IndexedChunkMap vs DigestedChunkMap: {}ms vs {}ms",
            elapsed1, elapsed2
        );
    }

    /// `map` with waits for in-flight fills cut short, for tests that wait out a fill nobody
    /// completes.
    fn short_wait<C, I>(mut map: BlobStateMap<C, I>) -> BlobStateMap<C, I> {
        map.wait_limit = Duration::from_millis(200);
        map
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support file-backed mmap")]
    fn test_inflight_tracer() {
        let chunk_1: Arc<dyn BlobChunkInfo> = Arc::new({
            let mut c = MockChunkInfo::new();
            c.index = 1;
            c.block_id = RafsDigest::from_buf("hello world".as_bytes(), Blake3);
            c
        });
        let chunk_2: Arc<dyn BlobChunkInfo> = Arc::new({
            let mut c = MockChunkInfo::new();
            c.index = 2;
            c.block_id = RafsDigest::from_buf("hello world 2".as_bytes(), Blake3);
            c
        });
        // indexed ChunkMap
        let tmp_file = TempFile::new().unwrap();
        let index_map = Arc::new(short_wait(BlobStateMap::from(
            IndexedChunkMap::new(tmp_file.as_path().to_str().unwrap(), 10, true).unwrap(),
        )));
        index_map
            .check_ready_and_mark_pending(chunk_1.as_ref())
            .unwrap();
        assert_eq!(index_map.inflight_tracer.lock().unwrap().len(), 1);
        index_map
            .check_ready_and_mark_pending(chunk_2.as_ref())
            .unwrap();
        assert_eq!(index_map.inflight_tracer.lock().unwrap().len(), 2);
        index_map
            .check_ready_and_mark_pending(chunk_1.as_ref())
            .unwrap_err();
        index_map
            .check_ready_and_mark_pending(chunk_2.as_ref())
            .unwrap_err();
        assert_eq!(index_map.inflight_tracer.lock().unwrap().len(), 2);

        index_map
            .set_ready_and_clear_pending(chunk_1.as_ref())
            .unwrap();
        assert!(
            index_map
                .check_ready_and_mark_pending(chunk_1.as_ref())
                .unwrap(),
        );
        assert_eq!(index_map.inflight_tracer.lock().unwrap().len(), 1);

        index_map.clear_pending(chunk_2.as_ref());
        assert_eq!(index_map.inflight_tracer.lock().unwrap().len(), 0);
        assert!(
            !index_map
                .check_ready_and_mark_pending(chunk_2.as_ref())
                .unwrap(),
        );
        assert_eq!(index_map.inflight_tracer.lock().unwrap().len(), 1);
        index_map.clear_pending(chunk_2.as_ref());
        assert_eq!(index_map.inflight_tracer.lock().unwrap().len(), 0);
        index_map
            .set_ready_and_clear_pending(chunk_2.as_ref())
            .unwrap();
        assert!(
            index_map
                .check_ready_and_mark_pending(chunk_2.as_ref())
                .unwrap(),
        );
        assert_eq!(index_map.inflight_tracer.lock().unwrap().len(), 0);

        // digested ChunkMap
        let digest_map = Arc::new(short_wait(BlobStateMap::from(DigestedChunkMap::new())));
        digest_map
            .check_ready_and_mark_pending(chunk_1.as_ref())
            .unwrap();
        assert_eq!(digest_map.inflight_tracer.lock().unwrap().len(), 1);
        digest_map
            .check_ready_and_mark_pending(chunk_2.as_ref())
            .unwrap();
        assert_eq!(digest_map.inflight_tracer.lock().unwrap().len(), 2);
        digest_map
            .check_ready_and_mark_pending(chunk_1.as_ref())
            .unwrap_err();
        digest_map
            .check_ready_and_mark_pending(chunk_2.as_ref())
            .unwrap_err();
        digest_map
            .set_ready_and_clear_pending(chunk_1.as_ref())
            .unwrap();
        assert!(
            digest_map
                .check_ready_and_mark_pending(chunk_1.as_ref())
                .unwrap(),
        );
        digest_map.clear_pending(chunk_2.as_ref());
        assert!(
            !digest_map
                .check_ready_and_mark_pending(chunk_2.as_ref())
                .unwrap(),
        );
        digest_map.clear_pending(chunk_2.as_ref());
        assert_eq!(digest_map.inflight_tracer.lock().unwrap().len(), 0);
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support file-backed mmap")]
    fn test_inflight_tracer_race() {
        let tmp_file = TempFile::new().unwrap();
        let map = Arc::new(BlobStateMap::from(
            IndexedChunkMap::new(tmp_file.as_path().to_str().unwrap(), 10, true).unwrap(),
        ));

        let chunk_4: Arc<dyn BlobChunkInfo> = Arc::new({
            let mut c = MockChunkInfo::new();
            c.index = 4;
            c
        });

        assert!(
            !map.as_ref()
                .check_ready_and_mark_pending(chunk_4.as_ref())
                .unwrap(),
        );
        let map_cloned = map.clone();
        assert_eq!(map.inflight_tracer.lock().unwrap().len(), 1);

        let chunk_4_cloned = chunk_4.clone();
        let t1 = thread::Builder::new()
            .spawn(move || {
                for _ in 0..4 {
                    let ready = map_cloned
                        .check_ready_and_mark_pending(chunk_4_cloned.as_ref())
                        .unwrap();
                    assert!(ready);
                }
            })
            .unwrap();

        let map_cloned_2 = map.clone();
        let chunk_4_cloned_2 = chunk_4.clone();
        let t2 = thread::Builder::new()
            .spawn(move || {
                for _ in 0..2 {
                    let ready = map_cloned_2
                        .check_ready_and_mark_pending(chunk_4_cloned_2.as_ref())
                        .unwrap();
                    assert!(ready);
                }
            })
            .unwrap();

        thread::sleep(Duration::from_secs(1));

        map.set_ready_and_clear_pending(chunk_4.as_ref()).unwrap();

        // Fuzz
        map.set_ready_and_clear_pending(chunk_4.as_ref()).unwrap();
        map.set_ready_and_clear_pending(chunk_4.as_ref()).unwrap();

        assert_eq!(map.inflight_tracer.lock().unwrap().len(), 0);

        t1.join().unwrap();
        t2.join().unwrap();
    }

    #[test]
    /// Case description:
    ///     Never invoke `set_ready` method, thus to let each caller of `has_ready` reach
    ///     a point of timeout.
    /// Expect:
    ///     The chunk of index 4 is never marked as ready/downloaded.
    ///     Each caller of `has_ready` can escape from where it is blocked.
    ///     After timeout, no slot is left in inflight tracer.
    #[cfg_attr(miri, ignore = "Miri does not support file-backed mmap")]
    fn test_inflight_tracer_timeout() {
        let tmp_file = TempFile::new().unwrap();
        let map = Arc::new(short_wait(BlobStateMap::from(
            IndexedChunkMap::new(tmp_file.as_path().to_str().unwrap(), 10, true).unwrap(),
        )));

        let chunk_4: Arc<dyn BlobChunkInfo> = Arc::new({
            let mut c = MockChunkInfo::new();
            c.index = 4;
            c
        });

        map.as_ref()
            .check_ready_and_mark_pending(chunk_4.as_ref())
            .unwrap();
        let map_cloned = map.clone();

        assert_eq!(map.inflight_tracer.lock().unwrap().len(), 1);

        let chunk_4_cloned = chunk_4.clone();
        let t1 = thread::Builder::new()
            .spawn(move || {
                for _ in 0..4 {
                    map_cloned
                        .check_ready_and_mark_pending(chunk_4_cloned.as_ref())
                        .unwrap_err();
                }
            })
            .unwrap();

        t1.join().unwrap();

        assert_eq!(map.inflight_tracer.lock().unwrap().len(), 1);

        map.as_ref()
            .check_ready_and_mark_pending(chunk_4.as_ref())
            .unwrap_err();
        assert_eq!(map.inflight_tracer.lock().unwrap().len(), 1);

        map.clear_pending(chunk_4.as_ref());
        assert_eq!(map.inflight_tracer.lock().unwrap().len(), 0);
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support file-backed mmap")]
    fn test_inflight_tracer_race_range() {
        let tmp_file = TempFile::new().unwrap();
        let map = Arc::new(BlobStateMap::from(
            IndexedChunkMap::new(tmp_file.as_path().to_str().unwrap(), 10, true).unwrap(),
        ));

        assert!(!map.is_range_all_ready());
        assert!(!map.is_range_ready(0, 1).unwrap());
        assert!(!map.is_range_ready(9, 1).unwrap());
        assert!(map.is_range_ready(10, 1).is_err());
        assert_eq!(
            map.check_range_ready_and_mark_pending(0, 2).unwrap(),
            Some(vec![0, 1])
        );
        map.set_range_ready_and_clear_pending(0, 2).unwrap();
        assert_eq!(map.check_range_ready_and_mark_pending(0, 2).unwrap(), None);
        map.wait_for_range_ready(0, 2).unwrap();
        assert_eq!(
            map.check_range_ready_and_mark_pending(1, 2).unwrap(),
            Some(vec![2])
        );
        map.set_range_ready_and_clear_pending(2, 1).unwrap();
        map.set_range_ready_and_clear_pending(3, 7).unwrap();
        assert!(map.is_range_ready(0, 1).unwrap());
        assert!(map.is_range_ready(9, 1).unwrap());
        assert!(map.is_range_all_ready());
    }

    /// Readers of a chunk another thread is filling wait for that fill however long it takes,
    /// both the way a range fill waits and the way a single-chunk read does, and a fill that
    /// fails releases them at once.
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support file-backed mmap")]
    fn waiters_follow_a_slow_fill_and_leave_with_a_failed_one() {
        let tmp_file = TempFile::new().unwrap();
        let map = Arc::new(BlobStateMap::from(
            IndexedChunkMap::new(tmp_file.as_path().to_str().unwrap(), 10, true).unwrap(),
        ));
        let chunk = |index| MockChunkInfo {
            index,
            ..Default::default()
        };
        // Longer than a reader's two consecutive 2 s waits on the in-flight fill.
        let slow = Duration::from_millis(4500);

        assert_eq!(
            map.check_range_ready_and_mark_pending(0, 1).unwrap(),
            Some(vec![0])
        );
        let range_waiter = {
            let map = map.clone();
            thread::spawn(move || {
                assert_eq!(
                    map.check_range_ready_and_mark_pending(0, 1).unwrap(),
                    Some(vec![])
                );
                map.wait_for_range_ready(0, 1)
            })
        };
        let chunk_waiter = {
            let map = map.clone();
            thread::spawn(move || map.check_ready_and_mark_pending(&chunk(0)))
        };
        thread::sleep(slow);
        map.set_range_ready_and_clear_pending(0, 1).unwrap();
        assert!(
            range_waiter.join().unwrap().unwrap(),
            "range waiter gave up"
        );
        assert!(
            chunk_waiter.join().unwrap().unwrap(),
            "chunk waiter gave up"
        );

        // A fill that fails: waiters return at once, not ready, and the next one fills.
        assert_eq!(
            map.check_range_ready_and_mark_pending(1, 1).unwrap(),
            Some(vec![1])
        );
        let started = Instant::now();
        let range_waiter = {
            let map = map.clone();
            thread::spawn(move || map.wait_for_range_ready(1, 1))
        };
        thread::sleep(Duration::from_millis(200));
        map.clear_range_pending(1, 1);
        assert!(!range_waiter.join().unwrap().unwrap());
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(!map.check_ready_and_mark_pending(&chunk(1)).unwrap());
        map.clear_pending(&chunk(1));
    }

    /// Clearing by owner leaves a mark made after the owner's was resolved, on both range maps;
    /// clearing without an owner, or by the mark's own, removes it.
    fn check_range_owner_clear<C, I>(map: BlobStateMap<C, I>, start: I, count: I)
    where
        I: Copy + Eq + Hash + std::fmt::Debug,
        BlobStateMap<C, I>: RangeMap<I = I>,
    {
        let (marked, a) = map
            .check_range_ready_and_claim(start, count)
            .unwrap()
            .unwrap();
        assert_eq!(marked, vec![start]);
        let (marked, _) = map
            .check_range_ready_and_claim(start, count)
            .unwrap()
            .unwrap();
        assert!(marked.is_empty());
        map.clear_range_pending(start, count);

        let (_, b) = map
            .check_range_ready_and_claim(start, count)
            .unwrap()
            .unwrap();
        assert_ne!(a, b);
        map.clear_range_pending_owned(start, count, a);
        assert_eq!(map.inflight_tracer.lock().unwrap().len(), 1);
        map.clear_range_pending_owned(start, count, b);
        assert!(map.inflight_tracer.lock().unwrap().is_empty());
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support file-backed mmap")]
    fn test_range_owner_clear() {
        let tmp_file = TempFile::new().unwrap();
        let path = tmp_file.as_path().to_str().unwrap();
        check_range_owner_clear(
            BlobStateMap::from(IndexedChunkMap::new(path, 2, true).unwrap()),
            0,
            1,
        );
        let tmp_file = TempFile::new().unwrap();
        let path = tmp_file.as_path().to_str().unwrap();
        check_range_owner_clear(
            BlobStateMap::from_range_map(BlobRangeMap::new(path, 2, 12).unwrap()),
            0,
            4096,
        );
    }
}

/// Exhaustive interleavings of the single-flight protocol: of all readers racing for a chunk,
/// exactly one fetches it, and the rest wait for that fetch instead of starting their own. loom's
/// `Condvar::wait_timeout` never times out, so a lost wakeup shows up as a deadlock rather than
/// hiding behind `SINGLE_INFLIGHT_WAIT_TIMEOUT`.
#[cfg(all(test, nydus_loom))]
mod loom_tests {
    use loom::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use loom::thread;

    use super::*;
    use crate::test::MockChunkInfo;

    /// A single-chunk base map whose ready bit is a loom atomic.
    #[derive(Default)]
    struct OneChunk {
        ready: AtomicBool,
    }

    impl ChunkMap for OneChunk {
        fn is_ready(&self, _chunk: &dyn BlobChunkInfo) -> StorageResult<bool> {
            Ok(self.ready.load(Ordering::Acquire))
        }

        fn set_ready_and_clear_pending(&self, _chunk: &dyn BlobChunkInfo) -> StorageResult<()> {
            self.ready.store(true, Ordering::Release);
            Ok(())
        }
    }

    impl ChunkIndexGetter for OneChunk {
        type Index = u32;

        fn get_index(chunk: &dyn BlobChunkInfo) -> u32 {
            chunk.id()
        }
    }

    type Map = BlobStateMap<OneChunk, u32>;

    /// A reader as the blob cache drives one: fetch the chunk when handed the slot, else wait.
    fn read(map: &Map, fetches: &AtomicUsize) {
        let chunk = MockChunkInfo::new();
        if !map.check_ready_and_mark_pending(&chunk).unwrap() {
            fetches.fetch_add(1, Ordering::Relaxed);
            map.set_ready_and_clear_pending(&chunk).unwrap();
        }
        assert!(map.is_ready(&chunk).unwrap());
    }

    fn finish(map: &Map, fetches: &AtomicUsize) {
        let chunk = MockChunkInfo::new();
        assert_eq!(fetches.load(Ordering::Relaxed), 1);
        assert!(map.is_ready(&chunk).unwrap());
        assert!(!map.is_pending(&chunk).unwrap());
    }

    #[test]
    fn loom_racing_readers_fetch_once() {
        loom::model(|| {
            let map = Arc::new(Map::from(OneChunk::default()));
            let fetches = Arc::new(AtomicUsize::new(0));
            let other = {
                let (map, fetches) = (map.clone(), fetches.clone());
                thread::spawn(move || read(&map, &fetches))
            };
            read(&map, &fetches);
            other.join().unwrap();
            finish(&map, &fetches);
        });
    }

    /// A reader whose fetch fails gives the slot back with `clear_pending`; a reader waiting on
    /// it must wake, take the slot and fetch, not report the chunk ready or wait forever.
    #[test]
    fn loom_failed_fetch_hands_the_slot_on() {
        loom::model(|| {
            let map = Arc::new(Map::from(OneChunk::default()));
            let fetches = Arc::new(AtomicUsize::new(0));
            let failing = {
                let map = map.clone();
                thread::spawn(move || {
                    let chunk = MockChunkInfo::new();
                    if !map.check_ready_and_mark_pending(&chunk).unwrap() {
                        map.clear_pending(&chunk);
                    }
                })
            };
            read(&map, &fetches);
            failing.join().unwrap();
            finish(&map, &fetches);
        });
    }
}
