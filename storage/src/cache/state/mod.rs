// Copyright 2021 Ant Group. All rights reserved.
// Copyright (C) 2021 Alibaba Cloud. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

//! Chunk or data readiness state tracking drivers.
//!
//! To cache data from remote backend storage onto local storage, a cache state tracking mechanism
//! is needed to track whether a specific chunk or data is ready on local storage and to cooperate
//! on concurrent data downloading. The [ChunkMap](trait.ChunkMap.html) trait is the main mechanism
//! to track chunk state. And [BlobStateMap](struct.BlobStateMap.html) is an adapter structure of
//! [ChunkMap] to support concurrent data downloading, which is based on a base [ChunkMap]
//! implementation to track chunk readiness state. And [RangeMap](trait.RangeMap.html) objects are
//! used to track readiness for a range of chunks or data, with support of batch operation.
//!
//! There are several implementation of the [ChunkMap] and [RangeMap] trait to track chunk and data
//! readiness state:
//! - [BlobStateMap](struct.BlobStateMap.html): an adapter structure to enable concurrent
//!   synchronization manipulation of readiness state, based on an underlying base [ChunkMap] or
//!   [RangeMap] object.
//! - [BlobRangeMap](struct.BlobRangeMap.html): a data state tracking driver using a bitmap file
//!   to persist state, indexed by data address range.
//! - [DigestedChunkMap](struct.DigestedChunkMap.html): a chunk state tracking driver
//!   for legacy Rafs images without chunk array, which uses chunk digest as the id to track chunk
//!   readiness state. The [DigestedChunkMap] is not optimal in case of performance and memory
//!   consumption.
//! - [IndexedChunkMap](struct.IndexedChunkMap.html): a chunk state tracking driver using a bitmap
//!   file to persist state, indexed by chunk index. There's a state bit in the bitmap file for each
//!   chunk, and atomic operations are used to manipulate the bitmap for concurrent state
//!   manipulating. It's the recommended state tracking driver.
//! - [NoopChunkMap](struct.NoopChunkMap.html): a no-operation chunk state tracking driver,
//!   which just reports every chunk as always ready to use or not. It may be used to support disk
//!   based backend storage or dummy cache.

use std::any::Any;
use std::time::Instant;

use crate::device::BlobChunkInfo;
use crate::{StorageError, StorageResult};

pub use blob_state_map::BlobStateMap;
pub use digested_chunk_map::DigestedChunkMap;
pub use indexed_chunk_map::IndexedChunkMap;
pub use noop_chunk_map::NoopChunkMap;
pub use range_map::BlobRangeMap;

#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub use persist_map::fuzz_chunk_map;

mod blob_state_map;
mod digested_chunk_map;
mod indexed_chunk_map;
mod noop_chunk_map;
mod persist_map;
mod range_map;

/// Who made a pending mark: clearing by owner never removes a mark another reader made after
/// the owner's was resolved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingOwner(u64);

impl PendingOwner {
    /// The owner of marks made by a map that does not track owners; clearing by it clears the
    /// mark whoever made it.
    pub const UNTRACKED: PendingOwner = PendingOwner(0);
}

/// Trait to track chunk readiness state.
pub trait ChunkMap: Any + Send + Sync {
    /// Check whether the chunk is ready for use.
    fn is_ready(&self, chunk: &dyn BlobChunkInfo) -> StorageResult<bool>;

    /// Check whether the chunk is pending for downloading.
    fn is_pending(&self, _chunk: &dyn BlobChunkInfo) -> StorageResult<bool> {
        Ok(false)
    }

    /// Check whether a chunk is ready for use or pending for downloading.
    fn is_ready_or_pending(&self, chunk: &dyn BlobChunkInfo) -> StorageResult<bool> {
        if matches!(self.is_pending(chunk), Ok(true)) {
            Ok(true)
        } else {
            self.is_ready(chunk)
        }
    }

    /// Check whether the chunk is ready for use, and mark it as pending if not ready yet.
    ///
    /// The function returns:
    /// - `Err(Timeout)` waiting for inflight backend IO timeouts.
    /// - `Ok(true)` if the chunk is ready.
    /// - `Ok(false)` marks the chunk as pending, either set_ready_and_clear_pending() or
    ///   clear_pending() must be called to clear the pending state.
    fn check_ready_and_mark_pending(&self, _chunk: &dyn BlobChunkInfo) -> StorageResult<bool> {
        panic!("no support of check_ready_and_mark_pending()");
    }

    /// [Self::check_ready_and_mark_pending], waiting for another thread's fill of the chunk no
    /// later than `deadline`, so a caller checking several chunks can bound its total wait.
    fn check_ready_and_mark_pending_until(
        &self,
        chunk: &dyn BlobChunkInfo,
        _deadline: Instant,
    ) -> StorageResult<bool> {
        self.check_ready_and_mark_pending(chunk)
    }

    /// [Self::check_ready_and_mark_pending_until], returning the owner of the mark this call
    /// made, or `None` if the chunk is ready.
    fn check_ready_and_claim_until(
        &self,
        chunk: &dyn BlobChunkInfo,
        deadline: Instant,
    ) -> StorageResult<Option<PendingOwner>> {
        let ready = self.check_ready_and_mark_pending_until(chunk, deadline)?;
        Ok((!ready).then_some(PendingOwner::UNTRACKED))
    }

    /// Set the chunk to ready for use and clear the pending state.
    fn set_ready_and_clear_pending(&self, _chunk: &dyn BlobChunkInfo) -> StorageResult<()> {
        panic!("no support of check_ready_and_mark_pending()");
    }

    /// Clear the pending state of the chunk.
    fn clear_pending(&self, _chunk: &dyn BlobChunkInfo) {
        panic!("no support of clear_pending()");
    }

    /// [Self::clear_pending], only while the mark standing is `owner`'s: once it is resolved,
    /// another reader's later mark of the chunk is not its to clear.
    fn clear_pending_owned(&self, chunk: &dyn BlobChunkInfo, _owner: PendingOwner) {
        self.clear_pending(chunk)
    }

    /// Check whether the implementation supports state persistence.
    fn is_persist(&self) -> bool {
        false
    }

    /// Convert the objet to an [RangeMap](trait.RangeMap.html) object.
    fn as_range_map(&self) -> Option<&dyn RangeMap<I = u32>> {
        None
    }
}

/// Trait to track chunk or data readiness state.
///
/// A `RangeMap` object tracks readiness state of a chunk or data range, indexed by chunk index or
/// data address. The trait methods are designed to support batch operations for improving
/// performance by avoid frequently acquire/release locks.
pub trait RangeMap: Send + Sync {
    type I: Send + Sync;

    /// Check whether all chunks or data managed by the `RangeMap` object are ready.
    fn is_range_all_ready(&self) -> bool {
        false
    }

    /// Check whether all chunks or data in the range are ready for use.
    fn is_range_ready(&self, _start: Self::I, _count: Self::I) -> StorageResult<bool> {
        Err(StorageError::Unsupported)
    }

    /// Check whether all chunks or data in the range [start, start + count) are ready.
    ///
    /// This function checks readiness of a range of chunks or data. If a chunk or data is both not
    /// ready and not pending(inflight), it will be marked as pending and returned. Following
    /// actions should be:
    /// - call set_range_ready_and_clear_pending() to mark data or chunks as ready and clear pending
    ///   state.
    /// - clear_range_pending() to clear the pending state without marking data or chunks as ready.
    /// - wait_for_range_ready() to wait for all data or chunks to clear pending state, including
    ///   data or chunks marked as pending by other threads.
    fn check_range_ready_and_mark_pending(
        &self,
        _start: Self::I,
        _count: Self::I,
    ) -> StorageResult<Option<Vec<Self::I>>> {
        Err(StorageError::Unsupported)
    }

    /// Mark all chunks or data in the range as ready for use.
    fn set_range_ready_and_clear_pending(
        &self,
        _start: Self::I,
        _count: Self::I,
    ) -> StorageResult<()> {
        Err(StorageError::Unsupported)
    }

    /// [Self::check_range_ready_and_mark_pending], also returning the owner of the marks this
    /// call made.
    #[allow(clippy::type_complexity)]
    fn check_range_ready_and_claim(
        &self,
        start: Self::I,
        count: Self::I,
    ) -> StorageResult<Option<(Vec<Self::I>, PendingOwner)>> {
        Ok(self
            .check_range_ready_and_mark_pending(start, count)?
            .map(|marked| (marked, PendingOwner::UNTRACKED)))
    }

    /// Clear the pending state for all chunks or data in the range.
    fn clear_range_pending(&self, _start: Self::I, _count: Self::I) {}

    /// [Self::clear_range_pending], only for the marks in the range that are still `owner`'s.
    fn clear_range_pending_owned(&self, start: Self::I, count: Self::I, _owner: PendingOwner) {
        self.clear_range_pending(start, count)
    }

    /// Wait for all chunks or data in the range to be ready until timeout.
    fn wait_for_range_ready(&self, _start: Self::I, _count: Self::I) -> StorageResult<bool> {
        Err(StorageError::Unsupported)
    }

    /// [Self::wait_for_range_ready], failing with `Timeout` at `deadline`.
    fn wait_for_range_ready_until(
        &self,
        start: Self::I,
        count: Self::I,
        _deadline: Instant,
    ) -> StorageResult<bool> {
        self.wait_for_range_ready(start, count)
    }

    /// Revoke the ready state of everything the map tracks.
    ///
    /// Only implemented by persistent maps, since only a persistent cache can be invalidated
    /// meaningfully. Callers discarding cached data MUST call this **first**: the map is a
    /// promise that the data is present, and a promise outliving the data is served to a
    /// reader as zeros.
    fn reset_range_ready(&self) -> StorageResult<()> {
        Err(StorageError::Unsupported)
    }

    /// Revoke the ready state of one chunk; call it before the chunk's bytes go away.
    fn clear_ready(&self, _index: Self::I) -> StorageResult<()> {
        Err(StorageError::Unsupported)
    }

    /// Revoke the ready state of one chunk and run `discard` to drop its bytes, with the chunk
    /// held pending throughout, so that no fill can mark it ready again before `discard`
    /// finishes: a fill of it waits, then finds it not ready and fetches it again.
    fn revoke(
        &self,
        _index: Self::I,
        _discard: &mut dyn FnMut() -> StorageResult<()>,
    ) -> StorageResult<()> {
        Err(StorageError::Unsupported)
    }

    /// Whether the map records every ready chunk as checked against its digest, with the data
    /// file still at `data_stamp`.
    fn is_verified(&self, _data_stamp: u64) -> bool {
        false
    }

    /// Whether no chunk is marked ready. `false` when the map cannot tell.
    fn is_none_ready(&self) -> bool {
        false
    }

    /// Record every ready chunk as checked against its digest with the data file at
    /// `data_stamp`, or with `None` that they are not.
    fn set_verified(&self, _data_stamp: Option<u64>) -> StorageResult<()> {
        Err(StorageError::Unsupported)
    }

    /// Record the data file's stamp after a write to it.
    fn update_data_stamp(&self, _data_stamp: u64) -> StorageResult<()> {
        Err(StorageError::Unsupported)
    }

    /// Track boots as boot `boot`, recording it in the map before each ready bit until the map
    /// is sealed. With `forget_untrusted`, a map another boot left unsealed, or one no release
    /// tracking boots created, forgets its ready chunks and starts rechecking; returns whether
    /// that happened.
    fn adopt_boot(&self, _boot: u64, _forget_untrusted: bool) -> StorageResult<bool> {
        Err(StorageError::Unsupported)
    }

    /// Record the tracked boot as filling the map, flushed before returning.
    fn mark_unsealed(&self) -> StorageResult<()> {
        Ok(())
    }

    /// Seal the map once every ready chunk's data is on stable storage; `flush` makes it so and
    /// returns the data file's stamp when it may replace the recorded one. Returns whether the
    /// map was unsealed.
    fn seal(&self, _flush: &mut dyn FnMut() -> StorageResult<Option<u64>>) -> StorageResult<bool> {
        Err(StorageError::Unsupported)
    }

    /// Whether a fill checks the bytes already cached for a chunk before fetching it.
    fn is_rechecking(&self) -> bool {
        false
    }
}

/// Trait to convert a [BlobChunkInfo](../../device/trait.BlobChunkInfo.html) object to an index
/// needed by [ChunkMap](trait.ChunkMap.html).
pub trait ChunkIndexGetter {
    /// Type of index needed by [ChunkMap].
    type Index;

    /// Get the chunk's id/key for state tracking.
    fn get_index(chunk: &dyn BlobChunkInfo) -> Self::Index;
}

#[cfg(test)]
mod tests {
    use crate::test::MockChunkInfo;

    use super::*;

    impl RangeMap for NoopChunkMap {
        type I = u32;
    }

    #[test]
    fn test_trait_default_impl() {
        let m = NoopChunkMap::new(false);
        let chunk_info = MockChunkInfo {
            index: 128,
            ..Default::default()
        };

        assert!(m.is_pending(&chunk_info).is_ok());
        assert!(!m.is_pending(&chunk_info).unwrap());
        assert!(!m.is_range_all_ready());
        assert!(m.is_range_ready(0, 1).is_err());
        assert!(m.check_range_ready_and_mark_pending(0, 1).is_err());
        assert!(m.set_range_ready_and_clear_pending(0, 1).is_err());
        m.clear_range_pending(0, 1);
        assert!(m.wait_for_range_ready(0, 1).is_err());
        assert!(m.as_range_map().is_none());
        assert!(!m.is_persist());
        assert!(!m.is_ready(&chunk_info).unwrap());
    }

    #[test]
    #[should_panic]
    fn test_check_ready_and_mark_pending_default_impl() {
        let chunk_info = MockChunkInfo::default();
        let m = NoopChunkMap::new(false);
        m.check_ready_and_mark_pending(&chunk_info).unwrap();
    }

    #[test]
    #[should_panic]
    fn test_set_ready_and_clear_pending_default_impl() {
        let chunk_info = MockChunkInfo::default();
        let m = NoopChunkMap::new(false);
        m.set_ready_and_clear_pending(&chunk_info).unwrap();
    }
}
