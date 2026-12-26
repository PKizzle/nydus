// Copyright 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

//! Writer for the data region of a v3 blob.
//!
//! Files are cut into chunks and the chunks are packed into groups, the unit of compression,
//! digesting and fetching. The packing rules and their constants are those of the reference
//! writer (`nydus-core/src/build/blob_chunk.rs` in dragonflyoss/nydus v3.0.1, Apache-2.0): a
//! layer converted by either tool gets the same groups, so registries and caches store them once.

use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::num::NonZeroUsize;
use std::thread::JoinHandle;

use anyhow::{Context, Result, anyhow, bail, ensure};
use nydus_format::blob::{
    BlobMetadata, BlobMetadataChunkGroup, BlobMetadataChunkGroupDigest, BlobMetadataChunkLength,
    BlobMetadataCompressor, BlobMetadataDigester,
};
use nydus_format::erofs::{EROFS_BLKSZBITS, EROFS_BLOCK_SIZE, EROFS_NULL_ADDR, ErofsChunkAddr};
use nydus_utils::compress;
use sha2::{Digest, Sha256};

/// Largest chunk a file is cut into when `--chunk-size` is not given
/// (`BlobMetadata::DEFAULT_CHUNK_SIZE` of the format crate).
pub const DEFAULT_CHUNK_SIZE: u32 = BlobMetadata::DEFAULT_CHUNK_SIZE;
/// Least address space a group spans, the last group of a blob excepted
/// (`DEFAULT_CHUNK_GROUP_MIN_SIZE` of the reference writer). A chunk of at least this size is a
/// group of its own.
const GROUP_MIN_SIZE: u32 = 2 << 20;
/// Most address space a pack of small chunks spans (`PACK_SPAN_MULTIPLE`).
const PACK_SPAN: u32 = 4 * GROUP_MIN_SIZE;
/// From this span on a pack is closed at the more frequent boundary (`PACK_TARGET_MULTIPLE`).
const PACK_TARGET: u32 = 2 * GROUP_MIN_SIZE;
/// Bits of the last digest byte of a chunk that must be zero to close the pack behind it, below
/// and from `PACK_TARGET` on. Boundaries follow the content, so similar layers share packs.
const PACK_STRICT_MASK: u8 = 0x3f;
const PACK_LOOSE_MASK: u8 = 0x1f;

/// A group is stored compressed only when that saves at least 30%
/// (`MAX_COMPRESSED_SIZE_PERCENT`).
const MAX_COMPRESSED_PERCENT: u64 = 70;

/// Address of a chunk whose group is still open.
const PENDING: u64 = u64::MAX;

/// Address of a chunk that is all zeros: nothing is stored for it.
const HOLE: ErofsChunkAddr = ErofsChunkAddr {
    blkaddr: EROFS_NULL_ADDR,
    device_id: 0,
};

/// Chunks of a regular file: the chunk size as a power of two and one address per chunk.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileChunks {
    pub bits: u32,
    pub addrs: Vec<ErofsChunkAddr>,
}

impl Default for FileChunks {
    fn default() -> Self {
        // The smallest chunk size the inode format can express.
        FileChunks {
            bits: u32::from(EROFS_BLKSZBITS),
            addrs: Vec::new(),
        }
    }
}

/// The pack under construction, or a single large chunk about to become a group.
#[derive(Default)]
struct Pack {
    data: Vec<u8>,
    /// Length and placement of each chunk.
    chunks: Vec<(u32, usize)>,
    blocks: u32,
    /// Digest of `data` when it is known already.
    digest: Option<BlobMetadataChunkGroupDigest>,
}

struct EncodedGroup {
    raw_size: u32,
    crc32: u32,
    digest: BlobMetadataChunkGroupDigest,
    stored: Vec<u8>,
}

/// Position of a group in the padded address space and in the chunk table.
struct GroupHead {
    block: u32,
    first_chunk: u32,
}

/// Passes bytes on to `inner`, counting and digesting them.
pub(crate) struct HashingWriter<W> {
    pub inner: W,
    pub hasher: Sha256,
    pub len: u64,
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.len += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Writes chunk groups to `out` and collects the tables that describe them.
pub(crate) struct BlobWriter<W> {
    out: HashingWriter<W>,
    algorithm: compress::Algorithm,
    compressor: BlobMetadataCompressor,
    chunk_size: u32,
    chunk_buf: Vec<u8>,
    pack: Pack,
    /// Groups being compressed, in the order they are written.
    encoding: VecDeque<(GroupHead, JoinHandle<Result<EncodedGroup>>)>,
    max_encoding: usize,
    /// Block address of every chunk handed out by `write_file`, `PENDING` until its group closes.
    placements: Vec<u64>,
    /// Placement of the first copy of every large chunk, by digest.
    large_chunks: HashMap<[u8; 32], usize>,
    next_block: u32,
    groups: Vec<BlobMetadataChunkGroup>,
    lengths: Vec<BlobMetadataChunkLength>,
    digests: Vec<BlobMetadataChunkGroupDigest>,
}

/// A finished data region.
pub(crate) struct WrittenBlob<W> {
    pub out: HashingWriter<W>,
    pub metadata: BlobMetadata,
    placements: Vec<u64>,
}

pub(super) fn blocks_of(len: u32) -> u32 {
    len.div_ceil(EROFS_BLOCK_SIZE)
}

fn is_zero(data: &[u8]) -> bool {
    const ZEROS: [u8; EROFS_BLOCK_SIZE as usize] = [0; EROFS_BLOCK_SIZE as usize];
    data.chunks(ZEROS.len()).all(|c| c == &ZEROS[..c.len()])
}

fn encode(algorithm: compress::Algorithm, pack: Pack) -> Result<EncodedGroup> {
    let Pack { data, digest, .. } = pack;
    let digest =
        digest.unwrap_or_else(|| BlobMetadataChunkGroupDigest::from_chunks([data.as_slice()]));
    let crc32 = crc32c::crc32c(&data);
    let raw_size = u32::try_from(data.len())?;
    // A stored size equal to the raw size means uncompressed.
    let stored = match compress::compress(&data, algorithm).context("compress chunk group")? {
        (compressed, true)
            if compressed.len() as u64 * 100 <= u64::from(raw_size) * MAX_COMPRESSED_PERCENT =>
        {
            compressed.into_owned()
        }
        _ => data,
    };
    Ok(EncodedGroup {
        raw_size,
        crc32,
        digest,
        stored,
    })
}

impl<W: Write> BlobWriter<W> {
    pub fn new(out: W, algorithm: compress::Algorithm, chunk_size: u32) -> Result<Self> {
        ensure!(
            chunk_size.is_power_of_two() && chunk_size >= EROFS_BLOCK_SIZE,
            "chunk size {chunk_size:#x} is not a power of two of at least {EROFS_BLOCK_SIZE:#x}"
        );
        let compressor = match algorithm {
            compress::Algorithm::None => BlobMetadataCompressor::None,
            compress::Algorithm::Lz4Block => BlobMetadataCompressor::Lz4Block,
            compress::Algorithm::Zstd => BlobMetadataCompressor::Zstd,
            other => bail!("the v3 format has no compressor `{other}`"),
        };
        Ok(BlobWriter {
            out: HashingWriter {
                inner: out,
                hasher: Sha256::new(),
                len: 0,
            },
            algorithm,
            compressor,
            chunk_size,
            chunk_buf: vec![0; chunk_size as usize],
            pack: Pack::default(),
            encoding: VecDeque::new(),
            max_encoding: std::thread::available_parallelism().map_or(1, NonZeroUsize::get),
            placements: Vec::new(),
            large_chunks: HashMap::new(),
            next_block: 0,
            groups: Vec::new(),
            lengths: Vec::new(),
            digests: Vec::new(),
        })
    }

    /// Stores exactly `size` bytes of `reader`. The returned addresses are placeholders to be
    /// resolved with [`WrittenBlob::resolve`].
    pub fn write_file(&mut self, reader: &mut dyn Read, size: u64) -> Result<FileChunks> {
        let mut addrs = Vec::new();
        let mut buf = std::mem::take(&mut self.chunk_buf);
        let mut left = size;
        while left > 0 {
            let len = left.min(u64::from(self.chunk_size)) as usize;
            let data = &mut buf[..len];
            reader.read_exact(data).context("read file data")?;
            addrs.push(if is_zero(data) {
                HOLE
            } else {
                ErofsChunkAddr {
                    blkaddr: self.append_chunk(data)? as u64,
                    device_id: 1,
                }
            });
            left -= len as u64;
        }
        self.chunk_buf = buf;
        Ok(FileChunks {
            bits: self.chunk_size.trailing_zeros(),
            addrs,
        })
    }

    /// Returns the placement of the chunk, an index into `placements`.
    fn append_chunk(&mut self, data: &[u8]) -> Result<usize> {
        let len = u32::try_from(data.len())?;
        let digest = BlobMetadataChunkGroupDigest::from_chunks([data]);
        let placement = self.placements.len();

        if len >= GROUP_MIN_SIZE {
            if let Some(first) = self.large_chunks.get(&digest.get()) {
                return Ok(*first);
            }
            self.large_chunks.insert(digest.get(), placement);
            self.placements.push(PENDING);
            self.submit(Pack {
                data: data.to_vec(),
                chunks: vec![(len, placement)],
                blocks: blocks_of(len),
                digest: Some(digest),
            })?;
            return Ok(placement);
        }

        self.placements.push(PENDING);
        let blocks = blocks_of(len);
        if self.pack.blocks + blocks > blocks_of(PACK_SPAN) {
            self.close_pack()?;
        }
        let pack = &mut self.pack;
        pack.data.extend_from_slice(data);
        pack.chunks.push((len, placement));
        pack.blocks += blocks;
        let mask = if pack.blocks < blocks_of(PACK_TARGET) {
            PACK_STRICT_MASK
        } else {
            PACK_LOOSE_MASK
        };
        let at_boundary = pack.blocks >= blocks_of(GROUP_MIN_SIZE) && digest.get()[31] & mask == 0;
        if at_boundary || pack.blocks == blocks_of(PACK_SPAN) {
            self.close_pack()?;
        }
        Ok(placement)
    }

    fn close_pack(&mut self) -> Result<()> {
        let pack = std::mem::take(&mut self.pack);
        if pack.chunks.is_empty() {
            return Ok(());
        }
        self.submit(pack)
    }

    /// Places `pack` as the next group and starts compressing it.
    fn submit(&mut self, pack: Pack) -> Result<()> {
        let head = GroupHead {
            block: self.next_block,
            first_chunk: u32::try_from(self.lengths.len()).context("too many chunks in blob")?,
        };
        for &(len, placement) in &pack.chunks {
            self.placements[placement] = u64::from(self.next_block);
            self.next_block = self
                .next_block
                .checked_add(blocks_of(len))
                .ok_or_else(|| anyhow!("blob exceeds the 32-bit block address space"))?;
            self.lengths.push(BlobMetadataChunkLength::new(len));
        }
        while self.encoding.len() >= self.max_encoding {
            self.write_next_group()?;
        }
        let algorithm = self.algorithm;
        let worker = std::thread::Builder::new()
            .name("v3-group-encoder".to_string())
            .spawn(move || encode(algorithm, pack))
            .context("spawn chunk group encoder")?;
        self.encoding.push_back((head, worker));
        Ok(())
    }

    fn write_next_group(&mut self) -> Result<()> {
        let Some((head, worker)) = self.encoding.pop_front() else {
            return Ok(());
        };
        let group = worker
            .join()
            .map_err(|_| anyhow!("chunk group encoder panicked"))??;
        let offset = self.out.len;
        self.out
            .write_all(&group.stored)
            .context("write chunk group")?;
        self.groups.push(BlobMetadataChunkGroup::new(
            offset,
            head.block,
            head.first_chunk,
            group.raw_size,
            group.crc32,
        ));
        self.digests.push(group.digest);
        Ok(())
    }

    /// Writes out all groups and seals the tables.
    pub fn finish(mut self) -> Result<WrittenBlob<W>> {
        self.close_pack()?;
        while !self.encoding.is_empty() {
            self.write_next_group()?;
        }
        // The table ends with an entry marking the end of the last group.
        self.groups.push(BlobMetadataChunkGroup::new(
            self.out.len,
            self.next_block,
            u32::try_from(self.lengths.len()).context("too many chunks in blob")?,
            0,
            0,
        ));
        let metadata = BlobMetadata::new(
            blocks_of(PACK_SPAN.max(self.chunk_size)),
            blocks_of(GROUP_MIN_SIZE),
            self.compressor,
            Some(BlobMetadataDigester::Blake3),
            self.groups,
            self.lengths,
            self.digests,
            Vec::new(),
        )
        .context("build blob meta")?;
        Ok(WrittenBlob {
            out: self.out,
            metadata,
            placements: self.placements,
        })
    }
}

impl<W> WrittenBlob<W> {
    /// Turns a placeholder of [`BlobWriter::write_file`] into the chunk's block address.
    pub fn resolve(&self, addr: ErofsChunkAddr) -> Result<ErofsChunkAddr> {
        if addr.is_hole() {
            return Ok(addr);
        }
        let blkaddr = usize::try_from(addr.blkaddr)
            .ok()
            .and_then(|placement| self.placements.get(placement).copied())
            .filter(|&block| block != PENDING)
            .ok_or_else(|| anyhow!("chunk placement {} was never written", addr.blkaddr))?;
        Ok(ErofsChunkAddr { blkaddr, ..addr })
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::noise;
    use super::*;

    fn writer(algorithm: compress::Algorithm) -> BlobWriter<Vec<u8>> {
        BlobWriter::new(Vec::new(), algorithm, DEFAULT_CHUNK_SIZE).unwrap()
    }

    fn write(writer: &mut BlobWriter<Vec<u8>>, data: &[u8]) -> FileChunks {
        writer
            .write_file(&mut &data[..], data.len() as u64)
            .unwrap()
    }

    /// Reads a file back through the tables.
    fn read(blob: &WrittenBlob<Vec<u8>>, chunks: &FileChunks, size: usize) -> Vec<u8> {
        let mut file = Vec::new();
        for (i, &addr) in chunks.addrs.iter().enumerate() {
            let len = (size - (i << chunks.bits)).min(1 << chunks.bits);
            let addr = blob.resolve(addr).unwrap();
            if addr.is_hole() {
                file.resize(file.len() + len, 0);
                continue;
            }
            let offset = addr.blkaddr * u64::from(EROFS_BLOCK_SIZE);
            let index = blob.metadata.chunk_group_index(offset).unwrap();
            let group = blob.metadata.chunk_group(index).unwrap();
            let range = group.compressed_range();
            let stored = &blob.out.inner[range.start as usize..range.end as usize];
            let raw_size = group.uncompressed_size() as usize;
            let raw = if stored.len() == raw_size {
                stored.to_vec()
            } else {
                let mut raw = vec![0; raw_size];
                let algorithm = match blob.metadata.compressor() {
                    BlobMetadataCompressor::Lz4Block => compress::Algorithm::Lz4Block,
                    _ => compress::Algorithm::Zstd,
                };
                compress::decompress(stored, &mut raw, algorithm).unwrap();
                raw
            };
            assert_eq!(crc32c::crc32c(&raw), group.uncompressed_crc32());
            assert_eq!(
                blob.metadata.chunk_group_digest(index).unwrap(),
                BlobMetadataChunkGroupDigest::from_chunks([raw.as_slice()])
            );
            let mut block = group.logical_block_offset();
            let mut start = 0;
            for chunk in group.chunk_range() {
                let chunk_len = blob.metadata.chunk_length(chunk).unwrap();
                if block == addr.blkaddr {
                    assert_eq!(chunk_len as usize, len);
                    file.extend_from_slice(&raw[start..start + len]);
                }
                block += u64::from(blocks_of(chunk_len));
                start += chunk_len as usize;
            }
        }
        file
    }

    #[test]
    fn files_read_back_with_every_compressor() {
        let chunk = DEFAULT_CHUNK_SIZE as usize;
        let mut files = vec![
            Vec::new(),
            b"x".to_vec(),
            b"abc".repeat(100_000),
            noise(chunk, 1),
            noise(2 * chunk + 4097, 2),
            vec![0; chunk + 1],
            [vec![0; chunk], noise(10, 3)].concat(),
        ];
        files.extend((0..600).map(|i| noise(1 + i * 37, 100 + i as u64)));
        for algorithm in [
            compress::Algorithm::None,
            compress::Algorithm::Lz4Block,
            compress::Algorithm::Zstd,
        ] {
            let mut w = writer(algorithm);
            let chunks: Vec<_> = files.iter().map(|f| write(&mut w, f)).collect();
            let blob = w.finish().unwrap();
            for (file, chunks) in files.iter().zip(&chunks) {
                assert_eq!(&read(&blob, chunks, file.len()), file);
            }
            assert!(chunks[5].addrs.iter().all(ErofsChunkAddr::is_hole));
            assert!(chunks[6].addrs[0].is_hole());
        }
    }

    #[test]
    fn groups_span_at_least_the_minimum_and_at_most_the_pack_span() {
        let mut w = writer(compress::Algorithm::None);
        for i in 0..400u64 {
            write(&mut w, &noise(1 + (i as usize * 7919) % 200_000, i));
        }
        let blob = w.finish().unwrap();
        let groups: Vec<_> = blob.metadata.chunk_groups().collect();
        assert!(groups.len() > 3);
        let (last, full) = groups.split_last().unwrap();
        for group in full {
            assert!(group.logical_block_count() >= blocks_of(GROUP_MIN_SIZE));
        }
        for group in full.iter().chain([last]) {
            assert!(group.logical_block_count() <= blocks_of(PACK_SPAN));
        }
    }

    #[test]
    fn a_repeated_large_chunk_is_stored_once() {
        let mut w = writer(compress::Algorithm::None);
        let large = noise(DEFAULT_CHUNK_SIZE as usize, 7);
        let first = write(&mut w, &large);
        let second = write(&mut w, &large);
        let blob = w.finish().unwrap();
        assert_eq!(first, second);
        assert_eq!(blob.out.len, large.len() as u64);
    }

    #[test]
    fn a_short_source_is_an_error() {
        let mut w = writer(compress::Algorithm::None);
        assert!(w.write_file(&mut &b"abc"[..], 4).is_err());
    }
}
