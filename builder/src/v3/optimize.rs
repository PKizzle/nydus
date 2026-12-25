// Copyright 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

//! Prefetch lists for v3 images.
//!
//! The chunk groups a container reads at start are copied, as they are stored, into a blob of
//! their own in the order they are needed. A redirect table in it names the group each copy came
//! from, and the bootstrap lists the blob as the first one to prefetch: one sequential read then
//! fills the caches of all layers. Files keep referring to the original groups.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, ensure};
use nydus_format::blob::{
    BlobFooter, BlobMetadata, BlobMetadataChunkGroup, BlobMetadataChunkGroupRedirect,
    BlobMetadataChunkLength, BlobMetadataCompressor, BlobMetadataDigester, finish_full_blob,
};
use nydus_format::erofs::{EROFS_BLOCK_SIZE, ErofsChunkAddr, ErofsDeviceSlot};
use nydus_storage::backend::{BlobBackend, BlobReader};
use sha2::{Digest, Sha256};

use super::blob::HashingWriter;
use super::bootstrap::Inodes;
use super::check::verify_group;
use super::reader::{self, Image};
use super::write_bootstrap;
use crate::core::context::Artifact;
use crate::optimize_prefetch::PrefetchFileInfo;
use crate::{ArtifactStorage, ArtifactWriter, BuildOutput};

struct Source {
    reader: Arc<dyn BlobReader>,
    metadata: BlobMetadata,
}

/// A chunk group by the index of its device and its own index.
type GroupRef = (u16, usize);

/// Writes the blob holding the data of `files` to `blob_storage` and the bootstrap that
/// prefetches it to `target`. The data blobs of the image are read through `backend`.
pub fn optimize(
    bootstrap: &Path,
    files: &[PrefetchFileInfo],
    backend: &dyn BlobBackend,
    blob_storage: ArtifactStorage,
    target: ArtifactStorage,
) -> Result<BuildOutput> {
    let data = std::fs::read(bootstrap).with_context(|| format!("read {}", bootstrap.display()))?;
    let image = reader::parse(&data, 0)?;
    drop(data);
    let mut sources = HashMap::new();
    let groups = accessed_groups(&image, files, backend, &mut sources)?;
    ensure!(
        !groups.is_empty(),
        "the prefetch list names no data of the image"
    );

    let mut out = HashingWriter {
        inner: ArtifactWriter::new(blob_storage)?,
        hasher: Sha256::new(),
        len: 0,
    };
    let metadata = copy_groups(&groups, &sources, &mut out)?;
    let data_size = out.len;
    finish_full_blob(&mut out, data_size, None, Some(&metadata))?;
    let HashingWriter {
        inner: mut blob,
        hasher,
        len,
    } = out;
    let id: [u8; 32] = hasher.finalize().into();
    blob.finalize(Some(hex::encode(id)))?;

    let mut devices = image.devices;
    ensure!(
        devices
            .iter()
            .all(|device| device.blob_id().ok() != Some(id)),
        "the image is optimized with this prefetch list already"
    );
    devices.push(ErofsDeviceSlot::with_blob_id(
        metadata.logical_block_count(),
        &id,
    )?);
    let last = u16::try_from(devices.len()).context("too many data blobs")?;
    let mut prefetch = vec![last];
    if image.prefetch.is_empty() {
        prefetch.extend(1..last);
    } else {
        prefetch.extend(&image.prefetch);
    }
    let blobs = devices
        .iter()
        .map(|device| Ok(hex::encode(device.blob_id()?)))
        .collect::<Result<_>>()?;
    let mut inodes = Inodes::from_tree(&image.tree, false, &|_, addr| Ok(addr))?;
    inodes.set_prefetch_devices(prefetch);
    let bootstrap = inodes.write(devices, true)?;
    Ok(BuildOutput {
        blobs,
        blob_size: Some(len),
        external_blobs: Vec::new(),
        bootstrap_path: Some(write_bootstrap(target, &bootstrap)?),
        external_bootstrap_path: None,
    })
}

/// A file with the byte ranges of it that are prefetched, as `[offset, length]`.
pub type PrefetchedFile = (PathBuf, Vec<[u64; 2]>);

/// The files whose data the prefetch blobs of the image hold, in the order of the first copy.
/// `blob_dir` has the data blobs, named by their SHA-256. A chunk group mostly holds data of
/// several files, all of which are listed.
pub fn prefetch_list(bootstrap: &Path, blob_dir: &Path) -> Result<Vec<PrefetchedFile>> {
    let image = reader::parse(&reader::read_bootstrap(bootstrap)?, 0)?;
    let open = |device: u16| -> Result<BlobMetadata> {
        // The parser checked the device IDs.
        let id = image.devices[usize::from(device) - 1].blob_id()?;
        let path = blob_dir.join(hex::encode(id));
        BlobMetadata::from_blob_path(&path)?
            .with_context(|| format!("{} has no blob meta", path.display()))
    };
    let mut order: HashMap<GroupRef, usize> = HashMap::new();
    for &device in &image.prefetch {
        for redirect in open(device)?.chunk_groups().filter_map(|g| g.redirect()) {
            let group = redirect.source_chunk_group_index() as usize;
            let next = order.len();
            order
                .entry((redirect.source_blob_index(), group))
                .or_insert(next);
        }
    }

    let mut sources = HashMap::new();
    let mut files = Vec::new();
    image.tree.walk_dfs_pre(&mut |entry| {
        let node = entry.borrow_mut_node();
        let size = node.inode.size();
        let mut first = None;
        let mut ranges: Vec<[u64; 2]> = Vec::new();
        for (index, addr) in node.v3_chunks.addrs.iter().enumerate() {
            if order.is_empty() || addr.is_hole() {
                continue;
            }
            let source = match sources.entry(addr.device_id) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => entry.insert(open(addr.device_id)?),
            };
            let position = addr
                .blkaddr
                .checked_mul(EROFS_BLOCK_SIZE.into())
                .and_then(|offset| source.chunk_group_index(offset))
                .and_then(|group| order.get(&(addr.device_id, group)));
            let Some(&position) = position else {
                continue;
            };
            first = Some(first.unwrap_or(position).min(position));
            let start = (index as u64) << node.v3_chunks.bits;
            let len = size.saturating_sub(start).min(1 << node.v3_chunks.bits);
            match ranges.last_mut() {
                Some([offset, length]) if *offset + *length == start => *length += len,
                _ => ranges.push([start, len]),
            }
        }
        if let Some(first) = first {
            files.push((first, (node.target().clone(), ranges)));
        }
        Ok(())
    })?;
    files.sort_by_key(|(first, _)| *first);
    Ok(files.into_iter().map(|(_, file)| file).collect())
}

/// The groups holding the listed files, each once, in the order of the list. Opens the blobs
/// they are in.
fn accessed_groups(
    image: &Image,
    files: &[PrefetchFileInfo],
    backend: &dyn BlobBackend,
    sources: &mut HashMap<u16, Source>,
) -> Result<Vec<GroupRef>> {
    let mut groups = Vec::new();
    let mut seen = HashSet::new();
    for file in files {
        let Some(entry) = image.tree.get_node(&file.path) else {
            warn!("prefetch file {} is not in the image", file.path.display());
            continue;
        };
        let node = entry.borrow_mut_node();
        for addr in chunks_in(file, node.v3_chunks.bits, &node.v3_chunks.addrs) {
            if addr.is_hole() {
                continue;
            }
            let source = match sources.entry(addr.device_id) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => {
                    let id = image.devices[usize::from(addr.device_id) - 1].blob_id()?;
                    entry.insert(open_blob(backend, &hex::encode(id))?)
                }
            };
            let group = source
                .metadata
                .chunk_group_index(addr.blkaddr * u64::from(EROFS_BLOCK_SIZE))
                .with_context(|| format!("{} refers to data no blob has", file.path.display()))?;
            if seen.insert((addr.device_id, group)) {
                groups.push((addr.device_id, group));
            }
        }
    }
    Ok(groups)
}

/// The chunks of a file its listed ranges touch, or all of them.
fn chunks_in<'a>(
    file: &'a PrefetchFileInfo,
    bits: u32,
    addrs: &'a [ErofsChunkAddr],
) -> Box<dyn Iterator<Item = ErofsChunkAddr> + 'a> {
    let Some(ranges) = &file.ranges else {
        return Box::new(addrs.iter().copied());
    };
    Box::new(ranges.iter().flat_map(move |range| {
        let end = range.offset.saturating_add(range.size as u64);
        let first = usize::try_from(range.offset >> bits).unwrap_or(usize::MAX);
        let last = usize::try_from(end.div_ceil(1 << bits)).unwrap_or(usize::MAX);
        let last = last.min(addrs.len());
        let first = if range.size == 0 {
            last
        } else {
            first.min(last)
        };
        addrs[first..last].iter().copied()
    }))
}

fn open_blob(backend: &dyn BlobBackend, id: &str) -> Result<Source> {
    let reader = backend
        .get_reader(id)
        .map_err(|e| anyhow!("open blob {id}: {e}"))?;
    let size = reader
        .blob_size()
        .map_err(|e| anyhow!("size of blob {id}: {e}"))?;
    let offset = BlobFooter::calculate_offset_by_blob_size(size)?;
    let mut footer = [0; BlobFooter::SIZE];
    read_exact(reader.as_ref(), &mut footer, offset)?;
    let footer = BlobFooter::from_bytes(&footer)?;
    footer.validate_layout(offset)?;
    ensure!(
        !footer.is_raw_device(),
        "blob {id} has native EROFS data, which is not supported"
    );
    // The footer keeps the region inside the blob.
    let mut metadata = vec![0; usize::try_from(footer.blob_metadata_size())?];
    read_exact(
        reader.as_ref(),
        &mut metadata,
        footer.blob_metadata_offset(),
    )?;
    let metadata = BlobMetadata::from_bytes(metadata)?;
    ensure!(
        metadata.compressed_size() <= footer.compressed_data_size(),
        "blob {id} has less data than its blob meta describes"
    );
    Ok(Source { reader, metadata })
}

fn read_exact(reader: &dyn BlobReader, buf: &mut [u8], offset: u64) -> Result<()> {
    let mut done = 0;
    while done < buf.len() {
        let n = reader
            .read(&mut buf[done..], offset + done as u64)
            .map_err(|e| anyhow!("read blob at {offset}: {e}"))?;
        ensure!(n > 0, "the blob ends early");
        done += n;
    }
    Ok(())
}

/// Copies the groups to `out`, checking the data of each, and returns the tables for the copies.
fn copy_groups<W: Write>(
    groups: &[GroupRef],
    sources: &HashMap<u16, Source>,
    out: &mut HashingWriter<W>,
) -> Result<BlobMetadata> {
    let mut entries = Vec::with_capacity(groups.len() + 1);
    let mut redirects = Vec::with_capacity(groups.len());
    let mut digests = Vec::with_capacity(groups.len());
    let mut lengths = Vec::new();
    let mut next_block = 0u32;
    let mut compressor = BlobMetadataCompressor::None;
    let mut max_blocks = 0;
    // Least span of any group but the last, which the index over the groups relies on.
    let mut min_blocks = u32::MAX;
    let (mut stored, mut raw) = (Vec::new(), Vec::new());
    for (position, &(device, index)) in groups.iter().enumerate() {
        let source = &sources[&device];
        let metadata = &source.metadata;
        // Groups stored as they are fit any compressor.
        if metadata.compressor() != BlobMetadataCompressor::None {
            ensure!(
                compressor == BlobMetadataCompressor::None || compressor == metadata.compressor(),
                "the layers of the image use different compressors, which one prefetch blob \
                 cannot hold"
            );
            compressor = metadata.compressor();
        }
        let group = metadata
            .chunk_group(index)
            .context("chunk group out of range")?;
        // shortcut: one read per group, join neighbours if remote images make this slow.
        stored.resize(group.compressed_size() as usize, 0);
        read_exact(
            source.reader.as_ref(),
            &mut stored,
            group.compressed_offset(),
        )?;
        verify_group(metadata, &group, &stored, &mut raw)?;

        entries.push(BlobMetadataChunkGroup::new(
            out.len,
            next_block,
            u32::try_from(lengths.len())?,
            group.uncompressed_size(),
            group.uncompressed_crc32(),
        ));
        redirects.push(BlobMetadataChunkGroupRedirect::new(
            device,
            u32::try_from(index)?,
        )?);
        digests.extend(metadata.chunk_group_digest(index));
        for chunk in group.chunk_range() {
            let len = metadata.chunk_length(chunk).context("chunk out of range")?;
            lengths.push(BlobMetadataChunkLength::new(len));
        }
        next_block = next_block
            .checked_add(group.logical_block_count())
            .context("the prefetch blob exceeds the 32-bit block address space")?;
        max_blocks = max_blocks.max(metadata.max_blocks_per_chunk_group());
        if position + 1 < groups.len() {
            min_blocks = min_blocks.min(group.logical_block_count());
        }
        out.write_all(&stored).context("write chunk group")?;
    }
    entries.push(BlobMetadataChunkGroup::new(
        out.len,
        next_block,
        u32::try_from(lengths.len())?,
        0,
        0,
    ));
    let min_blocks = min_blocks.min(max_blocks);
    BlobMetadata::new(
        max_blocks,
        1 << min_blocks.checked_ilog2().context("empty chunk group")?,
        compressor,
        // `verify_group` accepts only groups with a digest.
        Some(BlobMetadataDigester::Blake3),
        entries,
        lengths,
        digests,
        redirects,
    )
    .context("build blob meta")
}
