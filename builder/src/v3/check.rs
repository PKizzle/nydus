// Copyright 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

//! Verifies v3 images: the metadata, and the data blobs where they are at hand.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::fs::FileExt;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use nydus_format::blob::{
    BlobFooter, BlobMetadata, BlobMetadataChunkGroupDigest, BlobMetadataChunkGroupExtent,
    BlobMetadataCompressor,
};
use nydus_format::erofs::{EROFS_BLOCK_SIZE, ErofsDeviceSlot};
use nydus_utils::compress;
use sha2::{Digest, Sha256};

use super::blob::{HashingWriter, blocks_of};
use super::merge::parse_blob_id;
use super::reader::{self, Image};

/// What [`check`] found.
#[derive(Debug)]
pub struct Report {
    pub inodes: u64,
    pub blobs: Vec<BlobReport>,
}

/// A data blob of a checked image.
#[derive(Debug)]
pub struct BlobReport {
    /// SHA-256 of the blob, or of its data region in the bootstrap inside a full blob.
    pub id: String,
    /// Size of the padded data in blocks.
    pub blocks: u64,
    /// `None` when the blob was not at hand.
    pub verified: Option<VerifiedBlob>,
}

/// Facts about a blob whose data matches its digests.
#[derive(Debug)]
pub struct VerifiedBlob {
    pub compressor: BlobMetadataCompressor,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub chunk_groups: usize,
    pub chunks: usize,
}

/// Length of each chunk of a blob by its block address.
type ChunkMap = HashMap<u64, u32>;

/// Checks the bootstrap or full blob at `path`. With `blob_dir`, the data blobs of a bootstrap
/// are read from the files there named by their SHA-256 and verified as well; a full blob is
/// always verified.
pub fn check(path: &Path, blob_dir: Option<&Path>) -> Result<Report> {
    let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    if reader::is_blob(&file, path)? {
        return check_layer(path);
    }
    let data = reader::read_bootstrap(path)?;
    let image = reader::parse(&data, 0)?;
    check_devices(&image.devices, data.len() as u64)?;

    let mut blobs = Vec::new();
    let mut maps = Vec::new();
    let mut metadatas = Vec::new();
    for device in &image.devices {
        let id = device.blob_id()?;
        let mut report = BlobReport {
            id: hex::encode(id),
            blocks: device.blocks(),
            verified: None,
        };
        maps.push(match blob_dir {
            Some(dir) => {
                let blob = dir.join(&report.id);
                let (verified, metadata) = verify_blob(&blob, Some(id), None)
                    .with_context(|| format!("verify blob {}", blob.display()))?;
                ensure!(
                    metadata.logical_block_count() == device.blocks(),
                    "the device table gives blob {} another size",
                    report.id
                );
                report.verified = Some(verified);
                metadatas.push(metadata);
                metadatas.last().map(chunk_map)
            }
            None => None,
        });
        blobs.push(report);
    }
    check_chunks(&image, &maps)?;
    if blob_dir.is_some() {
        check_redirects(&metadatas)?;
    }
    Ok(Report {
        inodes: image.inodes,
        blobs,
    })
}

fn check_layer(path: &Path) -> Result<Report> {
    let name = path.file_name().and_then(|name| name.to_str());
    if BlobFooter::from_blob_path(path)?.bootstrap_size() == 0 {
        // A prefetch blob: it has no files, only copies of chunk groups.
        let (verified, metadata) = verify_blob(path, name.and_then(parse_blob_id), None)?;
        return Ok(Report {
            inodes: 0,
            blobs: vec![BlobReport {
                id: name.unwrap_or_default().to_string(),
                blocks: metadata.logical_block_count(),
                verified: Some(verified),
            }],
        });
    }
    let layer = reader::read_layer(path)?;
    let image = reader::parse(&layer.bootstrap, 0)?;
    ensure!(
        image.devices.len() == 1,
        "the bootstrap inside a blob names {} blobs",
        image.devices.len()
    );
    let device = &image.devices[0];
    ensure!(
        device.blocks() == layer.metadata.logical_block_count(),
        "the bootstrap and the blob meta give the data different sizes"
    );
    let (verified, metadata) =
        verify_blob(path, name.and_then(parse_blob_id), Some(device.blob_id()?))?;
    check_chunks(&image, &[Some(chunk_map(&metadata))])?;
    Ok(Report {
        inodes: image.inodes,
        blobs: vec![BlobReport {
            id: hex::encode(device.blob_id()?),
            blocks: device.blocks(),
            verified: Some(verified),
        }],
    })
}

/// The devices of a mountable bootstrap must not overlap it or each other.
fn check_devices(devices: &[ErofsDeviceSlot], image_len: u64) -> Result<()> {
    let block = u64::from(EROFS_BLOCK_SIZE);
    let mut end = image_len.div_ceil(block);
    for (i, device) in devices.iter().enumerate() {
        ensure!(
            device.mapped_blkaddr() >= end,
            "device {} overlaps what is mapped before it",
            i + 1
        );
        // Both terms are 32-bit fields.
        end = device.mapped_blkaddr() + device.blocks();
    }
    Ok(())
}

/// A copy in a prefetch blob ends up in the cache of the blob its redirect names, so it must be
/// the group there.
fn check_redirects(blobs: &[BlobMetadata]) -> Result<()> {
    for (device, metadata) in (1..).zip(blobs) {
        for group in metadata.chunk_groups() {
            let Some(redirect) = group.redirect() else {
                continue;
            };
            let source = usize::from(redirect.source_blob_index())
                .checked_sub(1)
                .and_then(|source| blobs.get(source))
                .filter(|source| !source.is_ondemand())
                .and_then(|source| {
                    source.chunk_group_digest(redirect.source_chunk_group_index() as usize)
                });
            ensure!(
                source.is_some() && source == metadata.chunk_group_digest(group.index() as usize),
                "chunk group {} of device {device} is no copy of the one it names",
                group.index()
            );
        }
    }
    Ok(())
}

fn chunk_map(metadata: &BlobMetadata) -> ChunkMap {
    let mut map = HashMap::new();
    for group in metadata.chunk_groups() {
        let mut block = group.logical_block_offset();
        for chunk in group.chunk_range() {
            let len = metadata.chunk_length(chunk).unwrap_or_default();
            map.insert(block, len);
            block += u64::from(blocks_of(len));
        }
    }
    map
}

/// Every chunk of every file must be a stored chunk of the same length, or at least lie inside
/// its device when the blob is not at hand.
fn check_chunks(image: &Image, maps: &[Option<ChunkMap>]) -> Result<()> {
    image.tree.walk_dfs_pre(&mut |entry| {
        let node = entry.borrow_mut_node();
        let size = node.inode.size();
        let chunk_size = 1u64 << node.v3_chunks.bits;
        for (i, addr) in node.v3_chunks.addrs.iter().enumerate() {
            if addr.is_hole() {
                continue;
            }
            // The parser made one address per chunk and checked the device.
            let len = (size - i as u64 * chunk_size).min(chunk_size);
            let device = usize::from(addr.device_id) - 1;
            let found = match &maps[device] {
                Some(map) => map.get(&addr.blkaddr).is_some_and(|&l| u64::from(l) == len),
                None => {
                    addr.blkaddr + len.div_ceil(u64::from(EROFS_BLOCK_SIZE))
                        <= image.devices[device].blocks()
                }
            };
            ensure!(
                found,
                "chunk {i} of {} is not in blob {}",
                node.target().display(),
                hex::encode(image.devices[device].blob_id()?)
            );
        }
        Ok(())
    })
}

/// Opens a blob after checking it against its own SHA-256 and that of its data region. The chunk
/// groups are left to [`verify_group`].
pub(super) fn open_blob(
    path: &Path,
    id: Option<[u8; 32]>,
    data_id: Option<[u8; 32]>,
) -> Result<(File, BlobMetadata)> {
    let footer = BlobFooter::from_blob_path(path)?;
    ensure!(
        !footer.is_raw_device(),
        "blobs with native EROFS data are not supported"
    );
    let metadata = BlobMetadata::from_blob_path(path)?.context("the blob has no blob meta")?;
    ensure!(
        metadata.compressed_size() <= footer.compressed_data_size(),
        "the blob meta describes more data than the blob has"
    );

    let mut file = File::open(path)?;
    let mut out = HashingWriter {
        inner: io::sink(),
        hasher: Sha256::new(),
        len: 0,
    };
    io::copy(
        &mut (&mut file).take(footer.compressed_data_size()),
        &mut out,
    )?;
    let data_digest: [u8; 32] = out.hasher.clone().finalize().into();
    ensure!(
        data_id.is_none_or(|id| id == data_digest),
        "the data has the SHA-256 {}, not the one the bootstrap names",
        hex::encode(data_digest)
    );
    io::copy(&mut file, &mut out)?;
    out.flush()?;
    let digest: [u8; 32] = out.hasher.finalize().into();
    ensure!(
        id.is_none_or(|id| id == digest),
        "the blob has the SHA-256 {}",
        hex::encode(digest)
    );

    ensure!(
        metadata.digester()?.is_some(),
        "the blob has no chunk group digests"
    );
    Ok((file, metadata))
}

/// Checks a blob file against its own SHA-256, that of its data region and those of its groups.
fn verify_blob(
    path: &Path,
    id: Option<[u8; 32]>,
    data_id: Option<[u8; 32]>,
) -> Result<(VerifiedBlob, BlobMetadata)> {
    let (file, metadata) = open_blob(path, id, data_id)?;
    let (mut stored, mut raw) = (Vec::new(), Vec::new());
    for group in metadata.chunk_groups() {
        stored.resize(group.compressed_size() as usize, 0);
        file.read_exact_at(&mut stored, group.compressed_offset())?;
        verify_group(&metadata, &group, &stored, &mut raw)?;
    }
    Ok((
        VerifiedBlob {
            compressor: metadata.compressor(),
            compressed_size: metadata.compressed_size(),
            uncompressed_size: metadata.uncompressed_size(),
            chunk_groups: metadata.chunk_group_count(),
            chunks: metadata.chunk_count(),
        },
        metadata,
    ))
}

/// Checks the stored bytes of a chunk group against its digest. `raw` is a buffer to reuse.
pub(super) fn verify_group(
    metadata: &BlobMetadata,
    group: &BlobMetadataChunkGroupExtent,
    stored: &[u8],
    raw: &mut Vec<u8>,
) -> Result<()> {
    let index = group.index();
    let data = if group.is_uncompressed(metadata) {
        stored
    } else {
        let algorithm = match metadata.compressor() {
            BlobMetadataCompressor::None => compress::Algorithm::None,
            BlobMetadataCompressor::Lz4Block => compress::Algorithm::Lz4Block,
            BlobMetadataCompressor::Zstd => compress::Algorithm::Zstd,
        };
        // The blob meta parser bounds the size of a group.
        raw.resize(group.uncompressed_size() as usize, 0);
        let len = compress::decompress(stored, raw, algorithm)
            .with_context(|| format!("decompress chunk group {index}"))?;
        ensure!(len == raw.len(), "chunk group {index} is {len} bytes long");
        raw
    };
    ensure!(
        crc32c::crc32c(data) == group.uncompressed_crc32()
            && metadata.chunk_group_digest(index as usize)
                == Some(BlobMetadataChunkGroupDigest::from_chunks([data])),
        "chunk group {index} does not match its digest"
    );
    Ok(())
}
