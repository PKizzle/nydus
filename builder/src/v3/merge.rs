// Copyright 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

//! Merges the layers of an image into its standalone bootstrap.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use nydus_format::blob::BlobMetadata;
use nydus_format::erofs::{ErofsChunkAddr, ErofsDeviceSlot};

use super::bootstrap::Inodes;
use super::{reader, write_bootstrap};
use crate::{ArtifactStorage, BuildContext, BuildOutput, Tree};

/// Where the chunks of one layer are in the merged image.
struct Placement {
    device_id: u16,
    /// Large chunks a lower blob holds as well, by their block address in this one.
    lower: HashMap<u64, ErofsChunkAddr>,
}

/// Merges the full blobs `sources`, lowest first. Without `digests`, a blob is named by its file
/// name, which has to be the SHA-256 of the blob.
pub fn merge(
    sources: &[PathBuf],
    digests: Option<&[String]>,
    target: ArtifactStorage,
) -> Result<BuildOutput> {
    ensure!(!sources.is_empty(), "no layers to merge");
    ensure!(
        digests.is_none_or(|digests| digests.len() == sources.len()),
        "the number of blob digests differs from the number of layers"
    );
    let ctx = BuildContext::default();
    let mut merged: Option<Tree> = None;
    let mut ids: Vec<[u8; 32]> = Vec::new();
    let mut devices = Vec::new();
    let mut placements = Vec::new();
    let mut large_chunks = HashMap::new();
    for (i, source) in sources.iter().enumerate() {
        let id = blob_id(source, digests.map(|digests| digests[i].as_str()))?;
        let layer = reader::read_layer(source)?;
        let image = reader::parse(
            &layer.bootstrap,
            u16::try_from(i).context("too many layers")?,
        )
        .with_context(|| format!("bootstrap of layer {}", source.display()))?;
        ensure!(
            !image.foreign_markers,
            "layer {} has merge markers this builder does not know, merge it with the tool that \
             built it",
            source.display()
        );
        let blocks = layer.metadata.logical_block_count();
        ensure!(
            image.devices.len() == 1 && image.devices[0].blocks() == blocks,
            "the bootstrap of layer {} does not describe its own data",
            source.display()
        );
        let device = match ids.iter().position(|known| *known == id) {
            Some(known) => known,
            None => {
                ids.push(id);
                devices.push(ErofsDeviceSlot::with_blob_id(blocks, &id)?);
                ids.len() - 1
            }
        };
        let device_id = u16::try_from(device + 1).context("too many data blobs")?;
        placements.push(Placement {
            device_id,
            lower: lower_copies(&layer.metadata, device_id, &mut large_chunks),
        });
        // The lowest layer is applied to an empty root as well: it may hold whiteouts.
        merged
            .get_or_insert_with(|| Tree::new(image.tree.borrow_mut_node().clone()))
            .merge_overaly(&ctx, image.tree)?;
    }

    let mut inodes = Inodes::from_tree(
        &merged.context("no layers to merge")?,
        false,
        &|layer, addr| {
            if addr.is_hole() {
                return Ok(addr);
            }
            let placement = &placements[usize::from(layer)];
            Ok(placement
                .lower
                .get(&addr.blkaddr)
                .copied()
                .unwrap_or(ErofsChunkAddr {
                    device_id: placement.device_id,
                    ..addr
                }))
        },
    )?;
    inodes.set_prefetch_devices(1..=u16::try_from(devices.len())?);
    let bootstrap = inodes.write(devices, true)?;
    Ok(BuildOutput {
        blobs: ids.iter().map(hex::encode).collect(),
        blob_size: None,
        external_blobs: Vec::new(),
        bootstrap_path: Some(write_bootstrap(target, &bootstrap)?),
        external_bootstrap_path: None,
    })
}

/// Finds the large chunks of a blob that a lower one holds as well, so that the image reads one
/// copy, and records the others for the layers above. Only groups of a single chunk qualify,
/// because reading part of a group costs the whole group.
fn lower_copies(
    metadata: &BlobMetadata,
    device_id: u16,
    lowest: &mut HashMap<[u8; 32], ErofsChunkAddr>,
) -> HashMap<u64, ErofsChunkAddr> {
    let mut copies = HashMap::new();
    for (index, group) in metadata.chunk_groups().enumerate() {
        let Some(digest) = metadata.chunk_group_digest(index) else {
            continue;
        };
        if group.chunk_count() != 1 {
            continue;
        }
        let blkaddr = group.logical_block_offset();
        let copy = *lowest
            .entry(digest.get())
            .or_insert(ErofsChunkAddr { blkaddr, device_id });
        if copy.device_id != device_id
            && group.uncompressed_size() >= metadata.bytes_per_chunk_group_index()
        {
            copies.insert(blkaddr, copy);
        }
    }
    copies
}

pub(super) fn parse_blob_id(name: &str) -> Option<[u8; 32]> {
    let id: [u8; 32] = hex::decode(name).ok()?.try_into().ok()?;
    // Names are compared as strings elsewhere, so only one spelling is accepted.
    (hex::encode(id) == name).then_some(id)
}

fn blob_id(source: &Path, digest: Option<&str>) -> Result<[u8; 32]> {
    let name = digest.or_else(|| source.file_name()?.to_str());
    name.and_then(parse_blob_id).with_context(|| {
        format!(
            "layer {} needs its SHA-256 as the file name or in --blob-digests",
            source.display()
        )
    })
}
