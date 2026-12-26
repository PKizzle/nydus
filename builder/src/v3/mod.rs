// Copyright 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

//! Images in the v3 format: an EROFS bootstrap over data blobs made of chunk groups.
//!
//! A layer is one *full blob*, named by the SHA-256 of the whole file:
//!
//! ```text
//! chunk groups | bootstrap of the layer, one zstd frame | blob meta | footer
//! ```
//!
//! An image is the full blobs of its layers and one *standalone bootstrap* over all of them,
//! written by [`merge`]. The on-disk types come from the `nydus-format` crate; reading sources,
//! packing chunks, placing inodes and applying layers are done here and in the tree code shared
//! with RAFS v6. Constants and placement rules follow the reference implementation
//! (dragonflyoss/nydus v3.0.1, Apache-2.0) and are cited where they are defined.

mod blob;
mod bootstrap;
mod check;
mod merge;
mod optimize;
mod reader;
#[cfg(test)]
mod tests;
mod unpack;

use std::io::Write;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use nydus_format::blob::BootstrapWriter;
use nydus_format::erofs::ErofsDeviceSlot;
use sha2::Digest;

pub use self::blob::{DEFAULT_CHUNK_SIZE, FileChunks};
pub use self::check::{BlobReport, Report, VerifiedBlob, check};
pub use self::merge::merge;
pub use self::optimize::{PrefetchedFile, optimize, prefetch_list};
pub use self::reader::is_v3;
pub use self::unpack::unpack;

pub(crate) use self::blob::BlobWriter;
use self::blob::HashingWriter;
use self::bootstrap::{Inodes, make_standalone};
use crate::core::context::Artifact;
use crate::{
    ArtifactStorage, ArtifactWriter, BuildContext, BuildOutput, ConversionType, DirectoryBuilder,
    Tree,
};

/// Version of the filesystem format as image annotations and tool output name it.
pub const FS_VERSION: &str = "7";

/// The writer of a layer's data region as the tree builders see it.
pub(crate) type LayerData = BlobWriter<Box<dyn Artifact>>;

/// Builds one layer from the directory or tar `ctx` names and writes its full blob to
/// `ctx.blob_storage`. `standalone` also gets a bootstrap that mounts with this blob alone.
pub fn build_layer(
    ctx: &mut BuildContext,
    standalone: Option<ArtifactStorage>,
) -> Result<BuildOutput> {
    let storage = ctx.blob_storage.clone().context("no place for the blob")?;
    let out: Box<dyn Artifact> = Box::new(ArtifactWriter::new(storage)?);
    let mut data = BlobWriter::new(out, ctx.compressor, ctx.chunk_size)?;
    let tree = match ctx.conversion_type {
        ConversionType::DirectoryToRafs => DirectoryBuilder::new().build_v3_tree(ctx, &mut data)?,
        ConversionType::TarToRafs | ConversionType::TargzToRafs => {
            crate::tarball::build_v3_tree(ctx, &mut data)?
        }
        other => bail!("the v3 format has no conversion type `{other}`"),
    };
    let (mut out, digest, bootstrap) = write_layer(&tree, data, standalone.is_some())?;
    let id = hex::encode(digest);
    let size = out.pos()?;
    out.finalize(Some(id.clone()))?;

    let bootstrap_path = match (standalone, bootstrap) {
        (Some(storage), Some(bootstrap)) => Some(write_bootstrap(storage, &bootstrap)?),
        _ => None,
    };
    Ok(BuildOutput {
        blobs: vec![id],
        blob_size: Some(size),
        external_blobs: Vec::new(),
        bootstrap_path,
        external_bootstrap_path: None,
    })
}

/// Finishes a full blob whose files are in `data`. Returns the output, its SHA-256 and, if
/// asked for, the standalone bootstrap.
fn write_layer<W: Write>(
    tree: &Tree,
    data: BlobWriter<W>,
    standalone: bool,
) -> Result<(W, [u8; 32], Option<Vec<u8>>)> {
    let blob = data.finish()?;
    let blocks = blob.metadata.logical_block_count();
    let mut inodes = Inodes::from_tree(tree, true, &|_, addr| blob.resolve(addr))?;
    inodes.set_prefetch_devices([1]);

    // A blob cannot hold its own digest, so the bootstrap inside names the data region.
    let data_digest: [u8; 32] = blob.out.hasher.clone().finalize().into();
    let mut bootstrap = inodes.write(
        vec![ErofsDeviceSlot::with_blob_id(blocks, &data_digest)?],
        false,
    )?;
    let data_size = blob.out.len;
    let mut out = blob.out;
    let mut region = BootstrapWriter::new(&mut out, data_size)?;
    let mut encoder = zstd::Encoder::new(&mut region, zstd::DEFAULT_COMPRESSION_LEVEL)
        .context("create bootstrap encoder")?;
    encoder.write_all(&bootstrap).context("write bootstrap")?;
    encoder.finish().context("write bootstrap")?;
    region.finish(Some(&blob.metadata))?;

    let HashingWriter { inner, hasher, .. } = out;
    let digest: [u8; 32] = hasher.finalize().into();
    if !standalone {
        return Ok((inner, digest, None));
    }
    let device = ErofsDeviceSlot::with_blob_id(blocks, &digest)?;
    make_standalone(&mut bootstrap, device)?;
    Ok((inner, digest, Some(bootstrap)))
}

/// Writes a bootstrap to `storage` and returns its path. In a directory it is named by its
/// SHA-256.
fn write_bootstrap(storage: ArtifactStorage, bootstrap: &[u8]) -> Result<String> {
    let digest = hex::encode(sha2::Sha256::digest(bootstrap));
    let path = match &storage {
        ArtifactStorage::SingleFile(path) => path.display().to_string(),
        ArtifactStorage::FileDir((dir, _)) => dir.join(&digest).display().to_string(),
    };
    let mut out = ArtifactWriter::new(storage)?;
    out.write_all(bootstrap)
        .with_context(|| format!("write bootstrap {path}"))?;
    out.finalize(Some(digest))?;
    Ok(path)
}

/// Stores the files of a directory tree, depth first. The names of one inode share its chunks.
pub(crate) fn write_directory_files(tree: &Tree, data: &mut LayerData) -> Result<()> {
    let mut inodes = std::collections::HashMap::new();
    tree.walk_dfs_pre(&mut |entry| {
        let mut node = entry.borrow_mut_node();
        if !node.is_reg() {
            return Ok(());
        }
        let key = (node.info.src_dev, node.info.src_ino);
        if let Some(chunks) = inodes.get(&key) {
            node.v3_chunks = Arc::clone(chunks);
            return Ok(());
        }
        let path = node.path().clone();
        let mut file =
            std::fs::File::open(&path).with_context(|| format!("open {}", path.display()))?;
        let chunks = data
            .write_file(&mut file, node.inode.size())
            .with_context(|| format!("store {}", path.display()))?;
        node.v3_chunks = Arc::new(chunks);
        inodes.insert(key, Arc::clone(&node.v3_chunks));
        Ok(())
    })
}
