// Copyright 2020 Ant Group. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

//! Validator for RAFS format

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use nydus_api::ConfigV2;
use nydus_builder::Tree;
use nydus_rafs::metadata::chunk::ChunkWrapper;
use nydus_rafs::metadata::kernel_layout::{LayoutViolation, check_kernel_layout};
use nydus_rafs::metadata::{RafsSuper, RafsVersion};
use nydus_storage::device::{BlobFeatures, BlobInfo};
use nydus_utils::compress;

pub struct Validator {
    sb: RafsSuper,
    path: PathBuf,
}

impl Validator {
    pub fn new(bootstrap_path: &Path, config: Arc<ConfigV2>) -> Result<Self> {
        let (sb, _) = RafsSuper::load_from_file(bootstrap_path, config, false)?;

        Ok(Self {
            sb,
            path: bootstrap_path.to_path_buf(),
        })
    }

    pub fn check(
        &mut self,
        verbosity: bool,
    ) -> Result<(Vec<Arc<BlobInfo>>, compress::Algorithm, RafsVersion)> {
        let err = "failed to load bootstrap for validator";
        let tree = Tree::from_bootstrap(&self.sb, &mut ()).context(err)?;

        let blobs = self.sb.superblock.get_blob_infos();
        let pre = &mut |t: &Tree| -> Result<()> {
            let node = t.borrow_mut_node();
            for chunk in &node.chunks {
                check_chunk_before_meta(&blobs, &chunk.inner)
                    .with_context(|| format!("{}", node.target().display()))?;
            }
            if verbosity {
                outln!("inode: {}", node);
                for chunk in &node.chunks {
                    outln!("\t chunk: {}", chunk);
                }
            }
            Ok(())
        };
        tree.walk_dfs_pre(pre)?;
        let compressor = self.sb.meta.get_compressor();
        let rafs_version: RafsVersion = self.sb.meta.version.try_into().unwrap();
        if rafs_version == RafsVersion::V6 {
            self.check_v6_block_addrs()?;
        }

        Ok((blobs, compressor, rafs_version))
    }

    /// The kernel reads a chunk at `block_addr * block_size` of the device its chunk address
    /// names, while FUSE and the fill path read it at the chunk table's uncompressed offset.
    /// Both must agree for every byte of every file, or only a kernel mount reads the wrong
    /// bytes. External blobs are not EROFS devices, so their chunks are left out.
    fn check_v6_block_addrs(&self) -> Result<()> {
        let report = check_kernel_layout(&self.sb, &self.path)?;
        let mut errors = report.image_errors.clone();
        for file in &report.files {
            for v in &file.violations {
                if !matches!(v, LayoutViolation::ExternalBlob { .. }) {
                    errors.push(format!("{}: {v}", file.path.display()));
                }
            }
        }
        ensure!(
            errors.is_empty(),
            "the kernel would not read what the chunk table describes:\n{}",
            errors.join("\n")
        );
        Ok(())
    }
}

/// A blob holds its chunk data first and its chunk info table behind it, so a table the bootstrap
/// places in front of a chunk's end cannot be loaded, and no chunk of that blob can be read.
/// `SEPARATE` blobs keep the table in another blob.
fn check_chunk_before_meta(blobs: &[Arc<BlobInfo>], chunk: &ChunkWrapper) -> Result<()> {
    let blob = blobs
        .get(chunk.blob_index() as usize)
        .with_context(|| format!("chunk {} names no blob", chunk.id()))?;
    ensure!(
        !blob.meta_ci_is_valid()
            || blob.has_feature(BlobFeatures::SEPARATE)
            || chunk
                .compressed_offset()
                .saturating_add(chunk.compressed_size() as u64)
                <= blob.meta_ci_offset(),
        "chunk {} at 0x{:x} of blob {} overlaps the blob's chunk info table at 0x{:x}",
        chunk.id(),
        chunk.compressed_offset(),
        blob.blob_id(),
        blob.meta_ci_offset()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::fs;
    use std::path::PathBuf;

    fn create_test_config(blob_dir: &str) -> Arc<ConfigV2> {
        let content = format!(
            r#"{{
                "version": 2,
                "id": "validator-test",
                "backend": {{
                    "type": "localfs",
                    "localfs": {{
                        "dir": "{}"
                    }}
                }},
                "cache": {{
                    "type": "filecache",
                    "filecache": {{
                        "work_dir": "{}"
                    }}
                }}
            }}"#,
            blob_dir, blob_dir
        );
        Arc::new(serde_json::from_str(&content).unwrap())
    }

    fn prepare_fixture_root() -> (tempfile::TempDir, PathBuf) {
        let tmp_dir = tempfile::TempDir::new().unwrap();
        let root_dir = std::env::var("CARGO_MANIFEST_DIR").expect("$CARGO_MANIFEST_DIR");
        let fixture_blob = PathBuf::from(&root_dir).join(
            "tests/texture/blobs/be7d77eeb719f70884758d1aa800ed0fb09d701aaec469964e9d54325f0d5fef",
        );
        let target_blob = tmp_dir
            .path()
            .join("be7d77eeb719f70884758d1aa800ed0fb09d701aaec469964e9d54325f0d5fef");
        fs::copy(fixture_blob, target_blob).unwrap();

        let bootstrap = PathBuf::from(root_dir).join("tests/texture/bootstrap/rafs-v6-2.2.boot");
        (tmp_dir, bootstrap)
    }

    #[test]
    fn test_validator_new_rejects_invalid_bootstrap() {
        let config = create_test_config("/tmp");
        assert!(Validator::new(Path::new("/does/not/exist"), config).is_err());
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support copy_file_range")]
    fn test_validator_check_returns_blob_metadata() {
        let (tmp_dir, bootstrap) = prepare_fixture_root();
        let config = create_test_config(tmp_dir.path().to_str().unwrap());

        let mut validator = Validator::new(&bootstrap, config).unwrap();
        let (blobs, compressor, rafs_version) = validator.check(false).unwrap();

        assert_eq!(blobs.len(), 1);
        assert_eq!(
            blobs[0].raw_blob_id(),
            "be7d77eeb719f70884758d1aa800ed0fb09d701aaec469964e9d54325f0d5fef"
        );
        assert!(!blobs[0].blob_id().is_empty());
        assert_eq!(compressor, compress::Algorithm::Zstd);
        assert_eq!(rafs_version, RafsVersion::V6);
    }

    // Builds a RAFS v6 image of two files and a symlink at `block_size`; returns (blob dir,
    // bootstrap path).
    fn build_image(
        block_size: u64,
        compressor: compress::Algorithm,
    ) -> (tempfile::TempDir, PathBuf) {
        use nydus_builder::{
            ArtifactStorage, BlobManager, BootstrapManager, BuildContext, Builder, ConversionType,
            DirectoryBuilder,
        };

        let dir = tempfile::TempDir::new().unwrap();
        let source = dir.path().join("src");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("a"), vec![1u8; 5000]).unwrap();
        fs::write(source.join("b"), vec![2u8; 20000]).unwrap();
        std::os::unix::fs::symlink("a", source.join("link")).unwrap();
        let bootstrap = dir.path().join("bootstrap");
        let mut ctx = BuildContext {
            fs_version: RafsVersion::V6,
            conversion_type: ConversionType::DirectoryToRafs,
            source_path: source,
            aligned_chunk: true,
            compressor,
            blob_storage: Some(ArtifactStorage::FileDir((
                dir.path().to_path_buf(),
                String::new(),
            ))),
            ..Default::default()
        };
        ctx.set_blob_block_size(block_size);
        let mut bootstrap_mgr =
            BootstrapManager::new(Some(ArtifactStorage::SingleFile(bootstrap.clone())), None);
        let mut blob_mgr = BlobManager::new(ctx.digester, false);
        DirectoryBuilder::new()
            .build(&mut ctx, &mut bootstrap_mgr, &mut blob_mgr)
            .unwrap();
        (dir, bootstrap)
    }

    fn check_image(dir: &tempfile::TempDir, bootstrap: &Path) -> Result<()> {
        let config = create_test_config(dir.path().to_str().unwrap());
        Validator::new(bootstrap, config)?.check(false).map(|_| ())
    }

    // Moves the chunk table's uncompressed offset of the 20000-byte "b" by 512 bytes, leaving
    // the chunk address the kernel follows unchanged. The loader matches chunk addresses by
    // `offset / block_size`, so it still finds the chunk. In a `RafsV5ChunkInfo` the
    // uncompressed offset sits 12 bytes after the uncompressed size.
    fn shift_chunk_offset(path: &Path, offset: u64) {
        let mut data = fs::read(path).unwrap();
        let hits: Vec<usize> = (0..data.len().saturating_sub(20))
            .filter(|&i| {
                data[i..i + 4] == 20000u32.to_le_bytes()
                    && data[i + 12..i + 20] == offset.to_le_bytes()
            })
            .collect();
        assert_eq!(hits.len(), 1, "chunk info of b must occur exactly once");
        data[hits[0] + 12..hits[0] + 20].copy_from_slice(&(offset + 512).to_le_bytes());
        fs::write(path, data).unwrap();
    }

    // The layout `nydusify convert` produces by default: compressed chunks and a symlink.
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support xattrs")]
    fn test_validator_accepts_compressed_image() {
        for block_size in [4096u64, 16384] {
            let (dir, bootstrap) = build_image(block_size, compress::Algorithm::Zstd);
            check_image(&dir, &bootstrap).unwrap();
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support xattrs")]
    fn test_validator_checks_v6_block_addresses() {
        for block_size in [4096u64, 16384] {
            let (dir, bootstrap) = build_image(block_size, compress::Algorithm::None);
            check_image(&dir, &bootstrap).unwrap();

            // "b" follows the 5000-byte "a", padded to a block. The kernel still reads it at
            // its block address, FUSE now 512 bytes further.
            shift_chunk_offset(&bootstrap, 5000u64.next_multiple_of(block_size));
            let err = check_image(&dir, &bootstrap).unwrap_err();
            assert!(
                format!("{err:#}").contains("the chunk starts at 0x"),
                "{err:#}"
            );

            // A device slot too short for the chunks it holds.
            let (dir, bootstrap) = build_image(block_size, compress::Algorithm::None);
            let (sb, _) = RafsSuper::load_from_file(
                &bootstrap,
                create_test_config(dir.path().to_str().unwrap()),
                false,
            )
            .unwrap();
            let blocks_off = sb.meta.blob_device_table_offset as usize + 64;
            let mut data = fs::read(&bootstrap).unwrap();
            data[blocks_off..blocks_off + 4].copy_from_slice(&1u32.to_le_bytes());
            fs::write(&bootstrap, data).unwrap();
            let err = check_image(&dir, &bootstrap).unwrap_err();
            assert!(format!("{err:#}").contains("past the 1 blocks"), "{err:#}");
        }
    }

    // Optimizes the image of `build_image` for `patterns`; returns the new bootstrap's path.
    fn optimize_image(
        dir: &tempfile::TempDir,
        bootstrap: &Path,
        patterns: &[&str],
    ) -> Result<PathBuf> {
        use nydus_builder::{
            ArtifactStorage, BootstrapManager, BuildContext, OptimizePrefetch,
            generate_prefetch_file_info, update_ctx_from_bootstrap,
        };
        use nydus_rafs::metadata::layout::{RafsBlobTable, v6::RafsV6BlobTable};
        use nydus_storage::factory::BlobFactory;

        let config = create_test_config(dir.path().to_str().unwrap());
        let backend = BlobFactory::new_backend(config.backend.as_ref().unwrap(), "test")?;
        let mut ctx = BuildContext {
            blob_inline_meta: true,
            ..Default::default()
        };
        let sb = update_ctx_from_bootstrap(&mut ctx, config, bootstrap)?;
        let mut tree = Tree::from_bootstrap(&sb, &mut ())?;
        let list = dir.path().join("prefetch.json");
        let files: Vec<_> = patterns
            .iter()
            .map(|p| serde_json::json!({"path": p}))
            .collect();
        fs::write(
            &list,
            serde_json::json!({"version": "v1", "files": files}).to_string(),
        )?;
        let optimized = dir.path().join("optimized");
        let storage = ArtifactStorage::SingleFile(optimized.clone());
        OptimizePrefetch::generate_prefetch(
            &mut tree,
            &mut ctx,
            &mut BootstrapManager::new(Some(storage), None),
            &mut RafsBlobTable::V6(RafsV6BlobTable {
                entries: sb.superblock.get_blob_infos(),
            }),
            dir.path().to_path_buf(),
            generate_prefetch_file_info(&list)?,
            backend,
        )?;
        Ok(optimized)
    }

    // Reads every file of `bootstrap` through the blob cache, as nydusd does, and compares it with
    // the source of `build_image`. Returns the number of files with data in the last blob.
    fn read_back(dir: &tempfile::TempDir, bootstrap: &Path) -> usize {
        use fuse_backend_rs::file_buf::FileVolatileSlice;
        use nydus_storage::{device::BlobDevice, factory::BLOB_FACTORY};

        let cache = tempfile::TempDir::new().unwrap();
        let mut config = (*create_test_config(dir.path().to_str().unwrap())).clone();
        let file_cache = config.cache.as_mut().unwrap().file_cache.as_mut().unwrap();
        file_cache.work_dir = cache.path().to_str().unwrap().to_string();
        let config = Arc::new(config);
        let (sb, _) = RafsSuper::load_from_file(bootstrap, config.clone(), false).unwrap();
        let blobs = sb.superblock.get_blob_infos();
        let device = BlobDevice::new(&config, &blobs, "").unwrap();
        let mut in_last_blob = 0;
        Tree::from_bootstrap(&sb, &mut ())
            .unwrap()
            .walk_dfs_pre(&mut |t| {
                let node = t.borrow_mut_node();
                if !node.is_reg() || node.inode.size() == 0 {
                    return Ok(());
                }
                let inode = sb.get_inode(node.inode.ino(), false).unwrap();
                let mut data = vec![0u8; inode.size() as usize];
                let mut read = 0;
                let ios = inode.alloc_bio_vecs(&device, 0, data.len(), true).unwrap();
                for mut io in ios {
                    let index = io.blob_index() as usize;
                    in_last_blob += (index == blobs.len() - 1) as usize;
                    let blob = BLOB_FACTORY
                        .new_blob_cache(&config, &blobs[index], "")
                        .unwrap();
                    let left = &mut data[read..];
                    // SAFETY: the slice covers `left`, which outlives the read.
                    let buf =
                        unsafe { FileVolatileSlice::from_raw_ptr(left.as_mut_ptr(), left.len()) };
                    read += blob.read(&mut io, &[buf]).unwrap();
                }
                let source = dir
                    .path()
                    .join("src")
                    .join(node.target().strip_prefix("/")?);
                assert!(data == fs::read(source)?, "{}", node.target().display());
                Ok(())
            })
            .unwrap();
        in_last_blob
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support xattrs")]
    fn test_optimized_image_reads_back() {
        for compressor in [compress::Algorithm::Zstd, compress::Algorithm::None] {
            // A directory covers the files below it, and naming a file again changes nothing.
            for (patterns, moved) in [(&["/a", "/b"][..], 2), (&["/b"], 1), (&["/", "/a"], 2)] {
                let (dir, bootstrap) = build_image(4096, compressor);
                let optimized = optimize_image(&dir, &bootstrap, patterns).unwrap();
                check_image(&dir, &optimized).unwrap();
                assert_eq!(read_back(&dir, &optimized), moved, "{patterns:?}");
            }
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support xattrs")]
    fn test_optimize_refuses_an_empty_prefetch_blob() {
        let (dir, bootstrap) = build_image(4096, compress::Algorithm::Zstd);
        for patterns in [&["/missing"][..], &["/link"], &[]] {
            let err = optimize_image(&dir, &bootstrap, patterns).unwrap_err();
            assert!(err.to_string().contains("no file with data"), "{err:#}");
        }
    }

    // The offset of the chunk info table comes only from the bootstrap; a wrong one makes every
    // chunk of the blob unreadable.
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support xattrs")]
    fn test_validator_checks_chunk_info_table_offset() {
        let (dir, bootstrap) = build_image(4096, compress::Algorithm::Zstd);
        let config = create_test_config(dir.path().to_str().unwrap());
        let (sb, _) = RafsSuper::load_from_file(&bootstrap, config, false).unwrap();
        let offset = sb.superblock.get_blob_infos()[0].meta_ci_offset();
        let mut data = fs::read(&bootstrap).unwrap();
        let table = sb.meta.blob_table_offset as usize;
        let field = (table..data.len() - 8)
            .find(|&i| data[i..i + 8] == offset.to_le_bytes())
            .unwrap();
        data[field..field + 8].copy_from_slice(&0u64.to_le_bytes());
        fs::write(&bootstrap, data).unwrap();
        let err = check_image(&dir, &bootstrap).unwrap_err();
        assert!(format!("{err:#}").contains("chunk info table"), "{err:#}");
    }
}
