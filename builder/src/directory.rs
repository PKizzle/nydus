// Copyright 2020 Ant Group. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::fs::DirEntry;

use anyhow::{Context, Result, anyhow};
use nydus_utils::{event_tracer, root_tracer, timing_tracer};

use crate::core::context::{Artifact, NoopArtifactWriter};
use crate::core::prefetch;

use super::core::blob::Blob;
use super::core::context::{
    ArtifactWriter, BlobManager, BootstrapManager, BuildContext, BuildOutput,
};
use super::core::node::Node;
use super::{Builder, Overlay, Tree, TreeNode, build_bootstrap, dump_bootstrap, finalize_blob};

struct FilesystemTreeBuilder {}

impl FilesystemTreeBuilder {
    fn new() -> Self {
        Self {}
    }

    #[allow(clippy::only_used_in_recursion)]
    /// Walk directory to build node tree by DFS
    fn load_children(
        &self,
        ctx: &mut BuildContext,
        parent: &TreeNode,
        layer_idx: u16,
    ) -> Result<(Vec<Tree>, Vec<Tree>)> {
        let mut trees = Vec::new();
        let mut external_trees = Vec::new();
        let parent = parent.borrow();
        if !parent.is_dir() {
            return Ok((trees.clone(), external_trees));
        }

        let children = fs::read_dir(parent.path())
            .with_context(|| format!("failed to read dir {:?}", parent.path()))?;
        let children = children.collect::<Result<Vec<DirEntry>, std::io::Error>>()?;

        event_tracer!("load_from_directory", +children.len());
        for child in children {
            let path = child.path();
            let target = Node::generate_target(&path, &ctx.source_path);
            // Skipped before the node is built, so an excluded directory costs neither a walk of
            // its contents nor a blob entry for them.
            if ctx.is_excluded(&target) {
                debug!("excluding {} from the build", target.display());
                continue;
            }
            let mut file_size: u64 = 0;
            if ctx.attributes.is_external(&target)
                && let Some(value) = ctx.attributes.get_value(&target, "file_size")
            {
                file_size = value.parse::<u64>().ok().ok_or_else(|| {
                    anyhow!(
                        "failed to parse file_size for external file {}",
                        &target.display()
                    )
                })?;
            }

            let mut child = Node::from_fs_object(
                ctx.fs_version,
                ctx.source_path.clone(),
                path.clone(),
                Overlay::UpperAddition,
                ctx.chunk_size,
                file_size,
                parent.info.explicit_uidgid,
                true,
            )
            .with_context(|| format!("failed to create node {:?}", path))?;
            child.layer_idx = layer_idx;

            // as per OCI spec, whiteout file should not be present within final image
            // or filesystem, only existed in layers.
            if layer_idx == 0
                && child.whiteout_type(ctx.whiteout_spec).is_some()
                && !child.is_overlayfs_opaque(ctx.whiteout_spec)
            {
                continue;
            }

            let (mut child, mut external_child) = (Tree::new(child.clone()), Tree::new(child));
            let (child_children, external_children) =
                self.load_children(ctx, &child.node, layer_idx)?;
            child.children = child_children;
            external_child.children = external_children;
            child
                .borrow_mut_node()
                .v5_set_dir_size(ctx.fs_version, &child.children);
            external_child
                .borrow_mut_node()
                .v5_set_dir_size(ctx.fs_version, &external_child.children);

            if ctx.attributes.is_external(&target) {
                external_trees.push(external_child);
            } else {
                // TODO: need to implement type=ignore for nydus attributes,
                // let's ignore the tree for workaround.
                trees.push(child.clone());
                if ctx.attributes.is_prefix_external(target) {
                    external_trees.push(external_child);
                }
            };
        }

        trees.sort_unstable_by(|a, b| a.name().cmp(b.name()));
        external_trees.sort_unstable_by(|a, b| a.name().cmp(b.name()));

        Ok((trees, external_trees))
    }
}

#[derive(Default)]
pub struct DirectoryBuilder {}

impl DirectoryBuilder {
    pub fn new() -> Self {
        Self {}
    }

    /// Build node tree from a filesystem directory
    fn build_tree(&mut self, ctx: &mut BuildContext, layer_idx: u16) -> Result<(Tree, Tree)> {
        let node = Node::from_fs_object(
            ctx.fs_version,
            ctx.source_path.clone(),
            ctx.source_path.clone(),
            Overlay::UpperAddition,
            ctx.chunk_size,
            0,
            ctx.explicit_uidgid,
            true,
        )?;
        let mut tree = Tree::new(node.clone());
        let mut external_tree = Tree::new(node);
        let tree_builder = FilesystemTreeBuilder::new();

        let (tree_children, external_tree_children) = timing_tracer!(
            { tree_builder.load_children(ctx, &tree.node, layer_idx) },
            "load_from_directory"
        )?;
        tree.children = tree_children;
        external_tree.children = external_tree_children;
        tree.borrow_mut_node()
            .v5_set_dir_size(ctx.fs_version, &tree.children);
        external_tree
            .borrow_mut_node()
            .v5_set_dir_size(ctx.fs_version, &external_tree.children);

        Ok((tree, external_tree))
    }

    /// Build the tree of a v3 layer and store its files in `data`.
    pub(crate) fn build_v3_tree(
        &mut self,
        ctx: &mut BuildContext,
        data: &mut crate::v3::LayerData,
    ) -> Result<Tree> {
        // Any layer but the lowest keeps its whiteouts for the merge.
        let (tree, _) = self.build_tree(ctx, 1)?;
        {
            // The source directory itself is no part of the content: its mode and time say how
            // and when it was made, and would make each build of the same files differ.
            let mut root = tree.borrow_mut_node();
            root.inode.set_mode(crate::mode_bits(libc::S_IFDIR) | 0o755);
            root.inode.set_mtime(0);
            root.inode.set_mtime_nsec(0);
        }
        crate::v3::write_directory_files(&tree, data)?;
        Ok(tree)
    }

    fn one_build(
        &mut self,
        ctx: &mut BuildContext,
        bootstrap_mgr: &mut BootstrapManager,
        blob_mgr: &mut BlobManager,
        blob_writer: &mut Box<dyn Artifact>,
        tree: Tree,
    ) -> Result<BuildOutput> {
        // Build bootstrap
        let mut bootstrap_ctx = bootstrap_mgr.create_ctx(ctx.v6_block_size())?;
        let mut bootstrap = timing_tracer!(
            { build_bootstrap(ctx, bootstrap_mgr, &mut bootstrap_ctx, blob_mgr, tree) },
            "build_bootstrap"
        )?;

        // Dump blob file
        timing_tracer!(
            { Blob::dump(ctx, blob_mgr, blob_writer.as_mut()) },
            "dump_blob"
        )?;

        // Dump blob meta information
        if let Some((_, blob_ctx)) = blob_mgr.get_current_blob() {
            Blob::dump_meta_data(ctx, blob_ctx, blob_writer.as_mut())?;
        }

        // Dump RAFS meta/bootstrap and finalize the data blob.
        if ctx.blob_inline_meta {
            timing_tracer!(
                {
                    dump_bootstrap(
                        ctx,
                        bootstrap_mgr,
                        &mut bootstrap_ctx,
                        &mut bootstrap,
                        blob_mgr,
                        blob_writer.as_mut(),
                    )
                },
                "dump_bootstrap"
            )?;
            finalize_blob(ctx, blob_mgr, blob_writer.as_mut())?;
        } else {
            finalize_blob(ctx, blob_mgr, blob_writer.as_mut())?;
            timing_tracer!(
                {
                    dump_bootstrap(
                        ctx,
                        bootstrap_mgr,
                        &mut bootstrap_ctx,
                        &mut bootstrap,
                        blob_mgr,
                        blob_writer.as_mut(),
                    )
                },
                "dump_bootstrap"
            )?;
        }

        BuildOutput::new(blob_mgr, None, &bootstrap_mgr.bootstrap_storage, &None)
    }
}

impl Builder for DirectoryBuilder {
    fn build(
        &mut self,
        ctx: &mut BuildContext,
        bootstrap_mgr: &mut BootstrapManager,
        blob_mgr: &mut BlobManager,
    ) -> Result<BuildOutput> {
        let layer_idx = u16::from(bootstrap_mgr.f_parent_path.is_some());

        // Scan source directory to build upper layer tree.
        let (tree, external_tree) =
            timing_tracer!({ self.build_tree(ctx, layer_idx) }, "build_tree")?;

        // Build for tree
        let mut blob_writer: Box<dyn Artifact> = if let Some(blob_stor) = ctx.blob_storage.clone() {
            Box::new(ArtifactWriter::new(blob_stor)?)
        } else {
            Box::<NoopArtifactWriter>::default()
        };
        let mut output = self.one_build(ctx, bootstrap_mgr, blob_mgr, &mut blob_writer, tree)?;

        // Build for external tree
        ctx.prefetch = prefetch::Prefetch::new(prefetch::PrefetchPolicy::None)?;
        let mut external_blob_mgr = BlobManager::new(ctx.digester, true);
        let mut external_bootstrap_mgr = bootstrap_mgr.clone();
        if let Some(stor) = external_bootstrap_mgr.bootstrap_storage.as_mut() {
            stor.add_suffix("external")
        }

        let mut external_blob_writer: Box<dyn Artifact> =
            if let Some(blob_stor) = ctx.external_blob_storage.clone() {
                Box::new(ArtifactWriter::new(blob_stor)?)
            } else {
                Box::<NoopArtifactWriter>::default()
            };
        let external_output = self.one_build(
            ctx,
            &mut external_bootstrap_mgr,
            &mut external_blob_mgr,
            &mut external_blob_writer,
            external_tree,
        )?;
        output.external_bootstrap_path = external_output.bootstrap_path;
        output.external_blobs = external_output.blobs;

        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::Path;

    use nydus_rafs::metadata::RafsVersion;
    use nydus_rafs::metadata::layout::v6::EROFS_BLOCK_SIZE_4096;
    use tempfile::TempDir;

    use super::*;
    use crate::{Bootstrap, BootstrapContext};

    fn inode_fields(tree: &Tree, path: &str) -> (u64, u64, u32) {
        let node = tree.get_node(Path::new(path)).unwrap().borrow_mut_node();
        (node.inode.ino(), node.inode.parent(), node.inode.nlink())
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support xattrs")]
    fn test_v5_hardlinked_symlink_is_not_coalesced() {
        let source = TempDir::new().unwrap();
        let nested = source.path().join("b");
        fs::create_dir(&nested).unwrap();

        let symlink_path = source.path().join("a");
        symlink("target", &symlink_path).unwrap();
        fs::hard_link(&symlink_path, nested.join("a")).unwrap();

        let regular_path = source.path().join("c");
        fs::write(&regular_path, b"data").unwrap();
        fs::hard_link(&regular_path, nested.join("c")).unwrap();

        let mut ctx = BuildContext {
            fs_version: RafsVersion::V5,
            source_path: source.path().to_path_buf(),
            ..Default::default()
        };
        let (tree, _) = DirectoryBuilder::new().build_tree(&mut ctx, 0).unwrap();
        let mut bootstrap_ctx = BootstrapContext::new(None, false, EROFS_BLOCK_SIZE_4096).unwrap();
        let mut bootstrap = Bootstrap::new(tree).unwrap();
        bootstrap.build(&mut ctx, &mut bootstrap_ctx).unwrap();

        let (symlink_ino, _, symlink_nlink) = inode_fields(&bootstrap.tree, "/a");
        let (nested_symlink_ino, nested_symlink_parent, nested_symlink_nlink) =
            inode_fields(&bootstrap.tree, "/b/a");
        assert_ne!(symlink_ino, nested_symlink_ino);
        assert_eq!(symlink_nlink, 1);
        assert_eq!(nested_symlink_nlink, 1);
        assert!(nested_symlink_parent < nested_symlink_ino);

        let (regular_ino, _, regular_nlink) = inode_fields(&bootstrap.tree, "/c");
        let (nested_regular_ino, _, nested_regular_nlink) = inode_fields(&bootstrap.tree, "/b/c");
        assert_eq!(regular_ino, nested_regular_ino);
        assert_eq!(regular_nlink, 2);
        assert_eq!(nested_regular_nlink, 2);
        assert_eq!(bootstrap_ctx.inode_map.len(), 1);
        assert_eq!(bootstrap_ctx.inode_count, 5);
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support xattrs")]
    fn test_v6_directory_build_preserves_mtime() {
        use std::time::{Duration, UNIX_EPOCH};

        use nydus_rafs::metadata::RafsSuper;

        use crate::{ArtifactStorage, BlobManager, BootstrapManager, Builder, ConversionType};

        let source = TempDir::new().unwrap();
        let cases = [
            ("epoch", UNIX_EPOCH),
            ("secs", UNIX_EPOCH + Duration::new(1_700_000_000, 0)),
            (
                "nsecs",
                UNIX_EPOCH + Duration::new(1_700_000_000, 123_456_789),
            ),
            ("only-nsecs", UNIX_EPOCH + Duration::new(0, 1)),
        ];
        for (name, mtime) in cases {
            let file = fs::File::create(source.path().join(name)).unwrap();
            file.set_modified(mtime).unwrap();
        }

        let bootstrap = vmm_sys_util::tempfile::TempFile::new().unwrap();
        let mut ctx = BuildContext {
            fs_version: RafsVersion::V6,
            conversion_type: ConversionType::DirectoryToRafs,
            source_path: source.path().to_path_buf(),
            ..Default::default()
        };
        let mut bootstrap_mgr = BootstrapManager::new(
            Some(ArtifactStorage::SingleFile(
                bootstrap.as_path().to_path_buf(),
            )),
            None,
        );
        let mut blob_mgr = BlobManager::new(ctx.digester, false);
        DirectoryBuilder::new()
            .build(&mut ctx, &mut bootstrap_mgr, &mut blob_mgr)
            .unwrap();

        let (rs, _) =
            RafsSuper::load_from_file(bootstrap.as_path(), ctx.configuration.clone(), false)
                .unwrap();
        for (name, mtime) in cases {
            let ino = rs.ino_from_path(&Path::new("/").join(name)).unwrap();
            let attr = rs.get_inode(ino, false).unwrap().get_attr();
            let want = mtime.duration_since(UNIX_EPOCH).unwrap();
            assert_eq!(
                (attr.mtime, attr.mtimensec),
                (want.as_secs(), want.subsec_nanos()),
                "{name}"
            );
        }
    }

    #[test]
    fn test_directory_builder_new() {
        let _builder = DirectoryBuilder::new();
        assert_eq!(std::mem::size_of::<DirectoryBuilder>(), 0);
    }

    #[test]
    fn test_directory_builder_default() {
        let _builder = DirectoryBuilder::default();
        assert_eq!(std::mem::size_of::<DirectoryBuilder>(), 0);
    }

    #[test]
    fn test_filesystem_tree_builder_new() {
        let _builder = FilesystemTreeBuilder::new();
        assert_eq!(std::mem::size_of::<FilesystemTreeBuilder>(), 0);
    }

    /// The kernel locates chunk data only through `blkaddr * block_size` and the device table,
    /// so every chunk must start on a block boundary and each device must cover its whole blob.
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support xattrs")]
    fn test_v6_chunk_layout_follows_block_size() {
        use nydus_rafs::RafsIoRead;
        use nydus_rafs::metadata::RafsSuper;
        use nydus_rafs::metadata::layout::v6::RafsV6Device;

        use crate::{ArtifactStorage, BlobManager, BootstrapManager, Builder, ConversionType};

        let source = TempDir::new().unwrap();
        fs::write(source.path().join("a-small"), vec![0x5au8; 5000]).unwrap();
        let big: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        fs::write(source.path().join("b-big"), big).unwrap();

        for block_size in [4096u64, 16384, 65536] {
            let blob_dir = TempDir::new().unwrap();
            let bootstrap = vmm_sys_util::tempfile::TempFile::new().unwrap();
            let mut ctx = BuildContext {
                fs_version: RafsVersion::V6,
                conversion_type: ConversionType::DirectoryToRafs,
                source_path: source.path().to_path_buf(),
                aligned_chunk: true,
                blob_storage: Some(ArtifactStorage::FileDir((
                    blob_dir.path().to_path_buf(),
                    String::new(),
                ))),
                ..Default::default()
            };
            ctx.set_blob_block_size(block_size);
            let mut bootstrap_mgr = BootstrapManager::new(
                Some(ArtifactStorage::SingleFile(
                    bootstrap.as_path().to_path_buf(),
                )),
                None,
            );
            let mut blob_mgr = BlobManager::new(ctx.digester, false);
            DirectoryBuilder::new()
                .build(&mut ctx, &mut bootstrap_mgr, &mut blob_mgr)
                .unwrap();

            let (rs, _) =
                RafsSuper::load_from_file(bootstrap.as_path(), ctx.configuration.clone(), false)
                    .unwrap();
            let root = rs.get_inode(rs.superblock.root_ino(), false).unwrap();
            for name in ["a-small", "b-big"] {
                let inode = root.get_child_by_name(name.as_ref()).unwrap();
                for idx in 0..inode.get_chunk_count() {
                    // The lookup resolves the on-disk chunk address, whose blkaddr must
                    // equal `uncompressed_offset / block_size` exactly.
                    let chunk = inode.get_chunk_info(idx).unwrap();
                    assert_eq!(
                        chunk.uncompressed_offset() % block_size,
                        0,
                        "{name} chunk {idx} at 0x{:x} is not {block_size}-aligned",
                        chunk.uncompressed_offset()
                    );
                }
            }

            let blobs = rs.superblock.get_blob_infos();
            assert_eq!(blobs.len(), 1);
            assert_eq!(rs.meta.blob_device_table_count, 1);
            let mut reader: Box<dyn RafsIoRead> =
                Box::new(fs::File::open(bootstrap.as_path()).unwrap());
            reader
                .seek_to_offset(rs.meta.blob_device_table_offset)
                .unwrap();
            let mut devslot = RafsV6Device::new();
            devslot.load(&mut reader).unwrap();
            assert!(
                devslot.blocks() as u64 * block_size >= blobs[0].uncompressed_size(),
                "{} blocks of {block_size} do not cover blob size 0x{:x}",
                devslot.blocks(),
                blobs[0].uncompressed_size()
            );
        }
    }

    /// A dirent's `e_nameoff` is relative to its directory block, so with 16 K and 64 K blocks a
    /// name can start well past 4096 and every name must still be found.
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support xattrs")]
    fn test_v6_large_directory_at_every_block_size() {
        use nydus_rafs::metadata::RafsSuper;

        use crate::{ArtifactStorage, BlobManager, BootstrapManager, Builder, ConversionType};

        let source = TempDir::new().unwrap();
        // 1400 entries of 12 + 40 bytes span several blocks at every block size, 64 KiB too.
        let names: Vec<String> = (0..1400).map(|i| format!("{i:0>40}")).collect();
        for name in &names {
            fs::File::create(source.path().join(name)).unwrap();
        }

        for block_size in [4096u64, 16384, 65536] {
            let bootstrap = vmm_sys_util::tempfile::TempFile::new().unwrap();
            let mut ctx = BuildContext {
                fs_version: RafsVersion::V6,
                conversion_type: ConversionType::DirectoryToRafs,
                source_path: source.path().to_path_buf(),
                ..Default::default()
            };
            ctx.set_blob_block_size(block_size);
            let mut bootstrap_mgr = BootstrapManager::new(
                Some(ArtifactStorage::SingleFile(
                    bootstrap.as_path().to_path_buf(),
                )),
                None,
            );
            let mut blob_mgr = BlobManager::new(ctx.digester, false);
            DirectoryBuilder::new()
                .build(&mut ctx, &mut bootstrap_mgr, &mut blob_mgr)
                .unwrap();

            let (rs, _) =
                RafsSuper::load_from_file(bootstrap.as_path(), ctx.configuration.clone(), false)
                    .unwrap();
            let root = rs.get_inode(rs.superblock.root_ino(), false).unwrap();
            assert!(root.size() > block_size, "block size {block_size}");
            assert_eq!(root.get_child_count() as usize, names.len());
            for name in &names {
                let child = root.get_child_by_name(name.as_ref()).unwrap();
                assert_eq!(child.name(), name.as_str(), "block size {block_size}");
            }
        }
    }
}
