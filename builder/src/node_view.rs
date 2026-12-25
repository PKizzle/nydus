// Copyright (C) 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

//! The node view of a RAFS v6 image: a metadata-only bootstrap the node builds itself from any
//! image's bootstrap, to mount with EROFS page cache sharing (`inode_share`).
//!
//! The kernel shares one page cache between files of a domain whose fingerprint xattrs are equal
//! and never compares their contents, so every fingerprint in a domain must be computed by the
//! node. The view keeps the source's tree, xattrs and chunk table but nothing the source claims
//! about sharing: RAFS readers skip long-prefix xattrs, the only form a fingerprint has on disk,
//! so a shipped fingerprint never reaches the view. Each regular file whose kernel reading the
//! view provably confines to its own chunk-table chunks
//! ([`check_kernel_layout`](nydus_rafs::metadata::kernel_layout::check_kernel_layout)) gets
//! [`ishare_fingerprint`](nydus_rafs::metadata::layout::v6::ishare_fingerprint) computed from those very chunks; any other file gets none and only
//! misses out on sharing.
//!
//! The view uses 4 KiB blocks, which every page size admits, with device slots sized for that
//! block size. A v6 builder places every chunk at a multiple of its own block size (at least
//! 4 KiB), so a 16 KiB or 64 KiB source keeps its chunk addresses exact at 4 KiB. No layer data
//! is read: chunk digests and extents come from the source bootstrap's chunk table.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use nydus_api::ConfigV2;
use nydus_rafs::metadata::kernel_layout;
use nydus_rafs::metadata::layout::RafsBlobTable;
use nydus_rafs::metadata::layout::v6::EROFS_BLOCK_SIZE_4096;
use nydus_rafs::metadata::{RafsSuper, RafsVersion};
use nydus_utils::crypt;

use super::{
    BlobContext, BlobManager, Bootstrap, BootstrapContext, BuildContext, ChunkSource, Tree,
};

/// What [`build_node_view`] wrote.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NodeView {
    /// Paths of regular files in the view, hardlinks included.
    pub regular_files: usize,
    /// Those of them that carry a node-computed fingerprint.
    pub fingerprinted: usize,
}

/// Write the node view of the RAFS v6 bootstrap `source` to `target`.
///
/// Fails, leaving `target` in no defined state, for a v5, tarfs or encrypted source, for one the
/// builder cannot lay out at 4 KiB blocks, or for a view whose device table is not what the
/// kernel reads. The caller then serves the source as it is, without sharing.
///
/// A change to the view this writes must bump `kernel_layout::NODE_VIEW_FORMAT`; the
/// `node_view_golden` test fails until it is.
pub fn build_node_view(source: &Path, target: &Path, config: Arc<ConfigV2>) -> Result<NodeView> {
    let (rs, _) = RafsSuper::load_from_file(source, config.clone(), false)
        .with_context(|| format!("failed to load bootstrap {}", source.display()))?;
    ensure!(
        rs.meta.is_v6(),
        "{} is a RAFS v5 bootstrap, which EROFS cannot mount",
        source.display()
    );
    ensure!(
        !rs.meta.get_config().is_tarfs_mode,
        "{} is a tarfs bootstrap",
        source.display()
    );
    if rs.meta.get_cipher() != crypt::Algorithm::None {
        bail!("{} is encrypted", source.display());
    }

    // The fingerprints are computed from the view as written, so a first pass lays it out
    // without any; the second adds them, which moves inodes but no chunk. The view is not
    // checked here: whoever mounts it runs `kernel_layout::check_node_view` on its own copy,
    // which recomputes the fingerprints from the final layout and refuses any other.
    let tree = dump_view(&rs, Tree::from_bootstrap(&rs, &mut ())?, target, false)?;
    let (regular_files, fingerprints) = node_fingerprints(target, config)?;
    let mut fingerprinted = 0;
    tree.walk_dfs_pre(&mut |t| {
        let mut node = t.borrow_mut_node();
        // The dump left each node with its inode number in the view.
        if node.is_reg()
            && let Some(fingerprint) = fingerprints.get(&node.inode.ino())
        {
            Arc::make_mut(&mut node.info)
                .xattrs
                .set_ishare_fingerprint(fingerprint.to_vec());
            fingerprinted += 1;
        }
        Ok(())
    })?;
    drop(fingerprints);
    dump_view(&rs, tree, target, true)?;
    Ok(NodeView {
        regular_files,
        fingerprinted,
    })
}

/// Dump `tree`, loaded from the source `rs`, as a 4 KiB-block v6 bootstrap at `target`, with the
/// blob table and blob ids of the source, and with its uuid, a hash of the whole view, if
/// `store_uuid`. Returns the tree as laid out.
fn dump_view(rs: &RafsSuper, tree: Tree, target: &Path, store_uuid: bool) -> Result<Tree> {
    let mut ctx = BuildContext {
        fs_version: RafsVersion::V6,
        compressor: rs.meta.get_compressor(),
        digester: rs.meta.get_digester(),
        explicit_uidgid: rs.meta.explicit_uidgid(),
        has_xattr: rs.meta.has_xattr(),
        chunk_size: rs.meta.chunk_size,
        ..Default::default()
    };
    ctx.set_blob_block_size(EROFS_BLOCK_SIZE_4096);

    // Chunks keep their blob indexes, so the blob table keeps its order, unreferenced blobs too.
    let mut blob_mgr = BlobManager::new(ctx.digester, false);
    for blob in rs.superblock.get_blob_infos() {
        let mut blob_ctx = BlobContext::from(&ctx, &blob, ChunkSource::Parent)?;
        blob_ctx.blob_id = blob.blob_id();
        blob_mgr.add_blob(blob_ctx);
    }

    // Laid out in memory: the dump seeks for every inode, which costs a file several system calls.
    let mut bootstrap_ctx = BootstrapContext::new(None, false, ctx.v6_block_size())?;
    let mut bootstrap = Bootstrap::new(tree)?;
    bootstrap.build(&mut ctx, &mut bootstrap_ctx)?;
    let RafsBlobTable::V6(blob_table) = blob_mgr.to_blob_table(&ctx)? else {
        bail!("the blob table of a v6 view is not a v6 one");
    };
    let failed = || format!("failed to dump the node view to {}", target.display());
    bootstrap
        .v6_dump(&mut ctx, &mut bootstrap_ctx, &blob_table)
        .with_context(failed)?;
    if store_uuid {
        Bootstrap::v6_store_uuid(&mut bootstrap_ctx).with_context(failed)?;
    }
    std::fs::write(target, bootstrap_ctx.writer.as_bytes()?).with_context(failed)?;
    Ok(bootstrap.tree)
}

/// The number of regular file paths of the bootstrap at `path`, and by inode number the
/// fingerprint of each file the kernel reads exactly through its chunk-table chunks, computed
/// from those chunks.
fn node_fingerprints(
    path: &Path,
    config: Arc<ConfigV2>,
) -> Result<(usize, HashMap<u64, [u8; 32]>)> {
    let (rs, _) = RafsSuper::load_from_file(path, config, false)
        .with_context(|| format!("failed to load the node view {}", path.display()))?;
    Ok(kernel_layout::node_fingerprints(&rs, path)?)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::FileExt;
    use std::path::PathBuf;

    use nydus_rafs::metadata::kernel_layout::check_kernel_layout;
    use nydus_rafs::metadata::layout::v6::{
        EROFS_SUPER_OFFSET, RafsV6SuperBlock, ishare_fingerprint,
    };
    use nydus_utils::digest::{self, RafsDigest};
    use tempfile::TempDir;

    use super::*;
    use crate::{ArtifactStorage, Builder, ConversionType, DirectoryBuilder, Merger};

    /// Build one RAFS v6 layer with `block_size` blocks from `files` (path, content) into `out`
    /// and return its bootstrap, named by the blob id merge gives it.
    fn layer(files: &[(&str, &[u8])], out: &Path, block_size: u64) -> PathBuf {
        layer_with(files, out, block_size, |_| ())
    }

    /// [`layer`], with `extend` called on the source directory before it is built.
    fn layer_with(
        files: &[(&str, &[u8])],
        out: &Path,
        block_size: u64,
        extend: impl FnOnce(&Path),
    ) -> PathBuf {
        let source = TempDir::new().unwrap();
        for (path, content) in files {
            let p = source.path().join(path);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, content).unwrap();
        }
        extend(source.path());
        let bootstrap = out.join("cd".repeat(32));
        let mut ctx = BuildContext {
            fs_version: RafsVersion::V6,
            conversion_type: ConversionType::DirectoryToRafs,
            source_path: source.path().to_path_buf(),
            aligned_chunk: true,
            blob_storage: Some(ArtifactStorage::FileDir((out.to_path_buf(), String::new()))),
            ..Default::default()
        };
        ctx.set_blob_block_size(block_size);
        let mut bootstrap_mgr = crate::BootstrapManager::new(
            Some(ArtifactStorage::SingleFile(bootstrap.clone())),
            None,
        );
        let mut blob_mgr = BlobManager::new(ctx.digester, false);
        DirectoryBuilder::new()
            .build(&mut ctx, &mut bootstrap_mgr, &mut blob_mgr)
            .unwrap();
        bootstrap
    }

    fn load(path: &Path) -> RafsSuper {
        RafsSuper::load_from_file(path, crate::test_config(), false)
            .unwrap()
            .0
    }

    fn view_of(source: &Path) -> (PathBuf, NodeView, TempDir) {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("view");
        let view = build_node_view(source, &target, crate::test_config()).unwrap();
        // What the snapshotter checks before it mounts a view: the builder must pass it.
        kernel_layout::check_node_view(&load(&target), &target).unwrap();
        (target, view, dir)
    }

    /// Fingerprints of the view at `path`, by path, as the kernel layout check admits them.
    fn fingerprints(path: &Path) -> HashMap<PathBuf, [u8; 32]> {
        let by_ino = node_fingerprints(path, crate::test_config()).unwrap().1;
        let rs = load(path);
        check_kernel_layout(&rs, path)
            .unwrap()
            .files
            .into_iter()
            .filter_map(|f| Some((f.path, *by_ino.get(&f.ino)?)))
            .collect()
    }

    /// Every fingerprint value stored in the bootstrap at `path`: the 32-byte values of
    /// xattr entries naming long prefix 0 with an empty suffix.
    fn stored_fingerprints(path: &Path) -> Vec<[u8; 32]> {
        let data = std::fs::read(path).unwrap();
        let entry = [0u8, 0x80, 32, 0];
        (0..data.len().saturating_sub(36))
            .filter(|&i| data[i..i + 4] == entry)
            .map(|i| data[i + 4..i + 36].try_into().unwrap())
            .collect()
    }

    fn has_ishare(path: &Path) -> bool {
        let mut sb = RafsV6SuperBlock::new();
        std::fs::File::open(path)
            .unwrap()
            .read_exact_at(sb.as_mut(), EROFS_SUPER_OFFSET as u64)
            .unwrap();
        sb.has_ishare_xattrs()
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support xattrs")]
    fn equal_content_gets_equal_fingerprints_across_images() {
        let lib: Vec<u8> = (0..3_000_000u32).map(|i| (i * 7 % 251) as u8).collect();
        let mut patched = lib.clone();
        patched[2_500_000] ^= 1;
        let (dir_a, dir_b) = (TempDir::new().unwrap(), TempDir::new().unwrap());
        let a = layer(
            &[
                ("usr/lib/libx.so", &lib),
                ("a", b"only in a"),
                ("empty", b""),
            ],
            dir_a.path(),
            4096,
        );
        let b = layer(
            &[("opt/libx.so", &lib), ("patched.so", &patched)],
            dir_b.path(),
            4096,
        );
        let (va, view_a, _ta) = view_of(&a);
        let (vb, _, _tb) = view_of(&b);
        assert_eq!(
            view_a,
            NodeView {
                regular_files: 3,
                fingerprinted: 2
            }
        );
        let (fa, fb) = (fingerprints(&va), fingerprints(&vb));
        let lib_fp = fa[Path::new("/usr/lib/libx.so")];
        assert_eq!(fb[Path::new("/opt/libx.so")], lib_fp);
        assert_ne!(fb[Path::new("/patched.so")], lib_fp);
        assert!(!fa.contains_key(Path::new("/empty")));
        // What is stored is exactly what the node computed.
        let mut stored = stored_fingerprints(&va);
        let mut computed: Vec<_> = fa.values().copied().collect();
        stored.sort();
        computed.sort();
        assert_eq!(stored, computed);
        assert!(has_ishare(&va));

        // The view keeps the blob table and reads the same files.
        let (sa, rva) = (load(&a), load(&va));
        assert_eq!(rva.meta.blkszbits, 12);
        let ids = |rs: &RafsSuper| -> Vec<String> {
            rs.superblock
                .get_blob_infos()
                .iter()
                .map(|b| b.blob_id())
                .collect()
        };
        assert_eq!(ids(&sa), ids(&rva));
        let root = rva.get_inode(rva.superblock.root_ino(), false).unwrap();
        assert!(
            root.get_child_by_name(std::ffi::OsStr::new("a"))
                .unwrap()
                .get_xattrs()
                .unwrap()
                .is_empty()
        );
    }

    /// The second dump of a tree equals the first dump of a freshly loaded one: nothing the first
    /// layout left in the nodes shows in the view.
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support xattrs")]
    fn a_tree_can_be_dumped_twice() {
        let dir = TempDir::new().unwrap();
        // More directory entries than one block holds, in nested directories.
        let names: Vec<String> = (0..300).map(|i| format!("d/{i:03}/file-{i}")).collect();
        let mut files: Vec<(&str, &[u8])> =
            names.iter().map(|n| (&n[..], &[1u8; 5000][..])).collect();
        files.push(("top", &[2u8; 9000]));
        let source = layer_with(&files, dir.path(), 4096, |root| {
            std::fs::hard_link(root.join("top"), root.join("d/link")).unwrap();
            std::os::unix::fs::symlink("../top", root.join("d/symlink")).unwrap();
        });
        let rs = load(&source);
        let target = dir.path().join("view");
        let tree = Tree::from_bootstrap(&rs, &mut ()).unwrap();
        let tree = dump_view(&rs, tree, &target, true).unwrap();
        let first = std::fs::read(&target).unwrap();
        dump_view(&rs, tree, &target, true).unwrap();
        assert!(std::fs::read(&target).unwrap() == first);

        let (view, summary, _t) = view_of(&source);
        assert_eq!((summary.regular_files, summary.fingerprinted), (302, 302));
        let fps = fingerprints(&view);
        assert_eq!(fps[Path::new("/top")], fps[Path::new("/d/link")]);
    }

    /// The scheme names the digest algorithm: equal digests under different algorithms differ.
    #[test]
    fn the_fingerprint_names_the_algorithm_and_covers_the_file() {
        let chunks = [(4096u32, [7u8; 32]), (100, [8u8; 32])];
        let sha = ishare_fingerprint(digest::Algorithm::Sha256, 4196, chunks).unwrap();
        let blake = ishare_fingerprint(digest::Algorithm::Blake3, 4196, chunks).unwrap();
        assert_ne!(sha, blake);
        assert_eq!(
            ishare_fingerprint(digest::Algorithm::Sha256, 4196, chunks),
            Some(sha)
        );
        assert!(ishare_fingerprint(digest::Algorithm::Sha256, 4197, chunks).is_none());
        assert!(ishare_fingerprint(digest::Algorithm::Sha256, 0, []).is_none());
        assert!(ishare_fingerprint(digest::Algorithm::Sha256, 4096, [(4096, [0u8; 32])]).is_none());
    }

    /// A source cannot choose a view's fingerprints: a forged copy of another image's
    /// fingerprint in its bootstrap is dropped, and the file gets the one its chunks give it.
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support xattrs")]
    fn a_shipped_fingerprint_is_ignored() {
        let dir = TempDir::new().unwrap();
        let merged = |files: &[(&str, &[u8])], name: &str| {
            let out = dir.path().join(name);
            std::fs::create_dir(&out).unwrap();
            let source = layer(files, &out, 4096);
            let target = out.join("merged");
            let mut ctx = BuildContext {
                inode_share_fingerprint: true,
                ..Default::default()
            };
            Merger::merge(
                &mut ctx,
                None,
                vec![source],
                None,
                Some(vec!["cd".repeat(32)]),
                None,
                None,
                None,
                ArtifactStorage::SingleFile(target.clone()),
                None,
                crate::test_config(),
            )
            .unwrap();
            target
        };
        let victim = merged(&[("lib.so", &[1u8; 9000])], "victim");
        let attacker = merged(&[("lib.so", &[2u8; 9000])], "attacker");
        let [victim_fp] = stored_fingerprints(&victim)[..] else {
            panic!("one fingerprint expected")
        };
        let mut forged = std::fs::read(&attacker).unwrap();
        let [own] = stored_fingerprints(&attacker)[..] else {
            panic!("one fingerprint expected")
        };
        let at = forged.windows(32).position(|w| w == own).unwrap();
        forged[at..at + 32].copy_from_slice(&victim_fp);
        std::fs::write(&attacker, forged).unwrap();
        assert_eq!(stored_fingerprints(&attacker), vec![victim_fp]);

        let (view, _, _t) = view_of(&attacker);
        let stored = stored_fingerprints(&view);
        assert_eq!(stored.len(), 1);
        assert_ne!(stored[0], victim_fp);
        assert_eq!(stored[0], fingerprints(&view)[Path::new("/lib.so")]);
        let (victim_view, _, _v) = view_of(&victim);
        assert_eq!(stored_fingerprints(&victim_view), vec![victim_fp]);

        // A view whose stored fingerprint differs from its chunks fails the check a consumer
        // runs on a view it did not build itself.
        assert!(kernel_layout::check_node_view(&load(&view), &view).is_ok());
        // Without the plain prefix feature the kernel does not find the prefix table.
        let mut plain = std::fs::read(&view).unwrap();
        let compat = EROFS_SUPER_OFFSET as usize + 8;
        plain[compat] ^= 0x10;
        let unplain = dir.path().join("unplain");
        std::fs::write(&unplain, &plain).unwrap();
        assert!(kernel_layout::check_node_view(&load(&unplain), &unplain).is_err());

        let mut tampered = std::fs::read(&view).unwrap();
        let at = tampered.windows(32).position(|w| w == stored[0]).unwrap();
        tampered[at..at + 32].copy_from_slice(&victim_fp);
        std::fs::write(&view, tampered).unwrap();
        assert!(kernel_layout::check_node_view(&load(&view), &view).is_err());
    }

    /// A file the kernel would not read through its own chunk-table chunks gets no fingerprint;
    /// the rest of the image still does.
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support xattrs")]
    fn a_file_failing_the_layout_check_is_not_fingerprinted() {
        let dir = TempDir::new().unwrap();
        let f = vec![3u8; 9000];
        let source = layer(&[("f", &f), ("g", &[4u8; 5000])], dir.path(), 4096);
        let (view, _, _t) = view_of(&source);
        assert_eq!(fingerprints(&view).len(), 2);

        // Move f's chunk in the chunk table, past every other chunk: the kernel would read it elsewhere.
        let digest = RafsDigest::from_buf(&f, load(&source).meta.get_digester());
        let mut data = std::fs::read(&view).unwrap();
        let at = data.windows(32).position(|w| w == digest.data).unwrap();
        let offset = u64::from_le_bytes(data[at + 56..at + 64].try_into().unwrap());
        data[at + 56..at + 64].copy_from_slice(&(offset + (1 << 20)).to_le_bytes());
        std::fs::write(&view, data).unwrap();
        let left = fingerprints(&view);
        assert!(!left.contains_key(Path::new("/f")));
        assert!(left.contains_key(Path::new("/g")));
    }

    /// Two files whose different chunks claim one start in the blob: the kernel reads the same
    /// bytes for both, while each is validated against its own digest. Neither may be
    /// fingerprinted, whatever the source claims.
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support xattrs")]
    fn chunks_sharing_a_start_get_no_fingerprint() {
        use nydus_rafs::metadata::layout::v6::RafsV6InodeChunkAddr;

        let dir = TempDir::new().unwrap();
        let (f, g) = (vec![5u8; 9000], vec![6u8; 9000]);
        let source = layer(
            &[("f", &f), ("g", &g), ("h", &[7u8; 5000])],
            dir.path(),
            4096,
        );
        let rs = load(&source);
        let chunk = |name: &str| {
            let root = rs
                .get_extended_inode(rs.superblock.root_ino(), false)
                .unwrap();
            let inode = root.get_child_by_name(std::ffi::OsStr::new(name)).unwrap();
            inode.get_chunk_info(0).unwrap()
        };
        let (cf, cg) = (chunk("f"), chunk("g"));
        let addr = |c: &dyn nydus_storage::device::BlobChunkInfo, offset: u64| {
            let mut a = RafsV6InodeChunkAddr::new();
            a.set_blob_index(c.blob_index());
            a.set_blob_ci_index(c.id());
            a.set_block_addr((offset / 4096) as u32);
            a.as_ref().to_vec()
        };
        let mut data = std::fs::read(&source).unwrap();
        // g's chunk-table entry and its inode's chunk address both move to f's start.
        let at = data
            .windows(32)
            .position(|w| w == cg.chunk_id().data)
            .unwrap();
        data[at + 56..at + 64].copy_from_slice(&cf.uncompressed_offset().to_le_bytes());
        let (from, to) = (
            addr(cg.as_ref(), cg.uncompressed_offset()),
            addr(cg.as_ref(), cf.uncompressed_offset()),
        );
        let at = data.windows(8).position(|w| w == from).unwrap();
        data[at..at + 8].copy_from_slice(&to);
        std::fs::write(&source, data).unwrap();

        let target = dir.path().join("view");
        build_node_view(&source, &target, crate::test_config()).unwrap();
        kernel_layout::check_node_view(&load(&target), &target).unwrap();
        let fps = fingerprints(&target);
        assert!(!fps.contains_key(Path::new("/f")), "{fps:?}");
        assert!(!fps.contains_key(Path::new("/g")), "{fps:?}");
        assert!(fps.contains_key(Path::new("/h")), "{fps:?}");
    }

    /// A 16 KiB-block image becomes a 4 KiB-block view the kernel reads exactly.
    /// The view of a fixture, byte for byte, under the current
    /// [`NODE_VIEW_FORMAT`](kernel_layout::NODE_VIEW_FORMAT). Snapshotters keep mounting staged
    /// views of the same format, so a change to what the builder writes must bump the format;
    /// this fails until it is. After the bump, pin the new digest here and replace
    /// `tests/texture/bootstrap/rafs-v6-2.2.view` with the new view.
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support xattrs")]
    fn node_view_golden() {
        use sha2::Digest as _;

        let texture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/texture/bootstrap");
        let (view, _, _dir) = view_of(&texture.join("rafs-v6-2.2.boot"));
        let bytes = std::fs::read(&view).unwrap();
        assert_eq!(
            (
                kernel_layout::NODE_VIEW_FORMAT,
                hex::encode(sha2::Sha256::digest(&bytes))
            ),
            (
                1,
                "f0fe414627a30ef1cb91691d4c87abe32d7bf137fa9bbf7b5f85bcec8b6dd40d".to_string()
            ),
            "the node view changed: bump NODE_VIEW_FORMAT"
        );
        assert!(
            std::fs::read(texture.join("rafs-v6-2.2.view")).unwrap() == bytes,
            "tests/texture/bootstrap/rafs-v6-2.2.view is not the view of the fixture"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support xattrs")]
    fn a_16k_block_source_gets_an_exact_4k_view() {
        let dir = TempDir::new().unwrap();
        let source = layer(
            &[("a", &[1u8; 5000]), ("b", &[2u8; 40000])],
            dir.path(),
            16384,
        );
        assert_eq!(load(&source).meta.blkszbits, 14);
        let (view, summary, _t) = view_of(&source);
        let rs = load(&view);
        assert_eq!(rs.meta.blkszbits, 12);
        let report = check_kernel_layout(&rs, &view).unwrap();
        assert!(report.is_strict(), "{report:#?}");
        assert_eq!(summary.fingerprinted, 2);
        rs.check_v6_block_addrs(&view).unwrap();
    }
}
