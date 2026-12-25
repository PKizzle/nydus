// Copyright 2020 Ant Group. All rights reserved.
// Copyright 2023 Alibaba Cloud. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

//! An in-memory tree structure to maintain information for filesystem metadata.
//!
//! Steps to build the first layer for a Rafs image:
//! - Build the upper tree (FileSystemTree) from the source directory.
//! - Traverse the upper tree (FileSystemTree) to dump bootstrap and data blobs.
//!
//! Steps to build the second and following on layers for a Rafs image:
//! - Build the upper tree (FileSystemTree) from the source directory.
//! - Load the lower tree (MetadataTree) from a metadata blob.
//! - Merge the final tree (OverlayTree) by applying the upper tree (FileSystemTree) to the
//!   lower tree (MetadataTree).
//! - Traverse the merged tree (OverlayTree) to dump bootstrap and data blobs.

use std::cell::{RefCell, RefMut};
use std::collections::HashSet;
use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;

use anyhow::{Result, bail};
use nydus_rafs::metadata::chunk::ChunkWrapper;
use nydus_rafs::metadata::inode::InodeWrapper;
use nydus_rafs::metadata::layout::{RafsXAttrs, bytes_to_os_str};
use nydus_rafs::metadata::{Inode, RafsInodeExt, RafsSuper};
use nydus_utils::{root_tracer, timing_tracer};

use super::node::{ChunkSource, Node, NodeChunk, NodeInfo};
use super::overlay::{Overlay, WhiteoutType};
use crate::core::overlay::OVERLAYFS_WHITEOUT_OPAQUE;
use crate::{BuildContext, ChunkDict};

/// Type alias for tree internal node.
pub type TreeNode = Rc<RefCell<Node>>;

/// An in-memory tree structure to maintain information and topology of filesystem nodes.
#[derive(Clone)]
pub struct Tree {
    /// Filesystem node.
    pub node: TreeNode,
    /// Cached base name.
    name: Vec<u8>,
    /// Children tree nodes.
    pub children: Vec<Tree>,
}

impl Tree {
    /// Create a new instance of `Tree` from a filesystem node.
    pub fn new(node: Node) -> Self {
        let name = node.name().as_bytes().to_vec();
        Tree {
            node: Rc::new(RefCell::new(node)),
            name,
            children: Vec::new(),
        }
    }

    /// Load a `Tree` from a bootstrap file, and optionally caches chunk information.
    pub fn from_bootstrap<T: ChunkDict>(rs: &RafsSuper, chunk_dict: &mut T) -> Result<Self> {
        let tree_builder = MetadataTreeBuilder::new(rs);
        let root_inode = rs.get_extended_inode(rs.superblock.root_ino(), true)?;
        let root_node =
            MetadataTreeBuilder::parse_node(rs, root_inode.clone(), PathBuf::from("/"))?;
        let mut tree = Tree::new(root_node);

        tree.children = timing_tracer!(
            { tree_builder.load_children(root_inode, Option::<PathBuf>::None, chunk_dict) },
            "load_tree_from_bootstrap"
        )?;

        Ok(tree)
    }

    /// Get name of the tree node.
    pub fn name(&self) -> &[u8] {
        &self.name
    }

    /// Set `Node` associated with the tree node.
    pub fn set_node(&mut self, node: Node) {
        self.node.replace(node);
    }

    /// Get mutably borrowed value to access the associated `Node` object.
    pub fn borrow_mut_node(&self) -> RefMut<'_, Node> {
        self.node.as_ref().borrow_mut()
    }

    /// Walk all nodes in DFS mode.
    pub fn walk_dfs<F1, F2>(&self, pre: &mut F1, post: &mut F2) -> Result<()>
    where
        F1: FnMut(&Tree) -> Result<()>,
        F2: FnMut(&Tree) -> Result<()>,
    {
        pre(self)?;
        for child in &self.children {
            child.walk_dfs(pre, post)?;
        }
        post(self)?;

        Ok(())
    }

    /// Walk all nodes in pre DFS mode.
    pub fn walk_dfs_pre<F>(&self, cb: &mut F) -> Result<()>
    where
        F: FnMut(&Tree) -> Result<()>,
    {
        self.walk_dfs(cb, &mut |_t| Ok(()))
    }

    /// Walk all nodes in post DFS mode.
    pub fn walk_dfs_post<F>(&self, cb: &mut F) -> Result<()>
    where
        F: FnMut(&Tree) -> Result<()>,
    {
        self.walk_dfs(&mut |_t| Ok(()), cb)
    }

    /// Walk the tree in BFS mode.
    pub fn walk_bfs<F>(&self, handle_self: bool, cb: &mut F) -> Result<()>
    where
        F: FnMut(&Tree) -> Result<()>,
    {
        if handle_self {
            cb(self)?;
        }

        let mut dirs = Vec::with_capacity(32);
        for child in &self.children {
            cb(child)?;
            if child.borrow_mut_node().is_dir() {
                dirs.push(child);
            }
        }
        for dir in dirs {
            dir.walk_bfs(false, cb)?;
        }

        Ok(())
    }

    /// Insert a new child node into the tree.
    pub fn insert_child(&mut self, child: Tree) {
        if let Err(idx) = self
            .children
            .binary_search_by_key(&&child.name, |n| &n.name)
        {
            self.children.insert(idx, child);
        }
    }

    /// Get index of child node with specified `name`.
    pub fn get_child_idx(&self, name: &[u8]) -> Option<usize> {
        self.children.binary_search_by_key(&name, |n| &n.name).ok()
    }

    /// Get the tree node corresponding to the path.
    pub fn get_node(&self, path: &Path) -> Option<&Tree> {
        let target_vec = Node::generate_target_vec(path);
        assert!(!target_vec.is_empty());
        let mut tree = self;
        for name in &target_vec[1..] {
            match tree.get_child_idx(name.as_bytes()) {
                Some(idx) => tree = &tree.children[idx],
                None => return None,
            }
        }
        Some(tree)
    }

    /// Get the mutable tree node corresponding to the path.
    pub fn get_node_mut(&mut self, path: &Path) -> Option<&mut Tree> {
        let target_vec = Node::generate_target_vec(path);
        assert!(!target_vec.is_empty());
        let mut tree = self;

        let last_idx = target_vec.len() - 1;
        for name in &target_vec[1..last_idx] {
            match tree.get_child_idx(name.as_bytes()) {
                Some(idx) => tree = &mut tree.children[idx],
                None => return None,
            }
        }

        if let Some(last_name) = target_vec.last() {
            match tree.get_child_idx(last_name.as_bytes()) {
                Some(idx) => Some(&mut tree.children[idx]),
                None => None,
            }
        } else {
            Some(tree)
        }
    }

    /// Merge the upper layer tree into the lower layer tree, applying whiteout rules.
    pub fn merge_overaly(&mut self, ctx: &BuildContext, upper: Tree) -> Result<()> {
        assert_eq!(self.name, "/".as_bytes());
        assert_eq!(upper.name, "/".as_bytes());

        // Handle the root node.
        upper.borrow_mut_node().overlay = Overlay::UpperModification;
        self.node = upper.node.clone();
        self.merge_children(ctx, &upper)?;

        Ok(())
    }

    fn merge_children(&mut self, ctx: &BuildContext, upper: &Tree) -> Result<()> {
        // Handle whiteout nodes in the first round, and handle other nodes in the second round.
        let mut modified = Vec::with_capacity(upper.children.len());
        for u in upper.children.iter() {
            let mut u_node = u.borrow_mut_node();
            match u_node.whiteout_type(ctx.whiteout_spec) {
                Some(WhiteoutType::OciRemoval) => {
                    if let Some(origin_name) = u_node.origin_name(WhiteoutType::OciRemoval)
                        && let Some(idx) = self.get_child_idx(origin_name.as_bytes())
                    {
                        self.children.remove(idx);
                    }
                }
                Some(WhiteoutType::OciOpaque) => {
                    self.children.clear();
                }
                Some(WhiteoutType::OverlayFsRemoval) => {
                    if let Some(idx) = self.get_child_idx(&u.name) {
                        self.children.remove(idx);
                    }
                }
                Some(WhiteoutType::OverlayFsOpaque) => {
                    if let Some(idx) = self.get_child_idx(&u.name) {
                        self.children[idx].children.clear();
                    }
                    u_node.remove_xattr(&OsString::from(OVERLAYFS_WHITEOUT_OPAQUE));
                    modified.push(u);
                }
                None => modified.push(u),
            }
        }

        let mut dirs = Vec::new();
        for u in modified {
            let mut u_node = u.borrow_mut_node();
            if let Some(idx) = self.get_child_idx(&u.name) {
                // containerd's `mkparent` copies the lower directory's metadata into the
                // upperdir, so a synthesized parent keeps the lower directory and only its
                // children are overlaid. Over anything else the directory shadows the lower node.
                let keeps_lower = u_node.is_dir()
                    && u_node.inode.is_implicit_dir()
                    && self.children[idx].borrow_mut_node().is_dir();
                if !keeps_lower {
                    u_node.overlay = Overlay::UpperModification;
                    self.children[idx].node = u.node.clone();
                    if !u_node.is_dir() {
                        self.children[idx].children.clear();
                    }
                }
            } else {
                u_node.overlay = Overlay::UpperAddition;
                self.insert_child(Tree {
                    node: u.node.clone(),
                    name: u.name.clone(),
                    children: vec![],
                });
            }
            if u_node.is_dir() {
                dirs.push(u);
            }
        }
        for dir in dirs {
            if let Some(idx) = self.get_child_idx(&dir.name) {
                self.children[idx].merge_children(ctx, dir)?;
            } else {
                bail!("builder: can not find directory in merged tree");
            }
        }

        Ok(())
    }
}

pub struct MetadataTreeBuilder<'a> {
    rs: &'a RafsSuper,
    /// Directories already loaded: a directory reached twice means the bootstrap has a cycle.
    loaded_dirs: RefCell<HashSet<Inode>>,
}

impl<'a> MetadataTreeBuilder<'a> {
    fn new(rs: &'a RafsSuper) -> Self {
        Self {
            rs,
            loaded_dirs: RefCell::new(HashSet::new()),
        }
    }

    /// Load the subtrees below the directory `inode`, whose digest has been validated.
    fn load_children<T: ChunkDict, P: AsRef<Path>>(
        &self,
        inode: Arc<dyn RafsInodeExt>,
        parent: Option<P>,
        chunk_dict: &mut T,
    ) -> Result<Vec<Tree>> {
        if !inode.is_dir() {
            return Ok(Vec::new());
        }
        let ino = inode.ino();
        if !self.loaded_dirs.borrow_mut().insert(ino) {
            bail!("directory inode {} is reachable more than once", ino);
        }

        let parent_path = if let Some(parent) = parent {
            parent.as_ref().join(inode.name())
        } else {
            PathBuf::from("/")
        };

        let blobs = self.rs.superblock.get_blob_infos();
        let mut children = Vec::new();
        for child in inode.get_children()? {
            let dir = child.is_dir().then(|| child.clone());
            let name = child.name();
            // An untrusted name must not lead out of its directory.
            if Path::new(&name).file_name() != Some(name.as_os_str()) {
                bail!("directory inode {ino} has an entry with the invalid name {name:?}");
            }
            let child_path = parent_path.join(name);
            let child = Self::parse_node(self.rs, child, child_path)?;

            if child.is_reg() {
                for chunk in &child.chunks {
                    let blob_idx = chunk.inner.blob_index();
                    if let Some(blob) = blobs.get(blob_idx as usize) {
                        chunk_dict.add_chunk(chunk.inner.clone(), blob.digester());
                    }
                }
            }

            children.push((Tree::new(child), dir));
        }
        children.sort_unstable_by(|(a, _), (b, _)| a.name.cmp(&b.name));

        children
            .into_iter()
            .map(|(mut child, dir)| {
                if let Some(mut dir) = dir {
                    // A v5 child is not validated against its digest until fetched by number. For
                    // v6 that would only search the parent directory for the inode at hand.
                    if self.rs.meta.is_v5() {
                        dir = self.rs.get_extended_inode(dir.ino(), true)?;
                    }
                    child.children = self.load_children(dir, Some(&parent_path), chunk_dict)?;
                }
                Ok(child)
            })
            .collect()
    }

    /// Convert a `RafsInode` object to an in-memory `Node` object.
    pub fn parse_node(rs: &RafsSuper, inode: Arc<dyn RafsInodeExt>, path: PathBuf) -> Result<Node> {
        let chunks = if inode.is_reg() {
            let chunk_count = inode.get_chunk_count();
            let mut chunks = Vec::new();
            for i in 0..chunk_count {
                let cki = inode.get_chunk_info(i)?;
                chunks.push(NodeChunk {
                    source: ChunkSource::Parent,
                    inner: Arc::new(ChunkWrapper::from_chunk_info(cki)),
                });
            }
            chunks
        } else {
            Vec::new()
        };

        let symlink = if inode.is_symlink() {
            Some(inode.get_symlink()?)
        } else {
            None
        };

        let mut xattrs = RafsXAttrs::new();
        for name in inode.get_xattrs()? {
            let name = bytes_to_os_str(&name);
            let value = inode.get_xattr(name)?;
            xattrs.add(name.to_os_string(), value.unwrap_or_default())?;
        }

        // Nodes loaded from bootstrap will only be used as `Overlay::Lower`, so make `dev` invalid
        // to avoid breaking hardlink detecting logic.
        let src_dev = u64::MAX;
        let rdev = inode.rdev() as u64;
        let mut inode = InodeWrapper::from_inode_info(inode.clone());
        if u32::try_from(inode.ino()).is_ok_and(|nid| rs.implicit_dirs.binary_search(&nid).is_ok())
        {
            inode.set_implicit_dir(true);
        }
        let source = PathBuf::from("/");
        let target = Node::generate_target(&path, &source);
        let info = NodeInfo {
            explicit_uidgid: rs.meta.explicit_uidgid(),
            src_ino: inode.ino(),
            src_dev,
            rdev,
            path,
            source,
            target,
            // Serves only to insert new nodes into a tree, and `Node::name` works without it.
            // Large images have so many nodes that it would be a good part of the tree's memory.
            target_vec: Vec::new(),
            symlink,
            xattrs,
            v6_force_extended_inode: false,
        };

        Ok(Node {
            info: Arc::new(info),
            index: 0,
            layer_idx: 0,
            overlay: Overlay::Lower,
            inode,
            chunks,
            v6_offset: 0,
            v6_dirents: Vec::new(),
            v6_datalayout: 0,
            v6_compact_inode: false,
            v6_dirents_offset: 0,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nydus_rafs::metadata::RafsVersion;
    use nydus_storage::RAFS_DEFAULT_CHUNK_SIZE;
    use tempfile::TempDir;
    use vmm_sys_util::tempfile::TempFile;

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support xattrs")]
    fn test_set_lock_node() {
        let tmpdir = TempDir::new().unwrap();
        let tmpfile = TempFile::new_in(tmpdir.path()).unwrap();
        let node = Node::from_fs_object(
            RafsVersion::V6,
            tmpdir.path().to_path_buf(),
            tmpfile.as_path().to_path_buf(),
            Overlay::UpperAddition,
            RAFS_DEFAULT_CHUNK_SIZE as u32,
            0,
            true,
            false,
        )
        .unwrap();
        let mut tree = Tree::new(node);
        assert_eq!(tree.name, tmpfile.as_path().file_name().unwrap().as_bytes());
        let node1 = tree.borrow_mut_node();
        drop(node1);

        let tmpfile = TempFile::new_in(tmpdir.path()).unwrap();
        let node = Node::from_fs_object(
            RafsVersion::V6,
            tmpdir.path().to_path_buf(),
            tmpfile.as_path().to_path_buf(),
            Overlay::UpperAddition,
            RAFS_DEFAULT_CHUNK_SIZE as u32,
            0,
            true,
            false,
        )
        .unwrap();
        tree.set_node(node);
        let node2 = tree.borrow_mut_node();
        assert_eq!(node2.name(), tmpfile.as_path().file_name().unwrap());
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support xattrs")]
    fn test_merge_overlay_releases_upper_before_return() {
        let tmpdir = TempDir::new().unwrap();
        let tmpfile = TempFile::new_in(tmpdir.path()).unwrap();
        let fs_node = |path: &std::path::Path| {
            Node::from_fs_object(
                RafsVersion::V6,
                tmpdir.path().to_path_buf(),
                path.to_path_buf(),
                Overlay::UpperAddition,
                RAFS_DEFAULT_CHUNK_SIZE as u32,
                0,
                true,
                false,
            )
            .unwrap()
        };
        let mut lower = Tree::new(fs_node(tmpdir.path()));
        let mut upper = Tree::new(fs_node(tmpdir.path()));
        upper.insert_child(Tree::new(fs_node(tmpfile.as_path())));

        lower
            .merge_overaly(&BuildContext::default(), upper)
            .unwrap();

        // The merged tree shares the upper root and child nodes, so every handle the consumed upper
        // tree held must be released by the time `merge_overaly` returns: the merged tree is then
        // the only owner of each node. A handle kept alive past the call raises a count above 1.
        assert_eq!(Rc::strong_count(&lower.node), 1);
        assert_eq!(lower.children.len(), 1);
        assert_eq!(Rc::strong_count(&lower.children[0].node), 1);
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support xattrs")]
    fn test_walk_tree() {
        let tmpdir = TempDir::new().unwrap();
        let tmpfile = TempFile::new_in(tmpdir.path()).unwrap();
        let node = Node::from_fs_object(
            RafsVersion::V6,
            tmpdir.path().to_path_buf(),
            tmpfile.as_path().to_path_buf(),
            Overlay::UpperAddition,
            RAFS_DEFAULT_CHUNK_SIZE as u32,
            0,
            true,
            false,
        )
        .unwrap();
        let mut tree = Tree::new(node);

        let tmpfile2 = TempFile::new_in(tmpdir.path()).unwrap();
        let node = Node::from_fs_object(
            RafsVersion::V6,
            tmpdir.path().to_path_buf(),
            tmpfile2.as_path().to_path_buf(),
            Overlay::UpperAddition,
            RAFS_DEFAULT_CHUNK_SIZE as u32,
            0,
            true,
            false,
        )
        .unwrap();
        let tree2 = Tree::new(node);
        tree.insert_child(tree2);

        let tmpfile3 = TempFile::new_in(tmpdir.path()).unwrap();
        let node = Node::from_fs_object(
            RafsVersion::V6,
            tmpdir.path().to_path_buf(),
            tmpfile3.as_path().to_path_buf(),
            Overlay::UpperAddition,
            RAFS_DEFAULT_CHUNK_SIZE as u32,
            0,
            true,
            false,
        )
        .unwrap();
        let tree3 = Tree::new(node);
        tree.insert_child(tree3);

        let mut count = 0;
        tree.walk_bfs(true, &mut |_n| -> Result<()> {
            count += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(count, 3);

        let mut count = 0;
        tree.walk_bfs(false, &mut |_n| -> Result<()> {
            count += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(count, 2);

        let mut count = 0;
        tree.walk_bfs(true, &mut |_n| -> Result<()> {
            count += 1;
            bail!("test")
        })
        .unwrap_err();
        assert_eq!(count, 1);

        let idx = tree
            .get_child_idx(tmpfile2.as_path().file_name().unwrap().as_bytes())
            .unwrap();
        assert!(idx == 0 || idx == 1);
        let idx = tree
            .get_child_idx(tmpfile3.as_path().file_name().unwrap().as_bytes())
            .unwrap();
        assert!(idx == 0 || idx == 1);
    }

    /// A bootstrap whose root directory lists itself as a child must fail to load instead of
    /// recursing until the stack overflows, and so must one with a path for an entry name.
    #[test]
    fn test_from_bootstrap_rejects_corrupt_directories() {
        let root_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
        let fixture = PathBuf::from(root_dir).join("../tests/texture/bootstrap/rafs-v6-2.2.boot");
        let mut data = std::fs::read(&fixture).unwrap();
        let config = crate::test_config();
        let (rs, _) = RafsSuper::load_from_file(&fixture, config.clone(), false).unwrap();
        Tree::from_bootstrap(&rs, &mut ()).unwrap();

        // The root's dirent block starts with "." and "..", both pointing at the root
        // (RafsV6Dirent { e_nid: u64, e_nameoff: u16, e_file_type: u8, reserved: u8 }); the
        // dirent after them is the root's first child.
        let root_nid = rs.superblock.root_ino();
        let dirent = |nid: u64, nameoff: u16| -> Vec<u8> {
            let mut d = nid.to_le_bytes().to_vec();
            d.extend_from_slice(&nameoff.to_le_bytes());
            d.extend_from_slice(&[2, 0]);
            d
        };
        let pos = (1..=255u16)
            .find_map(|count| {
                let mut dots = dirent(root_nid, count * 12);
                dots.extend(dirent(root_nid, count * 12 + 1));
                data.windows(24).position(|w| w == dots)
            })
            .expect("root dirent block");
        let child = pos + 24;
        let load_err = |data: &[u8]| {
            let tmp = TempFile::new().unwrap();
            std::fs::write(tmp.as_path(), data).unwrap();
            let (rs, _) = RafsSuper::load_from_file(tmp.as_path(), config.clone(), false).unwrap();
            let Err(err) = Tree::from_bootstrap(&rs, &mut ()) else {
                panic!("a corrupt directory loaded");
            };
            err.to_string()
        };

        // The first child's name is an absolute path, which would replace its parent's.
        let name = pos + u16::from_le_bytes([data[child + 8], data[child + 9]]) as usize;
        let mut renamed = data.clone();
        renamed[name] = b'/';
        let err = load_err(&renamed);
        assert!(err.contains("invalid name"), "{err}");

        data[child..child + 8].copy_from_slice(&root_nid.to_le_bytes());
        let err = load_err(&data);
        assert!(err.contains("more than once"), "{err}");
    }
}
