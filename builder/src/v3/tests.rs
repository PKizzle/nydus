// Copyright 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::fs;
use std::io::{Cursor, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use nydus_utils::compress;
use sha2::{Digest, Sha256};
use tar::{EntryType, Header};
use tempfile::TempDir;

use super::*;
use crate::ArtifactStorage;

/// `len` bytes that do not compress and differ per `seed`.
pub(super) fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

#[derive(Default)]
struct Tar(Vec<u8>);

struct Entry<'a> {
    link: &'a str,
    mode: u32,
    ids: (u64, u64),
    dev: (u32, u32),
    data: &'a [u8],
    pax: &'a [(&'a str, &'a [u8])],
}

impl Default for Entry<'_> {
    fn default() -> Self {
        Entry {
            link: "",
            mode: 0o644,
            ids: (0, 0),
            dev: (0, 0),
            data: b"",
            pax: &[],
        }
    }
}

impl Tar {
    fn add(&mut self, name: &str, kind: EntryType, entry: Entry) -> &mut Self {
        let mut builder = tar::Builder::new(&mut self.0);
        builder
            .append_pax_extensions(entry.pax.iter().copied())
            .unwrap();
        let mut header = Header::new_ustar();
        header.set_entry_type(kind);
        header.set_mode(entry.mode);
        header.set_uid(entry.ids.0);
        header.set_gid(entry.ids.1);
        header.set_mtime(1000);
        header.set_size(entry.data.len() as u64);
        if !entry.link.is_empty() {
            header.set_link_name(entry.link).unwrap();
        }
        header.set_device_major(entry.dev.0).unwrap();
        header.set_device_minor(entry.dev.1).unwrap();
        builder
            .append_data(&mut header, name, Cursor::new(entry.data))
            .unwrap();
        // Dropping the builder would write the end-of-archive marker.
        std::mem::forget(builder);
        self
    }

    fn file(&mut self, name: &str, data: &[u8]) -> &mut Self {
        self.add(
            name,
            EntryType::Regular,
            Entry {
                data,
                ..Default::default()
            },
        )
    }

    fn dir(&mut self, name: &str, mode: u32) -> &mut Self {
        self.add(
            name,
            EntryType::Directory,
            Entry {
                mode,
                ..Default::default()
            },
        )
    }

    fn finish(&self) -> Vec<u8> {
        [self.0.as_slice(), &[0; 1024]].concat()
    }
}

/// Builds the layer in `source` into `dir` and returns the path of its blob.
fn build(dir: &Path, source: &[u8], compressor: compress::Algorithm) -> PathBuf {
    let tar = dir.join("layer.tar");
    fs::write(&tar, source).unwrap();
    let mut ctx = context(dir, &tar, ConversionType::TargzToRafs);
    ctx.compressor = compressor;
    let output = build_layer(&mut ctx, None).unwrap();
    dir.join(&output.blobs[0])
}

fn context(dir: &Path, source: &Path, conversion_type: ConversionType) -> BuildContext {
    let mut ctx = BuildContext {
        conversion_type,
        source_path: source.to_path_buf(),
        blob_storage: Some(ArtifactStorage::FileDir((dir.to_path_buf(), String::new()))),
        ..Default::default()
    };
    ctx.set_chunk_size(DEFAULT_CHUNK_SIZE);
    ctx
}

fn merge_all(dir: &Path, layers: &[PathBuf]) -> Vec<u8> {
    let path = dir.join("merged");
    merge(layers, None, ArtifactStorage::SingleFile(path.clone())).unwrap();
    check(&path, Some(dir)).unwrap();
    fs::read(path).unwrap()
}

/// One line per path: everything a user of the filesystem sees but the data.
fn list(bootstrap: &[u8]) -> BTreeMap<String, String> {
    let image = reader::parse(bootstrap, 0).unwrap();
    let mut lines = BTreeMap::new();
    image
        .tree
        .walk_dfs_pre(&mut |entry| {
            let node = entry.borrow_mut_node();
            let xattrs: Vec<_> = node
                .info
                .xattrs
                .iter()
                .map(|(name, value)| {
                    format!("{}={}", name.display(), String::from_utf8_lossy(value))
                })
                .collect();
            lines.insert(
                node.target().display().to_string(),
                format!(
                    "{:o} {}:{} n{} s{} r{:#x} t{}.{} {} {}",
                    node.inode.mode(),
                    node.inode.uid(),
                    node.inode.gid(),
                    node.inode.nlink(),
                    if node.is_dir() { 0 } else { node.inode.size() },
                    node.inode.rdev(),
                    node.inode.mtime(),
                    node.inode.mtime_nsec(),
                    node.info
                        .symlink
                        .as_ref()
                        .map(|s| s.len().to_string())
                        .unwrap_or_default(),
                    xattrs.join(",")
                ),
            );
            Ok(())
        })
        .unwrap();
    lines
}

fn corner_cases() -> Vec<u8> {
    let long_target = "t/".repeat(1000) + "end";
    let mut tar = Tar::default();
    tar.dir("etc/", 0o1750)
        .file("etc/empty", b"")
        .file("etc/a", b"content")
        .add(
            "etc/b",
            EntryType::Link,
            Entry {
                link: "etc/a",
                ..Default::default()
            },
        )
        .add(
            "link",
            EntryType::Symlink,
            Entry {
                link: "etc/a",
                mode: 0o777,
                ..Default::default()
            },
        )
        .add(
            "link2",
            EntryType::Link,
            Entry {
                link: "link",
                mode: 0o777,
                ..Default::default()
            },
        )
        .add(
            "longlink",
            EntryType::Symlink,
            Entry {
                mode: 0o777,
                link: "x",
                pax: &[("linkpath", long_target.as_bytes())],
                ..Default::default()
            },
        )
        .add(
            "null",
            EntryType::Char,
            Entry {
                mode: 0o666,
                dev: (1, 3),
                ..Default::default()
            },
        )
        .add("fifo", EntryType::Fifo, Entry::default())
        .add(
            "owned",
            EntryType::Regular,
            Entry {
                ids: (70000, 70001),
                data: b"x",
                pax: &[
                    ("mtime", b"5.123456789123"),
                    ("SCHILY.xattr.user.k", b"v"),
                    ("SCHILY.xattr.trusted.overlay.opaque", b"y"),
                ],
                ..Default::default()
            },
        )
        .add(
            "ancient",
            EntryType::Regular,
            Entry {
                pax: &[("mtime", b"-1.5")],
                ..Default::default()
            },
        )
        .file("-before-the-dots", b"1")
        .file("sparse", &[vec![0; 2 << 20], noise(5000, 1)].concat())
        .file("no/parent/entry", b"1")
        .file(&"n".repeat(100), b"1");
    for i in 0..600 {
        tar.file(&format!("many/{i:04}-{}", "y".repeat(i % 80)), b"1");
    }
    tar.finish()
}

#[test]
fn corner_cases_keep_their_metadata() {
    let dir = TempDir::new().unwrap();
    let blob = build(dir.path(), &corner_cases(), compress::Algorithm::Zstd);
    check(&blob, None).unwrap();
    let bootstrap = reader::read_layer(&blob).unwrap().bootstrap;
    let files = list(&bootstrap);
    let expected = [
        ("/", "40755 0:0 n5 s0 r0x0 t0.0  "),
        ("/etc", "41750 0:0 n2 s0 r0x0 t1000.0  "),
        ("/etc/empty", "100644 0:0 n1 s0 r0x0 t1000.0  "),
        ("/etc/a", "100644 0:0 n2 s7 r0x0 t1000.0  "),
        ("/etc/b", "100644 0:0 n2 s7 r0x0 t1000.0  "),
        ("/link", "120777 0:0 n2 s5 r0x0 t1000.0 5 "),
        ("/link2", "120777 0:0 n2 s5 r0x0 t1000.0 5 "),
        ("/longlink", "120777 0:0 n1 s2003 r0x0 t1000.0 2003 "),
        ("/null", "20666 0:0 n1 s0 r0x103 t1000.0  "),
        ("/fifo", "10644 0:0 n1 s0 r0x0 t1000.0  "),
        (
            "/owned",
            "100644 70000:70001 n1 s1 r0x0 t5.123456789  user.k=v",
        ),
        ("/ancient", "100644 0:0 n1 s0 r0x0 t0.0  "),
        ("/-before-the-dots", "100644 0:0 n1 s1 r0x0 t1000.0  "),
        ("/sparse", "100644 0:0 n1 s2102152 r0x0 t1000.0  "),
        ("/no", "40755 0:0 n3 s0 r0x0 t0.0  "),
    ];
    for (path, line) in expected {
        assert_eq!(files[path], line, "{path}");
    }
    assert_eq!(files.len(), 619);
}

/// Unpacks the blob or bootstrap at `path` and builds the result again, into a directory of its own.
fn rebuild(path: &Path, blobs: Option<&Path>) -> (TempDir, Vec<u8>) {
    let dir = TempDir::new().unwrap();
    let tar = dir.path().join("unpacked.tar");
    unpack(path, blobs, &tar, None).unwrap();
    let source = fs::read(&tar).unwrap();
    // The size the limit is held against is exact.
    let size = source.len() as u64;
    unpack(path, blobs, &tar, Some(size)).unwrap();
    let err = unpack(path, blobs, &tar, Some(size - 1)).unwrap_err();
    let err = format!("{err:#}");
    assert!(
        err.contains(&format!("declares up to {size} bytes")),
        "{err}"
    );
    let blob = build(dir.path(), &source, compress::Algorithm::Zstd);
    let bootstrap = reader::read_layer(&blob).unwrap().bootstrap;
    (dir, bootstrap)
}

/// The data of the files of a layer, by path.
fn contents(tar: &[u8]) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut archive = tar::Archive::new(tar);
    let files = archive.entries().unwrap().map(|entry| {
        let mut entry = entry.unwrap();
        let mut data = Vec::new();
        entry.read_to_end(&mut data).unwrap();
        (entry.path().unwrap().into_owned(), data)
    });
    files.filter(|(_, data)| !data.is_empty()).collect()
}

#[test]
fn a_layer_unpacks_to_what_it_was_built_from() {
    let dir = TempDir::new().unwrap();
    let source = corner_cases();
    for compressor in [compress::Algorithm::Zstd, compress::Algorithm::None] {
        let blob = build(dir.path(), &source, compressor);
        let (unpacked, bootstrap) = rebuild(&blob, None);
        assert_eq!(
            list(&reader::read_layer(&blob).unwrap().bootstrap),
            list(&bootstrap)
        );
        let tar = fs::read(unpacked.path().join("unpacked.tar")).unwrap();
        assert_eq!(contents(&source), contents(&tar));
    }

    let blob = build(dir.path(), &source, compress::Algorithm::Zstd);
    let mut damaged = fs::read(&blob).unwrap();
    damaged[100] ^= 1;
    fs::write(&blob, damaged).unwrap();
    let out = dir.path().join("out.tar");
    unpack(&blob, None, &out, None).unwrap_err();
    assert!(!out.exists(), "damage is found before anything is written");
}

#[test]
fn unpacked_layers_apply_like_the_original_ones() {
    let dir = TempDir::new().unwrap();
    let mut lower = Tar::default();
    lower
        .dir("d/", 0o700)
        .file("d/gone", b"1")
        .file("opaque/hidden", b"1")
        .file("swap", b"old");
    let mut upper = Tar::default();
    upper
        .file("d/.wh.gone", b"")
        // No entry for `d`: it keeps the mode of the lower layer.
        .file("d/new", b"2")
        .file("opaque/.wh..wh..opq", b"")
        .file("opaque/shown", b"2")
        .file("swap", b"new");
    let layers =
        [&lower, &upper].map(|tar| build(dir.path(), &tar.finish(), compress::Algorithm::Zstd));
    let merged = list(&merge_all(dir.path(), &layers));
    assert!(merged["/d"].starts_with("40700 "), "{merged:?}");
    assert!(!merged.contains_key("/d/gone") && !merged.contains_key("/opaque/hidden"));

    let again = TempDir::new().unwrap();
    let rebuilt = layers.each_ref().map(|layer| {
        let tar = again.path().join("unpacked.tar");
        unpack(layer, None, &tar, None).unwrap();
        let tar = fs::read(tar).unwrap();
        build(again.path(), &tar, compress::Algorithm::Zstd)
    });
    assert_eq!(merged, list(&merge_all(again.path(), &rebuilt)));

    // The merged image is one layer with the same files.
    let bootstrap = dir.path().join("merged");
    let (_dir, flat) = rebuild(&bootstrap, Some(dir.path()));
    assert_eq!(merged, list(&flat));
    let out = dir.path().join("out.tar");
    let err = unpack(&bootstrap, None, &out, None).unwrap_err();
    assert!(
        format!("{err:#}").contains("--blob-dir is required"),
        "{err:#}"
    );
}

/// The reference implementation (dragonflyoss/nydus v3.0.1) writes this bootstrap for the same
/// tar: `nydus build --source-type tar --compressor none`.
#[test]
fn the_bootstrap_equals_that_of_the_reference_implementation() {
    let dir = TempDir::new().unwrap();
    let blob = build(dir.path(), &corner_cases(), compress::Algorithm::None);
    let layer = reader::read_layer(&blob).unwrap();
    assert_eq!(
        hex::encode(Sha256::digest(&layer.bootstrap)),
        "371a46a50b07c9f5841b23b114f461e6d7b33173069b64abff16bb6d4bd45528"
    );
}

#[test]
fn the_same_input_gives_the_same_blob() {
    let source = corner_cases();
    let gzip = stored_gzip(&source);
    let zstd = zstd::encode_all(source.as_slice(), 0).unwrap();
    let digests: Vec<_> = [source.as_slice(), &source, &gzip, &zstd]
        .into_iter()
        .map(|source| {
            let dir = TempDir::new().unwrap();
            build(dir.path(), source, compress::Algorithm::Zstd)
                .file_name()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert!(digests.iter().all(|d| *d == digests[0]), "{digests:?}");
}

/// A gzip member of stored blocks, which needs no compressor.
fn stored_gzip(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255];
    let mut blocks = data.chunks(0xffff).peekable();
    while let Some(block) = blocks.next() {
        out.push(u8::from(blocks.peek().is_none()));
        let len = block.len() as u16;
        out.extend(len.to_le_bytes());
        out.extend((!len).to_le_bytes());
        out.extend(block);
    }
    let mut crc = !0u32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & (crc & 1).wrapping_neg());
        }
    }
    out.extend((!crc).to_le_bytes());
    out.extend((data.len() as u32).to_le_bytes());
    out
}

#[test]
fn merge_applies_layers_as_containerd_does() {
    let dir = TempDir::new().unwrap();
    let large = noise(3 << 20, 9);
    let lower = Tar::default()
        .dir("keep/", 0o700)
        .file("keep/a", b"1")
        .dir("opaque/", 0o711)
        .file("opaque/hidden", b"1")
        .file("gone", b"1")
        .dir("replaced/", 0o755)
        .file("replaced/x", b"1")
        .file("big", &large)
        .file("first", b"1")
        .add(
            "second",
            EntryType::Link,
            Entry {
                link: "first",
                ..Default::default()
            },
        )
        .file(".wh.nothing", b"")
        .finish();
    let upper = Tar::default()
        // `keep` has no entry here, so it keeps its mode.
        .file("keep/b", b"2")
        .file("opaque/.wh..wh..opq", b"")
        .file("opaque/shown", b"2")
        .file(".wh.gone", b"")
        .file("replaced", b"2")
        .file("big-again", &large)
        .file("first", b"2")
        .finish();
    let layers = [&lower, &upper].map(|l| build(dir.path(), l, compress::Algorithm::Zstd));
    let bootstrap = merge_all(dir.path(), &layers);

    let files = list(&bootstrap);
    let names: Vec<_> = files.keys().map(String::as_str).collect();
    assert_eq!(
        names,
        [
            "/",
            "/big",
            "/big-again",
            "/first",
            "/keep",
            "/keep/a",
            "/keep/b",
            "/opaque",
            "/opaque/shown",
            "/replaced",
            "/second"
        ]
    );
    assert!(files["/keep"].starts_with("40700 "));
    assert!(files["/opaque"].starts_with("40711 "));
    assert!(files["/replaced"].starts_with("100644 "));
    assert!(files["/second"].contains(" n1 "), "{}", files["/second"]);

    let image = reader::parse(&bootstrap, 0).unwrap();
    let chunks = |name| {
        let tree = image.tree.get_node(Path::new(name)).unwrap();
        tree.borrow_mut_node().v3_chunks.addrs.clone()
    };
    // The large chunk is read from the lower blob, the 1 MiB rest is below the size of a group.
    assert_eq!(chunks("/big")[0], chunks("/big-again")[0]);
    assert_eq!(chunks("/big-again")[1].device_id, 2);
    assert_eq!(image.prefetch, [1, 2]);
    assert!(
        !image
            .tree
            .get_node(Path::new("/keep"))
            .unwrap()
            .borrow_mut_node()
            .inode
            .is_implicit_dir()
    );

    // A layer used twice is one device.
    let twice = [&layers[0], &layers[1], &layers[0]].map(Clone::clone);
    let bootstrap = merge_all(dir.path(), &twice);
    assert_eq!(reader::parse(&bootstrap, 0).unwrap().devices.len(), 2);
}

#[test]
fn merge_wants_blobs_named_by_their_digest() {
    let dir = TempDir::new().unwrap();
    let blob = build(dir.path(), &corner_cases(), compress::Algorithm::Zstd);
    let id = blob.file_name().unwrap().to_str().unwrap().to_string();
    let other = dir.path().join("blob");
    fs::copy(&blob, &other).unwrap();
    let target = || ArtifactStorage::SingleFile(dir.path().join("out"));
    assert!(merge(std::slice::from_ref(&other), None, target()).is_err());
    let output = merge(&[other], Some(std::slice::from_ref(&id)), target()).unwrap();
    assert_eq!(output.blobs, [id]);
}

#[test]
fn a_directory_builds_the_same_blob_whenever_it_was_made() {
    let mut ids = Vec::new();
    for mode in [0o700, 0o755] {
        let source = TempDir::new().unwrap();
        let root = source.path();
        fs::write(root.join("a"), b"1").unwrap();
        fs::hard_link(root.join("a"), root.join("b")).unwrap();
        fs::write(root.join(".wh.c"), b"").unwrap();
        std::os::unix::fs::symlink("a", root.join("l")).unwrap();
        for name in ["a", ".wh.c", "l"] {
            nix::sys::stat::utimensat(
                nix::fcntl::AT_FDCWD,
                &root.join(name),
                &nix::sys::time::TimeSpec::new(7, 8),
                &nix::sys::time::TimeSpec::new(7, 8),
                nix::sys::stat::UtimensatFlags::NoFollowSymlink,
            )
            .unwrap();
        }
        fs::set_permissions(root, fs::Permissions::from_mode(mode)).unwrap();

        let dir = TempDir::new().unwrap();
        let mut ctx = context(dir.path(), root, ConversionType::DirectoryToRafs);
        let output = build_layer(&mut ctx, None).unwrap();
        let blob = dir.path().join(&output.blobs[0]);
        check(&blob, None).unwrap();
        let files = list(&reader::read_layer(&blob).unwrap().bootstrap);
        let uid = fs::metadata(root).unwrap().uid();
        assert!(
            files["/"].starts_with(&format!("40755 {uid}:")),
            "{files:?}"
        );
        assert!(files["/a"].contains(" n2 s1 r0x0 t7.8 "), "{files:?}");
        assert_eq!(files["/a"], files["/b"]);
        assert!(files.contains_key("/.wh.c"));
        ids.push(output.blobs);
    }
    assert_eq!(ids[0], ids[1]);
}

#[test]
fn check_finds_damaged_data() {
    let dir = TempDir::new().unwrap();
    let blob = build(dir.path(), &corner_cases(), compress::Algorithm::None);
    let good = fs::read(&blob).unwrap();
    let merged = dir.path().join("merged");
    merge_all(dir.path(), std::slice::from_ref(&blob));
    assert!(check(&merged, None).unwrap().blobs[0].verified.is_none());

    let footer = nydus_format::blob::BlobFooter::from_blob_path(&blob).unwrap();
    let regions = [
        0,
        footer.bootstrap_offset(),
        footer.blob_metadata_offset() + 60,
        good.len() as u64 - 4000,
    ];
    for at in regions {
        let mut bad = good.clone();
        bad[at as usize] ^= 1;
        fs::write(&blob, &bad).unwrap();
        assert!(check(&blob, None).is_err(), "byte {at}");
        assert!(check(&merged, Some(dir.path())).is_err(), "byte {at}");
        // Without a digest for a name the regions still vouch for each other.
        let renamed = dir.path().join("renamed");
        fs::write(&renamed, &bad).unwrap();
        assert!(check(&renamed, None).is_err(), "byte {at}");
    }
    fs::remove_file(&blob).unwrap();
    assert!(check(&merged, Some(dir.path())).is_err());
}

#[test]
fn a_prefetch_list_becomes_a_blob_of_copies() {
    let dir = TempDir::new().unwrap();
    let large = noise(5 << 20, 3);
    let lower = Tar::default().file("big", &large).file("a", b"1").finish();
    let upper = Tar::default().file("b", b"2").finish();
    let layers = [&lower, &upper].map(|l| build(dir.path(), l, compress::Algorithm::Zstd));
    merge_all(dir.path(), &layers);

    let list = dir.path().join("list");
    let files = r#"{"version":"v1","files":[{"path":"/b"},{"path":"/missing"},
        {"path":"/big","ranges":[[4194304,1]]},{"path":"/big","ranges":[[10,1],[11,0]]}]}"#;
    fs::write(&list, files).unwrap();
    let config = nydus_api::LocalFsConfig {
        dir: dir.path().display().to_string(),
        ..Default::default()
    };
    let backend = nydus_storage::backend::localfs::LocalFs::new(&config, Some("test")).unwrap();
    let optimized = dir.path().join("optimized");
    let output = optimize(
        &dir.path().join("merged"),
        &crate::generate_prefetch_file_info(&list).unwrap(),
        &backend,
        ArtifactStorage::FileDir((dir.path().to_path_buf(), String::new())),
        ArtifactStorage::SingleFile(optimized.clone()),
    )
    .unwrap();
    assert_eq!(output.blobs.len(), 3);
    let blob = dir.path().join(&output.blobs[2]);
    let metadata = nydus_format::blob::BlobMetadata::from_blob_path(&blob)
        .unwrap()
        .unwrap();
    let copies: Vec<_> = metadata
        .chunk_groups()
        .map(|group| {
            let from = group.redirect().unwrap();
            (from.source_blob_index(), from.source_chunk_group_index())
        })
        .collect();
    // `/b` from the upper layer, then the third and the first chunk of `/big`. Its last chunk
    // shares a group with `/a`, behind the two whole ones.
    assert_eq!(copies, [(2, 0), (1, 2), (1, 0)]);

    let report = check(&optimized, Some(dir.path())).unwrap();
    assert_eq!(report.blobs.len(), 3);
    check(&blob, None).unwrap();
    let image = reader::parse(&fs::read(&optimized).unwrap(), 0).unwrap();
    assert_eq!(image.prefetch, [3, 1, 2]);
    // The list read back names whole chunks, and `/a` for the data next to that of `/big`.
    assert_eq!(
        prefetch_list(&optimized, dir.path()).unwrap(),
        [
            (PathBuf::from("/b"), vec![[0, 1]]),
            (PathBuf::from("/a"), vec![[0, 1]]),
            (
                PathBuf::from("/big"),
                vec![[0, 2 << 20], [4 << 20, 1 << 20]]
            ),
        ]
    );
    assert_eq!(
        self::list(&fs::read(&optimized).unwrap()),
        self::list(&fs::read(dir.path().join("merged")).unwrap())
    );
}

/// Whatever a bootstrap holds, reading it ends in an image or an error.
#[test]
fn damaged_bootstraps_never_panic() {
    let dir = TempDir::new().unwrap();
    let mut tar = Tar::default();
    for i in 0..40 {
        tar.file(&format!("d/{i}"), &[i]);
    }
    let blob = build(dir.path(), &tar.finish(), compress::Algorithm::Zstd);
    let source = corner_cases();
    let layers = [blob, build(dir.path(), &source, compress::Algorithm::Zstd)];
    let mut refused = 0;
    for layer in &layers {
        let good = reader::read_layer(layer).unwrap().bootstrap;
        reader::parse(&good, 0).unwrap();
        for len in [0, 1023, 1024, 1151, 1280, 4095, 4096, good.len() - 1] {
            assert!(reader::parse(&good[..len], 0).is_err(), "{len} bytes");
        }
        let used = good.iter().rposition(|&b| b != 0).unwrap();
        let random = noise(16 * 4000, 5);
        for step in random.chunks(16) {
            let number = |at: usize| u32::from_le_bytes(step[at..at + 4].try_into().unwrap());
            let mut bad = good.clone();
            // Half of the damage goes to the superblock, the device table and the first inodes.
            let span = if step[0] & 1 == 0 { 512 } else { used - 1024 };
            for i in 0..usize::from(step[1] % 3) + 1 {
                let at = 1024 + (number(4) as usize).wrapping_mul(i + 1) % span;
                bad[at] = match step[2] % 4 {
                    0 => 0,
                    1 => 0xff,
                    2 => bad[at] ^ (1 << (step[3] % 8)),
                    _ => step[8 + i],
                };
            }
            bootstrap::write_checksum(&mut bad);
            refused += u32::from(reader::parse(&bad, 0).is_err());
        }
    }
    // The damage reaches the parser: it is refused for more than its checksum.
    assert!(refused > 1000, "{refused}");
}

#[test]
fn directory_loops_and_shared_directories_are_refused() {
    let dir = TempDir::new().unwrap();
    let tar = Tar::default()
        .dir("a/", 0o755)
        .dir("a/b/", 0o755)
        .dir("c/", 0o755)
        .finish();
    let blob = build(dir.path(), &tar, compress::Algorithm::Zstd);
    let good = reader::read_layer(&blob).unwrap().bootstrap;
    let nid = |path: &str| {
        let image = reader::parse(&good, 0).unwrap();
        image
            .tree
            .get_node(Path::new(path))
            .unwrap()
            .borrow_mut_node()
            .inode
            .ino()
    };
    let (a, b, c) = (nid("/a"), nid("/a/b"), nid("/c"));
    // Each inode number occurs in one entry of the parent, and in `.` and `..` entries.
    for (from, to) in [(b, a), (b, c), (c, a)] {
        let mut bad = good.clone();
        let from = from.to_le_bytes();
        let mut hits = 0;
        for at in (4096..bad.len() - 12).step_by(4) {
            if bad[at..at + 8] == from {
                bad[at..at + 8].copy_from_slice(&to.to_le_bytes());
                hits += 1;
            }
        }
        assert!(hits > 0);
        assert!(reader::parse(&bad, 0).is_err());
    }
}

#[test]
fn the_format_is_recognised() {
    let dir = TempDir::new().unwrap();
    let blob = build(dir.path(), &corner_cases(), compress::Algorithm::Zstd);
    merge_all(dir.path(), std::slice::from_ref(&blob));
    assert!(is_v3(&blob).unwrap());
    assert!(is_v3(&dir.path().join("merged")).unwrap());
    let mut other = fs::File::create(dir.path().join("other")).unwrap();
    assert!(!is_v3(&dir.path().join("other")).unwrap());
    other.write_all(&[7; 10000]).unwrap();
    assert!(!is_v3(&dir.path().join("other")).unwrap());
}
