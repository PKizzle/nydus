// Copyright (C) 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: (Apache-2.0 AND BSD-3-Clause)

//! Root-only tests of the production mount paths: each starts its daemon the way
//! the gRPC `Prepare`/`Mounts` handlers do and reads file data back through the
//! kernel mount. The `misc/fanotify/*.sh` scripts build their inputs and run them.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd};

use sha2::{Digest, Sha256};

use super::*;
use crate::auto_accel_oci::{OciManifestInputs, build_oci_manifest};
use crate::auto_accel_sidecar::SidecarLocator;
use crate::auto_accel_sidecar::test_support::pull_into;
use crate::auto_zran::{
    AUTO_ACCEL_MANIFEST_VERSION, AutoAccelDescriptor, AutoAccelLayerDescriptor, AutoAccelManifest,
    OciConfigRootfs, auto_accel_image_name,
};
use crate::config::{ContainerdConfig, ErofsInodeShare, PeerMirrorConfig, RegistryBackendConfig};
use crate::content_store::ContentStoreClient;
use crate::local_accel::{self, LocalAccelConfig, NodeLocalArtifact, SchedClass, SourceLayer};
use crate::peer_mirror::test_support::{Reply, serve};

fn e2e_root() -> PathBuf {
    PathBuf::from(std::env::var("NYDUS_E2E_ROOT").expect("NYDUS_E2E_ROOT unset"))
}

fn nydus_image() -> PathBuf {
    PathBuf::from(std::env::var("NYDUS_IMAGE").expect("NYDUS_IMAGE unset"))
}

/// Whether the daemon mounted at `mountpoint` serves its image through the node view.
fn serves_node_view(mountpoint: &Path) -> bool {
    mountpoint
        .with_file_name("stage")
        .join(VIEW_SOURCE_RECORD)
        .is_file()
}

fn file_sha256(path: &Path) -> String {
    hex::encode(Sha256::digest(fs::read(path).unwrap()))
}

/// Relative paths of every regular file under `dir`.
fn regular_files(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in fs::read_dir(&d).unwrap() {
            let entry = entry.unwrap();
            let ft = entry.file_type().unwrap();
            if ft.is_dir() {
                stack.push(entry.path());
            } else if ft.is_file() {
                files.push(entry.path().strip_prefix(dir).unwrap().to_path_buf());
            }
        }
    }
    files
}

/// Assert the mount holds exactly the regular files of `expected`, with the same bytes.
/// Files are read in reverse path order, so the last member of a layer is read before
/// the ones behind it.
fn assert_same_files(expected: &Path, mountpoint: &Path) {
    let mut want = regular_files(expected);
    want.sort();
    want.reverse();
    assert!(!want.is_empty(), "no files under {}", expected.display());
    let mut got = regular_files(mountpoint);
    got.sort();
    got.reverse();
    assert_eq!(got, want, "file list of {}", mountpoint.display());
    for rel in &want {
        let data = fs::read(mountpoint.join(rel))
            .unwrap_or_else(|e| panic!("read {}: {e}", rel.display()));
        assert!(
            data == fs::read(expected.join(rel)).unwrap(),
            "content of {} differs from the source",
            rel.display()
        );
    }
}

/// Credentials a [`MockRegistry`] requires, the way OCI registries ask for them.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RegistryAuth {
    /// Anonymous pulls.
    None,
    /// `401` with `WWW-Authenticate: Basic`; blobs need `Authorization: Basic <auth>`.
    Basic,
    /// `401` with a `Bearer realm=…,service=…,scope=…` challenge; the realm hands out
    /// [`E2E_TOKEN`] for `Authorization: Basic <auth>`, and blobs need
    /// `Authorization: Bearer <token>`.
    Bearer,
}

/// The base64 `user:password` the mock registries accept (`e2e-user:e2e-Pa55word-SECRET`).
const E2E_AUTH: &str = "ZTJlLXVzZXI6ZTJlLVBhNTV3b3JkLVNFQ1JFVA==";
/// The password inside [`E2E_AUTH`], which must never reach a log or a file on disk.
const E2E_PASSWORD: &str = "e2e-Pa55word-SECRET";
/// The bearer token the mock realm hands out, which must never reach a log or a file either.
const E2E_TOKEN: &str = "e2e-bearer-TOKEN-7f3a9c";

/// A plain-HTTP OCI registry that serves `GET`/`HEAD /v2/<repo>/blobs/sha256:<id>` from
/// `<dir>/<id>`, honouring `Range`, behind `auth`.
struct MockRegistry {
    addr: String,
    /// Blob requests answered with data.
    served: std::sync::atomic::AtomicUsize,
    /// Blob requests refused with `401`.
    refused: std::sync::atomic::AtomicUsize,
    /// Tokens the realm handed out.
    tokens: std::sync::atomic::AtomicUsize,
    /// Method and range of every served blob request, in order.
    log: std::sync::Mutex<Vec<String>>,
    /// While write-locked, reads of [`LARGE_READ`] bytes or more are logged but not answered.
    hold: std::sync::RwLock<()>,
}

impl MockRegistry {
    fn served(&self) -> usize {
        self.served.load(Ordering::SeqCst)
    }
}

/// Start a [`MockRegistry`] on a free local port.
fn serve_registry(dir: PathBuf, auth: RegistryAuth) -> Arc<MockRegistry> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let registry = Arc::new(MockRegistry {
        addr: listener.local_addr().unwrap().to_string(),
        served: Default::default(),
        refused: Default::default(),
        tokens: Default::default(),
        log: Default::default(),
        hold: Default::default(),
    });
    let shared = registry.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let (dir, registry) = (dir.clone(), shared.clone());
            std::thread::spawn(move || {
                let _ = serve_registry_request(stream, &dir, auth, &registry);
            });
        }
    });
    registry
}

/// The size from which [`MockRegistry::hold`] holds a read back.
const LARGE_READ: u64 = 512 << 10;

/// An anonymous [`MockRegistry`]; returns the `host:port` it listens on.
fn serve_blobs(dir: PathBuf) -> String {
    serve_registry(dir, RegistryAuth::None).addr.clone()
}

fn serve_registry_request(
    stream: TcpStream,
    dir: &Path,
    auth: RegistryAuth,
    registry: &MockRegistry,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut out = stream;
    let mut request = String::new();
    reader.read_line(&mut request)?;
    let mut range = None;
    let mut authorization = String::new();
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 || line == "\r\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            let value = value.trim().to_string();
            if name.eq_ignore_ascii_case("range") {
                range = Some(value);
            } else if name.eq_ignore_ascii_case("authorization") {
                authorization = value;
            } else if name.eq_ignore_ascii_case("content-length") {
                content_length = value.parse().unwrap_or(0);
            }
        }
    }
    // The token request's form body; read so closing the socket cannot reset the reply.
    let mut body = vec![0u8; content_length];
    reader.read_exact(&mut body)?;
    let mut parts = request.split_whitespace();
    let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let basic = format!("Basic {E2E_AUTH}");

    if path.starts_with("/token") {
        if authorization != basic {
            return out.write_all(
                b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        }
        registry.tokens.fetch_add(1, Ordering::SeqCst);
        let token = format!("{{\"token\":\"{E2E_TOKEN}\",\"expires_in\":300}}");
        return out.write_all(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{token}",
                token.len()
            )
            .as_bytes(),
        );
    }

    let challenge = match auth {
        RegistryAuth::None => None,
        RegistryAuth::Basic => (authorization != basic).then(|| "Basic realm=\"e2e\"".to_string()),
        RegistryAuth::Bearer => (authorization != format!("Bearer {E2E_TOKEN}")).then(|| {
            let repo = path
                .strip_prefix("/v2/")
                .and_then(|p| p.split_once("/blobs/"))
                .map_or("", |(repo, _)| repo);
            format!(
                "Bearer realm=\"http://{}/token\",service=\"e2e-registry\",\
                 scope=\"repository:{repo}:pull\"",
                registry.addr
            )
        }),
    };
    if let Some(challenge) = challenge {
        registry.refused.fetch_add(1, Ordering::SeqCst);
        return out.write_all(
            format!(
                "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: {challenge}\r\n\
                 Content-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        );
    }

    let file = path
        .rsplit_once("/blobs/sha256:")
        .map(|(_, id)| dir.join(id))
        .filter(|p| p.is_file());
    let Some(file) = file else {
        return out.write_all(
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
    };
    registry
        .log
        .lock()
        .unwrap()
        .push(format!("{method} {}", range.as_deref().unwrap_or("-")));
    registry.served.fetch_add(1, Ordering::SeqCst);
    let size = fs::metadata(&file)?.len();
    let (status, start, end) = match range.as_deref().and_then(|r| r.strip_prefix("bytes=")) {
        Some(r) => {
            let (a, b) = r.split_once('-').unwrap();
            let start: u64 = a.parse().unwrap();
            let end = if b.is_empty() {
                size - 1
            } else {
                b.parse::<u64>().unwrap().min(size - 1)
            };
            ("206 Partial Content", start, end)
        }
        None => ("200 OK", 0, size - 1),
    };
    let len = end + 1 - start;
    if method != "HEAD" && len >= LARGE_READ {
        drop(registry.hold.read().unwrap());
    }
    let mut head = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {len}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n"
    );
    if status.starts_with("206") {
        head.push_str(&format!("Content-Range: bytes {start}-{end}/{size}\r\n"));
    }
    head.push_str("\r\n");
    out.write_all(head.as_bytes())?;
    if method != "HEAD" {
        let mut f = fs::File::open(&file)?;
        f.seek(SeekFrom::Start(start))?;
        std::io::copy(&mut f.take(len), &mut out)?;
    }
    out.flush()
}

/// The referrer path: an image whose bootstrap came from a referrer artifact is served
/// through `ensure_instance` with the fanotify driver selected, mounted as EROFS with its
/// data blobs fetched on demand from a registry, and every file reads back with the
/// source bytes.
/// `NYDUS_E2E_ROOT` holds `src/` (the source tree), `bootstrap` and `blobs/<blob id>`;
/// `NYDUS_IMAGE` is the `nydus-image` binary that builds the node view.
#[test]
#[ignore = "needs root, Linux >= 6.14 and an ext4 work dir; run misc/fanotify/b4b-referrer-serving-test.sh"]
fn referrer_daemon_serves_every_file() {
    let root = e2e_root();
    let registry = serve_blobs(root.join("blobs"));
    let mut config = SnapshotterConfig::default();
    config.snapshotter.root = root.join("snapshotter");
    config.snapshotter.cache.work_dir = root.join("cache");
    config.snapshotter.auto_zran.nydus_image = nydus_image();
    // Sharing on, so the image is served through its node view whatever its block size.
    config.snapshotter.features.erofs_inode_share = ErofsInodeShare::On;
    config.backends.registry = Some(RegistryBackendConfig {
        mirrors: Vec::new(),
        skip_verify: false,
        ca_cert_files: Vec::new(),
        plain_http: true,
        request_timeout: "10s".to_string(),
    });
    let supervisor = DaemonSupervisor::new(config);
    let runtime = compio::runtime::Runtime::new().unwrap();
    let image_ref = format!("{registry}/b4b/app:1");

    let handle = runtime
        .block_on(supervisor.ensure_instance(
            &image_ref,
            &root.join("bootstrap"),
            "k1",
            Some(FsDriverType::Fanotify),
        ))
        .unwrap_or_else(|e| panic!("referrer daemon start: {e:#}"));
    let mountpoint = handle.mountpoint().to_path_buf();
    // A RAFS v6 image pulled from a registry is served by the kernel, through its node view,
    // whatever its own block size.
    assert_eq!(mount_fstype_at(&mountpoint).as_deref(), Some("erofs"));
    assert!(serves_node_view(&mountpoint));
    assert_same_files(&root.join("src"), &mountpoint);

    drop(handle);
    runtime
        .block_on(supervisor.release(&image_ref, "k1"))
        .unwrap();
    assert!(
        !is_mounted_at(&mountpoint),
        "mount outlived its released daemon"
    );
}

/// A released image whose daemon dir is still there starts warm: the next `ensure_instance`
/// mounts the node view staged before without building it again, and serves every file from
/// the caches the first start filled, without a registry request. Retention is on and a
/// reconcile pass runs after each release, so the stage survives the stale daemon-dir sweep.
/// `NYDUS_E2E_ROOT` and `NYDUS_IMAGE` as for [`referrer_daemon_serves_every_file`].
#[test]
#[ignore = "needs root, Linux >= 6.14 and an ext4 work dir; run misc/fanotify/b4b-referrer-serving-test.sh"]
fn released_stage_starts_warm() {
    use std::os::unix::fs::MetadataExt;

    let root = e2e_root();
    let registry = serve_registry(root.join("blobs"), RegistryAuth::None);
    let mut config: SnapshotterConfig =
        toml::from_str("[snapshotter.cache]\nretention = true\n").unwrap();
    config.snapshotter.root = root.join("snapshotter-warm");
    config.snapshotter.cache.work_dir = root.join("cache-warm");
    config.snapshotter.auto_zran.nydus_image = nydus_image();
    config.snapshotter.features.erofs_inode_share = ErofsInodeShare::On;
    config.backends.registry = Some(RegistryBackendConfig {
        mirrors: Vec::new(),
        skip_verify: false,
        ca_cert_files: Vec::new(),
        plain_http: true,
        request_timeout: "10s".to_string(),
    });
    let store = crate::store::SnapshotStore::open(&root.join("metadata-warm.fjall")).unwrap();
    let supervisor = Arc::new(DaemonSupervisor::new(config));
    // Sweeps daemon dirs of any age, so the released stage is exposed to it.
    let reconciler =
        crate::recon::Reconciler::new(supervisor.clone(), Arc::new(store), Duration::ZERO);
    let runtime = compio::runtime::Runtime::new().unwrap();
    let image_ref = format!("{}/warm/app:1", registry.addr);
    let start = || {
        let handle = runtime
            .block_on(supervisor.ensure_instance(
                &image_ref,
                &root.join("bootstrap"),
                "k1",
                Some(FsDriverType::Fanotify),
            ))
            .unwrap_or_else(|e| panic!("daemon start: {e:#}"));
        let mountpoint = handle.mountpoint().to_path_buf();
        assert!(serves_node_view(&mountpoint));
        assert_same_files(&root.join("src"), &mountpoint);
        drop(handle);
        runtime
            .block_on(supervisor.release(&image_ref, "k1"))
            .unwrap();
        assert!(!is_mounted_at(&mountpoint), "mount outlived its release");
        // The release sealed every cache: the chunk map's `unsealed_boot` word is zero, so a
        // clean reboot keeps the retained stage trusted.
        let stage = mountpoint.with_file_name("stage");
        let maps: Vec<_> = fs::read_dir(&stage)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.to_string_lossy().ends_with(".chunk_map"))
            .collect();
        assert!(!maps.is_empty(), "no chunk map in {}", stage.display());
        for map in maps {
            let mut word = [0u8; 8];
            std::os::unix::fs::FileExt::read_exact_at(
                &fs::File::open(&map).unwrap(),
                &mut word,
                32,
            )
            .unwrap();
            assert_eq!(u64::from_ne_bytes(word), 0, "{} not sealed", map.display());
        }
        let _ = runtime.block_on(reconciler.run_once());
        let view = fs::metadata(mountpoint.with_file_name("stage").join("bootstrap"))
            .expect("the released stage was swept");
        (view.ino(), view.mtime_nsec(), view.mtime())
    };

    let cold = start();
    let fetched = registry.served();
    assert!(
        fetched > 0,
        "the first start read nothing from the registry"
    );
    let warm = start();
    assert_eq!(warm, cold, "the node view was built again");
    let record = runtime
        .block_on(supervisor.daemon_record(&image_ref))
        .unwrap();
    assert!(!record.live);
    assert!(
        record.start_gap.is_some(),
        "the second start learned no start gap"
    );
    assert_eq!(
        registry.served(),
        fetched,
        "the warm start fetched data the first start had cached"
    );
}

/// An image whose bootstrap was rebuilt with another chunk digest algorithm over the same blob
/// starts although the released stage caches the blob under the old one: the stage is emptied and
/// every file is fetched again. While the image is served, the rebuilt bootstrap does not replace
/// its mount, and another image serves the rebuilt one beside it, from caches of its own.
/// `NYDUS_E2E_ROOT` also holds `rehashed`, the bootstrap of the same `src/` and blob built with
/// another `--digester`; otherwise as for [`referrer_daemon_serves_every_file`].
#[test]
#[ignore = "needs root, Linux >= 6.14 and an ext4 work dir; run misc/fanotify/b4b-referrer-serving-test.sh"]
fn a_bootstrap_with_another_chunk_digest_starts_over_a_released_stage() {
    let root = e2e_root();
    let (old, new) = (root.join("bootstrap"), root.join("rehashed"));
    let digester = |bootstrap: &Path| {
        let (rs, _) =
            nydus_rafs::metadata::RafsSuper::load_from_file(bootstrap, Default::default(), false)
                .unwrap();
        let blob = rs.superblock.get_blob_infos().remove(0);
        (blob.blob_id(), blob.digester())
    };
    assert_eq!(digester(&old).0, digester(&new).0, "not the same blob");
    assert_ne!(digester(&old).1, digester(&new).1, "not another algorithm");

    let registry = serve_registry(root.join("blobs"), RegistryAuth::None);
    let mut config = registry_config(&root.join("rehash"));
    config.snapshotter.auto_zran.nydus_image = nydus_image();
    let supervisor = DaemonSupervisor::new(config);
    let runtime = compio::runtime::Runtime::new().unwrap();
    let image = format!("{}/rehash/app:1", registry.addr);
    let other = format!("{}/rehash/other:1", registry.addr);
    let start = |image: &str, bootstrap: &Path| {
        runtime
            .block_on(supervisor.ensure_instance(
                image,
                bootstrap,
                "k1",
                Some(FsDriverType::Fanotify),
            ))
            .map(|handle| handle.mountpoint().to_path_buf())
    };
    let release = |image: &str| runtime.block_on(supervisor.release(image, "k1")).unwrap();

    let mountpoint = start(&image, &old).unwrap();
    assert_eq!(mount_fstype_at(&mountpoint).as_deref(), Some("erofs"));
    assert_same_files(&root.join("src"), &mountpoint);
    assert!(start(&image, &new).is_err(), "a healthy mount was replaced");
    let beside = start(&other, &new).unwrap();
    assert_same_files(&root.join("src"), &beside);
    assert_same_files(&root.join("src"), &mountpoint);
    release(&other);
    release(&image);

    // To the other algorithm and back, as an upgrade and a rollback do.
    for bootstrap in [&new, &old] {
        let fetched = registry.served();
        let mountpoint = start(&image, bootstrap).unwrap_or_else(|e| panic!("{e:#}"));
        assert_same_files(&root.join("src"), &mountpoint);
        assert!(registry.served() > fetched, "served from the old caches");
        release(&image);
    }
}

/// Three images sharing a blob, with borrowing on: once the first has read every file, the
/// second, another tag of the same repository, reads them all with at most one registry request
/// of its own per blob, the one that lets it borrow, and fills everything else from the first
/// image's cache. The third, from another repository, borrows nothing.
/// `NYDUS_E2E_ROOT` holds `src/`, `bootstrap` and `blobs/` of an image with small chunks;
/// `NYDUS_IMAGE` is the `nydus-image` binary.
#[test]
#[ignore = "needs root, Linux >= 6.14 and an ext4 work dir; run misc/fanotify/borrow-test.sh"]
fn a_second_image_borrows_a_shared_blob() {
    let root = e2e_root();
    let registry = serve_registry(root.join("blobs"), RegistryAuth::None);
    let mut config: SnapshotterConfig =
        toml::from_str("[snapshotter.cache]\nborrow = true\n").unwrap();
    config.snapshotter.root = root.join("snapshotter");
    config.snapshotter.cache.work_dir = root.join("cache");
    config.snapshotter.auto_zran.nydus_image = nydus_image();
    // Off, so the second image's reads reach its own cache rather than the first one's pages.
    config.snapshotter.features.erofs_inode_share = ErofsInodeShare::Off;
    config.backends.registry = Some(RegistryBackendConfig {
        mirrors: Vec::new(),
        skip_verify: false,
        ca_cert_files: Vec::new(),
        plain_http: true,
        request_timeout: "10s".to_string(),
    });
    let supervisor = DaemonSupervisor::new(config);
    let runtime = compio::runtime::Runtime::new().unwrap();
    let blobs = fs::read_dir(root.join("blobs")).unwrap().count();
    // Requests made while a daemon starts are not reads of file data. Each blob's metadata is
    // fetched by a thread of its own that a start does not wait for, so wait for that request
    // (`at_least`) as well as for the requests to stop, or it can land among the file reads.
    let settled = |at_least: usize| {
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        let mut served = registry.served();
        loop {
            std::thread::sleep(Duration::from_millis(300));
            let now = registry.served();
            if now == served && now >= at_least {
                return served;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the daemon did not fetch its blob meta"
            );
            served = now;
        }
    };
    let borrowed = nydus_storage::cache::borrow_counters().chunks;
    let mut images = Vec::new();
    let mut reads = Vec::new();
    for name in ["app:1", "app:2", "other/app:1"] {
        let image_ref = format!("{}/{name}", registry.addr);
        // Each image has a cache dir of its own, so it fetches the metadata of every blob.
        let meta_fetched = registry.served() + blobs;
        let handle = runtime
            .block_on(supervisor.ensure_instance(
                &image_ref,
                &root.join("bootstrap"),
                "k1",
                Some(FsDriverType::Fanotify),
            ))
            .unwrap_or_else(|e| panic!("daemon start of {image_ref}: {e:#}"));
        let mountpoint = handle.mountpoint().to_path_buf();
        assert_eq!(mount_fstype_at(&mountpoint).as_deref(), Some("erofs"));
        let before = settled(meta_fetched);
        registry.log.lock().unwrap().push(format!("== {name}"));
        assert_same_files(&root.join("src"), &mountpoint);
        reads.push(registry.served() - before);
        images.push((image_ref, handle));
    }
    let borrowed = nydus_storage::cache::borrow_counters().chunks - borrowed;
    println!(
        "BORROW E2E: {blobs} blobs; registry reads of file data: first image {}, second {}, \
         other repository {}; {borrowed} chunks borrowed",
        reads[0], reads[1], reads[2]
    );
    println!("BORROW E2E LOG: {:?}", registry.log.lock().unwrap());
    for (image_ref, handle) in images {
        drop(handle);
        runtime
            .block_on(supervisor.release(&image_ref, "k1"))
            .unwrap();
    }
    assert!(
        reads[0] > blobs,
        "the first image read too few ranges to show borrowing"
    );
    assert!(
        reads[1] <= blobs,
        "the second image fetched chunks the first had cached"
    );
    assert_eq!(
        reads[2], reads[0],
        "an image from another repository borrowed"
    );
    assert!(borrowed > 0);
}

/// The auto-accel path from conversion to data, across two nodes: `local_accel::convert`
/// builds the artifact on one, the other pulls it as a sidecar from its peer into its
/// content store, `SidecarLocator::stage` lays out the backend dir from there, and the
/// daemon `ensure_instance_local` starts serves every file over fanotify/EROFS. One image
/// per chunk digest algorithm, all over the same layers and served at the same time.
/// `NYDUS_E2E_ROOT` holds `layers/` (layer blobs, applied in file-name order) and
/// `expected/` (the merged tree); `NYDUS_IMAGE` is the `nydus-image` binary.
#[test]
#[ignore = "needs root, Linux >= 6.14 and an ext4 work dir; run misc/fanotify/ref-layer-formats-test.sh"]
fn auto_accel_sidecar_serves_converted_layers() {
    let root = e2e_root();
    let content_root = root.join("content");
    let blobs = content_root.join("blobs/sha256");
    fs::create_dir_all(&blobs).unwrap();
    let descriptor = |path: &Path| AutoAccelDescriptor {
        digest: format!("sha256:{}", file_sha256(path)),
        size: fs::metadata(path).unwrap().len(),
    };

    let mut layer_files: Vec<PathBuf> = fs::read_dir(root.join("layers"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    layer_files.sort();
    let layers: Vec<SourceLayer> = layer_files
        .iter()
        .map(|path| {
            let digest = descriptor(path).digest;
            fs::copy(path, blobs.join(&digest[7..])).unwrap();
            let diff_id = fs::read_to_string(root.join("diff-ids").join(path.file_name().unwrap()))
                .unwrap()
                .trim()
                .to_string();
            SourceLayer {
                path: content_root.join("blobs/sha256").join(&digest[7..]),
                digest,
                diff_id,
            }
        })
        .collect();

    let snapshotter_root = root.join("snapshotter");
    let content_store = ContentStoreClient::new(&ContainerdConfig {
        content_root: Some(content_root.clone()),
        ..ContainerdConfig::default()
    })
    .unwrap();
    let locator = SidecarLocator::new(
        content_store,
        &snapshotter_root,
        &PeerMirrorConfig::default(),
    );
    let mut config = SnapshotterConfig::default();
    config.snapshotter.root = snapshotter_root;
    config.snapshotter.auto_zran.nydus_image = nydus_image();
    config.snapshotter.features.erofs_inode_share = ErofsInodeShare::On;
    let supervisor = DaemonSupervisor::new(config);
    let runtime = compio::runtime::Runtime::new().unwrap();

    let mut images = Vec::new();
    for (i, digester) in ["sha256", "blake3", "kangarootwelve"].iter().enumerate() {
        let artifact = local_accel::convert(
            &LocalAccelConfig {
                nydus_image: nydus_image(),
                work_dir: root.join("convert").join(digester),
                sched: SchedClass::Normal,
                nice: 0,
                sandbox: true,
            },
            &layers,
            digester,
        )
        .unwrap_or_else(|e| panic!("convert with {digester}: {e:#}"));
        // The kernel follows only block addresses, so validate the merged layout before serving it.
        let check = std::process::Command::new(nydus_image())
            .args(["check", "-B"])
            .arg(&artifact.bootstrap)
            .arg("--blob-dir")
            .arg(&artifact.backend_dir)
            .output()
            .unwrap();
        assert!(
            check.status.success(),
            "nydus-image check failed for the merged bootstrap: {}",
            String::from_utf8_lossy(&check.stderr)
        );
        let (rs, _) = nydus_rafs::metadata::RafsSuper::load_from_file(
            &artifact.bootstrap,
            Default::default(),
            false,
        )
        .unwrap();
        let algorithm: nydus_utils::digest::Algorithm = digester.parse().unwrap();
        assert_eq!(rs.meta.get_digester(), algorithm);
        for blob in rs.superblock.get_blob_infos() {
            assert_eq!(blob.digester(), algorithm, "{}", blob.blob_id());
        }

        let zran_indexes = artifact
            .zran_index_blob_ids
            .iter()
            .zip(&layers)
            .filter_map(|(id, layer)| {
                let index = descriptor(&artifact.backend_dir.join(id.as_ref()?));
                Some(AutoAccelLayerDescriptor {
                    layer_digest: layer.digest.clone(),
                    digest: index.digest,
                    size: index.size,
                })
            })
            .collect();
        let subject = format!("sha256:{}", format!("e2e{i}").repeat(16));
        let built = AutoAccelManifest {
            version: AUTO_ACCEL_MANIFEST_VERSION,
            subject_manifest_digest: subject.clone(),
            image_ref: format!("e2e.invalid/formats/app:{i}"),
            bootstrap: descriptor(&artifact.bootstrap),
            zran_indexes,
            prefetch_blob: None,
            architecture: "amd64".to_string(),
            os: "linux".to_string(),
            rootfs: OciConfigRootfs {
                kind: "layers".to_string(),
                diff_ids: Vec::new(),
            },
        };
        let peer = serve_sidecar(&built, &artifact);

        let manifest = runtime.block_on(pull_into(&peer, &subject, &blobs));
        assert_eq!(
            serde_json::to_value(&manifest).unwrap(),
            serde_json::to_value(&built).unwrap()
        );
        let staged = runtime
            .block_on(locator.stage(&subject, &manifest))
            .unwrap_or_else(|e| panic!("stage: {e:#}"));
        let handle = runtime
            .block_on(supervisor.ensure_instance_local(
                &manifest.image_ref,
                &staged.bootstrap,
                &staged.backend_dir,
                "k1",
            ))
            .unwrap_or_else(|e| panic!("auto-accel daemon start with {digester}: {e:#}"));
        let mountpoint = handle.mountpoint().to_path_buf();
        assert_eq!(mount_fstype_at(&mountpoint).as_deref(), Some("erofs"));
        assert!(serves_node_view(&mountpoint));
        images.push((manifest.image_ref, handle, mountpoint));
    }
    for (_, _, mountpoint) in &images {
        assert_same_files(&root.join("expected"), mountpoint);
    }
    for (image_ref, handle, mountpoint) in images {
        drop(handle);
        runtime
            .block_on(supervisor.release(&image_ref, "k1"))
            .unwrap();
        assert!(
            !is_mounted_at(&mountpoint),
            "mount outlived its released daemon"
        );
    }
}

/// Serve `manifest`'s sidecar the way a peer does, its blobs read from `artifact`.
/// Returns the peer's URL.
fn serve_sidecar(manifest: &AutoAccelManifest, artifact: &NodeLocalArtifact) -> String {
    let config = serde_json::to_vec(manifest).unwrap();
    let config_digest = format!("sha256:{}", hex::encode(Sha256::digest(&config)));
    let oci = build_oci_manifest(&OciManifestInputs {
        subject_manifest_digest: &manifest.subject_manifest_digest,
        config_digest: &config_digest,
        config_size: config.len() as u64,
        bootstrap: &manifest.bootstrap,
        zran_indexes: &manifest.zran_indexes,
        prefetch_blob: None,
    });
    let name = auto_accel_image_name(&manifest.subject_manifest_digest);
    let (repo, tag) = name.split_once('/').unwrap().1.rsplit_once(':').unwrap();
    let mut routes: HashMap<String, Reply> = artifact
        .zran_index_blob_ids
        .iter()
        .flatten()
        .map(|id| artifact.backend_dir.join(id))
        .chain([artifact.bootstrap.clone()])
        .map(|file| {
            let path = format!("/v2/{repo}/blobs/sha256:{}", file_sha256(&file));
            (path, Reply::Body(fs::read(file).unwrap()))
        })
        .collect();
    routes.insert(
        format!("/v2/{repo}/blobs/{config_digest}"),
        Reply::Body(config),
    );
    routes.insert(
        format!("/v2/{repo}/manifests/{tag}"),
        Reply::Body(serde_json::to_vec(&oci).unwrap()),
    );
    serve(routes)
}

/// Hand the runtime auth store credentials for `registry` through the handler behind
/// `PUT /api/v1/auth`, the entry point the credential bridge feeds.
fn put_registry_auth(registry: &str) {
    let body = serde_json::json!([{ "registry": registry, "auth": E2E_AUTH }]).to_string();
    assert_eq!(crate::sysctl::handle_auth_put(body.as_bytes()).status, 200);
}

/// A snapshotter config rooted at `root` that pulls over plain HTTP.
fn registry_config(root: &Path) -> SnapshotterConfig {
    let mut config = SnapshotterConfig::default();
    config.snapshotter.root = root.join("snapshotter");
    config.snapshotter.cache.work_dir = root.join("cache");
    config.backends.registry = Some(RegistryBackendConfig {
        mirrors: Vec::new(),
        skip_verify: false,
        ca_cert_files: Vec::new(),
        plain_http: true,
        request_timeout: "10s".to_string(),
    });
    config
}

/// The mount ID (`/proc/self/mountinfo` field 1) of the top mount at `mountpoint`.
fn mount_id_at(mountpoint: &Path) -> String {
    let target = mountpoint.display().to_string();
    fs::read_to_string("/proc/self/mountinfo")
        .unwrap()
        .lines()
        .rfind(|line| line.split_whitespace().nth(4) == Some(target.as_str()))
        .and_then(|line| line.split_whitespace().next())
        .unwrap_or_else(|| panic!("nothing mounted at {target}"))
        .to_string()
}

/// Read every regular file under `mountpoint`, expecting each read to fail with EIO.
fn assert_every_read_fails_with_eio(mountpoint: &Path) {
    let files = regular_files(mountpoint);
    assert!(!files.is_empty(), "no files under {}", mountpoint.display());
    for rel in files {
        match fs::read(mountpoint.join(&rel)) {
            Ok(data) => panic!(
                "{} read {} bytes without credentials (all zeros: {})",
                rel.display(),
                data.len(),
                data.iter().all(|&b| b == 0)
            ),
            Err(e) => assert_eq!(e.raw_os_error(), Some(libc::EIO), "{}: {e}", rel.display()),
        }
    }
}

/// Every file under `dir` (not descending into live mounts) whose bytes contain a secret.
fn files_holding_secrets(dir: &Path) -> Vec<PathBuf> {
    let secrets = [E2E_PASSWORD, E2E_TOKEN, E2E_AUTH];
    let mut found = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(entries) = fs::read_dir(&d) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_dir() && !is_mounted_at(&path) {
                stack.push(path);
            } else if ft.is_file()
                && let Ok(data) = fs::read(&path)
                && secrets
                    .iter()
                    .any(|s| data.windows(s.len()).any(|w| w == s.as_bytes()))
            {
                found.push(path);
            }
        }
    }
    found
}

fn assert_no_secret_in(what: &str, text: &str) {
    for secret in [E2E_PASSWORD, E2E_TOKEN, E2E_AUTH] {
        assert!(!text.contains(secret), "{what} holds a credential");
    }
}

/// Run the predecessor and successor roles of
/// [`registry_credentials_survive_restart_and_heal`] as child processes, standing in for
/// systemd's fd store and killing the predecessor while its marks are live, the way
/// `fanotify_takeover_serves_uncached_file_data` does. Returns the successor's success, the
/// blob requests `registry` served to it, and both processes' output.
fn run_registry_takeover(
    root: &Path,
    registry: &MockRegistry,
    image_ref: &str,
    with_auth: bool,
) -> (bool, usize, String) {
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::net::UnixDatagram;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    let notify_path = root.join("notify.sock");
    let _ = fs::remove_file(&notify_path);
    let notify = UnixDatagram::bind(&notify_path).unwrap();
    notify
        .set_read_timeout(Some(Duration::from_secs(120)))
        .unwrap();
    let child = |role: &str| {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([REGISTRY_TEST, "--exact", "--ignored", "--nocapture"])
            .env("NYDUS_REG_ROLE", role)
            .env("NYDUS_E2E_ROOT", root)
            .env("NYDUS_REG_ADDR", &registry.addr)
            .env("NYDUS_REG_IMAGE", image_ref)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    };
    let mut predecessor = child("predecessor")
        .env("NOTIFY_SOCKET", &notify_path)
        .spawn()
        .unwrap();
    let (fd_name, group_fd) = loop {
        let mut buf = [0u8; 256];
        let mut fds = [-1; 1];
        let (len, nfds) = match sendfd::RecvWithFd::recv_with_fd(&notify, &mut buf, &mut fds) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            r => r.expect("the predecessor parked no fd"),
        };
        let msg = String::from_utf8_lossy(&buf[..len]).into_owned();
        if nfds == 1 && msg.contains("FDSTORE=1") {
            let name = msg
                .lines()
                .find_map(|l| l.strip_prefix("FDNAME="))
                .unwrap()
                .to_string();
            // SAFETY: `nfds == 1`, so `fds[0]` is a descriptor just received over `SCM_RIGHTS`,
            // owned only by this test, and wrapped exactly once.
            break (name, unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[0]) });
        }
    };
    let mut pred_out = BufReader::new(predecessor.stdout.take().unwrap());
    let mut output = String::new();
    loop {
        let mut line = String::new();
        assert!(
            pred_out.read_line(&mut line).unwrap() > 0,
            "the predecessor never mounted:\n{output}"
        );
        output.push_str(&line);
        if line.contains("PREDECESSOR_READY") {
            break;
        }
    }
    predecessor.kill().unwrap();
    predecessor.wait().unwrap();
    pred_out.read_to_string(&mut output).unwrap();
    predecessor
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut output)
        .unwrap();

    let served = registry.served();
    let raw = group_fd.as_raw_fd();
    let mut command = child("successor");
    command
        .env("NYDUS_REG_AUTH", if with_auth { "1" } else { "0" })
        .env("LISTEN_FDS", "1")
        .env("LISTEN_FDNAMES", &fd_name);
    // SAFETY: dup2 is async-signal-safe; it hands the fd over as LISTEN_FDS fd 3.
    unsafe {
        command.pre_exec(move || {
            if libc::dup2(raw, 3) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let successor = command.spawn().unwrap();
    drop(group_fd);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(successor.wait_with_output());
    });
    let result = rx
        .recv_timeout(Duration::from_secs(120))
        .expect("the successor hung for 120s")
        .unwrap();
    output.push_str(&String::from_utf8_lossy(&result.stdout));
    output.push_str(&String::from_utf8_lossy(&result.stderr));
    (result.status.success(), registry.served() - served, output)
}

const REGISTRY_TEST: &str = "daemon::e2e_tests::registry_credentials_survive_restart_and_heal";

/// Registry-backed images on the fanotify path, with credentials the registry demands:
///
/// - **pull**: with Basic credentials from the runtime auth store, the image mounts as EROFS
///   and every file reads back;
/// - **heal**: a fanotify daemon whose handler failed is healed in place and fetches data it
///   never fetched before through the bearer-token flow;
/// - **takeover**: a restarted snapshotter whose auth store was repopulated takes the mount
///   over from the parked group and serves data the predecessor never fetched;
/// - **takeover without credentials**: with an empty auth store the successor still takes
///   over, but every unfetched read fails with EIO (never zeros) and a warning names the
///   image; once credentials arrive through the auth API, the daemon is healed on its own
///   mount and serves every file, while a refresh for a daemon that has credentials heals
///   nothing;
///
/// and no credential reaches a log line or a file on disk. `NYDUS_E2E_ROOT` is an ext4 dir
/// holding `src/` (the source tree), `bootstrap` and `blobs/<blob id>`.
#[test]
#[ignore = "needs root, Linux >= 6.14 and an ext4 work dir; run misc/fanotify/registry-auth-test.sh"]
fn registry_credentials_survive_restart_and_heal() {
    let root = e2e_root();
    let runtime = compio::runtime::Runtime::new().unwrap();
    match std::env::var("NYDUS_REG_ROLE").as_deref() {
        Ok("predecessor") => {
            let _ = tracing_subscriber::fmt()
                .with_env_filter("debug")
                .with_writer(std::io::stdout)
                .with_ansi(false)
                .try_init();
            let addr = std::env::var("NYDUS_REG_ADDR").unwrap();
            let image_ref = std::env::var("NYDUS_REG_IMAGE").unwrap();
            put_registry_auth(&addr);
            let supervisor = DaemonSupervisor::new(registry_config(&root.join("takeover")));
            let handle = runtime
                .block_on(supervisor.ensure_instance(
                    &image_ref,
                    &root.join("bootstrap"),
                    "k1",
                    Some(FsDriverType::Fanotify),
                ))
                .unwrap_or_else(|e| panic!("predecessor start: {e:#}"));
            assert_eq!(
                mount_fstype_at(handle.mountpoint()).as_deref(),
                Some("erofs")
            );
            println!("PREDECESSOR_READY {}", handle.mountpoint().display());
            loop {
                std::thread::sleep(Duration::from_secs(60));
            }
        }
        Ok("successor") => {
            // SAFETY: set before anything else in this process reads the environment.
            unsafe { std::env::set_var("LISTEN_PID", std::process::id().to_string()) };
            let _ = tracing_subscriber::fmt()
                .with_env_filter("debug")
                .with_writer(std::io::stdout)
                .with_ansi(false)
                .try_init();
            if std::env::var("NYDUS_REG_AUTH").as_deref() == Ok("1") {
                // The credential bridge repopulates the store before the takeover.
                put_registry_auth(&std::env::var("NYDUS_REG_ADDR").unwrap());
            }
            let supervisor = Arc::new(DaemonSupervisor::new(registry_config(
                &root.join("takeover"),
            )));
            // As `serve_with_supervisor` does before the auth API serves.
            supervisor.heal_on_auth_updates();
            assert_eq!(runtime.block_on(supervisor.restore_from_store()), 1);
            let image_ref = std::env::var("NYDUS_REG_IMAGE").unwrap();
            let mountpoint = runtime.block_on(supervisor.instances.read())[&image_ref]
                .mountpoint
                .clone();
            let mount_id = mount_id_at(&mountpoint);
            let addr = std::env::var("NYDUS_REG_ADDR").unwrap();
            let heals = || supervisor.auth_heals.load(Ordering::Relaxed);
            if std::env::var("NYDUS_REG_AUTH").as_deref() == Ok("1") {
                assert_same_files(&root.join("src"), &mountpoint);
                println!("SUCCESSOR_READ_OK");
                // Refreshing credentials leaves a daemon that has them alone.
                put_registry_auth(&addr);
                std::thread::sleep(AUTH_HEAL_DEBOUNCE + Duration::from_secs(2));
                assert_eq!(heals(), 0, "a daemon with credentials was healed");
                println!("REFRESH_NO_HEAL_OK");
            } else {
                assert_every_read_fails_with_eio(&mountpoint);
                println!("SUCCESSOR_DENIED_OK");
                // Credentials arriving later heal the daemon on its own mount.
                put_registry_auth(&addr);
                let deadline = Instant::now() + Duration::from_secs(30);
                while heals() == 0 && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(100));
                }
                assert_eq!(heals(), 1, "the daemon was not healed within 30s");
                assert_same_files(&root.join("src"), &mountpoint);
                assert_eq!(
                    mount_id_at(&mountpoint),
                    mount_id,
                    "the image was remounted"
                );
                println!("LATE_AUTH_HEALED_OK heals={}", heals());
            }
            return;
        }
        _ => {}
    }

    let blobs = root.join("blobs");
    let basic = serve_registry(blobs.clone(), RegistryAuth::Basic);
    let bearer = serve_registry(blobs, RegistryAuth::Bearer);

    // Pull: Basic credentials from the auth store.
    put_registry_auth(&basic.addr);
    let supervisor = DaemonSupervisor::new(registry_config(&root.join("pull")));
    let image_ref = format!("{}/e2e/pull:1", basic.addr);
    let handle = runtime
        .block_on(supervisor.ensure_instance(
            &image_ref,
            &root.join("bootstrap"),
            "k1",
            Some(FsDriverType::Fanotify),
        ))
        .unwrap_or_else(|e| panic!("pull start: {e:#}"));
    let mountpoint = handle.mountpoint().to_path_buf();
    assert_eq!(mount_fstype_at(&mountpoint).as_deref(), Some("erofs"));
    assert_same_files(&root.join("src"), &mountpoint);
    assert!(
        basic.refused.load(Ordering::SeqCst) > 0,
        "Basic auth never asked for"
    );
    println!(
        "PULL_OK served={} refused={}",
        basic.served(),
        basic.refused.load(Ordering::SeqCst)
    );
    assert!(basic.served() > 0);
    drop(handle);
    runtime
        .block_on(supervisor.release(&image_ref, "k1"))
        .unwrap();

    // Heal: bearer tokens, fetched again by the healed daemon.
    put_registry_auth(&bearer.addr);
    let supervisor = DaemonSupervisor::new(registry_config(&root.join("heal")));
    let image_ref = format!("{}/e2e/heal:1", bearer.addr);
    let handle = runtime
        .block_on(supervisor.ensure_instance(
            &image_ref,
            &root.join("bootstrap"),
            "k1",
            Some(FsDriverType::Fanotify),
        ))
        .unwrap_or_else(|e| panic!("heal start: {e:#}"));
    let mountpoint = handle.mountpoint().to_path_buf();
    assert_eq!(mount_fstype_at(&mountpoint).as_deref(), Some("erofs"));
    nydus_service::fanotify::inject_panic_on_next_event(&mountpoint);
    let first = regular_files(&root.join("src"))[0].clone();
    let err = fs::read(mountpoint.join(&first)).expect_err("the injected panic was not hit");
    assert_eq!(err.raw_os_error(), Some(libc::EIO), "{err}");
    assert_eq!(handle.state(), DaemonState::UNKNOWN);
    let served = bearer.served();
    let report = runtime.block_on(supervisor.recover()).unwrap();
    assert_eq!(report.restarted, 1, "{report:?}");
    assert_same_files(&root.join("src"), &mountpoint);
    assert!(
        bearer.served() > served,
        "the healed daemon fetched nothing"
    );
    assert!(
        bearer.tokens.load(Ordering::SeqCst) > 0,
        "no bearer token issued"
    );
    println!(
        "HEAL_OK served={} tokens={}",
        bearer.served(),
        bearer.tokens.load(Ordering::SeqCst)
    );
    drop(handle);
    runtime
        .block_on(supervisor.release(&image_ref, "k1"))
        .unwrap();

    // Takeover with the auth store repopulated.
    let image_ref = format!("{}/e2e/takeover:1", bearer.addr);
    let (ok, served, output) = run_registry_takeover(&root, &bearer, &image_ref, true);
    assert!(ok && output.contains("REFRESH_NO_HEAL_OK"), "{output}");
    assert!(served > 0, "the successor fetched nothing");
    assert_no_secret_in("the takeover's logs", &output);
    println!("TAKEOVER_OK served={served}");
    let leftover = registry_config(&root.join("takeover"))
        .snapshotter
        .root
        .join("daemons")
        .join(slug_for(&image_ref))
        .join("mnt");
    let _ = detach_mount_stack(&leftover);

    // Takeover with an empty auth store.
    let image_ref = format!("{}/e2e/noauth:1", bearer.addr);
    let (ok, served, output) = run_registry_takeover(&root, &bearer, &image_ref, false);
    assert!(ok && output.contains("SUCCESSOR_DENIED_OK"), "{output}");
    assert!(output.contains("LATE_AUTH_HEALED_OK"), "{output}");
    assert!(served > 0, "the healed daemon fetched nothing");
    assert!(
        output.lines().any(|l| l.contains("WARN")
            && l.contains("no registry credentials")
            && l.contains(&image_ref)),
        "no warning names the image:\n{output}"
    );
    assert_no_secret_in("the credential-less takeover's logs", &output);
    println!("NOAUTH_TAKEOVER_OK");
    let leftover = registry_config(&root.join("takeover"))
        .snapshotter
        .root
        .join("daemons")
        .join(slug_for(&image_ref))
        .join("mnt");
    let _ = detach_mount_stack(&leftover);

    let leaked = files_holding_secrets(&root);
    assert!(leaked.is_empty(), "credentials on disk: {leaked:#?}");
    println!("NO_SECRETS_ON_DISK_OK");
}

/// The client half of the cancelled-`Prepare` tests: containerd's calls over the socket.
struct Client(
    containerd_snapshots::api::snapshots::v1::snapshots_client::SnapshotsClient<
        crate::containerd_grpc::ContainerdChannel,
    >,
);

impl Client {
    fn new(socket: &Path) -> Self {
        let channel = crate::containerd_grpc::ContainerdChannel::new(socket, "k8s.io");
        Self(
            containerd_snapshots::api::snapshots::v1::snapshots_client::SnapshotsClient::new(
                channel,
            ),
        )
    }

    async fn prepare(&self, key: &str, parent: &str) {
        let labels = [(
            crate::source::labels::NYDUS_FS_DRIVER.to_string(),
            "fanotify".to_string(),
        )];
        let request = containerd_snapshots::api::snapshots::v1::PrepareSnapshotRequest {
            key: key.to_string(),
            parent: parent.to_string(),
            labels: labels.into(),
            ..Default::default()
        };
        self.0.clone().prepare(request).await.unwrap();
    }

    async fn remove(&self, key: &str) {
        let request = containerd_snapshots::api::snapshots::v1::RemoveSnapshotRequest {
            key: key.to_string(),
            ..Default::default()
        };
        self.0.clone().remove(request).await.unwrap();
    }
}

/// Wait until `holders` snapshots hold the running daemon of `image_ref`.
async fn wait_for_holders(supervisor: &DaemonSupervisor, image_ref: &str, holders: usize) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let held = {
            let instances = supervisor.instances.read().await;
            instances.get(image_ref).map(|inst| {
                let held = inst.holders.lock().unwrap().len();
                (inst.daemon.get_state(), held)
            })
        };
        if held == Some((DaemonState::RUNNING, holders)) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{image_ref}: expected a running daemon with {holders} holders, got {held:?}"
        );
        compio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// How long a cancelled call's reset gets to reach the server before the call may go on.
const CANCEL_DELIVERY: Duration = Duration::from_millis(500);

/// A client that cancels its `Prepare` over the socket while the daemon starts leaves a tracked
/// daemon: it serves its files, and removing the snapshot stops it and unmounts the image.
/// `NYDUS_E2E_ROOT` as for [`registry_credentials_survive_restart_and_heal`].
#[test]
#[ignore = "needs root, Linux >= 6.14 and an ext4 work dir; run misc/fanotify/cancelled-prepare-test.sh"]
fn a_prepare_cancelled_while_its_daemon_starts_keeps_the_daemon_tracked() {
    let root = e2e_root();
    let image_ref = format!("{}/e2e/start:1", serve_blobs(root.join("blobs")));
    let (socket, supervisor, parent) = crate::grpc::tests::serve_nydus_image(
        registry_config(&root.join("cancel-start")),
        &image_ref,
        &root.join("bootstrap"),
    );
    let slug = slug_for(&image_ref);
    let mountpoint = supervisor.daemons_root().join(&slug).join("mnt");
    // A start reads the image's record after its last look at `instances`. A FIFO there stops it
    // at that point until the write end is opened and closed again.
    let record = supervisor.record_path(&slug);
    fs::create_dir_all(record.parent().unwrap()).unwrap();
    nix::unistd::mkfifo(&record, nix::sys::stat::Mode::S_IRWXU).unwrap();

    compio::runtime::Runtime::new().unwrap().block_on(async {
        let client = Client::new(&socket);
        let mut prepare = Box::pin(client.prepare("k8s.io/9/c1", &parent));
        let start = blocking::unblock(move || fs::OpenOptions::new().write(true).open(record));
        let start = match futures::future::select(&mut prepare, start).await {
            futures::future::Either::Left(_) => panic!("the prepare read no record"),
            futures::future::Either::Right((start, _)) => start.unwrap(),
        };
        // The started daemon cannot be tracked while this is held.
        let untracked = supervisor.instances.read().await;
        drop(start);
        while !is_mounted_at(&mountpoint) {
            assert!(futures::poll!(&mut prepare).is_pending());
            compio::time::sleep(Duration::from_millis(1)).await;
        }
        drop(prepare);
        compio::time::sleep(CANCEL_DELIVERY).await;
        drop(untracked);

        wait_for_holders(&supervisor, &image_ref, 1).await;
        let (src, mnt) = (root.join("src"), mountpoint.clone());
        blocking::unblock(move || assert_same_files(&src, &mnt)).await;
        client.remove("k8s.io/9/c1").await;
        assert!(!is_mounted_at(&mountpoint), "the mount outlived its daemon");
    });
}

/// A client that cancels its `Prepare` over the socket while it heals the image's failed daemon
/// in place stops neither the heal nor the daemon's tracking: the healed daemon serves every
/// file and keeps both containers as holders.
/// `NYDUS_E2E_ROOT` as for [`registry_credentials_survive_restart_and_heal`].
#[test]
#[ignore = "needs root, Linux >= 6.14 and an ext4 work dir; run misc/fanotify/cancelled-prepare-test.sh"]
fn a_prepare_cancelled_while_it_heals_a_daemon_finishes_the_heal() {
    let root = e2e_root();
    let image_ref = format!("{}/e2e/heal:1", serve_blobs(root.join("blobs")));
    let (socket, supervisor, parent) = crate::grpc::tests::serve_nydus_image(
        registry_config(&root.join("cancel-heal")),
        &image_ref,
        &root.join("bootstrap"),
    );
    let mountpoint = supervisor
        .daemons_root()
        .join(slug_for(&image_ref))
        .join("mnt");

    compio::runtime::Runtime::new().unwrap().block_on(async {
        let client = Client::new(&socket);
        client.prepare("k8s.io/9/c1", &parent).await;
        wait_for_holders(&supervisor, &image_ref, 1).await;
        nydus_service::fanotify::inject_panic_on_next_event(&mountpoint);
        let first = mountpoint.join(&regular_files(&root.join("src"))[0]);
        let err = fs::read(first).expect_err("the injected panic was not hit");
        assert_eq!(err.raw_os_error(), Some(libc::EIO), "{err}");

        let (healing_tx, healing_rx) = async_channel::bounded(1);
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        *super::tests::TAKEOVER_GAP_HOOK.lock().unwrap() = Some(Box::new(move || {
            healing_tx.send_blocking(()).unwrap();
            let _ = go_rx.recv();
        }));
        let mut prepare = Box::pin(client.prepare("k8s.io/9/c2", &parent));
        match futures::future::select(&mut prepare, Box::pin(healing_rx.recv())).await {
            futures::future::Either::Left(_) => panic!("the prepare did not heal the daemon"),
            futures::future::Either::Right((healing, _)) => healing.unwrap(),
        }
        // The healed daemon cannot be tracked while this is held.
        let untracked = supervisor.instances.read().await;
        go_tx.send(()).unwrap();
        drop(prepare);
        compio::time::sleep(CANCEL_DELIVERY).await;
        drop(untracked);

        wait_for_holders(&supervisor, &image_ref, 2).await;
        let (src, mnt) = (root.join("src"), mountpoint.clone());
        blocking::unblock(move || assert_same_files(&src, &mnt)).await;
        client.remove("k8s.io/9/c1").await;
        assert!(is_mounted_at(&mountpoint), "a held daemon was stopped");
        client.remove("k8s.io/9/c2").await;
        assert!(!is_mounted_at(&mountpoint), "the mount outlived its daemon");
    });
}

/// Releasing an image served by an in-process FUSE daemon stops its prefetch: the release
/// returns while the registry answers none of the reads in flight, no read follows them, and
/// then neither a cache file nor a prefetch thread is left. An image acquired again right after
/// that prefetches again and reads right. `NYDUS_E2E_ROOT` holds `src/data` (the prefetched
/// files, 1 MiB each), `bootstrap` and `blobs/<blob id>`.
#[test]
#[ignore = "needs root and FUSE; run misc/fanotify/release-prefetch-test.sh"]
fn fusedev_release_stops_prefetch() {
    let root = e2e_root();
    let registry = serve_registry(root.join("blobs"), RegistryAuth::None);
    let image_ref = format!("{}/e2e/prefetch:1", registry.addr);
    crate::prefetch_profile::set_runtime_prefetch([(image_ref.clone(), vec!["/data".to_string()])])
        .unwrap();
    let config = registry_config(&root);
    let cache = config.snapshotter.cache.work_dir.clone();
    let supervisor = DaemonSupervisor::new(config);
    let runtime = compio::runtime::Runtime::new().unwrap();
    let acquire = || {
        runtime
            .block_on(supervisor.ensure_instance(
                &image_ref,
                &root.join("bootstrap"),
                "k1",
                Some(FsDriverType::Fusedev),
            ))
            .unwrap_or_else(|e| panic!("fusedev start: {e:#}"))
    };
    let release = || {
        runtime
            .block_on(supervisor.release(&image_ref, "k1"))
            .unwrap()
    };
    let eventually = |what: &str, done: &dyn Fn() -> bool| {
        let deadline = Instant::now() + Duration::from_secs(60);
        while !done() {
            assert!(Instant::now() < deadline, "{what}");
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    let large_reads = || {
        let log = registry.log.lock().unwrap();
        log.iter()
            .filter_map(|line| line.strip_prefix("GET bytes=")?.split_once('-'))
            .filter(|(a, b)| {
                b.parse::<u64>().unwrap() + 1 - a.parse::<u64>().unwrap() >= LARGE_READ
            })
            .count()
    };
    let cache_files_open = || {
        fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(|fd| fs::read_link(fd.unwrap().path()).ok())
            .filter(|target| target.starts_with(&cache))
            .count()
    };
    let prefetch_threads = || {
        fs::read_dir("/proc/self/task")
            .unwrap()
            .filter_map(|task| fs::read_to_string(task.unwrap().path().join("comm")).ok())
            .filter(|comm| comm.starts_with("nydus_storage_w"))
            .count()
    };

    let hold = registry.hold.write().unwrap();
    let handle = acquire();
    eventually("prefetch never started", &|| large_reads() > 0);
    drop(handle);
    release();
    let in_flight = large_reads();
    drop(hold);
    eventually("the released image still has open cache files", &|| {
        cache_files_open() == 0
    });
    eventually("the released image still has prefetch threads", &|| {
        prefetch_threads() == 0
    });
    assert_eq!(
        large_reads(),
        in_flight,
        "prefetch went on after the release"
    );

    let handle = acquire();
    eventually("prefetch did not start again", &|| {
        large_reads() > in_flight
    });
    assert_same_files(&root.join("src"), handle.mountpoint());
    drop(handle);
    release();
    eventually("cache files left open", &|| cache_files_open() == 0);
}

/// A file read the predecessor took from the FUSE device and never answered, as a snapshotter
/// killed mid-read leaves it, is answered after the takeover. This test stands in for systemd's
/// fd store, and for the dying predecessor once its workers are stopped. `NYDUS_E2E_ROOT` holds
/// `src/data/f1`, `bootstrap` and `blobs/<blob id>`.
#[test]
#[ignore = "needs root, FUSE and Linux >= 6.9; run misc/fanotify/fuse-takeover-test.sh"]
fn fusedev_takeover_answers_a_read_in_flight() {
    const FUSE_READ: u32 = 15;
    let root = e2e_root();
    let notify_path = root.join("notify.sock");
    let notify = std::os::unix::net::UnixDatagram::bind(&notify_path).unwrap();
    // SAFETY: the script runs this test alone, and nothing else reads the environment yet.
    unsafe { std::env::set_var("NOTIFY_SOCKET", &notify_path) };
    let image_ref = format!("{}/e2e/takeover:1", serve_blobs(root.join("blobs")));
    let runtime = compio::runtime::Runtime::new().unwrap();

    let old = DaemonSupervisor::new(registry_config(&root));
    let handle = runtime
        .block_on(old.ensure_instance(
            &image_ref,
            &root.join("bootstrap"),
            "k1",
            Some(FsDriverType::Fusedev),
        ))
        .unwrap();
    let fuse = loop {
        let (mut buf, mut fds) = ([0u8; 256], [-1; 1]);
        if sendfd::RecvWithFd::recv_with_fd(&notify, &mut buf, &mut fds)
            .unwrap()
            .1
            == 1
        {
            // SAFETY: the descriptor was just received and is owned only by this test.
            break unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[0]) };
        }
    };
    let mut file = fs::File::open(handle.mountpoint().join("data/f1")).unwrap();
    let daemon = runtime.block_on(old.instances.read())[&image_ref]
        .daemon
        .clone();
    daemon.stop();
    daemon.wait_service().unwrap();

    let (answered_tx, answered) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut data = Vec::new();
        answered_tx.send(file.read_to_end(&mut data).map(|_| data))
    });
    let mut queued = libc::pollfd {
        fd: fuse.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `queued` is one valid `pollfd`.
    assert_eq!(unsafe { libc::poll(&mut queued, 1, 10_000) }, 1);
    let mut request = vec![0u8; 2 << 20];
    // SAFETY: `request` is writable for its length.
    let len = unsafe { libc::read(queued.fd, request.as_mut_ptr().cast(), request.len()) };
    assert!(len > 8, "{}", io::Error::last_os_error());
    assert_eq!(request[4..8], FUSE_READ.to_ne_bytes());

    let new = DaemonSupervisor::new(registry_config(&root));
    let records = new.read_persisted_records();
    runtime
        .block_on(new.restore_instance(&records[0], fuse.as_raw_fd()))
        .unwrap();
    let data = answered
        .recv_timeout(Duration::from_secs(20))
        .expect("the read in flight was never answered")
        .unwrap();
    assert!(data == fs::read(root.join("src/data/f1")).unwrap());
    // Dropping the predecessor would unmount what the successor serves.
    std::mem::forget((old, handle, daemon));
    runtime.block_on(new.release(&image_ref, "k1")).unwrap();
}
