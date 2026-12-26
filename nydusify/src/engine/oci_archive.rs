// Copyright (C) 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: (Apache-2.0 AND BSD-3-Clause)

//! Reading and writing images as **OCI Image Layout** tarballs.
//!
//! `nydusify copy` accepts `file://<path>` on either side: as a source it
//! imports an image from such a tarball, as a target it exports one. That is the
//! shape `containerd`'s import/export produces, and what the Go nydusify used
//! for its save/load flow, so archives round-trip between the two.
//!
//! The layout inside the tar is the one the OCI image-layout spec defines:
//!
//! ```text
//! oci-layout                  {"imageLayoutVersion": "1.0.0"}
//! index.json                  one manifest descriptor, tagged with the ref name
//! blobs/sha256/<hex>          manifest, config and every layer, by digest
//! ```
//!
//! Blobs are streamed through a staging directory rather than buffered: a nydus
//! data blob is routinely hundreds of megabytes, and an image can hold many.

use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use registry_client::Descriptor;
use registry_client::types::{Index, Manifest, verify_digest, verify_file_digest};

use crate::engine::oci::{is_index, select_platform};
use tracing::debug;

/// Marker file every OCI layout carries, and the only version we emit.
const OCI_LAYOUT_FILE: &str = "oci-layout";
const OCI_LAYOUT_VERSION: &str = "1.0.0";
const INDEX_FILE: &str = "index.json";
/// Annotation carrying the image reference an archive entry was saved under.
const ANNOTATION_REF_NAME: &str = "org.opencontainers.image.ref.name";

/// The local path behind a `file://` reference, or `None` for a registry ref.
///
/// `file://./rel` and `file:///abs` are both accepted, matching the Go tool;
/// the path is resolved against the current directory so callers get an
/// absolute one either way.
pub fn local_path(reference: &str) -> Result<Option<PathBuf>> {
    let Some(rest) = reference.strip_prefix("file://") else {
        return Ok(None);
    };
    if rest.is_empty() {
        bail!("file:// reference has no path");
    }
    let path = PathBuf::from(rest);
    let abs = if path.is_absolute() {
        path
    } else {
        std::env::current_dir()
            .context("resolve the current directory for a relative file:// path")?
            .join(path)
    };
    Ok(Some(abs))
}

/// An image read out of an OCI layout tarball.
#[derive(Debug)]
pub struct ImportedImage {
    /// Raw manifest JSON.
    pub manifest_bytes: Vec<u8>,
    /// The manifest's own descriptor (digest, size, media type).
    pub descriptor: Descriptor,
    /// Parsed manifest, for walking config and layers.
    pub manifest: Manifest,
    /// Reference the archive recorded, when it carried one.
    pub ref_name: Option<String>,
    /// Whether an index the image was picked from lists nydus images: an OCI image among them is
    /// the original of one.
    pub beside_nydus: bool,
    /// Directory holding the unpacked `blobs/sha256/<hex>` files.
    blobs_dir: PathBuf,
}

impl ImportedImage {
    /// On-disk path of the blob `desc` names, after checking that the file
    /// holds exactly the bytes the manifest promises: the archive is untrusted
    /// and its blobs are pushed or built from as they are.
    pub fn blob_path(&self, desc: &Descriptor) -> Result<PathBuf> {
        let digest = &desc.digest;
        let path = blob_file(&self.blobs_dir, digest)?;
        let md = std::fs::symlink_metadata(&path)
            .with_context(|| format!("archive is missing blob {digest}"))?;
        if !md.is_file() {
            bail!("archive blob {digest} is not a regular file");
        }
        if md.len() != desc.size {
            bail!(
                "archive blob {digest} is {} bytes, but the manifest says {}",
                md.len(),
                desc.size
            );
        }
        verify_file_digest(&path, digest)?;
        Ok(path)
    }
}

/// Unpack an OCI layout tarball into `dest` and resolve the image for
/// `platform` in it.
///
/// `dest` is expected to be an empty staging directory owned by the caller.
pub fn import(archive: &Path, dest: &Path, platform: &str) -> Result<ImportedImage> {
    import_with(archive, dest, platform, select_platform)
}

/// How an index entry is picked for a platform: [`select_platform`], or
/// [`crate::engine::oci::select_source_platform`] to prefer the OCI half of a
/// dual-manifest image.
pub type SelectPlatform = for<'a> fn(&'a Index, &str) -> Result<&'a Descriptor>;

/// [`import`], picking index entries with `select`.
pub fn import_with(
    archive: &Path,
    dest: &Path,
    platform: &str,
    select: SelectPlatform,
) -> Result<ImportedImage> {
    let file = std::fs::File::open(archive)
        .with_context(|| format!("open archive {}", archive.display()))?;
    // Accept a gzip'd archive too: `docker save | gzip` is a common shape and
    // the Go tool's import decompresses transparently.
    let mut probe = [0u8; 2];
    let gzipped = {
        use std::io::Read as _;
        let mut f = std::fs::File::open(archive)?;
        f.read_exact(&mut probe).is_ok() && probe == [0x1f, 0x8b]
    };
    let file = crate::signal::CancelOnSignal(file);
    if gzipped {
        let mut ar = tar::Archive::new(flate2::read::GzDecoder::new(file));
        unpack_sanitized(&mut ar, dest)?;
    } else {
        let mut ar = tar::Archive::new(file);
        unpack_sanitized(&mut ar, dest)?;
    }

    let index_bytes = std::fs::read(dest.join(INDEX_FILE))
        .with_context(|| format!("archive {} has no {INDEX_FILE}", archive.display()))?;
    let index: Index = serde_json::from_slice(&index_bytes)
        .with_context(|| format!("parse {INDEX_FILE} in {}", archive.display()))?;

    let blobs_dir = dest.join("blobs");
    let top = pick_entry(&index, platform, select)
        .with_context(|| format!("select an image from archive {}", archive.display()))?;
    // The name is recorded on the top-level entry, also when that entry is an
    // index (what `ctr images export` writes for a multi-platform image).
    let ref_name = top
        .annotations
        .as_ref()
        .and_then(|a| a.get(ANNOTATION_REF_NAME))
        .cloned();
    let mut descriptor = top.clone();
    let mut manifest_bytes = read_manifest_blob(&blobs_dir, &descriptor)?;
    let mut beside_nydus = index.manifests.iter().any(registry_client::is_nydus_entry);
    if is_index(Some(&descriptor.media_type), &manifest_bytes) {
        let nested: Index = serde_json::from_slice(&manifest_bytes)
            .with_context(|| format!("parse index {}", descriptor.digest))?;
        descriptor = select(&nested, platform)
            .with_context(|| format!("select {platform} from index {}", descriptor.digest))?
            .clone();
        beside_nydus |= nested.manifests.iter().any(registry_client::is_nydus_entry);
        manifest_bytes = read_manifest_blob(&blobs_dir, &descriptor)?;
        if is_index(Some(&descriptor.media_type), &manifest_bytes) {
            bail!("archive nests indexes more than one level deep");
        }
    }
    let manifest: Manifest =
        serde_json::from_slice(&manifest_bytes).context("parse archive manifest")?;

    Ok(ImportedImage {
        manifest_bytes,
        descriptor,
        manifest,
        ref_name,
        beside_nydus,
        blobs_dir,
    })
}

/// The `index.json` entry to import: the only one, or the one for `platform`.
fn pick_entry<'a>(
    index: &'a Index,
    platform: &str,
    select: SelectPlatform,
) -> Result<&'a Descriptor> {
    match index.manifests.as_slice() {
        [] => bail!("the archive lists no manifests"),
        [only] => Ok(only),
        _ => select(index, platform),
    }
}

/// Read a manifest or index blob and check it against its descriptor.
fn read_manifest_blob(blobs_dir: &Path, desc: &Descriptor) -> Result<Vec<u8>> {
    let path = blob_file(blobs_dir, &desc.digest)?;
    if !std::fs::symlink_metadata(&path).is_ok_and(|md| md.is_file()) {
        bail!("archive is missing manifest blob {}", desc.digest);
    }
    let bytes =
        std::fs::read(&path).with_context(|| format!("read manifest blob {}", path.display()))?;
    verify_digest(&bytes, &desc.digest)
        .context("archive manifest does not match the digest its index records")?;
    Ok(bytes)
}

/// `<blobs_dir>/sha256/<hex>`. The digest was validated when its descriptor was
/// parsed, so the hex is safe to join.
fn blob_file(blobs_dir: &Path, digest: &str) -> Result<PathBuf> {
    let hex = digest
        .strip_prefix("sha256:")
        .with_context(|| format!("unsupported digest algorithm in {digest}"))?;
    Ok(blobs_dir.join("sha256").join(hex))
}

/// Unpack `archive` into `dest`, refusing entries that escape it.
///
/// A tarball is untrusted input; without this a `../` entry would let it write
/// anywhere the process can (the classic Zip-Slip). Only regular files and
/// directories are unpacked: an OCI layout has no use for anything else, and a
/// planted symlink at `blobs/sha256/<hex>` would make us read (and push) a
/// host file of the archive's choosing. `docker save` adds symlinks for its
/// legacy layout, so the rest is skipped rather than refused.
fn unpack_sanitized<R: std::io::Read>(archive: &mut tar::Archive<R>, dest: &Path) -> Result<()> {
    std::fs::create_dir_all(dest)
        .with_context(|| format!("create archive staging dir {}", dest.display()))?;
    for entry in archive.entries().context("read archive entries")? {
        let mut entry = entry.context("read archive entry")?;
        let path = entry.path().context("archive entry path")?.into_owned();
        if path.components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir | std::path::Component::RootDir
            )
        }) {
            bail!("archive entry {:?} escapes the extraction directory", path);
        }
        let kind = entry.header().entry_type();
        if !kind.is_file() && !kind.is_dir() {
            debug!(?path, ?kind, "skipping a non-regular archive entry");
            continue;
        }
        entry
            .unpack_in(dest)
            .with_context(|| format!("unpack archive entry {:?}", path))?;
    }
    Ok(())
}

/// A blob to place in an exported archive.
pub struct ArchiveBlob {
    pub digest: String,
    pub size: u64,
    /// Staged file holding the blob's bytes.
    pub path: PathBuf,
}

/// Write an OCI layout tarball containing `manifest` and `blobs`.
///
/// `ref_name` is recorded on the manifest descriptor so a later import (or
/// `containerd image import`) knows what the image was called.
pub fn export(
    out: &Path,
    manifest_bytes: &[u8],
    manifest_media_type: &str,
    ref_name: &str,
    blobs: &[ArchiveBlob],
) -> Result<()> {
    let parent = match out.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    std::fs::create_dir_all(parent)
        .with_context(|| format!("create archive directory {}", parent.display()))?;
    // Written beside `out` and renamed over it once complete, so a failed or
    // interrupted export leaves no partial archive and keeps a previous one.
    // A temporary file is private (0600); an archive is not.
    let permissions = std::os::unix::fs::PermissionsExt::from_mode(0o644);
    let file = tempfile::Builder::new()
        .prefix(".archive")
        .permissions(permissions)
        .tempfile_in(parent)
        .with_context(|| format!("create a temporary archive in {}", parent.display()))?;
    let mut builder = tar::Builder::new(file);

    let layout = format!("{{\"imageLayoutVersion\":\"{OCI_LAYOUT_VERSION}\"}}");
    append_bytes(&mut builder, OCI_LAYOUT_FILE, layout.as_bytes())?;

    let manifest_digest = registry_client::types::sha256_digest(manifest_bytes);
    let mut annotations = std::collections::BTreeMap::new();
    annotations.insert(ANNOTATION_REF_NAME.to_string(), ref_name.to_string());
    let manifest_desc = Descriptor {
        media_type: manifest_media_type.to_string(),
        digest: manifest_digest.clone(),
        size: manifest_bytes.len() as u64,
        annotations: Some(annotations),
        ..Descriptor::default()
    };
    let index = Index {
        schema_version: 2,
        media_type: Some(registry_client::types::MEDIA_TYPE_OCI_INDEX.to_string()),
        manifests: vec![manifest_desc],
        ..Index::default()
    };
    let index_bytes = serde_json::to_vec(&index).context("serialize archive index.json")?;
    append_bytes(&mut builder, INDEX_FILE, &index_bytes)?;

    append_bytes(
        &mut builder,
        &blob_entry_path(&manifest_digest)?,
        manifest_bytes,
    )?;
    // A source manifest may list one layer twice; its blob is stored once.
    let mut written = std::collections::HashSet::new();
    for blob in blobs {
        if !written.insert(blob.digest.as_str()) {
            continue;
        }
        let name = blob_entry_path(&blob.digest)?;
        let mut f = crate::signal::CancelOnSignal(
            std::fs::File::open(&blob.path)
                .with_context(|| format!("open blob {} for archiving", blob.path.display()))?,
        );
        let mut header = tar::Header::new_gnu();
        header.set_size(blob.size);
        header.set_mode(0o644);
        header.set_mtime(0);
        header.set_entry_type(tar::EntryType::Regular);
        header.set_cksum();
        builder
            .append_data(&mut header, &name, &mut f)
            .with_context(|| format!("append blob {} to the archive", blob.digest))?;
    }

    let mut file = builder.into_inner().context("finish archive")?;
    file.flush()?;
    file.persist(out)
        .with_context(|| format!("move the archive into place at {}", out.display()))?;
    Ok(())
}

/// `blobs/sha256/<hex>` path for a digest.
fn blob_entry_path(digest: &str) -> Result<String> {
    let hex = digest
        .strip_prefix("sha256:")
        .with_context(|| format!("unsupported digest algorithm in {digest}"))?;
    Ok(format!("blobs/sha256/{hex}"))
}

fn append_bytes<W: Write>(builder: &mut tar::Builder<W>, name: &str, bytes: &[u8]) -> Result<()> {
    let mut header = tar::Header::new_gnu();
    header.set_size(bytes.len() as u64);
    header.set_mode(0o644);
    header.set_mtime(0);
    header.set_entry_type(tar::EntryType::Regular);
    header.set_cksum();
    builder
        .append_data(&mut header, name, bytes)
        .with_context(|| format!("append {name} to the archive"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_client::types::{MEDIA_TYPE_OCI_INDEX, MEDIA_TYPE_OCI_MANIFEST, sha256_digest};

    const PLATFORM: &str = "linux/amd64";

    /// A layout tar built entry by entry: `(name, Some(bytes))` is a regular
    /// file, `(name, None)` with a `link` target a symlink.
    fn layout_tar(dir: &Path, files: &[(&str, &[u8])], symlinks: &[(&str, &Path)]) -> PathBuf {
        let mut builder = tar::Builder::new(Vec::new());
        for (name, target) in symlinks {
            let mut link = tar::Header::new_gnu();
            link.set_size(0);
            link.set_mode(0o777);
            link.set_entry_type(tar::EntryType::Symlink);
            builder.append_link(&mut link, name, target).unwrap();
        }
        for (name, bytes) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o644);
            header.set_entry_type(tar::EntryType::Regular);
            header.set_cksum();
            builder.append_data(&mut header, name, *bytes).unwrap();
        }
        let path = dir.join("layout.tar");
        std::fs::write(&path, builder.into_inner().unwrap()).unwrap();
        path
    }

    fn blob_name(digest: &str) -> String {
        format!("blobs/sha256/{}", digest.strip_prefix("sha256:").unwrap())
    }

    fn index_json(entries: &[serde_json::Value]) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": MEDIA_TYPE_OCI_INDEX,
            "manifests": entries,
        }))
        .unwrap()
    }

    fn manifest_entry(bytes: &[u8], arch: Option<&str>) -> serde_json::Value {
        let mut entry = serde_json::json!({
            "mediaType": MEDIA_TYPE_OCI_MANIFEST,
            "digest": sha256_digest(bytes),
            "size": bytes.len(),
        });
        if let Some(arch) = arch {
            entry["platform"] = serde_json::json!({"os": "linux", "architecture": arch});
        }
        entry
    }

    #[test]
    fn a_failed_export_keeps_the_previous_archive_and_leaves_nothing_behind() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.tar");
        std::fs::write(&out, b"the previous archive").unwrap();
        let missing = ArchiveBlob {
            digest: sha256_digest(b"layer"),
            size: 5,
            path: dir.path().join("no-such-blob"),
        };
        let manifest = br#"{"schemaVersion":2}"#;
        let mt = registry_client::types::MEDIA_TYPE_OCI_MANIFEST;
        assert!(export(&out, manifest, mt, "localhost/app:v1", &[missing]).is_err());
        assert_eq!(std::fs::read(&out).unwrap(), b"the previous archive");
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["out.tar"], "a partial archive was left behind");

        export(&out, manifest, mt, "localhost/app:v1", &[]).unwrap();
        let md = std::fs::metadata(&out).unwrap();
        assert_eq!(md.permissions().mode() & 0o777, 0o644);
        assert!(md.len() > 1024);
    }

    #[test]
    fn a_planted_symlink_blob_is_not_read_through() {
        // The layer blob is a symlink to a host file whose bytes even match the
        // manifest. Following it would push that host file to the registry.
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("host-secret");
        std::fs::write(&secret, b"host secret").unwrap();
        let config = staged(dir.path(), "config", b"{}");
        let layer = staged(dir.path(), "layer", b"host secret");
        let manifest = sample_manifest(&config, &layer);
        let index = index_json(&[manifest_entry(&manifest, None)]);
        let archive = layout_tar(
            dir.path(),
            &[
                ("index.json", &index),
                (&blob_name(&sha256_digest(&manifest)), &manifest),
                (&blob_name(&config.digest), b"{}"),
            ],
            &[(&blob_name(&layer.digest), &secret)],
        );

        let imported = import(&archive, &dir.path().join("dest"), PLATFORM).unwrap();
        let err = imported
            .blob_path(&imported.manifest.layers[0])
            .unwrap_err();
        assert!(format!("{err:#}").contains("missing blob"), "{err:#}");
    }

    #[test]
    fn archive_blobs_are_checked_against_the_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let config = staged(dir.path(), "config", b"{}");
        let layer = staged(dir.path(), "layer", b"the real layer");
        let manifest = sample_manifest(&config, &layer);
        let index = index_json(&[manifest_entry(&manifest, None)]);
        let archive = layout_tar(
            dir.path(),
            &[
                ("index.json", &index),
                (&blob_name(&sha256_digest(&manifest)), &manifest),
                (&blob_name(&config.digest), b"{}"),
                // Same length, other bytes.
                (&blob_name(&layer.digest), b"a forged layer"),
            ],
            &[],
        );

        let imported = import(&archive, &dir.path().join("dest"), PLATFORM).unwrap();
        imported.blob_path(&imported.manifest.config).unwrap();
        let err = imported
            .blob_path(&imported.manifest.layers[0])
            .unwrap_err();
        assert!(format!("{err:#}").contains("digest mismatch"), "{err:#}");
    }

    #[test]
    fn import_selects_the_requested_platform() {
        let dir = tempfile::tempdir().unwrap();
        let config = staged(dir.path(), "config", b"{}");
        let amd = staged(dir.path(), "amd", b"amd64 layer");
        let arm = staged(dir.path(), "arm", b"arm64 layer");
        let amd_manifest = sample_manifest(&config, &amd);
        let arm_manifest = sample_manifest(&config, &arm);
        let files = |index: &[u8]| -> Vec<(String, Vec<u8>)> {
            vec![
                ("index.json".into(), index.to_vec()),
                (
                    blob_name(&sha256_digest(&amd_manifest)),
                    amd_manifest.clone(),
                ),
                (
                    blob_name(&sha256_digest(&arm_manifest)),
                    arm_manifest.clone(),
                ),
            ]
        };
        let entries = [
            manifest_entry(&amd_manifest, Some("amd64")),
            manifest_entry(&arm_manifest, Some("arm64")),
        ];

        // Two platform entries at the top of index.json.
        let flat = files(&index_json(&entries));
        let flat: Vec<(&str, &[u8])> = flat
            .iter()
            .map(|(n, b)| (n.as_str(), b.as_slice()))
            .collect();
        let sub = dir.path().join("flat");
        std::fs::create_dir_all(&sub).unwrap();
        let archive = layout_tar(&sub, &flat, &[]);
        let imported = import(&archive, &sub.join("dest"), "linux/arm64").unwrap();
        assert_eq!(imported.manifest.layers[0].digest, arm.digest);

        // One top entry that is itself an index, as `ctr images export` writes.
        let nested = index_json(&entries);
        let top = serde_json::json!({
            "mediaType": MEDIA_TYPE_OCI_INDEX,
            "digest": sha256_digest(&nested),
            "size": nested.len(),
            "annotations": {ANNOTATION_REF_NAME: "app:multi"},
        });
        let mut all = files(&index_json(&[top]));
        all.push((blob_name(&sha256_digest(&nested)), nested.clone()));
        let all: Vec<(&str, &[u8])> = all
            .iter()
            .map(|(n, b)| (n.as_str(), b.as_slice()))
            .collect();
        let sub = dir.path().join("nested");
        std::fs::create_dir_all(&sub).unwrap();
        let archive = layout_tar(&sub, &all, &[]);
        let imported = import(&archive, &sub.join("dest"), "linux/arm64").unwrap();
        assert_eq!(imported.manifest.layers[0].digest, arm.digest);
        assert_eq!(imported.ref_name.as_deref(), Some("app:multi"));
    }

    fn staged(dir: &Path, name: &str, bytes: &[u8]) -> ArchiveBlob {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        ArchiveBlob {
            digest: sha256_digest(bytes),
            size: bytes.len() as u64,
            path,
        }
    }

    fn sample_manifest(config: &ArchiveBlob, layer: &ArchiveBlob) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": MEDIA_TYPE_OCI_MANIFEST,
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": config.digest,
                "size": config.size,
            },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": layer.digest,
                "size": layer.size,
            }],
        }))
        .unwrap()
    }

    #[test]
    fn file_refs_resolve_to_absolute_paths() {
        assert_eq!(
            local_path("file:///tmp/image.tar").unwrap(),
            Some(PathBuf::from("/tmp/image.tar"))
        );
        // A registry reference is left alone.
        assert_eq!(local_path("localhost:5077/redis:7.0.1").unwrap(), None);
        // Relative paths become absolute rather than depending on the cwd later.
        let rel = local_path("file://./out.tar").unwrap().unwrap();
        assert!(rel.is_absolute());
        assert!(rel.ends_with("out.tar"));
        // An empty path is a mistake worth naming.
        assert!(local_path("file://").is_err());
    }

    #[test]
    fn export_then_import_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let config = staged(dir.path(), "config", b"{\"architecture\":\"amd64\"}");
        let layer = staged(dir.path(), "layer", b"layer-bytes-here");
        let manifest_bytes = sample_manifest(&config, &layer);

        let archive = dir.path().join("saved.tar");
        export(
            &archive,
            &manifest_bytes,
            MEDIA_TYPE_OCI_MANIFEST,
            "localhost:5077/app:nydus",
            &[config, layer],
        )
        .unwrap();

        let dest = dir.path().join("unpacked");
        let imported = import(&archive, &dest, PLATFORM).unwrap();

        assert_eq!(imported.manifest_bytes, manifest_bytes);
        assert_eq!(
            imported.ref_name.as_deref(),
            Some("localhost:5077/app:nydus")
        );
        assert_eq!(imported.manifest.layers.len(), 1);
        // Every blob the manifest names is present and intact.
        let cfg = imported.blob_path(&imported.manifest.config).unwrap();
        assert_eq!(
            std::fs::read(cfg).unwrap(),
            b"{\"architecture\":\"amd64\"}".to_vec()
        );
        let lyr = imported.blob_path(&imported.manifest.layers[0]).unwrap();
        assert_eq!(std::fs::read(lyr).unwrap(), b"layer-bytes-here".to_vec());
    }

    /// A manifest that lists one layer twice must not get two tar entries for
    /// its blob: readers disagree on which duplicate wins.
    #[test]
    fn export_writes_a_repeated_blob_once() {
        let dir = tempfile::tempdir().unwrap();
        let config = staged(dir.path(), "config", b"{}");
        let layer = staged(dir.path(), "layer", b"layer-bytes-here");
        let again = staged(dir.path(), "layer-again", b"layer-bytes-here");
        let manifest = sample_manifest(&config, &layer);
        let layer_entry = blob_entry_path(&layer.digest).unwrap();
        let archive = dir.path().join("saved.tar");
        export(
            &archive,
            &manifest,
            MEDIA_TYPE_OCI_MANIFEST,
            "localhost:5077/app:nydus",
            &[config, layer, again],
        )
        .unwrap();

        let mut ar = tar::Archive::new(std::fs::File::open(&archive).unwrap());
        let copies = ar
            .entries()
            .unwrap()
            .filter(|e| e.as_ref().unwrap().path().unwrap().to_str() == Some(layer_entry.as_str()))
            .count();
        assert_eq!(copies, 1);
    }

    #[test]
    fn import_rejects_a_tampered_manifest() {
        // index.json records the manifest digest; a mismatch means the archive
        // was altered, and importing it would push something else entirely.
        let dir = tempfile::tempdir().unwrap();
        let config = staged(dir.path(), "config", b"{}");
        let layer = staged(dir.path(), "layer", b"l");
        let manifest_bytes = sample_manifest(&config, &layer);
        let archive = dir.path().join("saved.tar");
        export(
            &archive,
            &manifest_bytes,
            MEDIA_TYPE_OCI_MANIFEST,
            "app:v1",
            &[config, layer],
        )
        .unwrap();

        let dest = dir.path().join("unpacked");
        import(&archive, &dest, PLATFORM).unwrap();
        // Corrupt the manifest blob in place, then re-import from the directory
        // by rebuilding an archive around the tampered bytes.
        let hex = sha256_digest(&manifest_bytes)
            .strip_prefix("sha256:")
            .unwrap()
            .to_string();
        let manifest_blob = dest.join("blobs").join("sha256").join(&hex);
        std::fs::write(&manifest_blob, b"{\"schemaVersion\":2}").unwrap();

        let repacked = dir.path().join("tampered.tar");
        {
            let f = std::fs::File::create(&repacked).unwrap();
            let mut b = tar::Builder::new(f);
            b.append_dir_all(".", &dest).unwrap();
            b.into_inner().unwrap();
        }
        let err = import(&repacked, &dir.path().join("unpacked2"), PLATFORM).unwrap_err();
        assert!(
            format!("{err:#}").contains("digest"),
            "expected a digest mismatch, got: {err:#}"
        );
    }

    #[test]
    fn import_refuses_entries_that_escape_the_destination() {
        // The tar crate refuses to *write* a `..` path, so the malicious entry
        // is built by poking the raw header name -- which is exactly what a
        // hostile archive would contain.
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("evil.tar");
        let data = b"pwned";
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_entry_type(tar::EntryType::Regular);
        {
            let name = &mut header.as_gnu_mut().unwrap().name;
            let evil = b"../escaped";
            name[..evil.len()].copy_from_slice(evil);
        }
        header.set_cksum();

        let mut bytes = Vec::new();
        bytes.extend_from_slice(header.as_bytes());
        bytes.extend_from_slice(data);
        bytes.resize(bytes.len().div_ceil(512) * 512, 0);
        bytes.extend_from_slice(&[0u8; 1024]); // two zero blocks terminate a tar
        std::fs::write(&archive, &bytes).unwrap();

        let err = import(&archive, &dir.path().join("dest"), PLATFORM).unwrap_err();
        assert!(
            format!("{err:#}").contains("escapes"),
            "expected the traversal guard to fire, got: {err:#}"
        );
        assert!(
            !dir.path().join("escaped").exists(),
            "the entry must not have been written outside the destination"
        );
    }

    /// Build a tar whose single regular entry carries `name` verbatim, bypassing
    /// the tar crate's own refusal to write hostile paths.
    fn tar_with_raw_entry_name(name: &[u8], data: &[u8]) -> Vec<u8> {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_entry_type(tar::EntryType::Regular);
        {
            let field = &mut header.as_gnu_mut().unwrap().name;
            field[..name.len()].copy_from_slice(name);
        }
        header.set_cksum();

        let mut bytes = Vec::new();
        bytes.extend_from_slice(header.as_bytes());
        bytes.extend_from_slice(data);
        bytes.resize(bytes.len().div_ceil(512) * 512, 0);
        bytes.extend_from_slice(&[0u8; 1024]); // two zero blocks terminate a tar
        bytes
    }

    fn unpack_bytes(bytes: &[u8], dest: &Path) -> Result<()> {
        let mut archive = tar::Archive::new(std::io::Cursor::new(bytes.to_vec()));
        unpack_sanitized(&mut archive, dest)
    }

    #[test]
    fn unpack_creates_parent_directories_for_nested_entries() {
        // A layout tarball names blobs `blobs/sha256/<hex>`, so the nested-path
        // case is the normal one, not an edge case.
        let dir = tempfile::tempdir().unwrap();
        let mut builder = tar::Builder::new(Vec::new());
        let payload = b"nested";
        let mut header = tar::Header::new_gnu();
        header.set_size(payload.len() as u64);
        header.set_mode(0o644);
        header.set_entry_type(tar::EntryType::Regular);
        header.set_cksum();
        builder
            .append_data(&mut header, "blobs/sha256/abc", &payload[..])
            .unwrap();
        let bytes = builder.into_inner().unwrap();

        let dest = dir.path().join("dest");
        unpack_bytes(&bytes, &dest).unwrap();
        assert_eq!(
            std::fs::read(dest.join("blobs").join("sha256").join("abc")).unwrap(),
            payload
        );
    }

    #[test]
    fn unpack_accepts_dot_slash_prefixed_entries() {
        // `docker save` and `ctr images export` emit `./`-prefixed names and a
        // bare `.` directory entry. Those are CurDir components, not ParentDir,
        // so the guard must let them through — rejecting them would make the
        // importer useless against real archives.
        let dir = tempfile::tempdir().unwrap();
        let bytes = tar_with_raw_entry_name(b"./index.json", b"{}");

        let dest = dir.path().join("dest");
        unpack_bytes(&bytes, &dest).unwrap();
        assert_eq!(std::fs::read(dest.join("index.json")).unwrap(), b"{}");
    }

    #[test]
    fn unpack_refuses_absolute_entry_paths() {
        // Upstream normalizes an absolute name into the destination; we reject it
        // outright. An OCI layout has no business naming absolute paths, and
        // refusing is the safer half of the ambiguity.
        let dir = tempfile::tempdir().unwrap();
        let bytes = tar_with_raw_entry_name(b"/etc/nydus-pwned", b"x");

        let dest = dir.path().join("dest");
        let err = unpack_bytes(&bytes, &dest).unwrap_err();
        assert!(
            format!("{err:#}").contains("escapes"),
            "expected the traversal guard to fire, got: {err:#}"
        );
        assert!(!Path::new("/etc/nydus-pwned").exists());
    }

    #[test]
    fn unpack_refuses_traversal_hidden_mid_path() {
        // `a/../../b` has no leading `..`, so a guard that only inspected the
        // first component would pass it through.
        let dir = tempfile::tempdir().unwrap();
        let bytes = tar_with_raw_entry_name(b"blobs/../../escaped", b"x");

        let dest = dir.path().join("dest");
        let err = unpack_bytes(&bytes, &dest).unwrap_err();
        assert!(
            format!("{err:#}").contains("escapes"),
            "expected the traversal guard to fire, got: {err:#}"
        );
        assert!(!dir.path().join("escaped").exists());
    }

    #[test]
    fn unpack_does_not_follow_a_symlink_out_of_the_destination() {
        // The traversal guard is per-entry-name, so it cannot see this one: a
        // legal-looking symlink is planted first, then a legal-looking file is
        // written "through" it. The symlink is never created, so the file lands
        // inside the destination.
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();

        let mut builder = tar::Builder::new(Vec::new());
        let mut link = tar::Header::new_gnu();
        link.set_size(0);
        link.set_mode(0o777);
        link.set_entry_type(tar::EntryType::Symlink);
        builder
            .append_link(&mut link, "escape", outside.to_str().unwrap())
            .unwrap();
        let payload = b"pwned";
        let mut file = tar::Header::new_gnu();
        file.set_size(payload.len() as u64);
        file.set_mode(0o644);
        file.set_entry_type(tar::EntryType::Regular);
        file.set_cksum();
        builder
            .append_data(&mut file, "escape/planted", &payload[..])
            .unwrap();
        let bytes = builder.into_inner().unwrap();

        let dest = dir.path().join("dest");
        unpack_bytes(&bytes, &dest).unwrap();
        assert!(!dest.join("escape").is_symlink());
        assert!(
            !outside.join("planted").exists(),
            "a symlinked entry must not write outside the destination"
        );
    }
}
