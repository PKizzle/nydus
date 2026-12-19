// Copyright (C) 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: (Apache-2.0 AND BSD-3-Clause)

//! `nydusify convert --reverse`: turn a nydus image back into an OCI image.
//!
//! Per platform: pull the nydus manifest, its bootstrap and data blobs, have
//! `nydus-image unpack` write the filesystem out as a tar, gzip it in one
//! streaming pass that also yields the diff id, rewrite the config's
//! `rootfs.diff_ids`/history, and publish manifest (and index).
//!
//! How the layers are rebuilt depends on what the image carries:
//!
//! * **per layer** -- every data blob ends in a RAFS blob TOC
//!   (`--blob-inline-meta`, what the Go nydusify and the containerd converter
//!   publish): each blob holds its own layer bootstrap, which still records the
//!   layer's OCI whiteouts, so each one unpacks into exactly one OCI layer.
//! * **original layers** -- an `--oci-ref` (zran) image references the source
//!   image's own layers, and the manifest carries them byte-identical. They are
//!   published again as they are; nothing is unpacked.
//! * **flattened** -- otherwise the merged bootstrap is the only filesystem
//!   description there is (this tool's standard-mode output), and whiteouts were
//!   applied when it was merged, so the image becomes a single layer.

use std::fs::File;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use flate2::Compression;
use flate2::write::GzEncoder;
use registry_client::types::{
    History, ImageConfig, MEDIA_TYPE_DOCKER_LAYER_TAR, MEDIA_TYPE_DOCKER_LAYER_TAR_GZIP,
    MEDIA_TYPE_DOCKER_MANIFEST, MEDIA_TYPE_OCI_LAYER_TAR_GZIP, Manifest, Platform,
};
use registry_client::{Descriptor, ImageReference, Index, RegistryClient};
use sha2::{Digest, Sha256};
use tracing::info;

use crate::cli::ConvertArgs;
use crate::engine::bootstrap_layer;
use crate::engine::containerd_converter::ConvertRequest;
use crate::engine::manifest::{
    ANNOTATION_UNCOMPRESSED, BOOTSTRAP_HISTORY_COMMENT, BOOTSTRAP_HISTORY_CREATED_BY,
    assemble_index, validate_nydus_manifest,
};
use crate::engine::oci::{
    all_platform_selectors, blob_hex, client_options, is_index, parse_platform_list,
    select_nydus_platform,
};
use crate::engine::oci_archive::{self, ArchiveBlob, ImportedImage};
use crate::engine::retry::RetryPolicy;

/// Name of the tar header the builder writes last in a blob carrying its own
/// RAFS metadata (`nydus_storage::meta::toc::TOC_ENTRY_BLOB_TOC`).
const BLOB_TOC_ENTRY: &[u8] = b"rafs.blob.toc";

/// Set by the Go nydusify's `--oci-ref` on a data layer that holds only zran
/// metadata: the original OCI layer it stands for, by digest.
const ANNOTATION_NYDUS_REF: &str = "containerd.io/snapshot/nydus-ref";

/// `created_by` of the history entry a flattened image gets for its one layer.
const FLATTENED_HISTORY_CREATED_BY: &str = "nydusify convert --reverse";

/// Refuse forward-only options up front, before anything is pulled.
pub fn validate_args(args: &ConvertArgs) -> Result<()> {
    if args.source.len() != 1 {
        bail!("--reverse converts exactly one nydus image; pass a single --source");
    }
    for (set, flag) in [
        (args.oci_ref, "--oci-ref"),
        (args.with_referrer, "--with-referrer"),
        (args.attach_oci_manifest, "--attach-oci-manifest"),
        (args.prefetch_dir.is_some(), "--prefetch-dir"),
        (args.prefetch_patterns, "--prefetch-patterns"),
        (
            args.prefetch_pattern_file.is_some(),
            "--prefetch-pattern-file",
        ),
        (
            !args.append_in_bootstrap.is_empty(),
            "--append-in-bootstrap",
        ),
        (args.output_json.is_some(), "--output-json"),
    ] {
        if set {
            bail!("{flag} applies to a forward conversion and is not supported with --reverse");
        }
    }
    // The flag defaults to the forward conversion's zstd, so only that default and the
    // one thing reverse actually writes are accepted.
    if !matches!(args.compressor.as_str(), "zstd" | "gzip") {
        bail!(
            "--reverse writes gzip layers; --compressor {} is not supported",
            args.compressor
        );
    }
    Ok(())
}

/// Where the nydus image is read from.
enum Source<'a> {
    Registry {
        client: &'a RegistryClient,
        reference: &'a ImageReference,
    },
    Archive(Box<ImportedImage>),
}

impl Source<'_> {
    /// A local file holding `desc`'s bytes, digest-verified.
    async fn blob(&self, desc: &Descriptor, dir: &Path) -> Result<PathBuf> {
        let path = dir.join(blob_hex(&desc.digest));
        match self {
            Source::Registry { client, reference } => {
                client
                    .get_blob_to_file(&reference.repo, &desc.digest, desc.size, &path)
                    .await
                    .with_context(|| format!("download {}", desc.digest))?;
            }
            Source::Archive(image) => {
                let from = image.blob_path(desc)?;
                if std::fs::hard_link(&from, &path).is_err() {
                    std::fs::copy(&from, &path)
                        .with_context(|| format!("stage archive blob {}", desc.digest))?;
                }
            }
        }
        Ok(path)
    }

    /// The descriptor of an original layer the manifest names only by digest.
    async fn original(&self, digest: &str) -> Result<Descriptor> {
        let Source::Registry { client, reference } = self else {
            bail!(
                "the archive holds a Go nydusify --oci-ref image, whose original layers \
                 ({digest} and others) are not in the archive; reverse it from its registry"
            );
        };
        let size = client
            .blob_size(&reference.repo, digest)
            .await
            .with_context(|| format!("look up original layer {digest}"))?
            .with_context(|| {
                format!(
                    "original layer {digest} is not in {}: a Go nydusify --oci-ref image \
                     reads its layers from its own repository",
                    reference.repo
                )
            })?;
        Ok(Descriptor {
            media_type: MEDIA_TYPE_OCI_LAYER_TAR_GZIP.to_string(),
            digest: digest.to_string(),
            size,
            ..Descriptor::default()
        })
    }
}

/// One published (or archived) layer.
struct OciLayer {
    descriptor: Descriptor,
    diff_id: String,
    path: PathBuf,
}

/// The converted platform: what goes into the index.
struct Converted {
    manifest: Descriptor,
    platform: Option<Platform>,
}

pub async fn run(request: &ConvertRequest, workspace: &Path) -> Result<()> {
    tracing::warn!("nydus -> OCI reverse conversion is experimental");
    let retry = RetryPolicy::from_flags(request.push_retry_count, &request.push_retry_delay);
    let source_text = request
        .source
        .as_deref()
        .context("--reverse needs an image --source")?;

    if let Some(archive) = &request.source_archive {
        let imported = oci_archive::import(
            archive,
            &workspace.join("source-layout"),
            &request.platforms,
        )
        .with_context(|| format!("import --source-archive {}", archive.display()))?;
        let manifest = imported.manifest.clone();
        let source = Source::Archive(Box::new(imported));
        return publish_single(request, &source, &manifest, workspace, &retry).await;
    }

    let source_ref = ImageReference::parse(source_text)
        .with_context(|| format!("parse --source {source_text}"))?;
    let client = RegistryClient::new(
        &source_ref.api_host,
        client_options(
            request.source_insecure,
            request.source_plain_http,
            &request.ca_cert_files,
        ),
    )
    .context("build source registry client")?;
    let source = Source::Registry {
        client: &client,
        reference: &source_ref,
    };

    let fetched = client
        .get_manifest(&source_ref.repo, source_ref.manifest_reference())
        .await
        .with_context(|| format!("fetch source manifest {source_ref}"))?;
    if !is_index(fetched.content_type.as_deref(), &fetched.bytes) {
        if request.all_platforms || request.platforms.contains(',') {
            bail!("{source_ref} is a single manifest; it has exactly one platform to convert");
        }
        let manifest: Manifest =
            serde_json::from_slice(&fetched.bytes).context("parse source manifest")?;
        return publish_single(request, &source, &manifest, workspace, &retry).await;
    }

    let index: Index = serde_json::from_slice(&fetched.bytes).context("parse source index")?;
    let selectors = if request.all_platforms {
        all_platform_selectors(&index)
    } else {
        parse_platform_list(&request.platforms)?
    };
    // Resolve every selector before converting anything, so a typo costs nothing.
    let entries = selectors
        .iter()
        .map(|s| select_nydus_platform(&index, s).cloned())
        .collect::<Result<Vec<_>>>()?;
    match entries.as_slice() {
        [] => bail!("source index {source_ref} lists no platform-tagged manifests"),
        [entry] => {
            let manifest = fetch_manifest(&client, &source_ref, entry).await?;
            publish_single(request, &source, &manifest, workspace, &retry).await
        }
        _ => {
            let target = target_client(request)?;
            let mut converted = Vec::with_capacity(entries.len());
            for (i, entry) in entries.iter().enumerate() {
                let manifest = fetch_manifest(&client, &source_ref, entry).await?;
                let mut platform = entry.platform.clone();
                if let Some(p) = platform.as_mut() {
                    // The nydus marker described the source entry, not the OCI image.
                    p.os_features = None;
                }
                let (bytes, media_type, blobs) = convert_manifest(
                    request,
                    &source,
                    &manifest,
                    &workspace.join(format!("p{i}")),
                )
                .await?;
                let digest = push(&target, &bytes, &media_type, &blobs, false, &retry).await?;
                converted.push(Converted {
                    manifest: Descriptor {
                        media_type,
                        digest,
                        size: bytes.len() as u64,
                        ..Descriptor::default()
                    },
                    platform,
                });
            }
            let docker = converted[0].manifest.media_type == MEDIA_TYPE_DOCKER_MANIFEST;
            let index = assemble_index(
                !docker,
                converted
                    .into_iter()
                    .map(|c| Descriptor {
                        platform: c.platform,
                        ..c.manifest
                    })
                    .collect(),
            );
            let bytes = serde_json::to_vec(&index).context("serialize index")?;
            let media_type = index.media_type.clone().unwrap_or_default();
            let (target_ref, client) = &target;
            retry
                .run("push index", || {
                    client.push_manifest(
                        &target_ref.repo,
                        target_ref.manifest_reference(),
                        &media_type,
                        &bytes,
                    )
                })
                .await
                .with_context(|| format!("push index to {target_ref}"))?;
            info!(target = %target_ref, "reverse convert complete: pushed multi-arch OCI image");
            Ok(())
        }
    }
}

async fn fetch_manifest(
    client: &RegistryClient,
    source_ref: &ImageReference,
    entry: &Descriptor,
) -> Result<Manifest> {
    let fetched = client
        .get_manifest(&source_ref.repo, &entry.digest)
        .await
        .with_context(|| format!("fetch manifest {}", entry.digest))?;
    serde_json::from_slice(&fetched.bytes).context("parse source manifest")
}

fn target_client(request: &ConvertRequest) -> Result<(ImageReference, RegistryClient)> {
    let target_ref = ImageReference::parse(&request.target)
        .with_context(|| format!("parse --target {}", request.target))?;
    let client = RegistryClient::new(
        &target_ref.api_host,
        client_options(
            request.target_insecure,
            request.target_plain_http,
            &request.ca_cert_files,
        ),
    )
    .context("build target registry client")?;
    Ok((target_ref, client))
}

/// Convert one manifest and publish it at the target tag or archive.
async fn publish_single(
    request: &ConvertRequest,
    source: &Source<'_>,
    manifest: &Manifest,
    workspace: &Path,
    retry: &RetryPolicy,
) -> Result<()> {
    let (bytes, media_type, blobs) = convert_manifest(request, source, manifest, workspace).await?;
    if let Some(archive) = &request.target_archive {
        oci_archive::export(archive, &bytes, &media_type, &request.target, &blobs)
            .with_context(|| format!("write --target-archive {}", archive.display()))?;
        info!(archive = %archive.display(), "reverse convert complete: wrote OCI archive");
        return Ok(());
    }
    let target = target_client(request)?;
    push(&target, &bytes, &media_type, &blobs, true, retry).await?;
    info!(target = %target.0, "reverse convert complete: pushed OCI image");
    Ok(())
}

/// Push blobs then the manifest, at the tag or by digest. Returns the manifest digest.
async fn push(
    (target_ref, client): &(ImageReference, RegistryClient),
    manifest: &[u8],
    media_type: &str,
    blobs: &[ArchiveBlob],
    at_tag: bool,
    retry: &RetryPolicy,
) -> Result<String> {
    for blob in blobs {
        retry
            .run("push blob", || {
                client.push_blob_file(&target_ref.repo, &blob.path)
            })
            .await
            .with_context(|| format!("push {}", blob.digest))?;
    }
    let digest = registry_client::types::sha256_digest(manifest);
    let reference = if at_tag {
        target_ref.manifest_reference()
    } else {
        digest.as_str()
    };
    retry
        .run("push manifest", || {
            client.push_manifest(&target_ref.repo, reference, media_type, manifest)
        })
        .await
        .with_context(|| format!("push manifest to {target_ref}"))?;
    Ok(digest)
}

/// Rebuild one nydus manifest as an OCI one. Returns the manifest bytes, its
/// media type, and every blob it needs (layers then config), staged on disk.
async fn convert_manifest(
    request: &ConvertRequest,
    source: &Source<'_>,
    manifest: &Manifest,
    workspace: &Path,
) -> Result<(Vec<u8>, String, Vec<ArchiveBlob>)> {
    let bootstrap_desc = validate_nydus_manifest(manifest)?.clone();
    let blob_dir = workspace.join("blobs");
    let out_dir = workspace.join("layers");
    for dir in [&blob_dir, &out_dir] {
        std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    }

    let config_path = source.blob(&manifest.config, workspace).await?;
    let config_bytes = std::fs::read(&config_path).context("read source image config")?;

    let boot_blob = source.blob(&bootstrap_desc, workspace).await?;
    let bootstrap = workspace.join("bootstrap");
    if bootstrap_layer::is_tar_layer(&bootstrap_desc.media_type) {
        bootstrap_layer::extract(&boot_blob, &bootstrap)
            .context("unpack image/image.boot from the bootstrap layer")?;
    } else {
        std::fs::rename(&boot_blob, &bootstrap).context("stage raw bootstrap")?;
    }

    let mut data = Vec::new();
    for layer in manifest
        .layers
        .iter()
        .filter(|l| l.digest != bootstrap_desc.digest)
    {
        let layer = match referenced_original(layer)? {
            Some(original) => source.original(original).await?,
            None => layer.clone(),
        };
        let path = source.blob(&layer, &blob_dir).await?;
        data.push((layer, path));
    }

    let docker = manifest.media_type.as_deref() == Some(MEDIA_TYPE_DOCKER_MANIFEST)
        && !request.driver.docker2oci;
    let layer_media_type = if docker {
        MEDIA_TYPE_DOCKER_LAYER_TAR_GZIP
    } else {
        MEDIA_TYPE_OCI_LAYER_TAR_GZIP
    };
    let nydus_image = request.driver.builder.as_path();
    let cancel: Cancel = crate::signal::cancelled;

    let blob_ids = bootstrap_blob_ids(nydus_image, &bootstrap, workspace, cancel)?;
    let (layers, flattened) =
        if let Some(originals) = original_layers(&data, &blob_ids, docker, cancel)? {
            info!(
                layers = originals.len(),
                "nydus image references its original OCI layers; reusing them"
            );
            (originals, false)
        } else if !data.is_empty() && all_carry_a_toc(&data)? {
            info!(
                layers = data.len(),
                "every data blob carries its layer bootstrap; unpacking per layer"
            );
            let mut layers = Vec::with_capacity(data.len());
            for (i, (_, blob)) in data.iter().enumerate() {
                let tar = out_dir.join(format!("l{i}.tar"));
                unpack(nydus_image, blob, &blob_dir, &tar, cancel)?;
                layers.push(gzip_layer(
                    &tar,
                    &out_dir.join(format!("l{i}.tar.gz")),
                    layer_media_type,
                    cancel,
                )?);
            }
            (layers, false)
        } else {
            info!("unpacking the merged bootstrap into one flattened layer");
            let tar = out_dir.join("rootfs.tar");
            unpack(nydus_image, &bootstrap, &blob_dir, &tar, cancel)?;
            (
                vec![gzip_layer(
                    &tar,
                    &out_dir.join("rootfs.tar.gz"),
                    layer_media_type,
                    cancel,
                )?],
                true,
            )
        };

    let diff_ids: Vec<String> = layers.iter().map(|l| l.diff_id.clone()).collect();
    let config = reverse_image_config(&config_bytes, &diff_ids, flattened)?;
    let config_file = workspace.join("config.json");
    std::fs::write(&config_file, &config).context("stage image config")?;
    let config_desc = Descriptor {
        media_type: manifest.config.media_type.clone(),
        ..Descriptor::for_bytes("", &config)
    };

    let media_type = if docker {
        MEDIA_TYPE_DOCKER_MANIFEST.to_string()
    } else {
        registry_client::types::MEDIA_TYPE_OCI_MANIFEST.to_string()
    };
    let oci = Manifest {
        schema_version: 2,
        media_type: Some(media_type.clone()),
        artifact_type: None,
        config: config_desc.clone(),
        layers: layers.iter().map(|l| l.descriptor.clone()).collect(),
        subject: None,
        annotations: None,
    };
    let bytes = serde_json::to_vec(&oci).context("serialize OCI manifest")?;

    let mut blobs: Vec<ArchiveBlob> = layers
        .into_iter()
        .map(|l| ArchiveBlob {
            digest: l.descriptor.digest,
            size: l.descriptor.size,
            path: l.path,
        })
        .collect();
    blobs.push(ArchiveBlob {
        digest: config_desc.digest,
        size: config_desc.size,
        path: config_file,
    });
    Ok((bytes, media_type, blobs))
}

/// The original OCI layer a Go nydusify `--oci-ref` data layer stands for.
///
/// That layout publishes zran metadata in place of each layer and names the
/// original only in an annotation, leaving it in the source repository. The
/// annotation is untrusted input that becomes a path and a URL.
fn referenced_original(layer: &Descriptor) -> Result<Option<&str>> {
    let Some(original) = layer
        .annotations
        .as_ref()
        .and_then(|a| a.get(ANNOTATION_NYDUS_REF))
    else {
        return Ok(None);
    };
    registry_client::types::validate_digest(original)
        .with_context(|| format!("{ANNOTATION_NYDUS_REF} of layer {}", layer.digest))?;
    Ok(Some(original))
}

/// The blob ids (hex) in the bootstrap's blob table, in table order.
fn bootstrap_blob_ids(
    nydus_image: &Path,
    bootstrap: &Path,
    workspace: &Path,
    cancel: Cancel,
) -> Result<Vec<String>> {
    #[derive(serde::Deserialize)]
    struct CheckOutput {
        blobs: Vec<String>,
    }
    let json = workspace.join("check.json");
    run_nydus_image(
        nydus_image,
        &[
            "check".as_ref(),
            "--bootstrap".as_ref(),
            bootstrap.as_os_str(),
            "--output-json".as_ref(),
            json.as_os_str(),
        ],
        "check",
        cancel,
    )?;
    let out: CheckOutput =
        serde_json::from_slice(&std::fs::read(&json).context("read nydus-image check output")?)
            .context("parse nydus-image check output")?;
    Ok(out.blobs)
}

/// The image's original OCI layers, when it is an `--oci-ref` (zran) image whose
/// manifest still carries them; `None` for any other image.
///
/// Such an image's bootstrap names its data blobs by the digests of the source
/// layers, and those layers are in the manifest byte for byte. A blob that is a
/// readable tar stream under that name can only be the layer it was converted
/// from, so it is reused, and its diff id computed by decompressing it once.
///
/// The layers come back in manifest order, and every tar-stream layer is kept:
/// the blob table lists blobs in its own order and leaves out a layer that has
/// no file data (only directories, symlinks or empty files). The zran metadata
/// blobs published next to the originals are not tar streams and are skipped.
fn original_layers(
    data: &[(Descriptor, PathBuf)],
    blob_ids: &[String],
    docker: bool,
    cancel: Cancel,
) -> Result<Option<Vec<OciLayer>>> {
    let mut layers = Vec::with_capacity(data.len());
    for (desc, path) in data {
        let diff_id = oci_layer_diff_id(path, cancel)?;
        // A cancelled read looks like a stream that is no tar.
        if cancel() {
            bail!(INTERRUPTED);
        }
        let Some(diff_id) = diff_id else {
            continue;
        };
        let media_type = match sniff(path)? {
            Codec::Gzip if docker => MEDIA_TYPE_DOCKER_LAYER_TAR_GZIP,
            Codec::Gzip => MEDIA_TYPE_OCI_LAYER_TAR_GZIP,
            Codec::Zstd => unreachable!("zstd originals are not reused"),
            Codec::None if docker => MEDIA_TYPE_DOCKER_LAYER_TAR,
            Codec::None => registry_client::types::MEDIA_TYPE_OCI_LAYER_TAR,
        };
        let mut descriptor = Descriptor {
            media_type: media_type.to_string(),
            digest: desc.digest.clone(),
            size: desc.size,
            ..Descriptor::default()
        };
        descriptor.annotations = Some(
            [(ANNOTATION_UNCOMPRESSED.to_string(), diff_id.clone())]
                .into_iter()
                .collect(),
        );
        layers.push(OciLayer {
            descriptor,
            diff_id,
            path: path.clone(),
        });
    }
    // Only an `--oci-ref` image reads nothing but such layers.
    let reused = |id: &String| layers.iter().any(|l| blob_hex(&l.descriptor.digest) == id);
    Ok((!blob_ids.is_empty() && blob_ids.iter().all(reused)).then_some(layers))
}

enum Codec {
    Gzip,
    Zstd,
    None,
}

fn sniff(path: &Path) -> Result<Codec> {
    let mut magic = [0u8; 4];
    let n = File::open(path)?.read(&mut magic)?;
    Ok(match &magic[..n] {
        [0x1f, 0x8b, ..] => Codec::Gzip,
        [0x28, 0xb5, 0x2f, 0xfd] => Codec::Zstd,
        _ => Codec::None,
    })
}

/// sha256 of the decompressed layer, or `None` unless the whole stream is one
/// tar archive followed by nothing but zero padding. An uncompressed archive
/// must not be empty: all zeros would pass.
fn oci_layer_diff_id(path: &Path, cancel: Cancel) -> Result<Option<String>> {
    let file = File::open(path)?;
    let codec = sniff(path)?;
    let reader: Box<dyn Read> = match codec {
        Codec::Gzip => Box::new(flate2::read::MultiGzDecoder::new(file)),
        // A zstd original is published by the flattening path instead.
        Codec::Zstd => return Ok(None),
        Codec::None => Box::new(file),
    };
    let mut hashing = HashingReader {
        inner: reader,
        hasher: Sha256::new(),
        cancel,
    };
    let mut count = 0usize;
    match tar::Archive::new(&mut hashing).entries() {
        Ok(entries) => {
            for entry in entries {
                if entry.is_err() {
                    return Ok(None);
                }
                count += 1;
            }
        }
        Err(_) => return Ok(None),
    }
    if count == 0 && matches!(codec, Codec::None) {
        return Ok(None);
    }
    let mut rest = [0u8; 64 * 1024];
    loop {
        match hashing.read(&mut rest) {
            Ok(0) => break,
            Ok(n) if rest[..n].iter().all(|&b| b == 0) => {}
            // Data after the end of the archive, or a stream that fails to decode.
            _ => return Ok(None),
        }
    }
    Ok(Some(digest_string(hashing.hasher)))
}

fn digest_string(hasher: Sha256) -> String {
    let hex: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("sha256:{hex}")
}

/// What the synchronous stages poll to stop early: [`crate::signal::cancelled`]
/// in a command, a stand-in in tests.
type Cancel = fn() -> bool;

const INTERRUPTED: &str = "interrupted by a termination signal";

struct HashingReader<R> {
    inner: R,
    hasher: Sha256,
    cancel: Cancel,
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if (self.cancel)() {
            return Err(std::io::Error::other(INTERRUPTED));
        }
        let n = self.inner.read(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }
}

fn all_carry_a_toc(data: &[(Descriptor, PathBuf)]) -> Result<bool> {
    for (_, blob) in data {
        if !has_blob_toc(blob)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether `blob` ends in a RAFS blob TOC, i.e. carries its own bootstrap.
fn has_blob_toc(blob: &Path) -> Result<bool> {
    let mut file = File::open(blob)?;
    if file.metadata()?.len() < 512 {
        return Ok(false);
    }
    file.seek(SeekFrom::End(-512))?;
    let mut block = [0u8; 512];
    file.read_exact(&mut block)?;
    Ok(tar::Header::from_byte_slice(&block).path_bytes().as_ref() == BLOB_TOC_ENTRY)
}

fn unpack(
    nydus_image: &Path,
    bootstrap: &Path,
    blob_dir: &Path,
    tar: &Path,
    cancel: Cancel,
) -> Result<()> {
    let mut args: Vec<std::ffi::OsString> = vec![
        "unpack".into(),
        "--blob-dir".into(),
        blob_dir.into(),
        "--output".into(),
        tar.into(),
    ];
    if let Some(free) = tar.parent().and_then(free_bytes) {
        args.extend(["--max-output-size".into(), free.to_string().into()]);
    }
    args.push(bootstrap.into());
    let args: Vec<&std::ffi::OsStr> = args.iter().map(|a| a.as_os_str()).collect();
    run_nydus_image(nydus_image, &args, "unpack", cancel)
}

/// Run `nydus-image`, killing it once `cancel` says so.
fn run_nydus_image(
    nydus_image: &Path,
    args: &[&std::ffi::OsStr],
    what: &str,
    cancel: Cancel,
) -> Result<()> {
    // A file, not a pipe: nothing reads stderr while the child runs.
    let mut stderr = tempfile::tempfile().context("create a file for nydus-image stderr")?;
    let mut child = std::process::Command::new(nydus_image)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(stderr.try_clone().context("share nydus-image stderr")?)
        .spawn()
        .with_context(|| format!("spawn `{}` for {what}", nydus_image.display()))?;
    let status = loop {
        if let Some(status) = child.try_wait().context("wait for nydus-image")? {
            break status;
        }
        if cancel() {
            let _ = child.kill();
            let _ = child.wait();
            bail!("nydus-image {what}: {INTERRUPTED}");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    if !status.success() {
        // The end of the log says why; bound what is read of a chatty child.
        let len = stderr.seek(SeekFrom::End(0))?;
        stderr.seek(SeekFrom::Start(len.saturating_sub(64 * 1024)))?;
        let mut tail = Vec::new();
        stderr.read_to_end(&mut tail)?;
        bail!(
            "nydus-image {what} failed ({status}): {}",
            String::from_utf8_lossy(&tail)
        );
    }
    Ok(())
}

/// Free bytes on the filesystem holding `dir`: the most an unpacked layer can
/// take, passed on as `--max-output-size` so a bootstrap declaring more is
/// refused before anything is written.
fn free_bytes(dir: &Path) -> Option<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let path = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
        let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        // SAFETY: `path` is NUL-terminated and `stat` is a valid out pointer.
        if unsafe { libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) } != 0 {
            return None;
        }
        // SAFETY: statvfs succeeded, so it filled `stat`.
        let stat = unsafe { stat.assume_init() };
        // The field widths differ between platforms (u32 on macOS).
        #[allow(clippy::unnecessary_cast)]
        Some((stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64))
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        None
    }
}

/// Gzip `tar` into `out` in one streaming pass, hashing both sides; the tar is
/// removed afterwards.
fn gzip_layer(tar: &Path, out: &Path, media_type: &str, cancel: Cancel) -> Result<OciLayer> {
    struct HashingWriter<W> {
        inner: W,
        hasher: Sha256,
        len: u64,
    }
    impl<W: Write> Write for HashingWriter<W> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let n = self.inner.write(buf)?;
            self.hasher.update(&buf[..n]);
            self.len += n as u64;
            Ok(n)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.inner.flush()
        }
    }

    let mut src = HashingReader {
        inner: File::open(tar).with_context(|| format!("open {}", tar.display()))?,
        hasher: Sha256::new(),
        cancel,
    };
    let sink = HashingWriter {
        inner: BufWriter::new(
            File::create(out).with_context(|| format!("create {}", out.display()))?,
        ),
        hasher: Sha256::new(),
        len: 0,
    };
    let mut encoder = GzEncoder::new(sink, Compression::default());
    std::io::copy(&mut src, &mut encoder).context("gzip layer")?;
    let mut sink = encoder.finish().context("finish gzip layer")?;
    sink.flush()?;
    std::fs::remove_file(tar).ok();

    let diff_id = digest_string(src.hasher);
    let digest = digest_string(sink.hasher);
    Ok(OciLayer {
        descriptor: Descriptor {
            media_type: media_type.to_string(),
            digest,
            size: sink.len,
            annotations: Some(
                [(ANNOTATION_UNCOMPRESSED.to_string(), diff_id.clone())]
                    .into_iter()
                    .collect(),
            ),
            ..Descriptor::default()
        },
        diff_id,
        path: out.to_path_buf(),
    })
}

/// The nydus image's config with the OCI layer set in place of the nydus one.
///
/// Drops the history entry the forward conversion appended for the bootstrap.
/// A flattened image has one layer standing for all of the original history, so
/// every original entry becomes `empty_layer` and one entry is added for the
/// layer, keeping non-empty history entries and layers one to one.
pub fn reverse_image_config(
    config: &[u8],
    diff_ids: &[String],
    flattened: bool,
) -> Result<Vec<u8>> {
    let mut config: ImageConfig =
        serde_json::from_slice(config).context("parse source image config")?;
    config.rootfs.type_ = "layers".to_string();
    config.rootfs.diff_ids = diff_ids.to_vec();
    config.history.retain(|h| {
        !(h.created_by.as_deref() == Some(BOOTSTRAP_HISTORY_CREATED_BY)
            && h.comment.as_deref() == Some(BOOTSTRAP_HISTORY_COMMENT))
    });
    if flattened {
        for h in &mut config.history {
            h.empty_layer = Some(true);
        }
        config.history.push(History {
            created_by: Some(FLATTENED_HISTORY_CREATED_BY.to_string()),
            comment: Some("all layers of the nydus image, flattened".to_string()),
            ..History::default()
        });
    }
    serde_json::to_vec(&config).context("serialize OCI image config")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    use clap::Parser;

    use crate::cli::{Cli, Commands};
    use crate::engine::manifest::ANNOTATION_NYDUS_DATA;
    use registry_client::types::MEDIA_TYPE_NYDUS_BLOB;

    fn never() -> bool {
        false
    }

    fn always() -> bool {
        true
    }

    #[test]
    fn a_cancelled_nydus_image_child_is_killed_at_once() {
        let started = std::time::Instant::now();
        let err =
            run_nydus_image(Path::new("sleep"), &["30".as_ref()], "unpack", always).unwrap_err();
        assert!(err.to_string().contains(INTERRUPTED), "{err:#}");
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn a_cancelled_gzip_stops_and_a_failed_child_reports_its_stderr() {
        let dir = tempfile::tempdir().unwrap();
        let tar = dir.path().join("l.tar");
        std::fs::write(&tar, tar_of(&[("a", b"1")])).unwrap();
        let out = dir.path().join("l.tar.gz");
        let err = gzip_layer(&tar, &out, MEDIA_TYPE_OCI_LAYER_TAR_GZIP, always)
            .err()
            .expect("cancelled");
        assert!(format!("{err:#}").contains(INTERRUPTED), "{err:#}");

        let err = run_nydus_image(
            Path::new("sh"),
            &["-c".as_ref(), "echo broken bootstrap >&2; exit 3".as_ref()],
            "unpack",
            never,
        )
        .unwrap_err();
        assert!(err.to_string().contains("broken bootstrap"), "{err:#}");
    }

    fn convert_args(extra: &[&str]) -> ConvertArgs {
        let mut argv = vec![
            "nydusify",
            "convert",
            "--source",
            "localhost:5000/app:v1-nydus",
        ];
        argv.extend_from_slice(&["--target", "localhost:5000/app:v1", "--reverse"]);
        argv.extend_from_slice(extra);
        let Commands::Convert(args) = Cli::parse_from(argv).command else {
            panic!("expected convert")
        };
        *args
    }

    #[test]
    fn forward_only_options_are_refused_with_reverse() {
        validate_args(&convert_args(&[])).unwrap();
        validate_args(&convert_args(&["--compressor", "gzip"])).unwrap();
        for extra in [
            &["--oci-ref"][..],
            &["--with-referrer"],
            &["--attach-oci-manifest"],
            &["--prefetch-dir", "/usr"],
            &["--output-json", "out.json"],
            &["--compressor", "lz4_block"],
            &["--source", "localhost:5000/other:v1"],
        ] {
            assert!(
                validate_args(&convert_args(extra)).is_err(),
                "{extra:?} must be refused with --reverse"
            );
        }
    }

    fn nydus_config() -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "architecture": "amd64",
            "os": "linux",
            "config": {"Env": ["PATH=/usr/bin"], "Entrypoint": ["/app"]},
            "rootfs": {"type": "layers", "diff_ids": ["sha256:aa", "sha256:bb", "sha256:cc"]},
            "history": [
                {"created_by": "ADD rootfs"},
                {"created_by": "RUN true", "empty_layer": true},
                {"created_by": "COPY app"},
                {"created_by": BOOTSTRAP_HISTORY_CREATED_BY, "comment": BOOTSTRAP_HISTORY_COMMENT},
            ],
        }))
        .unwrap()
    }

    #[test]
    fn the_config_loses_the_bootstrap_and_gains_the_oci_diff_ids() {
        let ids = vec!["sha256:11".to_string(), "sha256:22".to_string()];
        let out: serde_json::Value =
            serde_json::from_slice(&reverse_image_config(&nydus_config(), &ids, false).unwrap())
                .unwrap();
        assert_eq!(out["rootfs"]["diff_ids"], serde_json::json!(ids));
        let history = out["history"].as_array().unwrap();
        assert_eq!(
            history.len(),
            3,
            "only the bootstrap entry goes: {history:?}"
        );
        assert!(
            history
                .iter()
                .all(|h| h["comment"] != BOOTSTRAP_HISTORY_COMMENT)
        );
        // Everything the runtime reads is carried over untouched.
        assert_eq!(out["config"]["Entrypoint"], serde_json::json!(["/app"]));
        assert_eq!(out["architecture"], "amd64");
    }

    #[test]
    fn a_flattened_config_keeps_history_and_layers_one_to_one() {
        let ids = vec!["sha256:11".to_string()];
        let out: serde_json::Value =
            serde_json::from_slice(&reverse_image_config(&nydus_config(), &ids, true).unwrap())
                .unwrap();
        let history = out["history"].as_array().unwrap();
        let non_empty: Vec<_> = history
            .iter()
            .filter(|h| h["empty_layer"] != serde_json::json!(true))
            .collect();
        assert_eq!(non_empty.len(), 1, "{history:?}");
        assert_eq!(non_empty[0]["created_by"], FLATTENED_HISTORY_CREATED_BY);
        assert_eq!(history.len(), 4);
    }

    #[test]
    fn a_blob_toc_is_recognised_only_at_the_tail() {
        let dir = tempfile::tempdir().unwrap();
        let mut header = tar::Header::new_gnu();
        header.set_path("rafs.blob.toc").unwrap();
        header.set_size(0);
        header.set_cksum();
        let with = dir.path().join("with");
        let mut bytes = vec![7u8; 4096];
        bytes.extend_from_slice(header.as_bytes());
        std::fs::write(&with, &bytes).unwrap();
        assert!(has_blob_toc(&with).unwrap());

        let without = dir.path().join("without");
        bytes.extend_from_slice(&[0u8; 512]);
        std::fs::write(&without, &bytes).unwrap();
        assert!(!has_blob_toc(&without).unwrap());

        let tiny = dir.path().join("tiny");
        std::fs::write(&tiny, b"x").unwrap();
        assert!(!has_blob_toc(&tiny).unwrap());
    }

    fn tar_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (path, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, path, *data).unwrap();
        }
        builder.into_inner().unwrap()
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(bytes).unwrap();
        enc.finish().unwrap()
    }

    #[test]
    fn only_a_whole_tar_stream_counts_as_an_original_layer() {
        let dir = tempfile::tempdir().unwrap();
        let tar = tar_of(&[("etc/hostname", b"box\n")]);
        let layer = dir.path().join("layer");
        std::fs::write(&layer, gzip(&tar)).unwrap();
        let want = registry_client::types::sha256_digest(&tar);
        assert_eq!(oci_layer_diff_id(&layer, never).unwrap(), Some(want));

        // A RAFS blob that happens to begin with a tar -- an image whose first file is a
        // tarball, stored uncompressed -- goes on with chunk data after the archive ends.
        let mut blob = tar.clone();
        blob.extend_from_slice(b"chunk data of the next file");
        std::fs::write(&layer, &blob).unwrap();
        assert_eq!(oci_layer_diff_id(&layer, never).unwrap(), None);

        // All zeros parses as an empty archive and must not be mistaken for one.
        std::fs::write(&layer, vec![0u8; 4096]).unwrap();
        assert_eq!(oci_layer_diff_id(&layer, never).unwrap(), None);

        std::fs::write(&layer, b"\x28\xb5\x2f\xfd not a zstd tar").unwrap();
        assert_eq!(oci_layer_diff_id(&layer, never).unwrap(), None);
    }

    #[test]
    fn a_go_oci_ref_layer_names_its_original() {
        let blob = |annotations: &[(&str, &str)]| Descriptor {
            annotations: Some(
                annotations
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
            ),
            ..Descriptor::for_bytes(MEDIA_TYPE_NYDUS_BLOB, b"meta")
        };
        let original = registry_client::types::sha256_digest(b"original layer");
        let plain = blob(&[(ANNOTATION_NYDUS_DATA, "true")]);
        assert_eq!(referenced_original(&plain).unwrap(), None);
        let zran = blob(&[
            (ANNOTATION_NYDUS_DATA, "true"),
            (ANNOTATION_NYDUS_REF, &original),
        ]);
        assert_eq!(referenced_original(&zran).unwrap(), Some(original.as_str()));
        // The digest becomes a staging path and a request URL.
        let hostile = blob(&[(ANNOTATION_NYDUS_REF, "sha256:../../etc/passwd")]);
        assert!(referenced_original(&hostile).is_err());
    }

    #[test]
    fn a_reused_original_gets_the_media_type_of_its_manifest_schema() {
        let dir = tempfile::tempdir().unwrap();
        let tar = tar_of(&[("etc/hostname", b"box\n")]);
        let mut data = Vec::new();
        for (name, bytes) in [("gz", gzip(&tar)), ("plain", tar.clone())] {
            let path = dir.path().join(name);
            std::fs::write(&path, &bytes).unwrap();
            data.push((Descriptor::for_bytes(MEDIA_TYPE_NYDUS_BLOB, &bytes), path));
        }
        let ids: Vec<_> = data
            .iter()
            .map(|(d, _)| blob_hex(&d.digest).to_string())
            .collect();
        let types = |docker| -> Vec<String> {
            original_layers(&data, &ids, docker, never)
                .unwrap()
                .unwrap()
                .into_iter()
                .map(|l| l.descriptor.media_type)
                .collect()
        };
        assert_eq!(
            types(true),
            [
                MEDIA_TYPE_DOCKER_LAYER_TAR_GZIP,
                MEDIA_TYPE_DOCKER_LAYER_TAR
            ]
        );
        assert_eq!(
            types(false),
            [
                MEDIA_TYPE_OCI_LAYER_TAR_GZIP,
                registry_client::types::MEDIA_TYPE_OCI_LAYER_TAR
            ]
        );
    }

    #[test]
    fn every_original_layer_comes_back_in_manifest_order() {
        let dir = tempfile::tempdir().unwrap();
        let stage = |name: &str, bytes: Vec<u8>| {
            let path = dir.path().join(name);
            std::fs::write(&path, &bytes).unwrap();
            let desc = Descriptor::for_bytes(MEDIA_TYPE_OCI_LAYER_TAR_GZIP, &bytes);
            (desc, path)
        };
        let data = vec![
            stage("base", gzip(&tar_of(&[("etc/os-release", b"base\n")]))),
            stage("app", gzip(&tar_of(&[("app/main", b"code")]))),
            // Only empty files (or symlinks, directories): no chunks, so the bootstrap's
            // blob table does not name it, but it is still one of the image's layers.
            stage("links", gzip(&tar_of(&[("usr/bin/python", b"")]))),
            // The empty layer older docker builds emit for some instructions.
            stage("empty", gzip(&tar_of(&[]))),
            // The per-layer zran metadata an `--oci-ref` conversion also publishes.
            stage("meta", b"\x28\xb5\x2f\xfd zran contexts".to_vec()),
        ];
        // The blob table lists blobs in its own order, not the manifest's.
        let ids = [&data[1].0, &data[0].0].map(|d| blob_hex(&d.digest).to_string());

        let layers = original_layers(&data, &ids, false, never)
            .unwrap()
            .expect("an --oci-ref image");
        let digests: Vec<_> = layers.iter().map(|l| &l.descriptor.digest).collect();
        let want: Vec<_> = data[..4].iter().map(|(d, _)| &d.digest).collect();
        assert_eq!(digests, want);

        // A blob the bootstrap reads that is no tar stream: not an --oci-ref image.
        let ids = [&data[0].0, &data[4].0].map(|d| blob_hex(&d.digest).to_string());
        assert!(
            original_layers(&data, &ids, false, never)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn gzipping_a_layer_reports_both_digests() {
        let dir = tempfile::tempdir().unwrap();
        let tar = tar_of(&[("a", b"1"), ("b", b"2")]);
        let tar_path = dir.path().join("l.tar");
        std::fs::write(&tar_path, &tar).unwrap();
        let out = dir.path().join("l.tar.gz");
        let layer = gzip_layer(&tar_path, &out, MEDIA_TYPE_OCI_LAYER_TAR_GZIP, never).unwrap();
        let gz = std::fs::read(&out).unwrap();
        assert_eq!(layer.diff_id, registry_client::types::sha256_digest(&tar));
        assert_eq!(
            layer.descriptor.digest,
            registry_client::types::sha256_digest(&gz)
        );
        assert_eq!(layer.descriptor.size, gz.len() as u64);
        let mut back = Vec::new();
        flate2::read::GzDecoder::new(gz.as_slice())
            .read_to_end(&mut back)
            .unwrap();
        assert_eq!(back, tar);
        assert!(!tar_path.exists());
    }

    // ---------------------------------------------------------------------
    // End to end: OCI -> nydus -> OCI through local archives
    // ---------------------------------------------------------------------

    /// One node of an applied filesystem tree.
    #[derive(Debug, PartialEq, Eq)]
    struct Node {
        kind: String,
        mode: u32,
        uid: u64,
        data: Vec<u8>,
        link: Option<String>,
    }

    /// Apply OCI layers (tar streams, lowest first) the way a runtime does.
    fn apply(layers: &[Vec<u8>]) -> BTreeMap<String, Node> {
        let mut tree: BTreeMap<String, Node> = BTreeMap::new();
        for layer in layers {
            let mut archive = tar::Archive::new(layer.as_slice());
            for entry in archive.entries().unwrap() {
                let mut entry = entry.unwrap();
                let path = entry
                    .path()
                    .unwrap()
                    .to_string_lossy()
                    .trim_end_matches('/')
                    .to_string();
                let path = path.trim_start_matches("./").to_string();
                let (parent, name) = match path.rsplit_once('/') {
                    Some((p, n)) => (format!("{p}/"), n.to_string()),
                    None => (String::new(), path.clone()),
                };
                if name == ".wh..wh..opq" {
                    tree.retain(|k, _| !(k.starts_with(&parent) && k.len() > parent.len()));
                    continue;
                }
                if let Some(gone) = name.strip_prefix(".wh.") {
                    let gone = format!("{parent}{gone}");
                    tree.retain(|k, _| *k != gone && !k.starts_with(&format!("{gone}/")));
                    continue;
                }
                if path.is_empty() {
                    continue;
                }
                let header = entry.header().clone();
                let mut data = Vec::new();
                entry.read_to_end(&mut data).unwrap();
                let kind = format!("{:?}", header.entry_type());
                let link = entry.link_name().unwrap().map(|l| {
                    l.to_string_lossy()
                        .trim_start_matches("./")
                        .trim_start_matches('/')
                        .to_string()
                });
                // A hard link reads as the file it names.
                let (kind, data) = if header.entry_type() == tar::EntryType::Link {
                    let target = &tree[link.as_ref().unwrap()];
                    (target.kind.clone(), target.data.clone())
                } else {
                    (kind, data)
                };
                let link = if header.entry_type() == tar::EntryType::Symlink {
                    link
                } else {
                    None
                };
                tree.insert(
                    path,
                    Node {
                        kind,
                        mode: header.mode().unwrap() & 0o7777,
                        uid: header.uid().unwrap(),
                        data,
                        link,
                    },
                );
            }
        }
        tree
    }

    fn entry(
        builder: &mut tar::Builder<Vec<u8>>,
        path: &str,
        kind: tar::EntryType,
        mode: u32,
        data: &[u8],
        link: Option<&str>,
    ) {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(kind);
        header.set_mode(mode);
        header.set_uid(1000);
        header.set_gid(1000);
        header.set_mtime(1_700_000_000);
        header.set_size(data.len() as u64);
        if let Some(link) = link {
            header.set_link_name(link).unwrap();
        }
        header.set_cksum();
        builder.append_data(&mut header, path, data).unwrap();
    }

    /// Two layers exercising files, modes, links and both whiteout kinds.
    fn fixture_layers() -> Vec<Vec<u8>> {
        use tar::EntryType::{Directory, Link, Regular, Symlink};
        let mut l1 = tar::Builder::new(Vec::new());
        entry(&mut l1, "a/", Directory, 0o755, b"", None);
        entry(&mut l1, "a/keep", Regular, 0o644, b"keep v1\n", None);
        entry(&mut l1, "a/gone", Regular, 0o600, b"deleted above\n", None);
        entry(&mut l1, "a/hard", Link, 0o644, b"", Some("a/keep"));
        entry(&mut l1, "b/", Directory, 0o750, b"", None);
        entry(
            &mut l1,
            "b/old",
            Regular,
            0o644,
            b"hidden by an opaque dir\n",
            None,
        );
        entry(&mut l1, "bin/", Directory, 0o755, b"", None);
        entry(
            &mut l1,
            "bin/tool",
            Regular,
            0o4755,
            &vec![0xab; 300_000],
            None,
        );
        entry(&mut l1, "link", Symlink, 0o777, b"", Some("a/keep"));
        let mut l2 = tar::Builder::new(Vec::new());
        entry(&mut l2, "a/", Directory, 0o755, b"", None);
        entry(&mut l2, "a/.wh.gone", Regular, 0o644, b"", None);
        entry(&mut l2, "a/new", Regular, 0o644, b"added\n", None);
        entry(&mut l2, "b/", Directory, 0o750, b"", None);
        entry(&mut l2, "b/.wh..wh..opq", Regular, 0o644, b"", None);
        entry(&mut l2, "b/fresh", Regular, 0o644, b"fresh\n", None);
        vec![l1.into_inner().unwrap(), l2.into_inner().unwrap()]
    }

    /// Write `layers` as a single-image OCI layout tarball.
    fn write_oci_archive(path: &Path, layers: &[Vec<u8>]) {
        let staging = path.with_extension("blobs");
        std::fs::create_dir_all(&staging).unwrap();
        let mut blobs = Vec::new();
        let mut descs = Vec::new();
        let mut stage = |bytes: &[u8]| {
            let digest = registry_client::types::sha256_digest(bytes);
            let p = staging.join(blob_hex(&digest));
            std::fs::write(&p, bytes).unwrap();
            blobs.push(ArchiveBlob {
                digest: digest.clone(),
                size: bytes.len() as u64,
                path: p,
            });
            (digest, bytes.len() as u64)
        };
        let mut diff_ids = Vec::new();
        for layer in layers {
            diff_ids.push(registry_client::types::sha256_digest(layer));
            let (digest, size) = stage(&gzip(layer));
            descs.push(Descriptor {
                media_type: MEDIA_TYPE_OCI_LAYER_TAR_GZIP.to_string(),
                digest,
                size,
                ..Descriptor::default()
            });
        }
        let config = serde_json::to_vec(&serde_json::json!({
            "architecture": "amd64", "os": "linux",
            "config": {"Cmd": ["/bin/tool"]},
            "rootfs": {"type": "layers", "diff_ids": diff_ids},
            "history": [{"created_by": "layer 1"}, {"created_by": "layer 2"}],
        }))
        .unwrap();
        let (digest, size) = stage(&config);
        let manifest = Manifest {
            schema_version: 2,
            media_type: Some(registry_client::types::MEDIA_TYPE_OCI_MANIFEST.to_string()),
            config: Descriptor {
                media_type: registry_client::types::MEDIA_TYPE_OCI_CONFIG.to_string(),
                digest,
                size,
                ..Descriptor::default()
            },
            layers: descs,
            ..Manifest::default()
        };
        let bytes = serde_json::to_vec(&manifest).unwrap();
        oci_archive::export(
            path,
            &bytes,
            registry_client::types::MEDIA_TYPE_OCI_MANIFEST,
            "localhost/fixture:v1",
            &blobs,
        )
        .unwrap();
    }

    /// The uncompressed layers of the single image in an OCI archive, plus its manifest.
    fn read_oci_archive(path: &Path) -> (Manifest, Vec<Vec<u8>>, serde_json::Value) {
        let dir = tempfile::tempdir().unwrap();
        let image = oci_archive::import(path, dir.path(), "linux/amd64").unwrap();
        let layers = image
            .manifest
            .layers
            .iter()
            .map(|l| {
                let mut out = Vec::new();
                flate2::read::GzDecoder::new(File::open(image.blob_path(l).unwrap()).unwrap())
                    .read_to_end(&mut out)
                    .unwrap();
                out
            })
            .collect();
        let config = serde_json::from_slice(
            &std::fs::read(image.blob_path(&image.manifest.config).unwrap()).unwrap(),
        )
        .unwrap();
        (image.manifest, layers, config)
    }

    async fn convert(nydus_image: &str, work: &Path, from: &Path, to: &Path, extra: &[&str]) {
        let mut argv = vec![
            "nydusify".to_string(),
            "convert".to_string(),
            "--source".to_string(),
            "localhost/fixture:v1".to_string(),
            "--target".to_string(),
            "localhost/fixture:out".to_string(),
            "--platform".to_string(),
            "linux/amd64".to_string(),
            "--nydus-image".to_string(),
            nydus_image.to_string(),
            "--work-dir".to_string(),
            work.display().to_string(),
            "--source-archive".to_string(),
            from.display().to_string(),
            "--target-archive".to_string(),
            to.display().to_string(),
        ];
        argv.extend(extra.iter().map(|s| s.to_string()));
        let Commands::Convert(args) = Cli::parse_from(argv).command else {
            panic!("expected convert")
        };
        crate::commands::convert::run(*args).await.unwrap();
    }

    /// OCI -> nydus -> OCI for each forward mode, comparing the applied trees.
    /// Needs a nydus-image binary (NYDUS_IMAGE).
    #[compio::test]
    async fn an_image_survives_the_round_trip_through_nydus() {
        let Ok(nydus_image) = std::env::var("NYDUS_IMAGE") else {
            eprintln!("skip: set NYDUS_IMAGE");
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source.tar");
        let layers = fixture_layers();
        write_oci_archive(&source, &layers);
        let want = apply(&layers);
        assert!(want.contains_key("b/fresh") && !want.contains_key("b/old"));

        for (mode, extra) in [("standard", &[][..]), ("oci-ref", &["--oci-ref"][..])] {
            let nydus = dir.path().join(format!("{mode}-nydus.tar"));
            let back = dir.path().join(format!("{mode}-oci.tar"));
            convert(&nydus_image, dir.path(), &source, &nydus, extra).await;
            convert(&nydus_image, dir.path(), &nydus, &back, &["--reverse"]).await;

            let (manifest, got_layers, config) = read_oci_archive(&back);
            assert_eq!(apply(&got_layers), want, "{mode}: file tree differs");
            assert_eq!(config["config"]["Cmd"], serde_json::json!(["/bin/tool"]));
            let diff_ids: Vec<String> = got_layers
                .iter()
                .map(|l| registry_client::types::sha256_digest(l))
                .collect();
            assert_eq!(
                config["rootfs"]["diff_ids"],
                serde_json::json!(diff_ids),
                "{mode}"
            );
            if mode == "oci-ref" {
                // The original layers come back byte for byte.
                assert_eq!(got_layers, layers);
                let (src_manifest, _, _) = read_oci_archive(&source);
                let digests = |m: &Manifest| {
                    m.layers
                        .iter()
                        .map(|l| l.digest.clone())
                        .collect::<Vec<_>>()
                };
                assert_eq!(digests(&manifest), digests(&src_manifest));
            } else {
                assert_eq!(manifest.layers.len(), 1, "standard mode flattens");
            }
        }
    }

    /// A nydus image whose data blobs carry their own layer bootstraps -- the shape the
    /// Go nydusify publishes -- comes back one OCI layer per nydus layer, whiteouts and
    /// all. Needs a nydus-image binary (NYDUS_IMAGE).
    #[compio::test]
    async fn per_layer_bootstraps_come_back_as_separate_layers_with_their_whiteouts() {
        use crate::engine::manifest::{
            bootstrap_descriptor, data_blob_descriptor, rebuild_image_config,
        };

        let Ok(nydus_image) = std::env::var("NYDUS_IMAGE") else {
            eprintln!("skip: set NYDUS_IMAGE");
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let layers = fixture_layers();
        let mut archive_blobs = Vec::new();
        let mut data_descs = Vec::new();
        let mut boots = Vec::new();
        for (i, layer) in layers.iter().enumerate() {
            let tar = dir.path().join(format!("l{i}.tar"));
            std::fs::write(&tar, layer).unwrap();
            let out = dir.path().join(format!("out{i}"));
            std::fs::create_dir_all(&out).unwrap();
            let args: Vec<std::ffi::OsString> = vec![
                "create".into(),
                "--type".into(),
                "tar-rafs".into(),
                "--fs-version".into(),
                "6".into(),
                "--blob-inline-meta".into(),
                "--features".into(),
                "blob-toc".into(),
                "-D".into(),
                out.clone().into(),
                tar.into(),
            ];
            let refs: Vec<&std::ffi::OsStr> = args.iter().map(|a| a.as_os_str()).collect();
            run_nydus_image(Path::new(&nydus_image), &refs, "create", never).unwrap();
            let blob = std::fs::read_dir(&out)
                .unwrap()
                .next()
                .unwrap()
                .unwrap()
                .path();
            let bytes = std::fs::read(&blob).unwrap();
            let digest = registry_client::types::sha256_digest(&bytes);
            // Reading the blob as a bootstrap leaves its inline one next to it. `merge`
            // names each blob after its bootstrap's file name, so naming that after the
            // layer digest gives the blob table what a registry image's carries (the
            // builder's own id covers the data part only).
            unpack(
                Path::new(&nydus_image),
                &blob,
                &out,
                &dir.path().join("scratch.tar"),
                never,
            )
            .unwrap();
            let boot = dir.path().join(format!("{}.boot", blob_hex(&digest)));
            std::fs::rename(blob.with_extension("image.boot"), &boot).unwrap();
            boots.push(boot);
            data_descs.push(data_blob_descriptor(digest.clone(), bytes.len() as u64));
            archive_blobs.push(ArchiveBlob {
                digest,
                size: bytes.len() as u64,
                path: blob,
            });
        }
        let merged = dir.path().join("merged");
        let mut args: Vec<&std::ffi::OsStr> =
            vec!["merge".as_ref(), "-B".as_ref(), merged.as_os_str()];
        args.extend(boots.iter().map(|b| b.as_os_str()));
        run_nydus_image(Path::new(&nydus_image), &args, "merge", never).unwrap();

        let boot_layer = bootstrap_layer::pack(&merged, &[]).unwrap();
        let boot_path = dir.path().join("boot.tar.gz");
        std::fs::write(&boot_path, &boot_layer.gzip_bytes).unwrap();
        let size = boot_layer.gzip_bytes.len() as u64;
        let boot_desc =
            bootstrap_descriptor(boot_layer.digest.clone(), boot_layer.diff_id.clone(), size);
        archive_blobs.push(ArchiveBlob {
            digest: boot_layer.digest.clone(),
            size,
            path: boot_path,
        });
        let mut diff_ids: Vec<String> = data_descs.iter().map(|d| d.digest.clone()).collect();
        diff_ids.push(boot_layer.diff_id.clone());
        let config = rebuild_image_config(&nydus_config(), &diff_ids).unwrap();
        let config_path = dir.path().join("config.json");
        std::fs::write(&config_path, &config).unwrap();
        let config_desc = Descriptor {
            media_type: registry_client::types::MEDIA_TYPE_OCI_CONFIG.to_string(),
            ..Descriptor::for_bytes("", &config)
        };
        archive_blobs.push(ArchiveBlob {
            digest: config_desc.digest.clone(),
            size: config_desc.size,
            path: config_path,
        });
        let manifest =
            crate::engine::manifest::assemble_manifest(true, config_desc, data_descs, boot_desc);
        let nydus = dir.path().join("nydus.tar");
        oci_archive::export(
            &nydus,
            &serde_json::to_vec(&manifest).unwrap(),
            registry_client::types::MEDIA_TYPE_OCI_MANIFEST,
            "localhost/fixture:v1",
            &archive_blobs,
        )
        .unwrap();

        let back = dir.path().join("oci.tar");
        convert(&nydus_image, dir.path(), &nydus, &back, &["--reverse"]).await;
        let (manifest, got, _) = read_oci_archive(&back);
        assert_eq!(manifest.layers.len(), 2);
        assert_eq!(apply(&got), apply(&layers));
        let names: Vec<String> = tar::Archive::new(got[1].as_slice())
            .entries()
            .unwrap()
            .map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned())
            .collect();
        assert!(names.iter().any(|n| n.ends_with("a/.wh.gone")), "{names:?}");
        assert!(
            names.iter().any(|n| n.ends_with("b/.wh..wh..opq")),
            "{names:?}"
        );
    }
}
