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
//! How the layers are rebuilt depends on what the image carries, tried in this
//! order:
//!
//! * **original layers** -- an `--oci-ref` (zran) image references the source
//!   image's own layers. This tool's `--oci-ref` output carries them in the
//!   manifest; the Go nydusify's names each one in a `nydus-ref` annotation and
//!   they are fetched from the image's repository. They are published again as
//!   they are, in their own encoding; nothing is unpacked.
//! * **per layer** -- every layer's data blob ends in a RAFS blob TOC
//!   (`--blob-inline-meta --features blob-toc`, what the Go nydusify and
//!   nydus-snapshotter's `pkg/converter` write for RAFS v6 tar layers), or the
//!   image is a v3 one: each blob holds its own layer bootstrap, which still
//!   records the layer's OCI whiteouts, so each one unpacks into exactly one OCI
//!   layer.
//! * **flattened** -- otherwise the merged bootstrap is the only filesystem
//!   description there is (this tool's standard-mode output), and whiteouts were
//!   applied when it was merged, so the image becomes a single layer.
//!
//! The OCI half of a dual image (`--attach-oci-manifest`) is published as it is.
//!
//! A forward conversion of a nydus image runs the same rebuild ([`stage_source`])
//! and goes on from the OCI layers.

use std::fs::File;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use flate2::Compression;
use flate2::write::GzEncoder;
use nydus_format::blob::BlobFooter;
use registry_client::types::{
    History, ImageConfig, MEDIA_TYPE_DOCKER_LAYER_TAR, MEDIA_TYPE_DOCKER_LAYER_TAR_GZIP,
    MEDIA_TYPE_DOCKER_MANIFEST, MEDIA_TYPE_OCI_LAYER_TAR_GZIP, Manifest, Platform,
};
use registry_client::{Descriptor, ImageReference, Index, RegistryClient};
use sha2::{Digest, Sha256};
use tracing::info;

use crate::cli::ConvertArgs;
use crate::commands::convert::ConversionMode;
use crate::engine::bootstrap_layer;
use crate::engine::containerd_converter::ConvertRequest;
use crate::engine::converter::{Annotations, format_platform, platform_from_config};
use crate::engine::manifest::{
    ANNOTATION_UNCOMPRESSED, BOOTSTRAP_HISTORY_COMMENT, BOOTSTRAP_HISTORY_CREATED_BY,
    OPTIMIZED_HISTORY, assemble_index, config_media_type, find_bootstrap_layer,
    is_nydus_data_layer, is_v3, validate_nydus_manifest,
};
use crate::engine::oci::{
    blob_hex, client_options, is_index, is_same_tag, parse_platform, parse_platform_list,
    select_source_platform, source_platform_selectors,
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
        (args.merge_platform, "--merge-platform"),
        (args.chunk_dict.is_some(), "--chunk-dict"),
        (args.build_cache.is_some(), "--build-cache"),
        (args.build_cache_tag.is_some(), "--build-cache-tag"),
        (args.fs_align_chunk, "--fs-align-chunk"),
        // Defaulted flags: only a value other than the default is seen.
        (args.fs_version != "6", "--fs-version"),
        (args.fs_chunk_size != "0x100000", "--fs-chunk-size"),
        (args.batch_size != "0", "--batch-size"),
    ] {
        if set {
            bail!("{flag} applies to a forward conversion and is not supported with --reverse");
        }
    }
    // The flag defaults to the forward conversion's zstd, which cannot be told apart from
    // an explicit `--compressor zstd`, so that default and gzip are accepted; rebuilt
    // layers are gzip either way.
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
        // A manifest may list one blob twice. The file is named by its verified digest,
        // so one that exists already holds it; staging it again would truncate it.
        if path.exists() {
            return Ok(path);
        }
        match self {
            Source::Registry { client, reference } => {
                client
                    .get_blob_to_file(&reference.repo, &desc.digest, desc.size, &path)
                    .await
                    .with_context(|| format!("download {}", desc.digest))?;
            }
            Source::Archive(image) => {
                let from = image.blob_path(desc)?;
                link_or_copy(&from, &path, |a, b| std::fs::hard_link(a, b))
                    .with_context(|| format!("stage archive blob {}", desc.digest))?;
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

/// Hard-link `from` to `to` with `link`, or copy it where linking fails
/// (another filesystem, or one without hard links: EXDEV, EPERM, ENOTSUP,
/// EMLINK, ...). `to` already existing means it is staged.
fn link_or_copy(
    from: &Path,
    to: &Path,
    link: impl Fn(&Path, &Path) -> std::io::Result<()>,
) -> std::io::Result<()> {
    match link(from, to) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(_) => std::fs::copy(from, to).map(|_| ()),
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

    // Only a platform the user named is held against a single image's config: the
    // default is the host's, and a single-platform image of another one is still that image.
    let explicit_platform = request
        .platform_explicit
        .then_some(request.platforms.as_str());

    if let Some(archive) = &request.source_archive {
        let imported = oci_archive::import_with(
            archive,
            &workspace.join("source-layout"),
            &request.platforms,
            select_source_platform,
        )
        .with_context(|| format!("import --source-archive {}", archive.display()))?;
        let manifest = SourceManifest {
            bytes: imported.manifest_bytes.clone(),
            beside_nydus: imported.beside_nydus,
        };
        let source = Source::Archive(Box::new(imported));
        return publish_single(
            request,
            &source,
            &manifest,
            explicit_platform,
            workspace,
            &retry,
        )
        .await;
    }

    let source_ref = ImageReference::parse(source_text)
        .with_context(|| format!("parse --source {source_text}"))?;
    if request.target_archive.is_none() {
        refuse_same_tag(&source_ref, &request.target)?;
    }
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
        let manifest = SourceManifest {
            bytes: fetched.bytes,
            beside_nydus: false,
        };
        return publish_single(
            request,
            &source,
            &manifest,
            explicit_platform,
            workspace,
            &retry,
        )
        .await;
    }

    let index: Index = serde_json::from_slice(&fetched.bytes).context("parse source index")?;
    let selectors = if request.all_platforms {
        source_platform_selectors(&index)
    } else {
        parse_platform_list(&request.platforms)?
    };
    // Resolve every selector before converting anything, so a typo costs nothing.
    let entries = selectors
        .iter()
        .map(|s| select_source_platform(&index, s).cloned())
        .collect::<Result<Vec<_>>>()?;
    let beside_nydus = index.manifests.iter().any(registry_client::is_nydus_entry);
    let fetch = async |entry: &Descriptor| -> Result<SourceManifest> {
        let fetched = client
            .get_manifest(&source_ref.repo, &entry.digest)
            .await
            .with_context(|| format!("fetch manifest {}", entry.digest))?;
        Ok(SourceManifest {
            bytes: fetched.bytes,
            beside_nydus,
        })
    };
    match entries.as_slice() {
        [] => bail!("source index {source_ref} lists no platform-tagged manifests"),
        [entry] => {
            let manifest = fetch(entry).await?;
            publish_single(request, &source, &manifest, None, workspace, &retry).await
        }
        _ => {
            let target = target_client(request)?;
            let mut converted = Vec::with_capacity(entries.len());
            for (i, entry) in entries.iter().enumerate() {
                let manifest = fetch(entry).await?;
                let work = workspace.join(format!("p{i}"));
                let image = convert_manifest(request, &source, &manifest, None, &work).await?;
                let digest = push(&target, &image, false, &retry).await?;
                // Pushed: its layers need not wait on disk for the other platforms.
                if let Err(e) = std::fs::remove_dir_all(&work) {
                    tracing::warn!(dir = %work.display(), error = %e, "remove converted platform");
                }
                converted.push(Converted {
                    manifest: Descriptor {
                        media_type: image.media_type,
                        digest,
                        size: image.manifest.len() as u64,
                        annotations: entry.annotations.clone(),
                        ..Descriptor::default()
                    },
                    platform: entry.platform.clone(),
                });
            }
            let index = reverse_index(converted, index.annotations);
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

/// The index of the converted platforms. The nydus marker in `os.features`
/// described the source entry, not the OCI image; os, arch and variant stay.
fn reverse_index(converted: Vec<Converted>, annotations: Option<Annotations>) -> Index {
    let docker = converted
        .iter()
        .all(|c| c.manifest.media_type == MEDIA_TYPE_DOCKER_MANIFEST);
    let mut index = assemble_index(
        !docker,
        converted
            .into_iter()
            .map(|c| Descriptor {
                platform: c.platform.map(|p| Platform {
                    os_features: None,
                    ..p
                }),
                ..c.manifest
            })
            .collect(),
    );
    index.annotations = annotations;
    index
}

/// Fails if the nydus image `source` is to be replaced by what is made from it: its layers are
/// built anew, so nothing of the image under the tag would be left to go back to.
pub(crate) fn refuse_same_tag(source: &ImageReference, target: &str) -> Result<()> {
    let target =
        ImageReference::parse(target).with_context(|| format!("parse --target {target}"))?;
    if is_same_tag(source, &target) {
        bail!(
            "--target {target} is the nydus image to convert, which would be lost; choose another \
             tag"
        );
    }
    Ok(())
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
    manifest: &SourceManifest,
    platform: Option<&str>,
    workspace: &Path,
    retry: &RetryPolicy,
) -> Result<()> {
    let image = convert_manifest(request, source, manifest, platform, workspace).await?;
    if let Some(archive) = &request.target_archive {
        oci_archive::export(
            archive,
            &image.manifest,
            &image.media_type,
            &request.target,
            &image.blobs,
        )
        .with_context(|| format!("write --target-archive {}", archive.display()))?;
        info!(archive = %archive.display(), "reverse convert complete: wrote OCI archive");
        return Ok(());
    }
    let target = target_client(request)?;
    push(&target, &image, true, retry).await?;
    info!(target = %target.0, "reverse convert complete: pushed OCI image");
    Ok(())
}

/// Push blobs then the manifest, at the tag or by digest. Returns the manifest digest.
async fn push(
    (target_ref, client): &(ImageReference, RegistryClient),
    image: &OciImage,
    at_tag: bool,
    retry: &RetryPolicy,
) -> Result<String> {
    for blob in &image.blobs {
        retry
            .run("push blob", || {
                client.push_blob_file(&target_ref.repo, &blob.path)
            })
            .await
            .with_context(|| format!("push {}", blob.digest))?;
    }
    let digest = registry_client::types::sha256_digest(&image.manifest);
    let reference = if at_tag {
        target_ref.manifest_reference()
    } else {
        digest.as_str()
    };
    retry
        .run("push manifest", || {
            client.push_manifest(
                &target_ref.repo,
                reference,
                &image.media_type,
                &image.manifest,
            )
        })
        .await
        .with_context(|| format!("push manifest to {target_ref}"))?;
    Ok(digest)
}

/// A manifest to convert.
struct SourceManifest {
    bytes: Vec<u8>,
    /// See [`ImportedImage::beside_nydus`].
    beside_nydus: bool,
}

/// An OCI image staged on disk.
pub(crate) struct OciImage {
    pub manifest: Vec<u8>,
    pub media_type: String,
    /// The layers in order, then the config.
    pub blobs: Vec<ArchiveBlob>,
    /// The access pattern the nydus image was optimized with, for `nydus-image optimize`.
    pub prefetch: Option<PathBuf>,
}

/// The OCI image the nydus manifest `bytes` was made from, staged in `workspace` for a forward
/// conversion that reads `client`'s `reference` or else `archive`.
pub(crate) async fn stage_source(
    request: &ConvertRequest,
    registry: Option<(&RegistryClient, &ImageReference)>,
    archive: Option<ImportedImage>,
    bytes: &[u8],
    workspace: &Path,
) -> Result<OciImage> {
    let source = match (registry, archive) {
        (Some((client, reference)), _) => Source::Registry { client, reference },
        (None, Some(image)) => Source::Archive(Box::new(image)),
        (None, None) => bail!("no source to read the nydus image from"),
    };
    let manifest = SourceManifest {
        bytes: bytes.to_vec(),
        beside_nydus: false,
    };
    convert_manifest(request, &source, &manifest, None, workspace).await
}

/// Rebuild one nydus manifest as an OCI one, staged on disk. `platform`, when given, must be
/// the one the image config declares. The OCI half of a dual image is taken as it is.
async fn convert_manifest(
    request: &ConvertRequest,
    source: &Source<'_>,
    source_manifest: &SourceManifest,
    platform: Option<&str>,
    workspace: &Path,
) -> Result<OciImage> {
    let manifest: Manifest =
        serde_json::from_slice(&source_manifest.bytes).context("parse source manifest")?;
    let blob_dir = workspace.join("blobs");
    let out_dir = workspace.join("layers");
    for dir in [&blob_dir, &out_dir] {
        std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    }
    if source_manifest.beside_nydus && find_bootstrap_layer(&manifest).is_none() {
        info!("the source holds the original OCI image beside the nydus one; taking it as it is");
        return stage_original(source, &manifest, &source_manifest.bytes, &blob_dir).await;
    }
    let bootstrap_desc = validate_nydus_manifest(&manifest)?.clone();
    let v3 = is_v3(&bootstrap_desc);
    // Known before the data is downloaded.
    if request.driver.oci_ref && v3 {
        bail!(NO_ORIGINALS);
    }

    let config_path = source.blob(&manifest.config, workspace).await?;
    let config_bytes = std::fs::read(&config_path).context("read source image config")?;
    if let Some(selector) = platform {
        check_config_platform(&config_bytes, selector)?;
    }
    let history_layers = history_layer_count(&config_bytes)?;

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
    let mut docker = docker;
    let originals = if v3 {
        None
    } else {
        original_layers(&data, &blob_ids, docker, cancel)?
    };
    if request.driver.oci_ref && originals.is_none() {
        bail!(NO_ORIGINALS);
    }
    let rebuilt = originals.is_none();
    let rebuild = |name: String, from: &Path| {
        let tar = out_dir.join(&name);
        unpack(nydus_image, from, &blob_dir, &tar, cancel)?;
        let out = out_dir.join(name + ".gz");
        gzip_layer(&tar, &out, layer_media_type, cancel)
    };
    let per_layer = if let Some(originals) = originals {
        info!(
            layers = originals.layers.len(),
            "nydus image references its original OCI layers; reusing them"
        );
        docker = originals.docker;
        Some(originals.layers)
    } else {
        let blobs = if v3 {
            v3_layer_blobs(&data, &blob_ids, history_layers)?
        } else {
            per_layer_blobs(&data, history_layers, |blob| {
                inline_blob_table(nydus_image, blob, &data, &workspace.join("toc"), cancel)
            })?
        };
        let layers = blobs.map(|blobs| {
            info!(
                layers = blobs.len(),
                "every layer's data blob carries its layer bootstrap; unpacking per layer"
            );
            let layers = blobs.iter().enumerate();
            layers
                .map(|(i, (_, blob))| rebuild(format!("l{i}.tar"), blob))
                .collect::<Result<Vec<_>>>()
        });
        match layers.transpose() {
            Err(e) if v3 && format!("{e:#}").contains("merge markers") => {
                tracing::warn!("{e:#}: flattening into one layer");
                None
            }
            layers => layers?,
        }
    };
    let flattened = per_layer.is_none();
    let layers = match per_layer {
        Some(layers) => layers,
        None => {
            info!("unpacking the merged bootstrap into one flattened layer");
            vec![rebuild("rootfs.tar".to_string(), &bootstrap)?]
        }
    };
    if rebuilt {
        tracing::warn!(
            "the layers are rebuilt from the nydus image and have new digests: signatures and \
             attestations of the original image do not cover them"
        );
    }
    // A flattened image gets a history of its own.
    if !flattened {
        check_layers_match_history(layers.len(), history_layers)?;
    }

    let diff_ids: Vec<String> = layers.iter().map(|l| l.diff_id.clone()).collect();
    let config = reverse_image_config(&config_bytes, &diff_ids, flattened)?;
    let config_file = workspace.join("config.json");
    std::fs::write(&config_file, &config).context("stage image config")?;
    let oci = Manifest {
        annotations: manifest.annotations.clone(),
        ..oci_manifest(docker, &config, &layers)
    };
    let media_type = oci.media_type.clone().unwrap_or_default();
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
        digest: oci.config.digest,
        size: oci.config.size,
        path: config_file,
    });
    let prefetch = match request.mode {
        ConversionMode::Reverse => None,
        ConversionMode::Forward => {
            prefetch_pattern(nydus_image, &bootstrap, &blob_dir, workspace, cancel).unwrap_or_else(
                |e| {
                    tracing::warn!("cannot read the prefetch list of the source: {e:#}");
                    None
                },
            )
        }
    };
    Ok(OciImage {
        manifest: bytes,
        media_type,
        blobs,
        prefetch,
    })
}

/// Why `--oci-ref` cannot convert a nydus image, and what to do instead.
const NO_ORIGINALS: &str = "--oci-ref refers to the original OCI layers, which this nydus image \
     does not hold; use the original OCI image as --source, or drop --oci-ref to store the data \
     in new blobs (--fs-version 6)";

/// Stages the image of `manifest` with every blob as it is.
async fn stage_original(
    source: &Source<'_>,
    manifest: &Manifest,
    bytes: &[u8],
    dir: &Path,
) -> Result<OciImage> {
    let mut blobs = Vec::with_capacity(manifest.layers.len() + 1);
    for desc in manifest.layers.iter().chain([&manifest.config]) {
        blobs.push(ArchiveBlob {
            digest: desc.digest.clone(),
            size: desc.size,
            path: source.blob(desc, dir).await?,
        });
    }
    let media_type = manifest.media_type.as_deref();
    Ok(OciImage {
        manifest: bytes.to_vec(),
        media_type: media_type
            .unwrap_or(registry_client::types::MEDIA_TYPE_OCI_MANIFEST)
            .to_string(),
        blobs,
        prefetch: None,
    })
}

/// The data blobs of a v3 image that are its layers, in manifest order, or `None` when the
/// image is to be flattened. Every layer blob holds the bootstrap of its layer; a prefetch blob
/// has only copies of data.
fn v3_layer_blobs<'a>(
    data: &'a [(Descriptor, PathBuf)],
    blob_ids: &[String],
    history_layers: Option<usize>,
) -> Result<Option<Vec<&'a (Descriptor, PathBuf)>>> {
    for id in blob_ids {
        if !data.iter().any(|(desc, _)| blob_hex(&desc.digest) == id) {
            bail!("the bootstrap names blob {id}, which the manifest does not list");
        }
    }
    let mut layers = Vec::with_capacity(data.len());
    for blob in data {
        if BlobFooter::from_blob_path(&blob.1)
            .with_context(|| format!("read the footer of {}", blob.0.digest))?
            .bootstrap_size()
            > 0
        {
            layers.push(blob);
        }
    }
    if layers.is_empty() || history_layers.is_some_and(|n| n != layers.len()) {
        tracing::warn!(
            layer_blobs = layers.len(),
            history_layers,
            "the layer blobs do not match the history of the image: flattening into one layer"
        );
        return Ok(None);
    }
    Ok(Some(layers))
}

/// The access pattern a nydus image was optimized with, written for `nydus-image optimize`.
fn prefetch_pattern(
    nydus_image: &Path,
    bootstrap: &Path,
    blob_dir: &Path,
    workspace: &Path,
    cancel: Cancel,
) -> Result<Option<PathBuf>> {
    #[derive(serde::Deserialize)]
    struct Prefetched {
        /// Every path of the inode.
        path: Vec<String>,
        /// Only in the v3 format.
        ranges: Option<Vec<[u64; 2]>>,
    }
    let out = run_nydus_image(
        nydus_image,
        &[
            "inspect".as_ref(),
            "-D".as_ref(),
            blob_dir.as_os_str(),
            "-B".as_ref(),
            bootstrap.as_os_str(),
            "-R".as_ref(),
            "prefetch".as_ref(),
        ],
        "inspect",
        cancel,
    )?;
    let files: Vec<Prefetched> =
        serde_json::from_slice(&out).context("parse the prefetch list nydus-image printed")?;
    let files: Vec<_> = files
        .into_iter()
        .filter_map(|file| {
            // The root stands for no list at all.
            let path = file.path.into_iter().next().filter(|path| path != "/")?;
            Some(serde_json::json!({"path": path, "ranges": file.ranges}))
        })
        .collect();
    if files.is_empty() {
        return Ok(None);
    }
    info!(
        files = files.len(),
        "keeping the prefetch list of the source"
    );
    let path = workspace.join("prefetch-list.json");
    std::fs::write(
        &path,
        serde_json::to_vec(&serde_json::json!({"version": "v1", "files": files}))?,
    )
    .with_context(|| format!("write {}", path.display()))?;
    Ok(Some(path))
}

/// The OCI manifest for `layers` and `config`: Docker schema-2 media types for
/// the manifest and config when `docker`, OCI ones otherwise.
fn oci_manifest(docker: bool, config: &[u8], layers: &[OciLayer]) -> Manifest {
    let media_type = if docker {
        MEDIA_TYPE_DOCKER_MANIFEST
    } else {
        registry_client::types::MEDIA_TYPE_OCI_MANIFEST
    };
    Manifest {
        schema_version: 2,
        media_type: Some(media_type.to_string()),
        artifact_type: None,
        config: Descriptor::for_bytes(config_media_type(!docker), config),
        layers: layers.iter().map(|l| l.descriptor.clone()).collect(),
        subject: None,
        annotations: None,
    }
}

/// A single-manifest source has exactly one platform, the one its config
/// declares; a `--platform` naming another is a mistake, not a selection.
fn check_config_platform(config: &[u8], selector: &str) -> Result<()> {
    let (os, arch, variant) = parse_platform(selector)?;
    let Some(actual) = platform_from_config(config) else {
        // A config without os and architecture declares no platform to compare.
        return Ok(());
    };
    // As loose as selection: a variant counts only where both sides name one, so
    // `linux/arm` takes an arm/v7 image and `linux/arm/v7` a config without a variant.
    let same = actual.os == os
        && actual.architecture == arch
        && match (actual.normalized_variant(), variant.as_deref()) {
            (Some(_), Some(v)) => actual.matches_selector(&os, &arch, Some(v)),
            _ => true,
        };
    if !same {
        bail!(
            "--platform {selector} does not match the source image, which is {}",
            format_platform(&actual)
        );
    }
    Ok(())
}

/// The history entries of layers a conversion adds: the bootstrap and the prefetch blob.
fn is_nydus_history(h: &History) -> bool {
    let entry = h.created_by.as_deref().zip(h.comment.as_deref());
    entry == Some((BOOTSTRAP_HISTORY_CREATED_BY, BOOTSTRAP_HISTORY_COMMENT))
        || entry == Some(OPTIMIZED_HISTORY)
}

/// How many layers the image config's history names (entries not marked
/// `empty_layer`, those of nydus layers left out), or `None` if it names none.
fn history_layer_count(config: &[u8]) -> Result<Option<usize>> {
    let config: ImageConfig =
        serde_json::from_slice(config).context("parse source image config")?;
    let n = config
        .history
        .iter()
        .filter(|h| h.empty_layer != Some(true) && !is_nydus_history(h))
        .count();
    Ok((n > 0).then_some(n))
}

/// Layers and the history's non-empty entries must still line up one to one,
/// or the history describes the wrong layer.
fn check_layers_match_history(layers: usize, history_layers: Option<usize>) -> Result<()> {
    match history_layers {
        Some(n) if n != layers => bail!(
            "rebuilt {layers} layers, but the image config's history names {n} non-empty layers"
        ),
        _ => Ok(()),
    }
}

/// The data blobs that unpack into one OCI layer each, in manifest order, or
/// `None` when the image is to be flattened.
///
/// Every data blob must carry its own bootstrap (a blob TOC). A blob that
/// another data blob's bootstrap reads chunks from is a chunk dictionary's (the
/// Go nydusify's `--chunk-dict` appends them to the manifest), not a layer: a
/// layer is built on its own and names no other layer. `blob_table` gives the
/// blob ids a data blob's own bootstrap names.
///
/// The layers found must be the ones the history names. Fewer means a layer
/// blob is missing, and the merged bootstrap is flattened instead; more means
/// blobs that are neither layers the history names nor shown to be dictionary
/// blobs, and the image is refused.
fn per_layer_blobs(
    data: &[(Descriptor, PathBuf)],
    history_layers: Option<usize>,
    blob_table: impl Fn(&Path) -> Result<Vec<String>>,
) -> Result<Option<Vec<&(Descriptor, PathBuf)>>> {
    let mut with_toc = 0;
    for (_, blob) in data {
        if has_blob_toc(blob)? {
            with_toc += 1;
        }
    }
    if with_toc == 0 {
        tracing::warn!(
            data_blobs = data.len(),
            "no data blob carries its layer bootstrap, so the layers are gone from the \
             image: flattening into one layer"
        );
        return Ok(None);
    }
    if with_toc != data.len() {
        bail!(
            "{with_toc} of the image's {} data blobs carry their layer bootstrap and the rest \
             do not; refusing to flatten away the layers the others still carry",
            data.len()
        );
    }
    let mut dictionary = std::collections::HashSet::new();
    for (desc, blob) in data {
        let own = blob_hex(&desc.digest);
        dictionary.extend(blob_table(blob)?.into_iter().filter(|id| id != own));
    }
    let layers: Vec<_> = data
        .iter()
        .filter(|(desc, _)| !dictionary.contains(blob_hex(&desc.digest)))
        .collect();
    match history_layers {
        Some(n) if layers.len() < n => {
            tracing::warn!(
                layer_blobs = layers.len(),
                history_layers = n,
                "the history names more layers than there are layer blobs: flattening into \
                 one layer"
            );
            Ok(None)
        }
        Some(n) if layers.len() > n => bail!(
            "{} data blobs are layers by their content, but the history names {n}: \
             refusing to guess which ones are chunk-dictionary blobs",
            layers.len()
        ),
        _ => Ok(Some(layers)),
    }
}

/// The blob ids `blob`'s own bootstrap (in its TOC) names. `nydus-image`
/// finds that bootstrap by the blob's file name and reads the blobs it names,
/// leaving extracted metadata and cache files next to them, so it runs on
/// links to every data blob in `scratch`.
fn inline_blob_table(
    nydus_image: &Path,
    blob: &Path,
    data: &[(Descriptor, PathBuf)],
    scratch: &Path,
    cancel: Cancel,
) -> Result<Vec<String>> {
    #[derive(serde::Deserialize)]
    struct Blob {
        blob_id: String,
    }
    std::fs::create_dir_all(scratch).with_context(|| format!("create {}", scratch.display()))?;
    for (_, path) in data {
        let name = path.file_name().context("data blob without a file name")?;
        let link = scratch.join(name);
        if !link.exists() {
            link_or_copy(path, &link, |a, b| std::fs::hard_link(a, b))
                .with_context(|| format!("stage {}", link.display()))?;
        }
    }
    let target = scratch.join(blob.file_name().context("data blob without a file name")?);
    let out = run_nydus_image(
        nydus_image,
        &[
            "inspect".as_ref(),
            "-D".as_ref(),
            scratch.as_os_str(),
            "-B".as_ref(),
            target.as_os_str(),
            "-R".as_ref(),
            "blobs".as_ref(),
        ],
        "inspect",
        cancel,
    )?;
    let blobs: Vec<Blob> =
        serde_json::from_slice(&out).context("parse the blob table nydus-image inspect printed")?;
    Ok(blobs.into_iter().map(|b| b.blob_id).collect())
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

/// The image's original OCI layers, when it is an `--oci-ref` (zran) image;
/// `None` for any other image.
///
/// Such an image's bootstrap names its data blobs by the digests of the source
/// layers. A data layer that reads, start to end, as one tar stream (gzip, zstd
/// or plain) followed by nothing but zero padding can only be the layer it was
/// converted from, so it is reused, and its diff id computed by decompressing it
/// once. This tool's `--oci-ref` output publishes the originals under the nydus
/// blob media type, next to the zran metadata blobs, so only their content tells
/// them apart. A layer under any other media type (an original the Go nydusify's
/// `nydus-ref` annotation names) must be such a tar stream.
///
/// The layers come back in manifest order, and every tar-stream layer is kept:
/// the blob table lists blobs in its own order and leaves out a layer that has
/// no file data (only directories, symlinks, empty files or whiteouts).
fn original_layers(
    data: &[(Descriptor, PathBuf)],
    blob_ids: &[String],
    docker: bool,
    cancel: Cancel,
) -> Result<Option<Reused>> {
    let mut found = Vec::with_capacity(data.len());
    for (desc, path) in data {
        let Some(diff_id) = oci_layer_diff_id(path, cancel)? else {
            // The same test `validate_nydus_manifest` applies to a data layer.
            if !is_nydus_data_layer(desc) {
                bail!(
                    "original layer {} ({}) does not read as a tar stream",
                    desc.digest,
                    desc.media_type
                );
            }
            continue;
        };
        found.push((desc, path, diff_id, sniff(path)?));
    }
    // Docker schema 2 has no zstd layer type: an image reusing a zstd original
    // is published with OCI types throughout, its other layers and config included.
    let zstd = found.iter().any(|(.., codec)| matches!(codec, Codec::Zstd));
    if docker && zstd {
        info!(
            "a reused original layer is zstd, which Docker schema 2 cannot name: publishing OCI types"
        );
    }
    let docker = docker && !zstd;
    let layers: Vec<OciLayer> = found
        .into_iter()
        .map(|(desc, path, diff_id, codec)| {
            let media_type = match codec {
                Codec::Gzip if docker => MEDIA_TYPE_DOCKER_LAYER_TAR_GZIP,
                Codec::Gzip => MEDIA_TYPE_OCI_LAYER_TAR_GZIP,
                Codec::Zstd => MEDIA_TYPE_OCI_LAYER_TAR_ZSTD,
                Codec::None if docker => MEDIA_TYPE_DOCKER_LAYER_TAR,
                Codec::None => registry_client::types::MEDIA_TYPE_OCI_LAYER_TAR,
            };
            OciLayer {
                descriptor: Descriptor {
                    media_type: media_type.to_string(),
                    digest: desc.digest.clone(),
                    size: desc.size,
                    annotations: Some(
                        [(ANNOTATION_UNCOMPRESSED.to_string(), diff_id.clone())]
                            .into_iter()
                            .collect(),
                    ),
                    ..Descriptor::default()
                },
                diff_id,
                path: path.clone(),
            }
        })
        .collect();
    // Only an `--oci-ref` image reads nothing but such layers.
    let reused = |id: &String| layers.iter().any(|l| blob_hex(&l.descriptor.digest) == id);
    Ok((!blob_ids.is_empty() && blob_ids.iter().all(reused)).then_some(Reused { layers, docker }))
}

/// Original layers to publish again, and whether their manifest is Docker schema 2.
struct Reused {
    layers: Vec<OciLayer>,
    docker: bool,
}

const MEDIA_TYPE_OCI_LAYER_TAR_ZSTD: &str = "application/vnd.oci.image.layer.v1.tar+zstd";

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
///
/// A stream that fails to decode or parse is no tar layer; a failure to read
/// the file, or a cancellation, is an error.
fn oci_layer_diff_id(path: &Path, cancel: Cancel) -> Result<Option<String>> {
    let codec = sniff(path)?;
    let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    stream_diff_id(file, codec, cancel).with_context(|| format!("read {}", path.display()))
}

/// [`oci_layer_diff_id`] of a stream already sniffed as `codec`.
fn stream_diff_id(file: impl Read, codec: Codec, cancel: Cancel) -> Result<Option<String>> {
    let mut file = SourceReader {
        inner: file,
        error: None,
    };
    let diff_id = {
        let reader: Box<dyn Read + '_> = match codec {
            Codec::Gzip => Box::new(flate2::read::MultiGzDecoder::new(&mut file)),
            Codec::Zstd => Box::new(
                zstd::stream::read::Decoder::new(&mut file).context("set up a zstd decoder")?,
            ),
            Codec::None => Box::new(&mut file),
        };
        tar_stream_digest(reader, cancel, matches!(codec, Codec::None))
    };
    if let Some(e) = file.error {
        return Err(e.into());
    }
    if cancel() {
        bail!(INTERRUPTED);
    }
    Ok(diff_id)
}

/// The digest of `reader` if it is one tar archive and zero padding.
fn tar_stream_digest(reader: impl Read, cancel: Cancel, refuse_empty: bool) -> Option<String> {
    let mut hashing = HashingReader {
        inner: reader,
        hasher: Sha256::new(),
        cancel,
    };
    let mut count = 0usize;
    for entry in tar::Archive::new(&mut hashing).entries().ok()? {
        entry.ok()?;
        count += 1;
    }
    if count == 0 && refuse_empty {
        return None;
    }
    let mut rest = [0u8; 64 * 1024];
    loop {
        match hashing.read(&mut rest) {
            Ok(0) => break,
            Ok(n) if rest[..n].iter().all(|&b| b == 0) => {}
            // Data after the end of the archive, or a stream that fails to decode.
            _ => return None,
        }
    }
    Some(digest_string(hashing.hasher))
}

/// The layer's own bytes. Its read errors are kept: they are I/O failures,
/// unlike the decode errors a decompressor on top of it reports.
struct SourceReader<R> {
    inner: R,
    error: Option<std::io::Error>,
}

impl<R: Read> Read for SourceReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self.inner.read(buf) {
            Err(e) if e.kind() != std::io::ErrorKind::Interrupted => {
                let reported = std::io::Error::new(e.kind(), e.to_string());
                self.error = Some(e);
                Err(reported)
            }
            other => other,
        }
    }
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
    let dir = tar.parent().unwrap_or(Path::new("."));
    let free = match free_bytes(dir) {
        Ok(free) => {
            args.extend(["--max-output-size".into(), free.to_string().into()]);
            Some(free)
        }
        Err(e) => {
            tracing::warn!(
                dir = %dir.display(),
                error = %e,
                "cannot read the free space of the work dir; unpacking without a size cap"
            );
            None
        }
    };
    args.push(bootstrap.into());
    let args: Vec<&std::ffi::OsStr> = args.iter().map(|a| a.as_os_str()).collect();
    run_nydus_image(nydus_image, &args, "unpack", cancel)
        .map(drop)
        .map_err(|e| {
            let declared = format!("{e:#}")
                .split_once("declares up to ")
                .and_then(|(_, rest)| rest.split(' ').next().map(str::to_string));
            match (free, declared) {
                (Some(free), Some(declared)) => e.context(format!(
                    "work dir {} has {free} bytes free; the layer declares up to {declared}",
                    dir.display()
                )),
                _ => e,
            }
        })
}

/// Most bytes of `nydus-image` stdout kept: it prints JSON for a request, not data.
const MAX_STDOUT: u64 = 16 << 20;

/// Run `nydus-image`, killing it once `cancel` says so. Returns its stdout.
fn run_nydus_image(
    nydus_image: &Path,
    args: &[&std::ffi::OsStr],
    what: &str,
    cancel: Cancel,
) -> Result<Vec<u8>> {
    // Files, not pipes: nothing reads them while the child runs.
    let mut stderr = tempfile::tempfile().context("create a file for nydus-image stderr")?;
    let mut stdout = tempfile::tempfile().context("create a file for nydus-image stdout")?;
    let mut child = std::process::Command::new(nydus_image)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(stdout.try_clone().context("share nydus-image stdout")?)
        .stderr(stderr.try_clone().context("share nydus-image stderr")?)
        .spawn()
        .with_context(|| format!("spawn `{}` for {what}", nydus_image.display()))?;
    let status = loop {
        let waited = child.try_wait();
        // Read once: the kill and the bail must agree, or the child outlives the command.
        let cancelled = cancel();
        if waited.is_err() || cancelled {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(status) = waited.context("wait for nydus-image")? {
            break status;
        }
        if cancelled {
            bail!("nydus-image {what}: {INTERRUPTED}");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    // The end of the log says why; bound what is read of a chatty child.
    let len = stderr.seek(SeekFrom::End(0))?;
    stderr.seek(SeekFrom::Start(len.saturating_sub(64 * 1024)))?;
    let mut tail = Vec::new();
    stderr.read_to_end(&mut tail)?;
    let tail = String::from_utf8_lossy(&tail);
    if !status.success() {
        // The terminal's Ctrl-C reaches the child too.
        #[cfg(unix)]
        if std::os::unix::process::ExitStatusExt::signal(&status) == Some(libc::SIGINT) {
            bail!("nydus-image {what}: {INTERRUPTED}");
        }
        bail!("nydus-image {what} failed ({status}): {tail}");
    }
    tracing::debug!(what, stderr = %tail, "nydus-image finished");
    stdout.seek(SeekFrom::Start(0))?;
    let mut out = Vec::new();
    (&mut stdout).take(MAX_STDOUT + 1).read_to_end(&mut out)?;
    if out.len() as u64 > MAX_STDOUT {
        bail!("nydus-image {what} printed more than {MAX_STDOUT} bytes");
    }
    Ok(out)
}

/// Free bytes on the filesystem holding `dir`: the most an unpacked layer can
/// take, passed on as `--max-output-size` so a bootstrap declaring more is
/// refused before anything is written.
fn free_bytes(dir: &Path) -> std::io::Result<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let path = std::ffi::CString::new(dir.as_os_str().as_bytes())?;
        let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        // SAFETY: `path` is NUL-terminated and `stat` is a valid out pointer.
        if unsafe { libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: statvfs succeeded, so it filled `stat`.
        let stat = unsafe { stat.assume_init() };
        // The field widths differ between platforms (u32 on macOS).
        #[allow(clippy::unnecessary_cast)]
        Ok((stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64))
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Err(std::io::ErrorKind::Unsupported.into())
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
    if let Err(e) = std::fs::remove_file(tar) {
        tracing::warn!(tar = %tar.display(), error = %e, "remove unpacked layer tar");
    }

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
/// Drops the history entries the forward conversion appended.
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
    config.history.retain(|h| !is_nydus_history(h));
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
    use registry_client::types::MEDIA_TYPE_NYDUS_BLOB;
    use std::collections::BTreeMap;

    use clap::Parser;

    use crate::cli::{Cli, Commands};
    use crate::engine::manifest::ANNOTATION_NYDUS_DATA;

    fn never() -> bool {
        false
    }

    fn always() -> bool {
        true
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support posix_spawn")]
    fn a_cancelled_nydus_image_child_is_killed_at_once() {
        let started = std::time::Instant::now();
        let err =
            run_nydus_image(Path::new("sleep"), &["30".as_ref()], "unpack", always).unwrap_err();
        assert!(err.to_string().contains(INTERRUPTED), "{err:#}");
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls the C zlib library")]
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
            &["--merge-platform"],
            &["--chunk-dict", "bootstrap:registry:localhost:5000/dict:v1"],
            &["--build-cache", "localhost:5000/cache:v1"],
            &["--fs-align-chunk"],
            &["--fs-version", "5"],
            &["--fs-chunk-size", "0x200000"],
            &["--batch-size", "0x100000"],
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
    #[cfg_attr(miri, ignore = "calls the C zlib library")]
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
    #[cfg_attr(miri, ignore = "calls the C zlib library")]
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
                .layers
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
    #[cfg_attr(miri, ignore = "calls the C zlib library")]
    fn every_original_layer_comes_back_in_manifest_order() {
        let dir = tempfile::tempdir().unwrap();
        // This tool's --oci-ref manifest lists originals and zran metadata alike as nydus blobs.
        let stage = |name: &str, bytes: Vec<u8>| {
            let path = dir.path().join(name);
            std::fs::write(&path, &bytes).unwrap();
            let desc = Descriptor::for_bytes(MEDIA_TYPE_NYDUS_BLOB, &bytes);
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
            .expect("an --oci-ref image")
            .layers;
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
    #[cfg_attr(miri, ignore = "calls the C zlib library")]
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

    #[compio::test]
    #[cfg_attr(miri, ignore = "Miri does not support timerfd (compio runtime)")]
    async fn a_blob_listed_twice_is_staged_once_and_kept_whole() {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("dup.tar");
        // BuildKit's empty layer appears once per instruction that adds nothing.
        let empty = tar_of(&[]);
        write_oci_archive(&archive, &[tar_of(&[("a", b"1")]), empty.clone(), empty]);
        let image =
            oci_archive::import(&archive, &dir.path().join("layout"), "linux/amd64").unwrap();
        let layers = image.manifest.layers.clone();
        assert_eq!(layers[1].digest, layers[2].digest);
        let source = Source::Archive(Box::new(image));
        let stage = dir.path().join("stage");
        std::fs::create_dir_all(&stage).unwrap();
        for layer in &layers {
            let path = source.blob(layer, &stage).await.unwrap();
            assert_eq!(
                std::fs::metadata(&path).unwrap().len(),
                layer.size,
                "{}",
                layer.digest
            );
        }
        let path = source.blob(&layers[1], &stage).await.unwrap();
        registry_client::types::verify_file_digest(&path, &layers[1].digest).unwrap();

        // An archive names its originals nowhere: say where to look instead.
        let err = source.original(&layers[0].digest).await.unwrap_err();
        assert!(
            err.to_string().contains("reverse it from its registry"),
            "{err:#}"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls the C zlib library")]
    fn zstd_originals_are_reused_whiteout_only_ones_too() {
        let dir = tempfile::tempdir().unwrap();
        let stage = |name: &str, media_type: &str, bytes: Vec<u8>| {
            let path = dir.path().join(name);
            std::fs::write(&path, &bytes).unwrap();
            (Descriptor::for_bytes(media_type, &bytes), path)
        };
        let zstd = |bytes: &[u8]| zstd::encode_all(bytes, 3).unwrap();
        let base = tar_of(&[("etc/group", b"root:x:0:\n")]);
        let app = tar_of(&[("app/main", b"code")]);
        // `RUN rm /etc/group`: no file data, so the blob table does not name it.
        let rm = tar_of(&[("etc/.wh.group", b"")]);
        let data = vec![
            stage("base", MEDIA_TYPE_NYDUS_BLOB, gzip(&base)),
            stage("app", MEDIA_TYPE_NYDUS_BLOB, zstd(&app)),
            stage("rm", MEDIA_TYPE_NYDUS_BLOB, zstd(&rm)),
            // zran metadata, zstd-compressed too, but no tar inside.
            stage("meta", MEDIA_TYPE_NYDUS_BLOB, zstd(b"zran contexts")),
        ];
        let ids = [&data[0].0, &data[1].0].map(|d| blob_hex(&d.digest).to_string());
        let layers = original_layers(&data, &ids, false, never)
            .unwrap()
            .expect("an --oci-ref image")
            .layers;
        let got: Vec<_> = layers
            .iter()
            .map(|l| (l.descriptor.media_type.as_str(), l.diff_id.clone()))
            .collect();
        let sha = registry_client::types::sha256_digest;
        assert_eq!(
            got,
            [
                (MEDIA_TYPE_OCI_LAYER_TAR_GZIP, sha(&base)),
                (MEDIA_TYPE_OCI_LAYER_TAR_ZSTD, sha(&app)),
                (MEDIA_TYPE_OCI_LAYER_TAR_ZSTD, sha(&rm)),
            ]
        );

        // An original fetched through a `nydus-ref` annotation must be a layer.
        let bogus = vec![stage(
            "bogus",
            MEDIA_TYPE_OCI_LAYER_TAR_GZIP,
            b"junk".to_vec(),
        )];
        let err = original_layers(&bogus, &ids, false, never)
            .err()
            .expect("not a tar stream");
        assert!(
            err.to_string().contains("does not read as a tar stream"),
            "{err:#}"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls the C zlib library")]
    fn a_data_blob_marked_by_annotation_only_is_no_original() {
        let dir = tempfile::tempdir().unwrap();
        let stage = |name: &str, desc: Descriptor, bytes: &[u8]| {
            let path = dir.path().join(name);
            std::fs::write(&path, bytes).unwrap();
            (desc, path)
        };
        let base = gzip(&tar_of(&[("a", b"1")]));
        let meta = b"zran contexts";
        let data = vec![
            stage(
                "base",
                Descriptor::for_bytes(MEDIA_TYPE_NYDUS_BLOB, &base),
                &base,
            ),
            // `validate_nydus_manifest` takes the nydus-blob annotation alone for a data layer.
            stage(
                "meta",
                Descriptor {
                    annotations: Some(
                        [(ANNOTATION_NYDUS_DATA.to_string(), "true".to_string())]
                            .into_iter()
                            .collect(),
                    ),
                    ..Descriptor::for_bytes(MEDIA_TYPE_OCI_LAYER_TAR_GZIP, meta)
                },
                meta,
            ),
        ];
        let ids = [blob_hex(&data[0].0.digest).to_string()];
        let reused = original_layers(&data, &ids, false, never)
            .unwrap()
            .expect("an --oci-ref image");
        assert_eq!(reused.layers.len(), 1);
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls the C zlib library")]
    fn a_reused_zstd_original_makes_the_whole_image_oci() {
        let dir = tempfile::tempdir().unwrap();
        let mut data = Vec::new();
        for (name, bytes) in [
            ("gz", gzip(&tar_of(&[("a", b"1")]))),
            (
                "zst",
                zstd::encode_all(tar_of(&[("b", b"2")]).as_slice(), 3).unwrap(),
            ),
        ] {
            let path = dir.path().join(name);
            std::fs::write(&path, &bytes).unwrap();
            data.push((Descriptor::for_bytes(MEDIA_TYPE_NYDUS_BLOB, &bytes), path));
        }
        let ids: Vec<_> = data
            .iter()
            .map(|(d, _)| blob_hex(&d.digest).to_string())
            .collect();
        let reused = original_layers(&data, &ids, true, never).unwrap().unwrap();
        assert!(!reused.docker, "a Docker manifest cannot name a zstd layer");
        let types: Vec<_> = reused
            .layers
            .iter()
            .map(|l| l.descriptor.media_type.as_str())
            .collect();
        assert_eq!(
            types,
            [MEDIA_TYPE_OCI_LAYER_TAR_GZIP, MEDIA_TYPE_OCI_LAYER_TAR_ZSTD]
        );
        // Without zstd a Docker image stays Docker.
        let reused = original_layers(&data[..1], &ids[..1], true, never)
            .unwrap()
            .unwrap();
        assert!(reused.docker);
    }

    #[test]
    fn a_failed_hard_link_falls_back_to_a_copy() {
        let dir = tempfile::tempdir().unwrap();
        let from = dir.path().join("from");
        std::fs::write(&from, b"blob").unwrap();
        for errno in [libc::ENOTSUP, libc::EMLINK, libc::EXDEV] {
            let to = dir.path().join(format!("to-{errno}"));
            link_or_copy(&from, &to, |_, _| {
                Err(std::io::Error::from_raw_os_error(errno))
            })
            .unwrap();
            assert_eq!(std::fs::read(&to).unwrap(), b"blob", "errno {errno}");
        }
        // Already there: staged, and not copied over itself.
        std::fs::hard_link(&from, dir.path().join("linked")).unwrap();
        link_or_copy(&from, &dir.path().join("linked"), |a, b| {
            std::fs::hard_link(a, b)
        })
        .unwrap();
        assert_eq!(std::fs::read(&from).unwrap(), b"blob");
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support posix_spawn")]
    fn a_child_is_killed_when_cancel_turns_between_the_two_checks() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        fn false_then_true() -> bool {
            CALLS.fetch_add(1, Ordering::SeqCst) > 0
        }
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("outlived");
        let script = format!("sleep 1; touch {}", marker.display());
        let err = run_nydus_image(
            Path::new("sh"),
            &["-c".as_ref(), script.as_ref()],
            "unpack",
            false_then_true,
        )
        .unwrap_err();
        assert!(err.to_string().contains(INTERRUPTED), "{err:#}");
        std::thread::sleep(std::time::Duration::from_secs(2));
        assert!(!marker.exists(), "the child outlived the command");
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls the C zlib library")]
    fn an_image_without_blobs_in_its_table_has_no_original_layers() {
        let dir = tempfile::tempdir().unwrap();
        let bytes = gzip(&tar_of(&[("a", b"1")]));
        let path = dir.path().join("l");
        std::fs::write(&path, &bytes).unwrap();
        let data = vec![(Descriptor::for_bytes(MEDIA_TYPE_NYDUS_BLOB, &bytes), path)];
        assert!(original_layers(&data, &[], false, never).unwrap().is_none());
    }

    /// Bytes from `data`, then an EIO.
    struct BreaksOff(Vec<u8>);

    impl Read for BreaksOff {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.0.is_empty() {
                return Err(std::io::Error::from_raw_os_error(libc::EIO));
            }
            let n = buf.len().min(self.0.len());
            buf[..n].copy_from_slice(&self.0[..n]);
            self.0.drain(..n);
            Ok(n)
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls the C zlib library")]
    fn a_failed_read_is_an_error_and_a_broken_stream_is_no_layer() {
        let gz = gzip(&tar_of(&[("a", &vec![7u8; 200_000])]));
        let half = gz[..gz.len() / 2].to_vec();
        let err = stream_diff_id(BreaksOff(half.clone()), Codec::Gzip, never).unwrap_err();
        let errno = err
            .downcast_ref::<std::io::Error>()
            .and_then(|e| e.raw_os_error());
        assert_eq!(errno, Some(libc::EIO), "{err:#}");
        // Ending early is a stream that does not decode: no tar layer, not an error.
        assert_eq!(
            stream_diff_id(half.as_slice(), Codec::Gzip, never).unwrap(),
            None
        );
    }

    #[test]
    fn manifest_and_config_media_types_follow_the_target_schema() {
        let config = b"{\"os\":\"linux\"}";
        let docker = oci_manifest(true, config, &[]);
        assert_eq!(
            docker.media_type.as_deref(),
            Some(MEDIA_TYPE_DOCKER_MANIFEST)
        );
        assert_eq!(
            docker.config.media_type,
            registry_client::types::MEDIA_TYPE_DOCKER_CONFIG
        );
        let oci = oci_manifest(false, config, &[]);
        assert_eq!(
            oci.media_type.as_deref(),
            Some(registry_client::types::MEDIA_TYPE_OCI_MANIFEST)
        );
        assert_eq!(
            oci.config.media_type,
            registry_client::types::MEDIA_TYPE_OCI_CONFIG
        );
        assert_eq!(
            oci.config.digest,
            registry_client::types::sha256_digest(config)
        );
    }

    fn index_entry(arch: &str, nydus: bool) -> Descriptor {
        Descriptor {
            platform: Some(Platform {
                os: "linux".to_string(),
                architecture: arch.to_string(),
                os_features: nydus.then(|| vec![registry_client::NYDUS_OS_FEATURE.to_string()]),
                ..Platform::default()
            }),
            ..Descriptor::for_bytes(
                registry_client::types::MEDIA_TYPE_OCI_MANIFEST,
                format!("{arch}{nydus}").as_bytes(),
            )
        }
    }

    #[test]
    fn every_platform_of_an_index_is_a_source_the_oci_image_first() {
        let index = |entries: Vec<Descriptor>| Index {
            manifests: entries,
            ..Index::default()
        };
        let want = ["linux/amd64", "linux/arm64"];
        let marked = index(vec![index_entry("amd64", true), index_entry("arm64", true)]);
        assert_eq!(source_platform_selectors(&marked), want);
        let dual = index(vec![
            index_entry("amd64", true),
            index_entry("amd64", false),
            index_entry("arm64", true),
        ]);
        assert_eq!(source_platform_selectors(&dual), want);
        let picked = |platform| select_source_platform(&dual, platform).unwrap();
        assert_eq!(picked("linux/amd64"), &dual.manifests[1]);
        assert_eq!(picked("linux/arm64"), &dual.manifests[2]);
        let plain = index(vec![
            index_entry("amd64", false),
            index_entry("arm64", false),
        ]);
        assert_eq!(source_platform_selectors(&plain), want);
    }

    #[test]
    fn the_reverse_index_drops_the_nydus_marker_and_keeps_the_platform() {
        let platform = Platform {
            variant: Some("v7".to_string()),
            ..index_entry("arm", true).platform.unwrap()
        };
        let converted = |media_type: &str| {
            vec![Converted {
                manifest: Descriptor::for_bytes(media_type, b"manifest"),
                platform: Some(platform.clone()),
            }]
        };
        let oci = reverse_index(
            converted(registry_client::types::MEDIA_TYPE_OCI_MANIFEST),
            None,
        );
        assert_eq!(
            oci.media_type.as_deref(),
            Some(registry_client::types::MEDIA_TYPE_OCI_INDEX)
        );
        let got = oci.manifests[0].platform.clone().unwrap();
        assert_eq!(
            (
                got.os.as_str(),
                got.architecture.as_str(),
                got.variant.as_deref()
            ),
            ("linux", "arm", Some("v7"))
        );
        assert_eq!(got.os_features, None);
        let docker = reverse_index(converted(MEDIA_TYPE_DOCKER_MANIFEST), None);
        assert_eq!(
            docker.media_type.as_deref(),
            Some(registry_client::types::MEDIA_TYPE_DOCKER_MANIFEST_LIST)
        );
    }

    /// A data blob staged under `name`, ending in a blob TOC or not.
    fn data_blob(dir: &Path, name: &str, toc: bool) -> (Descriptor, PathBuf) {
        let mut bytes = name.as_bytes().to_vec();
        bytes.resize(4096, 7);
        let mut header = tar::Header::new_gnu();
        header
            .set_path(if toc { "rafs.blob.toc" } else { "other" })
            .unwrap();
        header.set_size(0);
        header.set_cksum();
        bytes.extend_from_slice(header.as_bytes());
        let path = dir.join(name);
        std::fs::write(&path, &bytes).unwrap();
        (Descriptor::for_bytes(MEDIA_TYPE_NYDUS_BLOB, &bytes), path)
    }

    #[test]
    fn per_layer_mode_tells_dictionary_blobs_from_layers_by_content() {
        let dir = tempfile::tempdir().unwrap();
        let blob = |name, toc| data_blob(dir.path(), name, toc);
        let hex = |b: &(Descriptor, PathBuf)| blob_hex(&b.0.digest).to_string();
        let names = |blobs: Vec<&(Descriptor, PathBuf)>| -> Vec<String> {
            blobs
                .iter()
                .map(|(_, p)| p.file_name().unwrap().to_string_lossy().into_owned())
                .collect()
        };
        // What each blob's own bootstrap names: a layer its dictionary blobs (and itself
        // if it has data of its own), a dictionary blob itself.
        let tables = |data: &[(Descriptor, PathBuf)], refs: &[(usize, &[usize])]| {
            let map: std::collections::HashMap<PathBuf, Vec<String>> = refs
                .iter()
                .map(|(i, named)| {
                    (
                        data[*i].1.clone(),
                        named.iter().map(|j| hex(&data[*j])).collect(),
                    )
                })
                .collect();
            move |p: &Path| Ok(map.get(p).cloned().unwrap_or_default())
        };

        // A Go --chunk-dict image: l0 dedups against d0, l1 against d1, and the
        // dictionary blobs come last.
        let data = vec![
            blob("l0", true),
            blob("l1", true),
            blob("l2", true),
            blob("d0", true),
            blob("d1", true),
        ];
        let refs: &[(usize, &[usize])] = &[(0, &[3, 0]), (1, &[4]), (2, &[]), (3, &[3]), (4, &[4])];
        let got = per_layer_blobs(&data, Some(3), tables(&data, refs)).unwrap();
        assert_eq!(names(got.unwrap()), ["l0", "l1", "l2"]);
        let got = per_layer_blobs(&data, None, tables(&data, refs)).unwrap();
        assert_eq!(names(got.unwrap()), ["l0", "l1", "l2"]);

        // A layer blob the converter left out: the first n blobs would take in d0.
        // The layers found are fewer than the history's, so the image is flattened.
        let dropped = [&data[..2], &data[3..]].concat();
        let refs: &[(usize, &[usize])] = &[(0, &[2, 0]), (1, &[3]), (2, &[2]), (3, &[3])];
        assert!(
            per_layer_blobs(&dropped, Some(3), tables(&dropped, refs))
                .unwrap()
                .is_none()
        );

        // A history that undercounts: the top layer would be taken for a dictionary blob.
        let refs: &[(usize, &[usize])] = &[(0, &[3, 0]), (1, &[4]), (2, &[]), (3, &[3]), (4, &[4])];
        let err = per_layer_blobs(&data, Some(2), tables(&data, refs)).unwrap_err();
        assert!(err.to_string().contains("history names 2"), "{err:#}");

        let plain = vec![blob("p0", false), blob("p1", false)];
        assert!(
            per_layer_blobs(&plain, Some(2), tables(&plain, &[]))
                .unwrap()
                .is_none()
        );
        let mixed = vec![blob("m0", true), blob("m1", false), blob("m2", true)];
        let err = per_layer_blobs(&mixed, Some(3), tables(&mixed, &[])).unwrap_err();
        assert!(err.to_string().contains("2 of the image's 3"), "{err:#}");
    }

    #[test]
    fn layers_and_history_must_line_up() {
        assert_eq!(history_layer_count(&nydus_config()).unwrap(), Some(2));
        let bare = serde_json::to_vec(&serde_json::json!({
            "architecture": "amd64", "os": "linux",
            "rootfs": {"type": "layers", "diff_ids": []},
        }))
        .unwrap();
        assert_eq!(history_layer_count(&bare).unwrap(), None);
        check_layers_match_history(2, Some(2)).unwrap();
        check_layers_match_history(4, None).unwrap();
        let err = check_layers_match_history(3, Some(2)).unwrap_err();
        assert!(
            err.to_string().contains("names 2 non-empty layers"),
            "{err:#}"
        );
    }

    #[test]
    fn a_single_image_must_be_the_platform_asked_for() {
        let config = nydus_config();
        check_config_platform(&config, "linux/amd64").unwrap();
        let err = check_config_platform(&config, "linux/arm64").unwrap_err();
        assert!(err.to_string().contains("which is linux/amd64"), "{err:#}");
        check_config_platform(b"{}", "linux/arm64").unwrap();
        // As loose as selection: a variant only counts where both sides name one.
        let arm = |variant: Option<&str>| {
            let mut config = serde_json::json!({"os": "linux", "architecture": "arm"});
            if let Some(v) = variant {
                config["variant"] = v.into();
            }
            serde_json::to_vec(&config).unwrap()
        };
        check_config_platform(&arm(Some("v7")), "linux/arm").unwrap();
        check_config_platform(&arm(None), "linux/arm/v7").unwrap();
        check_config_platform(&arm(Some("v7")), "linux/arm/v7").unwrap();
        assert!(check_config_platform(&arm(Some("v6")), "linux/arm/v7").is_err());
        assert!(check_config_platform(&arm(Some("v7")), "linux/arm64").is_err());
    }

    #[test]
    fn a_dual_manifest_archive_is_read_through_its_oci_half() {
        let dir = tempfile::tempdir().unwrap();
        let mut files: Vec<(String, Vec<u8>)> = Vec::new();
        let mut put = |media_type: &str, bytes: Vec<u8>| {
            let desc = Descriptor::for_bytes(media_type, &bytes);
            files.push((format!("blobs/sha256/{}", blob_hex(&desc.digest)), bytes));
            desc
        };
        let manifest = |layer: &[u8]| Manifest {
            schema_version: 2,
            media_type: Some(registry_client::types::MEDIA_TYPE_OCI_MANIFEST.to_string()),
            config: Descriptor::for_bytes(registry_client::types::MEDIA_TYPE_OCI_CONFIG, b"{}"),
            layers: vec![Descriptor::for_bytes(MEDIA_TYPE_OCI_LAYER_TAR_GZIP, layer)],
            ..Manifest::default()
        };
        let mt = registry_client::types::MEDIA_TYPE_OCI_MANIFEST;
        let oci = put(mt, serde_json::to_vec(&manifest(b"oci")).unwrap());
        let nydus = put(mt, serde_json::to_vec(&manifest(b"nydus")).unwrap());
        let platform = index_entry("amd64", false).platform;
        let nested = Index {
            schema_version: 2,
            media_type: Some(registry_client::types::MEDIA_TYPE_OCI_INDEX.to_string()),
            // The markers tell the halves apart, not their order.
            manifests: vec![
                Descriptor {
                    platform: platform.clone(),
                    artifact_type: Some(registry_client::NYDUS_MANIFEST_ARTIFACT_TYPE.to_string()),
                    ..nydus.clone()
                },
                Descriptor {
                    platform,
                    ..oci.clone()
                },
            ],
            ..Index::default()
        };
        let nested = put(
            registry_client::types::MEDIA_TYPE_OCI_INDEX,
            serde_json::to_vec(&nested).unwrap(),
        );
        let top = Index {
            schema_version: 2,
            manifests: vec![nested],
            ..Index::default()
        };
        files.push(("index.json".to_string(), serde_json::to_vec(&top).unwrap()));
        let archive = dir.path().join("dual.tar");
        let mut builder = tar::Builder::new(File::create(&archive).unwrap());
        for (name, bytes) in &files {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, name, bytes.as_slice())
                .unwrap();
        }
        builder.finish().unwrap();

        let got = oci_archive::import_with(
            &archive,
            &dir.path().join("a"),
            "linux/amd64",
            select_source_platform,
        )
        .unwrap();
        assert_eq!(got.descriptor.digest, oci.digest);
        assert!(got.beside_nydus);
        let got = oci_archive::import_with(
            &archive,
            &dir.path().join("b"),
            "linux/amd64",
            crate::engine::oci::select_nydus_platform,
        )
        .unwrap();
        assert_eq!(got.descriptor.digest, nydus.digest);
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support statvfs")]
    fn an_unreadable_work_dir_has_no_free_space_to_report() {
        assert!(free_bytes(Path::new("/nonexistent/work")).is_err());
        assert!(free_bytes(Path::new("/")).is_ok());
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support statvfs")]
    fn an_unpack_over_the_cap_names_the_work_dir_and_the_declared_size() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let fake = dir.path().join("nydus-image");
        std::fs::write(
            &fake,
            "#!/bin/sh\necho 'Error: the bootstrap declares up to 999999 bytes of tar output, \
             more than --max-output-size 5' >&2\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let tar = dir.path().join("l.tar");
        let err = unpack(&fake, Path::new("boot"), dir.path(), &tar, never).unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains(&format!("work dir {} has", dir.path().display()))
                && msg.contains("the layer declares up to 999999"),
            "{msg}"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support posix_spawn")]
    fn a_child_killed_by_the_terminals_ctrl_c_reports_an_interruption() {
        let err = run_nydus_image(
            Path::new("sh"),
            &["-c".as_ref(), "kill -INT $$".as_ref()],
            "unpack",
            never,
        )
        .unwrap_err();
        assert!(err.to_string().contains(INTERRUPTED), "{err:#}");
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
        write_archive(path, layers, false)
    }

    /// [`write_oci_archive`], with Docker schema-2 media types when `docker`.
    fn write_archive(path: &Path, layers: &[Vec<u8>], docker: bool) {
        use registry_client::types::{
            MEDIA_TYPE_DOCKER_CONFIG, MEDIA_TYPE_OCI_CONFIG, MEDIA_TYPE_OCI_MANIFEST,
        };
        let (manifest_type, config_type, layer_type) = if docker {
            (
                MEDIA_TYPE_DOCKER_MANIFEST,
                MEDIA_TYPE_DOCKER_CONFIG,
                MEDIA_TYPE_DOCKER_LAYER_TAR_GZIP,
            )
        } else {
            (
                MEDIA_TYPE_OCI_MANIFEST,
                MEDIA_TYPE_OCI_CONFIG,
                MEDIA_TYPE_OCI_LAYER_TAR_GZIP,
            )
        };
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
                media_type: layer_type.to_string(),
                digest,
                size,
                ..Descriptor::default()
            });
        }
        let config = serde_json::to_vec(&serde_json::json!({
            "architecture": "amd64", "os": "linux",
            "config": {"Cmd": ["/bin/tool"]},
            "rootfs": {"type": "layers", "diff_ids": diff_ids},
            "history": (1..=layers.len())
                .map(|i| serde_json::json!({"created_by": format!("layer {i}")}))
                .collect::<Vec<_>>(),
        }))
        .unwrap();
        let (digest, size) = stage(&config);
        let manifest = Manifest {
            schema_version: 2,
            media_type: Some(manifest_type.to_string()),
            config: Descriptor {
                media_type: config_type.to_string(),
                digest,
                size,
                ..Descriptor::default()
            },
            layers: descs,
            ..Manifest::default()
        };
        let bytes = serde_json::to_vec(&manifest).unwrap();
        oci_archive::export(path, &bytes, manifest_type, "localhost/fixture:v1", &blobs).unwrap();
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

    /// The `nydus-image` the end-to-end tests run (NYDUS_IMAGE). CI must provide one:
    /// a skip there would pass for a test that never ran.
    fn nydus_image_for_e2e() -> Option<String> {
        let found = std::env::var("NYDUS_IMAGE").ok();
        if found.is_none() {
            assert!(
                std::env::var_os("CI").is_none(),
                "CI is set but NYDUS_IMAGE is not: the end-to-end tests would be skipped"
            );
            eprintln!("skip: set NYDUS_IMAGE");
        }
        found
    }

    async fn convert(nydus_image: &str, work: &Path, from: &Path, to: &Path, extra: &[&str]) {
        try_convert(nydus_image, work, from, to, extra)
            .await
            .unwrap();
    }

    async fn try_convert(
        nydus_image: &str,
        work: &Path,
        from: &Path,
        to: &Path,
        extra: &[&str],
    ) -> Result<()> {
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
        crate::commands::convert::run(*args).await
    }

    /// OCI -> nydus -> OCI for each forward mode, comparing the applied trees.
    /// Needs a nydus-image binary (NYDUS_IMAGE).
    #[compio::test]
    #[cfg_attr(miri, ignore = "Miri does not support timerfd (compio runtime)")]
    async fn an_image_survives_the_round_trip_through_nydus() {
        let Some(nydus_image) = nydus_image_for_e2e() else {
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

    /// Every nydus format as the source of every other, by way of its OCI layers. Those of a v3
    /// image come back one by one, and `--oci-ref` takes the originals or nothing. The whole
    /// matrix with devices, xattrs and mounts is `misc/v3-images/convert-matrix.py`. Needs
    /// NYDUS_IMAGE.
    #[compio::test]
    #[cfg_attr(miri, ignore = "Miri does not support timerfd (compio runtime)")]
    async fn a_nydus_image_converts_to_every_other_format() {
        let Some(nydus_image) = nydus_image_for_e2e() else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let archive = |name: String| dir.path().join(name + ".tar");
        let oci = archive("oci".to_string());
        let layers = fixture_layers();
        write_oci_archive(&oci, &layers);
        let want = apply(&layers);
        let formats = [
            ("v6", &["--fs-version", "6"][..], 1),
            ("zran", &["--oci-ref"], 2),
            ("v3", &["--fs-version", "7"], 2),
        ];
        for (name, options, _) in formats {
            convert(
                &nydus_image,
                dir.path(),
                &oci,
                &archive(name.into()),
                options,
            )
            .await;
        }
        let back = archive("back".to_string());
        for (from, _, from_layers) in formats {
            for (to, options, to_layers) in formats {
                let made = archive(format!("{from}-{to}"));
                let source = archive(from.into());
                let done = try_convert(&nydus_image, dir.path(), &source, &made, options).await;
                if to == "zran" && from != "zran" {
                    let err = format!("{:#}", done.unwrap_err());
                    assert!(err.contains("use the original OCI image"), "{err}");
                    assert!(!made.exists());
                    continue;
                }
                done.unwrap();
                convert(&nydus_image, dir.path(), &made, &back, &["--reverse"]).await;
                let (manifest, got, config) = read_oci_archive(&back);
                assert_eq!(apply(&got), want, "{from} to {to}");
                assert_eq!(manifest.layers.len(), from_layers.min(to_layers));
                assert_eq!(config["config"]["Cmd"], serde_json::json!(["/bin/tool"]));
                if from == "zran" && to == "zran" {
                    assert_eq!(got, layers);
                }
            }
        }
    }

    /// A layer the source lists twice (BuildKit's empty layer) comes back twice, in
    /// place, with history and diff ids still lined up. Needs NYDUS_IMAGE.
    #[compio::test]
    #[cfg_attr(miri, ignore = "Miri does not support timerfd (compio runtime)")]
    async fn a_layer_listed_twice_comes_back_twice_in_order() {
        let Some(nydus_image) = nydus_image_for_e2e() else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source.tar");
        let mut layers = fixture_layers();
        layers.insert(1, tar_of(&[]));
        layers.push(tar_of(&[]));
        write_oci_archive(&source, &layers);
        let nydus = dir.path().join("nydus.tar");
        let back = dir.path().join("oci.tar");
        convert(&nydus_image, dir.path(), &source, &nydus, &["--oci-ref"]).await;
        convert(&nydus_image, dir.path(), &nydus, &back, &["--reverse"]).await;

        let (manifest, got, config) = read_oci_archive(&back);
        let (src_manifest, _, _) = read_oci_archive(&source);
        let digests = |m: &Manifest| {
            m.layers
                .iter()
                .map(|l| l.digest.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(digests(&manifest), digests(&src_manifest));
        assert_eq!(got, layers);
        let diff_ids: Vec<String> = layers
            .iter()
            .map(|l| registry_client::types::sha256_digest(l))
            .collect();
        assert_eq!(config["rootfs"]["diff_ids"], serde_json::json!(diff_ids));
        let non_empty = config["history"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|h| h["empty_layer"] != serde_json::json!(true))
            .count();
        assert_eq!(non_empty, layers.len());
    }

    /// A Docker schema-2 image reversed with `--oci` gets OCI types throughout, the
    /// config's included; without it, it stays Docker. Needs NYDUS_IMAGE.
    #[compio::test]
    #[cfg_attr(miri, ignore = "Miri does not support timerfd (compio runtime)")]
    async fn a_docker_image_reversed_with_oci_gets_oci_media_types() {
        let Some(nydus_image) = nydus_image_for_e2e() else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source.tar");
        write_archive(&source, &fixture_layers(), true);
        let nydus = dir.path().join("nydus.tar");
        convert(&nydus_image, dir.path(), &source, &nydus, &[]).await;
        for (extra, manifest_type, config_type) in [
            (
                &["--reverse"][..],
                MEDIA_TYPE_DOCKER_MANIFEST,
                registry_client::types::MEDIA_TYPE_DOCKER_CONFIG,
            ),
            (
                &["--reverse", "--oci"],
                registry_client::types::MEDIA_TYPE_OCI_MANIFEST,
                registry_client::types::MEDIA_TYPE_OCI_CONFIG,
            ),
        ] {
            let back = dir.path().join(format!("oci{}.tar", extra.len()));
            convert(&nydus_image, dir.path(), &nydus, &back, extra).await;
            let (manifest, _, _) = read_oci_archive(&back);
            assert_eq!(
                manifest.media_type.as_deref(),
                Some(manifest_type),
                "{extra:?}"
            );
            assert_eq!(manifest.config.media_type, config_type, "{extra:?}");
        }
    }

    /// A nydus image whose data blobs carry their own layer bootstraps -- the shape the
    /// Go nydusify publishes -- comes back one OCI layer per nydus layer, whiteouts and
    /// all. Needs a nydus-image binary (NYDUS_IMAGE).
    #[compio::test]
    #[cfg_attr(miri, ignore = "Miri does not support timerfd (compio runtime)")]
    async fn per_layer_bootstraps_come_back_as_separate_layers_with_their_whiteouts() {
        use crate::engine::manifest::{
            bootstrap_descriptor, data_blob_descriptor, rebuild_image_config,
        };

        let Some(nydus_image) = nydus_image_for_e2e() else {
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
