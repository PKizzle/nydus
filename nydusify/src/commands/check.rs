// Copyright (C) 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: (Apache-2.0 AND BSD-3-Clause)

use std::collections::HashSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use registry_client::types::{ImageConfig, Manifest};
use registry_client::{FetchedManifest, ImageReference, RegistryClient, RegistryError};
use serde::Serialize;
use tracing::{debug, info, warn};

use crate::cli::CheckArgs;
use crate::engine::artifact::{REFERRER_ARTIFACT_TYPE, fallback_referrers_tag};
use crate::engine::bootstrap_layer;
use crate::engine::manifest::{
    ANNOTATION_UNCOMPRESSED, is_nydus_data_layer, is_v3, validate_nydus_manifest,
};
use crate::engine::oci::{blob_hex, client_options, fetch_nydus_platform_manifest};

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CheckPlan {
    pub source: Option<String>,
    pub target: String,
    pub platform: String,
}

pub async fn run(args: CheckArgs) -> Result<()> {
    let plan = plan(&args)?;

    let target_ref = ImageReference::parse(&plan.target)
        .with_context(|| format!("parse --target {}", plan.target))?;
    let target_client = RegistryClient::new(
        &target_ref.api_host,
        client_options(
            args.target_insecure,
            args.plain_http || args.target_plain_http,
            &args.ca_cert,
        ),
    )
    .context("build target registry client")?;

    info!(target = %target_ref, platform = %plan.platform, "checking nydus image");

    // (1) Pull the target manifest and validate it is a nydus image.
    let fetched = fetch_nydus_platform_manifest(
        &target_client,
        &target_ref.repo,
        target_ref.manifest_reference(),
        &plan.platform,
    )
    .await
    .with_context(|| format!("fetch target manifest {target_ref}"))?;
    let manifest: Manifest =
        serde_json::from_slice(&fetched.bytes).context("parse target image manifest")?;
    let bootstrap = validate_nydus_manifest(&manifest)
        .with_context(|| format!("{target_ref} is not a valid nydus image"))?;
    info!(bootstrap = %bootstrap.digest, "target is a nydus image");

    // (2) Referrer linkage: when --source is given, the target is expected to be
    // attached to the source image as a referrer artifact. Verify it exists and
    // its subject matches the source manifest digest.
    if let Some(source) = &plan.source {
        check_referrer_linkage(
            &source_client_for(
                source,
                args.source_insecure,
                args.plain_http || args.source_plain_http,
                &args.ca_cert,
            )?,
            source,
        )
        .await?;
    }

    // (3) Download the bootstrap and run `nydus-image check` on it.
    //
    // The bootstrap ships as a gzip'd tar holding `image/image.boot`, so the
    // downloaded blob is the *layer*, not the bootstrap. Unpack it before handing
    // it to nydus-image. (Images published by older builds carried the raw
    // bootstrap under a bespoke media type; those are used as-is.)
    ensure_dir(&args.work_dir)?;
    let bootstrap_path =
        bootstrap_layer::fetch(&target_client, &target_ref.repo, bootstrap, &args.work_dir).await?;
    let blob_dir = if is_v3(bootstrap) {
        let config = target_client
            .get_blob(&target_ref.repo, &manifest.config.digest)
            .await
            .context("fetch the image config")?;
        check_diff_ids(&manifest, &config)?;
        Some(fetch_v3_blobs(&target_client, &target_ref.repo, &manifest, &args.work_dir).await?)
    } else {
        None
    };
    run_nydus_image_check(&args.nydus_image, &bootstrap_path, blob_dir.as_deref())?;

    // NOTE: no mount-diff check (comparing the mounted nydus rootfs against
    // the source rootfs). That needs a nydusd mount + source extraction.
    info!(target = %target_ref, "check passed: valid nydus image, bootstrap verified");
    Ok(())
}

/// The config of a v3 image must list the diff id of every layer of its manifest: containerd
/// unpacks no image where the two differ.
fn check_diff_ids(manifest: &Manifest, config: &[u8]) -> Result<()> {
    let config: ImageConfig = serde_json::from_slice(config).context("parse the image config")?;
    let layers: Vec<_> = manifest
        .layers
        .iter()
        .map(|layer| {
            layer
                .annotations
                .as_ref()
                .and_then(|a| a.get(ANNOTATION_UNCOMPRESSED))
                .unwrap_or(&layer.digest)
        })
        .collect();
    if layers != config.rootfs.diff_ids.iter().collect::<Vec<_>>() {
        bail!("the diff ids in the image config are not those of the layers");
    }
    Ok(())
}

/// Downloads the data blobs of a v3 image, checking their digests, and compares the blob metas in
/// the bootstrap layer with those in the blobs. Returns the directory of the blobs.
async fn fetch_v3_blobs(
    client: &RegistryClient,
    repo: &str,
    manifest: &Manifest,
    work_dir: &Path,
) -> Result<PathBuf> {
    let blob_dir = work_dir.join("blobs");
    ensure_dir(&blob_dir)?;
    let mut metas = bootstrap_layer::blob_metas(&work_dir.join(bootstrap_layer::FETCHED_LAYER))?;
    let mut seen = HashSet::new();
    for layer in manifest.layers.iter().filter(|l| is_nydus_data_layer(l)) {
        let digest = blob_hex(&layer.digest);
        // It becomes a file name.
        if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!(
                "data blob {:?} is not named by a sha256 digest",
                layer.digest
            );
        }
        if !seen.insert(digest) {
            continue;
        }
        let path = blob_dir.join(digest);
        client
            .get_blob_to_file(repo, &layer.digest, layer.size, &path)
            .await
            .with_context(|| format!("download data blob {}", layer.digest))?;
        let (_, meta) = bootstrap_layer::blob_meta(&path)?;
        if metas.remove(digest).as_ref() != Some(&meta) {
            bail!("the blob meta of {digest} in the bootstrap layer is missing or not its own");
        }
    }
    if let Some(blob) = metas.keys().next() {
        bail!("the bootstrap layer has a blob meta for {blob}, which is no layer of the image");
    }
    Ok(blob_dir)
}

/// Build a registry client for the source image reference.
fn source_client_for(
    source: &str,
    insecure: bool,
    plain_http: bool,
    ca_cert_files: &[std::path::PathBuf],
) -> Result<(RegistryClient, ImageReference)> {
    let source_ref =
        ImageReference::parse(source).with_context(|| format!("parse --source {source}"))?;
    let client = RegistryClient::new(
        &source_ref.api_host,
        client_options(insecure, plain_http, ca_cert_files),
    )
    .context("build source registry client")?;
    Ok((client, source_ref))
}

/// Verify a referrer artifact linking the source image to a nydus artifact.
///
/// The **native OCI 1.1 referrers API** is consulted first
/// (`GET /v2/<repo>/referrers/<digest>`, filtered — server-side and
/// client-side — for the artifactType `nydusify convert --with-referrer`
/// publishes); when the registry lacks the API, or has nothing indexed for
/// the subject, the `sha256-<subject-hex>` fallback tag (which nydusify also
/// publishes under) is checked instead.
async fn check_referrer_linkage(
    ctx: &(RegistryClient, ImageReference),
    source: &str,
) -> Result<()> {
    let (client, source_ref) = ctx;
    let repo = &source_ref.repo;
    let subject = client
        .get_manifest(repo, source_ref.manifest_reference())
        .await
        .with_context(|| format!("fetch source manifest {source}"))?;

    // (1) Native referrers API, filtered for the nydus artifactType.
    match client
        .get_referrers(repo, &subject.digest, Some(REFERRER_ARTIFACT_TYPE))
        .await
    {
        Ok(index) if !index.manifests.is_empty() => {
            // Any indexed nydus artifact whose manifest validates and whose
            // subject matches proves the linkage.
            let mut last_err: Option<anyhow::Error> = None;
            for desc in &index.manifests {
                let artifact = client
                    .get_manifest(repo, &desc.digest)
                    .await
                    .with_context(|| format!("fetch referrer artifact {}", desc.digest))?;
                match validate_referrer_artifact(&artifact, &subject.digest) {
                    Ok(()) => {
                        info!(
                            subject = %subject.digest,
                            artifact = %desc.digest,
                            "referrer linkage verified via the OCI 1.1 referrers API"
                        );
                        return Ok(());
                    }
                    Err(e) => last_err = Some(e),
                }
            }
            return Err(last_err
                .expect("non-empty referrers index yields at least one validation error")
                .context("no referrers-API artifact validated as a nydus referrer"));
        }
        Ok(_) => debug!(
            subject = %subject.digest,
            "referrers API returned no nydus artifacts; checking fallback tag"
        ),
        Err(RegistryError::ReferrersUnsupported) => debug!(
            subject = %subject.digest,
            "registry lacks the OCI 1.1 referrers API; checking fallback tag"
        ),
        Err(e) => return Err(e).context("query the OCI 1.1 referrers API"),
    }

    // (2) Fallback tag. A referrer only exists when the image was converted with
    // `--with-referrer`, so its absence means "nothing to link", not "broken link"
    // — plain conversions must not fail here. An artifact that *is* present is
    // still validated strictly below.
    let fallback_tag = fallback_referrers_tag(&subject.digest);
    let artifact = match client.get_manifest(repo, &fallback_tag).await {
        Ok(artifact) => artifact,
        Err(RegistryError::NotFound { .. }) => {
            info!(
                subject = %subject.digest,
                fallback_tag = %fallback_tag,
                "no referrer artifact for this image; skipping linkage check \
                 (expected unless it was converted with --with-referrer)"
            );
            return Ok(());
        }
        Err(e) => {
            return Err(e).with_context(|| {
                format!("fetch referrer artifact at fallback tag {fallback_tag} in {repo}")
            });
        }
    };
    validate_referrer_artifact(&artifact, &subject.digest)
        .with_context(|| format!("referrer artifact at fallback tag {fallback_tag}"))?;
    info!(subject = %subject.digest, fallback_tag = %fallback_tag, "referrer linkage verified via fallback tag");
    Ok(())
}

/// Validate one fetched referrer artifact manifest: it must classify as a
/// nydus artifact (bootstrap layer present) and its `subject` must be the
/// source image digest.
fn validate_referrer_artifact(artifact: &FetchedManifest, subject_digest: &str) -> Result<()> {
    let artifact_manifest: Manifest =
        serde_json::from_slice(&artifact.bytes).context("parse referrer artifact manifest")?;
    validate_nydus_manifest(&artifact_manifest)
        .context("referrer artifact is not a valid nydus artifact")?;
    match artifact_manifest.subject.as_ref() {
        Some(s) if s.digest == subject_digest => Ok(()),
        Some(s) => bail!(
            "referrer artifact subject {} does not match source image {subject_digest}",
            s.digest
        ),
        None => {
            warn!(artifact = %artifact.digest, "referrer artifact has no subject field; accepting on nydus-classification alone");
            Ok(())
        }
    }
}

/// Run `nydus-image check --bootstrap <path>`, capturing stderr on failure
/// (mirrors the subprocess convention in `snapshotter/src/local_accel.rs`).
///
/// With `blob_dir` the data blobs in it are checked as well.
fn run_nydus_image_check(
    nydus_image: &Path,
    bootstrap: &Path,
    blob_dir: Option<&Path>,
) -> Result<()> {
    let mut args: Vec<OsString> = vec!["check".into(), "--bootstrap".into(), bootstrap.into()];
    if let Some(dir) = blob_dir {
        args.extend(["--blob-dir".into(), dir.into()]);
    }
    let output = Command::new(nydus_image)
        .args(&args)
        .output()
        .with_context(|| format!("spawn `{}` check", nydus_image.display()))?;
    if !output.status.success() {
        bail!(
            "nydus-image check failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(())
}

fn ensure_dir(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path)
        .with_context(|| format!("create work directory {}", path.display()))
}

pub fn plan(args: &CheckArgs) -> Result<CheckPlan> {
    Ok(CheckPlan {
        source: args.source.clone(),
        target: args.target.clone(),
        platform: args.platform.clone(),
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use clap::Parser;

    use registry_client::Descriptor;

    use super::*;
    use crate::cli::{Cli, default_platform};
    use crate::engine::manifest::assemble_manifest;

    fn base_args() -> CheckArgs {
        CheckArgs {
            source: Some("registry.example.com/base:latest".to_string()),
            target: "registry.example.com/base:latest-nydus".to_string(),
            source_insecure: false,
            target_insecure: false,
            plain_http: false,
            source_plain_http: false,
            target_plain_http: false,
            ca_cert: Vec::new(),
            platform: default_platform(),
            work_dir: PathBuf::from("./output"),
            nydus_image: PathBuf::from("nydus-image"),
        }
    }

    #[test]
    fn builds_check_plan_from_args() {
        let plan = plan(&base_args()).unwrap();

        assert_eq!(
            plan.source.as_deref(),
            Some("registry.example.com/base:latest")
        );
        assert_eq!(plan.target, "registry.example.com/base:latest-nydus");
    }

    #[test]
    fn flags_check_would_ignore_are_rejected() {
        // `check` verifies the manifest and bootstrap only. A flag that
        // promises more (a data mount, a backend, every platform) must fail
        // instead of being parsed and dropped.
        let parse = |extra: &[&str]| {
            let mut argv = vec!["nydusify", "check", "--target", "r.example.com/a:b"];
            argv.extend_from_slice(extra);
            Cli::try_parse_from(argv)
        };
        assert!(parse(&[]).is_ok());
        for extra in [
            &["--nydusd", "/usr/bin/nydusd"][..],
            &["--multi-platform"],
            &["--source-backend-type", "registry"],
            &["--target-backend-type", "registry"],
            &["--source-backend-config", "{}"],
            &["--target-backend-config-file", "/tmp/backend.json"],
        ] {
            assert!(parse(extra).is_err(), "{extra:?} must be rejected");
        }
    }

    #[test]
    fn diff_ids_must_be_those_of_the_layers() {
        let [a, b, tar] = ["a", "b", "c"].map(|c| format!("sha256:{}", c.repeat(64)));
        let layer = |digest: &str, diff_id: Option<&str>| Descriptor {
            digest: digest.to_string(),
            annotations: diff_id
                .map(|id| [(ANNOTATION_UNCOMPRESSED.to_string(), id.to_string())].into()),
            ..Descriptor::default()
        };
        let layers = vec![layer(&a, None), layer(&b, Some(&tar))];
        let manifest = assemble_manifest(true, Descriptor::default(), layers, layer(&b, None));
        let config = |ids: &[&String]| {
            serde_json::to_vec(&serde_json::json!({"rootfs": {"type": "layers", "diff_ids": ids}}))
                .unwrap()
        };
        check_diff_ids(&manifest, &config(&[&a, &tar, &b])).unwrap();
        for wrong in [&[&a, &tar][..], &[&tar, &a, &b], &[&a, &b, &b]] {
            assert!(check_diff_ids(&manifest, &config(wrong)).is_err());
        }
    }
}
