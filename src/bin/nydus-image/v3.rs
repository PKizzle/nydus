// Copyright 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

//! The subcommands of `nydus-image` for images in the v3 format (`--fs-version 7`).

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use clap::ArgMatches;
use clap::parser::ValueSource;
use nydus_api::BuildTimeInfo;
use nydus_builder::{
    ArtifactStorage, BuildContext, ConversionType, generate_prefetch_file_info, v3,
};

use crate::{Command, OutputSerializer};

/// Fails if one of `options` is given with another value than the one the format implies.
fn refuse(matches: &ArgMatches, options: &[(&str, Option<&str>, &str)]) -> Result<()> {
    for (name, implied, reason) in options {
        if matches.value_source(name) == Some(ValueSource::CommandLine)
            && !(implied.is_some()
                && matches!(matches.try_get_one::<String>(name), Ok(value)
                    if value.map(String::as_str) == *implied))
        {
            bail!("--{name} does not apply to the v3 format: {reason}");
        }
    }
    Ok(())
}

/// Fails if the image given to a command for RAFS images is a v3 one.
pub(crate) fn refuse_image(command: &str, matches: &ArgMatches) -> Result<()> {
    for arg in ["bootstrap", "BOOTSTRAP", "blob"] {
        // A file that cannot be read is reported by the command itself.
        if let Ok(Some(path)) = matches.try_get_one::<String>(arg)
            && v3::is_v3(Path::new(path)).unwrap_or(false)
        {
            bail!("{path} is an image in the v3 format, which `{command}` does not support");
        }
    }
    Ok(())
}

pub(crate) fn create(matches: &ArgMatches, build_info: &BuildTimeInfo) -> Result<()> {
    refuse(
        matches,
        &[
            ("encrypt", None, "it has no encryption"),
            (
                "chunk-dict",
                None,
                "it has no chunk dictionaries, `merge` shares large chunks between the layers of \
                 an image",
            ),
            (
                "batch-size",
                Some("0"),
                "small chunks are always packed into chunk groups",
            ),
            ("block-size", Some("4096"), "its blocks are 4096 bytes"),
            ("digester", Some("blake3"), "its digests are BLAKE3"),
            ("blob-id", None, "a blob is named by its SHA-256"),
            ("blob-offset", Some("0"), "a blob is a file of its own"),
            (
                "parent-bootstrap",
                None,
                "build each layer on its own and use `merge`",
            ),
            ("prefetch-policy", Some("none"), "use `optimize`"),
            ("features", None, "it has none of the RAFS features"),
            ("aligned-chunk", None, "chunks are always aligned to blocks"),
            (
                "blob-cache-dir",
                None,
                "a blob cache is made from the blob when it is served",
            ),
            ("external-blob", None, "it has no external blobs"),
            ("attributes", None, "it has no external blobs"),
            ("diff-id", None, "it has no ref conversions"),
            ("blob-data-size", None, "it has no ref conversions"),
        ],
    )?;
    let conversion_type: ConversionType = matches.get_one::<String>("type").unwrap().parse()?;
    let source = PathBuf::from(matches.get_one::<String>("SOURCE").unwrap());
    match conversion_type {
        ConversionType::DirectoryToRafs => Command::ensure_directory(&source)?,
        ConversionType::TarToRafs | ConversionType::TargzToRafs => Command::ensure_file(&source)?,
        other => bail!(
            "conversion type `{other}` does not apply to the v3 format, use dir-rafs, tar-rafs or \
             targz-rafs"
        ),
    }
    let compressor: nydus_utils::compress::Algorithm = matches
        .get_one::<String>("compressor")
        .map(String::as_str)
        .unwrap_or_default()
        .parse()?;
    let mut ctx = BuildContext {
        conversion_type,
        source_path: source,
        compressor,
        explicit_uidgid: !matches.get_flag("repeatable"),
        whiteout_spec: matches
            .get_one::<String>("whiteout-spec")
            .map(String::as_str)
            .unwrap_or_default()
            .parse()?,
        blob_storage: Command::get_blob_storage(matches, conversion_type)?,
        ..Default::default()
    };
    ctx.set_chunk_size(if matches.contains_id("chunk-size") {
        Command::get_chunk_size(matches, conversion_type)?
    } else {
        v3::DEFAULT_CHUNK_SIZE
    });
    if let Some(excludes) = matches.get_many::<PathBuf>("exclude") {
        ensure!(
            conversion_type == ConversionType::DirectoryToRafs,
            "--exclude only applies to a directory source"
        );
        ctx.set_excludes(excludes.cloned().collect())?;
    }

    // The blob always holds its own bootstrap. One to mount the layer with is an extra.
    let standalone = if matches.contains_id("bootstrap") {
        Some(Command::get_bootstrap_storage(matches)?)
    } else {
        None
    };
    let output = v3::build_layer(&mut ctx, standalone).context("build failed")?;
    info!("successfully built v3 layer: \n{output}");
    OutputSerializer::dump(matches, output, build_info, compressor, v3::FS_VERSION)
}

pub(crate) fn merge(
    matches: &ArgMatches,
    build_info: &BuildTimeInfo,
    sources: &[PathBuf],
) -> Result<()> {
    refuse(
        matches,
        &[
            ("chunk-dict", None, "it has no chunk dictionaries"),
            ("parent-bootstrap", None, "merge the blobs of all layers"),
            ("prefetch-policy", Some("none"), "use `optimize`"),
            ("original-blob-ids", None, "it has no ref conversions"),
            ("blob-sizes", None, "the blobs themselves are merged"),
            ("blob-toc-digests", None, "its blobs have no toc"),
            ("blob-toc-sizes", None, "its blobs have no toc"),
            (
                "inode-share-fingerprint",
                None,
                "it has no fingerprint xattrs",
            ),
        ],
    )?;
    let digests: Option<Vec<String>> = matches
        .get_one::<String>("blob-digests")
        .map(|list| list.split(',').map(|id| id.trim().to_string()).collect());
    let target = Command::get_bootstrap_storage(matches)?;
    let output = v3::merge(sources, digests.as_deref(), target)?;
    // Each layer has a compressor of its own.
    OutputSerializer::dump(matches, output, build_info, "", v3::FS_VERSION)
}

pub(crate) fn check(matches: &ArgMatches, build_info: &BuildTimeInfo, path: &Path) -> Result<()> {
    refuse(
        matches,
        &[("config", None, "use --blob-dir to verify the data blobs")],
    )?;
    let blob_dir = matches.get_one::<String>("blob-dir").map(Path::new);
    let report =
        v3::check(path, blob_dir).with_context(|| format!("failed to check {}", path.display()))?;
    outln!(
        "v3 image metadata is valid, {} inodes, referenced data blobs: ",
        report.inodes
    );
    for (index, blob) in report.blobs.iter().enumerate() {
        match &blob.verified {
            Some(v) => outln!(
                "\t {index}: {}, verified, compressor {}, compressed size {}, uncompressed size \
                 {}, chunk groups: {}, chunks: {}",
                blob.id,
                v.compressor,
                v.compressed_size,
                v.uncompressed_size,
                v.chunk_groups,
                v.chunks
            ),
            None => outln!(
                "\t {index}: {}, {} blocks, not verified",
                blob.id,
                blob.blocks
            ),
        }
    }
    OutputSerializer::dump_for_check(
        matches,
        build_info,
        report.blobs.into_iter().map(|blob| blob.id).collect(),
        path,
        "",
        v3::FS_VERSION,
    )
}

pub(crate) fn optimize(
    matches: &ArgMatches,
    build_info: &BuildTimeInfo,
    bootstrap: &Path,
    target: ArtifactStorage,
) -> Result<()> {
    let blob_dir = Command::get_output_blob_dir(matches)?;
    let files = generate_prefetch_file_info(Command::get_prefetch_files(matches)?)?;
    let (_, backend) = Command::get_backend(matches, "optimizer")
        .context("--blob-dir or --backend-type must be specified")?;
    let blob_storage = ArtifactStorage::FileDir((blob_dir.to_path_buf(), String::new()));
    let output = v3::optimize(bootstrap, &files, backend.as_ref(), blob_storage, target)
        .context("failed to optimize the image")?;
    info!("successfully optimized v3 image: \n{output}");
    OutputSerializer::dump(matches, output, build_info, "", v3::FS_VERSION)
}

pub(crate) fn unpack(
    matches: &ArgMatches,
    path: &Path,
    output: &Path,
    max_output: Option<u64>,
) -> Result<()> {
    let reason = "its data blobs are read from --blob-dir";
    refuse(
        matches,
        &[
            ("blob", None, reason),
            ("backend-type", None, reason),
            ("backend-config", None, reason),
            ("backend-config-file", None, reason),
        ],
    )?;
    let blob_dir = matches.get_one::<String>("blob-dir").map(Path::new);
    v3::unpack(path, blob_dir, output, max_output)
        .with_context(|| format!("failed to unpack {}", path.display()))
}

/// Answers the `prefetch` request, the only one there is for the v3 format.
pub(crate) fn inspect(matches: &ArgMatches, bootstrap: &Path) -> Result<()> {
    let request = matches.get_one::<String>("request").map(String::as_str);
    ensure!(
        request == Some("prefetch"),
        "{} is an image in the v3 format, for which `inspect` only supports `--request prefetch`",
        bootstrap.display()
    );
    let blob_dir = matches
        .get_one::<String>("blob-dir")
        .context("--blob-dir must be specified")?;
    let files: Vec<_> = v3::prefetch_list(bootstrap, Path::new(blob_dir))
        .context("failed to read the prefetch list")?
        .into_iter()
        .map(|(path, ranges)| serde_json::json!({"path": [path], "ranges": ranges}))
        .collect();
    serde_json::to_writer(std::io::stdout(), &files).context("write the prefetch list")
}
