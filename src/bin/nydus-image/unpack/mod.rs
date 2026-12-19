// Copyright 2022 Ant Group. All rights reserved.
// Copyright (C) 2022 Alibaba Cloud. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0
use std::collections::HashMap;
use std::env;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process;
use std::rc::Rc;
use std::str;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use nydus_api::{ConfigV2, MetadataSource};
use nydus_rafs::{
    RafsIterator,
    metadata::{RafsInodeExt, RafsSuper},
};
use nydus_storage::backend::{BlobBackend, BlobReader};
use nydus_storage::device::{BlobFeatures, BlobInfo};
use nydus_storage::meta::BlobCompressionContextInfo;
use nydus_utils::crypt;
use tar::{Builder, Header};

use self::pax::{
    BlobSources, OCIBlockBuilder, OCICharBuilder, OCIDirBuilder, OCIFifoBuilder, OCILinkBuilder,
    OCIRegBuilder, OCISocketBuilder, OCISymlinkBuilder, PAXExtensionSectionBuilder, PAXLinkBuilder,
    PAXSpecialSectionBuilder,
};

mod pax;

pub trait Unpacker {
    fn unpack(&self, config: Arc<ConfigV2>) -> Result<()>;
}

///  A unpacker with the ability to convert bootstrap file and blob file to tar
pub struct OCIUnpacker {
    bootstrap: PathBuf,
    blob_backend: Option<Arc<dyn BlobBackend + Send + Sync>>,
    output: PathBuf,
    /// `--max-output-size`: a ceiling on top of what the bootstrap declares.
    max_output: Option<u64>,

    builder_factory: OCITarBuilderFactory,
}

impl OCIUnpacker {
    pub fn new(
        bootstrap: &Path,
        blob_backend: Option<Arc<dyn BlobBackend + Send + Sync>>,
        output: &str,
        max_output: Option<u64>,
    ) -> Result<Self> {
        let bootstrap = bootstrap.to_path_buf();
        let output = PathBuf::from(output);

        let builder_factory = OCITarBuilderFactory::new();

        Ok(OCIUnpacker {
            builder_factory,
            bootstrap,
            blob_backend,
            output,
            max_output,
        })
    }

    fn load_rafs(&self, config: Arc<ConfigV2>) -> Result<RafsSuper> {
        let (rs, _) = RafsSuper::load_from_file(self.bootstrap.as_path(), config, false)?;
        Ok(rs)
    }
}

impl Unpacker for OCIUnpacker {
    fn unpack(&self, config: Arc<ConfigV2>) -> Result<()> {
        debug!(
            "oci unpacker, bootstrap file: {:?}, output file: {:?}",
            self.bootstrap, self.output
        );

        let rafs = self.load_rafs(config)?;

        // The bootstrap is untrusted, and a few chunks can stand for any file size, so the
        // output is bounded by what it declares and refused up front past the caller's ceiling.
        let bound = output_bound(&rafs)?;
        if let Some(max) = self.max_output
            && bound > max
        {
            bail!(
                "the bootstrap declares up to {bound} bytes of tar output, \
                 more than --max-output-size {max}"
            );
        }

        let mut builder =
            self.builder_factory
                .create(&rafs, &self.blob_backend, &self.output, bound)?;

        for (node, path) in RafsIterator::new(&rafs) {
            builder.append(node, &path)?;
        }

        Ok(())
    }
}

/// One tar header block.
const BLOCK: u64 = 512;

/// The two zero blocks that end an archive.
const END_OF_ARCHIVE: u64 = 2 * BLOCK;

/// Longest path or link target a ustar header holds without a PAX record.
const USTAR_FIELD: u64 = 100;

/// Bytes a PAX record adds to its key and value: the decimal length (at most 20
/// digits), the space, `=` and the newline.
const PAX_RECORD_FRAMING: u64 = 23;

fn tar_blocks(len: u64) -> u64 {
    len.div_ceil(BLOCK).saturating_mul(BLOCK)
}

/// The most bytes a tar of `rafs` can take, walking it the way the tar builders
/// do: a header for every entry, a PAX extension (header and records) for an
/// entry whose path or link target does not fit the header or that has xattrs,
/// the data of each regular file once per inode (later hard links carry none),
/// and the end of the archive.
fn output_bound(rafs: &RafsSuper) -> Result<u64> {
    let mut total = END_OF_ARCHIVE;
    // Path length of each hard-linked inode's first entry: the target of the rest.
    let mut first_links: HashMap<u64, u64> = HashMap::new();
    for (node, path) in RafsIterator::new(rafs) {
        let path_len = path.as_os_str().len() as u64;
        let mut records = 0u64;
        if path_len > USTAR_FIELD {
            records += PAX_RECORD_FRAMING + "path".len() as u64 + path_len;
        }
        let mut data = 0;
        let link_len = if node.is_hardlink() && !node.is_dir() {
            match first_links.get(&node.ino()) {
                Some(&first) => Some(first),
                None => {
                    first_links.insert(node.ino(), path_len);
                    None
                }
            }
        } else {
            None
        };
        if let Some(target) =
            link_len.or_else(|| node.is_symlink().then(|| node.get_symlink_size() as u64))
        {
            if target > USTAR_FIELD {
                records += PAX_RECORD_FRAMING + "linkpath".len() as u64 + target;
            }
        } else if node.is_reg() {
            data = tar_blocks(node.size());
        }
        if node.has_xattr() {
            for name in node.get_xattrs()? {
                let value = node.get_xattr(OsStr::from_bytes(&name))?;
                records += PAX_RECORD_FRAMING
                    + "SCHILY.xattr.".len() as u64
                    + (name.len() + value.map_or(0, |v| v.len())) as u64;
            }
        }
        let pax = if records > 0 {
            BLOCK + tar_blocks(records)
        } else {
            0
        };
        total = total.saturating_add(BLOCK + pax).saturating_add(data);
    }
    Ok(total)
}

/// A file that refuses any write that would take it past `limit` bytes.
struct LimitedWriter<W> {
    inner: W,
    written: u64,
    limit: u64,
}

impl<W: Write> Write for LimitedWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self.written.checked_add(buf.len() as u64) {
            Some(end) if end <= self.limit => {}
            _ => {
                return Err(io::Error::other(format!(
                    "tar output exceeds the {} bytes the bootstrap declares",
                    self.limit
                )));
            }
        }
        let n = self.inner.write(buf)?;
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

trait TarBuilder {
    fn append(&mut self, node: Arc<dyn RafsInodeExt>, path: &Path) -> Result<()>;
}

struct TarSection {
    header: Header,
    data: Box<dyn Read>,
}

trait SectionBuilder {
    fn can_handle(&mut self, inode: Arc<dyn RafsInodeExt>, path: &Path) -> bool;
    fn build(&self, inode: Arc<dyn RafsInodeExt>, path: &Path) -> Result<Vec<TarSection>>;
}

struct OCITarBuilderFactory {}

impl OCITarBuilderFactory {
    fn new() -> Self {
        OCITarBuilderFactory {}
    }

    fn create(
        &self,
        meta: &RafsSuper,
        blob_backend: &Option<Arc<dyn BlobBackend + Send + Sync>>,
        output_path: &Path,
        limit: u64,
    ) -> Result<Box<dyn TarBuilder>> {
        let writer = self.create_writer(output_path, limit)?;

        let builders = self.create_builders(meta, blob_backend)?;

        let builder = OCITarBuilder::new(builders, writer);

        Ok(Box::new(builder) as Box<dyn TarBuilder>)
    }

    fn create_writer(
        &self,
        output_path: &Path,
        limit: u64,
    ) -> Result<Builder<LimitedWriter<File>>> {
        let builder = Builder::new(LimitedWriter {
            inner: OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .read(false)
                .open(output_path)
                .with_context(|| format!("fail to open output file {:?}", output_path))?,
            written: 0,
            limit,
        });

        Ok(builder)
    }

    fn create_builders(
        &self,
        meta: &RafsSuper,
        blob_backend: &Option<Arc<dyn BlobBackend + Send + Sync>>,
    ) -> Result<Vec<Box<dyn SectionBuilder>>> {
        // PAX basic builders
        let ext_builder = Rc::new(PAXExtensionSectionBuilder::new());
        let link_builder = Rc::new(PAXLinkBuilder::new(ext_builder.clone()));
        let special_builder = Rc::new(PAXSpecialSectionBuilder::new(ext_builder.clone()));

        // OCI builders
        let sock_builder = OCISocketBuilder::new();
        let hard_link_builder = OCILinkBuilder::new(link_builder.clone());
        let symlink_builder = OCISymlinkBuilder::new(link_builder);
        let dir_builder = OCIDirBuilder::new(ext_builder);
        let fifo_builder = OCIFifoBuilder::new(special_builder.clone());
        let char_builder = OCICharBuilder::new(special_builder.clone());
        let block_builder = OCIBlockBuilder::new(special_builder);
        let blobs = meta.superblock.get_blob_infos();
        let reg_builder = self.create_reg_builder(blobs, blob_backend)?;

        // The order counts.
        let builders = vec![
            Box::new(sock_builder) as Box<dyn SectionBuilder>,
            Box::new(hard_link_builder),
            Box::new(dir_builder),
            Box::new(reg_builder),
            Box::new(symlink_builder),
            Box::new(fifo_builder),
            Box::new(char_builder),
            Box::new(block_builder),
        ];

        Ok(builders)
    }

    fn create_reg_builder(
        &self,
        blobs: Vec<Arc<BlobInfo>>,
        blob_backend: &Option<Arc<dyn BlobBackend + Send + Sync>>,
    ) -> Result<OCIRegBuilder> {
        let mut readers = HashMap::new();
        let mut compressors = HashMap::new();
        let mut ciphers = HashMap::new();
        let mut metas = HashMap::new();
        for blob in blobs {
            let blob_backend = blob_backend
                .as_deref()
                .with_context(|| "both blob path or blob backend config are not specified")?;
            let reader = blob_backend
                .get_reader(blob.blob_id().as_str())
                .map_err(|err| anyhow!("fail to get reader, error {:?}", err))?;

            if blob.has_feature(BlobFeatures::BATCH) {
                metas.insert(blob.blob_index(), Self::load_blob_meta(&blob, &reader)?);
            }
            if blob.cipher() != crypt::Algorithm::None {
                ciphers.insert(
                    blob.blob_index(),
                    (blob.cipher_object(), blob.cipher_context()),
                );
            }
            let compressor = blob.compressor();
            readers.insert(blob.blob_index(), reader);
            compressors.insert(blob.blob_index(), compressor);
        }

        Ok(OCIRegBuilder::new(
            Rc::new(PAXExtensionSectionBuilder::new()),
            BlobSources::new(readers, compressors, ciphers, metas),
        ))
    }

    /// Load the blob meta, which is required to locate batch chunks in the blob.
    fn load_blob_meta(
        blob: &BlobInfo,
        reader: &Arc<dyn BlobReader>,
    ) -> Result<Arc<BlobCompressionContextInfo>> {
        // The blob meta is downloaded into a local cache file and then mapped into memory, so
        // the file can be removed right after loading.
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or_default();
        let dir = env::temp_dir().join(format!(
            "nydus-unpack-{}-{}-{}",
            process::id(),
            nanos,
            blob.blob_index()
        ));
        fs::create_dir(&dir)
            .with_context(|| format!("fail to create temporary directory {:?}", dir))?;
        // Don't build the path from the blob id, which comes from the image.
        let blob_path = dir.join("blob");
        let meta = BlobCompressionContextInfo::new(
            &blob_path.display().to_string(),
            blob,
            Some(reader),
            false,
            MetadataSource::Mmap,
        );
        if let Err(err) = fs::remove_dir_all(&dir) {
            warn!("fail to remove temporary directory {:?}: {}", dir, err);
        }

        let meta = meta.with_context(|| format!("fail to load blob meta of {}", blob.blob_id()))?;
        Ok(Arc::new(meta))
    }
}

struct OCITarBuilder {
    writer: Builder<LimitedWriter<File>>,
    builders: Vec<Box<dyn SectionBuilder>>,
}

impl OCITarBuilder {
    fn new(builders: Vec<Box<dyn SectionBuilder>>, writer: Builder<LimitedWriter<File>>) -> Self {
        Self { builders, writer }
    }
}

impl TarBuilder for OCITarBuilder {
    fn append(&mut self, inode: Arc<dyn RafsInodeExt>, path: &Path) -> Result<()> {
        for builder in &mut self.builders {
            // Useless one, just go !!!!!
            if !builder.can_handle(inode.clone(), path) {
                continue;
            }

            for sect in builder.build(inode.clone(), path)? {
                self.writer.append(&sect.header, sect.data)?;
            }

            return Ok(());
        }

        bail!("node {:?} can not be unpacked", path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_limited_writer_refuses_any_write_past_its_limit() {
        let mut w = LimitedWriter {
            inner: Vec::new(),
            written: 0,
            limit: 10,
        };
        w.write_all(b"0123456789").unwrap();
        assert!(w.write(b"x").is_err(), "a write at the limit is refused");
        assert_eq!(w.inner, b"0123456789", "nothing past the limit is written");

        let mut w = LimitedWriter {
            inner: Vec::new(),
            written: 4,
            limit: 10,
        };
        assert!(w.write(b"0123456").is_err(), "the whole write is refused");
        assert!(w.inner.is_empty());

        // Where the sum would overflow, the write is refused rather than wrapped.
        let mut w = LimitedWriter {
            inner: Vec::new(),
            written: u64::MAX - 1,
            limit: u64::MAX,
        };
        assert!(w.write(b"abc").is_err());
        assert!(w.inner.is_empty());
    }
}
