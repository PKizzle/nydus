# Toolset for Working with RAFS Filesystems and Nydus Container Images

The `nydus-image` toolset provides tools to build, check, inspect and export RAFS filesystems and Nydus container images.

Logically, a RAFS filesystem consists of two parts:
- a bootstrap/meta blob, containing filesystem metadata, such directory name, file attributes etc.
- one or more data blobs, containing file contents.

Physically, RAFS bootstrap/meta blobs can be stored as separate files, or inlined into data blob files.
Therefore, a RAFS file system may consist of the following parts:
- a blob file containing both RAFS metadata and data
- a blob file containing RAFS metadata, and one or more blob files for RAFS data
- a blob file containing RAFS metadata, and one or more blob files for RAFS data, and associated targz files for RAFS ZRAN mode.

## Installation

Get latest `nydus-image` binary from [release](https://github.com/PKizzle/eutykos/releases/latest) page.

## Nydus Image Builder

The `nydus-image create` subcommand creates a RAFS filesystem or a layer of Nydus image from a tar file or from a directory.

RAFS filesystem/Nydus image has three modes: Native, Zran and Tarfs. Each mode has different features and may be used for different scenarios.

|  Mode  |    Blobs in Registry    |       Local Cache File        | Runtime Integrity | Lazy-loading | Chunk Dedup | Encryption | OCIv1 Compatible |
|:------:|:-----------------------:|:-----------------------------:|:-----------------:|:------------:|:-----------:|:----------:|:----------------:|
| Tarfs  |    tar.gz / tar.zst     |       nydus.meta & tar        |     Optional      |      No      |         No          |     No     |       Yes        |
| Zran   |   tar.gz & nydus.meta   | nydus.meta & nydus.data.cache |        Yes        |     Yes      |      Yes       |     No     |       Yes        |
| Native | nydus.data & nydus.meta | nydus.meta & nydus.data.cache |       Yes         |      Yes     |     Yes      |    Yes     |        No        | 

### Specify Data Blob Output Path

There are two ways to specify where to save the resulting data blob:

- Specify the file path via `--blob <BLOB_FILE>`. It could be a regular file into which the data blob contents are dumped. It can also be a fifo (named pipe) from which "nydusify" or other tools can receive the generated blob content.

- Specify a directory with `-D/--blob-dir BLOB_DIR`. `nydus-image` will use the sha256 digest of the resulting data blob as the filename, concatenated to the directory path. This is useful when you don't want to set a custom name or you are building a layered nydus image. Please create `BLOB_DIR` before executing the command.

### Build RAFS Filesystem in Native Mode from a Directory
```shell
nydus-image create -t dir-rafs \
  -D /path/to/output/directory \
  /path/to/source/dir

# Leave paths out of the build with --exclude (repeatable). Paths are absolute
# *inside the image*, so /etc/app.conf means <source dir>/etc/app.conf, and
# excluding a directory excludes everything under it. Directory sources only:
# a tar-based conversion has to reproduce its input layer faithfully.
nydus-image create -t dir-rafs \
  --exclude /etc/app.conf --exclude /var/cache \
  -D /path/to/output/directory \
  /path/to/source/dir
  
[root@image-service]# nydus-image create -t dir-rafs -D images/ src 
[2023-03-29 16:34:28.092347 +08:00] INFO successfully built RAFS filesystem: 
meta blob path: images/f62a7e668c7f306655233367f8b6e4073d7fa94a6f57826069db3e745e2fd327
data blob size: 0xe32b
data blobs: ["e9d3d45f6ad9f647cc1a2e2f699a46f553ce87b1136026d53d474c6142f80763"]
[root@image-service]# ls -l images/
-rw-r--r-- 1 root root 58155 3月  29 16:34 e9d3d45f6ad9f647cc1a2e2f699a46f553ce87b1136026d53d474c6142f80763
-rw-r--r-- 1 root root 20480 3月  29 16:34 f62a7e668c7f306655233367f8b6e4073d7fa94a6f57826069db3e745e2fd327
```

### Build RAFS Filesystem in Native Mode with Inlined Metadata from a Directory
```shell
nydus-image create -t dir-rafs \
  --blob-inline-meta \
  -D /path/to/output/directory \
  /path/to/source/dir
  
[root@image-service]# nydus-image create -t dir-rafs --blob-inline-meta -D images/ src 
[2023-03-29 16:36:14.629372 +08:00] INFO successfully built RAFS filesystem: 
meta blob path: <none>
data blob size: 0x1392b
data blobs: ["903c62564da0cb18997a4d4c40f25d73c0ab9baef2177f9030d5e0c06ac26fa4"]
[root@image-service]# ls -l images/
-rw-r--r-- 1 root root 80171 3月  29 16:36 903c62564da0cb18997a4d4c40f25d73c0ab9baef2177f9030d5e0c06ac26fa4
```

### Build RAFS Filesystem in Native Mode from a tar.gz File
```shell
nydus-image create -t targz-rafs \
  -D /path/to/output/directory \
  /path/to/source/targz.file
  
[root@image-service]# nydus-image create -t targz-rafs -D images/ src.tar.gz
[2023-03-29 16:40:20.484997 +08:00] INFO successfully built RAFS filesystem:
meta blob path: images/94bf66fc81425bfb72939c942ee1ead90e2e2ac9f09f08f369db15afde163b3b
data blob size: 0xe328
data blobs: ["d3bb8a2cdb6778cbdc31d97be88ef00217d29e4c119f41ef0a4d9f202088d813"]
[root@image-service]# ls -l images/
-rw-r--r-- 1 root root 20480 3月  29 16:40 94bf66fc81425bfb72939c942ee1ead90e2e2ac9f09f08f369db15afde163b3b
-rw-r--r-- 1 root root 58152 3月  29 16:40 d3bb8a2cdb6778cbdc31d97be88ef00217d29e4c119f41ef0a4d9f202088d813
```

### Build RAFS Filesystem in Zran Mode from a tar.gz File

`targz-ref` references the source tarball in place. It accepts gzip (zran contexts), uncompressed
tar, and zstd: zstd contexts start at frame boundaries, so multi-frame layers (zstd:chunked, the
zstd seekable format) decode in small units, while a single-frame layer is decoded forward from
its start on demand. A zstd frame may decode to at most 4 GiB. With `--diff-id sha256:<hex>` (the
layer's diff ID from its image config) the build fails with exit status 3 unless the source
decompresses to exactly that tar, the bytes after its end-of-archive marker included.
`--diff-id` is accepted by `targz-ref` and `estargz-ref` only. `targz-ref` keeps every member,
including paths eStargz reserves (`stargz.index.json`, `.prefetch.landmark`,
`.no.prefetch.landmark`), which only the `estargz-*` types leave out of the tree.
```shell
nydus-image create -t targz-ref \
  -D /path/to/output/directory \
  /path/to/source/targz.file
  
[root@image-service]# sha256sum src.tar.gz 
13111d487b1958281514769eedea840d14e5f27f0d7c2c97b8a286d62645766b  src.tar.gz
[root@image-service]# cp src.tar.gz images/13111d487b1958281514769eedea840d14e5f27f0d7c2c97b8a286d62645766b
[root@image-service]# file images/13111d487b1958281514769eedea840d14e5f27f0d7c2c97b8a286d62645766b 
images/13111d487b1958281514769eedea840d14e5f27f0d7c2c97b8a286d62645766b: gzip compressed data, last modified: Wed Mar 29 08:39:20 2023, from Unix, original size 245760
[root@image-service]# nydus-image create -t targz-ref -D images/ images/13111d487b1958281514769eedea840d14e5f27f0d7c2c97b8a286d62645766b 
[2023-03-29 16:48:51.656612 +08:00] INFO successfully built RAFS filesystem: 
meta blob path: images/606e8f8fbce6496b676f09f6b5231d15c301424af5b54a0433b2e9071bbe857d
data blob size: 0xb008
data blobs: ["13111d487b1958281514769eedea840d14e5f27f0d7c2c97b8a286d62645766b"]
[root@image-service]# ls -l images/
-rw-r--r-- 1 root root 45064 3月  29 16:48 13111d487b1958281514769eedea840d14e5f27f0d7c2c97b8a286d62645766b
-rw-r--r-- 1 root root  4343 3月  29 16:48 2ae4b87374bbb7be0f10300c20617bc7f40d96a8a12a43445f88d95dd326c7dd
-rw-r--r-- 1 root root 20480 3月  29 16:48 606e8f8fbce6496b676f09f6b5231d15c301424af5b54a0433b2e9071bbe857d
```

### Build RAFS Filesystem in Tarfs Mode from a tar File
```shell
nydus-image create -t tar-tarfs \
  -D /path/to/output/directory \
  /path/to/source/tar.file
  
[root@image-service]# sha256sum src.tar
0e2dbe8b6e0f55f42c75034ed9dfc582ad0a94098cfc248c968522e7ef02e00a  src.tar
[root@image-service]# cp src.tar images/0e2dbe8b6e0f55f42c75034ed9dfc582ad0a94098cfc248c968522e7ef02e00a
[root@image-service]# nydus-image create -t tar-tarfs -D images/ images/0e2dbe8b6e0f55f42c75034ed9dfc582ad0a94098cfc248c968522e7ef02e00a 
[2023-03-29 16:52:44.251252 +08:00] INFO successfully built RAFS filesystem: 
meta blob path: images/90f0e6e7e0ff822d4acddf30c36ac77fe06f549fe58f89a818fa824b19f70d47
data blob size: 0x3c000
data blobs: ["0e2dbe8b6e0f55f42c75034ed9dfc582ad0a94098cfc248c968522e7ef02e00a"]
[root@image-service]# ls -l images/
-rw-r--r-- 1 root root 245760 3月  29 16:52 0e2dbe8b6e0f55f42c75034ed9dfc582ad0a94098cfc248c968522e7ef02e00a
-rw-r--r-- 1 root root  20480 3月  29 16:52 90f0e6e7e0ff822d4acddf30c36ac77fe06f549fe58f89a818fa824b19f70d47
```

### Layered Build Nydus Image

`nydus-image` tool supports to build Nydus image from multiple layers of image:

 ```shell
 # Build from lower layer
 nydus-image create \
  -D /path/to/output/dir \
  /path/to/lower/dir
 # Build from upper layer based on lower layer
 nydus-image create \
  --parent-bootstrap /path/to/parent-bootstrap \
  -D /path/to/output/dir \
  /path/to/upper/dir
```

### Build Nydus Image With Chunk-Dict
`nydus-image` tool supports to build Nydus image with chunk-dict for chunk deduplication:
1. reference chunks which are same as chunks in chunk-dict to blobs in chunk-dict
2. new dumped blob would be smaller than without using chunk-dict
3. save space of remote storage because of chunk-deduplication between images (e.g. oss, registry)
```shell
# Build with bootstrap type chunk-dict
nydus-image create \
  --chunk-dict bootstrap=/path/to/dict.boot \
  -D /path/to/output/dir \
  /path/to/lower/dir
```

## Merge Multiple RAFS Filesystems into One

`nydus-image` tool supports to build Nydus image from multiple layers of image:
The `nydus-image merge` subcommand supports merging multiple RAFS filesystems into one.
It applies the overlay rules defined the OCI Image Spec or the overlayfs, to avoid using `overlayfs` at runtime.

```shell
nydus-image merge \
  -D /path/to/output/dir \
  /path/to/bootstrap1 /path/to/bootstrap2
  
[root@image-service]# nydus-image create --blob-inline-meta -D images/ src
[2023-03-29 17:02:06.231478 +08:00] INFO successfully built RAFS filesystem: 
meta blob path: <none>
data blob size: 0x1392b
data blobs: ["903c62564da0cb18997a4d4c40f25d73c0ab9baef2177f9030d5e0c06ac26fa4"]
[root@image-service]# nydus-image create --blob-inline-meta -D images/ blobfs/
[2023-03-29 17:02:08.980743 +08:00] INFO successfully built RAFS filesystem: 
meta blob path: <none>
data blob size: 0x86ba
data blobs: ["9e50ae5ac02b2ef6ffb86075720e49d95d8240eed4717dd8ac9c68cadba00762"]
[root@image-service]# nydus-image merge -D images/ images/903c62564da0cb18997a4d4c40f25d73c0ab9baef2177f9030d5e0c06ac26fa4 images/9e50ae5ac02b2ef6ffb86075720e49d95d8240eed4717dd8ac9c68cadba00762 
[root@image-service]# ls -l images/
-rw-r--r-- 1 root root 80171 3月  29 17:02 903c62564da0cb18997a4d4c40f25d73c0ab9baef2177f9030d5e0c06ac26fa4
-rw-r--r-- 1 root root 34490 3月  29 17:02 9e50ae5ac02b2ef6ffb86075720e49d95d8240eed4717dd8ac9c68cadba00762
-rw-r--r-- 1 root root 20480 3月  29 17:02 df01f389850b79cd5a6ca6db98495bb457aa0821b0558351c55537551322fb96
```

`--inode-share-fingerprint` (RAFS v6) writes a content fingerprint on every non-empty regular
file, for the EROFS `inode_share` mount option (Linux 7.0+): mounts sharing a `domain_id` then
share one page cache for files with equal fingerprints. The fingerprint is a SHA-256 over a scheme
tag, the chunk digest algorithm, the file size and each chunk's size and digest, which
`nydus-image` computed from the uncompressed data; it is stored as a hidden xattr (long prefix
`nydus.fingerprint.v2`, base index 0) and declared with the `ishare_xattrs` superblock feature. A
file whose chunks lack content digests or do not cover it end to end gets no fingerprint (logged
as a warning) and is simply not shared. Only mount images whose fingerprints you produced
yourself in one domain: a forged fingerprint makes another image's file read this one's pages.

### Node view

`nydus-image node-view -B <view> <bootstrap>` writes the node view of any RAFS v6 bootstrap: the
same tree, xattrs and chunk table, laid out at 4 KiB blocks with device slots sized for them, and
a fingerprint (scheme as above) on each regular file the kernel provably reads through exactly
its own chunk-table chunks, computed from those chunks. Fingerprints the source carries are never
read: RAFS readers skip long-prefix xattrs, the only form a fingerprint has on disk. Only the
bootstrap is read, never layer data. A v5, tarfs or encrypted source, or one whose chunks do not
start on 4 KiB boundaries, fails. The snapshotter mounts every fanotify image through its view;
see [nydus-fanotify.md](nydus-fanotify.md).

### Layer apply model

The merge emulates what containerd produces with an overlay snapshotter (`core/diff/apply/apply_linux.go`
fast path): each layer tar is applied into an **empty upperdir**, and overlayfs then merges the result over
the lower layers. Two consequences shape the rules:

- A member whose parent directory is missing from the tar gets one from `mkparent`: created 0755 and then
  given the mode, ownership, times and xattrs of the top-most lower directory of that path when one exists.
- overlayfs merges a directory over a lower directory, and an upper directory **shadows** a lower symlink or
  file; lower symlinks are never followed when a path is resolved.

Per-layer conversion therefore marks every directory it synthesizes for a missing parent (`IMPLICIT_DIR`:
in RAFS v5 an inode flag, in RAFS v6 a table of nids referenced from the extended superblock; the marker is
never visible in a mounted filesystem). The merge applies three cases to such a directory:

| upper synthesized directory over | result |
|---|---|
| a lower directory | the lower directory is kept (metadata and xattrs), only its children are overlaid |
| a lower symlink or file | the directory replaces it, with the synthesized defaults |
| nothing | the directory is inserted |

An explicit directory entry in the upper layer replaces the lower node. The root is never
marked: `archive.Apply` ignores root members and overlayfs shows the fresh upperdir's own attributes.

Without `--parent-bootstrap`, the first layer is applied to an empty root, as containerd applies it to an
empty directory: its whiteouts (`.wh.<name>`) and opaque markers (`.wh..wh..opq`, or the overlayfs
`trusted.overlay.opaque` xattr) hide nothing and are dropped. Whiteout names are compared as bytes, so a
name that is not valid UTF-8 is handled like any other.

Accepted deviations from containerd: a synthesized directory keeps mtime 0 where containerd stamps the
wall-clock time, and a directory that shadows a lower symlink gets the synthesized defaults where containerd
copies the symlink target's metadata from the first lowerdir where it resolves. Both live in the merge
logic only, not in the on-disk format.

Per-layer `create` and `merge` must run on the same `nydus-image` build: a `merge` without marker support
replaces lower directories, and a `create` without it writes no marker.

## Unpack Nydus Image
`nydus-image` tool supports to unpack Nydus image to a tar file. An image in the
[v3 format](#images-in-the-v3-format) is unpacked, too; see there for the differences.
```shell
# use --blob to specify RAFS data blob
nydus-image unpack --blob image/blob1 image/bootstrap --output tmp.tar

# use --blob-dir to specify the directory containing RAFS data blobs
nydus-image unpack --blob-dir=image/ image/bootstrap --output tmp.tar

# example-oss.config
{
  "endpoint": "region.aliyuncs.com",
  "scheme": "https",
  "access_key_id": "",
  "access_key_secret": "",
  "bucket_name": "",
  "object_prefix": "image/"
}

# use backend config file to specify remote storage for RAFS data blobs
nydus-image unpack --backend-type oss --backend-config-file example-oss.config image/bootstrap --output tmp.tar

# refuse to write more than 10 GiB of tar
nydus-image unpack --blob-dir=image/ --max-output-size 10737418240 image/bootstrap --output tmp.tar
```

The bootstrap decides how much `unpack` writes, and a few deduplicated chunks can stand for a file
of any declared size. The output is therefore bounded by what the bootstrap declares, counted the
way the tar is written: a header for every entry, the data of each regular file once per inode
(further hard links to it carry none), a PAX extension only for an entry whose path or link target
is longer than 100 bytes or that has xattrs, and the end-of-archive blocks. Nothing past that
bound is written. `--max-output-size` adds a ceiling: a bootstrap declaring more is refused before
the output file is created. Entry paths containing `..` are refused too, and sockets, which a tar
cannot hold, are skipped with a warning.

## Compact Nydus Image
`nydus-image` tool supports to compact Nydus image for
1. reduce number of blobs
2. optimize size of blobs (remove unused chunks in blob, merge small blobs)
```shell
# backend config for getting chunk data from remote storage
# e.g. OSS backend config
cat /path/to/backend-config.json
{
  "endpoint": "region.aliyuncs.com",
  "scheme": "https",
  "access_key_id": "",
  "access_key_secret": "",
  "bucket_name": "",
  "object_prefix": "nydus/"
}

# min_used_ratio:
#   rebuild blobs whose used_ratio < min_used_ratio
#   used_ratio = (compress_size of all chunks which are referenced by bootstrap) / blob_compress_size
#   available value: 0-99, 0 means disable
# compact_blob_size:
#   we only compact blob whose compress_size < compact_blob_size
# max_compact_size:
#   final merged blob compress_size <= max_compact_size
# layers_to_compact:
#   if number of blobs >= layers_to_compact, try compact nydus image
#   0 means always try compact

# Compact Nydus image with chunk-dict
nydus-image compact \
  --bootstrap /path/to/bootstrap \
  --chunk-dict bootstrap=/path/to/dict \
  --min-used-ratio 10 \
  --compact-blob-size 10485760 \
  --max-compact-size 104857600 \
  --layers-to-compact 32 \
  --blob-dir /path/to/blobs \
  --backend-config-file /path/to/backend-config.json \
  --backend-type oss
```

## Export RAFS Filesystem into Other Formats

### Export RAFS Filesystem as Raw Block Device Image

A RAFS filesystem can be exported as a raw block device image, so it can be exposed as block device through loop device, NBD and virtio-blk etc.
If the `--verity` option is given, it will also generate verification data to enable `dm-verity`.

```shell
 nydus-image export --block --verity \
  -D /path/to/output/dir \
  -B /path/to/bootstrap  
 
[root@image-service]# nydus-image create -t tar-tarfs -D images/ src.tar
[2023-03-29 17:20:02.500167 +08:00] INFO successfully built RAFS filesystem: 
meta blob path: images/90f0e6e7e0ff822d4acddf30c36ac77fe06f549fe58f89a818fa824b19f70d47
data blob size: 0x3c000
data blobs: ["0e2dbe8b6e0f55f42c75034ed9dfc582ad0a94098cfc248c968522e7ef02e00a"]
[root@image-service]# cp src.tar images/0e2dbe8b6e0f55f42c75034ed9dfc582ad0a94098cfc248c968522e7ef02e00a
[root@image-service]# nydus-image export --block --verity -D images/ -B images/90f0e6e7e0ff822d4acddf30c36ac77fe06f549fe58f89a818fa824b19f70d47 
[2023-03-29 17:20:47.676914 +08:00] INFO RAFS features: COMPRESSION_NONE | HASH_SHA256 | EXPLICIT_UID_GID | TARTFS_MODE
dm-verity options: --no-superblock --format=1 -s "" --hash=sha256 --data-block-size=512 --hash-block-size=4096 --data-blocks 4576 --hash-offset 2342912 6b5743e7da406a33ab3a8bb03b65e67d1c1951b2d7ebc5026e0de3fb44a7cc20
[root@image-service]# ls -l images/
-rw-r--r-- 1 root root  245760 3月  29 17:20 0e2dbe8b6e0f55f42c75034ed9dfc582ad0a94098cfc248c968522e7ef02e00a
-rw-r--r-- 1 root root   20480 3月  29 17:20 90f0e6e7e0ff822d4acddf30c36ac77fe06f549fe58f89a818fa824b19f70d47
-rw-r--r-- 1 root root 2494464 3月  29 17:20 90f0e6e7e0ff822d4acddf30c36ac77fe06f549fe58f89a818fa824b19f70d47.disk
[root@image-service]# losetup /dev/loop1 images/90f0e6e7e0ff822d4acddf30c36ac77fe06f549fe58f89a818fa824b19f70d47.disk 
[root@image-service]# veritysetup open --no-superblock --format=1 -s "" --hash=sha256 --data-block-size=512 --hash-block-size=4096 --data-blocks 4576 --hash-offset 2342912 /dev/loop1 verity /dev/loop1 6b5743e7da406a33ab3a8bb03b65e67d1c1951b2d7ebc5026e0de3fb44a7cc20
[root@image-service]# lsblk
NAME     MAJ:MIN RM  SIZE RO TYPE  MOUNTPOINT
loop1      7:1    0  2.4M  0 loop  
└─verity 252:0    0  2.2M  1 crypt /root/nydus/mnt
[root@image-service]# mount -t erofs -r /dev/dm-0 mnt/
```

**Note**: the argument value of image layer id specified in nydus-image CLI should omit `sha256:` prefix.

## Images in the v3 Format

`--fs-version 7` writes the image format of upstream Nydus v3 instead of RAFS. Use it for images that
upstream's tools have to read. RAFS v6 stays the default. The number is the one such images carry in
their manifest.

```shell
# One blob per layer, holding data and metadata and named by its SHA-256
nydus-image create --fs-version 7 -t targz-rafs --blob-inline-meta -D blobs/ layer1.tar.gz
nydus-image create --fs-version 7 -t targz-rafs --blob-inline-meta -D blobs/ layer2.tar.zst

# Lowest layer first; the names of the files are the names of the blobs in the bootstrap
nydus-image merge -B image.boot blobs/<layer 1> blobs/<layer 2>

# Check the metadata, and with -D also the digests of all data
nydus-image check -D blobs/ image.boot
nydus-image check blobs/<layer 1>

# Copy what a container reads at start into a blob of its own
nydus-image optimize -B image.boot --prefetch-files list.json -D blobs/ \
  --output-blob-dir blobs/ --output-bootstrap optimized.boot
```

`merge`, `check` and `optimize` recognise the format by the content of their input.

- **Sources**: `dir-rafs`, `tar-rafs` and `targz-rafs`. The tar may be plain or compressed with gzip
  or zstd.
- **Metadata file**: `-B FILE` instead of `--blob-inline-meta` also writes the bootstrap of the layer
  to `FILE`. The blob holds it in both cases.
- **Layout**: chunks are 2 MiB unless `--chunk-size` says otherwise. Smaller ones are packed into
  chunk groups of 2 to 8 MiB, which are compressed with `--compressor` (`zstd` by default, `lz4_block`
  or `none`) when that saves at least 30 %. Digests are BLAKE3 and always present. The EROFS blocks
  are 4 KiB, on hosts with larger pages as well.
- **Layers** are stacked by the rules in [Layer apply model](#layer-apply-model), with two
  differences: `trusted.*` attributes in a tar are left out, as containerd does, and times keep their
  nanoseconds.
- **Reproducible**: the same input gives the same bytes. The mode and time of a source directory
  itself are not part of them.
- **Not in the format**, and refused by name: encryption, chunk dictionaries, batch chunks, references
  to the original layers (zran and tarfs), and external blobs.
- **Not supported**: blobs with native EROFS data (upstream's `erofs-*` compressors), GNU sparse
  files, and merging layers that already carry merge markers of upstream's `nydus` tool.
- **Unpack**: `unpack --output layer.tar BLOB` writes the tar of one layer, with its whiteouts and
  without entries for directories the source tar did not list. `unpack --blob-dir DIR --output
  image.tar BOOTSTRAP` writes the merged image. All data is checked against the digests of the image,
  and a layer blob is verified before anything is written. Times keep their nanoseconds.
- `inspect --request prefetch --blob-dir DIR BOOTSTRAP` prints the files and byte ranges a prefetch
  blob holds data of.
- Other subcommands (`compact`, `export`, `stat`, `chunkdict`) and requests read RAFS only.

## Check RAFS Filesystem

### Check and Validate RAFS filesystem metadata

`nydus-image check` command support output rafs filesystem metadata info into json.

```shell
[root@image-service]# nydus-image create -t dir-rafs -D images/ src
[2024-03-13 20:18:16.611453 +08:00] INFO successfully built RAFS filesystem:
meta blob path: images/05533d7dfe183435d34e862367c32352401f8305bb0ab90bf9e9bfddd5a52157
data blob size: 0x1025
data blobs: ["d8c052b11ef830a4655d7c9af3e396c5ce4fb8d4b4708701217845ec9fb2fbb3"]

[root@image-service]# nydus-image check --bootstrap images/05533d7dfe183435d34e862367c32352401f8305bb0ab90bf9e9bfddd5a52157  -J ~/output.json
[2024-03-13 20:19:08.235328 +08:00] INFO RAFS features: HASH_BLAKE3 | EXPLICIT_UID_GID | COMPRESSION_ZSTD
RAFS filesystem metadata is valid, referenced data blobs:
         0: d8c052b11ef830a4655d7c9af3e396c5ce4fb8d4b4708701217845ec9fb2fbb3, compressed data size 0x15, compressed file size 0x1025, uncompressed file size 0x1000, chunks: 0x1, features: aligned cap_toc

[root@image-service]# cat ~/output.json
{
    "version": "unknown-baf7148a2721320d0b09f5fca0442b7baf99cbba",
    "bootstrap": "./images/05533d7dfe183435d34e862367c32352401f8305bb0ab90bf9e9bfddd5a52157",
    "blobs": [
        "d8c052b11ef830a4655d7c9af3e396c5ce4fb8d4b4708701217845ec9fb2fbb3"
    ],
    "trace": {
        "consumed_time": {
            "load_tree_from_bootstrap": 0.0004384600033517927
        },
        "registered_events": {

        }
    },
    "fs_version": "6",
    "compressor": "Zstd"
}
```