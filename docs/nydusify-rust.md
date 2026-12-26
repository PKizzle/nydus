# Nydusify (Rust)

`nydusify/` is the Rust rewrite of the Nydus image conversion utility, and is now **the** nydusify:
the **registry-side push/convert tool**. The Go `nydusify` (formerly `contrib/nydusify/`) has been
removed from this repository. `nydusify` is unrelated to *transparent* node-local acceleration
(`snapshotter/src/local_accel.rs`, see [ARCHITECTURE.md](../ARCHITECTURE.md) Decision 7), which
never pushes anything to a registry.

Every subcommand — `convert`, `check`, `copy`, `mount`, `commit`, `chunkdict generate` — is a real,
working implementation built on the new `registry-client/` crate (a compio-native OCI distribution
client: bearer auth, manifest/blob GET, blob push, `HEAD`-based dedup, mount-blob). They drive
`nydus-image` (and, for `mount`, `nydusd`) as subprocesses, the same convention
`snapshotter/src/local_accel.rs` uses for node-local conversion; `commit` additionally shells out to
containerd's `ctr` to inspect the container it is snapshotting.

> **Platform:** `nydusify convert`/`check`/`copy` are pure networking + subprocess orchestration
> and build/run anywhere `nydus-image` runs (including macOS for `check`/`convert` tooling). `mount`
> spawns `nydusd` as a foreground FUSE daemon, which is part of the Linux-only runtime surface —
> treat it as Linux-only in practice.

## `nydusify convert`

Two modes, selected by `--oci-ref`:

```shell
# oci-ref / zran mode: data blobs are the ORIGINAL gzip/zstd layers (mounted from the
# source repo when source == target, else re-pushed) plus tiny zran index blobs.
# This is the artifact shape the snapshotter's referrer path (B4b) consumes.
nydusify convert \
  --source myregistry/repo:tag \
  --target myregistry/repo:tag-nydus \
  --oci-ref

# standard mode: nydus-image builds new RAFS data blobs (no gzip reuse).
nydusify convert \
  --source myregistry/repo:tag \
  --target myregistry/repo:tag-nydus
```

### Source layer formats

Source layers may be gzip'd tar (`…tar+gzip`, docker `…tar.gzip`), zstd'd tar (`…tar+zstd`,
including `zstd:chunked`), or plain tar. Foreign/non-distributable layers and non-tar media types
are refused before anything is downloaded.

- **`--oci-ref`**: a zstd layer is handed to `nydus-image create --type targz-ref` as-is, like a
  gzip one. Its contexts start at zstd frame boundaries and the layer's blob records
  `compressor = zstd`, so readers decode it as zstd; the original zstd layer is the data blob.
  A single-frame layer is served by a forward decoding cursor rather than random access, so
  multi-frame zstd layers (or gzip) serve random reads better.
- **standard mode**: `targz-rafs` reads gzip and plain tar only, so a layer whose first bytes
  are a zstd frame (or skippable frame) is stream-decoded to a plain tar in the workspace first,
  built, and the decoded copy is deleted. The workspace briefly holds one uncompressed layer.

### Stacking several sources into one image

`--source` is repeatable, and each value is either an image reference or a **local directory**.
The sources are stacked lowest-first — the same order `nydus-image merge` applies, so a file
present in more than one source is served from the uppermost one that has it:

```shell
nydusify convert \
  --source myregistry/base:v1 \
  --source ./site-config \
  --source ./model-weights \
  --target myregistry/app:v1-nydus
```

Directories are built with `nydus-image create --type dir-rafs` (a directory is content as-is: no
whiteouts, no layer semantics) and are canonicalised first, so a symlink to a directory builds its
target. A `--source` value is read as a path when it exists as a directory, or when it begins with
`/`, `./` or `../` — prefixes an OCI reference can never carry. A path-like value that is not a
directory is refused up front rather than handed to the registry parser.

When one of the sources is an image, the **uppermost image** anchors the conversion and the
converted image inherits its config — environment, entrypoint, architecture. Four options are
refused in combination with multiple sources, each for a concrete reason:

| Option | Why it cannot be honoured |
|---|---|
| `--oci-ref` | zran indexes offsets into a layer's original gzip stream; a directory has none. |
| `--source-archive` | Reads exactly one image. |
| `--all-platforms`, or a comma-separated `--platform` | The sources are stacked into one image, so exactly one platform is converted. |
| `--with-referrer` | The artifact is attached to the uppermost image source, which would advertise the stacked image as a plain conversion of that one image. |

#### Directory-only conversions

Every source may be a directory, in which case there is no image config to inherit and a minimal
one is synthesized instead — the platform (`--platform`, or the host) and the built layers, and
nothing else. There is deliberately no entrypoint, env or working directory: nothing in a
directory says what they should be, and inventing them would be worse than leaving them empty.

```shell
nydusify convert \
  --source ./rootfs \
  --target myregistry/app:v1-nydus \
  --platform linux/arm64
```

The same five options are refused here, for the matching reason — there is no source image,
registry or manifest for them to refer to — plus `--target-suffix`, which has no source
reference to derive a target from.

## `--attach-oci-manifest`: one tag, scannable and accelerated

`convert --attach-oci-manifest` publishes the target tag as an OCI **index** carrying two
manifests: the source image's own manifest, byte-identical, first — and the converted nydus
manifest after it, marked with `artifactType: application/vnd.nydus.image.manifest.v1+json`
plus the legacy `os.features: ["nydus.remoteimage.v1"]`:

```shell
nydusify convert \
  --source myregistry/app:v1 \
  --target myregistry/app:v1 \
  --attach-oci-manifest
```

Consumers sort themselves out by how they read the index. Nydus parsers key on the
`artifactType` (or the legacy feature marker) and take the nydus half. Strict platform
matchers — go-containerregistry and therefore trivy — treat the unknown required OS feature as
"no match" and skip the nydus entry, landing on the OCI half: the image stays scannable.
Consumers that ignore both markers and take the first platform match (plain containerd,
docker) get the OCI half, because ordering puts it first — never the nydus one.

Because the OCI manifest is republished unmodified, existing digest pins keep resolving and a
scan of the OCI half is a scan of the original image. (The Go accel-service prepends an empty
layer to the OCI half; we deliberately do not.) In `--oci-ref` mode the two halves share their
big layers — the gzip layers ARE the nydus data blobs — so the index costs only the zran
indexes and bootstrap in extra storage.

Requires exactly one image `--source`, a registry target, and a single platform (multi-arch
composition is a follow-up).

**Re-converting a tag is idempotent.** Pointing `convert --attach-oci-manifest` at a tag that
already carries a nydus manifest *replaces* that manifest rather than adding a second one, so
switching an existing tag between standard and `--oci-ref` mode, or republishing after a
rebuild, leaves exactly one nydus entry per platform. Only the entry for the platform being
converted is touched — a multi-arch tag can hold one nydus manifest per architecture, built by
separate single-platform runs, and those are left alone.

> This was a real bug. `--attach-oci-manifest` republishes the source index
> verbatim, and when source and target are the same tag that index already contains the previous
> run's nydus entry — so it was carried forward and the new one appended after it. Three tags
> re-converted from standard mode to `--oci-ref` ended up advertising two nydus manifests each,
> the stale one still pointing at full RAFS blobs nothing referenced any more. Which of the two a
> nydus consumer picks is undefined, so this was a correctness problem and not merely wasted
> registry storage.

> **Divergence from Go nydusify:** upstream's `--merge-platform` is this dual-manifest compat
> feature. Ours reuses that flag name for merging multiple **converted architectures** into an
> index, and the compat feature lives here under `--attach-oci-manifest` instead. If you are
> migrating scripts from the Go tool, `--merge-platform` does not do what it did there.

## Images in the v3 format

`--fs-version 7` publishes an image in the format of upstream Nydus v3, which upstream's snapshotter
and tools read. The default stays RAFS v6.

```shell
nydusify convert \
  --source myregistry/repo:tag \
  --target myregistry/repo:tag-v3 \
  --fs-version 7 --all-platforms --merge-platform
```

The image has the shape upstream's converter gives it:

- an OCI manifest, `--oci` or not, with the annotations of the source manifest;
- one `application/vnd.oci.image.layer.nydus.blob.v1` layer per source layer;
- the bootstrap layer, annotated `containerd.io/snapshot/nydus-fs-version: "7"`, with
  `image/image.boot`, a copy of each blob's chunk tables as `image/<blob>.blob.meta`, and the
  `--append-in-bootstrap` files, all below `image/`;
- with a prefetch option, one more blob layer in front of the bootstrap, annotated
  `containerd.io/snapshot/nydus-blob-optimized`.

`optimize` keeps the format of its source. `check` also downloads the data blobs of such an image and
verifies all digests, the copies of the chunk tables, and the diff ids. `copy` handles it like any
other image.

A v3 image has a tag of its own. Nothing in an index tells it from an ordinary OCI image, so
`--attach-oci-manifest` is refused with `--fs-version 7`, and refuses to add a RAFS image to a tag
that holds a v3 one. `--oci-ref` and `--with-referrer` do not apply to the format.
`commit` and `chunkdict generate` take RAFS images only.

## Converting between formats

`convert` takes an OCI image or a nydus image of any format as `--source`. A nydus image is turned
back into OCI layers first, in `--work-dir`, and converted from those; nothing is pushed but the
result.

```shell
nydusify convert \
  --source myregistry/repo:tag-nydus \
  --target myregistry/repo:tag-v3 \
  --fs-version 7
```

| source | to OCI: `--reverse` | to RAFS v6: `--fs-version 6` (default) | to zran: `--oci-ref` | to v3: `--fs-version 7` |
|---|---|---|---|---|
| OCI | refused, it is one | all files | all files, refers to the original layers | all files |
| zran, or a dual image (`--attach-oci-manifest`) | the **original** layers, byte-identical | as from OCI | as from OCI | as from OCI |
| v3 | all layers with their whiteouts, **new digests** | all files, merged from those layers | refused | all files, layer by layer |
| RAFS v5 or v6 | all files in **one** layer, new digests | all files in one layer | refused | all files in one layer |
| RAFS v6 whose blobs carry a layer bootstrap (Go nydusify) | all layers with their whiteouts, new digests | all files, merged from those layers | refused | all files, layer by layer |

"All files" means content, mode, owner, xattrs, times, hard links, symlinks, device files and
FIFOs. What a conversion does not keep:

- **Layers and signatures.** Without the original layers, the OCI layers are built anew. They get
  other digests, so signatures and attestations of the original image do not cover the result, and
  digest pins do not find it. A log line says so, and another when layers are flattened into one.
- **Fractions of a second** in file times, in RAFS and zran images. The v3 format keeps them.
- **`trusted.*` xattrs**, in v3 images.
- **Annotations of the manifest**, in RAFS and zran images. `--reverse` and `--fs-version 7` carry
  those the source has.
- **The prefetch list** of an optimized RAFS image, which does not record it; pass
  `--prefetch-pattern-file` again. That of a v3 image, and the prefetch table of a RAFS image, are
  used for the new image unless a `--prefetch-*` option names another. The list of a v3 image is as
  coarse as its chunk groups: it names all files with data in a group that was prefetched. A zran
  image has no prefetch list.

`--oci-ref` refers to the original layers, so a source without them is refused before anything is
built: use the original OCI image as the source, or drop `--oci-ref`. `--attach-oci-manifest` and
`--with-referrer` need the OCI image as well and are refused for a source without it. RAFS v5 is
only read; `--fs-version 5` takes the `nydus-image` of a Nydus v2 release (`--nydus-image`).

The image config, its history and the platform stay as they are, but for the diff ids and the
history entries of the layers. With `--all-platforms`, a platform of an index is converted from its
OCI image if there is one, else from its nydus image.

A nydus image is never replaced by what is made from it: a `--target` naming the same tag is
refused, with `--reverse` too. An OCI image can be converted onto its own tag, with a warning that
the tag then names only the nydus image; `--attach-oci-manifest` keeps both.

The work directory needs room for the source, its uncompressed files and the result.

## `nydusify optimize`

Rebuild an already-published nydus image's prefetch layout without re-converting it:

```shell
nydusify optimize \
  --source myregistry/app:v1-nydus \
  --target myregistry/app:v1-nydus-opt \
  --prefetch-pattern-file ./access-pattern.json
```

The pattern file uses the same schema and validation as `convert --prefetch-pattern-file`
(see [Prefetch pattern files](#prefetch-pattern-files)). The source image's data blobs stay
where they are — `nydus-image optimize` range-reads the chunks the pattern names straight out of
the source registry rather than downloading every blob — and the pushed image reuses every
original data layer, appending one new blob holding the prefetched bytes plus a rewritten
bootstrap that reads those files from it.

Unlike the optimize step folded into `convert`, which warns and publishes an un-optimized image
when it fails, this command exists only to optimize: any failure is fatal and nothing is pushed.

### Extra files in the bootstrap layer

`--append-in-bootstrap` (repeatable) packs a file into the bootstrap layer beside
`image/image.boot`, under its own base name:

```shell
nydusify convert \
  --source ./rootfs \
  --target myregistry/app:v1-nydus \
  --append-in-bootstrap ./model-card.json \
  --append-in-bootstrap ./NOTICE
```

The point is reachability: the snapshotter already pulls the bootstrap layer and nothing else
before it can mount, so a file placed here is readable without fetching a single data blob or
mounting the image. Entries are written with uid/gid 0 and a zero mtime, so re-running the same
conversion produces the same layer digest.

A file may live inside one of the directory sources: it is passed to that source's build as
`nydus-image create --exclude`, so its bytes land in the bootstrap layer only and the image does
not carry two copies of it. This is the usual arrangement — keep the file with the tree it
describes, and it still travels in the layer that is cheap to reach.

One case is refused up front: two files sharing a base name, since both would be stored under
that name and one would silently shadow the other.

### Prefetch pattern files

`--prefetch-pattern-file` takes a JSON access-pattern document and passes it to `nydus-image
optimize --prefetch-files` byte-for-byte, so per-file **byte ranges** survive — which is what it
offers over `--prefetch-dir`. `ranges` is `[[offset, size], …]` and may be omitted to prefetch the
whole file:

```json
{
  "version": "v1",
  "files": [
    { "path": "/usr/bin/app", "ranges": [[0, 4096], [8192, 512]] },
    { "path": "/etc/app/config.toml" }
  ]
}
```

A path may name a directory, here and in `--prefetch-dir` and `--prefetch-patterns`: it stands for
every file below it. Paths the image lacks are skipped with a warning. If nothing with data is left,
or with `--oci-ref`, whose data stays in the original layers, the optimize step fails.

The document is validated before any conversion work starts — `version` must be present and `v1`,
`files` must be non-empty, paths must be absolute inside the image, and `ranges` must have the
shape above. This matters because a failed optimize is deliberately **not** fatal to a conversion:
the image is still published, just un-optimised, so an unvalidated typo would cost a full
convert-and-push to discover and surface only as a warning in the log.

Close the loop with the snapshotter's referrer serving (default-on, ARCHITECTURE.md Decision 8) by
also pushing a referrer artifact attached to the *source* image:

```shell
nydusify convert \
  --source myregistry/repo:tag \
  --target myregistry/repo:tag-nydus \
  --oci-ref \
  --with-referrer
```

`--with-referrer` pushes an OCI 1.1 referrer artifact (`subject` = the source image manifest
descriptor captured at pull time) to the *source* repo, both by digest (native referrers-API
registries) and under the `sha256-<subject-hex>` fallback tag (registries such as Zot/older Harbor
without native support). A node running the snapshotter with `referrer_detect = true` (off by
default) serves it transparently the next time that source tag is pulled — no change to the tag
itself, no separate mount — once the referrer manifest is signed with `cosign sign --key` and the
public key is trusted for the repository in `[[snapshotter.referrer_trust.rules]]`. An unsigned
referrer is never served: anyone with push access to the repository could attach one.

## Layer shapes in the produced image

The manifest carries the nydus data blobs first and the bootstrap last:

| layer | media type | annotation |
|---|---|---|
| data blob | `application/vnd.oci.image.layer.nydus.blob.v1` | `containerd.io/snapshot/nydus-blob` |
| bootstrap | `application/vnd.oci.image.layer.v1.tar+gzip` | `containerd.io/snapshot/nydus-bootstrap` |

The **bootstrap is an ordinary gzip'd tar** whose single entry is `image/image.boot` — the same
shape the Go nydusify and upstream's v3 converter publish. That matters in both directions:
containerd unpacks it through its normal tar path with **no stream processor registered**, and the
snapshotter then finds the bootstrap at `<snapshot>/fs/image/image.boot`, which is exactly where
`snapshotter/src/overlay` looks for it. Publishing the raw bootstrap under a bespoke
`…layer.nydus.bootstrap.v1` media type instead — as this tool did before 2026-07 — yields an image
no standard nydus deployment can pull (`no processor for media-type: unknown`).

Every layer also carries `containerd.io/uncompressed`, its **diff id**, and the image config's
`rootfs.diff_ids` is built from those. For a data blob the diff id is the blob digest (blobs are
uncompressed at the layer level); for the bootstrap it is the digest of the *uncompressed* tar,
which containerd recomputes while unpacking and rejects the image if it disagrees.

Referrer artifacts are the exception: there the bootstrap travels **raw** under
`application/vnd.oci.image.bootstrap.nydus.v1`, because the snapshotter fetches that blob itself
rather than having containerd unpack it.

Useful flags (see `--help` for the full list; `nydusify/src/cli.rs` is the source of truth):

- `--target-suffix <suffix>` — derive `--target` from `--source` by appending a suffix, instead of
  specifying `--target` explicitly (mutually exclusive with `--target`).
- `--fs-version {5,6,7}` (default `6`; `7` is the [v3 format](#images-in-the-v3-format), and `5`
  takes a `nydus-image` of Nydus v2),
  `--compressor` (default `zstd`), `--fs-chunk-size` / `--chunk-size` (default `0x100000`).
- `--prefetch-dir` / `--prefetch-patterns` (read patterns from stdin) / `--prefetch-pattern-file`
  — honored via `nydus-image optimize --prefetch-files`, which packs the listed files into a data
  blob of their own; not with `--oci-ref`. The three are mutually exclusive. See [Prefetch pattern files](#prefetch-pattern-files).
- `--backend-type {registry,oss,s3,localfs}` + `--backend-config`/`--backend-config-file` — **only
  `registry` (the default) is implemented today**; other backend types are validated but rejected
  with an honest "not yet supported" error, not silently ignored.
- `--source-insecure` / `--target-insecure` — skip TLS verification (still HTTPS).
- `--plain-http` — speak plain HTTP to **both** registries; `--source-plain-http` /
  `--target-plain-http` set one side only, for when the two ends disagree (pulling an upstream
  image over HTTPS into a local HTTP test registry, say). Available on `convert`, `check` and
  `copy`, and settable via the `PLAIN_HTTP` / `SOURCE_PLAIN_HTTP` / `TARGET_PLAIN_HTTP`
  environment variables.

  > Unlike the Go nydusify, this tool **never silently falls back** from HTTPS to HTTP when the
  > TLS handshake fails. That fallback is an automatic downgrade to plaintext, which is precisely
  > the exposure the plain-http notes elsewhere in this repo warn about, so HTTP has to be asked
  > for. Scripts carried over from the Go tool against a plain-HTTP registry need one of these
  > flags added.
- `--work-dir` (default `./tmp`), `--nydus-image` (default `nydus-image` on `$PATH`). Every
  command except `mount` (and `check`, which writes the bootstrap it checks there) works in a
  `nydusify-*` temporary directory under it and removes that directory when it exits, also on
  SIGINT, SIGTERM and SIGHUP. The signal ends the command at its next await point; a running
  `nydus-image` child finishes first. The work dir itself is never removed.
- `--push-retry-count` (default `3`) / `--push-retry-delay` (default `5s`).
- `--platform <os/arch[/variant]>` — a single selector, or a comma-separated list to convert
  several architectures of a multi-arch source. `--all-platforms` converts every
  Linux platform in the source index, from its OCI image where there is one, else from its nydus
  image. It skips entries that are not convertible images: other
  operating systems (Windows images carry foreign layers), entries with an `artifactType` other than
  a nydus manifest, and buildkit attestations (annotated
  `vnd.docker.reference.type: attestation-manifest`, platform `unknown/unknown`). Platform
  selection never picks an artifact or attestation entry. Converting more than one platform requires
  `--merge-platform`, which publishes the per-platform manifests (by digest) under one pushed
  OCI image index / docker manifest list at the target tag; a single platform pushes the manifest
  directly at the tag with no index wrapper.
- `--output-json <path>` — write a conversion summary. Fields: `target`, `manifest_digest`,
  `manifest_size`, `data_blobs` (the primary/first platform), plus the Go-parity metrics
  `SourceImageSize` / `TargetImageSize` (byte totals across converted platforms),
  `ConversionElapsed` (formatted seconds, e.g. `"12.480s"`), and a `platforms[]` breakdown.

- `--source-archive` / `--target-archive` — read the source from, or write the result to, a local
  OCI image-layout tarball instead of a registry (`engine::oci_archive`). Imported archives are
  digest-verified and unpacked with a path-traversal guard.

**Not yet implemented** (the CLI parses these flags but `convert` rejects them with an explicit
error rather than mis-converting):

- `--source-backend-type` / non-`registry` `--backend-type`.

## `nydusify convert --reverse`: nydus → OCI

```shell
nydusify convert --reverse \
  --source myregistry/repo:tag-nydus \
  --target myregistry/repo:tag-oci
```

Turns a nydus image back into a plain OCI image that any runtime can pull. Like the Go tool's
`--reverse`, it is **experimental**. The code lives in `engine/reverse.rs`.

Per platform, the nydus manifest, its bootstrap and its data blobs are pulled. Unless the original
layers can be reused (see below), `nydus-image unpack` writes the filesystem out as a tar, and the
tar is gzip'd in one streaming pass that also hashes both sides (diff id and layer digest), so no
layer is ever held in memory. Each unpack is
capped at the free space of `--work-dir` (`nydus-image unpack --max-output-size`): a bootstrap
declaring more is refused before anything is written, naming the work dir's free bytes and the
size the layer declares. When the free space cannot be read, a warning says the unpack runs
without the cap. A termination signal stops the unpack (its `nydus-image` child is killed), the
gzip and hashing passes, and the `--source-archive`/`--target-archive` import and export within a
fraction of a second, and the temporary work directory is removed. The image config keeps
everything the runtime reads (env, entrypoint, platform); `rootfs.diff_ids` is replaced and the
history entries the forward conversion added for the bootstrap and a prefetch blob are dropped.
Annotations of the manifest and the index are kept.

How the layers come back depends on what the nydus image still carries, tried in this order:

| the nydus image | result |
|---|---|
| the tag or archive holds the OCI image, too (`--attach-oci-manifest` or the Go `--merge-platform`) | that image, **byte-identical**, manifest and config included |
| `--oci-ref` (zran): this tool's carries the source image's own layers in its manifest; the Go nydusify's names each one in a `nydus-ref` annotation | those layers, **byte-identical**, with their original digests and encoding (gzip, zstd or plain tar); nothing is unpacked |
| every layer's data blob carries its own layer bootstrap (a RAFS blob TOC: `--blob-inline-meta --features blob-toc`, what the Go nydusify and nydus-snapshotter's `pkg/converter` write for RAFS v6 tar layers) | **one OCI layer per nydus layer**, whiteouts included: a layer bootstrap still records the layer's `.wh.*` entries |
| a [v3 image](#images-in-the-v3-format), whose layer blobs all carry their bootstrap | **one OCI layer per nydus layer**, whiteouts included |
| anything else (this tool's standard-mode output) | **one flattened layer** unpacked from the merged bootstrap, with a warning saying why |

The last case flattens because there is nothing else to work from: a standard-mode image publishes
only the merged bootstrap, whose whiteouts were applied when the layers were merged, so the
per-layer boundaries are gone. The file tree holds the same paths, contents, modes, owners and
links as the applied original, as far as the bootstrap recorded them; the layering is not kept.
The config history is rewritten too: every original entry is marked `empty_layer` and one entry
is added for the single layer, so history and layers still line up.

Original layers are reused only when every blob in the bootstrap's blob table is a data layer that
reads, start to end, as one tar stream (gzip, zstd or plain) followed by nothing but zero padding.
A nydus data blob does not pass that check (its chunk data or TOC follows any tar prefix), so it
cannot be mistaken for an OCI layer. Every data layer that passes it comes back, in manifest
order: that includes a layer the blob table does not name because it holds no file data (only
directories, symlinks, empty files or whiteouts). This tool's `--oci-ref` manifest lists the
originals under the nydus blob media type next to the zran metadata blobs, so content is what
tells them apart. Reuse is the only way back for a zran image, since `nydus-image unpack` cannot
decode zran chunks. An `--oci-ref` image from the Go nydusify carries zran metadata in place of
each layer and names the original only in a `containerd.io/snapshot/nydus-ref` annotation. Those
originals are fetched instead, from the nydus image's own repository (where the snapshotter reads
them too; their size comes from a blob HEAD and the download is digest-verified), and one that
does not read as a tar stream is an error. When the Go tool wrote the nydus image to another
repository than its source, the originals are not there, and the conversion fails naming the
missing layer; an `--source-archive` of such an image fails the same way. Reused gzip and plain
layers keep the media type family of the manifest: Docker types in a Docker manifest (unless
`--oci`), OCI types otherwise. A zstd layer is `application/vnd.oci.image.layer.v1.tar+zstd`, a
type Docker schema 2 does not have, so an image that reuses one is published with OCI types
throughout (manifest, config and its other layers), with a log line saying so.

In per-layer mode, each data blob's own bootstrap decides what it is. A blob that another data
blob's bootstrap reads chunks from belongs to a chunk dictionary (the Go nydusify's `--chunk-dict`
appends the dictionary's blobs to the manifest) and is read only for chunks; every other data blob
is a layer, unpacked in manifest order. The layers found are checked against the image config's
history (its non-empty entries, the bootstrap's left out): fewer layers than the history names
means a layer blob is missing, and the merged bootstrap is flattened instead, with a warning;
more means blobs that are neither, and the image is refused. So is an image whose data blobs are
partly with and partly without a blob TOC. In every mode except flattening, the conversion fails
if the rebuilt layers and the history's non-empty entries do not line up one to one.

The layers of a v3 image are the blobs with a bootstrap; a prefetch blob has none. All data is
checked against the digests of the image as it is unpacked. The merged bootstrap is flattened, with
a warning, if the layer blobs do not line up with the history, or if they carry merge markers of
upstream's `nydus` tool.

A `--target-archive` is written to a temporary file beside it and moved into place only when
complete, so a failed or interrupted conversion leaves any previous archive as it was.

Flags behave as in a forward conversion where they apply: `--platform`, `--all-platforms`, the
`--source-*`/`--target-*` registry flags, `--source-archive`/`--target-archive`, `--work-dir`,
`--nydus-image`, `--push-retry-*`. `--all-platforms` lists every platform of the index, whether it
has an OCI image or only a nydus one. A `--target` that names the source tag is refused. A
single-manifest source has one platform: a `--platform` naming another is an error. Manifest and config media types follow
the source (Docker schema 2 stays Docker unless `--oci` is passed). Options that shape a nydus
image are refused: `--oci-ref`, `--with-referrer`, `--attach-oci-manifest`, `--prefetch-*`,
`--append-in-bootstrap`, `--merge-platform`, `--chunk-dict`, `--build-cache*`,
`--fs-align-chunk`, and `--fs-version`, `--fs-chunk-size` or `--batch-size` set to anything but
their defaults. So are more than one `--source`, `--output-json`, and a `--compressor` other than
the default or `gzip` (the default cannot be told apart from an explicit `zstd`; either way,
rebuilt layers are gzip).

Known lossy inputs:

- An image the Go nydusify converted that already lost the setuid/setgid bits of a hard-linked
  file comes back without them: the bootstrap is all there is to read.
- A flattened image keeps the applied file tree but not its layers or their history.

Differences from the Go tool:

- Rebuilt layers are always gzip, as the Go CLI produces (it never passes its `--compressor`
  through). Reused original layers keep their encoding.
- An `--oci-ref` image gets its original layers back instead of re-encoded ones, and an image
  without per-layer bootstraps is flattened instead of failing.
- Converting several platforms publishes an index, as Go does, **without** `--merge-platform`,
  unlike a forward conversion.
- `--source-archive`/`--target-archive` work here; the Go reverse path is registry-only.

## `nydusify check`

```shell
nydusify check --target myregistry/repo:tag-nydus
```

Validates the target image manifest/media-types/annotations, downloads the bootstrap, and runs
`nydus-image check --bootstrap <path>` on it (subprocess, `--nydus-image` to override the binary).
If the target was pushed with `--with-referrer`, `check` also verifies the referrer linkage back to
the source image: it queries the **native OCI 1.1 referrers API first** (`GET
/v2/<repo>/referrers/<digest>` via `registry-client`, filtered — server-side and client-side — for
the nydus artifactType) and falls back to the `sha256-<hex>` fallback tag when the registry lacks
the API or has nothing indexed for the subject. Pass `--source` to also request linkage verification:

```shell
nydusify check --source myregistry/repo:tag --target myregistry/repo:tag-nydus
```

A referrer only exists when the image was converted with `--with-referrer`, so **finding none is
not a failure** — the linkage check is skipped with an informational log. An artifact that *is*
present is validated strictly: it must classify as a nydus artifact and its `subject` must be the
source manifest digest, or `check` fails.

There is no mount-diff / rootfs-comparison in this version (that needs a live `nydusd` mount of
both images) — `check` validates manifest, bootstrap, and (when applicable) referrer linkage only,
and it reads no data blob, except for an image in the [v3 format](#images-in-the-v3-format). It
therefore has no `--nydusd`, `--multi-platform` or
`--{source,target}-backend-*` flags: passing one is an error rather than a silent no-op.

## `nydusify copy`

```shell
nydusify copy \
  --source myregistry/repo:tag-nydus \
  --target otherregistry/repo:tag-nydus
```

Pulls the manifest/config/blobs and re-pushes them to `--target`, `HEAD`-deduping blobs that
already exist there and using registry-native `mount_blob` when source and target share a
registry. `--all-platforms` is parsed but rejected today ("copy one platform at a time with
`--platform`" — same v1 scope cut as `convert`).

Either side may be a **local OCI image-layout tarball** instead of a registry, written as
`file://<path>.tar` — that is how an image is saved and loaded without a second registry:

```shell
nydusify copy --source myregistry/repo:tag-nydus --target file://./saved.tar   # save
nydusify copy --source file://./saved.tar --target otherregistry/repo:tag      # load
```

Note that `file://` is understood only where a local archive is a documented input (`copy`, and
`convert`'s `--source-archive`/`--target-archive`); `ImageReference::parse` rejects a scheme
outright everywhere else rather than reading `file` as a registry host.

## `nydusify mount`

```shell
nydusify mount --target myregistry/repo:tag-nydus --mount-path ./image-fs
```

Pulls the bootstrap via `registry-client`, writes a `nydusd` fusedev config pointing at a registry
backend for the target image, and spawns `nydusd` (override with `--nydusd`) in the foreground
until SIGINT/SIGTERM/SIGHUP, then unmounts and stops it. Only `--backend-type registry` (the default) is
implemented; `oss`/`s3`/`localfs` are validated but rejected as follow-up work. This subcommand
requires a working `nydusd` FUSE mount, i.e. a Linux host.

`mount` and `optimize` hand the daemon they start the http or https forward proxy that
`HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY` name for the registry (`NO_PROXY` applies), the proxy
nydusify's own requests use. Blob reads and bearer token requests both go through it
(`proxy.auth_via_proxy`), so a network where nothing leaves without the proxy works. The proxy
is chosen for the registry host; the token server, often on another host, uses the same one.

## `nydusify commit`

```shell
sudo nydusify commit \
  --container 0d1c9f1a \
  --target myregistry/repo:tag-nydus-committed
```

Snapshots a **running container** back into a nydus image: the container's read-write layer becomes
one more RAFS layer stacked on the image it was started from, and the result is published under a
new reference. Only the bytes the container actually wrote are uploaded — the base image's data
blobs are reused (mounted cross-repo, or copied when the registries differ).

How it works, and where each piece lives:

| step | what happens | code |
|---|---|---|
| inspect | `ctr container info` + `ctr snapshot mounts` yield the image ref and the overlay `upperdir` | `engine/containerd_inspect.rs` |
| diff | the upperdir is walked into an OCI layer tar, translating overlayfs' markers | `engine/overlay_diff.rs` |
| volumes | each `--with-path` is read through `/proc/<pid>/root` and tarred by nydusify itself | `engine/volume_tar.rs` |
| build | `nydus-image create --type tar-rafs` (base's fs-version + compressor) | `commands/commit.rs` |
| merge | `nydus-image merge --parent-bootstrap <base>` | `commands/commit.rs` |
| push | reused base blobs + the new blob + bootstrap + rewritten config + manifest | `commands/commit.rs` |

The overlayfs→OCI translation is the part worth knowing about: a character device with device
number 0/0 becomes `.wh.<name>`, a directory carrying `overlay.opaque=y` gets a `.wh..wh..opq`
inside it, `overlay.*` bookkeeping xattrs are stripped, and every other xattr travels as a
`SCHILY.xattr.*` PAX record — but only in the namespaces RAFS can store (`user.`, `security.`,
`trusted.`, `system.posix_acl_*`), because `nydus-image` rejects anything else with a bare
"invalid xattr key" and fails the whole build. Two overlayfs features cannot be reconstructed from
the upperdir alone — `overlay.redirect` (a renamed directory) and `overlay.metacopy` (contents
still in a lower layer) — so hitting either fails the commit loudly instead of publishing a wrong
layer. containerd's overlay snapshotter enables neither.

Useful flags:

- `--with-path <PATH>` (repeatable) — also commit an absolute path from *inside* the running
  container, as its own layer. Bind-mounted volumes are separate mounts over the merged view, so
  nothing written into them ever reaches the overlay upperdir an ordinary commit walks; this reads
  them from the host side through `/proc/<pid>/root`, the container's own mount view. nydusify
  writes the tar itself and never runs a binary from the container: every path is resolved with
  `openat2(RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)` inside the container's root, symlinks in the
  volume are archived rather than followed, and unreadable files are skipped with a warning. Needs
  Linux ≥ 5.6 (`openat2`).
  It needs a task in `RUNNING` state — a container whose process has exited still has a writable
  layer worth committing, so the pid is only looked up when this flag is used. The resulting layers
  are merged *after* the writable layer, so a bind-mounted path shadows whatever the rootfs had at
  the same location, as it did in the container.
- `--container` takes a containerd id, an unambiguous id prefix, or a nerdctl `--name`.
- `--containerd-namespace` (default `default`; Kubernetes uses `k8s.io`),
  `--containerd-address`, `--containerd-cli` (default `ctr`).
- `--source <ref>` overrides the base image, which otherwise comes from what containerd recorded
  for the container.
- `--maximum-times` (default 400) refuses to commit onto an image that already carries that many
  committed layers. The count comes from the bootstrap layer's
  `containerd.io/snapshot/nydus-commit-blobs` annotation, which this tool **accumulates** across
  commits — the Go nydusify overwrites it with only the current commit's blobs, so its own limit
  never engages.
- `--plain-http` / `--source-plain-http` / `--target-plain-http`, `--platform`, `--work-dir`,
  `--nydus-image`, `--push-retry-count` / `--push-retry-delay` behave as they do elsewhere.

> Needs root (the upperdir lives under containerd's state directory) and a container on an overlay
> snapshot with a writable layer — a read-only view has nothing to commit and is rejected as such.

## `nydusify chunkdict generate`

```shell
nydusify chunkdict generate \
  --sources myregistry/repo:v1,myregistry/repo:v2,myregistry/repo:v3 \
  --target myregistry/repo:chunkdict
```

Trains a shared chunk dictionary across several nydus images and publishes it as its own image, so
later conversions can dedup against it via `nydus-image --chunk-dict`. Each source bootstrap is
staged under a directory named after its reference (with `/` rewritten to `:` so `nydus-image`
recovers the name and tag from the parent directory), `nydus-image chunkdict generate` is run over
the set, and the resulting image is pushed with its source blobs cross-repo-mounted rather than
re-uploaded.

**An empty dictionary is a normal outcome, not an error.** `nydus-image` clusters candidate images
with DBSCAN at `min_points = 10` (`src/bin/nydus-image/deduplicate.rs`), so a handful of sources can
never form a cluster — every one comes back a noise point and the dictionary comes out empty. The
image is still published (with no data layers) and the run warns; train from more images, or from
more versions of the same image, to get a dictionary worth using.

## The ecosystem loop

```
nydusify convert --oci-ref --with-referrer   (push side: publishes the referrer artifact)
            │
            ▼
cosign sign --key <key> <repo>@<referrer-manifest-digest>
            │
            ▼
snapshotter Prepare() detects the referrer (referrer_detect = true, opt-in)
            │
            ▼
checks the cosign signature against [snapshotter.referrer_trust] and the blob binding,
fetches + digest-verifies the bootstrap, mounts via DaemonSupervisor::ensure_instance
            │
            ▼
pod gets the accelerated mount — same tag, no client-visible change
```

`nydusify check` and `nydusify mount` are the operator-facing tools to verify a pushed artifact
independently of the snapshotter (`check` validates the artifact; `mount` proves it is servable at
all without a cluster).
