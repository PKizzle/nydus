# Tracking upstream Nydus v3

What this fork does with each change and design idea in the 3.x line of
[dragonflyoss/nydus](https://github.com/dragonflyoss/nydus).

**Covered up to: `v3.0.0`** (`a9917daa`, released 2026-12-23, last pull request #2385).

The list holds every pull request merged into upstream's `main` and former `v3` branch, except
dependabot's version bumps. Upstream's v2 line (`master`) shares its history with this fork, so its
fixes are ported directly and are not listed here.

## How to read the list

| Decision | Meaning |
|---|---|
| **adopt** | We want the same thing. "Ours" says whether it is done, in a pull request, or not started. |
| **adapt** | We want the idea, built differently. |
| **already have** | Production has it. A pull request number means it was added or fixed after comparing with upstream. |
| **skip** | We do not want it, or it has no counterpart here. |
| **open** | Not decided, or not checked in our code. "Why" says what is missing. |

Numbers in the "Upstream" column are upstream pull requests. Numbers in the "Ours" column are pull
requests of this fork. One pull request can appear in several rows, one per idea.

## Standing decision: v3 is not merged or rebased

Upstream v3 is a rewrite that shares no history and no image format with this fork: `git merge-base`
of the two is empty, and neither side can read the other's images. This fork continues the v2 code
and its RAFS v5/v6 formats under its own 3.x version numbers. Upstream is a source of ideas and an
independent implementation to compare with, not a merge target.

| | This fork | Upstream v3.0.0 |
|---|---|---|
| Unmodified OCI image started lazily, without a push | yes (node-local zran) | no: containerd downloads and unpacks it |
| Image format | RAFS v5/v6 | own format on EROFS |
| Snapshotter | Rust, daemons in process; fanotify, block device, tarfs, FUSE | Go, one `nydus fuse` process per image, FUSE only |
| Takeover of live mounts | fanotify and FUSE | none |
| Backends | registry, OSS, S3, localfs, localdisk, HTTP proxy, Dragonfly | registry, local, Dragonfly |
| Async runtime on the I/O path | compio | tokio |

Reconsider when upstream can serve an unmodified OCI layer lazily without a push. The quick check is
`git grep -i zran <tag>`, which finds nothing in `v3.0.0`.

## Image format and builder

| Upstream | What | Decision | Why | Ours |
|---|---|---|---|---|
| #1985, #2040, #2042, #2044, #2062, #2084, #2106, #2107, #2108, #2112, #2123, #2155 | v3 on-disk format: footer, chunk groups, feature bits, redirect groups | skip | A second format beside RAFS v5/v6. It cannot reference an unmodified OCI layer, which node-local acceleration needs. | - |
| #2253 | Images carry a `nydus-fs-version` annotation; other versions are refused with a clear message | adopt | A v3 image pulls here and then fails with "invalid checksum". | in progress, no PR yet |
| #1985 | Reading v3 images beside RAFS v6 | open | Needs a comparison of cost and benefit. | - |
| #2102 | Content-defined chunking, and a compression unit larger than the deduplication unit | open | RAFS batch mode packs only single-chunk files (`builder/src/core/node.rs`). Larger units deduplicate and compress better but fetch more per fault, so cold-start numbers come first. | - |
| #2266 | Deduplicate repeated chunks across layers | already have | Chunk dictionaries and the local chunk store do this. | `docs/chunk-deduplication.md` |
| #2083, #2223 | Native compressed EROFS layers (`erofs-lz4`, `erofs-zstd`) | skip | Layers are re-encoded, and we build no compressed EROFS. | - |
| #2264 | Place blob files on the volume's deduplication grid | skip | Only helps on block storage that deduplicates. | - |
| #2041, #2292, #2294 | Lower peak memory in build and merge (streaming merge, freed memory returned early) | open | Memory use of our builder on large images is not measured. | - |
| #2039 | No full hash of a local blob at open | already have | The `localfs` backend does not hash at open. | `storage/src/backend/localfs.rs` |
| #2007 | Inline data must not cross a metadata block | already have | Inode and tail are allocated together. | `builder/src/core/v6.rs` |
| #2078 | Marker for images without xattrs | skip | Saves a FUSE round trip in v3's reader. | - |
| #2082 | 32-bit block address limits, compact inode mtime | already have | Checked against our v6 writer; address limits fixed. | 48 |
| #2045 | Hardlinks survive a merge | already have | Link counts are recomputed from the merged tree. | `builder/src/core/bootstrap.rs` |
| #2077 | Merge recognises full blobs by footer | skip | v3 format only. | - |
| #2019 | Names over 255 bytes are rejected; directory entries are sorted; names are raw bytes | already have | The name limit was missing. | 11 |
| #2111, #2149 | Layer tars are read as containerd applies them | already have | Go tar semantics, names resolved within the root. | 11, 16, 17 |
| #2271, #2293 | Remaining differences from containerd's apply: ACL inheritance and chmod, setgid parents, PAX mtime, xattr filtering, real directories named `.wh.*` | open | Not modelled here. No image is known to need it. | "Layer apply model" in `docs/nydus-image.md` |
| #2271, #2293 | Compare merges with containerd's own overlay result, on random layers | adapt | This would find the differences in the row above without guessing. | not started |
| #2288 | Every image has its own EROFS uuid | already have | Overlayfs mixed up images with equal uuids. | 138 |
| #2256 | The superblock counts only its own blocks | adopt | We also count the data devices, which the kernel adds itself, so `df` shows the data twice. Our FUSE `statfs` reports no block count. | not started (`builder/src/core/v6.rs`, `rafs/src/fs.rs`) |
| #2080, #2189, #2202, #2222 | Incremental image writer for VM snapshots | skip | No use here. `nydusify commit` covers containers. | - |

## Cache and storage

| Upstream | What | Decision | Why | Ours |
|---|---|---|---|---|
| #2207 | Ready bits count only within the boot that set them | already have | A crash can keep the bit and lose the data. Ours also seals a cache at a clean stop. | 111 |
| #1989, #2364 | Chunk map and blob metadata are published atomically | already have | Created, checked and repaired under a file lock. | `storage/src/cache/state/persist_map.rs`, `storage/src/meta/mod.rs` |
| #2364 | Unique temporary files for downloads into the cache | adopt | Our table of contents and digest files share one temporary name, so two processes can disturb each other. | not started (`storage/src/meta/toc.rs`) |
| #2008 | Processes sharing a cache elect one fetcher | skip | One process serves all images on the node, and fetches are already shared within it. | `storage/src/cache/state/blob_state_map.rs` |
| #2179 | A fetch window is filled before it is released | already have | Waiting readers check the ready bits again. | `storage/src/cache/cachedfile.rs` |
| #2225 | Reserve the chunk map's blocks at creation | already have | On a full disk a write through the mapping would be `SIGBUS`. | 106 |
| #2225 | Serve reads when the cache disk is full | already have | FUSE serves from memory; fanotify denies with `ENOSPC`. | `misc/fusedev/disk-pressure.sh` |
| #2171, #2253 | Prefetch stops when its mount goes away | adopt | Ours goes on downloading after a FUSE unmount. | in progress, no PR yet |
| #2104 | Prefetch on by default; the blob with startup data comes first | already have | The option was on but had no effect on FUSE mounts. | `snapshotter/src/daemon/config_builder.rs` |
| #1996, #2062 | Rebuild an image from an access trace so that startup is one sequential read | adapt | Accelerated images reference original layers, which cannot be rewritten. We replay the recorded access profile at start instead. | 193 |
| #2253 | Cache cleanup by whole blob, with high and low limits, allocated sizes and last use | already have | Partly: opt-in age and size limits count allocated blocks. There is no high/low pair. | `snapshotter/src/cache.rs` |
| #2130, #2170, #2122, #2295 | Faster export, directory lookup and chunk lookup | skip | These fix v3's own reader. Ours reads directories by block and chunks by index. | - |
| #2108 | Fetch several blobs of one read concurrently | skip | A read spans blobs only with chunk dictionaries, and never on the fanotify path. | - |
| #2174, #2209, #2262 | Library API for fetched ranges | skip | For programs that embed v3's crates. | - |

## Registry and Dragonfly

| Upstream | What | Decision | Why | Ours |
|---|---|---|---|---|
| #2043 | Failed reads back off per request; the rate limit covers only the fallback to the origin | adapt | Our last retry waits for a limit of one request per second for the whole process, also without a proxy. In a test with 32 readers, one second of 503 answers cost more than 16 seconds. | not started (`storage/src/backend/mod.rs`) |
| #2043 | Separate handling of 403, 429 and prefetch behind a proxy | already have | Same rules. | `storage/src/backend/mod.rs` |
| #2228 | Bound each stalled body read | already have | Ours had no limit once the headers had arrived. | 105 |
| #2228 | Keep the data received before a body breaks | open | We fetch the whole range again. How often that happens is not measured. | `storage/src/backend/connection.rs` |
| #2212, #2171 | A range read needs a 206 with the exact range | already have | Checked for all remote backends. | 49, 105 |
| #2225 | Relative redirects, short-lived tokens, expired redirects, signed URLs kept out of logs | already have | Ported where missing. | 105 |
| #2158 | Parsing of `WWW-Authenticate` | already have | Ours failed on valid headers. | 11, 15 |
| #2211 | Bearer token given by the caller | already have | `registry_token`. | `api/src/config.rs` |
| #2226 | Secrets are a type that prints as redacted | already have | `RedactedString`. | 105 |
| #2253 | A changed credential reaches running daemons | adapt | We rebuild only daemons that started without credentials. A daemon whose password expires cannot fetch a new token. | not started (`snapshotter/src/daemon/mod.rs`) |
| #2356 | Log when a credential is added or removed | open | Not checked which of our paths log it. | - |
| #2253 | TLS and HTTP settings per registry from `hosts.toml` | adapt | `plain_http`, `skip_verify` and the CA files apply to all registries here. | not started (`snapshotter/src/config/mod.rs`) |
| #2213 | Dragonfly SDK 1.10.1, which uses much less CPU | adopt | We pin 1.7.4, which still has the slow `hashring` dependency. Only the optional Dragonfly feature is affected. | not started (`storage/Cargo.toml`) |
| #2212 | Processes share the list of Dragonfly seed peers | skip | One process per node here. | - |
| #2197 | `nydusify` downloads through the Dragonfly SDK | skip | No use so far. | - |
| #2103, #2263 | Bounded tokio runtime, or one given by the caller | skip | Our default build runs no tokio. | - |
| #2365 | Registry and fallback share one HTTP client | open | Not compared. | - |

## Fanotify

| Upstream | What | Decision | Why | Ours |
|---|---|---|---|---|
| #1982 | On-demand EROFS through fanotify pre-content events | already have | Developed independently. The comparison found four defects here: ignored queue overflow, a bad event stranding its batch, one unmount attempt, mounts without `nodev,nosuid`. | `service/src/fanotify.rs` |
| #1982 | One event loop and a shared pool of fetch threads | adapt | We block four workers per image. More workers were faster on fast links but used far more memory, so a pool shared by all images fits better. Do the retry fix first. | not started |
| #1995 | Drop the mark of a completely cached blob | already have | Restores the kernel's readahead. An open PR extends it to blobs with unreferenced chunks. | 189 |
| #1982 | Tests: denied reads fail closed, strace ground truth | already have | Adapted from upstream's cases. | `misc/fanotify/precontent-cases.sh` |

Do not change these toward upstream:

- We answer a failed fill with its errno (`FAN_DENY_ERRNO`); upstream only denies.
- We do not pass `O_LARGEFILE` to `fanotify_init`; on aarch64 musl that fails with `EINVAL`.
- We support Linux 6.14; upstream asks for 6.15.
- We fetch single chunks. Upstream fetches at least one chunk group per fault, which is more data for
  small reads.
- We check every fill against the image's digests.

## FUSE

| Upstream | What | Decision | Why | Ours |
|---|---|---|---|---|
| #2058, #2357 | FUSE hot upgrade (added, then removed) | already have | Takeover through the systemd fd store. | `docs/nydus-failover-upgrade.md` |
| #2225, #2289 | File handles survive cache eviction; inode generation per image | already have | - | 118, 121 |
| #2289 | Answer a lookup of `/` on a disconnected directory entry | open | Our vendored FUSE library rejects any name with a slash. Needs a reproduction, for example overlayfs with `index=on`. | - |
| #2271, #2293 | POSIX ACLs, `trusted.*` filtering in `listxattr`, id-mapped FUSE mounts | open | ACLs are not negotiated here, and the effect is not tested. User-namespace pods will not use FUSE (195). | - |
| #2225 | Large reads, damaged symlinks and inode numbers, shared xattrs | already have | Ported where missing. | 109 |
| #2019 | Other users can read the mount | already have | `allow_other` is set. | `third_party/fuse-backend-rs` |
| #2063 | Directory reads resume by byte offset | skip | Entry numbers are stable on a read-only image. | - |
| #2225, #2256, #2357 | Unmount only the daemon's own mount; reread a changing mount table; lazy unmount | open | Not checked whether an old session can unmount its successor's mount. | - |

## Block devices and uffd

| Upstream | What | Decision | Why | Ours |
|---|---|---|---|---|
| #2000 | NBD block device | already have | From v2. | `service/src/block_nbd.rs` |
| #2000 | ublk block device | skip | EROFS mounts our cache files directly. | - |
| #2041 | One image file served over FUSE and mounted by the kernel | skip | Same reason; fanotify avoids the extra FUSE step. | - |
| #1981 | uffd service for micro VMs | already have | From v2. | `service/src/block_uffd.rs` |
| #2033 | uffd test suite | already have | Smaller than upstream's. | `smoke/tests/uffd_test.go` |
| #2225 | uffd: fill partly present blocks, back off after a failed accept | already have | Ported. | 109 |
| #2383 | Short reads are completed or reported | adopt | Our block device ignores a short read and reports success. It needs a truncated cache file to happen. | not started (`service/src/block_device.rs`) |

## Memory and robustness

| Upstream | What | Decision | Why | Ours |
|---|---|---|---|---|
| #2216 | Allocator settings: no huge pages, freed memory returned at once | adopt | We use mimalloc with its defaults. With 20 images, idle memory fell from about 190 MB to 10 MB in a test. | not started (chart and systemd unit) |
| #2216 | Blob metadata is mapped, not read | already have | From v2. | `storage/src/meta/mod.rs` |
| #2383 | Locks survive a panic while unwinding | adopt | Some cache locks still use `unwrap()`, also in `Drop`, where a second panic would end the process. No trigger is known. | not started (`storage/src/cache/state/blob_state_map.rs`) |
| #2383 | Shared headers are read only through atomics | adopt | We still take a `&mut Header` over a shared mapping while opening it. No failure is known. | not started (`storage/src/cache/state/persist_map.rs`) |
| #2383 | Checked arithmetic on image metadata | already have | - | 48, 84 |
| #2225 | Rolling log files, errors on a closed stdout, errors in the log file | already have | Ported where missing. | 109, 113 |
| #2031 | Typed errors instead of `anyhow` in libraries | already have | - | `CLAUDE.md` |

## Snapshotter

| Upstream | What | Decision | Why | Ours |
|---|---|---|---|---|
| #2253 | Go snapshotter with one daemon process per image | skip | Ours serves plain images lazily, has more drivers and takes over live mounts. A memory limit per image is the one advantage of separate processes. | `snapshotter/` |
| #2385 | containerd's transfer service and config version 4 | adopt | Our chart writes a containerd config without the unpack settings, so pulls fail on containerd 2.3. | in progress, no PR yet |
| #2253, #2365 | Cleanup removes snapshot directories without a record; removal only drops the record | adopt | A leftover directory can block an image for good, and deleting inside `Remove` can hold up containerd. | in progress, no PR yet |
| #2253 | Disk usage counts allocated blocks and each inode once | adopt | Sparse and hard-linked files are counted too high. | in progress, no PR yet |
| #2365 | Snapshot creation and commit in one transaction, writes grouped | open | Each change syncs on its own here. Measure `Prepare` under load first. | `snapshotter/src/store/mod.rs` |
| #2362 | Cache the check of a daemon's mountpoint | already have | Daemons are in process, so there is no scan. | `snapshotter/src/daemon/mod.rs` |
| #2253 | Containers in user namespaces | adapt | Upstream changes the owner of every file; we use id-mapped mounts. | 194, 195, 196 |
| #2253 | Ordinary OCI layers on top of a nydus image | adapt | We refuse them with a misleading message. Fix the message first; support needs a real use. | not started (`snapshotter/src/overlay/mod.rs`) |
| #2253 | A time limit for mounting an image | adapt | With an unreachable registry, `Prepare` took about 50 seconds in a test. The limit must not fail slow registries. | not started |
| #2253 | `index=off` on overlay mounts | adopt | Matters only on kernels that enable the index by default. | not started (`snapshotter/src/overlay/mounts.rs`) |
| #2253 | Preheat service that downloads an image before its first start | skip | No use so far. | - |
| #2253 | Config reload, YAML config, node label | skip | No use so far. | - |
| #2253, #2351 | Installer DaemonSet | already have | Helm chart, optionally running on the host's systemd. | 130 |
| #2358 | Metrics per snapshotter operation | already have | Under our own names. | `snapshotter/src/metrics.rs` |
| #2358 | Metrics for token fetches and cache cleanup | open | Not compared one by one. | - |
| #2080 | Metrics per image | skip | An image label grows without limit in Prometheus. | `snapshotter/src/metrics.rs` |

## nydusify

| Upstream | What | Decision | Why | Ours |
|---|---|---|---|---|
| #1987 | Several sources, images and directories, in one conversion | already have | `--source` can be repeated. | `nydusify/src/cli.rs` |
| #2016 | Convert a nydus image back to OCI | already have | `convert --reverse`. | 147 |
| #2355 | Skip attestations, SOCI indexes and Windows images | already have | - | 145 |
| #2065, #2068 | `check` reports the format version | already have | `nydus-image check`, which it runs, reports it. | `src/bin/nydus-image/validator.rs` |
| #2083 | `check` mounts source and target and compares the files | adapt | Ours checks the bootstrap and the referrer only. Optional. | not started (`nydusify/src/commands/check.rs`) |
| #2225 | Cleanup when interrupted; proxy settings reach the daemon; image config kept | already have | Ported where missing. | 109, 145 |
| #2225 | Stop other uploads after one fails | open | Not checked. | - |
| #2003 | Read the padding at the end of a layer tar | skip | Specific to the Go pipe. | - |

## Tests, CI and releases

| Upstream | What | Decision | Why | Ours |
|---|---|---|---|---|
| #2171, #2208 | Fault tests: registry errors, cut connections, full disk; never wrong data, never a hang | adapt | We test a full disk and corrupt data, but not a registry that fails in the middle of a read. | not started (`misc/fanotify/`) |
| #2253 | Snapshotter tests on several containerd versions | adapt | Ours run on one version. The oldest and newest supported would be enough, with the config the chart writes. | not started (`misc/snapshotter-e2e.sh`) |
| #2124 | Images from older releases stay readable | already have | Against upstream's v2 releases. | `smoke/tests/compatibility_test.go` |
| #2256 | Convert many public images; one very large image | already have | The nightly conversion uses a shorter list and no very large image. | `.github/workflows/convert.yml` |
| #2354 | Every package holds all programs; notes explain which to take | adopt | Our packages differed in content. | 221 |
| #2255 | GitHub Actions pinned to commits | adopt | Ours are pinned to version tags, which can move. | not started (`.github/workflows/`) |
| #2352 | Documentation split into guides, design and examples, with an index | open | Ours is one flat directory without an index. | - |
| #2350 | Images also on Docker Hub | skip | GHCR is enough. | - |
| #2057, #2087, #2259 | Crates published on crates.io | skip | The names belong to upstream. | - |

## No counterpart here

Reviewed by title and description; nothing to decide per item.

| Upstream | What | Decision | Why | Ours |
|---|---|---|---|---|
| #2013, #2014, #2015, #2017, #2018, #2023, #2024, #2026, #2027, #2028, #2030, #2035, #2037, #2038, #2177 | Renames, moves and refactoring | skip | v3's own code. | - |
| #1998, #2005, #2011, #2012, #2020, #2088, #2089, #2203, #2204, #2205, #2206, #2210, #2252, #2353, #2359, #2363 | CI, test and build upkeep | skip | v3's own setup. | - |
| #1986 | README link | skip | - | - |
| #2004, #2009, #2056, #2095, #2105, #2110, #2141, #2159, #2237, #2268, #2291 | Releases | skip | - | - |

Work from before #1981 came from a separate project named `lepton`. It is covered by the rows on the
format, uffd and `nydusify` above.

## Updating the list for an upstream release

1. List what is missing. The output is empty when the list is complete.

   ```bash
   misc/upstream-untracked.sh              # pull requests merged into upstream's main
   misc/upstream-untracked.sh release-3.0  # and into a release branch, if there is one
   ```

   Pull requests merged after the release appear too. Leave them for the next round, or add them now.
2. Read each one, and check our code before choosing "already have". Use "open" for anything not
   checked, and say what is missing.
3. Add a row, or add the number to an existing one. Only the "Upstream" column counts for the script.
4. Go through the "open" rows and those marked "not started" or "in progress", and update them.
5. Check the standing decision: `git grep -i zran <tag>`, and whether upstream's snapshotter still
   unpacks plain OCI layers.
6. Change the "Covered up to" line.

Leave unpublished security problems out of this file and report them privately.
