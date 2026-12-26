# Operations: memory stats, profiling and releases for the Rust snapshotter

The Go snapshotter (`containerd/nydus-snapshotter`) exposes `net/http/pprof` for live
heap/goroutine/CPU profiling. The Rust snapshotter (`snapshotter/`) does **not** port that
endpoint. This document explains why, and what to use instead.

## Why pprof was not ported

- `net/http/pprof` is Go-runtime-specific: it profiles goroutines, the Go GC, and Go's own
  CPU sampler. None of that exists in the Rust binary.
- The snapshotter's hot paths (FUSE/fanotify event loop, gRPC server) run on
  [`compio`](https://github.com/compio-rs/compio) (io_uring), not `tokio`. `tokio-console` — the
  closest Rust analogue to a live-attach profiler — instruments the Tokio runtime and does not
  see compio's task/IO state, so it would only cover part of the process (the gRPC server, which
  does use a multi-thread Tokio runtime) and silently miss the FUSE/fanotify side, which is
  exactly the part most worth profiling.
- Building a bespoke live-sampling HTTP endpoint for a mixed compio/tokio process is real work
  for uncertain benefit when standard, well-maintained OS/user-space profilers already do the job
  without adding attack surface to a socket that already carries daemon-control, cache-GC, and
  auth endpoints.

Decision: keep the sysctl API for **cheap, structured, always-on** signals (see below), and use
external sampling profilers (`perf`, `samply`) for **on-demand, deep** CPU investigation. This
mirrors how the project already treats `/metrics` (Prometheus) vs. ad hoc debugging.

## `GET /debug/allocator` — allocator / process memory stats

The snapshotter binaries (`containerd-nydus`, `nydus-migrate`) link
[`mimalloc`](https://github.com/microsoft/mimalloc) as the global allocator (see the
`#[global_allocator]` in `snapshotter/src/bin/containerd-nydus.rs`) because compio's owned-buffer
completion I/O churns a lot of small allocations, and mimalloc's thread-local pools cut that
overhead noticeably versus the system allocator.

`GET /debug/allocator` on the sysctl Unix-socket API returns a small, cheap, read-only JSON
snapshot of process memory usage:

```json
{
  "source": "proc_self_status",
  "mimalloc_extended_stats_available": false,
  "current_rss_bytes": 41943040,
  "peak_rss_bytes": 52428800,
  "virtual_size_bytes": 838860800,
  "note": "portable RSS via /proc/self/status; mimalloc extended stats not enabled"
}
```

- `current_rss_bytes` / `peak_rss_bytes` / `virtual_size_bytes` come from `/proc/self/status`
  (`VmRSS`, `VmHWM`, `VmSize`) on Linux — no allocator-specific dependency required. On non-Linux
  builds (e.g. running the sysctl server under a macOS dev build) these are `null` and `source` is
  `"unavailable"`.
- `mimalloc_extended_stats_available` is currently always `false`. mimalloc's own richer stats
  (`mi_process_info`: peak/current commit, page faults, etc., and `mi_stats_print_out` /
  `stats_json()`) live behind the `mimalloc` crate's `extended` Cargo feature, which is **not**
  currently enabled for the `mimalloc` dependency in `Cargo.toml` / `snapshotter/Cargo.toml`.
  Turning it on is a small, isolated follow-up (add `features = ["extended"]` to the `mimalloc`
  dependency) but is out of scope here to avoid touching `Cargo.toml` alongside unrelated
  in-flight work; once enabled, this endpoint can report per-allocator page/committed/reserved
  stats instead of just process RSS.

The endpoint is intentionally minimal: no allocation-site tracking, no sampling, nothing that
scales with heap size — it is safe to poll frequently (e.g. from a sidecar or a cron job) without
measurable overhead.

### Querying it

The sysctl API is served on a Unix domain socket, not TCP — same as `/metrics`, `/api/v1/auth`,
etc. The default socket path is `/run/containerd-nydus/containerd-nydus-api.sock`
(`default_sysctl_address()` in `snapshotter/src/config/mod.rs`; overridable via
`[snapshotter.sysctl] address` in the TOML config).

```bash
curl --unix-socket /run/containerd-nydus/containerd-nydus-api.sock \
  http://localhost/debug/allocator
```

Pretty-printed with `jq`:

```bash
curl -s --unix-socket /run/containerd-nydus/containerd-nydus-api.sock \
  http://localhost/debug/allocator | jq .
```

## Startup and systemd's start timeout

Before it sends `READY=1`, the snapshotter takes over the daemons whose fds systemd preserved,
rebuilds the remaining live daemon records, sweeps orphaned mounts and opens the snapshot store,
importing a legacy bbolt `metadata.db` into an empty one. How long that takes grows with the
number of records, mounts and snapshots, so no fixed `TimeoutStartSec` suits every node. Before
each unit of that work the snapshotter sends `EXTEND_TIMEOUT_USEC` (`sd_notify(3)`), asking for
the time that unit may take. systemd then stops a start only when a single unit overruns its own
budget, however many units there are, and never shortens the unit's own `TimeoutStartSec`.

| Unit of work | Time asked for |
|---|---|
| one fd takeover | `reopen_timeout_secs` (a fanotify takeover reopening its cache files) + `startup_timeout_secs` |
| one record rebuild | the node-view build timeout for its bootstrap (`node_view_timeout_secs` + `node_view_timeout_secs_per_mib` per MiB) + the takeover budget |
| one mount layer swept | `startup_timeout_secs` |
| opening the snapshot store | `startup_timeout_secs` |
| one legacy snapshot imported | `startup_timeout_secs` |

```toml
[snapshotter.daemon]
# How long a started daemon may take to reach RUNNING, and the time asked for each
# unit of startup progress above. Unset: 30, the daemon wait used before it was
# configurable.
startup_timeout_secs = 30
```

Hashing, staging, mount syscalls, the journal replay and the bbolt import have no timeout of
their own; they block only on the local disk. On a node whose disk can stall longer than
`startup_timeout_secs` for one such step, raise it.

## cgroup v2 memory controls

The snapshotter and its in-process Nydus daemons share the snapshotter
systemd service cgroup. The snapshotter never moves itself into a child cgroup: doing so
would make systemd's service accounting incomplete. An operator can configure
the existing cgroup at snapshotter startup instead:

```toml
[snapshotter.cgroup]
enable = true
# Reclaim file/slab cache under pressure before considering an OOM kill.
memory_high = "512Mi"
# Optional hard cap. Leave unset unless an OOM boundary is explicitly wanted.
# memory_max = "2Gi"
```

- `memory_high` writes cgroup v2's `memory.high`. It is a soft threshold: the
  kernel throttles and reclaims from this cgroup before it reaches global
  memory pressure. This is the normal choice for image-cache control.
- `memory_max` writes `memory.max`. It is a genuine hard limit and can OOM
  kill work in the snapshotter service if reclaim cannot bring it below the
  cap. It is available for deployments that need a strict boundary, but must
  be higher than `memory_high` when both are set.

Values accept bytes, `K`/`M`/`G`/`T`, `Ki`/`Mi`/`Gi`/`Ti`, or `max`. Empty
values are unset. `memory_limit` is accepted only as a compatibility alias for
the pre-3.0.3 no-op setting; use `memory_max` in all new configuration. The
controls are applied on every snapshotter start, so the configuration remains
the source of truth if another service-manager action rewrites the cgroup
files.

## Prometheus metrics

`GET /metrics` (Prometheus text) is always served on the sysctl Unix socket. An **optional** TCP
listener can be enabled for scrapers that prefer a network endpoint:

```toml
[snapshotter.metrics]
listen = "127.0.0.1:9110"   # default: unset -> UDS-only, no TCP listener
```

```bash
curl -s http://127.0.0.1:9110/metrics
```

Caveat: the TCP endpoint emits the process and snapshot-operation metrics plus
`snapshotter_cache_usage_kilobytes`, but **omits the sysctl-only cache-GC counters**
(`snapshotter_cache_blobs_deleted_total`, `snapshotter_cache_blob_deletion_errors_total`,
`snapshotter_cache_blobs_in_use`, and the `nydus_snapshotter_cache_gc_*` series) — those are
tracked inside the sysctl controller and are unreachable from the TCP handler, so they render as
`0`/absent there. Scrape the UDS `/metrics` if you need the GC counters.

`nydus_snapshotter_daemon_records_unreadable` and `nydus_snapshotter_daemon_records_undecodable`
count the files under `daemons/records/` that the last read could not read (`failed to read daemon
record`, logged with the errno) and could not decode (`failed to decode daemon record`). Each such
record may be a live mount, so while either is non-zero, cache GC and the stale daemon dir sweep do
nothing and log why (retention eviction and record pruning still run on the records that decode),
`snapshotter_cache_blobs_in_use` is left out of `/metrics`, and a restart leaves a parked fd
without a readable record parked instead of reclaiming its mount. Repair the named file (fix its
permissions, or restore it from a copy) to let them run again. Do not move it aside while its mount
is live: the mount then has no record, so the next restart reclaims its parked fd and detaches the
mount. If the record cannot be repaired, stop the pods using that mount first, then remove it.

`snapshotter_auto_accel_live_blobs_missing` counts, per (mount, blob), the blobs a daemon rebuild
of a live auto-accel mount would fail to open from `auto-accel/<slug>/backend`: each data blob the
bootstrap's blob table names, and each zran index blob whose blob meta is not cached in
`daemons/<slug>/stage/` (a cached blob meta serves without its index; a `.blob.meta` that exists
but does not load, such as one sized ahead of its download, does not count as cached). Links the
rebuild does not open are not counted. `snapshotter_auto_accel_live_mounts_unchecked` counts the
live auto-accel mounts whose bootstrap could not be read, so their blobs are not in the first
gauge. Both are set on the reconciler's slow passes when auto-accel is enabled, appear once a pass
has counted, and hold the values of the last pass that could read every daemon record: a pass in
which a record cannot be read or decoded leaves them unchanged (see the record gauges above). The
first pass that finds a blob missing logs `live auto-accel mount lost a blob` with the daemon slug
and the blob id; the first that cannot read a mount's bootstrap logs `cannot read the blob table of
a live auto-accel mount`. Such a mount keeps serving, since its daemon holds the blob open, but its
next daemon rebuild fails: a snapshotter restart, a takeover, an in-place heal or a recovery all
fail the same way. When either gauge is non-zero, do not restart the snapshotter on that node until
the blob is back or the mount is gone. Fetch the original image's content again by digest, in the
snapshotter's containerd namespace (`ctr -n <namespace> content fetch <repo>@<manifest digest>`,
`k8s.io` by default; on k3s `k3s ctr`; add `--user` or `--hosts-dir` as the registry needs). Do
not fetch by tag: if the tag has moved, the fetch repoints the image record and brings the wrong
layers. A plain pull skips layers whose snapshot exists. Or restart the pods that use the image so
the mount is released. A lost zran index blob cannot be fetched back: restart the pods, after
which the sweep deletes the incomplete sidecar and the image is converted again.

Auto-accel assumes CRI's default `discard_unpacked_layers = false`. With it set to true, the subject
manifest carries no layer labels, and a sidecar keeps its gzip layers only through the
`containerd.io/gc.ref.content.layer` label on each zran index blob. Sidecars converted or
peer-pulled by a snapshotter without that label lack it until they are created again.

`snapshotter_auto_accel_sidecar_records` and `snapshotter_auto_accel_sidecar_records_pinned` count
the auto-accel sidecar image records, and those carrying CRI's pin label, as of the reconciler's
last sidecar sweep. Both appear once a sweep has run. Sidecars are pinned so kubelet's image GC
skips them, and the snapshotter removes one itself when its subject image goes; the sweep pins any
record without the label and logs how many it pinned. A drop in the total that no
`removed auto-accel sidecar record` log line explains means something else deleted them. The
sweep keeps a sidecar record while a mount serves or starts on its `auto-accel/<slug>` work dir,
even after its subject image is removed, logs `keeping auto-accel sidecar record a live mount
uses` once, and deletes it on the first slow pass after the mount is gone. It deletes nothing in a
pass where a daemon record cannot be read or decoded (see the record gauges above). After the record
deletes it removes the `auto-accel/<slug>` stage dir (a bootstrap copy and a backend symlink farm)
of every sidecar whose record is gone and that no live or starting mount uses. It renames the
dir to `auto-accel/.detached-<slug>-<time>` before removing it; a `.detached-*` dir left by a
crash goes on the next slow pass.
`snapshotter_auto_accel_stage_dirs_removed_total` and
`snapshotter_auto_accel_stage_dir_bytes_removed_total` count the dirs it removed and the bytes
they allocated.

A node whose sidecar blobs were collected anyway (before the pin, or by hand) keeps its
accelerated mounts across a snapshotter restart: each daemon serves from the blob meta its cache
already holds, and logs `meta blob <id> unavailable (...); serving its cached copy` once per layer.
New containers of such an image get overlay until the sidecar is pulled from a peer or converted
again. A daemon that never loaded a layer's blob meta, or whose gzip layer is gone too, is
detached at restart, and its containers fail until kubelet restarts them.

## Resource usage by component

These series split the snapshotter's memory, CPU time and disk usage by what uses them, on both
`/metrics` endpoints:

| Metric | Type | Meaning |
|---|---|---|
| `snapshotter_resident_memory_bytes{type="anon\|file"}` | gauge | resident memory of the snapshotter process: heap and stacks, or mapped files such as blob metadata and chunk maps |
| `snapshotter_cgroup_memory_bytes{type="anon\|file\|kernel"}` | gauge | memory charged to the snapshotter's cgroup, the memory `memory_high` limits: `file` is the page cache, that of cache fills and conversions included |
| `snapshotter_cgroup_memory_events_total{event="high\|max\|oom_kill"}` | counter | times the cgroup was throttled over `memory.high`, was about to exceed `memory.max`, or had a process OOM-killed |
| `snapshotter_reactor_cpu_seconds_total` | counter | CPU time of the main thread, which runs the gRPC, sysctl and reconciler tasks |
| `snapshotter_task_cpu_seconds_total{task}` | counter | CPU time of background work: the `nydus-image` subprocesses `create` (one layer), `merge` and `node_view`, failed runs included, and the `reconcile` passes |
| `snapshotter_disk_bytes{category}` | gauge | bytes on disk by category, see below |

The memory series come from the kernel's accounting at scrape time, and need cgroup v2 and, for
`type="kernel"`, Linux 5.18. Cgroup `anon` minus resident `anon` is about the memory of running
subprocesses. A rising `high` count means that everything in the cgroup, the threads answering
container reads included, is being slowed down to reclaim memory.

`snapshotter_cpu_user_time_seconds` plus `snapshotter_cpu_system_time_seconds` is the CPU time of
the snapshotter process, the reactor's included and its subprocesses' not. A subprocess is counted
when it exits. `reconcile` covers a pass's own work on the reactor and its blocking work, not the
work the daemon supervisor hands to other threads for it, so it overlaps the reactor's time. What
remains of the process after the reactor is mostly daemons filling caches and answering reads, and
blocking work of gRPC calls.

| `category` | Contents |
|---|---|
| `cache` | `[snapshotter.cache] work_dir` |
| `stages` | `daemons/*/stage`: the caches and node views of fanotify daemons, live and retained. `nydus_snapshotter_retained_bytes` is the retained part |
| `accel_stages` | `auto-accel/`: bootstrap copies and backend links of sidecars |
| `conversions` | `[snapshotter.auto_zran] work_dir`: work dirs of running, failed and recent conversions |
| `sidecars` | sidecar blobs in containerd's content store, without the original layers they keep |
| `snapshots` | unpacked layers: the sizes reported to containerd (file lengths, not allocated blocks) of the committed snapshots it has asked about. Writable layers are not included |

The reconciler measures the disk categories on its slow pass, so once at startup and then every
`[snapshotter.cache] gc_period`; a scrape reads no directory for them. A category that a pass cannot
measure keeps its last value, and one that does not apply (`sidecars` and `conversions` without
auto-accel) is absent. After a node boot `sidecars` can be missing until the second slow pass,
because the first one runs before containerd answers.

## Stage retention

With `[snapshotter.cache] retention = true`, the node view and caches of a released fanotify image
stay on the node for its next start, within a byte budget, a free-space floor and an idle limit
(see [Stage retention](nydus-fanotify.md#stage-retention) for the policy). Size the floor above the
kubelet's thresholds: image GC starts at 85 % used by default and node-pressure eviction at 10 %
(`nodefs`) or 15 % (`imagefs`) available, and a retained stage is space neither of them can free.
The default `retention_min_free = "20%"` stays clear of both defaults.

The sysctl `/metrics` endpoint reports:

| Metric | Type | Meaning |
|---|---|---|
| `nydus_snapshotter_fanotify_starts_total{stage="warm\|cold"}` | counter | fanotify starts after a release (or of a new image) that found a staged mount source, and those that did not |
| `nydus_snapshotter_node_views_total{result="reused\|built"}` | counter | node views mounted again as staged, and built |
| `nydus_snapshotter_node_view_seconds{result="built\|refused\|failed"}` | histogram | node view builds: `refused` when the image has no view or the view fails its checks, `failed` when the node could not build one (a timeout included). Buckets 50 ms to 120 s |
| `nydus_snapshotter_retention_evictions_total{reason}` | counter | evicted stages: `idle`, `max_bytes`, `min_free`, `gc_max_bytes` |
| `nydus_snapshotter_retained_stages`, `nydus_snapshotter_retained_bytes` | gauge | retained stages and their allocated bytes after the last pass |
| `nydus_snapshotter_retention_max_bytes`, `nydus_snapshotter_retention_min_free_bytes` | gauge | the effective limits |
| `nydus_snapshotter_retention_fs_available_bytes` | gauge | space available on the filesystem holding `daemons/` |

The gauges appear once a retention pass has run. `GET /api/v1/daemons` lists the stopped records
of retained (and evicted) stages with `live: false`; `updated_at` is the stop time, and
`released_at` the time of the release, and `start_gap` the image's learned start gap in seconds.

## Snapshot directories without a record

A crash in the middle of a commit or removal can leave a directory in `<root>/snapshots/` that no
snapshot record names. What happens to it depends on what is known about it:

- An `rm-*` directory belongs to a removed snapshot. The reconciler deletes it on its next pass.
- An empty one, as every nydus data layer has, is replaced when its layer is pulled again.
- One with content is deleted after the next reboot of the node. Until then a mount may still use
  it, and no mount table lists lazily detached mounts. The snapshotter stores the kernel's boot ID
  in `<root>/boot-id` to recognise its first start after a reboot. If a snapshot of the same name
  is created before that, the leftover is renamed to `old-*`.
- If the snapshot store is empty at that start, nothing is deleted: the store may have been lost.
- While some snapshot record has no directory, all of those with content are kept: an interrupted
  commit leaves a snapshot's only copy under another name. containerd removes such a snapshot in
  its garbage collection.

Deleting a directory by hand is safe only if no container started since the last boot uses it.

## Fanotify responses

Every pre-content event a fanotify daemon answers is counted, on both `/metrics` endpoints:

| Metric | Type | Meaning |
|---|---|---|
| `nydus_snapshotter_fanotify_responses_total{slug,verdict,errno}` | counter | events answered by the daemon of `daemons/<slug>`: `verdict="allow"`; `verdict="deny"` with the errno it denied with (`EIO`, `ENOSPC`, `EDQUOT`), for an event the daemon could not fill or that failed validation; `verdict="deny_failed"` (`EIO`) for every event of a failed handler waiting to be replaced, or of the group of a failed takeover kept open under its mount |

A series appears with its first count. A daemon that replaces another on the same mount (a heal,
an in-process takeover, a restart of the image) counts on from where the last one stopped, and a
series stays, with its last counts, once its daemon is gone; a restart of the snapshotter starts
every series over. Use `rate()` or `increase()`. A denied read is an `EIO` in a
container (EROFS reports every denial as `EIO`), and an `mmap` reader of a page that cannot be
filled gets `SIGBUS`, so any sustained denial rate is worth an alert, for example
`sum by (verdict, errno) (rate(nydus_snapshotter_fanotify_responses_total{verdict!="allow"}[5m])) > 0`
held for 10 minutes. A serving handler also logs each denial (`failed to serve pre-content event`), but a flood
of them can exceed journald's per-unit rate limit, which then drops every other line of the unit
too.

## Cache borrowing

With `[snapshotter.cache] borrow = true`, a daemon fills a chunk its image misses from another
image's cache of the same blob on the node, after checking it against the image's own digest (see
[Borrowing](nydus-fanotify.md#borrowing)). Off by default. The sysctl `/metrics` endpoint reports:

| Metric | Type | Meaning |
|---|---|---|
| `nydus_snapshotter_borrowed_chunks_total` | counter | chunks filled from another image's cache |
| `nydus_snapshotter_borrowed_bytes_total` | counter | bytes of those chunks |
| `nydus_snapshotter_lender_mismatches_total` | counter | chunks read from another image's cache that failed the borrower's digest; a lender is dropped by a cache after three |

Borrowing happens only between caches of the same backend: each cache dir names its backend in a
`borrow-identity` file written at the image's first start with borrowing on. Opening a lender for
the first time briefly creates a fanotify group (one of `fs.fanotify.max_user_groups`); an open
that fails for such a limit is retried later with a backoff.

## On-demand fill latency

The sysctl `/metrics` endpoint reports how fanotify pre-access events on a blob a daemon serves
were answered, process-wide (no image label):

| Metric | Type | Meaning |
|---|---|---|
| `nydus_snapshotter_fanotify_event_seconds{result="ready\|filled\|waited"}` | histogram | time from identifying the blob to the range being ready: `ready` found every chunk cached, `filled` fetched chunks itself (from the backend, another image's cache, or intact bytes already on disk), `waited` waited for other events fetching them. Buckets 50 µs to 120 s |
| `nydus_snapshotter_fanotify_fill_bytes_total` | counter | uncompressed bytes those events read from the backend, cached chunks inside a run they read included |

The `_count` series split events into cache hits (`ready`) and fills. Events that fail, and
events on files no daemon manages (the bootstrap), are not in the histogram. A fill amplifies the
range to `user_io_batch_size`, so the fill bytes are larger than the bytes read.

## Conversion time

With auto-accel on, the `/metrics` endpoints report how long node-local conversions take:

| Metric | Type | Meaning |
|---|---|---|
| `snapshotter_auto_zran_step_seconds{step="create\|merge"}` | histogram | wall time of each `nydus-image` subprocess, one `create` per layer and one `merge` per job, failed runs included |
| `snapshotter_auto_zran_conversion_seconds{stage="base\|optimize"}` | histogram | jobs that converted the image, from the start of the conversion to the upload of the sidecar; a wait for a peer's sidecar before it is not included, nor are jobs that found a sidecar already there |

Buckets are 1 s to 30 min.

## zstd decoding restarts

A zstd layer with frames larger than a chunk batch (typically a single-frame layer) is decoded
by a forward-only cursor per blob; a read behind the cursor starts again at the frame start. The
sysctl `/metrics` endpoint reports, process-wide:

| Metric | Type | Meaning |
|---|---|---|
| `nydus_snapshotter_zstd_cursor_restarts_total` | counter | reads behind a cursor's position in its own frame, which decode that frame again from its start; a sequential read moving on to the next frame is not one |
| `nydus_snapshotter_zstd_cursor_skipped_bytes_total` | counter | decompressed bytes decoded only to reach a read's offset, and then discarded |

Restarts mean such a layer is read out of order, and the skipped bytes are what that costs in
decoding.

## Waiting on another reader's fill

When two reads need the same chunk, one fetches it and the other waits for that fill. The wait
has a deadline: one per run of adjacent chunks a read covers, however many chunks of the run it
waits on, so a read spanning several runs can wait that long for each. A read still waiting at
the deadline fails with a timeout (on the fanotify path the reader gets `EIO`). The default is
120 seconds:

```toml
[snapshotter.cache]
pending_fill_timeout_secs = 120   # 1 to 3600; unset is 120
```

Raise it when a slow link makes a single large fill take longer than that, so readers waiting on
it are not failed while it is still making progress. The trade-off is on the fanotify path: a
reader there is blocked in the kernel for as long as it waits, so when the backend stalls, a
container's read hangs up to this long before it fails. The Helm chart sets it with
`config.pendingFillTimeoutSecs`. The value reaches every daemon (fanotify, FUSE, block device)
as `pending_fill_timeout_secs` in its file cache config when the daemon starts.

## Timeouts of the fanotify path

Two more waits of the fanotify path are bounded, both in `[snapshotter.cache]`:

```toml
[snapshotter.cache]
reopen_timeout_secs = 10              # at least 1; unset is 10
node_view_timeout_secs = 30           # at least 1
node_view_timeout_secs_per_mib = 1    # 0 makes the node-view timeout flat
```

`reopen_timeout_secs` bounds the reopen of a daemon's cache files through a private fanotify
group, which gives descriptors whose fills raise no fanotify events of their own. Every fanotify
daemon start and group takeover does it before the daemon serves, and with borrowing on, the
first open of each lender's cache file does it too. A reopen that does not finish in time fails
with `ETIMEDOUT` instead of blocking: the daemon start fails, and a lender is tried again later.
Raise it when opens on the cache filesystem are slow, such as a network block device or a disk
saturated by other I/O. The value reaches every daemon as `reopen_timeout_secs` in its file cache
config.

`node_view_timeout_secs` plus `node_view_timeout_secs_per_mib` for each MiB of source bootstrap
bounds `nydus-image node-view`, which builds the node view an image is mounted through when page
cache sharing is on or its own bootstrap does not fit the host page size. The build blocks the
image's first mount. A build that runs out of time is killed: the image then mounts its own
bootstrap without page cache sharing, or fails to start when it needs the view to mount. It reads
metadata only and normally takes well under a second per MiB, so raise the base on slow storage or
a heavily loaded node, and the per-MiB part when images with large bootstraps time out.
The Helm chart sets them with `config.reopenTimeoutSecs`, `config.nodeViewTimeoutSecs` and
`config.nodeViewTimeoutSecsPerMib`.

## Waiting for a peer's sidecar

With the peer mirror enabled, an auto-zran job that finds no sidecar in the local content store
asks the mirror for one before it converts locally. The prepare that queued the job asked once
already; asking again covers a peer that was transiently unreachable then, since pulling a
finished sidecar costs a fraction of a conversion.

```toml
[snapshotter.auto_zran]
peer_sidecar_wait = "5m"    # s/m/h/d suffix; "0s" converts without asking
peer_sidecar_retry = "10s"  # interval between lookups; must not be zero
```

The job looks up the sidecar every `peer_sidecar_retry`, and the wait ends as soon as one of these
holds:

- the sidecar is in the local content store, pulled from a peer or by another prepare of the image;
- two consecutive lookups get Spegel's answer that no node advertises the sidecar: a 404 whose
  body is `{"errors":[{"code":"MANIFEST_UNKNOWN","detail":{"attempts":0},"message":"could not find
  peer for …"}]}` (`raceFetch` in Spegel's `pkg/registry/registry.go`). One such answer is not
  enough: Spegel caches a lookup for 5 s and removes from that cached result a peer it failed to
  fetch from, so a lookup inside that window says "could not find peer" although a provider
  exists;
- `peer_sidecar_wait` has passed.

Every other answer leaves open that a provider exists and is retried: a 404 with a nonzero
`attempts` (Spegel found a provider and every fetch from it failed; a provider whose addresses
are missing from the libp2p peerstore resolves with an empty address list and fails this way,
logged by k3s as `empty list of address ports`), a 404 without a body (the lookup outlived
Spegel's 3 s deadline for manifests), any other status, and transport errors. Other peer mirrors
never send Spegel's answer, so with them a job always waits the full `peer_sidecar_wait`.

How the defaults are derived:

- `peer_sidecar_retry = "10s"`: the confirming lookup must come after Spegel's 5 s lookup cache
  has expired, or it can repeat the cached false "no provider"; twice that TTL leaves room for
  the lookup itself (up to Spegel's 3 s manifest deadline). Shorter intervals add lookups
  without new information, longer ones only delay the job. In the common case, the first node to
  see an image, the whole wait costs this one interval.
- `peer_sidecar_wait = "5m"`: the retained k3s journals of a five-node cluster (k3s embedded
  Spegel v0.7.x, up to ten months per node) hold 120 `empty list of address ports` errors, all
  during one rolling reboot of the nodes. Per node they form bursts (errors at most 2 minutes
  apart) separated by at least 6 minutes. The longest burst lasted 190 s, while a provider node
  was rebooting; the other ten lasted at most 68 s. Five minutes covers that burst
  with over 50% headroom for a slower reboot. The wait runs on the one conversion worker, so jobs
  queued behind a waiting job wait as well; once a burst ends, their own lookups succeed at once.

## Chunk digest algorithm

nydus checks every chunk it fetches against the digest in the image's metadata. Three algorithms
are available: `blake3`, `sha256` and `kangarootwelve` (KT128 of RFC 9861 with a 256-bit digest).
The choice is made when an image is built: by `--digester` in `nydus-image create` and `nydusify
convert`, and for images a node converts itself by

```toml
[snapshotter.auto_zran]
digester = "auto"   # auto, sha256, blake3 or kangarootwelve
```

(`config.extraToml` in the Helm chart). `auto` is `sha256`. Without `--digester`, `nydus-image`
and `nydusify` use `sha256` for layers they reference in place (`targz-ref`, `--oci-ref`) and
`blake3` otherwise. `kangarootwelve` is only ever used when asked for.

**Mixed settings are fine.** Nodes may have different settings, and a changed setting applies to
conversions from then on. A sidecar that exists, on the node or on a peer, is served whatever
algorithm it uses, and no image is converted again because of the setting. Images with different
algorithms do not share page cache with each other ("Which images share, and when" in
[nydus-fanotify.md](nydus-fanotify.md)).

**`kangarootwelve` needs every node on a release that knows it.** Releases before 3.8.0 refuse
such an image: `nydus-image` and `nydusd` report an invalid superblock, and their snapshotter runs
a container on plain overlay when the sidecar for its image, pulled from a peer, uses it. Update
every node before setting it anywhere, and before running images built with it. After a rollback to
such a release, those images stay on overlay until their sidecars are removed.

Which one is fast depends on the CPU's instructions. MB/s on one core, 2 MiB blocks:

| CPU | `blake3` | `sha256` | `kangarootwelve` |
|---|---|---|---|
| Raspberry Pi 4 (no SHA-2 or SHA-3 instructions) | 456 | 183 | 414 (C reference code) |
| Raspberry Pi 5 (SHA-2, no SHA-3 instructions) | 1,019 | 1,432 | 728 (C reference code) |
| Apple M5 Max (SHA-2 and SHA-3 instructions) | 2,239 | 3,307 | 4,866 |
| AMD Zen 5 (AVX-512; published figures, 1 MB messages) | 13,196 | 2,373 | not measured |

- `blake3` suits CPUs without SHA-2 instructions and x86 with wide vectors.
- `sha256` suits ARM CPUs with SHA-2 instructions.
- `kangarootwelve` suits ARM CPUs with fast SHA-3 instructions, and chunks over 8 KiB: it hashes
  smaller ones without parallelism. ARM servers with SHA-3 instructions are not measured; an
  estimate from their instruction timings puts it below `sha256` there.

Decompression takes most of the time of a chunk fill, so the gain is far smaller than the table
suggests. Estimated, not measured: `blake3` instead of `sha256` saves a Raspberry Pi 4 10-25% of
the CPU time of filling gzip layers, `sha256` instead of `blake3` saves a Raspberry Pi 5 3-7%.

## Rolling out and rolling back a release

The chart deploys the release image (`image.tag`, which defaults to the chart's `appVersion`), so
a rollout is a `helm upgrade` and a rollback is a `helm rollback`. Both run the same path on each
node: in `hostSystemd` mode the pod installs the image's binaries and restarts the unit only where
a file changed, which is the fd-store takeover, so running containers keep their mounts. In `pod`
mode the snapshotter restarts with its pod, and FUSE mounts of running containers fail with
`ENOTCONN` until those containers restart: drain the nydus workloads from a node first.

**Before a rollout or a rollback**, read the release notes of every release in between for state
the other version reads differently. A change of the auto-accel sidecar manifest version
(`AUTO_ACCEL_MANIFEST_VERSION` in `snapshotter/src/auto_zran.rs`) makes every sidecar of the
other version stale, in both directions: it is never served, and each accelerated image is
converted again on every node, which costs CPU, disk and time while images run on overlay.

**Canary first.** Upgrade one node of each page size the cluster runs (4K, and 16K or 64K if
present) before the rest: some faults show only on large-page kernels. A DaemonSet rollout
cannot be paused, so upgrade with `--set daemonset.updateStrategy.type=OnDelete` and delete the
pods of the canary nodes by hand (`kubectl delete pod -n <namespace> --field-selector
spec.nodeName=<node> -l app.kubernetes.io/instance=<release>`); the other nodes keep the old
pod until their pods are deleted too. Do not narrow `daemonset.nodeSelector` for a canary: it
deletes the pods of the nodes left out, which in `pod` mode stops their snapshotter.

**Check that data is served, not only that containers start.** An accelerated mount can start
cleanly and fail every file read with `EIO`. On each canary node, read every file of every
running container's root file system from the host:

```bash
for pid in $(pgrep -f containerd-shim); do
  for c in $(pgrep -P "$pid"); do
    find "/proc/$c/root/" -xdev -type f -exec cat {} + > /dev/null 2> "/tmp/read-$c.err" ||
      echo "read errors in pid $c: /tmp/read-$c.err"
  done
done
```

Run it right after the rollout and again at the end of the soak: errors that need page-cache
eviction to show can take hours. It reads every byte, so it fully materialises lazily served
images (network, disk and time for each); its stderr is left in `/tmp/read-<pid>.err`, so
remove those files afterwards.

**Soak for at least 24 hours**, then roll out to the rest: either delete the remaining nodes'
pods the same way, one node at a time, or switch back with `helm upgrade ... --reuse-values
--set daemonset.updateStrategy.type=RollingUpdate`, which rolls them. `--reuse-values` keeps
`OnDelete` until it is set back, so later upgrades would otherwise reach no node. Roll back if any of these appears on
a canary:

- `nydus_snapshotter_dead_mounts` or `snapshotter_auto_accel_live_blobs_missing` above 0;
- `panic` or `event queue overflow` in the journal (`journalctl -u nydus-snapshotter`);
- a restart of the unit (`systemctl show -p NRestarts nydus-snapshotter`);
- a file read error from the check above.

**Rolling back.** `helm history <release>` lists the revisions; `helm rollback <release>
<revision>` returns to one. To pin a version instead, `helm upgrade <release> <chart> --version
<previous chart version>` (or `--set image.tag=v<previous>`). Then confirm on each node that the
previous binary runs: in `hostSystemd` mode `/usr/local/bin/containerd-nydus --version`, and
`containerd-nydus healthcheck --ready --socket <sysctl socket>` for readiness. Run the file read check again: a rollback
across a format change (above) is itself a rollout.

## CPU profiling: `perf` and `samply`

For actual CPU profiling (where is the process spending time?), use a system sampling profiler
against the live `containerd-nydus` process instead of an in-process endpoint.

### `perf` (Linux, matches the runtime path's platform requirement anyway)

```bash
# Find the PID
pgrep -f containerd-nydus

# Record ~30s of stack samples at 99 Hz (avoids beating against periodic timers)
sudo perf record -F 99 -p <pid> -g -- sleep 30

# Interactive report
sudo perf report

# Or a flamegraph (requires github.com/brendangregg/FlameGraph on PATH)
sudo perf script | stackcollapse-perf.pl | flamegraph.pl > containerd-nydus.svg
```

Notes specific to this codebase:

- Build with debug info for readable symbols. The workspace `[profile.release]` sets only
  `panic = "unwind"` — it does **not** enable `debug`, so a plain `cargo build --release` ships
  **without** DWARF debug info and `perf`/`samply` stacks will show raw addresses instead of
  function names. For symbolized stacks, build with `CARGO_PROFILE_RELEASE_DEBUG=true cargo build
  --release` (keeps release optimizations, adds debuginfo) or use a `dev` build (`[profile.dev]`
  already sets `debug = true`).
- The FUSE/fanotify event loop runs on a `current_thread` compio runtime pinned to its own OS
  thread; `perf record -p <pid> -g` (whole-process, all threads) is what you want, not
  `--per-thread` unless you're specifically isolating that thread from the gRPC server's
  multi-thread pool.
- io_uring submission/completion shows up as time in the kernel (`io_uring_enter` syscalls) — that
  is expected and not itself a problem; look at what's runnable *between* completions.

### `samply` (cross-platform, including macOS dev boxes)

[`samply`](https://github.com/mstange/samply) is a good alternative when working on the
build/convert tooling (`nydus-image`, `nydusify`) on macOS, where `perf` isn't available and the
runtime path (fanotify/EROFS) doesn't run anyway:

```bash
cargo install samply
samply record ./target/release/nydus-image create --type targz-ref --fs-version 6 <args...>
```

`samply record` launches the process directly and opens an interactive flamegraph in the browser
(profile data stays local; `samply` only needs network access to serve the local viewer UI, not to
upload anything). To profile an already-running process instead of launching one:

```bash
samply record --pid <pid>
```

## What this does *not* give you

- No heap-allocation-site profiling (no `mi_heap_visit_blocks`-style tracking, no `jemalloc`
  `--enable-prof` equivalent). If a real leak investigation needs that, the right move is a
  temporary local build with `mimalloc`'s `debug`/`extended` features and `MIMALLOC_SHOW_STATS=1`,
  not a permanent HTTP endpoint.
- No goroutine-equivalent task dump. compio tasks aren't introspectable the way Tokio tasks are
  under `tokio-console`; `perf`/`samply` stack sampling is the practical substitute for "what is
  this process doing right now."
