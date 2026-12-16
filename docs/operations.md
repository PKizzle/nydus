# Operations: memory stats and CPU profiling for the Rust snapshotter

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

## cgroup v2 memory controls

The snapshotter and its in-process Nydus daemons share the snapshotter
systemd service cgroup. Nydus never moves itself into a child cgroup: doing so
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
| `nydus_snapshotter_retention_evictions_total{reason}` | counter | evicted stages: `idle`, `max_bytes`, `min_free`, `gc_max_bytes` |
| `nydus_snapshotter_retained_stages`, `nydus_snapshotter_retained_bytes` | gauge | retained stages and their allocated bytes after the last pass |
| `nydus_snapshotter_retention_max_bytes`, `nydus_snapshotter_retention_min_free_bytes` | gauge | the effective limits |
| `nydus_snapshotter_retention_fs_available_bytes` | gauge | space available on the filesystem holding `daemons/` |

The gauges appear once a retention pass has run. `GET /api/v1/daemons` lists the stopped records
of retained (and evicted) stages with `live: false`; `updated_at` is the stop time, and
`released_at` the time of the release, and `start_gap` the image's learned start gap in seconds.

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

## Auto-zran conversions: idle CPU and the pressure gate

A node-local conversion is background work: the image already runs from its plain layers, and
the conversion only speeds up later starts. Two mechanisms keep it from competing with the
node's own work.

### Idle CPU

With `sched_class = "idle"` (the default) every `nydus-image` subprocess runs under `nice 19` and
`ionice -c 3`, and on Linux the snapshotter then moves it into a transient systemd scope directly
under the root cgroup with `CPUWeight=idle` (`nydus-conversion-<pid>.scope`, `cpu.idle=1`).
`nice` alone does not make a conversion idle on a cgroup v2 host: it ranks the subprocess only
against the tasks of its own cgroup, while between cgroups the CPU is shared by weight. A niced
conversion in `system.slice` (weight 100) therefore still gets `system.slice`'s whole share when
`kube.slice` or `kubepods.slice` want the CPU. An idle cgroup at the top of the hierarchy only
gets CPU time that no other cgroup wants. The scope carries the `memory.high` of the
snapshotter's own cgroup, since the subprocess leaves that cgroup.

The move is a `StartTransientUnit` D-Bus call (`busctl`) the snapshotter makes right after the
spawn; the subprocess itself cannot reach systemd, since its Landlock sandbox denies connecting
to the bus. It needs systemd as init, root, and systemd 252 or later (`CPUWeight=idle`). Where
the call fails (containers, other init systems, older systemd), the subprocess keeps `nice` and
`ionice` only, and the first failure is logged once at `info` with systemd's reason. The service
unit needs no change: transient scopes are created through systemd, not through a delegated
cgroup.

### Pressure gate

Before each step of a conversion (each layer's `create`, then `merge`) the worker reads Linux
pressure stall information (PSI) and waits while any threshold is exceeded:

```toml
[snapshotter.auto_zran.pressure]
enable = true
cpu_pressure_file = "/proc/pressure/cpu"  # or a cgroup's cpu.pressure, see below
cpu_some_avg60 = 50.0      # percent of time some runnable task waited for a CPU
memory_some_avg10 = 1.0    # percent of time some task stalled on memory
memory_full_avg10 = 0.5    # percent of time all non-idle tasks stalled on memory
io_full_avg10 = 5.0        # percent of time all non-idle tasks stalled on I/O
recheck = "10s"            # how often a waiting step reads PSI again; must not be zero
max_defer = "30m"          # most one conversion waits in total; "0s" never waits
```

Memory and I/O are read from `/proc/pressure/memory` and `/proc/pressure/io`. When no PSI file
is readable (not Linux, or a kernel without PSI), conversions are not gated, logged once at
`debug`. A conversion that has waited `max_defer` in total runs its remaining steps under
pressure, each logged as a warning. Metrics: `snapshotter_auto_zran_pressure_steps_total{event}`
counts deferred and forced steps, `snapshotter_auto_zran_pressure_deferring` the steps waiting now.

How the defaults are derived, from the node exporter's PSI counters of three Raspberry Pi 4 nodes
(4 cores, 8 GB) over 14 days, as one-minute rates (20,000 samples per node):

- `cpu_some_avg60 = 50`: in normal operation CPU some-pressure is 17–26% at the median and
  31–35% at the 90th percentile; during the incident this gate answers (a conversion starting on a
  CPU-saturated node, after which an etcd compaction stalled for more than 11 s) it stayed at
  70–95%. 50% lies between the two, and holds a step back in 1.6–2.5% of the minutes.
- The memory and I/O thresholds are each the lowest value of the 1-2-5 series that holds a step
  back no more often than the CPU threshold does (at most 2.5% of minutes on any node):
  `memory_some_avg10 = 1` (0.9–1.9% of minutes; 0.5 would be 1.7–2.7%), `memory_full_avg10 = 0.5`
  (1.1–2.1%; 0.2 would be 2.3–3.4%), `io_full_avg10 = 5` (0.1–0.4%; 2 would be 1.3–3.3%). The I/O
  figures leave out the days one node's disk was thrashing on readahead, when I/O full-pressure
  sat at 25–31% for hours; the gate holding conversions back then is intended. The data are
  one-minute averages, so the ten-second averages gated on exceed the thresholds somewhat more
  often.
- `recheck = "10s"`: the shortest averaging window gated on is ten seconds; reading PSI more
  often gives no new information, reading it less often lets a step wait after the pressure has
  cleared.
- `max_defer = "30m"`: CPU-pressure episodes (minutes above 50%, gaps up to two minutes merged)
  last one minute at the median, 5 at the 90th and 10 at the 99th percentile, and at most 15
  minutes outside two fault events (141 minutes of CPU and memory pressure on one node, and the
  readahead thrash above, lasting up to 34 hours). Pressure lasting longer than twice the longest
  normal episode is a fault state, in which waiting longer only postpones the conversion further.

`cpu_pressure_file` decides whose CPU pressure counts. `/proc/pressure/cpu` covers every task on
the node, the conversion's own included: a subprocess waiting in its idle scope counts as a stall,
so after a step on a busy node the gate also waits for that step's share of the average to decay.
Pointing it at the `cpu.pressure` file of the cgroup that holds the latency-sensitive work, such as
`/sys/fs/cgroup/kube.slice/cpu.pressure` when the Kubernetes components run there, measures only
their waiting; the 50% default was derived from node-wide data, so set the threshold for that
cgroup from its own history.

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
