# Failover and Upgrade (containerd-nydus v3)

The v3 snapshotter (`containerd-nydus`) is a **single binary**: nydusd runs in-process as a
library, so there is no separate nydusd process to babysit and no two-process handoff protocol.
"Failover" therefore means surviving a crash or restart of the snapshotter process itself —
running containers must keep their rootfs mounts working while the process bounces.

> Historical note: earlier releases paired the Go `containerd-nydus-grpc` with external `nydusd`
> child processes and used a dbs-snapshot/sendfd handoff between them. That design (and its
> `PUT /api/v1/nydusd/upgrade` endpoint) is gone; this document describes the in-process model.

## How failover works

1. When a nydus image is mounted over FUSE, the supervisor snapshots the daemon's state
   (`daemon.save()`), writes it atomically to
   `<root>/daemons/<slug>/upgrade.state`, and parks the mount's `/dev/fuse` descriptor in
   **systemd's file-descriptor store** via `sd_notify(FDSTORE=1, FDNAME=<slug>)`
   (`snapshotter/src/fdstore.rs`, `snapshotter/src/failover.rs`).
2. systemd — not the snapshotter — now co-owns the fd. If the snapshotter exits for any reason
   (upgrade, crash, `kill -9`, OOM), the kernel mount stays up and containers block on I/O
   instead of seeing `EIO`/`ENOTCONN`.
3. On the next start, systemd hands the stored fds back through the socket-activation protocol
   (`LISTEN_FDS`/`LISTEN_FDNAMES`). `DaemonSupervisor::restore_from_store` matches each fd to its
   persisted `upgrade.state` + daemon record, restores the in-process daemon around the live fd,
   and containers resume without a remount.
4. When a mount's last user is gone, the daemon is stopped, its mount unmounted, and the fd evicted
   with `FDSTOREREMOVE=1`, which systemd handles asynchronously. Until then its copy keeps a
   fanotify group open that nobody reads, and the kernel would hold every read of the same cache
   files until that group answers. The daemon therefore drops its marks right after the unmount
   (`FanotifyHandler::release_marks`), never while the mount is still up.

Every state file involved (`upgrade.state`, the per-daemon records under
`<root>/daemons/records/`, the tarfs verity sidecars) is written via temp-file + fsync + rename,
so a crash mid-write can never leave a truncated record that silently disables takeover.

## Requirements

### Snapshotter config

Nothing to set: every FUSE daemon is parked. `[snapshotter.daemon] recover_policy` is deprecated:
it is still accepted so older configs load, but it changes nothing, and startup logs
`recover_policy is ignored; FUSE/fanotify failover is always on` with its value. It will be removed
in a later minor release; delete it from your config.

### systemd unit

Failover only works under a `Type=notify` unit with a file-descriptor store. The load-bearing
directives (see the full unit in your deployment repo, or `misc/performance/nydus-snapshotter.service`):

```ini
[Service]
Type=notify
NotifyAccess=main
# One fd per concurrently mounted nydus image; 128 is generous headroom.
FileDescriptorStoreMax=128
# Keep stored fds across restarts (systemd >= 254 defaults to this for Type=notify).
# FileDescriptorStorePreserve=restart
Restart=always
KillMode=process
# Every mounted image holds blob, cache and content-store fds; the 1024 default soft limit runs out.
LimitNOFILE=1048576
```

Without a notify socket (`NOTIFY_SOCKET` unset — e.g. running by hand, or the Helm chart's default
`deploymentMode: pod`), the snapshotter logs that the fd store is unavailable and degrades
gracefully: mounts still work, they just do not survive a snapshotter restart. The driver probe then
never selects fanotify, whose mounts would serve zeros for unfetched data once the process is gone,
and serves new images with the next viable driver ([nydus-fanotify.md](nydus-fanotify.md)). The
chart's `deploymentMode: hostSystemd` installs the unit above on each node from a DaemonSet, which
brings the fd store to Kubernetes deployments (deploy/helm/nydus-snapshotter/README.md, "Deployment
modes").

## Upgrading the snapshotter binary

Because nydusd is in-process, upgrading nydusd **is** upgrading the snapshotter:

1. Install the new `containerd-nydus` binary.
2. `systemctl restart nydus-snapshotter`.

With the fd store armed, running containers keep their mounts across the restart; the new binary
adopts them via `restore_from_store`. This replaces the old "hot upgrade nydusd" flow entirely.

A read in flight on a FUSE mount when the old process stops is answered by the new one. This needs
Linux >= 6.9 (`FUSE_NOTIFY_RESEND`): on older kernels such a read stays blocked, and the snapshotter
logs a warning at every FUSE takeover.

When a fanotify takeover fails (the saved state is missing or cannot be decoded, for example after
a rollback, or the daemon does not reach RUNNING in time), the snapshotter logs `fanotify takeover
failed; denying its reads until the record rebuild` and keeps the parked group open, answering its
events with `EIO`. The group also stays in the fd store, so a crash in between leaves it to the next
takeover. It is closed once a new daemon of the image has armed its marks on the same cache files,
normally the record rebuild that follows; reads of data never fetched fail until then instead of
returning the sparse holes' zeros. If the rebuild fails too, the mount is detached lazily and the
group keeps denying for as long as the process runs, since a container's overlay may still read
through it; it is closed when a later start of the image arms the same cache files, and kept when
their files changed.

## Replacing live daemons via the API

The sysctl API (default socket `/run/containerd-nydus/containerd-nydus-api.sock`) exposes a
daemon-replacement endpoint, useful after changing backend/cache configuration:

```
POST /api/v1/daemons/upgrade          # all daemons
POST /api/v1/daemons/<id>/upgrade     # one daemon (slug or image ref)
```

Request body (optional):

```json
{ "allow_active": false }
```

Daemons whose snapshots are still referenced by running containers are **skipped** unless
`allow_active` is set — replacing an active daemon tears its mount down briefly, so it is opt-in.
The response reports `attempted`/`upgraded`/`skipped`/`failed` per daemon.

## Verifying

- `containerd-nydus healthcheck --ready --socket <sysctl socket>` — snapshotter up and serving.
- `curl --unix-socket <sysctl socket> http://localhost/api/v1/daemons/records` — per-daemon
  records, including whether failover is armed (`live`, `pid`).
- Kill test on a node: `systemctl kill -s KILL nydus-snapshotter`, then confirm a running
  container's rootfs is still readable and `journalctl -u nydus-snapshotter` shows
  `resumed nydus daemons from preserved fuse descriptors` after the restart.
- CI: the takeover smoke test (`.github/workflows/smoke.yml`, `takeover-test`) exercises the
  full kill/adopt loop on every PR.
