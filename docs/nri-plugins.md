# NRI plugins

Two optional plugins connect the snapshotter to containerd's [NRI](https://github.com/containerd/nri)
events. Both need containerd 1.7 or later with NRI enabled (the default in containerd 2.x), and
NRI events reach them only for containers started through CRI (Kubernetes, `crictl`), not through
`ctr` or `nerdctl`.

| Plugin | What it does |
| --- | --- |
| `nydus-optimizer-nri-plugin` | Records which files a container reads, in order, as the prefetch profile of its image. |
| `nydus-prefetchfiles-nri-plugin` | Hands the file list in a pod's annotation to the snapshotter as the prefetch list of an image. |

## Install

containerd launches every executable in its NRI plugin directory whose name is
`<two-digit index>-<name>`:

```bash
sudo install -D -m 755 nydus-optimizer-nri-plugin /opt/nri/plugins/80-nydus-optimizer
sudo install -D -m 755 nydus-prefetchfiles-nri-plugin /opt/nri/plugins/90-nydus-prefetchfiles
sudo systemctl restart containerd
```

containerd logs `synchronization success` for each plugin it started. It discards the output of a
plugin it launches; to read a plugin's log, run it as a service of its own instead:

```bash
nydus-optimizer-nri-plugin --nri-runtime-socket /var/run/nri/nri.sock
```

A plugin exits when containerd closes the connection. containerd launches its own plugins again
when it starts; a service needs `Restart=always`.

## Configuration

The only setting is the snapshotter's system-controller socket, which has to match
`[snapshotter.sysctl].address`. Its default is `/run/containerd-nydus/containerd-nydus-api.sock`.
For a plugin that containerd launches, write it to `/etc/nri/conf.d/<index>-<name>.conf` or
`/etc/nri/conf.d/<name>.conf`:

```toml
sysctl_socket = "/run/containerd-nydus/system.sock"
```

An unknown key is an error: containerd logs it and runs without the plugin. On the command line
the option is `--sysctl-socket`.

## Failures

A plugin never fails a container: when the snapshotter cannot be reached, the plugin logs a warning
and the container starts without a recording or prefetch list. A snapshotter that accepts the
connection but does not answer delays each event by one second. containerd disconnects a plugin that
does not answer within its `plugin_request_timeout` (2 s by default) and goes on without it until
containerd restarts.

## Recording the files a container reads

The recording is made by the snapshotter's access tracer, so `[snapshotter.auto_zran.capture]` must
be enabled (it is by default) and the snapshotter must run in the host's PID namespace. The plugin
starts it before the container's command runs. It ends when the container stops, when no new file was
opened for `settle_idle` (5 s) or after `settle_max` (60 s). Files outside the image are not recorded:
those below `exclude_globs` and those on volumes and other mounts. A new recording of an image
replaces the previous one. An image that auto-accel has finished converting is not recorded again.

Recordings are stored as one JSON file per image in `prefetch-profiles/`, next to the snapshotter's
cache directory (`/var/lib/containerd-nydus/cache` by default). Print the list of an image, one path per line, and build a prefetch-optimized image
from it:

```bash
sudo sh -c 'cat /var/lib/containerd-nydus/prefetch-profiles/*.json' |
  jq -r 'select(.image == "docker.io/library/nginx:latest").files[].path' > /tmp/nginx.files
nydusify convert --source nginx:latest --target registry.example.com/nginx:nydus \
  --prefetch-patterns < /tmp/nginx.files
```

## Prefetch lists in pod annotations

The annotation `containerd.io/nydus-prefetch` takes a JSON array with one entry per image; the files
of an image are separated by newlines:

```yaml
metadata:
  annotations:
    containerd.io/nydus-prefetch: |
      [{"image": "docker.io/library/nginx:latest", "prefetch": "/usr/sbin/nginx\n/etc/nginx/nginx.conf"}]
```

Alternatively it is the plain newline-separated list, with the image in
`containerd.io/nydus-prefetch-image`. The image has to be spelled as containerd resolves it.

The snapshotter prefetches the listed files when it mounts a nydus image through the `fusedev`
driver with `[snapshotter.features].prefetch` enabled, so the list has to arrive before the first
container of the image is created. The `fanotify` and `blockdev` drivers do not use it.

## Differences from the Go plugins

The plugins replace `optimizer-nri-plugin` and `prefetchfiles-nri-plugin` of
[containerd/nydus-snapshotter](https://github.com/containerd/nydus-snapshotter):

- The optimizer needs no `optimizer-server` binary, and it needs the Rust snapshotter. It writes no
  `/opt/nri/optimizer/results/<image>` files and no CSV with file sizes and times; the list is
  stored as shown above. `--server-path`, `--persist-dir`, `--readable`, `--timeout`,
  `--overwrite` and `--events`, and the configuration keys of the same names, do not exist.
- The prefetch plugin does not read `/etc/nydus/prefetchConfig.toml`. `--socket-addr` is accepted as
  another name of `--sysctl-socket`.
- `--nri-runtime-socket` has to be given to connect to containerd's socket. Without it, and unless
  containerd launched it, a plugin reads a list from its arguments, `--input` or stdin and submits it once.
- A pod starts even if its list cannot be delivered.
