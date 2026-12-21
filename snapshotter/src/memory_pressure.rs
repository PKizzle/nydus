// Copyright (C) 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

//! Memory pressure notifications for the zstd decoder pools
//! (`nydus_utils::compress::zstd_frames`).
//!
//! Under systemd the service gets its watch through systemd's memory pressure protocol
//! (<https://systemd.io/PRESSURE>): `$MEMORY_PRESSURE_WATCH` names what to watch, and
//! `$MEMORY_PRESSURE_WRITE` holds base64 data to write to it after opening. A regular file is a
//! PSI file watched for `POLLPRI`; a FIFO or a Unix socket is watched for `POLLIN` and its data is
//! discarded; `/dev/null` means no watch is wanted. Without the variables, for example in a
//! container, the snapshotter registers the same trigger systemd would on its own cgroup's
//! `memory.pressure`. Each event releases the pools' idle decoders beyond each blob's first, and
//! while events keep arriving no new ones start.

use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::Engine;
use nydus_utils::compress::zstd_frames;
use tracing::{debug, info, warn};

/// systemd's PSI window: `MemoryPressureThresholdSec=` is "the maximum allocation latency before
/// a memory pressure event is signalled to the service, per 2s window" (systemd.resource-control(5)).
const SYSTEMD_WINDOW: Duration = Duration::from_secs(2);
/// systemd's default threshold: `DefaultMemoryPressureThresholdSec=` "defaults to 200ms"
/// (systemd-system.conf(5), systemd.resource-control(5)).
const SYSTEMD_THRESHOLD: Duration = Duration::from_millis(200);

/// What to watch for memory pressure.
#[derive(Debug, PartialEq, Eq)]
pub struct Watch {
    pub path: PathBuf,
    /// Written to the watch once it is open: for a PSI file, the trigger.
    pub write: Vec<u8>,
}

impl Watch {
    /// From systemd's variables; else systemd's default trigger on `cgroup_dir`'s
    /// `memory.pressure`. `None` when systemd says no watch is wanted.
    pub fn resolve(
        watch: Option<OsString>,
        write: Option<OsString>,
        cgroup_dir: impl FnOnce() -> Result<PathBuf>,
    ) -> Result<Option<Self>> {
        let Some(watch) = watch else {
            return Ok(Some(Watch {
                path: cgroup_dir()?.join("memory.pressure"),
                write: psi_trigger(SYSTEMD_THRESHOLD, SYSTEMD_WINDOW).into_bytes(),
            }));
        };
        if watch == "/dev/null" {
            return Ok(None);
        }
        let path = PathBuf::from(watch);
        if !path.is_absolute() {
            bail!(
                "MEMORY_PRESSURE_WATCH is not an absolute path: {}",
                path.display()
            );
        }
        let write = match write {
            Some(data) => base64::engine::general_purpose::STANDARD
                .decode(data.as_encoded_bytes())
                .context("MEMORY_PRESSURE_WRITE is not base64")?,
            None => Vec::new(),
        };
        Ok(Some(Watch { path, write }))
    }

    /// The trigger window, from a PSI trigger written to the watch (`some|full <stall µs>
    /// <window µs>`), else systemd's window: a FIFO or socket does not say.
    pub fn window(&self) -> Duration {
        let text = String::from_utf8_lossy(&self.write);
        let mut fields = text
            .trim_matches(|c: char| c == '\0' || c.is_whitespace())
            .split_whitespace();
        match (
            fields.next(),
            fields.next(),
            fields.next().map(str::parse::<u64>),
        ) {
            (Some("some" | "full"), Some(_), Some(Ok(window_us))) if window_us > 0 => {
                Duration::from_micros(window_us)
            }
            _ => SYSTEMD_WINDOW,
        }
    }
}

/// A PSI trigger: stalls of `threshold` within `window`.
fn psi_trigger(threshold: Duration, window: Duration) -> String {
    format!("some {} {}", threshold.as_micros(), window.as_micros())
}

/// An open watch: the descriptor and the poll events that signal pressure.
struct Open {
    fd: OwnedFd,
    events: libc::c_short,
    /// A FIFO or socket, whose queued data is read and discarded.
    stream: bool,
}

fn open(watch: &Watch) -> Result<Open> {
    let kind = std::fs::metadata(&watch.path)
        .with_context(|| format!("stat {}", watch.path.display()))?
        .file_type();
    let (fd, events, stream): (OwnedFd, _, _) = if kind.is_socket() {
        let socket = UnixStream::connect(&watch.path)
            .with_context(|| format!("connect {}", watch.path.display()))?;
        socket.set_nonblocking(true)?;
        (socket.into(), libc::POLLIN, true)
    } else {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(&watch.path)
            .with_context(|| format!("open {}", watch.path.display()))?;
        if kind.is_fifo() {
            (file.into(), libc::POLLIN, true)
        } else {
            (file.into(), libc::POLLPRI, false)
        }
    };
    if !watch.write.is_empty() {
        // A PSI file takes the trigger in one write and rejects it without trigger support.
        std::fs::File::from(fd.try_clone()?)
            .write_all(&watch.write)
            .with_context(|| format!("write the trigger to {}", watch.path.display()))?;
    }
    Ok(Open { fd, events, stream })
}

/// Start following memory pressure; returns the trigger window, or the reason it is not followed.
pub fn start() -> Result<Option<Duration>> {
    let Some(watch) = Watch::resolve(
        std::env::var_os("MEMORY_PRESSURE_WATCH"),
        std::env::var_os("MEMORY_PRESSURE_WRITE"),
        crate::cgroup::own_cgroup_dir,
    )?
    else {
        return Ok(None);
    };
    let open = open(&watch)?;
    let window = watch.window();
    zstd_frames::start_memory_pressure(window);
    std::thread::Builder::new()
        .name("memory-pressure".to_string())
        .spawn(move || {
            if let Err(e) = follow(&open) {
                warn!(
                    path = %watch.path.display(),
                    "memory pressure watch ended ({e}); zstd decoders beyond a blob's first now start only within zstd_cursor_memory"
                );
            }
            zstd_frames::stop_memory_pressure();
        })?;
    Ok(Some(window))
}

/// Wait for events and release idle decoders on each; returns when the watch fails.
fn follow(open: &Open) -> io::Result<()> {
    let mut pollfd = libc::pollfd {
        fd: open.fd.as_raw_fd(),
        events: open.events,
        revents: 0,
    };
    loop {
        // SAFETY: one valid pollfd, the descriptor owned by `open` for the whole call.
        if unsafe { libc::poll(&mut pollfd, 1, -1) } < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if pollfd.revents & (libc::POLLERR | libc::POLLNVAL | libc::POLLHUP) != 0
            && pollfd.revents & open.events == 0
        {
            return Err(io::Error::other(format!(
                "poll revents {:#x}",
                pollfd.revents
            )));
        }
        if open.stream && !drain(open)? {
            return Err(io::Error::other("the watch was closed"));
        }
        let released = zstd_frames::memory_pressure_event();
        debug!(released, "memory pressure: released idle zstd decoders");
    }
}

/// Read and discard a FIFO's or socket's queued data; false once the other end closed it.
fn drain(open: &Open) -> io::Result<bool> {
    let mut file = std::fs::File::from(open.fd.try_clone()?);
    let mut buf = [0u8; libc::PIPE_BUF];
    loop {
        match file.read(&mut buf) {
            Ok(0) => return Ok(false),
            Ok(_) => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(true),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

/// Start following memory pressure and log the outcome once.
pub fn start_and_log() {
    match start() {
        Ok(Some(window)) => info!(
            window_ms = window.as_millis() as u64,
            "following memory pressure for zstd decoders beyond a blob's first"
        ),
        Ok(None) => warn!(
            "memory pressure watch disabled (MEMORY_PRESSURE_WATCH=/dev/null); zstd decoders beyond a blob's first start only within zstd_cursor_memory"
        ),
        Err(e) => warn!(
            "memory pressure is unavailable ({e:#}); zstd decoders beyond a blob's first start only within zstd_cursor_memory"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn b64(data: &[u8]) -> OsString {
        base64::engine::general_purpose::STANDARD
            .encode(data)
            .into()
    }

    #[test]
    fn systemd_variables_are_followed() {
        let no_cgroup = || -> Result<PathBuf> { bail!("not consulted") };
        let watch = Watch::resolve(
            Some("/sys/fs/cgroup/system.slice/x.service/memory.pressure".into()),
            Some(b64(b"some 150000 2000000\0")),
            no_cgroup,
        )
        .unwrap()
        .unwrap();
        assert_eq!(watch.write, b"some 150000 2000000\0");
        assert_eq!(watch.window(), Duration::from_secs(2));

        let watch = Watch::resolve(Some("/run/x.fifo".into()), None, no_cgroup)
            .unwrap()
            .unwrap();
        assert!(watch.write.is_empty());
        assert_eq!(watch.window(), SYSTEMD_WINDOW, "a FIFO does not say");

        let trigger = Watch::resolve(Some("/x".into()), Some(b64(b"full 1 5000000")), no_cgroup);
        assert_eq!(trigger.unwrap().unwrap().window(), Duration::from_secs(5));

        assert_eq!(
            Watch::resolve(Some("/dev/null".into()), None, no_cgroup).unwrap(),
            None
        );
        assert!(Watch::resolve(Some("relative".into()), None, no_cgroup).is_err());
        assert!(Watch::resolve(Some("/x".into()), Some("not base64!".into()), no_cgroup).is_err());
    }

    #[test]
    fn without_systemd_the_cgroup_gets_systemds_default_trigger() {
        let watch = Watch::resolve(None, None, || Ok(PathBuf::from("/sys/fs/cgroup/a")))
            .unwrap()
            .unwrap();
        assert_eq!(watch.path, Path::new("/sys/fs/cgroup/a/memory.pressure"));
        assert_eq!(watch.write, b"some 200000 2000000");
        assert_eq!(watch.window(), SYSTEMD_WINDOW);
        assert!(Watch::resolve(None, None, || bail!("no cgroup v2")).is_err());
    }

    /// The kernel accepts systemd's default trigger and signals it once a process of the cgroup
    /// stalls on memory. Needs a prepared cgroup v2 whose `memory.high` is far below what the
    /// test's child allocates, named by `NYDUS_TEST_PRESSURE_CGROUP`; run as root.
    #[test]
    #[ignore = "needs root and a prepared cgroup v2 named by NYDUS_TEST_PRESSURE_CGROUP"]
    fn a_psi_trigger_fires_under_memory_pressure() {
        let dir = PathBuf::from(
            std::env::var_os("NYDUS_TEST_PRESSURE_CGROUP").expect("NYDUS_TEST_PRESSURE_CGROUP"),
        );
        let watch = Watch::resolve(None, None, || Ok(dir.clone()))
            .unwrap()
            .unwrap();
        let open = open(&watch).unwrap();
        assert_eq!((open.events, open.stream), (libc::POLLPRI, false));
        // `tail` keeps the current line in memory, and /dev/zero has no line end.
        let mut child = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!(
                "echo $$ > {}/cgroup.procs && exec tail /dev/zero",
                dir.display()
            ))
            .spawn()
            .unwrap();
        let mut pollfd = libc::pollfd {
            fd: open.fd.as_raw_fd(),
            events: open.events,
            revents: 0,
        };
        // Several windows: the stall has to build up within one first.
        let timeout = (watch.window() * 10).as_millis() as libc::c_int;
        // SAFETY: one valid pollfd for the duration of the call.
        let ready = unsafe { libc::poll(&mut pollfd, 1, timeout) };
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(
            ready,
            1,
            "no pressure event: {}",
            io::Error::last_os_error()
        );
        assert_ne!(pollfd.revents & libc::POLLPRI, 0);
    }

    /// A FIFO watch: each write by the other end is one event, and its data is discarded.
    #[test]
    fn a_fifo_watch_signals_each_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pressure.fifo");
        let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let watch = Watch {
            path: path.clone(),
            write: Vec::new(),
        };
        let open = open(&watch).unwrap();
        assert!(open.stream);
        assert_eq!(open.events, libc::POLLIN);
        let mut writer = OpenOptions::new().write(true).open(&path).unwrap();
        writer.write_all(b"x").unwrap();
        assert!(drain(&open).unwrap(), "data discarded, still open");
        assert!(drain(&open).unwrap(), "nothing queued");
    }
}
