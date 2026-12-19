// Copyright (C) 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: (Apache-2.0 AND BSD-3-Clause)

//! SIGINT/SIGTERM/SIGHUP handling. A tiny async-signal-safe handler flips an
//! atomic flag that the foreground `mount` polls and [`interruptible`] races
//! every other command against.

use std::cell::Cell;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Result, bail};
use futures::future::{Either, select};

static TERMINATED: AtomicBool = AtomicBool::new(false);

thread_local! {
    /// Set while [`interruptible`] runs a command on this thread.
    static ARMED: Cell<bool> = const { Cell::new(false) };
}

#[cfg(unix)]
extern "C" fn handle(_sig: libc::c_int) {
    TERMINATED.store(true, Ordering::SeqCst);
}

pub fn install() {
    #[cfg(unix)]
    {
        let handler = handle as *const () as libc::sighandler_t;
        // SAFETY: `handler` is a valid `extern "C"` function pointer, and `handle` only performs
        // an atomic store, which is async-signal-safe.
        unsafe {
            libc::signal(libc::SIGINT, handler);
            libc::signal(libc::SIGTERM, handler);
            libc::signal(libc::SIGHUP, handler);
        }
    }
}

pub fn terminated() -> bool {
    TERMINATED.load(Ordering::SeqCst)
}

/// Whether a termination signal asks the command [`interruptible`] runs on this
/// thread to stop. Synchronous stages poll it: `work` is dropped only at an
/// await point, and a long unpack or gzip has none.
pub fn cancelled() -> bool {
    ARMED.with(Cell::get) && terminated()
}

/// A reader that fails once [`cancelled`] says so, for long synchronous copies.
pub struct CancelOnSignal<R>(pub R);

impl<R: std::io::Read> std::io::Read for CancelOnSignal<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if cancelled() {
            return Err(std::io::Error::other("interrupted by a termination signal"));
        }
        self.0.read(buf)
    }
}

/// Run `work` until it completes or a termination signal arrives.
///
/// The default action of these signals ends the process without running any
/// destructor, which leaves every `TempDir` a command created under
/// `--work-dir` behind. Here the signal only sets a flag; `work` is then
/// dropped at its next await point, which removes the temporary directories it
/// owns, and the command fails with an error. Synchronous stages have no await
/// point; those that poll [`cancelled`] fail early: `convert --reverse`'s unpack
/// (killing its `nydus-image` child), gzip and layer hashing, and the
/// `--source-archive`/`--target-archive` import and export. Every other
/// synchronous stage, a forward conversion's `nydus-image` children included,
/// finishes (or dies of the terminal's SIGINT) first.
pub async fn interruptible<T>(work: impl Future<Output = Result<T>>) -> Result<T> {
    struct Disarm;
    impl Drop for Disarm {
        fn drop(&mut self) {
            ARMED.with(|armed| armed.set(false));
        }
    }
    install();
    ARMED.with(|armed| armed.set(true));
    let _disarm = Disarm;
    let watch = std::pin::pin!(async {
        while !terminated() {
            compio::time::sleep(Duration::from_millis(200)).await;
        }
    });
    match select(std::pin::pin!(work), watch).await {
        Either::Left((result, _)) => result,
        Either::Right(((), _)) => bail!("interrupted by a termination signal"),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// A dropped ssh session sends SIGHUP; nydusd runs in its own session and would outlive us.
    #[test]
    #[cfg_attr(miri, ignore = "Miri does not support signal(2)")]
    fn hangup_requests_teardown() {
        install();
        // SAFETY: raise(2) only delivers the signal to this process.
        assert_eq!(unsafe { libc::raise(libc::SIGHUP) }, 0);
        assert!(terminated());
    }

    /// Only a command running under `interruptible` is cancelled: the flag is
    /// process-wide, and other work on other threads must not see it.
    #[compio::test]
    #[cfg_attr(miri, ignore = "Miri does not support signal(2)")]
    async fn only_the_interruptible_command_is_cancelled() {
        let seen = interruptible(async {
            // SAFETY: raise(2) only delivers the signal to this process.
            assert_eq!(unsafe { libc::raise(libc::SIGTERM) }, 0);
            Ok(cancelled())
        })
        .await;
        assert!(matches!(seen, Ok(true)), "{seen:?}");
        let read = interruptible(async {
            let mut buf = [0u8; 4];
            Ok(std::io::Read::read(
                &mut CancelOnSignal(&b"data"[..]),
                &mut buf,
            ))
        })
        .await
        .unwrap();
        assert!(read.is_err(), "a cancelled read fails: {read:?}");
        assert!(!cancelled(), "disarmed once the command returns");
        assert!(!std::thread::spawn(cancelled).join().unwrap());
    }

    /// The temporary directory a command owns is gone once the signal ends it;
    /// the user's `--work-dir` itself stays.
    #[compio::test]
    #[cfg_attr(miri, ignore = "Miri does not support signal(2)")]
    async fn a_signal_removes_the_commands_temporary_work() {
        let work_dir = tempfile::tempdir().unwrap();
        let staged = std::cell::RefCell::new(None);
        let work = async {
            let staging = tempfile::tempdir_in(work_dir.path()).unwrap();
            *staged.borrow_mut() = Some(staging.path().to_path_buf());
            // SAFETY: raise(2) only delivers the signal to this process.
            assert_eq!(unsafe { libc::raise(libc::SIGTERM) }, 0);
            std::future::pending::<()>().await;
            drop(staging);
            Ok(())
        };
        let result = interruptible(work).await;
        let staged = staged.take().expect("the command ran");
        assert!(result.is_err());
        assert!(!staged.exists(), "the command's temporary dir is removed");
        assert!(work_dir.path().is_dir(), "the --work-dir itself is kept");
    }
}
