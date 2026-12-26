// Copyright (C) 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

//! What a long-lived thread does once before it waits, perhaps for good.
//!
//! An allocator with per-thread heaps can release what a thread freed only when that thread asks
//! for it, and an idle worker blocks without a timeout. This crate does not choose the allocator,
//! so the binary that does installs the call here.

use std::sync::OnceLock;
use std::time::Duration;

#[derive(Clone, Copy)]
pub(crate) struct IdleHook {
    /// How long a worker waits for its next event before it calls `run`.
    #[cfg_attr(not(target_os = "linux"), expect(dead_code))]
    pub after: Duration,
    pub run: fn(),
}

static HOOK: OnceLock<IdleHook> = OnceLock::new();

/// Have every fanotify worker started from now on call `run` once whenever it got no event for
/// `after`, and then sleep until its next event. A daemon's state machine thread calls it after
/// each transition it answered. `run` acts for the thread that calls it, which holds no
/// permission event, and must not panic. Only the first call of this function has an effect.
pub fn set_idle_hook(after: Duration, run: fn()) {
    let _ = HOOK.set(IdleHook { after, run });
}

pub(crate) fn idle_hook() -> Option<IdleHook> {
    HOOK.get().copied()
}

/// The hook of every test in this process, since only the first one set has an effect.
#[cfg(test)]
pub(crate) mod testing {
    use std::sync::{Mutex, RwLock};
    use std::thread::ThreadId;
    use std::time::{Duration, Instant};

    pub(crate) const AFTER: Duration = Duration::from_millis(50);
    static CALLS: Mutex<Vec<(ThreadId, Instant)>> = Mutex::new(Vec::new());
    /// A call returns only while nobody holds this for writing.
    pub(crate) static GATE: RwLock<()> = RwLock::new(());
    /// Held by a test that closes `GATE`, and by one that needs calls to return at once.
    #[cfg(target_os = "linux")]
    pub(crate) static GATE_USER: Mutex<()> = Mutex::new(());

    pub(crate) fn install() {
        super::set_idle_hook(AFTER, || {
            let call = (std::thread::current().id(), Instant::now());
            CALLS.lock().unwrap().push(call);
            drop(GATE.read().unwrap());
        });
    }

    /// When `thread` called the hook.
    pub(crate) fn calls_of(thread: ThreadId) -> Vec<Instant> {
        let calls = CALLS.lock().unwrap();
        let of_thread = calls.iter().filter(|(id, _)| *id == thread);
        of_thread.map(|(_, at)| *at).collect()
    }

    pub(crate) fn wait_for(what: &str, done: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !done() {
            assert!(Instant::now() < deadline, "timed out: {what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}
