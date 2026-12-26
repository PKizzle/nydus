// Copyright (C) 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: (Apache-2.0 AND BSD-3-Clause)

//! What skipping containerd's unpack would save, measured without skipping it.
//!
//! Every unpack `Prepare` is timed to its `Commit` (layer fetch wait plus apply), and the time is
//! kept by the committed snapshot for [`RECENT`]. The first container-rootfs `Prepare` over a
//! chain takes that chain's recent unpack times: when it is served accelerated, the sidecar was
//! resolvable right after the pull, so a lazy commit could have skipped those unpacks, and they
//! are counted as candidates. Otherwise (no sidecar yet, as on the node that converts) they are
//! dropped.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::store::SnapshotStore;

/// How long a committed unpack waits for a rootfs `Prepare` over its chain.
const RECENT: Duration = Duration::from_secs(15 * 60);

#[derive(Default)]
struct State {
    /// Unpack `Prepare`s not committed yet, by active key.
    preparing: HashMap<String, Instant>,
    /// Committed unpacks, by snapshot name: how long each took and when it committed.
    committed: HashMap<String, (Duration, Instant)>,
}

static STATE: Mutex<Option<State>> = Mutex::new(None);
static CANDIDATE_MICROS: AtomicU64 = AtomicU64::new(0);
static CANDIDATE_BYTES: AtomicU64 = AtomicU64::new(0);
static CANDIDATE_IMAGES: AtomicU64 = AtomicU64::new(0);
static PREPARES_WITH_CRI_LABELS: AtomicU64 = AtomicU64::new(0);
static PREPARES_WITHOUT_CRI_LABELS: AtomicU64 = AtomicU64::new(0);

fn with_state<T>(f: impl FnOnce(&mut State) -> T) -> T {
    let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let state = guard.get_or_insert_with(State::default);
    let now = Instant::now();
    // Prepares never committed (a failed pull) age out too.
    state
        .preparing
        .retain(|_, at| now.duration_since(*at) < RECENT);
    state
        .committed
        .retain(|_, (_, at)| now.duration_since(*at) < RECENT);
    f(state)
}

/// An unpack `Prepare` of `key` started; `cri_labels` tells whether CRI's image annotations
/// came with it.
pub fn unpack_prepared(key: &str, cri_labels: bool) {
    if cri_labels {
        &PREPARES_WITH_CRI_LABELS
    } else {
        &PREPARES_WITHOUT_CRI_LABELS
    }
    .fetch_add(1, Ordering::Relaxed);
    with_state(|s| s.preparing.insert(key.to_string(), Instant::now()));
}

/// `key` was committed as `name`.
pub fn committed(name: &str, key: &str) {
    with_state(|s| {
        if let Some(at) = s.preparing.remove(key) {
            s.committed
                .insert(name.to_string(), (at.elapsed(), Instant::now()));
        }
    });
}

/// Take the recent unpacks of the chain ending at `parent`: the total time and the snapshots.
pub fn take_chain(store: &SnapshotStore, parent: &str) -> (Duration, Vec<String>) {
    let mut chain = Vec::new();
    let mut next = (!parent.is_empty()).then(|| parent.to_string());
    while let Some(key) = next {
        next = store.stat(&key).ok().and_then(|info| info.parent);
        chain.push(key);
    }
    with_state(|s| {
        let mut total = Duration::ZERO;
        let mut keys = Vec::new();
        for key in chain {
            if let Some((took, _)) = s.committed.remove(&key) {
                total += took;
                keys.push(key);
            }
        }
        (total, keys)
    })
}

/// Count unpacks of one image that a lazy commit could have skipped.
pub fn add_candidate(took: Duration, bytes: u64) {
    CANDIDATE_IMAGES.fetch_add(1, Ordering::Relaxed);
    CANDIDATE_MICROS.fetch_add(took.as_micros() as u64, Ordering::Relaxed);
    CANDIDATE_BYTES.fetch_add(bytes, Ordering::Relaxed);
}

/// The counters as rendered: candidate images, seconds and bytes, and unpack prepares with and
/// without CRI labels.
pub struct Counts {
    pub images: u64,
    pub seconds: f64,
    pub bytes: u64,
    pub with_cri_labels: u64,
    pub without_cri_labels: u64,
}

pub fn counts() -> Counts {
    Counts {
        images: CANDIDATE_IMAGES.load(Ordering::Relaxed),
        seconds: CANDIDATE_MICROS.load(Ordering::Relaxed) as f64 / 1e6,
        bytes: CANDIDATE_BYTES.load(Ordering::Relaxed),
        with_cri_labels: PREPARES_WITH_CRI_LABELS.load(Ordering::Relaxed),
        without_cri_labels: PREPARES_WITHOUT_CRI_LABELS.load(Ordering::Relaxed),
    }
}
