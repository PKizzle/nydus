// Copyright (C) 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: (Apache-2.0 AND BSD-3-Clause)

//! Image source detection and handling.
//!
//! Supports referrer-based detection, OCI image encryption, and
//! direct RAFS bootstrap loading.

pub mod encryption;
pub mod labels;
pub mod referrer;
pub mod trust;

pub use labels::{
    CRI_IMAGE_REF, CRI_LAYER_DIGEST, LayerKind, NYDUS_BLOB_DIGEST, NYDUS_BLOB_SIZE,
    NYDUS_DATA_LAYER, NYDUS_FS_VERSION, NYDUS_META_LAYER, NYDUS_REF_LAYER, SNAPSHOT_DIFF_ID,
    TARGET_SNAPSHOT_REF, classify_layer, target_snapshot_ref, unsupported_fs_version,
};

/// Run `parse`, which reads an untrusted bootstrap, with its panics contained: a parser bug
/// fails this one parse, answered with `panicked()`, instead of aborting the process, which
/// kubelet's retry of the same Prepare would abort again. `parse` must build nothing but local
/// state, so a panic leaves nothing half-updated behind.
pub(crate) fn contain_parse<T, E>(
    parse: impl FnOnce() -> Result<T, E>,
    panicked: impl FnOnce() -> E,
) -> Result<T, E> {
    nydus_utils::panic_policy::contain(|| {
        #[cfg(test)]
        tests::maybe_panic();
        parse()
    })
    .unwrap_or_else(|_| Err(panicked()))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::cell::Cell;

    thread_local! {
        static PANIC_AT: Cell<u32> = const { Cell::new(0) };
    }

    /// Make the `nth` (from 1) next [`super::contain_parse`] on this thread panic.
    pub(crate) fn panic_at_parse(nth: u32) {
        PANIC_AT.with(|p| p.set(nth));
    }

    pub(super) fn maybe_panic() {
        let nth = PANIC_AT.with(|p| p.get());
        if nth > 0 {
            PANIC_AT.with(|p| p.set(nth - 1));
            assert!(nth != 1, "injected bootstrap parser panic");
        }
    }

    #[test]
    fn a_parser_panic_fails_only_that_parse() {
        panic_at_parse(1);
        let parsed: Result<(), &str> = super::contain_parse(|| Ok(()), || "panicked");
        assert_eq!(parsed, Err("panicked"));
        assert_eq!(
            super::contain_parse(|| Ok::<_, &str>(7), || "panicked"),
            Ok(7)
        );
    }
}
