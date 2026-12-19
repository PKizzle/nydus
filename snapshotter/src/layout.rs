// Copyright (C) 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: (Apache-2.0 AND BSD-3-Clause)

//! Paths of the snapshotter's on-disk tree.

use std::path::Path;

/// The `<root>/auto-accel/<slug>` work dir of an auto-accel stage bootstrap
/// (`<root>/auto-accel/<slug>/stage/bootstrap`), decided from the path alone.
pub fn accel_work_dir(bootstrap: &Path) -> Option<&Path> {
    if bootstrap.file_name()? != "bootstrap" {
        return None;
    }
    let stage = bootstrap
        .parent()
        .filter(|p| p.file_name() == Some("stage".as_ref()))?;
    let work_dir = stage.parent()?;
    work_dir
        .parent()
        .filter(|p| p.file_name() == Some("auto-accel".as_ref()))?;
    Some(work_dir)
}

/// The slug (`auto-accel/<slug>` dir name) of the work dir [`accel_work_dir`] finds.
pub fn accel_slug(bootstrap: &Path) -> Option<&str> {
    accel_work_dir(bootstrap)?.file_name()?.to_str()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accel_work_dir_takes_only_auto_accel_stage_bootstraps() {
        let cases = [
            (
                "/r/auto-accel/0123/stage/bootstrap",
                Some("/r/auto-accel/0123"),
            ),
            ("/r/daemons/0123/stage/bootstrap", None),
            ("/r/auto-accel/0123/stage/bootstrap.view-of", None),
            ("/r/auto-accel/0123/bootstrap", None),
            ("/r/auto-accel/stage/bootstrap", None),
            ("stage/bootstrap", None),
            ("/", None),
        ];
        for (bootstrap, want) in cases {
            assert_eq!(
                accel_work_dir(Path::new(bootstrap)),
                want.map(Path::new),
                "{bootstrap}"
            );
        }
        assert_eq!(
            accel_slug(Path::new("/r/auto-accel/0123/stage/bootstrap")),
            Some("0123")
        );
    }
}
