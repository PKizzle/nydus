// Copyright (C) 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: (Apache-2.0 AND BSD-3-Clause)

//! Label and snapshot-key helpers used by the overlay engine.

use crate::source::CRI_IMAGE_REF;
use anyhow::{Result, bail};
use std::collections::HashMap;

/// User-namespace UID mapping CRI sets on a container's snapshot
/// (containerd `snapshots.LabelSnapshotUIDMapping`).
pub const UID_MAPPING: &str = "containerd.io/snapshot/uidmapping";
/// The GID counterpart of [`UID_MAPPING`].
pub const GID_MAPPING: &str = "containerd.io/snapshot/gidmapping";

/// The ID mapping of a snapshot for a user-namespaced container, from its
/// [`UID_MAPPING`] and [`GID_MAPPING`] labels: `ctr:host:size` ranges joined
/// by `,`, as containerd's `userns.IDMap.Marshal` writes them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdMap {
    uidmap: String,
    gidmap: String,
    root: (u32, u32),
}

impl IdMap {
    /// The mapping in `labels`, `None` when neither label is set. Both labels
    /// become mount options containerd hands to its own parser, so anything
    /// but well-formed ranges that map container ID 0 is refused.
    pub fn from_labels(labels: &HashMap<String, String>) -> Result<Option<Self>> {
        let (uidmap, gidmap) = match (labels.get(UID_MAPPING), labels.get(GID_MAPPING)) {
            (None, None) => return Ok(None),
            (Some(uidmap), Some(gidmap)) => (uidmap, gidmap),
            // containerd idmaps a mount only when both are given.
            _ => bail!("{UID_MAPPING} and {GID_MAPPING} must be set together"),
        };
        let root = (root_of(UID_MAPPING, uidmap)?, root_of(GID_MAPPING, gidmap)?);
        Ok(Some(Self {
            uidmap: uidmap.clone(),
            gidmap: gidmap.clone(),
            root,
        }))
    }

    /// Host `(uid, gid)` of the container's root, which must own a
    /// container's writable directory.
    pub fn root_pair(&self) -> (u32, u32) {
        self.root
    }

    /// The `uidmap=`/`gidmap=` options containerd idmaps a mount by, as two
    /// options: containerd does not split options on `,`, and the values hold
    /// commas.
    pub fn mount_options(&self) -> [String; 2] {
        [
            format!("uidmap={}", self.uidmap),
            format!("gidmap={}", self.gidmap),
        ]
    }
}

/// Validate a mapping label and return the host ID container ID 0 maps to.
fn root_of(label: &str, value: &str) -> Result<u32> {
    let mut root = None;
    for range in value.split(',') {
        let fields: Vec<u32> = range
            .split(':')
            .map(|f| {
                if f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()) {
                    None
                } else {
                    f.parse().ok()
                }
            })
            .collect::<Option<_>>()
            .unwrap_or_default();
        let [ctr, host, size] = fields[..] else {
            bail!("{label}: malformed range {range:?} in {value:?}");
        };
        // u32::MAX is the kernel's invalid ID and may not fall in a range.
        if size == 0
            || ctr.checked_add(size).is_none_or(|end| end == u32::MAX)
            || host.checked_add(size).is_none_or(|end| end == u32::MAX)
        {
            bail!("{label}: invalid range {range:?}");
        }
        if ctr == 0 {
            root = Some(host);
        }
    }
    root.ok_or_else(|| anyhow::anyhow!("{label}: no range maps container ID 0 in {value:?}"))
}

pub(super) fn normalize_parent(parent: &str) -> Option<&str> {
    if parent.is_empty() {
        None
    } else {
        Some(parent)
    }
}

pub(super) fn image_ref(labels: &HashMap<String, String>) -> Option<&str> {
    labels.get(CRI_IMAGE_REF).map(|value| value.as_str())
}

/// A stored snapshot row may carry an `image_ref` left over from an earlier
/// (buggy) snapshotter version that wrote a bare digest like
/// `sha256:abc…` instead of a real image reference. Reject those so the
/// daemon supervisor never tries to build a registry URL from a digest.
pub(super) fn is_image_ref_like(s: &str) -> bool {
    !s.is_empty() && !s.starts_with("sha256:") && !s.starts_with("sha512:")
}

/// Extract the bootstrap layer digest (`sha256:…`) from a snapshot key whose
/// format is `<namespace>/<id>/<digest>`, e.g. the bootstrap snapshot key
/// committed by containerd at image pull time.
pub(super) fn bootstrap_digest_from_key(key: &str) -> Option<&str> {
    let last = key.rsplit('/').next()?;
    if last.starts_with("sha256:") || last.starts_with("sha512:") {
        Some(last)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn idmap(uid: &str, gid: &str) -> Result<Option<IdMap>> {
        IdMap::from_labels(&HashMap::from([
            (UID_MAPPING.to_string(), uid.to_string()),
            (GID_MAPPING.to_string(), gid.to_string()),
        ]))
    }

    #[test]
    fn idmap_parses_single_and_multi_range_labels() {
        let map = idmap("0:100000:65536", "0:200000:65536").unwrap().unwrap();
        assert_eq!(map.root_pair(), (100000, 200000));
        assert_eq!(
            map.mount_options(),
            ["uidmap=0:100000:65536", "gidmap=0:200000:65536"]
        );

        let map = idmap("1:300001:999,0:300000:1", "0:300000:1000")
            .unwrap()
            .unwrap();
        assert_eq!(map.root_pair(), (300000, 300000));
        assert_eq!(map.mount_options()[0], "uidmap=1:300001:999,0:300000:1");
    }

    #[test]
    fn idmap_is_none_without_labels() {
        assert_eq!(IdMap::from_labels(&HashMap::new()).unwrap(), None);
    }

    #[test]
    fn idmap_refuses_malformed_labels() {
        for (uid, gid) in [
            ("0:100000:0", "0:100000:65536"),        // zero size
            ("1:100000:65536", "0:100000:65536"),    // no container root
            ("0:100000:65536", ""),                  // empty
            ("0:100000", "0:100000:65536"),          // two fields
            ("0:100000:65536:1", "0:100000:65536"),  // four fields
            ("0:-1:65536", "0:100000:65536"),        // sign
            ("0:+1:65536", "0:100000:65536"),        // sign
            ("0: 1:65536", "0:100000:65536"),        // space
            ("0:100000:65536,", "0:100000:65536"),   // trailing comma
            ("0:100000:65536,rw", "0:100000:65536"), // option injection
            ("0:4294967295:1", "0:100000:65536"),    // invalid host ID
            ("0:4294967290:10", "0:100000:65536"),   // overflow
            ("0:99999999999:1", "0:100000:65536"),   // out of u32
        ] {
            assert!(idmap(uid, gid).is_err(), "{uid:?} {gid:?} must be refused");
        }
        let only_uid = HashMap::from([(UID_MAPPING.to_string(), "0:1:1".to_string())]);
        assert!(IdMap::from_labels(&only_uid).is_err());
    }

    #[test]
    fn image_ref_like_rejects_bare_digests() {
        assert!(!is_image_ref_like(""));
        assert!(!is_image_ref_like("sha256:abc"));
        assert!(!is_image_ref_like("sha512:def"));
        assert!(is_image_ref_like("registry.example.com/ns/app:tag"));
    }

    #[test]
    fn bootstrap_digest_from_key_uses_last_path_component() {
        assert_eq!(
            bootstrap_digest_from_key("k8s.io/123/sha256:deadbeef"),
            Some("sha256:deadbeef")
        );
        assert_eq!(bootstrap_digest_from_key("plain-key"), None);
    }

    #[test]
    fn empty_parent_normalizes_to_none() {
        assert_eq!(normalize_parent(""), None);
        assert_eq!(normalize_parent("parent"), Some("parent"));
    }
}
