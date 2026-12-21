// Copyright (C) 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: (Apache-2.0 AND BSD-3-Clause)

//! Map the owners `nydusify commit` reads back into the container's view.
//!
//! Commit reads the upperdir and `--with-path` volumes from the host, so it
//! sees host IDs. A container in a user namespace (a `hostUsers: false` pod)
//! writes through that namespace: its root is some host UID like 100000, and
//! that is what lands on disk. Published as is, the image would hand every
//! file the container created to an unrelated user. Each owner is mapped back
//! through the container's `uid_map`/`gid_map` (host ID -> namespace ID), as
//! the kernel does when the container itself calls `stat(2)`. The IDs stored
//! inside xattrs are mapped too: POSIX ACL qualifiers and the root ID of a
//! v3 file capability.
//!
//! A host ID the maps do not cover fails the commit. The kernel shows such an
//! owner to the container as the overflow ID (65534), but nothing in the
//! container can create a file with an unmapped owner, so one in the upperdir
//! was put there from outside the container, and one on a `--with-path`
//! volume is a host file the volume was not idmapped for. Publishing it as 65534 would
//! bake "nobody" into the image, which is a real in-image owner too, and the
//! result could not be told apart from a deliberate one.
//!
//! A container without a user namespace has the identity map, and then
//! nothing is touched: the layer is byte for byte what it was without mapping.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use tar::Header;

/// One line of `/proc/<pid>/uid_map`, or one OCI `uidMappings` entry.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
pub struct IdRange {
    #[serde(rename = "containerID")]
    pub inside: u32,
    #[serde(rename = "hostID")]
    pub outside: u32,
    #[serde(rename = "size")]
    pub count: u32,
}

/// The single range the initial user namespace maps itself with.
const IDENTITY: IdRange = IdRange {
    inside: 0,
    outside: 0,
    count: u32::MAX,
};

/// A container's UID and GID maps.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IdMaps {
    pub uid: Vec<IdRange>,
    pub gid: Vec<IdRange>,
}

/// `security.capability` layout (`struct vfs_cap_data`, linux/capability.h).
const VFS_CAP_REVISION_MASK: u32 = 0xFF00_0000;
const VFS_CAP_REVISION_2: u32 = 0x0200_0000;
const VFS_CAP_REVISION_3: u32 = 0x0300_0000;
const XATTR_CAPS_SZ_2: usize = 20;
const XATTR_CAPS_SZ_3: usize = 24;

/// POSIX ACL xattr layout (linux/posix_acl_xattr.h): a version word, then
/// `{ le16 tag, le16 perm, le32 id }` entries.
const POSIX_ACL_XATTR_VERSION: u32 = 0x0002;
const ACL_HEADER_SZ: usize = 4;
const ACL_ENTRY_SZ: usize = 8;
const ACL_USER: u16 = 0x02;
const ACL_GROUP: u16 = 0x08;

const PAX_CAPABILITY: &str = "SCHILY.xattr.security.capability";
const PAX_ACLS: [&str; 2] = [
    "SCHILY.xattr.system.posix_acl_access",
    "SCHILY.xattr.system.posix_acl_default",
];

impl IdMaps {
    /// No user namespace: every ID is itself.
    pub fn identity() -> Self {
        IdMaps {
            uid: vec![IDENTITY],
            gid: vec![IDENTITY],
        }
    }

    pub fn is_identity(&self) -> bool {
        self.uid == [IDENTITY] && self.gid == [IDENTITY]
    }

    /// The maps of a running process, as this process sees them.
    pub fn of_process(pid: u32) -> Result<Self> {
        let proc = format!("/proc/{pid}");
        // A map lists outside IDs relative to the reader's namespace, except
        // that a reader in the same namespace sees the parent's view. The IDs
        // this process reads from disk are already in that namespace then.
        let ns = |p: &str| fs::metadata(format!("{p}/ns/user")).map(|m| (m.dev(), m.ino()));
        if ns(&proc).with_context(|| format!("read the user namespace of pid {pid}"))?
            == ns("/proc/self").context("read this process's user namespace")?
        {
            return Ok(Self::identity());
        }
        let read = |name: &str| -> Result<Vec<IdRange>> {
            let path = format!("{proc}/{name}");
            let text = fs::read_to_string(&path).with_context(|| format!("read {path}"))?;
            parse_proc_map(&text).with_context(|| format!("parse {path}"))
        };
        Ok(IdMaps {
            uid: read("uid_map")?,
            gid: read("gid_map")?,
        })
    }

    /// Rewrite the header's owner into the container's view.
    pub fn map_owner(&self, header: &mut Header, rel: &Path) -> Result<()> {
        if self.is_identity() {
            return Ok(());
        }
        let what = |id: &str| format!("{id} of {}", rel.display());
        let uid = header.uid().with_context(|| what("uid"))?;
        let gid = header.gid().with_context(|| what("gid"))?;
        header.set_uid(
            map_id(&self.uid, uid, "uid")
                .with_context(|| what("owner"))?
                .into(),
        );
        header.set_gid(
            map_id(&self.gid, gid, "gid")
                .with_context(|| what("group"))?
                .into(),
        );
        Ok(())
    }

    /// Rewrite the IDs held in `xattrs` (PAX records keyed
    /// `SCHILY.xattr.<name>`) into the container's view.
    pub fn map_xattrs(&self, xattrs: &mut BTreeMap<String, Vec<u8>>, rel: &Path) -> Result<()> {
        if self.is_identity() {
            return Ok(());
        }
        let what = |key: &str| format!("{key} of {}", rel.display());
        if let Some(caps) = xattrs.get_mut(PAX_CAPABILITY) {
            map_capability(&self.uid, caps).with_context(|| what("security.capability"))?;
        }
        for key in PAX_ACLS {
            if let Some(acl) = xattrs.get_mut(key) {
                map_acl(self, acl).with_context(|| what(key))?;
            }
        }
        Ok(())
    }
}

/// Parse `uid_map`/`gid_map`: `<inside> <outside> <count>` per line.
fn parse_proc_map(text: &str) -> Result<Vec<IdRange>> {
    let ranges = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|line| {
            let fields: Vec<u32> = line
                .split_whitespace()
                .map(str::parse)
                .collect::<std::result::Result<_, _>>()
                .with_context(|| format!("non-numeric map line {line:?}"))?;
            match fields[..] {
                [inside, outside, count] => Ok(IdRange {
                    inside,
                    outside,
                    count,
                }),
                _ => bail!("map line {line:?} does not have three fields"),
            }
        })
        .collect::<Result<Vec<_>>>()?;
    if ranges.is_empty() {
        // An unwritten map maps nothing: the process could not have written
        // a single file.
        bail!("the map is empty");
    }
    Ok(ranges)
}

/// Map a host ID to the namespace ID the ranges give it.
fn map_id(ranges: &[IdRange], host: u64, kind: &str) -> Result<u32> {
    let mapped = u32::try_from(host).ok().and_then(|host| {
        ranges.iter().find_map(|r| {
            let offset = host.checked_sub(r.outside)?;
            (offset < r.count)
                .then(|| r.inside.checked_add(offset))
                .flatten()
        })
    });
    mapped.with_context(|| {
        format!(
            "host {kind} {host} is outside the container's user namespace ({}); only the \
             container's own IDs can be committed",
            ranges
                .iter()
                .map(|r| format!("{} {} {}", r.inside, r.outside, r.count))
                .collect::<Vec<_>>()
                .join(", ")
        )
    })
}

/// A v3 capability carries the host UID of the namespace root it is valid
/// for. Mapped to namespace root it becomes a v2 one, valid in any namespace,
/// which is what the kernel returns to a reader inside the namespace.
fn map_capability(uids: &[IdRange], caps: &mut Vec<u8>) -> Result<()> {
    let Some(magic) = caps.get(..4).map(le32) else {
        return Ok(());
    };
    if magic & VFS_CAP_REVISION_MASK != VFS_CAP_REVISION_3 || caps.len() != XATTR_CAPS_SZ_3 {
        return Ok(());
    }
    let root = map_id(
        uids,
        le32(&caps[XATTR_CAPS_SZ_2..]).into(),
        "capability root uid",
    )?;
    if root == 0 {
        caps.truncate(XATTR_CAPS_SZ_2);
        let v2 = (magic & !VFS_CAP_REVISION_MASK) | VFS_CAP_REVISION_2;
        caps[..4].copy_from_slice(&v2.to_le_bytes());
    } else {
        caps[XATTR_CAPS_SZ_2..].copy_from_slice(&root.to_le_bytes());
    }
    Ok(())
}

/// Map the qualifier of every named-user and named-group ACL entry.
fn map_acl(maps: &IdMaps, acl: &mut [u8]) -> Result<()> {
    if acl.len() < ACL_HEADER_SZ
        || le32(acl) != POSIX_ACL_XATTR_VERSION
        || !(acl.len() - ACL_HEADER_SZ).is_multiple_of(ACL_ENTRY_SZ)
    {
        bail!("malformed POSIX ACL ({} bytes)", acl.len());
    }
    for entry in acl[ACL_HEADER_SZ..].chunks_exact_mut(ACL_ENTRY_SZ) {
        let (ranges, kind) = match u16::from_le_bytes([entry[0], entry[1]]) {
            ACL_USER => (&maps.uid, "ACL uid"),
            ACL_GROUP => (&maps.gid, "ACL gid"),
            _ => continue,
        };
        let id = map_id(ranges, le32(&entry[4..]).into(), kind)?;
        entry[4..].copy_from_slice(&id.to_le_bytes());
    }
    Ok(())
}

fn le32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes[..4].try_into().expect("four bytes"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn range(inside: u32, outside: u32, count: u32) -> IdRange {
        IdRange {
            inside,
            outside,
            count,
        }
    }

    /// The single range a Kubernetes `hostUsers: false` pod gets.
    fn pod() -> IdMaps {
        let r = vec![range(0, 100_000, 65_536)];
        IdMaps {
            uid: r.clone(),
            gid: r,
        }
    }

    fn header(uid: u64, gid: u64) -> Header {
        let mut h = Header::new_gnu();
        h.set_uid(uid);
        h.set_gid(gid);
        h
    }

    #[test]
    fn parses_proc_maps_and_recognises_the_identity_map() {
        let identity = parse_proc_map("         0          0 4294967295\n").unwrap();
        assert_eq!(identity, [IDENTITY]);
        assert!(
            IdMaps {
                uid: identity.clone(),
                gid: identity
            }
            .is_identity()
        );
        assert_eq!(
            parse_proc_map("0 100000 1000\n1000 1000 1\n").unwrap(),
            [range(0, 100_000, 1000), range(1000, 1000, 1)]
        );
        assert!(parse_proc_map("").is_err());
        assert!(parse_proc_map("0 100000\n").is_err());
        assert!(parse_proc_map("0 x 1\n").is_err());
    }

    #[test]
    fn the_identity_map_leaves_everything_untouched() {
        let mut h = header(100_000, 4_000_000_000);
        let before = h.as_bytes().to_vec();
        // A v3 capability would be rewritten by any non-identity map.
        let mut caps = vec![0u8; XATTR_CAPS_SZ_3];
        caps[..4].copy_from_slice(&VFS_CAP_REVISION_3.to_le_bytes());
        let mut xattrs = BTreeMap::from([(PAX_CAPABILITY.to_string(), caps.clone())]);

        let identity = IdMaps::identity();
        identity.map_owner(&mut h, Path::new("f")).unwrap();
        identity.map_xattrs(&mut xattrs, Path::new("f")).unwrap();

        assert_eq!(h.as_bytes().to_vec(), before);
        assert_eq!(xattrs[PAX_CAPABILITY], caps);
    }

    #[test]
    fn a_shifted_range_maps_back_to_container_ids() {
        let maps = pod();
        let mut h = header(100_000, 100_000 + 65_535);
        maps.map_owner(&mut h, Path::new("f")).unwrap();
        assert_eq!((h.uid().unwrap(), h.gid().unwrap()), (0, 65_535));
    }

    #[test]
    fn several_ranges_are_each_mapped_with_their_own_offset() {
        let ranges = [
            range(0, 100_000, 1000),
            range(1000, 1000, 1),
            range(1001, 101_001, 64_535),
        ];
        assert_eq!(map_id(&ranges, 100_999, "uid").unwrap(), 999);
        assert_eq!(map_id(&ranges, 1000, "uid").unwrap(), 1000);
        assert_eq!(map_id(&ranges, 101_001, "uid").unwrap(), 1001);
        // Between the first range's end and the third range's start.
        assert!(map_id(&ranges, 101_000, "uid").is_err());
    }

    #[test]
    fn an_owner_outside_the_maps_fails_naming_the_path_and_id() {
        let maps = pod();
        for (uid, gid) in [
            (0, 100_000),
            (100_000, 100_000 + 65_536),
            (u64::MAX, 100_000),
        ] {
            let err = maps
                .map_owner(&mut header(uid, gid), Path::new("etc/x"))
                .unwrap_err();
            let msg = format!("{err:#}");
            assert!(msg.contains("etc/x"), "{msg}");
            assert!(
                msg.contains("outside the container's user namespace"),
                "{msg}"
            );
        }
    }

    #[test]
    fn acl_qualifiers_are_mapped_and_other_entries_kept() {
        let entry = |tag: u16, id: u32| {
            let mut e = tag.to_le_bytes().to_vec();
            e.extend_from_slice(&7u16.to_le_bytes());
            e.extend_from_slice(&id.to_le_bytes());
            e
        };
        let acl = |user: u32, group: u32| {
            let mut a = POSIX_ACL_XATTR_VERSION.to_le_bytes().to_vec();
            a.extend(entry(0x01, u32::MAX)); // ACL_USER_OBJ
            a.extend(entry(ACL_USER, user));
            a.extend(entry(ACL_GROUP, group));
            a
        };
        let key = PAX_ACLS[0].to_string();
        let mut xattrs = BTreeMap::from([(key.clone(), acl(100_033, 100_044))]);

        pod().map_xattrs(&mut xattrs, Path::new("f")).unwrap();
        assert_eq!(xattrs[&key], acl(33, 44));

        let mut outside = BTreeMap::from([(key.clone(), acl(33, 100_044))]);
        assert!(pod().map_xattrs(&mut outside, Path::new("f")).is_err());
        let mut truncated = BTreeMap::from([(key, vec![2, 0, 0, 0, 1])]);
        assert!(pod().map_xattrs(&mut truncated, Path::new("f")).is_err());
    }

    #[test]
    fn a_v3_capability_for_the_namespace_root_becomes_v2() {
        let v3 = |root: u32| {
            let mut c = (VFS_CAP_REVISION_3 | 1).to_le_bytes().to_vec();
            c.extend((1u8..=16).collect::<Vec<_>>());
            c.extend_from_slice(&root.to_le_bytes());
            c
        };
        let mut xattrs = BTreeMap::from([(PAX_CAPABILITY.to_string(), v3(100_000))]);
        pod().map_xattrs(&mut xattrs, Path::new("f")).unwrap();
        let mut v2 = (VFS_CAP_REVISION_2 | 1).to_le_bytes().to_vec();
        v2.extend((1u8..=16).collect::<Vec<_>>());
        assert_eq!(xattrs[PAX_CAPABILITY], v2);

        // Rooted at another namespace ID: stays v3, root ID mapped.
        let mut xattrs = BTreeMap::from([(PAX_CAPABILITY.to_string(), v3(100_005))]);
        pod().map_xattrs(&mut xattrs, Path::new("f")).unwrap();
        assert_eq!(xattrs[PAX_CAPABILITY], v3(5));

        // A v2 capability holds no ID.
        let mut xattrs = BTreeMap::from([(PAX_CAPABILITY.to_string(), v2.clone())]);
        pod().map_xattrs(&mut xattrs, Path::new("f")).unwrap();
        assert_eq!(xattrs[PAX_CAPABILITY], v2);
    }

    #[test]
    fn reads_the_maps_of_a_process_in_this_namespace_as_identity() {
        assert!(
            IdMaps::of_process(std::process::id())
                .unwrap()
                .is_identity()
        );
    }

    #[test]
    fn parses_oci_spec_mappings() {
        let r: Vec<IdRange> =
            serde_json::from_str(r#"[{"containerID":0,"hostID":100000,"size":65536}]"#).unwrap();
        assert_eq!(r, [range(0, 100_000, 65_536)]);
    }
}
