// Copyright 2020 Ant Group. All rights reserved.
// Copyright (C) 2020-2021 Alibaba Cloud. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

//! Fast message digest algorithms for Rafs and Nydus, including Blake3, SHA256 and
//! KangarooTwelve.

use std::convert::TryFrom;
use std::fmt;
use std::io::{Error, Read};
use std::str::FromStr;

use k12::{ExtendableOutput, Kt128, Update};
use sha2::Sha256;
use sha2::digest::Digest;

/// Size in bytes of chunk digest value.
pub const RAFS_DIGEST_LENGTH: usize = 32;

/// Type alias for digest data.
pub type DigestData = [u8; RAFS_DIGEST_LENGTH];

/// A string that is not a digest's hex form.
#[derive(Debug, thiserror::Error)]
#[error("{0:?} is not a {RAFS_DIGEST_LENGTH}-byte hex digest")]
pub struct InvalidDigestString(pub String);

#[repr(u32)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Algorithm {
    #[default]
    Blake3 = 0,
    Sha256 = 1,
    /// KT128 of RFC 9861 with an empty customization string and 32 bytes of output.
    KangarooTwelve = 2,
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{:?}", self)
    }
}

impl FromStr for Algorithm {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "blake3" => Ok(Self::Blake3),
            "sha256" => Ok(Self::Sha256),
            "kangarootwelve" => Ok(Self::KangarooTwelve),
            _ => Err(Error::new(
                std::io::ErrorKind::InvalidInput,
                "digest algorithm should be blake3, sha256 or kangarootwelve",
            )),
        }
    }
}

impl TryFrom<u32> for Algorithm {
    type Error = ();

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        if value == Algorithm::Sha256 as u32 {
            Ok(Algorithm::Sha256)
        } else if value == Algorithm::Blake3 as u32 {
            Ok(Algorithm::Blake3)
        } else if value == Algorithm::KangarooTwelve as u32 {
            Ok(Algorithm::KangarooTwelve)
        } else {
            Err(())
        }
    }
}

impl TryFrom<u64> for Algorithm {
    type Error = ();

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        if value == Algorithm::Sha256 as u64 {
            Ok(Algorithm::Sha256)
        } else if value == Algorithm::Blake3 as u64 {
            Ok(Algorithm::Blake3)
        } else if value == Algorithm::KangarooTwelve as u64 {
            Ok(Algorithm::KangarooTwelve)
        } else {
            Err(())
        }
    }
}

pub trait DigestHasher {
    fn digest_update(&mut self, buf: &[u8]);
    fn digest_finalize(self) -> RafsDigest;
}

/// Fast message digest algorithm.
///
/// The size of Hasher struct is a little big, say
/// blake3::Hasher: 1912 bytes
/// Sha256: 112 bytes
/// Kt128: 432 bytes
/// RafsDigestHasher: 1920
///
/// So we should avoid any unnecessary clone() operation. Add we prefer allocation on stack
/// instead of allocation on heap.
///
/// If allocating memory for blake3::Hasher is preferred over using the stack, please try:
/// Blake3(Box<blake3::Hasher>). But be careful, this will cause one extra memory allocation/free
/// for each digest.
#[derive(Clone, Debug)]
pub enum RafsDigestHasher {
    Blake3(Box<blake3::Hasher>),
    Sha256(Sha256),
    KangarooTwelve(Box<Kt128>),
}

impl DigestHasher for RafsDigestHasher {
    fn digest_update(&mut self, buf: &[u8]) {
        match self {
            RafsDigestHasher::Blake3(hasher) => {
                hasher.update(buf);
            }
            RafsDigestHasher::Sha256(hasher) => {
                Digest::update(hasher, buf);
            }
            RafsDigestHasher::KangarooTwelve(hasher) => {
                hasher.update(buf);
            }
        }
    }

    fn digest_finalize(self) -> RafsDigest {
        let data = match self {
            RafsDigestHasher::Blake3(hasher) => hasher.finalize().into(),
            RafsDigestHasher::Sha256(hasher) => hasher.finalize().into(),
            RafsDigestHasher::KangarooTwelve(hasher) => return hasher.digest_finalize(),
        };

        RafsDigest { data }
    }
}

impl DigestHasher for blake3::Hasher {
    fn digest_update(&mut self, buf: &[u8]) {
        self.update(buf);
    }

    fn digest_finalize(self) -> RafsDigest {
        RafsDigest {
            data: self.finalize().into(),
        }
    }
}

impl DigestHasher for Sha256 {
    fn digest_update(&mut self, buf: &[u8]) {
        Digest::update(self, buf);
    }

    fn digest_finalize(self) -> RafsDigest {
        RafsDigest {
            data: self.finalize().into(),
        }
    }
}

impl DigestHasher for Kt128 {
    fn digest_update(&mut self, buf: &[u8]) {
        self.update(buf);
    }

    fn digest_finalize(self) -> RafsDigest {
        let mut data = DigestData::default();
        self.finalize_xof_into(&mut data);
        RafsDigest { data }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Hash, PartialEq, Eq, Debug, Default, Ord, PartialOrd)]
pub struct RafsDigest {
    pub data: DigestData,
}

impl RafsDigest {
    pub fn from_buf(buf: &[u8], algorithm: Algorithm) -> Self {
        let data: DigestData = match algorithm {
            Algorithm::Blake3 => blake3::hash(buf).into(),
            Algorithm::Sha256 => {
                let mut hasher = Sha256::new();
                Digest::update(&mut hasher, buf);
                hasher.finalize().into()
            }
            Algorithm::KangarooTwelve => {
                let mut hasher = Kt128::default();
                hasher.update(buf);
                return hasher.digest_finalize();
            }
        };

        RafsDigest { data }
    }

    /// Compute message digest with the given algorithm by read data from the reader.
    pub fn from_reader<R: Read>(reader: &mut R, algorithm: Algorithm) -> std::io::Result<Self> {
        let mut digester = Self::hasher(algorithm);
        let mut buf = vec![0u8; 16384];
        loop {
            let sz = reader.read(&mut buf)?;
            if sz == 0 {
                return Ok(digester.digest_finalize());
            }
            digester.digest_update(&buf[..sz]);
        }
    }

    /// Parse a digest from the hex form `String::from` prints.
    pub fn from_string(input: &str) -> Result<Self, InvalidDigestString> {
        let invalid = || InvalidDigestString(input.to_string());
        if input.len() != RAFS_DIGEST_LENGTH * 2 {
            return Err(invalid());
        }
        let mut digest = RafsDigest::default();
        for (byte, pair) in digest.data.iter_mut().zip(input.as_bytes().chunks(2)) {
            let pair = std::str::from_utf8(pair).map_err(|_| invalid())?;
            *byte = u8::from_str_radix(pair, 16).map_err(|_| invalid())?;
        }
        Ok(digest)
    }

    pub fn hasher(algorithm: Algorithm) -> RafsDigestHasher {
        match algorithm {
            Algorithm::Blake3 => RafsDigestHasher::Blake3(Box::new(blake3::Hasher::new())),
            Algorithm::Sha256 => RafsDigestHasher::Sha256(Sha256::new()),
            Algorithm::KangarooTwelve => RafsDigestHasher::KangarooTwelve(Box::default()),
        }
    }
}

impl From<DigestData> for RafsDigest {
    fn from(data: DigestData) -> Self {
        Self { data }
    }
}

impl From<&DigestData> for &RafsDigest {
    fn from(data: &DigestData) -> Self {
        // SAFETY: `RafsDigest` is `#[repr(C)]` with `DigestData` as its only field, so both have
        // the same size, alignment and layout, and the reference keeps the borrow of `data`.
        unsafe { &*(data as *const DigestData as *const u8 as *const RafsDigest) }
    }
}

impl AsRef<[u8]> for RafsDigest {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

impl fmt::Display for RafsDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for c in &self.data {
            write!(f, "{:02x}", c)?;
        }
        Ok(())
    }
}

impl From<RafsDigest> for String {
    fn from(d: RafsDigest) -> Self {
        format!("{}", d)
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_algorithm() {
        assert_eq!(Algorithm::from_str("blake3").unwrap(), Algorithm::Blake3);
        assert_eq!(Algorithm::from_str("sha256").unwrap(), Algorithm::Sha256);
        assert_eq!(
            Algorithm::from_str("kangarootwelve").unwrap(),
            Algorithm::KangarooTwelve
        );
        Algorithm::from_str("Blake3").unwrap_err();
        Algorithm::from_str("SHA256").unwrap_err();
    }

    #[test]
    fn test_hash_from_buf() {
        let text = b"The quick brown fox jumps over the lazy dog";

        let blake3 = RafsDigest::from_buf(text, Algorithm::Blake3);
        let str: String = blake3.into();
        assert_eq!(
            str.as_bytes(),
            b"2f1514181aadccd913abd94cfa592701a5686ab23f8df1dff1b74710febc6d4a"
        );

        let sha256 = RafsDigest::from_buf(text, Algorithm::Sha256);
        let str: String = sha256.into();
        assert_eq!(
            str.as_bytes(),
            b"d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592"
        );
    }

    #[test]
    fn test_hasher() {
        let text = b"The quick brown fox jumps ";
        let text2 = b"over the lazy dog";

        let mut hasher = RafsDigest::hasher(Algorithm::Blake3);
        hasher.digest_update(text);
        hasher.digest_update(text2);
        let blake3 = hasher.digest_finalize();
        let str: String = blake3.into();
        assert_eq!(
            str.as_bytes(),
            b"2f1514181aadccd913abd94cfa592701a5686ab23f8df1dff1b74710febc6d4a"
        );

        let mut hasher = RafsDigest::hasher(Algorithm::Sha256);
        hasher.digest_update(text);
        hasher.digest_update(text2);
        let sha256 = hasher.digest_finalize();
        let str: String = sha256.into();
        assert_eq!(
            str.as_bytes(),
            b"d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592"
        );
    }

    #[test]
    fn test_try_from() {
        assert!(Algorithm::try_from(Algorithm::Sha256 as u32).is_ok());
        assert!(Algorithm::try_from(Algorithm::Blake3 as u32).is_ok());
        assert_eq!(Algorithm::try_from(2u32), Ok(Algorithm::KangarooTwelve));
        assert!(Algorithm::try_from(3u32).is_err());
        assert!(Algorithm::try_from(0xffff_abcd_u32).is_err());

        assert!(Algorithm::try_from(Algorithm::Sha256 as u64).is_ok());
        assert!(Algorithm::try_from(Algorithm::Blake3 as u64).is_ok());
        assert_eq!(Algorithm::try_from(2u64), Ok(Algorithm::KangarooTwelve));
        assert!(Algorithm::try_from(3u64).is_err());
        assert!(Algorithm::try_from(0xffff_abcd_u64).is_err());
    }

    /// KT128 test vectors of RFC 9861, appendix A.4: M = ptn(n), C empty, 32 bytes of output.
    /// 8192 bytes is where the hash turns from one node into a tree.
    #[test]
    fn kangarootwelve_matches_rfc_9861() {
        for (len, expected) in [
            (
                0,
                "1ac2d450fc3b4205d19da7bfca1b37513c0803577ac7167f06fe2ce1f0ef39e5",
            ),
            (
                1,
                "2bda92450e8b147f8a7cb629e784a058efca7cf7d8218e02d345dfaa65244a1f",
            ),
            (
                17,
                "6bf75fa2239198db4772e36478f8e19b0f371205f6a9a93a273f51df37122888",
            ),
            (
                289,
                "0c315ebcdedbf61426de7dcf8fb725d1e74675d7f5327a5067f367b108ecb67c",
            ),
            (
                4913,
                "cb552e2ec77d9910701d578b457ddf772c12e322e4ee7fe417f92c758f0d59d0",
            ),
            (
                8191,
                "1b577636f723643e990cc7d6a659837436fd6a103626600eb8301cd1dbe553d6",
            ),
            (
                8192,
                "48f256f6772f9edfb6a8b661ec92dc93b95ebd05a08a17b39ae3490870c926c3",
            ),
            (
                83521,
                "8701045e22205345ff4dda05555cbb5c3af1a771c2b89baef37db43d9998b9fe",
            ),
            (
                1419857,
                "844d610933b1b9963cbdeb5ae3b6b05cc7cbd67ceedf883eb678a0a8e0371682",
            ),
        ] {
            // Miri interprets every permutation.
            if cfg!(miri) && len > 83521 {
                continue;
            }
            // The RFC's ptn(): the bytes 00..FA repeated.
            let data: Vec<u8> = (0..=0xfau8).cycle().take(len).collect();
            let expected = RafsDigest::from_string(expected).unwrap();
            let algorithm = Algorithm::KangarooTwelve;
            assert_eq!(RafsDigest::from_buf(&data, algorithm), expected, "{len}");
            // In pieces that end on neither a node nor a read buffer.
            let mut hasher = RafsDigest::hasher(algorithm);
            data.chunks(5000).for_each(|c| hasher.digest_update(c));
            assert_eq!(hasher.digest_finalize(), expected, "{len} in pieces");
            let read = RafsDigest::from_reader(&mut Cursor::new(&data), algorithm).unwrap();
            assert_eq!(read, expected, "{len} from a reader");
        }
    }

    #[test]
    fn test_spec_hasher_new() {
        let text = b"The quick brown fox jumps ";
        let text2 = b"over the lazy dog";

        let mut hasher: blake3::Hasher = blake3::Hasher::new();
        hasher.digest_update(text);
        hasher.digest_update(text2);
        let blake3 = hasher.digest_finalize();
        let str: String = blake3.into();
        assert_eq!(
            str.as_bytes(),
            b"2f1514181aadccd913abd94cfa592701a5686ab23f8df1dff1b74710febc6d4a"
        );

        let mut hasher = RafsDigestHasher::Sha256(Sha256::new());
        hasher.digest_update(text);
        hasher.digest_update(text2);
        let sha256 = hasher.digest_finalize();
        let str: String = sha256.into();
        assert_eq!(
            str.as_bytes(),
            b"d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592"
        );
    }

    #[test]
    fn test_hash_from_reader_blake3() {
        let text = b"The quick brown fox jumps over the lazy dog";
        let mut reader = Cursor::new(text);

        let digest = RafsDigest::from_reader(&mut reader, Algorithm::Blake3).unwrap();
        let expected = RafsDigest::from_buf(text, Algorithm::Blake3);

        assert_eq!(digest, expected);
    }

    #[test]
    fn test_hash_from_reader_sha256() {
        let text = b"The quick brown fox jumps over the lazy dog";
        let mut reader = Cursor::new(text);

        let digest = RafsDigest::from_reader(&mut reader, Algorithm::Sha256).unwrap();
        let expected = RafsDigest::from_buf(text, Algorithm::Sha256);

        assert_eq!(digest, expected);
    }

    #[test]
    fn test_hash_from_string() {
        let text = b"The quick brown fox jumps over the lazy dog";
        let digest = RafsDigest::from_buf(text, Algorithm::Blake3);
        let hex = String::from(digest);

        assert_eq!(RafsDigest::from_string(&hex).unwrap(), digest);
    }

    #[test]
    fn from_string_rejects_malformed_hex() {
        let valid = String::from(RafsDigest::from_buf(b"x", Algorithm::Sha256));
        for bad in [
            "",
            "zz",
            "abc",
            &valid[..valid.len() - 2],
            &format!("{valid}00"),
            &format!("{}é", &valid[..valid.len() - 2]),
        ] {
            assert!(RafsDigest::from_string(bad).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn test_digest_as_ref() {
        let digest = RafsDigest::from_buf(b"hello", Algorithm::Blake3);

        assert_eq!(digest.as_ref(), &digest.data);
        assert_eq!(digest.as_ref().len(), RAFS_DIGEST_LENGTH);
    }

    #[test]
    fn test_algorithm_display() {
        assert_eq!(format!("{}", Algorithm::Blake3), "Blake3");
        assert_eq!(format!("{}", Algorithm::Sha256), "Sha256");
        assert_eq!(format!("{}", Algorithm::KangarooTwelve), "KangarooTwelve");
    }

    #[test]
    fn test_rafs_digest_try_from() {
        let text = b"The quick brown fox jumps over the lazy dog";

        let d1 = RafsDigest::from_buf(text, Algorithm::Blake3);
        let d2 = RafsDigest::from(d1.data);
        let s1: String = d1.into();
        let s2: String = d2.into();
        print!("{:?}", d1);
        assert_eq!(s1, s2);
        print!("{:?}, {:?}", Algorithm::Blake3, Algorithm::Sha256);
    }
}
