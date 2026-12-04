//! The AOS upload-pack container format (`AOSP`).
//!
//! An upload pack bundles the NAR exports for several store paths into
//! one self-describing blob, so a whole closure can be shipped to the
//! cache server in a single request. The format is a fixed header
//! (magic, version, entry count), a sequence of `(store hash, NAR
//! length, NAR bytes)` entries, and a trailing SHA-256 digest of
//! everything before it for integrity checking. See [`create_pack`] for
//! the exact byte layout.

use anyhow::{Context as _, Result, ensure};
use sha2::{Digest, Sha256};

/// A store path to be included in an upload pack.
pub struct PackPath {
    /// 32-character ASCII store hash (e.g. the hash portion of a Nix store path).
    pub hash: String,
    /// NAR export data for this path.
    pub nar_data: Vec<u8>,
}

/// Serialises a list of store paths into a single `AOSP` pack.
///
/// Wire format:
/// - `AOSP` magic (4 bytes)
/// - version: `1` as big-endian u32 (4 bytes)
/// - entry count as big-endian u32 (4 bytes)
/// - for each entry:
///   - hash as raw ASCII bytes (32 bytes)
///   - NAR data length as big-endian u64 (8 bytes)
///   - NAR data (variable)
/// - SHA-256 digest of everything above (32 bytes)
///
/// The entire pack is assembled in memory; callers streaming very large
/// closures should keep that in mind.
///
/// # Errors
///
/// Returns an error if `paths.len()` exceeds `u32::MAX` or if any
/// [`PackPath::hash`] is not exactly 32 ASCII bytes.
pub fn create_pack(paths: &[PackPath]) -> Result<Vec<u8>> {
    let count = u32::try_from(paths.len()).context("upload pack entry count exceeds u32::MAX")?;
    for p in paths {
        ensure!(
            p.hash.len() == 32 && p.hash.is_ascii(),
            "upload pack store hash must be 32 ASCII bytes, got {} bytes",
            p.hash.len()
        );
    }

    let mut buf = Vec::new();

    // Header.
    buf.extend_from_slice(b"AOSP");
    buf.extend_from_slice(&1u32.to_be_bytes());
    buf.extend_from_slice(&count.to_be_bytes());

    // Entries.
    for p in paths {
        buf.extend_from_slice(p.hash.as_bytes());
        buf.extend_from_slice(&(p.nar_data.len() as u64).to_be_bytes());
        buf.extend_from_slice(&p.nar_data);
    }

    // SHA-256 trailer.
    let hash = Sha256::digest(&buf);
    buf.extend_from_slice(&hash);

    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_round_trip_header() {
        let paths = vec![PackPath {
            hash: "0123456789abcdef0123456789abcdef".to_string(),
            nar_data: vec![0xDE, 0xAD],
        }];

        let pack = create_pack(&paths).unwrap();

        // Magic.
        assert_eq!(&pack[0..4], b"AOSP");
        // Version.
        assert_eq!(&pack[4..8], &1u32.to_be_bytes());
        // Count.
        assert_eq!(&pack[8..12], &1u32.to_be_bytes());
        // Hash (32 bytes).
        assert_eq!(&pack[12..44], b"0123456789abcdef0123456789abcdef");
        // NAR length.
        assert_eq!(&pack[44..52], &2u64.to_be_bytes());
        // NAR data.
        assert_eq!(&pack[52..54], &[0xDE, 0xAD]);
        // Trailing SHA-256 (32 bytes).
        assert_eq!(pack.len(), 54 + 32);

        let expected_hash = Sha256::digest(&pack[..54]);
        assert_eq!(&pack[54..], expected_hash.as_slice());
    }

    #[test]
    fn empty_pack() {
        let pack = create_pack(&[]).unwrap();
        // Magic(4) + version(4) + count(4) + sha256(32) = 44
        assert_eq!(pack.len(), 44);
        assert_eq!(&pack[8..12], &0u32.to_be_bytes());
    }

    #[test]
    fn rejects_invalid_hash_length() {
        let paths = vec![PackPath {
            hash: "short".to_string(),
            nar_data: vec![1, 2, 3],
        }];
        assert!(create_pack(&paths).is_err());
    }
}
