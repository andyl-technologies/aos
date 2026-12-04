//! The AOS upload-pack container format (`AOSP`).
//!
//! An upload pack bundles the NAR exports for several store paths into
//! one self-describing blob, so a whole closure can be shipped to the
//! cache server in a single request. The format is a fixed header
//! (magic, version, entry count), a sequence of `(store hash, NAR
//! length, NAR bytes)` entries, and a trailing SHA-256 digest of
//! everything before it for integrity checking.
//!
//! ```text
//! header:   "AOSP" magic (4) | version u32 (4) | entry count u32 (4)
//! entry *N: store hash, 32 ASCII bytes | NAR size u64 (8) | NAR data
//! trailer:  SHA-256 digest of everything before it (32)
//! ```

use anyhow::{Context as _, Result, bail, ensure};
use sha2::{Digest as _, Sha256};

const MAGIC: &[u8; 4] = b"AOSP";
const VERSION: u32 = 1;
const HEADER_SIZE: usize = 4 + 4 + 4;
const HASH_LEN: usize = 32;
const NAR_SIZE_LEN: usize = 8;
const MIN_ENTRY_SIZE: usize = HASH_LEN + NAR_SIZE_LEN;
const TRAILER_SIZE: usize = 32;

/// A store path entry in an upload pack.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackPath {
    /// 32-character ASCII store hash (e.g. the hash portion of a Nix store path).
    pub hash: String,
    /// NAR export data for this path.
    pub nar_data: Vec<u8>,
}

/// Alias for [`PackPath`] used by server-side pack consumers.
pub type PackEntry = PackPath;

/// Serializes a list of store paths into a single `AOSP` pack.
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
    for entry in paths {
        ensure!(
            entry.hash.len() == HASH_LEN && entry.hash.is_ascii(),
            "upload pack store hash must be 32 ASCII bytes, got {} bytes",
            entry.hash.len()
        );
    }

    let mut buf = Vec::new();
    buf.extend_from_slice(MAGIC);
    buf.extend_from_slice(&VERSION.to_be_bytes());
    buf.extend_from_slice(&count.to_be_bytes());

    for entry in paths {
        buf.extend_from_slice(entry.hash.as_bytes());
        buf.extend_from_slice(&(entry.nar_data.len() as u64).to_be_bytes());
        buf.extend_from_slice(&entry.nar_data);
    }

    let hash = Sha256::digest(&buf);
    buf.extend_from_slice(&hash);

    Ok(buf)
}

/// Parses an `AOSP` pack from its wire format into entries.
///
/// The trailing SHA-256 checksum is verified before any entry is parsed, so a
/// corrupted upload is rejected wholesale. `maximum_entries` applies the
/// caller's upload policy before the parser reserves entry storage, and all
/// offset/reservation arithmetic is checked against overflow and allocation
/// failure.
///
/// # Errors
///
/// Returns an error if the data is too short, the checksum does not match, the
/// magic or version is wrong, the declared entry count exceeds `maximum_entries`
/// or available payload, an entry is truncated or has an invalid hash, memory
/// cannot be reserved, or unconsumed trailing bytes remain.
pub fn parse_pack(data: &[u8], maximum_entries: usize) -> Result<Vec<PackPath>> {
    if data.len() < HEADER_SIZE + TRAILER_SIZE {
        bail!("data too short for pack header and trailer");
    }

    let payload = &data[..data.len() - TRAILER_SIZE];
    let trailer = &data[data.len() - TRAILER_SIZE..];
    let digest = Sha256::digest(payload);
    if digest.as_slice() != trailer {
        bail!("SHA-256 trailer mismatch");
    }

    if &payload[..MAGIC.len()] != MAGIC {
        bail!(
            "bad magic: expected {:?}, got {:?}",
            MAGIC,
            &payload[..MAGIC.len()]
        );
    }

    let version = u32::from_be_bytes(
        payload[MAGIC.len()..MAGIC.len() + 4]
            .try_into()
            .map_err(|_| anyhow::anyhow!("failed to read version"))?,
    );
    if version != VERSION {
        bail!("unsupported pack version: {version}");
    }

    let declared_count = u32::from_be_bytes(
        payload[MAGIC.len() + 4..HEADER_SIZE]
            .try_into()
            .map_err(|_| anyhow::anyhow!("failed to read entry count"))?,
    );
    let count = usize::try_from(declared_count)
        .map_err(|_| anyhow::anyhow!("entry count {declared_count} does not fit this platform"))?;

    if count > maximum_entries {
        bail!("entry count {count} exceeds limit of {maximum_entries}");
    }

    let minimum_entry_bytes = count
        .checked_mul(MIN_ENTRY_SIZE)
        .ok_or_else(|| anyhow::anyhow!("entry count {count} overflows minimum payload size"))?;
    let minimum_payload_size = HEADER_SIZE
        .checked_add(minimum_entry_bytes)
        .ok_or_else(|| anyhow::anyhow!("entry count {count} overflows minimum payload size"))?;
    if payload.len() < minimum_payload_size {
        bail!(
            "entry count {count} requires at least {minimum_payload_size} payload bytes, have {}",
            payload.len()
        );
    }

    let mut entries = Vec::new();
    entries
        .try_reserve_exact(count)
        .map_err(|error| anyhow::anyhow!("cannot reserve storage for {count} pack entries: {error}"))?;

    let mut pos = HEADER_SIZE;
    for i in 0..count {
        let hash_end = pos
            .checked_add(HASH_LEN)
            .ok_or_else(|| anyhow::anyhow!("entry {i}: hash offset overflow"))?;
        let hash_bytes = payload
            .get(pos..hash_end)
            .ok_or_else(|| anyhow::anyhow!("entry {i}: unexpected end of data reading hash"))?;
        let hash_text = std::str::from_utf8(hash_bytes)
            .map_err(|_| anyhow::anyhow!("entry {i}: hash is not valid UTF-8"))?;
        ensure!(hash_text.is_ascii(), "entry {i}: hash must be ASCII");
        let mut hash = String::new();
        hash.try_reserve_exact(HASH_LEN)
            .map_err(|error| anyhow::anyhow!("entry {i}: cannot reserve hash storage: {error}"))?;
        hash.push_str(hash_text);
        pos = hash_end;

        let size_end = pos
            .checked_add(NAR_SIZE_LEN)
            .ok_or_else(|| anyhow::anyhow!("entry {i}: NAR size offset overflow"))?;
        let nar_size = u64::from_be_bytes(
            payload
                .get(pos..size_end)
                .ok_or_else(|| {
                    anyhow::anyhow!("entry {i}: unexpected end of data reading NAR size")
                })?
                .try_into()
                .map_err(|_| anyhow::anyhow!("entry {i}: failed to read NAR size"))?,
        );
        let nar_size = usize::try_from(nar_size)
            .map_err(|_| anyhow::anyhow!("entry {i}: NAR size does not fit this platform"))?;
        pos = size_end;

        let nar_end = pos
            .checked_add(nar_size)
            .ok_or_else(|| anyhow::anyhow!("entry {i}: NAR data offset overflow"))?;
        let nar_bytes = payload.get(pos..nar_end).ok_or_else(|| {
            anyhow::anyhow!(
                "entry {i}: NAR data extends past payload (need {nar_size} bytes at offset {pos}, have {})",
                payload.len().saturating_sub(pos)
            )
        })?;
        let mut nar_data = Vec::new();
        nar_data
            .try_reserve_exact(nar_size)
            .map_err(|error| anyhow::anyhow!("entry {i}: cannot reserve NAR storage: {error}"))?;
        nar_data.extend_from_slice(nar_bytes);
        pos = nar_end;

        entries.push(PackPath { hash, nar_data });
    }

    if pos != payload.len() {
        bail!(
            "trailing data: {pos} bytes consumed but payload is {} bytes",
            payload.len()
        );
    }

    Ok(entries)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn replace_trailer(pack: &mut [u8]) {
        let payload_len = pack.len() - TRAILER_SIZE;
        let digest = Sha256::digest(&pack[..payload_len]);
        pack[payload_len..].copy_from_slice(&digest);
    }

    #[test]
    fn pack_round_trip_header_and_entries() {
        let paths = vec![
            PackPath {
                hash: "0123456789abcdef0123456789abcdef".to_string(),
                nar_data: vec![0xDE, 0xAD],
            },
            PackPath {
                hash: "fedcba9876543210fedcba9876543210".to_string(),
                nar_data: Vec::new(),
            },
        ];

        let pack = create_pack(&paths).unwrap();
        assert_eq!(&pack[0..4], b"AOSP");
        assert_eq!(&pack[4..8], &1_u32.to_be_bytes());
        assert_eq!(&pack[8..12], &2_u32.to_be_bytes());

        let parsed = parse_pack(&pack, paths.len()).unwrap();
        assert_eq!(parsed, paths);
    }

    #[test]
    fn empty_pack_round_trips() {
        let pack = create_pack(&[]).unwrap();
        assert_eq!(pack.len(), 44);
        assert_eq!(parse_pack(&pack, 0).unwrap(), Vec::<PackPath>::new());
    }

    #[test]
    fn rejects_invalid_hash_length() {
        let paths = vec![PackPath {
            hash: "short".to_string(),
            nar_data: vec![1, 2, 3],
        }];
        assert!(create_pack(&paths).is_err());
    }

    #[test]
    fn rejects_entry_count_above_policy_and_overflowing_nar_length() {
        let mut pack = create_pack(&[]).unwrap();
        pack[8..HEADER_SIZE].copy_from_slice(&2_u32.to_be_bytes());
        replace_trailer(&mut pack);
        let error = parse_pack(&pack, 1).unwrap_err().to_string();
        assert!(error.contains("exceeds limit"), "{error}");

        let error = parse_pack(&pack, 2).unwrap_err().to_string();
        assert!(error.contains("requires at least"), "{error}");

        let entries = [PackPath {
            hash: "0123456789abcdef0123456789abcdef".into(),
            nar_data: Vec::new(),
        }];
        let mut overflow_pack = create_pack(&entries).unwrap();
        overflow_pack[HEADER_SIZE + 32..HEADER_SIZE + 40]
            .copy_from_slice(&u64::MAX.to_be_bytes());
        replace_trailer(&mut overflow_pack);
        let error = parse_pack(&overflow_pack, 1).unwrap_err().to_string();
        assert!(
            error.contains("does not fit this platform") || error.contains("offset overflow"),
            "{error}"
        );
    }
}
