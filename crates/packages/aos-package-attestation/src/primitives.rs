//! Shared TPM quote primitives, PCR replay math, and durable JSON publication.
//!
//! [`QuoteChecker`] separates TPM quote signature verification from generation
//! source replay; quote records never provide their own trust anchors.

use std::fs::File;
use std::path::Path;

use anyhow::{Context, Result, bail};
use aos_fs::{AtomicWriteOptions, write_atomic};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Schema identifier for canonical native generation-attestation records.
pub const GENERATION_SCHEMA: &str = "aos.package.generation-attestation";

/// Identifies evidence for which hardware or authenticated image pins are unavailable.
pub const QUOTE_STATUS_UNQUOTED: &str = "unquoted-tpm-unavailable";

/// Identifies a complete TPM quote over the canonical native record.
pub const QUOTE_STATUS_QUOTED: &str = "quoted";

/// The PCR values a verifier recovered from a checked quote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotedPcrs {
    /// SB-state PCR 7, lowercase hex.
    pub pcr7: String,
    /// Measured-boot PCR 11, lowercase hex.
    pub pcr11: String,
    /// Boot-input PCR 12, lowercase hex.
    pub pcr12: String,
    /// Application PCR 15 (record binding), lowercase hex.
    pub pcr15: String,
}

/// Verifies a quote signature under an attestation key and recovers its PCRs.
///
/// The production implementation checks the TPM2B_ATTEST + signature under the
/// AK public key over `(PCR{7,11,12,15}, nonce)`; tests inject a mock that returns
/// scripted PCRs (or an error to model a bad signature).
pub trait QuoteChecker {
    /// Verify `quote` over `nonce` and return the quoted PCR values.
    ///
    /// # Errors
    ///
    /// Returns an error when the quote signature is invalid under the verifier's
    /// pinned AK, the nonce does not match, or the blob cannot be parsed.
    fn check(&self, quote: &[u8], nonce: &[u8]) -> anyhow::Result<QuotedPcrs>;
}

/// Decides whether generation attestation should remain unquoted or fail closed.
///
/// Returns `Ok(None)` when hardware TPM quoting with root verity pins can
/// proceed, `Ok(Some(QUOTE_STATUS_UNQUOTED))` when unquoted evidence is allowed,
/// or an error when a required quote cannot be produced.
///
/// # Errors
///
/// Returns an error when `quote_required` is `true` and either TPM hardware or
/// image root verity metadata is unavailable.
pub fn generation_quote_status(
    quote_required: bool,
    has_tpm: bool,
    has_root_verity: bool,
) -> Result<Option<&'static str>> {
    if !has_tpm {
        if quote_required {
            bail!("measured boot requires a TPM-backed generation attestation quote");
        }
        return Ok(Some(QUOTE_STATUS_UNQUOTED));
    }
    if !has_root_verity {
        if quote_required {
            bail!("TPM-backed generation attestation requires image root verity metadata");
        }
        return Ok(Some(QUOTE_STATUS_UNQUOTED));
    }
    Ok(None)
}

/// Serialized TPM quote payload embedded alongside a generation attestation record.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmbeddedQuote {
    /// Embedded quote schema string.
    pub schema: String,
    /// Verifier nonce bound to the TPM quote.
    pub nonce: String,
    /// PCR bank and index selection quoted by the TPM.
    pub pcr_selection: String,
    /// Quoted PCR 15 digest in lowercase hex.
    pub quoted_pcr15: String,
    /// Hex-encoded AK public area.
    pub ak_public: String,
    /// Hex-encoded TPM2B_ATTEST quote message.
    pub quote_message: String,
    /// Hex-encoded TPM quote signature.
    pub quote_signature: String,
    /// Hex-encoded serialized quoted PCR values.
    pub quote_pcrs: String,
}

/// Removes a private quote staging directory if present, refusing symlinks or regular files.
///
/// # Errors
///
/// Returns an error if the path exists as a non-directory or symlink, or cannot
/// be removed.
pub fn remove_private_quote_dir_if_exists(path: &Path) -> Result<()> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).with_context(|| format!("reading {}", path.display())),
    };
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        bail!(
            "generation attestation quote path is not a private directory: {}",
            path.display()
        );
    }
    std::fs::remove_dir_all(path).with_context(|| format!("removing {}", path.display()))
}

/// Removes a file if it exists and fsyncs its parent directory.
///
/// # Errors
///
/// Returns an error if removing the file or syncing its parent directory fails.
pub fn remove_file_durable_if_exists(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).with_context(|| format!("removing {}", path.display())),
    }
    let parent = path
        .parent()
        .with_context(|| format!("path has no parent: {}", path.display()))?;
    File::open(parent)
        .with_context(|| format!("opening {}", parent.display()))?
        .sync_all()
        .with_context(|| format!("syncing {}", parent.display()))
}

/// Reads a binary artifact from disk and returns its lowercase hex encoding.
///
/// # Errors
///
/// Returns an error if reading `path` fails.
pub fn read_hex(path: &Path) -> Result<String> {
    std::fs::read(path)
        .with_context(|| format!("reading {}", path.display()))
        .map(hex::encode)
}

/// Serializes `record` as canonical JSON and atomically publishes it at `path`.
///
/// # Errors
///
/// Returns an error if serialization or atomic file publication fails.
pub fn write_canonical_json_atomic<T: Serialize>(path: &Path, record: &T) -> Result<()> {
    let value = serde_json::to_value(record).context("serializing generation attestation")?;
    let bytes = aos_core::json::canonical_json(&value)?;
    write_atomic(path, &bytes, AtomicWriteOptions::new())
        .with_context(|| format!("publishing {}", path.display()))
}

/// Returns whether `s` is a canonical 64-character lowercase SHA-256 dm-verity root hash.
#[must_use]
pub fn is_verity_roothash(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Computes the expected SHA-256 PCR 15 value after optional baseline, prior
/// event digests, and a final `digest`.
///
/// # Errors
///
/// Returns an error if the baseline or any prior digest is not a valid 32-byte
/// hex-encoded SHA-256 value.
pub fn expected_app_pcr_after(
    baseline: Option<&str>,
    prior: &[String],
    digest: &[u8; 32],
) -> Result<String> {
    let mut pcr = match baseline {
        Some(value) => hex::decode(strip_sha256(value))
            .with_context(|| format!("decoding PCR 15 baseline {value:?}"))?
            .try_into()
            .map_err(|_| anyhow::anyhow!("PCR 15 baseline is not SHA-256"))?,
        None => [0_u8; 32],
    };
    for event in prior {
        let decoded = hex::decode(strip_sha256(event))
            .with_context(|| format!("decoding prior PCR 15 event digest {event:?}"))?;
        let event: [u8; 32] = decoded
            .try_into()
            .map_err(|_| anyhow::anyhow!("prior PCR 15 event digest is not SHA-256"))?;
        pcr = extend_app_pcr(&pcr, &event);
    }
    Ok(hex::encode(extend_app_pcr(&pcr, digest)))
}

/// Extends a 32-byte SHA-256 PCR register with `digest`.
#[must_use]
pub fn extend_app_pcr(pcr: &[u8; 32], digest: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(*pcr);
    hasher.update(digest);
    hasher.finalize().into()
}

/// Strips a leading `sha256:` or `sha256-` prefix from a hex digest string.
#[must_use]
pub fn strip_sha256(s: &str) -> &str {
    s.strip_prefix("sha256:")
        .or_else(|| s.strip_prefix("sha256-"))
        .unwrap_or(s)
}

/// Constant-time ASCII case-insensitive comparison for hex digest strings.
#[must_use]
pub fn ct_eq(a: &str, b: &str) -> bool {
    let a = a.as_bytes();
    let b = b.as_bytes();
    if a.len() != b.len() {
        return false;
    }

    let mut diff = 0_u8;
    for (&lhs, &rhs) in a.iter().zip(b.iter()) {
        // Branchless ASCII uppercase -> lowercase normalization before XOR.
        #[allow(clippy::manual_range_contains)]
        let l = lhs | (u8::from((lhs >= b'A') & (lhs <= b'Z')) * 0x20);
        #[allow(clippy::manual_range_contains)]
        let r = rhs | (u8::from((rhs >= b'A') & (rhs <= b'Z')) * 0x20);
        diff |= l ^ r;
    }
    std::hint::black_box(diff) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ct_eq_matches_case_insensitively_and_rejects_mismatches() {
        assert!(ct_eq("deadbeef0123", "DEADBEEF0123"));
        assert!(ct_eq("abcXYZ", "ABCxyz"));
        assert!(ct_eq("", ""));
        assert!(!ct_eq("deadbeef0123", "deadbeef0124"));
        assert!(!ct_eq("deadbeef0123", "eeadbeef0123"));
        assert!(!ct_eq("deadbeef", "deadbee"));
    }

    #[test]
    fn write_canonical_json_atomic_writes_0600_and_leaves_no_temp_files() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("record.json");
        let payload = serde_json::json!({ "b": 2, "a": 1 });

        write_canonical_json_atomic(&path, &payload).expect("write");

        let contents = std::fs::read_to_string(&path).expect("read");
        assert_eq!(contents, r#"{"a":1,"b":2}"#);
        let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let entries: Vec<_> = std::fs::read_dir(dir.path())
            .expect("readdir")
            .collect::<Result<_, _>>()
            .expect("entries");
        assert_eq!(entries.len(), 1);
    }
}
