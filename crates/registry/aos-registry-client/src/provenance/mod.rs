//! Verifies in-toto/SLSA package provenance and transparency records.
//!
//! Producers emit one JSONL statement per attested package root; consumers
//! verify that statement from an authenticated registry cache.
//! This module keeps the digest key semantics shared between producer and
//! consumer code: real 64-character SHA-256 hex payloads are exposed as
//! standard in-toto `sha256` digests, while Nix SRI/base32 NAR hashes retain
//! their original spelling under `nix:narHash`.
//!
//! Submodules:
//! - `statement`: DSSE envelope verification and SLSA statement binding checks.
//! - `transparency`: hash-chained transparency log parsing, inclusion checks,
//!   and retired-key sequence enforcement.

use std::collections::BTreeMap;

use anyhow::{Result, bail};
#[cfg(test)]
use aos_nar::cache::normalize_sha256_nix32;

mod statement;
mod transparency;

#[cfg(test)]
mod tests;

#[cfg(test)]
use statement::{
    BUILD_TYPE, PREDICATE_TYPE, STATEMENT_TYPE, ensure_digest_matches, sign_statement_dsse_jsonl,
};
pub use statement::{
    TrustedProvenanceKey, builder_id, digest_map, sha256_hex_payload, verify_package_statement,
    verify_statement_dsse_jsonl,
};
pub use transparency::{
    PACKAGE_PROVENANCE_TRANSPARENCY_LOG, validate_transparency_log,
    verify_key_allowed_for_transparency_sequence, verify_transparency_log_inclusion,
};

fn trusted_provenance_keys_by_id(
    trusted_keys: &[TrustedProvenanceKey],
) -> Result<BTreeMap<&str, &TrustedProvenanceKey>> {
    let mut by_id = BTreeMap::new();
    let mut by_key = BTreeMap::new();
    for key in trusted_keys {
        if key.key_id.is_empty() {
            bail!("package provenance trusted key id cannot be empty");
        }
        if by_id.insert(key.key_id.as_str(), key).is_some() {
            bail!(
                "package provenance trusted key id '{}' is declared more than once",
                key.key_id
            );
        }
        if let Some(existing_id) = by_key.insert(key.key.as_str(), key.key_id.as_str()) {
            bail!(
                "package provenance trusted key material is declared by both '{}' and '{}'",
                existing_id,
                key.key_id
            );
        }
    }
    Ok(by_id)
}

fn ensure_eq(kind: &str, actual: &str, expected: &str) -> Result<()> {
    if actual != expected {
        bail!("provenance {kind} mismatch: expected '{expected}', got '{actual}'");
    }
    Ok(())
}

fn ensure_optional_eq(kind: &str, actual: Option<&str>, expected: Option<&str>) -> Result<()> {
    if actual != expected {
        bail!(
            "provenance {kind} mismatch: expected '{}', got '{}'",
            expected.unwrap_or("<absent>"),
            actual.unwrap_or("<absent>")
        );
    }
    Ok(())
}
