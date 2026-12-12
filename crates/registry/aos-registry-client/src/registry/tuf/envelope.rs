//! Envelope serialization, parsing, digest verification, and freshness checks.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result, bail};
use aos_core::Sha256Digest;
use aos_core::time::parse_iso8601_utc_secs;
use aos_registry_format::tuf::{
    Envelope, ROLE_ROOT, ROOT_JSON, RootSigned, TufFileMeta, TufVersionedMeta,
};
use serde::Serialize;
use serde::de::DeserializeOwned;

const MAX_TUF_ENVELOPE_BYTES: usize = 4 * 1024 * 1024;

/// Return root-role key ids from the worktree's current TUF root metadata.
///
/// This lets producers include old root-role private keys as transition-only
/// signatures when a new root removes them from the role policy.
///
/// # Errors
///
/// Returns an error when `tuf/root.json` exists but cannot be read or parsed.
pub fn worktree_root_role_key_ids(repo_dir: &Path) -> Result<Vec<String>> {
    let Some(root) = read_worktree_envelope::<RootSigned>(&repo_dir.join(ROOT_JSON))? else {
        return Ok(Vec::new());
    };
    Ok(root
        .signed
        .roles
        .get(ROLE_ROOT)
        .map_or_else(Vec::new, |role| role.key_ids.clone()))
}

/// Return the `(key_id, public_key)` pairs that make up the worktree root's
/// root-role policy.
///
/// A producer rotating the root signing key uses this to match the operator's
/// `--rotate-from` private key (by its derived public key) back to the root
/// role key id it must co-sign under, so `sign_root_envelope`'s
/// previous-root authorization check accepts the transition signature.
///
/// # Errors
///
/// Returns an error when `tuf/root.json` exists but cannot be read or parsed.
pub fn worktree_root_role_keys(repo_dir: &Path) -> Result<Vec<(String, String)>> {
    let Some(root) = read_worktree_envelope::<RootSigned>(&repo_dir.join(ROOT_JSON))? else {
        return Ok(Vec::new());
    };
    let Some(role) = root.signed.roles.get(ROLE_ROOT) else {
        return Ok(Vec::new());
    };
    Ok(role
        .key_ids
        .iter()
        .filter_map(|key_id| {
            root.signed
                .keys
                .get(key_id)
                .map(|key| (key_id.clone(), key.key.clone()))
        })
        .collect())
}

/// Hashes the ordered catalog commitment map using its JSON encoding.
///
/// # Errors
///
/// Returns an error if the catalog cannot be serialized.
pub fn catalog_hash(catalog: &BTreeMap<String, TufFileMeta>) -> Result<String> {
    let bytes = serde_json::to_vec(catalog).context("serializing TUF catalog for hashing")?;
    Ok(sha256_digest(&bytes))
}

pub(super) fn file_meta(bytes: &[u8]) -> TufFileMeta {
    TufFileMeta {
        length: bytes.len() as u64,
        sha256: sha256_digest(bytes),
    }
}

/// Records the version, byte length, and SHA-256 identity of an envelope.
pub fn versioned_meta(version: u64, bytes: &[u8]) -> TufVersionedMeta {
    TufVersionedMeta {
        version,
        length: bytes.len() as u64,
        sha256: sha256_digest(bytes),
    }
}

pub(super) fn verify_versioned_meta(
    path: &str,
    version: u64,
    bytes: &[u8],
    meta: &TufVersionedMeta,
) -> Result<()> {
    if meta.version != version {
        bail!(
            "{path} version mismatch in TUF metadata: expected {}, got {}",
            meta.version,
            version,
        );
    }
    verify_file_meta(path, bytes, meta.length, &meta.sha256)
}

fn verify_file_meta(path: &str, bytes: &[u8], length: u64, sha256: &str) -> Result<()> {
    if bytes.len() as u64 != length {
        bail!(
            "{path} length mismatch in TUF metadata: expected {}, got {}",
            length,
            bytes.len(),
        );
    }
    let actual = sha256_digest(bytes);
    if actual != sha256 {
        bail!("{path} hash mismatch in TUF metadata: expected '{sha256}', got '{actual}'");
    }
    Ok(())
}

/// Returns the lowercase hexadecimal SHA-256 digest of the supplied bytes.
pub fn sha256_digest(bytes: &[u8]) -> String {
    Sha256Digest::of_bytes(bytes).to_string()
}

/// Reads a typed metadata envelope when its worktree path exists.
///
/// # Errors
///
/// Returns an error when an existing envelope cannot be read or parsed.
pub fn read_worktree_envelope<T: DeserializeOwned>(path: &Path) -> Result<Option<Envelope<T>>> {
    let Some(bytes) = aos_fs::read_regular_optional(
        path,
        aos_fs::RegularReadOptions::nofollow(MAX_TUF_ENVELOPE_BYTES),
    )
    .with_context(|| format!("reading {}", path.display()))?
    else {
        return Ok(None);
    };
    parse_envelope(&bytes, &path.display().to_string()).map(Some)
}

/// Parses a typed JSON metadata envelope with its path in diagnostics.
///
/// # Errors
///
/// Returns an error when the bytes do not deserialize into the selected
/// envelope schema.
pub fn parse_envelope<T: DeserializeOwned>(bytes: &[u8], path: &str) -> Result<Envelope<T>> {
    serde_json::from_slice(bytes).with_context(|| format!("parsing {path}"))
}

/// Serializes the compact JSON bytes authenticated by catalog signatures.
///
/// # Errors
///
/// Returns an error when the payload cannot be serialized.
pub fn signed_payload_bytes<T: Serialize>(signed: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(signed).context("serializing TUF signed payload")
}

/// Serializes a metadata envelope as pretty JSON with a trailing newline.
///
/// # Errors
///
/// Returns an error when the envelope cannot be serialized.
pub fn envelope_bytes<T: Serialize>(envelope: &Envelope<T>) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(envelope).context("serializing TUF envelope")?;
    bytes.push(b'\n');
    Ok(bytes)
}

pub(super) fn ensure_schema(actual: &str, expected: &str, path: &str) -> Result<()> {
    if actual != expected {
        bail!("{path} schema mismatch: expected '{expected}', got '{actual}'");
    }
    Ok(())
}

pub(super) fn ensure_registry(actual: &str, expected: &str, path: &str) -> Result<()> {
    if actual != expected {
        bail!("{path} registry mismatch: expected '{expected}', got '{actual}'");
    }
    Ok(())
}

/// Rejects a metadata envelope whose UTC expiration is no longer fresh.
///
/// # Errors
///
/// Returns an error for an invalid timestamp or an expiration at or before
/// the supplied current time.
pub fn ensure_not_expired(path: &str, expires: &str, now_secs: u64) -> Result<()> {
    let expiry = parse_iso8601_utc_secs(expires)
        .with_context(|| format!("parsing TUF expiry for {path}"))?;
    if expiry <= now_secs {
        bail!("{path} expired at {expires}");
    }
    Ok(())
}

pub(super) fn ensure_version_not_lower(path: &str, floor: Option<u64>, version: u64) -> Result<()> {
    if let Some(floor) = floor
        && version < floor
    {
        bail!("{path} version rollback: {version} is below accepted floor {floor}");
    }
    Ok(())
}

/// Requires a version increase whenever authenticated metadata bytes change.
///
/// # Errors
///
/// Returns an error when changed payload bytes retain or lower their
/// previous metadata version.
pub fn ensure_replaced_metadata_version_advances(
    path: &str,
    old_version: u64,
    old_payload: &[u8],
    new_version: u64,
    new_payload: &[u8],
) -> Result<()> {
    if old_payload != new_payload && new_version <= old_version {
        bail!("{path} changed without a version increase: old {old_version}, new {new_version}",);
    }
    Ok(())
}
