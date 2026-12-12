//! Hash-chained package provenance transparency log verification.

use anyhow::{Context, Result, bail};
use aos_core::Sha256Digest;
use aos_nar::cache::normalize_sha256_nix32;
use serde::{Deserialize, Serialize};

use crate::types::PackageMeta;

use super::{TrustedProvenanceKey, ensure_eq, ensure_optional_eq, trusted_provenance_keys_by_id};

/// Committed registry path of the package provenance transparency log.
pub const PACKAGE_PROVENANCE_TRANSPARENCY_LOG: &str = "transparency/package-provenance.jsonl";
const PACKAGE_PROVENANCE_TRANSPARENCY_SCHEMA: &str =
    "https://andyl.com/aos/transparency/package-provenance/v1";

/// Verifies that a package provenance statement appears in the registry log.
///
/// # Errors
///
/// Returns an error when the transparency log is malformed, has a broken hash
/// chain, lacks exactly one entry for the package's provenance artifact, or the
/// entry does not match the package metadata and statement bytes.
pub fn verify_transparency_log_inclusion(
    meta: &PackageMeta,
    jsonl: &str,
    transparency_log: &str,
) -> Result<u64> {
    let provenance = meta
        .attestation
        .provenance
        .as_deref()
        .context("package does not declare provenance")?;
    let (_, _, entries) =
        parse_transparency_log(transparency_log, PACKAGE_PROVENANCE_TRANSPARENCY_LOG)?;
    let mut matches = entries
        .iter()
        .filter(|entry| entry.body.provenance == provenance);
    let entry = matches.next().with_context(|| {
        format!(
            "package '{}' provenance '{}' has no transparency log entry",
            meta.name, provenance
        )
    })?;
    if matches.next().is_some() {
        bail!(
            "package '{}' provenance '{}' has duplicate transparency log entries",
            meta.name,
            provenance
        );
    }

    ensure_eq("transparency package", &entry.body.package, &meta.name)?;
    ensure_eq("transparency version", &entry.body.version, &meta.version)?;
    ensure_eq(
        "transparency platform",
        &entry.body.platform,
        &meta.platform,
    )?;
    ensure_eq(
        "transparency store_path",
        &entry.body.store_path,
        &meta.store_path,
    )?;
    // The transparency entry preserves the NAR hash's original spelling; the
    // loaded meta uses the canonical `sha256:<nix32>` form. Compare by value.
    if normalize_sha256_nix32(&entry.body.nar_hash) != normalize_sha256_nix32(&meta.nar_hash) {
        bail!(
            "transparency nar_hash mismatch: expected '{}', got '{}'",
            meta.nar_hash,
            entry.body.nar_hash
        );
    }
    if entry.body.nar_size != meta.nar_size {
        bail!(
            "transparency nar_size mismatch: expected {}, got {}",
            meta.nar_size,
            entry.body.nar_size
        );
    }
    let expected_root_digest = meta
        .attestation
        .root_digest
        .as_deref()
        .context("package provenance requires root_digest")?;
    let log_root_digest = entry
        .body
        .root_digest
        .as_deref()
        .or(entry.body.root_hash.as_deref())
        .context("transparency entry missing root_digest")?;
    ensure_eq(
        "transparency root_digest",
        log_root_digest,
        expected_root_digest,
    )?;
    ensure_optional_eq(
        "transparency root_hash",
        entry.body.root_hash.as_deref(),
        meta.attestation.root_hash.as_deref(),
    )?;
    ensure_optional_eq(
        "transparency root_hash_sig",
        entry.body.root_hash_sig.as_deref(),
        meta.attestation.root_hash_sig.as_deref(),
    )?;
    let measurement = meta
        .attestation
        .measurement
        .as_deref()
        .context("package provenance requires measurement")?;
    ensure_eq(
        "transparency measurement",
        &entry.body.measurement,
        measurement,
    )?;
    ensure_source_matches_transparency_entry(meta, entry)?;
    ensure_eq(
        "transparency statement path",
        &entry.body.statement.path,
        provenance,
    )?;
    let actual_statement_sha256 = Sha256Digest::of_bytes(jsonl.as_bytes()).to_string();
    ensure_eq(
        "transparency statement digest",
        &entry.body.statement.jsonl_sha256,
        &actual_statement_sha256,
    )?;
    Ok(entry.body.sequence)
}

/// Verifies that a provenance key may be used for a transparency sequence.
///
/// # Errors
///
/// Returns an error when the key id is not trusted, the trusted key set is
/// internally ambiguous, or the key was retired before the log entry sequence.
pub fn verify_key_allowed_for_transparency_sequence(
    trusted_keys: &[TrustedProvenanceKey],
    key_id: &str,
    sequence: u64,
) -> Result<()> {
    let trusted_by_id = trusted_provenance_keys_by_id(trusted_keys)?;
    let trusted = trusted_by_id
        .get(key_id)
        .with_context(|| format!("package provenance key id '{key_id}' is not trusted"))?;
    if let Some(retired_before_sequence) = trusted.retired_before_sequence
        && sequence >= retired_before_sequence
    {
        bail!(
            "package provenance key id '{key_id}' was retired before transparency sequence {retired_before_sequence}; entry sequence {sequence} is not trusted"
        );
    }
    Ok(())
}

/// Verifies the package provenance transparency log hash chain.
///
/// # Errors
///
/// Returns an error when the log cannot be parsed, has a sequence gap, or has a
/// broken previous-entry or entry-hash link.
pub fn validate_transparency_log(transparency_log: &str) -> Result<()> {
    parse_transparency_log(transparency_log, PACKAGE_PROVENANCE_TRANSPARENCY_LOG)?;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TransparencyLogEntry {
    body: TransparencyLogBody,
    entry_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TransparencyLogBody {
    schema: String,
    sequence: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous_entry_hash: Option<String>,
    package: String,
    version: String,
    platform: String,
    store_path: String,
    nar_hash: String,
    nar_size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    root_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    root_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    root_hash_sig: Option<String>,
    provenance: String,
    measurement: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source: Option<TransparencySource>,
    statement: TransparencyStatement,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TransparencySource {
    store_path: String,
    nar_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TransparencyStatement {
    path: String,
    jsonl_sha256: String,
}

fn parse_transparency_log(
    content: &str,
    source: &str,
) -> Result<(u64, Option<String>, Vec<TransparencyLogEntry>)> {
    let mut next_sequence = 0u64;
    let mut previous_entry_hash: Option<String> = None;
    let mut entries = Vec::new();
    for (line_index, line) in content.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let entry: TransparencyLogEntry = serde_json::from_str(line).with_context(|| {
            format!(
                "deserializing package transparency log entry {} in {}",
                line_index + 1,
                source
            )
        })?;
        if entry.body.schema != PACKAGE_PROVENANCE_TRANSPARENCY_SCHEMA {
            bail!(
                "package transparency log entry {} has unsupported schema '{}'",
                line_index + 1,
                entry.body.schema
            );
        }
        if entry.body.sequence != next_sequence {
            bail!(
                "package transparency log entry {} sequence mismatch: expected {}, got {}",
                line_index + 1,
                next_sequence,
                entry.body.sequence
            );
        }
        if entry.body.previous_entry_hash != previous_entry_hash {
            bail!(
                "package transparency log entry {} previous hash mismatch",
                line_index + 1
            );
        }
        let expected_entry_hash = transparency_entry_hash(&entry.body).with_context(|| {
            format!(
                "hashing package transparency log entry {} in {}",
                line_index + 1,
                source
            )
        })?;
        if entry.entry_hash != expected_entry_hash {
            bail!(
                "package transparency log entry {} hash mismatch: expected '{}', got '{}'",
                line_index + 1,
                expected_entry_hash,
                entry.entry_hash
            );
        }
        previous_entry_hash = Some(entry.entry_hash.clone());
        next_sequence = next_sequence
            .checked_add(1)
            .context("package transparency log sequence overflow")?;
        entries.push(entry);
    }
    Ok((next_sequence, previous_entry_hash, entries))
}

fn ensure_source_matches_transparency_entry(
    meta: &PackageMeta,
    entry: &TransparencyLogEntry,
) -> Result<()> {
    match &entry.body.source {
        Some(source) => {
            ensure_eq(
                "transparency source_drv",
                &source.store_path,
                &meta.source_drv,
            )?;
            // Compare the source NAR hash by value: the entry keeps its
            // original spelling while the loaded meta is canonicalized.
            if normalize_sha256_nix32(&source.nar_hash)
                != normalize_sha256_nix32(&meta.source_nar_hash)
            {
                bail!(
                    "transparency source_nar_hash mismatch: expected '{}', got '{}'",
                    meta.source_nar_hash,
                    source.nar_hash
                );
            }
            Ok(())
        }
        None if meta.source_drv.is_empty() && meta.source_nar_hash.is_empty() => Ok(()),
        None => bail!(
            "package '{}' declares source metadata but transparency entry has no source dependency",
            meta.name
        ),
    }
}

fn transparency_entry_hash(body: &TransparencyLogBody) -> Result<String> {
    let payload = serde_json::to_vec(body)
        .context("serializing package transparency log entry body for hashing")?;
    Ok(Sha256Digest::of_bytes(&payload).to_string())
}
