//! GNU coreutils and BSD `SHA256SUMS` manifest parsing and digest matching.

use std::collections::BTreeMap;

use anyhow::{Context as _, Result, bail};

/// Parses a `SHA256SUMS` manifest and verifies `expected_sha256_hex` for `artifact_name`.
pub(super) fn verify_sha256sums_entry(
    manifest_bytes: &[u8],
    artifact_name: &str,
    expected_sha256_hex: &str,
) -> Result<()> {
    let entries = parse_sha256sums_manifest(manifest_bytes)?;
    let normalized_target = artifact_name.trim_start_matches("./");

    let recorded = entries
        .get(artifact_name)
        .or_else(|| entries.get(normalized_target))
        .ok_or_else(|| {
            anyhow::anyhow!(
                "signed SHA256SUMS manifest does not contain an entry for {artifact_name:?}"
            )
        })?;

    if !recorded.eq_ignore_ascii_case(expected_sha256_hex) {
        bail!(
            "source SHA-256 mismatch against signed SHA256SUMS for {artifact_name:?}: manifest={recorded}, downloaded={expected_sha256_hex}"
        );
    }

    Ok(())
}

/// Parses GNU coreutils (`<hex>  <file>` / `<hex> *<file>`) and BSD
/// (`SHA256 (<file>) = <hex>`) checksum manifest lines.
///
/// Rejects conflicting duplicate digests for the same normalized filename.
pub(super) fn parse_sha256sums_manifest(manifest_bytes: &[u8]) -> Result<BTreeMap<String, String>> {
    let text =
        std::str::from_utf8(manifest_bytes).context("SHA256SUMS manifest is not valid UTF-8")?;
    let mut entries = BTreeMap::<String, String>::new();

    for (line_index, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((digest, filename)) = parse_sha256sums_line(line) else {
            bail!(
                "unrecognized SHA256SUMS line {}: {:?}",
                line_index + 1,
                line
            );
        };
        let normalized_digest = digest.to_ascii_lowercase();
        let normalized_name = filename.trim_start_matches("./").to_string();
        if normalized_name.is_empty() {
            bail!("SHA256SUMS line {} has an empty filename", line_index + 1);
        }
        if let Some(previous) = entries.insert(normalized_name.clone(), normalized_digest.clone())
            && previous != normalized_digest
        {
            bail!("SHA256SUMS manifest lists conflicting digests for {normalized_name:?}");
        }
    }

    if entries.is_empty() {
        bail!("SHA256SUMS manifest contains no checksum entries");
    }

    Ok(entries)
}

fn parse_sha256sums_line(line: &str) -> Option<(&str, &str)> {
    // BSD style: `SHA256 (filename) = <64-hex>`
    if let Some(rest) = line.strip_prefix("SHA256 (")
        && let Some((name, digest)) = rest.split_once(") = ")
        && is_hex_sha256(digest.trim())
    {
        return Some((digest.trim(), name));
    }

    // GNU coreutils style: `<64-hex>  <filename>`, `<64-hex> *<filename>`, or `<64-hex> <filename>`
    let (candidate_digest, rest) = line.split_once(char::is_whitespace)?;
    if !is_hex_sha256(candidate_digest) {
        return None;
    }
    let remainder = rest.trim_start();
    let filename = remainder.strip_prefix('*').unwrap_or(remainder).trim();
    if filename.is_empty() {
        return None;
    }
    Some((candidate_digest, filename))
}

fn is_hex_sha256(value: &str) -> bool {
    value.len() == 64 && aos_core::Sha256Digest::parse_nix_hash(&format!("sha256:{value}")).is_ok()
}
