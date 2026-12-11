//! Staged package and store provenance validation before registry commits.
//!
//! Validation is split across three focused helpers:
//! - [`index`] for safe Git index and tree blob reads;
//! - [`package_toml`] for staged package TOML provenance extraction, downgrade
//!   prevention, and transparency-log field matching;
//! - [`store_records`] for `store/` realisation-record reachability and NAR
//!   binding checks.

mod index;
mod package_toml;
mod store_records;

pub(in crate::registry_ops) use index::git_tree_file_bytes;
pub(in crate::registry_ops) use package_toml::validate_staged_toml_requirements;

use std::path::Path;

use anyhow::{Context, Result, bail};

use crate::registry_ops::git::staged_changed_paths;
use crate::registry_ops::provenance::statement::{
    ensure_safe_package_provenance_statement_path, validate_transparency_statement,
};
use crate::registry_ops::provenance::{
    PACKAGE_PROVENANCE_TRANSPARENCY_LOG, ensure_transparency_bytes_extend_head,
    head_package_provenance_transparency_log, package_provenance_trusted_keys,
    parse_package_provenance_transparency_log,
};
use crate::registry_ops::sha256_hex;

use index::git_index_file_bytes;
use package_toml::{
    indexed_package_toml_provenance_entries, staged_package_toml_provenance_entries,
    validate_staged_package_toml_provenance_entries,
};
use store_records::validate_staged_store_provenance_entries;

pub(in crate::registry_ops) fn staged_transparency_validation_needed(dir: &Path) -> Result<bool> {
    let changed = staged_changed_paths(dir)?;
    let log_changed = changed
        .iter()
        .any(|path| path.trim() == PACKAGE_PROVENANCE_TRANSPARENCY_LOG);
    if log_changed {
        return Ok(true);
    }
    if !staged_package_toml_provenance_entries(dir)?.is_empty() {
        return Ok(true);
    }
    let provenance_statement_changed = changed.iter().any(|path| {
        let path = path.trim();
        path.starts_with("provenance/") && path.ends_with(".intoto.jsonl")
    });
    if provenance_statement_changed {
        return Ok(true);
    }
    let store_record_changed = changed.iter().any(|path| path.trim().starts_with("store/"));
    if store_record_changed && !indexed_package_toml_provenance_entries(dir)?.is_empty() {
        return Ok(true);
    }
    Ok(false)
}

pub(in crate::registry_ops) fn validate_staged_transparency_log(dir: &Path) -> Result<()> {
    let log = git_index_file_bytes(dir, PACKAGE_PROVENANCE_TRANSPARENCY_LOG)?
        .context("staged package provenance transparency log is missing")?;
    if let Some(head_log) = head_package_provenance_transparency_log(dir)? {
        ensure_transparency_bytes_extend_head(
            dir,
            &log,
            &head_log,
            &format!("index:{PACKAGE_PROVENANCE_TRANSPARENCY_LOG}"),
        )?;
    }
    let log_text = std::str::from_utf8(&log)
        .context("decoding staged package provenance transparency log as UTF-8")?;
    let (_, _, entries) = parse_package_provenance_transparency_log(
        log_text,
        &format!("index:{PACKAGE_PROVENANCE_TRANSPARENCY_LOG}"),
    )?;
    validate_staged_package_toml_provenance_entries(dir, &entries)?;
    validate_staged_store_provenance_entries(dir, &entries)?;
    let (registry_name, trusted_keys) = package_provenance_trusted_keys(dir)?;
    for entry in &entries {
        ensure_safe_package_provenance_statement_path(&entry.body.statement.path)?;
        let statement_bytes =
            git_index_file_bytes(dir, &entry.body.statement.path)?.with_context(|| {
                format!(
                    "staged package provenance statement '{}' is missing",
                    entry.body.statement.path
                )
            })?;
        let actual = format!("sha256:{}", sha256_hex(&statement_bytes));
        if actual != entry.body.statement.jsonl_sha256 {
            bail!(
                "staged package provenance statement '{}' digest mismatch: expected '{}', got '{}'",
                entry.body.statement.path,
                entry.body.statement.jsonl_sha256,
                actual
            );
        }
        let statement_text = std::str::from_utf8(&statement_bytes).with_context(|| {
            format!(
                "decoding package provenance statement '{}' as UTF-8",
                entry.body.statement.path
            )
        })?;
        let (statement, key_id) = aos_registry_client::provenance::verify_statement_dsse_jsonl(
            statement_text,
            &trusted_keys,
        )
        .with_context(|| {
            format!(
                "verifying package provenance DSSE envelope '{}'",
                entry.body.statement.path
            )
        })?;
        aos_registry_client::provenance::verify_key_allowed_for_transparency_sequence(
            &trusted_keys,
            &key_id,
            entry.body.sequence,
        )
        .with_context(|| {
            format!(
                "verifying package provenance key lifetime for '{}'",
                entry.body.statement.path
            )
        })?;
        validate_transparency_statement(entry, &statement, &registry_name, &key_id)?;
    }
    Ok(())
}
