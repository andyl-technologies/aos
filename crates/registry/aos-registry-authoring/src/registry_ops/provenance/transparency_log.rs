//! Append-only package provenance transparency log validation and extension.

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::registry_ops::git::{is_inside_work_tree, ref_exists, registry_relative_path};
use crate::registry_ops::provenance::PublishProvenanceArtifact;
use crate::registry_ops::provenance::staged::git_tree_file_bytes;
use crate::registry_ops::provenance::statement::{
    ensure_safe_package_provenance_statement_path, package_provenance_transparency_entry_hash,
};
use crate::registry_ops::sha256_hex;
use crate::registry_ops::store_paths::StorePathInfo;

pub(in crate::registry_ops) const PACKAGE_PROVENANCE_TRANSPARENCY_LOG: &str =
    "transparency/package-provenance.jsonl";

const PACKAGE_PROVENANCE_TRANSPARENCY_SCHEMA: &str =
    "https://andyl.com/aos/transparency/package-provenance/v1";

const MAX_PROVENANCE_FILE_BYTES: usize = 4 * 1024 * 1024;
const MAX_TRANSPARENCY_LOG_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::registry_ops) struct PackageProvenanceTransparencyLogEntry {
    pub(in crate::registry_ops) body: PackageProvenanceTransparencyLogBody,
    pub(in crate::registry_ops) entry_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::registry_ops) struct PackageProvenanceTransparencyLogBody {
    pub(in crate::registry_ops) schema: String,
    pub(in crate::registry_ops) sequence: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::registry_ops) previous_entry_hash: Option<String>,
    pub(in crate::registry_ops) package: String,
    pub(in crate::registry_ops) version: String,
    pub(in crate::registry_ops) platform: String,
    pub(in crate::registry_ops) store_path: String,
    pub(in crate::registry_ops) nar_hash: String,
    pub(in crate::registry_ops) nar_size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::registry_ops) root_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::registry_ops) root_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::registry_ops) root_hash_sig: Option<String>,
    pub(in crate::registry_ops) provenance: String,
    pub(in crate::registry_ops) measurement: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) source: Option<PackageProvenanceTransparencySource>,
    pub(super) statement: PackageProvenanceTransparencyStatement,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PackageProvenanceTransparencySource {
    pub(super) store_path: String,
    pub(super) nar_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PackageProvenanceTransparencyStatement {
    pub(super) path: String,
    pub(super) jsonl_sha256: String,
}

pub(in crate::registry_ops) fn append_package_provenance_transparency_log(
    dir: &Path,
    coordinate: crate::registry_ops::PackageCoordinate<'_>,
    info: &StorePathInfo,
    source_info: Option<&StorePathInfo>,
    artifact: &PublishProvenanceArtifact,
    provenance_file_path: &Path,
) -> Result<PathBuf> {
    let crate::registry_ops::PackageCoordinate {
        name,
        version,
        platform,
    } = coordinate;
    let path = dir.join(PACKAGE_PROVENANCE_TRANSPARENCY_LOG);
    ensure_transparency_log_extends_head(dir, &path)?;
    let (sequence, previous_entry_hash) = read_package_provenance_transparency_log_state(&path)?;
    let root_digest = artifact
        .attestation
        .root_digest
        .as_deref()
        .context("package transparency entry missing root_digest")?;
    let root_hash = artifact.attestation.root_hash.clone();
    let root_hash_sig = artifact.attestation.root_hash_sig.clone();
    if root_hash.is_some() != root_hash_sig.is_some() {
        bail!("package transparency entry root_hash and root_hash_sig must be declared together");
    }
    let provenance = artifact
        .attestation
        .provenance
        .as_deref()
        .context("package transparency entry missing provenance")?;
    if artifact.path != provenance {
        bail!(
            "package transparency entry provenance path mismatch: expected '{}', got '{}'",
            provenance,
            artifact.path
        );
    }
    let provenance_file_ref = registry_relative_path(dir, provenance_file_path)?;
    if provenance_file_ref != artifact.path {
        bail!(
            "package transparency entry provenance file mismatch: expected '{}', got '{}'",
            artifact.path,
            provenance_file_ref
        );
    }
    ensure_safe_package_provenance_statement_path(&provenance_file_ref)?;
    let provenance_file =
        crate::fs_io::read_bounded_bytes(provenance_file_path, MAX_PROVENANCE_FILE_BYTES)
            .with_context(|| {
                format!(
                    "reading provenance artifact {}",
                    provenance_file_path.display()
                )
            })?;
    let measurement = artifact
        .attestation
        .measurement
        .as_deref()
        .context("package transparency entry missing measurement")?;
    let body = PackageProvenanceTransparencyLogBody {
        schema: PACKAGE_PROVENANCE_TRANSPARENCY_SCHEMA.to_string(),
        sequence,
        previous_entry_hash,
        package: name.to_string(),
        version: version.to_string(),
        platform: platform.to_string(),
        store_path: info.path.clone(),
        nar_hash: info.nar_hash.clone(),
        nar_size: info.nar_size,
        root_digest: Some(root_digest.to_string()),
        root_hash,
        root_hash_sig,
        provenance: provenance.to_string(),
        measurement: measurement.to_string(),
        source: source_info.map(|source| PackageProvenanceTransparencySource {
            store_path: source.path.clone(),
            nar_hash: source.nar_hash.clone(),
        }),
        statement: PackageProvenanceTransparencyStatement {
            path: artifact.path.clone(),
            jsonl_sha256: format!("sha256:{}", sha256_hex(&provenance_file)),
        },
    };

    if let Some(content) =
        crate::fs_io::read_bounded_utf8_optional(&path, MAX_TRANSPARENCY_LOG_BYTES)?
    {
        let (_, _, entries) =
            parse_package_provenance_transparency_log(&content, &path.display().to_string())?;
        if let Some(existing) = entries
            .iter()
            .find(|entry| entry.body.provenance == body.provenance)
        {
            let mut expected = body.clone();
            expected.sequence = existing.body.sequence;
            expected.previous_entry_hash = existing.body.previous_entry_hash.clone();
            if existing.body == expected {
                return Ok(path);
            }
            bail!(
                "package transparency provenance '{}' is already bound to different publication metadata",
                body.provenance
            );
        }
    }

    let entry_hash = package_provenance_transparency_entry_hash(&body)?;
    let entry = PackageProvenanceTransparencyLogEntry { body, entry_hash };
    let parent = path
        .parent()
        .with_context(|| format!("transparency log path has no parent: {}", path.display()))?;
    fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .with_context(|| format!("opening {}", path.display()))?;
    let line =
        serde_json::to_string(&entry).context("serializing package transparency log entry")?;
    writeln!(file, "{line}").with_context(|| format!("writing {}", path.display()))?;
    Ok(path)
}

pub(in crate::registry_ops) fn read_package_provenance_transparency_log_state(
    path: &Path,
) -> Result<(u64, Option<String>)> {
    let Some(content) = crate::fs_io::read_bounded_utf8_optional(path, MAX_TRANSPARENCY_LOG_BYTES)?
    else {
        return Ok((0, None));
    };
    let (next_sequence, previous_entry_hash, _) =
        parse_package_provenance_transparency_log(&content, &path.display().to_string())?;
    Ok((next_sequence, previous_entry_hash))
}

pub(in crate::registry_ops) fn parse_package_provenance_transparency_log(
    content: &str,
    source: &str,
) -> Result<(
    u64,
    Option<String>,
    Vec<PackageProvenanceTransparencyLogEntry>,
)> {
    let mut next_sequence = 0u64;
    let mut previous_entry_hash: Option<String> = None;
    let mut entries = Vec::new();
    for (line_index, line) in content.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let entry: PackageProvenanceTransparencyLogEntry = serde_json::from_str(line)
            .with_context(|| {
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
        let expected_entry_hash = package_provenance_transparency_entry_hash(&entry.body)
            .with_context(|| {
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

fn ensure_transparency_log_extends_head(dir: &Path, path: &Path) -> Result<()> {
    let Some(head_log) = head_package_provenance_transparency_log(dir)? else {
        return Ok(());
    };
    let current = crate::fs_io::read_bounded_bytes_optional(path, MAX_TRANSPARENCY_LOG_BYTES)?
        .unwrap_or_default();
    ensure_transparency_bytes_extend_head(dir, &current, &head_log, &path.display().to_string())
}

pub(in crate::registry_ops) fn ensure_transparency_bytes_extend_head(
    dir: &Path,
    current: &[u8],
    head_log: &[u8],
    source: &str,
) -> Result<()> {
    if !current.starts_with(head_log) {
        bail!(
            "package transparency log {source} does not extend committed HEAD:{PACKAGE_PROVENANCE_TRANSPARENCY_LOG}; restore the committed prefix before publishing"
        );
    }
    let head_text = std::str::from_utf8(head_log)
        .with_context(|| format!("decoding HEAD:{PACKAGE_PROVENANCE_TRANSPARENCY_LOG} as UTF-8"))?;
    parse_package_provenance_transparency_log(
        head_text,
        &format!("HEAD:{PACKAGE_PROVENANCE_TRANSPARENCY_LOG}"),
    )
    .with_context(|| {
        format!(
            "validating HEAD:{PACKAGE_PROVENANCE_TRANSPARENCY_LOG} in {}",
            dir.display()
        )
    })?;
    Ok(())
}

pub(in crate::registry_ops) fn head_package_provenance_transparency_log(
    dir: &Path,
) -> Result<Option<Vec<u8>>> {
    if !is_inside_work_tree(dir) || !ref_exists(dir, "HEAD")? {
        return Ok(None);
    }
    git_tree_file_bytes(dir, "HEAD", PACKAGE_PROVENANCE_TRANSPARENCY_LOG)
}
