//! Append-only package provenance transparency log validation and extension.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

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
pub(crate) struct PackageProvenanceTransparencyLogBody {
    pub(crate) schema: String,
    pub(crate) sequence: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) previous_entry_hash: Option<String>,
    pub(crate) package: String,
    pub(crate) version: String,
    pub(crate) platform: String,
    pub(crate) store_path: String,
    pub(crate) nar_hash: String,
    pub(crate) nar_size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) root_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) root_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) root_hash_sig: Option<String>,
    pub(crate) provenance: String,
    pub(crate) measurement: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) source: Option<PackageProvenanceTransparencySource>,
    pub(crate) statement: PackageProvenanceTransparencyStatement,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PackageProvenanceTransparencySource {
    pub(crate) store_path: String,
    pub(crate) nar_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PackageProvenanceTransparencyStatement {
    pub(crate) path: String,
    pub(crate) jsonl_sha256: String,
}

/// Deterministic pending transparency-log record queued by concurrent entry
/// authoring or predecessor reuse before hash-chained emission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PendingTransparencyRecord {
    /// Output companion sort key matching sequential group-entry ordering
    /// (for example `"deploymentArtifact"` before `"deploymentArtifact.dev"`).
    pub(crate) companion_output: String,
    /// Unchained entry metadata (`sequence` and `previous_entry_hash` are
    /// assigned deterministically when the batch flushes).
    pub(crate) body: PackageProvenanceTransparencyLogBody,
}

impl PendingTransparencyRecord {
    /// Builds a validated pending record from freshly signed publication
    /// evidence without reading or writing `transparency/package-provenance.jsonl`.
    pub(in crate::registry_ops) fn from_publication(
        dir: &Path,
        coordinate: crate::registry_ops::PackageCoordinate<'_>,
        companion_output: &str,
        info: &StorePathInfo,
        source_info: Option<&StorePathInfo>,
        artifact: &PublishProvenanceArtifact,
        provenance_file_path: &Path,
    ) -> Result<Self> {
        let crate::registry_ops::PackageCoordinate {
            name,
            version,
            platform,
        } = coordinate;
        let root_digest = artifact
            .attestation
            .root_digest
            .as_deref()
            .context("package transparency entry missing root_digest")?;
        let root_hash = artifact.attestation.root_hash.clone();
        let root_hash_sig = artifact.attestation.root_hash_sig.clone();
        if root_hash.is_some() != root_hash_sig.is_some() {
            bail!(
                "package transparency entry root_hash and root_hash_sig must be declared together"
            );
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
        let measurement = artifact
            .attestation
            .measurement
            .as_deref()
            .context("package transparency entry missing measurement")?;

        Ok(Self {
            companion_output: companion_output.to_owned(),
            body: PackageProvenanceTransparencyLogBody {
                schema: PACKAGE_PROVENANCE_TRANSPARENCY_SCHEMA.to_string(),
                sequence: 0,
                previous_entry_hash: None,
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
                    jsonl_sha256: format!("sha256:{}", sha256_hex(artifact.jsonl.as_bytes())),
                },
            },
        })
    }

    fn sort_key(&self) -> (&str, &str, &str, &str, &str) {
        (
            self.body.package.as_str(),
            self.body.version.as_str(),
            self.body.platform.as_str(),
            self.companion_output.as_str(),
            self.body.provenance.as_str(),
        )
    }
}

/// Thread-safe batch collector that emits package provenance transparency-log
/// entries in canonical deterministic order in a single O(N) pass.
#[derive(Debug, Default)]
pub(crate) struct TransparencyLogBatch {
    pending: Mutex<Vec<PendingTransparencyRecord>>,
}

impl TransparencyLogBatch {
    /// Creates an empty transparency-log batch.
    #[must_use]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Queues one validated transparency record for deterministic emission.
    pub(crate) fn push(&self, record: PendingTransparencyRecord) {
        self.pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(record);
    }

    /// Sorts all queued records deterministically, verifies `HEAD` continuity
    /// once, chains sequence numbers and entry hashes in a single pass, and
    /// appends the newly chained lines to `transparency/package-provenance.jsonl`.
    pub(crate) fn flush(&self, dir: &Path) -> Result<usize> {
        let mut records = {
            let mut pending = self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *pending)
        };
        if records.is_empty() {
            return Ok(0);
        }
        records.sort_by(|left, right| left.sort_key().cmp(&right.sort_key()));

        let path = dir.join(PACKAGE_PROVENANCE_TRANSPARENCY_LOG);
        ensure_transparency_log_extends_head(dir, &path)?;

        let (mut next_sequence, mut previous_entry_hash, existing_entries) = if let Some(content) =
            crate::fs_io::read_bounded_utf8_optional(&path, MAX_TRANSPARENCY_LOG_BYTES)?
        {
            parse_package_provenance_transparency_log(&content, &path.display().to_string())?
        } else {
            (0, None, Vec::new())
        };

        let mut by_provenance: HashMap<String, PackageProvenanceTransparencyLogBody> =
            existing_entries
                .into_iter()
                .map(|entry| (entry.body.provenance.clone(), entry.body))
                .collect();

        let mut new_lines = String::new();
        let mut appended = 0usize;
        for record in records {
            let mut body = record.body;
            if let Some(existing) = by_provenance.get(&body.provenance) {
                let mut expected = body.clone();
                expected.sequence = existing.sequence;
                expected.previous_entry_hash = existing.previous_entry_hash.clone();
                if *existing == expected {
                    continue;
                }
                bail!(
                    "package transparency provenance '{}' is already bound to different publication metadata",
                    body.provenance
                );
            }

            body.sequence = next_sequence;
            body.previous_entry_hash = previous_entry_hash.clone();
            let entry_hash = package_provenance_transparency_entry_hash(&body)?;
            let entry = PackageProvenanceTransparencyLogEntry {
                body: body.clone(),
                entry_hash: entry_hash.clone(),
            };
            let line = serde_json::to_string(&entry)
                .context("serializing package transparency log entry")?;
            new_lines.push_str(&line);
            new_lines.push('\n');

            by_provenance.insert(body.provenance.clone(), body);
            previous_entry_hash = Some(entry_hash);
            next_sequence = next_sequence
                .checked_add(1)
                .context("package transparency log sequence overflow")?;
            appended += 1;
        }

        if appended == 0 {
            return Ok(0);
        }

        let parent = path
            .parent()
            .with_context(|| format!("transparency log path has no parent: {}", path.display()))?;
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .with_context(|| format!("opening {}", path.display()))?;
        file.write_all(new_lines.as_bytes())
            .with_context(|| format!("writing {}", path.display()))?;
        Ok(appended)
    }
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
