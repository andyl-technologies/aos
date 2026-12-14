//! OSV querybatch and vulnerability payload parsers.

use std::collections::BTreeSet;

use anyhow::Result;
use serde_json::Value;

use crate::model::{
    AdvisoryPackage, AdvisoryProvider, AdvisoryRecord, AffectedRange, Severity, VersionScheme,
};

use super::{
    extract_references, parse_bounded_json, parse_cvss_tenths_str, parse_rfc3339_timestamp,
    sanitize_summary,
};

/// Extracts candidate vulnerability IDs from an OSV `POST /v1/querybatch` response.
///
/// The returned vector preserves input query order so callers can correlate each
/// batch entry back to its queried package identity.
///
/// # Errors
///
/// Returns an error if `bytes` exceeds [`super::MAX_PROVIDER_PAYLOAD_BYTES`] or is not
/// a valid OSV batch response object.
pub fn parse_osv_batch_response(bytes: &[u8]) -> Result<Vec<Vec<String>>> {
    let root = parse_bounded_json(bytes, "OSV querybatch")?;
    let results = root
        .get("results")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow::anyhow!("OSV querybatch response missing 'results' array"))?;

    let mut out = Vec::with_capacity(results.len());
    for entry in results {
        let mut ids = BTreeSet::new();
        if let Some(vulns) = entry.get("vulns").and_then(Value::as_array) {
            for vuln in vulns {
                if let Some(id) = vuln.get("id").and_then(Value::as_str)
                    && !id.trim().is_empty()
                {
                    ids.insert(id.trim().to_owned());
                }
            }
        }
        out.push(ids.into_iter().collect());
    }
    Ok(out)
}

/// Parses one OSV vulnerability JSON object (`GET /v1/vulns/<id>`) into an [`AdvisoryRecord`].
///
/// # Errors
///
/// Returns an error if `bytes` is oversized, malformed JSON, or lacks an `id`.
pub fn parse_osv_vuln(bytes: &[u8]) -> Result<AdvisoryRecord> {
    let root = parse_bounded_json(bytes, "OSV vulnerability")?;
    parse_osv_vuln_value(&root)
}

/// Parses one OSV vulnerability JSON value into an [`AdvisoryRecord`].
///
/// # Errors
///
/// Returns an error if `root` lacks a non-empty `id` field.
pub fn parse_osv_vuln_value(root: &Value) -> Result<AdvisoryRecord> {
    let advisory_id = root
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| anyhow::anyhow!("OSV record missing non-empty 'id'"))?
        .to_owned();

    let mut aliases = BTreeSet::new();
    if let Some(items) = root.get("aliases").and_then(Value::as_array) {
        for alias in items.iter().filter_map(Value::as_str) {
            let trimmed = alias.trim();
            if !trimmed.is_empty() && trimmed != advisory_id {
                aliases.insert(trimmed.to_owned());
            }
        }
    }

    let summary = root
        .get("summary")
        .and_then(Value::as_str)
        .or_else(|| root.get("details").and_then(Value::as_str))
        .map(sanitize_summary)
        .unwrap_or_else(|| "Advisory details unavailable".to_owned());

    let withdrawn = root
        .get("withdrawn")
        .and_then(Value::as_str)
        .is_some_and(|value| !value.trim().is_empty());

    let modified_at = root
        .get("modified")
        .and_then(Value::as_str)
        .and_then(parse_rfc3339_timestamp);

    let (severity, cvss_tenths) = extract_osv_severity(root);

    let mut affected = Vec::new();
    if let Some(entries) = root.get("affected").and_then(Value::as_array) {
        for entry in entries {
            if let Some(pkg) = parse_osv_affected(entry) {
                affected.push(pkg);
            }
        }
    }

    let references = extract_references(root.get("references").and_then(Value::as_array));

    Ok(AdvisoryRecord {
        provider: AdvisoryProvider::Osv,
        advisory_id,
        aliases,
        severity,
        cvss_tenths,
        summary,
        withdrawn,
        modified_at,
        affected,
        references,
    })
}

fn extract_osv_severity(root: &Value) -> (Severity, Option<u16>) {
    let db_severity = root
        .get("database_specific")
        .and_then(|db| db.get("severity"))
        .and_then(Value::as_str)
        .and_then(Severity::parse);

    // Check explicit numeric CVSS scores if present in database_specific or severity entries.
    let mut best_tenths: Option<u16> = None;
    if let Some(entries) = root.get("severity").and_then(Value::as_array) {
        for entry in entries {
            if let Some(score) = entry.get("score").and_then(Value::as_str)
                && let Some(tenths) = parse_cvss_tenths_str(score)
            {
                best_tenths = Some(best_tenths.map_or(tenths, |prev| prev.max(tenths)));
            }
        }
    }

    let severity = match (db_severity, best_tenths) {
        (Some(sev), _) => sev,
        (None, Some(tenths)) => Severity::from_cvss_tenths(tenths),
        (None, None) => Severity::Unknown,
    };
    (severity, best_tenths)
}

fn parse_osv_affected(entry: &Value) -> Option<AdvisoryPackage> {
    let package = entry.get("package");
    let ecosystem = package
        .and_then(|p| p.get("ecosystem"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let name = package
        .and_then(|p| p.get("name"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let purl = package
        .and_then(|p| p.get("purl"))
        .and_then(Value::as_str)
        .map(str::to_owned);

    if ecosystem.is_none() && name.is_none() && purl.is_none() {
        return None;
    }

    let exact_versions: Vec<String> = entry
        .get("versions")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();

    let mut ranges = Vec::new();
    if let Some(raw_ranges) = entry.get("ranges").and_then(Value::as_array) {
        for raw_range in raw_ranges {
            let range_type = raw_range.get("type").and_then(Value::as_str).unwrap_or("");
            let scheme = match range_type {
                "SEMVER" => VersionScheme::Semver,
                "ECOSYSTEM" => VersionScheme::Numeric,
                _ => VersionScheme::Provider,
            };
            let Some(events) = raw_range.get("events").and_then(Value::as_array) else {
                continue;
            };

            let mut current_introduced: Option<String> = None;
            for event in events {
                if let Some(intro) = event.get("introduced").and_then(Value::as_str) {
                    if let Some(prev_intro) = current_introduced.replace(intro.to_owned()) {
                        ranges.push(AffectedRange {
                            scheme,
                            introduced: Some(prev_intro),
                            fixed: None,
                            last_affected: None,
                            exact_versions: Vec::new(),
                        });
                    }
                } else if let Some(fixed) = event.get("fixed").and_then(Value::as_str) {
                    ranges.push(AffectedRange {
                        scheme,
                        introduced: current_introduced.take(),
                        fixed: Some(fixed.to_owned()),
                        last_affected: None,
                        exact_versions: Vec::new(),
                    });
                } else if let Some(last) = event.get("last_affected").and_then(Value::as_str) {
                    ranges.push(AffectedRange {
                        scheme,
                        introduced: current_introduced.take(),
                        fixed: None,
                        last_affected: Some(last.to_owned()),
                        exact_versions: Vec::new(),
                    });
                }
            }
            if let Some(open_intro) = current_introduced {
                ranges.push(AffectedRange {
                    scheme,
                    introduced: Some(open_intro),
                    fixed: None,
                    last_affected: None,
                    exact_versions: Vec::new(),
                });
            }
        }
    }

    if !exact_versions.is_empty() {
        ranges.push(AffectedRange {
            scheme: VersionScheme::Semver,
            introduced: None,
            fixed: None,
            last_affected: None,
            exact_versions,
        });
    }

    Some(AdvisoryPackage {
        ecosystem,
        name,
        purl,
        cpe_prefix: None,
        ranges,
    })
}
