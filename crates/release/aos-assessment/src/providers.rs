//! Runtime-independent parsers for upstream and advisory provider payloads.
//!
//! Callers execute HTTP requests in their native or WebAssembly runtime and pass
//! bounded response bytes here. Parsers perform no network, filesystem, or clock
//! I/O and reject malformed or oversized payloads fail-closed.

use std::collections::BTreeSet;

use anyhow::{Context as _, Result, bail};
use serde_json::Value;

use crate::model::{
    AdvisoryPackage, AdvisoryProvider, AdvisoryRecord, AffectedRange, Severity, Timestamp,
    UpstreamCandidate, VersionScheme,
};

/// Maximum JSON payload bytes accepted by provider parsers (8 MiB).
pub const MAX_PROVIDER_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;

/// Maximum single-line summary length stored on normalized advisory records.
const MAX_SUMMARY_BYTES: usize = 2048;

/// Maximum reference URLs retained per advisory record.
const MAX_REFERENCES: usize = 32;

/// Extracts candidate vulnerability IDs from an OSV `POST /v1/querybatch` response.
///
/// The returned vector preserves input query order so callers can correlate each
/// batch entry back to its queried package identity.
///
/// # Errors
///
/// Returns an error if `bytes` exceeds [`MAX_PROVIDER_PAYLOAD_BYTES`] or is not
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

/// Parses an NVD CVE API v2 response into normalized [`AdvisoryRecord`]s.
///
/// # Errors
///
/// Returns an error if `bytes` exceeds [`MAX_PROVIDER_PAYLOAD_BYTES`] or is not
/// a valid NVD API v2 object containing a `vulnerabilities` array.
pub fn parse_nvd_response(bytes: &[u8]) -> Result<Vec<AdvisoryRecord>> {
    let root = parse_bounded_json(bytes, "NVD CVE response")?;
    let items = root
        .get("vulnerabilities")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow::anyhow!("NVD response missing 'vulnerabilities' array"))?;

    let mut records = Vec::with_capacity(items.len());
    for wrapper in items {
        let Some(cve) = wrapper.get("cve") else {
            continue;
        };
        let Some(advisory_id) = cve
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|id| !id.is_empty())
        else {
            continue;
        };

        let withdrawn = cve
            .get("vulnStatus")
            .and_then(Value::as_str)
            .is_some_and(|status| status.eq_ignore_ascii_case("Rejected"));

        let summary = cve
            .get("descriptions")
            .and_then(Value::as_array)
            .and_then(|list| {
                list.iter()
                    .find(|item| item.get("lang").and_then(Value::as_str) == Some("en"))
                    .or_else(|| list.first())
            })
            .and_then(|item| item.get("value").and_then(Value::as_str))
            .map(sanitize_summary)
            .unwrap_or_else(|| "Advisory details unavailable".to_owned());

        let modified_at = cve
            .get("lastModified")
            .and_then(Value::as_str)
            .and_then(parse_rfc3339_timestamp);

        let (severity, cvss_tenths) = extract_nvd_severity(cve);
        let affected = extract_nvd_affected(cve);
        let references = extract_references(cve.get("references").and_then(Value::as_array));

        records.push(AdvisoryRecord {
            provider: AdvisoryProvider::Nvd,
            advisory_id: advisory_id.to_owned(),
            aliases: BTreeSet::new(),
            severity,
            cvss_tenths,
            summary,
            withdrawn,
            modified_at,
            affected,
            references,
        });
    }
    Ok(records)
}

/// Parses a CISA Known Exploited Vulnerabilities (KEV) JSON catalog into a set of CVE IDs.
///
/// # Errors
///
/// Returns an error if `bytes` exceeds [`MAX_PROVIDER_PAYLOAD_BYTES`] or lacks
/// the `vulnerabilities` array.
pub fn parse_kev_catalog(bytes: &[u8]) -> Result<BTreeSet<String>> {
    let root = parse_bounded_json(bytes, "CISA KEV catalog")?;
    let items = root
        .get("vulnerabilities")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow::anyhow!("KEV catalog missing 'vulnerabilities' array"))?;

    let mut cves = BTreeSet::new();
    for entry in items {
        if let Some(cve) = entry.get("cveID").and_then(Value::as_str) {
            let trimmed = cve.trim();
            if !trimmed.is_empty() {
                cves.insert(trimmed.to_owned());
            }
        }
    }
    Ok(cves)
}

/// Parses a GitHub Releases API JSON array into normalized [`UpstreamCandidate`]s.
///
/// Draft releases are ignored; `tag_prefix` is stripped from `tag_name` when
/// deriving the comparison `version`.
///
/// # Errors
///
/// Returns an error if `bytes` is oversized or not a JSON array.
pub fn parse_github_releases(bytes: &[u8], tag_prefix: &str) -> Result<Vec<UpstreamCandidate>> {
    let root = parse_bounded_json(bytes, "GitHub releases")?;
    let items = root
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("GitHub releases payload must be a JSON array"))?;

    let mut candidates = Vec::new();
    for item in items {
        if item.get("draft").and_then(Value::as_bool).unwrap_or(false) {
            continue;
        }
        let Some(tag_name) = item
            .get("tag_name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
        else {
            continue;
        };
        let Some(version) = strip_tag_prefix(tag_name, tag_prefix) else {
            continue;
        };
        let prerelease = item
            .get("prerelease")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || looks_like_prerelease(version);
        let published_at = item
            .get("published_at")
            .and_then(Value::as_str)
            .or_else(|| item.get("created_at").and_then(Value::as_str))
            .and_then(parse_rfc3339_timestamp);

        candidates.push(UpstreamCandidate {
            upstream_id: tag_name.to_owned(),
            version: version.to_owned(),
            prerelease,
            published_at,
        });
    }
    Ok(candidates)
}

/// Parses a GitHub Tags API JSON array into normalized [`UpstreamCandidate`]s.
///
/// # Errors
///
/// Returns an error if `bytes` is oversized or not a JSON array.
pub fn parse_github_tags(bytes: &[u8], tag_prefix: &str) -> Result<Vec<UpstreamCandidate>> {
    let root = parse_bounded_json(bytes, "GitHub tags")?;
    let items = root
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("GitHub tags payload must be a JSON array"))?;

    let mut candidates = Vec::new();
    for item in items {
        let Some(name) = item
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
        else {
            continue;
        };
        let Some(version) = strip_tag_prefix(name, tag_prefix) else {
            continue;
        };
        candidates.push(UpstreamCandidate {
            upstream_id: name.to_owned(),
            version: version.to_owned(),
            prerelease: looks_like_prerelease(version),
            published_at: None,
        });
    }
    Ok(candidates)
}

/// Parses a Go downloads API JSON array (`https://go.dev/dl/?mode=json&include=all`).
///
/// # Errors
///
/// Returns an error if `bytes` is oversized or not a JSON array.
pub fn parse_go_releases(bytes: &[u8]) -> Result<Vec<UpstreamCandidate>> {
    let root = parse_bounded_json(bytes, "Go releases")?;
    let items = root
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("Go releases payload must be a JSON array"))?;

    let mut candidates = Vec::new();
    for item in items {
        let Some(raw_version) = item
            .get("version")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
        else {
            continue;
        };
        let Some(version) = raw_version.strip_prefix("go") else {
            continue;
        };
        let stable = item.get("stable").and_then(Value::as_bool).unwrap_or(false);
        candidates.push(UpstreamCandidate {
            upstream_id: raw_version.to_owned(),
            version: version.to_owned(),
            prerelease: !stable || looks_like_prerelease(version),
            published_at: None,
        });
    }
    Ok(candidates)
}

/// Strips control characters and bounds summary text to [`MAX_SUMMARY_BYTES`].
#[must_use]
pub fn sanitize_summary(raw: &str) -> String {
    let mut output = String::new();
    let mut previous_space = false;
    for ch in raw.chars() {
        if ch.is_control() {
            if !previous_space && !output.is_empty() {
                output.push(' ');
                previous_space = true;
            }
            continue;
        }
        let next_len = output.len() + ch.len_utf8();
        if next_len > MAX_SUMMARY_BYTES {
            break;
        }
        previous_space = ch.is_whitespace();
        output.push(ch);
    }
    let trimmed = output.trim();
    if trimmed.is_empty() {
        "Advisory details unavailable".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Parses an RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SS(.frac)?(Z|±HH:MM)`) into
/// a UTC [`Timestamp`].
///
/// Numeric timezone offsets (`+HH:MM` / `-HH:MM`) are validated and converted
/// to UTC; missing or malformed timezone specifiers and pre-epoch timestamps
/// are rejected.
#[must_use]
pub fn parse_rfc3339_timestamp(raw: &str) -> Option<Timestamp> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() < 20 || (bytes[10] != b'T' && bytes[10] != b't') {
        return None;
    }

    let (body, offset_secs) = if matches!(bytes[bytes.len() - 1], b'Z' | b'z') {
        (&trimmed[..trimmed.len() - 1], 0_i64)
    } else if bytes.len() >= 25 {
        let tz_start = bytes.len() - 6;
        let tz = &bytes[tz_start..];
        let sign: i64 = match tz[0] {
            b'+' => 1,
            b'-' => -1,
            _ => return None,
        };
        if tz[3] != b':'
            || !tz[1].is_ascii_digit()
            || !tz[2].is_ascii_digit()
            || !tz[4].is_ascii_digit()
            || !tz[5].is_ascii_digit()
        {
            return None;
        }
        let tz_hour = i64::from((tz[1] - b'0') * 10 + (tz[2] - b'0'));
        let tz_minute = i64::from((tz[4] - b'0') * 10 + (tz[5] - b'0'));
        if tz_hour >= 24 || tz_minute >= 60 {
            return None;
        }
        (&trimmed[..tz_start], sign * (tz_hour * 3_600 + tz_minute * 60))
    } else {
        return None;
    };

    let mut normalized = String::with_capacity(body.len() + 1);
    normalized.push_str(&body[..10]);
    normalized.push('T');
    normalized.push_str(&body[11..]);
    normalized.push('Z');

    let local_secs = i64::try_from(aos_core::time::parse_rfc3339_utc_secs(&normalized).ok()?).ok()?;
    let utc_secs = u64::try_from(local_secs.checked_sub(offset_secs)?).ok()?;
    Timestamp::from_unix_seconds(utc_secs).ok()
}

/// Parses a decimal CVSS score string or JSON number into integer tenths (0..=100) without floats.
#[must_use]
pub fn parse_cvss_tenths_str(raw: &str) -> Option<u16> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (whole_str, frac_str) = match trimmed.split_once('.') {
        Some((w, f)) => (w, f),
        None => (trimmed, "0"),
    };
    if whole_str.is_empty() || !whole_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if frac_str.is_empty() || !frac_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let whole: u16 = whole_str.parse().ok()?;
    let first_frac = u16::from(frac_str.as_bytes()[0] - b'0');
    let tenths = whole.checked_mul(10)?.checked_add(first_frac)?;
    (tenths <= 100).then_some(tenths)
}

fn parse_bounded_json(bytes: &[u8], label: &str) -> Result<Value> {
    if bytes.len() > MAX_PROVIDER_PAYLOAD_BYTES {
        bail!("{label} payload exceeds maximum size of {MAX_PROVIDER_PAYLOAD_BYTES} bytes");
    }
    serde_json::from_slice(bytes).with_context(|| format!("parsing {label} JSON"))
}

fn strip_tag_prefix<'a>(tag: &'a str, prefix: &str) -> Option<&'a str> {
    if prefix.is_empty() {
        Some(tag)
    } else {
        tag.strip_prefix(prefix).filter(|rest| !rest.is_empty())
    }
}

fn looks_like_prerelease(version: &str) -> bool {
    let lower = version.to_ascii_lowercase();
    lower.contains("-alpha")
        || lower.contains("-beta")
        || lower.contains("-rc")
        || lower.contains("alpha")
        || lower.contains("beta")
        || lower.contains("rc.")
        || lower.contains("-pre")
        || lower.contains("-dev")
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

fn extract_nvd_severity(cve: &Value) -> (Severity, Option<u16>) {
    let Some(metrics) = cve.get("metrics") else {
        return (Severity::Unknown, None);
    };
    for key in [
        "cvssMetricV40",
        "cvssMetricV31",
        "cvssMetricV30",
        "cvssMetricV2",
    ] {
        let Some(entries) = metrics.get(key).and_then(Value::as_array) else {
            continue;
        };
        let Some(first) = entries.first() else {
            continue;
        };
        let data = first.get("cvssData");
        let tenths = data
            .and_then(|d| d.get("baseScore"))
            .and_then(|value| parse_cvss_tenths_str(&value.to_string()));
        let severity = data
            .and_then(|d| d.get("baseSeverity"))
            .and_then(Value::as_str)
            .and_then(Severity::parse)
            .or_else(|| {
                first
                    .get("baseSeverity")
                    .and_then(Value::as_str)
                    .and_then(Severity::parse)
            })
            .or_else(|| tenths.map(Severity::from_cvss_tenths))
            .unwrap_or(Severity::Unknown);
        return (severity, tenths);
    }
    (Severity::Unknown, None)
}

fn extract_nvd_affected(cve: &Value) -> Vec<AdvisoryPackage> {
    let mut packages = Vec::new();
    let Some(configs) = cve.get("configurations").and_then(Value::as_array) else {
        return packages;
    };
    for config in configs {
        let Some(nodes) = config.get("nodes").and_then(Value::as_array) else {
            continue;
        };
        for node in nodes {
            let Some(matches) = node.get("cpeMatch").and_then(Value::as_array) else {
                continue;
            };
            for item in matches {
                if !item
                    .get("vulnerable")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                {
                    continue;
                }
                let Some(criteria) = item.get("criteria").and_then(Value::as_str) else {
                    continue;
                };
                let parts: Vec<&str> = criteria.split(':').collect();
                if parts.len() < 6 || parts[0] != "cpe" || parts[1] != "2.3" {
                    continue;
                }
                let cpe_prefix = format!("cpe:2.3:{}:{}:{}", parts[2], parts[3], parts[4]);
                let exact_version = parts[5];

                let introduced = item
                    .get("versionStartIncluding")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let fixed = item
                    .get("versionEndExcluding")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let last_affected = item
                    .get("versionEndIncluding")
                    .and_then(Value::as_str)
                    .map(str::to_owned);

                let exact_versions = if exact_version != "*" && exact_version != "-" {
                    vec![exact_version.to_owned()]
                } else {
                    Vec::new()
                };

                packages.push(AdvisoryPackage {
                    ecosystem: None,
                    name: None,
                    purl: None,
                    cpe_prefix: Some(cpe_prefix),
                    ranges: vec![AffectedRange {
                        scheme: VersionScheme::Numeric,
                        introduced,
                        fixed,
                        last_affected,
                        exact_versions,
                    }],
                });
            }
        }
    }
    packages
}

fn extract_references(items: Option<&Vec<Value>>) -> Vec<String> {
    let mut refs = BTreeSet::new();
    if let Some(list) = items {
        for entry in list {
            if let Some(url) = entry.get("url").and_then(Value::as_str) {
                let trimmed = url.trim();
                if trimmed.starts_with("https://") && trimmed.len() <= 2048 {
                    refs.insert(trimmed.to_owned());
                    if refs.len() >= MAX_REFERENCES {
                        break;
                    }
                }
            }
        }
    }
    refs.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_osv_batch_and_vuln_deterministically() {
        let batch =
            br#"{"results":[{"vulns":[{"id":"GHSA-1111-2222-3333"},{"id":"CVE-2025-0001"}]},{}]}"#;
        let ids = parse_osv_batch_response(batch).expect("valid batch");
        assert_eq!(ids.len(), 2);
        assert_eq!(ids[0], vec!["CVE-2025-0001", "GHSA-1111-2222-3333"]);
        assert!(ids[1].is_empty());

        let vuln = br#"{
            "id": "GHSA-1111-2222-3333",
            "aliases": ["CVE-2025-0001"],
            "summary": "Buffer overflow\nin parser",
            "modified": "2026-03-15T12:00:00Z",
            "database_specific": {"severity": "HIGH"},
            "affected": [{
                "package": {"ecosystem": "crates.io", "name": "demo"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.2.3"}]}]
            }],
            "references": [{"url": "https://example.org/advisory/1"}]
        }"#;
        let record = parse_osv_vuln(vuln).expect("valid vuln");
        assert_eq!(record.advisory_id, "GHSA-1111-2222-3333");
        assert!(record.aliases.contains("CVE-2025-0001"));
        assert_eq!(record.severity, Severity::High);
        assert_eq!(record.summary, "Buffer overflow in parser");
        assert_eq!(record.affected.len(), 1);
        assert_eq!(record.affected[0].ranges[0].fixed.as_deref(), Some("1.2.3"));
    }

    #[test]
    fn parses_nvd_and_kev_without_floating_point() {
        let nvd = br#"{
            "vulnerabilities": [{
                "cve": {
                    "id": "CVE-2026-4242",
                    "vulnStatus": "Analyzed",
                    "lastModified": "2026-05-01T00:00:00Z",
                    "descriptions": [{"lang": "en", "value": "Memory corruption in zlib"}],
                    "metrics": {
                        "cvssMetricV31": [{
                            "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}
                        }]
                    },
                    "configurations": [{
                        "nodes": [{
                            "cpeMatch": [{
                                "vulnerable": true,
                                "criteria": "cpe:2.3:a:zlib:zlib:*:*:*:*:*:*:*:*",
                                "versionEndExcluding": "1.3.2"
                            }]
                        }]
                    }]
                }
            }]
        }"#;
        let records = parse_nvd_response(nvd).expect("valid nvd");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].severity, Severity::Critical);
        assert_eq!(records[0].cvss_tenths, Some(98));
        assert_eq!(
            records[0].affected[0].cpe_prefix.as_deref(),
            Some("cpe:2.3:a:zlib:zlib")
        );

        let kev = br#"{"vulnerabilities":[{"cveID":"CVE-2026-4242"}]}"#;
        let cves = parse_kev_catalog(kev).expect("valid kev");
        assert!(cves.contains("CVE-2026-4242"));
    }

    #[test]
    fn parses_github_and_go_releases() {
        let gh = br#"[
            {"tag_name":"v1.3.2","draft":false,"prerelease":false,"published_at":"2026-01-10T00:00:00Z"},
            {"tag_name":"v1.4.0-rc1","draft":false,"prerelease":true,"published_at":"2026-01-11T00:00:00Z"},
            {"tag_name":"v1.5.0","draft":true}
        ]"#;
        let candidates = parse_github_releases(gh, "v").expect("valid gh");
        assert_eq!(candidates.len(), 2);
        assert_eq!(candidates[0].version, "1.3.2");
        assert!(!candidates[0].prerelease);
        assert!(candidates[1].prerelease);

        let go =
            br#"[{"version":"go1.24.2","stable":true},{"version":"go1.25rc1","stable":false}]"#;
        let go_candidates = parse_go_releases(go).expect("valid go");
        assert_eq!(go_candidates.len(), 2);
        assert_eq!(go_candidates[0].version, "1.24.2");
        assert!(!go_candidates[0].prerelease);
        assert!(go_candidates[1].prerelease);
    }

    #[test]
    fn rfc3339_timestamp_applies_timezone_offsets_and_rejects_malformed() {
        let base = parse_rfc3339_timestamp("2026-03-15T12:00:00Z").expect("utc");
        assert_eq!(
            parse_rfc3339_timestamp("2026-03-15T12:00:00.987Z"),
            Some(base)
        );
        assert_eq!(
            parse_rfc3339_timestamp("2026-03-15t12:00:00z"),
            Some(base)
        );
        assert_eq!(
            parse_rfc3339_timestamp("2026-03-15T17:30:00+05:30"),
            Some(base)
        );
        assert_eq!(
            parse_rfc3339_timestamp("2026-03-15T17:30:00.250+05:30"),
            Some(base)
        );
        assert_eq!(
            parse_rfc3339_timestamp("2026-03-15T08:00:00-04:00"),
            Some(base)
        );
        assert_eq!(
            parse_rfc3339_timestamp("2026-03-15T12:00:00+00:00"),
            Some(base)
        );

        for invalid in [
            "2026-03-15T12:00:00",
            "2026-03-15T12:00:00+24:00",
            "2026-03-15T12:00:00+05:60",
            "2026-03-15T12:00:00+5:30",
            "1970-01-01T01:00:00+02:00",
            "2026-03-15T12:00:00.Z",
        ] {
            assert_eq!(
                parse_rfc3339_timestamp(invalid),
                None,
                "expected {invalid:?} to be rejected"
            );
        }
    }
}
