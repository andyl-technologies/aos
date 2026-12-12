//! NVD CVE API v2 and CISA Known Exploited Vulnerabilities (KEV) parsers.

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

/// Parses an NVD CVE API v2 response into normalized [`AdvisoryRecord`]s.
///
/// # Errors
///
/// Returns an error if `bytes` exceeds [`super::MAX_PROVIDER_PAYLOAD_BYTES`] or is not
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
/// Returns an error if `bytes` exceeds [`super::MAX_PROVIDER_PAYLOAD_BYTES`] or lacks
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
