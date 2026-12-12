//! Unit tests for upstream and advisory provider payload parsers.

use crate::model::Severity;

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

    let go = br#"[{"version":"go1.24.2","stable":true},{"version":"go1.25rc1","stable":false}]"#;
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
    assert_eq!(parse_rfc3339_timestamp("2026-03-15t12:00:00z"), Some(base));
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
