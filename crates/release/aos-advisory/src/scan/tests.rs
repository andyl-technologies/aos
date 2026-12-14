//! Unit tests for advisory scanning, live queries, and reporting.

use std::fs;

use aos_http::test_server::{TestHttpServer, TestResponse};

use super::*;

#[tokio::test]
async fn live_osv_batch_detail_and_exception_matching_work_end_to_end() -> Result<()> {
    let server = TestHttpServer::serve_handler(|req| {
        if req.method == "POST" && req.target == "/v1/querybatch" {
            let parsed: serde_json::Value = req
                .body_json()
                .unwrap_or_else(|_| serde_json::json!({}));
            let queries = parsed
                .get("queries")
                .and_then(serde_json::Value::as_array)
                .cloned()
                .unwrap_or_default();
            let results = queries
                .iter()
                .map(|q| {
                    let purl = q.pointer("/package/purl").and_then(serde_json::Value::as_str);
                    let name = q.pointer("/package/name").and_then(serde_json::Value::as_str);
                    if purl == Some("pkg:cargo/rsa@0.9.10") || name == Some("rsa") {
                        serde_json::json!({
                            "vulns": [{"id": "RUSTSEC-2023-0071", "modified": "2026-01-01T00:00:00Z"}]
                        })
                    } else if name == Some("openssl") {
                        serde_json::json!({
                            "vulns": [{"id": "OSV-2026-9999", "modified": "2026-10-01T00:00:00Z"}]
                        })
                    } else {
                        serde_json::json!({})
                    }
                })
                .collect::<Vec<_>>();
            return TestResponse::json(200, &serde_json::json!({ "results": results })).unwrap();
        }
        if req.method == "GET" && req.target == "/v1/vulns/RUSTSEC-2023-0071" {
            return TestResponse::json(
                200,
                &serde_json::json!({
                    "id": "RUSTSEC-2023-0071",
                    "aliases": ["CVE-2023-49092", "GHSA-c38w-74pg-36hr"],
                    "summary": "Marvin Attack: potential key recovery through timing sidechannels",
                    "database_specific": {"severity": "MODERATE"},
                    "affected": [{
                        "package": {"name": "rsa", "ecosystem": "crates.io"},
                        "ranges": [{"events": [{"introduced": "0"}]}]
                    }]
                }),
            )
            .unwrap();
        }
        if req.method == "GET" && req.target == "/v1/vulns/OSV-2026-9999" {
            return TestResponse::json(
                200,
                &serde_json::json!({
                    "id": "OSV-2026-9999",
                    "aliases": ["CVE-2026-4242"],
                    "summary": "Synthetic OpenSSL parser issue",
                    "database_specific": {"severity": "HIGH"},
                    "affected": [{
                        "package": {"name": "openssl", "ecosystem": "OSS-Fuzz"},
                        "ranges": [{"events": [{"introduced": "4.0.0"}, {"fixed": "4.0.4"}]}]
                    }]
                }),
            )
            .unwrap();
        }
        TestResponse::status(404, "Not Found", b"{}")
            .with_header("Content-Type", "application/json")
    })
    .await?;
    let osv_base = server.base_url();

    let temp = tempfile::tempdir()?;
    let root = temp.path();
    fs::create_dir_all(root.join("security/advisories"))?;
    fs::write(
        root.join("security/advisories/snapshot.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "schema": "aos.advisory-snapshot/v1",
            "generated_on": "2026-10-22",
            "maximum_age_days": 31,
            "rustsec_revision": "640bf5a9f06e66d8721e8772766531fe77c8630d",
            "native_findings": []
        }))?,
    )?;
    fs::write(
        root.join("security/advisories/exceptions.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "schema": "aos.advisory-exceptions/v1",
            "exceptions": [{
                "id": "CVE-2023-49092",
                "component": "rsa@0.9.10",
                "owner": "Hub identity maintainers",
                "reason": "Exception matched via CVE alias",
                "remediation": "Replace RSA usage",
                "expires_on": "2026-12-15"
            }]
        }))?,
    )?;
    fs::write(
        root.join("security/advisories/native-inventory.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "schema": "aos.native-advisory-inventory/v1",
            "components": [{
                "name": "openssl",
                "version": "4.0.3",
                "kind": "nix-literal",
                "path": "pkgs/security/openssl.nix",
                "field": "version"
            }]
        }))?,
    )?;

    let sbom_path = root.join("sbom.spdx.json");
    fs::write(
        &sbom_path,
        serde_json::to_vec(&serde_json::json!({
            "spdxVersion": "SPDX-2.3",
            "packages": [
                {
                    "SPDXID": "SPDXRef-rsa",
                    "name": "rsa",
                    "versionInfo": "0.9.10",
                    "externalRefs": [{
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": "pkg:cargo/rsa@0.9.10"
                    }]
                },
                {
                    "SPDXID": "SPDXRef-openssl",
                    "name": "openssl",
                    "versionInfo": "4.0.3",
                    "externalRefs": [{
                        "referenceCategory": "SECURITY",
                        "referenceType": "cpe23Type",
                        "referenceLocator": "cpe:2.3:a:openssl:openssl:4.0.3:*:*:*:*:*:*:*"
                    }]
                }
            ]
        }))?,
    )?;

    let osv_out = root.join("scan-osv-report.json");
    let live = LiveQueryConfig::new(Some(&osv_base), false, None, "AOS_GITHUB_READ_TOKEN");
    let report = evaluate_scan(
        Some(root),
        Some(&sbom_path),
        None,
        Some(&live),
        Some(&osv_out),
        CalendarDate::parse_iso("2026-10-25")?,
    )
    .await?;

    assert_eq!(report.schema_version, ADVISORY_SCAN_SCHEMA);
    assert_eq!(report.packages_scanned, 2);
    assert_eq!(report.total_findings, 2);
    assert_eq!(report.excepted_count, 1);
    assert_eq!(report.unresolved_count, 1);

    // RSA finding matched exception through its CVE-2023-49092 alias.
    let rsa_finding = report
        .findings
        .iter()
        .find(|f| f.id == "RUSTSEC-2023-0071")
        .ok_or_else(|| anyhow::anyhow!("missing rsa finding"))?;
    assert!(rsa_finding.resolved_by_exception);
    assert_eq!(rsa_finding.exception_status, FindingExceptionStatus::Active);

    // OpenSSL finding has fixed_version, severity, aliases, and is unresolved.
    let ssl_finding = report
        .findings
        .iter()
        .find(|f| f.id == "OSV-2026-9999")
        .ok_or_else(|| anyhow::anyhow!("missing openssl finding"))?;
    assert!(!ssl_finding.resolved_by_exception);
    assert_eq!(ssl_finding.fixed_version.as_deref(), Some("4.0.4"));
    assert_eq!(ssl_finding.severity.as_deref(), Some("HIGH"));
    assert_eq!(ssl_finding.aliases, vec!["CVE-2026-4242".to_string()]);

    // Written OSV report is directly parseable by `parse_osv_report` (used by `generate-disposition`).
    let emitted = parse_osv_report(&fs::read(&osv_out)?)?;
    assert_eq!(emitted.len(), 2);

    // After exception expiry, RSA finding also becomes unresolved (fail-closed).
    let expired = evaluate_scan(
        Some(root),
        Some(&sbom_path),
        Some(&osv_out),
        None,
        None,
        CalendarDate::parse_iso("2026-12-20")?,
    )
    .await?;
    assert_eq!(expired.unresolved_count, 2);
    let expired_rsa = expired
        .findings
        .iter()
        .find(|f| f.id == "RUSTSEC-2023-0071")
        .ok_or_else(|| anyhow::anyhow!("missing expired rsa finding"))?;
    assert_eq!(
        expired_rsa.exception_status,
        FindingExceptionStatus::Expired
    );
    assert!(!expired_rsa.resolved_by_exception);

    drop(server);
    Ok(())
}

#[tokio::test]
async fn live_ghsa_query_merges_findings_and_extracts_patched_version() -> Result<()> {
    let osv_server = TestHttpServer::serve_handler(|req| {
        if req.method == "POST" && req.target == "/v1/querybatch" {
            return TestResponse::json(200, &serde_json::json!({ "results": [{}] })).unwrap();
        }
        TestResponse::status(404, "Not Found", b"{}")
            .with_header("Content-Type", "application/json")
    })
    .await?;

    let ghsa_server = TestHttpServer::serve_handler(|req| {
        if req.method == "GET" && req.target.starts_with("/advisories") {
            return TestResponse::json(
                200,
                &serde_json::json!([{
                    "ghsa_id": "GHSA-test-1234-5678",
                    "cve_id": "CVE-2026-7777",
                    "summary": "Synthetic GHSA issue",
                    "severity": "critical",
                    "vulnerabilities": [{
                        "package": {"ecosystem": "rust", "name": "example"},
                        "first_patched_version": "1.0.1"
                    }]
                }]),
            )
            .unwrap();
        }
        TestResponse::status(404, "Not Found", b"[]")
            .with_header("Content-Type", "application/json")
    })
    .await?;

    let packages = vec![ScanPackage {
        name: "example".to_string(),
        version: "1.0.0".to_string(),
        ecosystem: Some("crates.io".to_string()),
        purl: Some("pkg:cargo/example@1.0.0".to_string()),
        cpe: None,
    }];
    let osv_base = osv_server.base_url();
    let ghsa_base = ghsa_server.base_url();
    let config = LiveQueryConfig::new(
        Some(&osv_base),
        true,
        Some(&ghsa_base),
        "AOS_NONEXISTENT_TEST_TOKEN",
    );
    let outcome = query_live_advisories(&packages, &config).await?;
    assert!(outcome.osv_findings.is_empty());
    assert_eq!(outcome.ghsa_findings.len(), 1);
    assert_eq!(outcome.ghsa_findings[0].id, "GHSA-test-1234-5678");
    assert_eq!(
        outcome.ghsa_findings[0].aliases,
        vec!["CVE-2026-7777".to_string()]
    );
    assert_eq!(
        outcome.ghsa_findings[0].fixed_version.as_deref(),
        Some("1.0.1")
    );
    assert_eq!(
        outcome.ghsa_findings[0].severity.as_deref(),
        Some("CRITICAL")
    );

    Ok(())
}
