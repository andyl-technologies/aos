//! Unit tests for disposition generation, snapshot refresh, and live OSV scan merging.

use super::*;

#[tokio::test]
async fn generate_and_verify_disposition_round_trips_canonically() -> Result<()> {
    let fixture = AdvisoryFixture::new()?;
    let (plan_path, sbom_path, plan_digest, sbom_digest) =
        test_plan_and_sbom(&fixture.root, MAIN_REGISTRY)?;
    let output_path = fixture.root.join("advisory-disposition.json");

    // Stale snapshot must fail closed.
    let stale_err = generate_disposition(&DispositionRequest {
        repo: &fixture.root,
        plan_path: &plan_path,
        sbom_path: &sbom_path,
        output_path: &output_path,
        today: CalendarDate::parse_iso("2026-11-30")?,
        reviewed_at: "2026-11-30T00:00:00Z",
        authority_id: "release-security-review",
        osv_report_path: None,
        live_config: None,
        allow_unresolved: false,
    })
    .await;
    assert!(stale_err.is_err());
    assert!(!output_path.exists());

    // Fresh snapshot generates canonical disposition verified by both
    // `verify-disposition` and the exact `aos-release-format` canonical parser.
    let generated = generate_disposition(&DispositionRequest {
        repo: &fixture.root,
        plan_path: &plan_path,
        sbom_path: &sbom_path,
        output_path: &output_path,
        today: CalendarDate::parse_iso("2026-10-25")?,
        reviewed_at: "2026-10-25T00:00:00Z",
        authority_id: "release-security-review",
        osv_report_path: None,
        live_config: None,
        allow_unresolved: false,
    })
    .await?;
    assert_eq!(generated.plan_digest, plan_digest.to_string());
    assert_eq!(generated.sbom_digest, sbom_digest.to_string());
    assert!(generated.unresolved_advisories.is_empty());

    let raw_bytes = fs::read(&output_path)?;
    canonical::require_canonical(&raw_bytes, "advisory disposition")?;
    let parsed: AdvisoryDispositionV1 =
        canonical::from_slice(&raw_bytes, "advisory disposition")?;
    assert_eq!(parsed.schema_version, ADVISORY_DISPOSITION_V1);
    assert_eq!(parsed.plan_digest, plan_digest);
    assert_eq!(parsed.sbom_digest, sbom_digest);
    assert_eq!(parsed.sources.len(), 2);

    let verified = verify_disposition_files(&plan_path, &sbom_path, &output_path);
    assert!(
        verified.valid,
        "unexpected verify error: {:?}",
        verified.error
    );
    Ok(())
}

#[tokio::test]
async fn unresolved_advisories_fail_closed_unless_allowed_and_tier_enforced() -> Result<()> {
    let fixture = AdvisoryFixture::new()?;
    let (prod_plan, sbom_path, _, _) = test_plan_and_sbom(&fixture.root, MAIN_REGISTRY)?;
    let exp_dir = fixture.root.join("exp");
    fs::create_dir_all(&exp_dir)?;
    let (exp_plan, exp_sbom, _, _) = test_plan_and_sbom(&exp_dir, EXPERIMENTAL_REGISTRY)?;

    let osv_path = fixture.root.join("osv.json");
    fs::write(
        &osv_path,
        serde_json::to_vec(&serde_json::json!({
            "results": [{
                "packages": [{
                    "package": {
                        "name": "example",
                        "version": "1.0.0",
                        "ecosystem": "crates.io"
                    },
                    "vulnerabilities": [{
                        "id": "GHSA-0000-0000-0000"
                    }]
                }]
            }]
        }))?,
    )?;

    let output_path = fixture.root.join("draft-disposition.json");

    // Refuses without --allow-unresolved.
    assert!(
        generate_disposition(&DispositionRequest {
            repo: &fixture.root,
            plan_path: &prod_plan,
            sbom_path: &sbom_path,
            output_path: &output_path,
            today: CalendarDate::parse_iso("2026-10-25")?,
            reviewed_at: "2026-10-25T00:00:00Z",
            authority_id: "release-security-review",
            osv_report_path: Some(&osv_path),
            live_config: None,
            allow_unresolved: false,
        })
        .await
        .is_err()
    );
    assert!(!output_path.exists());

    // Succeeds as draft with --allow-unresolved, but production verify rejects it.
    let draft = generate_disposition(&DispositionRequest {
        repo: &fixture.root,
        plan_path: &prod_plan,
        sbom_path: &sbom_path,
        output_path: &output_path,
        today: CalendarDate::parse_iso("2026-10-25")?,
        reviewed_at: "2026-10-25T00:00:00Z",
        authority_id: "release-security-review",
        osv_report_path: Some(&osv_path),
        live_config: None,
        allow_unresolved: true,
    })
    .await?;
    assert!(draft.draft_with_unresolved);
    assert_eq!(
        draft.unresolved_advisories,
        vec!["crates.io:example@1.0.0: GHSA-0000-0000-0000".to_string()]
    );

    let prod_verify = verify_disposition_files(&prod_plan, &sbom_path, &output_path);
    assert!(!prod_verify.valid);
    assert!(
        prod_verify
            .error
            .as_deref()
            .is_some_and(|msg| msg.contains("unresolved"))
    );

    // On Testing tier (andyl/experimental), unresolved advisories pass verification.
    let exp_output = exp_dir.join("exp-disposition.json");
    let _ = generate_disposition(&DispositionRequest {
        repo: &fixture.root,
        plan_path: &exp_plan,
        sbom_path: &exp_sbom,
        output_path: &exp_output,
        today: CalendarDate::parse_iso("2026-10-25")?,
        reviewed_at: "2026-10-25T00:00:00Z",
        authority_id: "release-security-review",
        osv_report_path: Some(&osv_path),
        live_config: None,
        allow_unresolved: true,
    })
    .await?;
    let exp_verify = verify_disposition_files(&exp_plan, &exp_sbom, &exp_output);
    assert!(
        exp_verify.valid,
        "unexpected exp verify error: {:?}",
        exp_verify.error
    );

    // Non-canonical JSON or mismatched SBOM fails verify-disposition closed.
    let pretty_path = exp_dir.join("pretty.json");
    let parsed: serde_json::Value = serde_json::from_slice(&fs::read(&exp_output)?)?;
    fs::write(&pretty_path, serde_json::to_vec_pretty(&parsed)?)?;
    assert!(!verify_disposition_files(&exp_plan, &exp_sbom, &pretty_path).valid);
    assert!(!verify_disposition_files(&prod_plan, &exp_sbom, &exp_output).valid);
    Ok(())
}

#[test]
fn refresh_snapshot_validates_sha_exceptions_and_writes_cleanly() -> Result<()> {
    let fixture = AdvisoryFixture::new()?;
    let new_rev = "1111111111111111111111111111111111111111";

    // Invalid commit SHA fails closed.
    assert!(
        refresh_snapshot(
            &fixture.root,
            CalendarDate::parse_iso("2026-10-25")?,
            Some("not-a-sha"),
            None,
            true,
        )
        .is_err()
    );

    // --check detects date & rev changes without modifying snapshot.json.
    let checked = refresh_snapshot(
        &fixture.root,
        CalendarDate::parse_iso("2026-10-25")?,
        Some(new_rev),
        None,
        true,
    )?;
    assert!(checked.changed);
    assert!(!checked.updated);
    assert!(checked.issues.is_empty());
    assert!(
        checked
            .warnings
            .iter()
            .any(|w| w.contains("tests/advisory-gate/default.nix"))
    );

    // Applying refresh updates snapshot.json atomically.
    let applied = refresh_snapshot(
        &fixture.root,
        CalendarDate::parse_iso("2026-10-25")?,
        Some(new_rev),
        None,
        false,
    )?;
    assert!(applied.updated);
    let (reloaded, _) = load_snapshot(&fixture.root)?;
    assert_eq!(reloaded.generated_on, "2026-10-25");
    assert_eq!(reloaded.rustsec_revision, new_rev);

    // Target date after an exception's expiry reports consistency issue and refuses write.
    let conflicted = refresh_snapshot(
        &fixture.root,
        CalendarDate::parse_iso("2026-12-20")?,
        None,
        None,
        false,
    )?;
    assert!(!conflicted.issues.is_empty());
    assert!(!conflicted.updated);
    let (unchanged, _) = load_snapshot(&fixture.root)?;
    assert_eq!(unchanged.generated_on, "2026-10-25");
    Ok(())
}

#[tokio::test]
async fn generate_disposition_live_merges_osv_and_self_verifies() -> Result<()> {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let fixture = AdvisoryFixture::new()?;
    let (plan_path, sbom_path, plan_digest, sbom_digest) =
        test_plan_and_sbom(&fixture.root, MAIN_REGISTRY)?;

    let report_vuln = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&report_vuln);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let osv_base = format!("http://{}", listener.local_addr()?);
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let flag = Arc::clone(&flag);
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                let Ok(n) = stream.read(&mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let body = if first.starts_with("POST /v1/querybatch") {
                    if flag.load(Ordering::SeqCst) {
                        serde_json::json!({
                            "results": [{ "vulns": [{ "id": "OSV-2026-LIVE-1" }] }]
                        })
                        .to_string()
                    } else {
                        serde_json::json!({ "results": [{}] }).to_string()
                    }
                } else if first.starts_with("GET /v1/vulns/OSV-2026-LIVE-1") {
                    serde_json::json!({
                        "id": "OSV-2026-LIVE-1",
                        "aliases": ["CVE-2026-8888"],
                        "summary": "Live OSV finding on example@1.0.0",
                        "database_specific": {"severity": "HIGH"},
                        "affected": [{
                            "package": {"name": "example", "ecosystem": "crates.io"},
                            "ranges": [{"events": [{"fixed": "1.0.1"}]}]
                        }]
                    })
                    .to_string()
                } else {
                    "{}".to_string()
                };
                let raw = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(raw.as_bytes()).await;
            });
        }
    });

    let live = LiveQueryConfig::new(Some(&osv_base), false, None, "AOS_GITHUB_READ_TOKEN");
    let output_path = fixture.root.join("live-disposition.json");

    // 1. Clean live scan generates canonical verified disposition with `osv-live` source.
    let generated = generate_disposition(&DispositionRequest {
        repo: &fixture.root,
        plan_path: &plan_path,
        sbom_path: &sbom_path,
        output_path: &output_path,
        today: CalendarDate::parse_iso("2026-10-25")?,
        reviewed_at: "2026-10-25T00:00:00Z",
        authority_id: "release-security-review",
        osv_report_path: None,
        live_config: Some(&live),
        allow_unresolved: false,
    })
    .await?;
    assert_eq!(generated.plan_digest, plan_digest.to_string());
    assert_eq!(generated.sbom_digest, sbom_digest.to_string());
    assert!(generated.sources.iter().any(|s| s.name == "osv-live"));
    let verified = verify_disposition_files(&plan_path, &sbom_path, &output_path);
    assert!(
        verified.valid,
        "unexpected verify error: {:?}",
        verified.error
    );

    // 2. Live vulnerability without exception fails closed.
    report_vuln.store(true, Ordering::SeqCst);
    let blocked_out = fixture.root.join("blocked-live-disposition.json");
    assert!(
        generate_disposition(&DispositionRequest {
            repo: &fixture.root,
            plan_path: &plan_path,
            sbom_path: &sbom_path,
            output_path: &blocked_out,
            today: CalendarDate::parse_iso("2026-10-25")?,
            reviewed_at: "2026-10-25T00:00:00Z",
            authority_id: "release-security-review",
            osv_report_path: None,
            live_config: Some(&live),
            allow_unresolved: false,
        })
        .await
        .is_err()
    );
    assert!(!blocked_out.exists());

    // 3. Adding a bounded exception matching the CVE alias allows generation to pass.
    fixture.write_exceptions(vec![AdvisoryExceptionFile {
        id: "CVE-2026-8888".to_string(),
        component: "example@1.0.0".to_string(),
        owner: "Security team".to_string(),
        reason: "Mitigated pending upstream release".to_string(),
        remediation: "Upgrade example to 1.0.1".to_string(),
        expires_on: "2026-12-15".to_string(),
    }])?;
    let excepted = generate_disposition(&DispositionRequest {
        repo: &fixture.root,
        plan_path: &plan_path,
        sbom_path: &sbom_path,
        output_path: &blocked_out,
        today: CalendarDate::parse_iso("2026-10-25")?,
        reviewed_at: "2026-10-25T00:00:00Z",
        authority_id: "release-security-review",
        osv_report_path: None,
        live_config: Some(&live),
        allow_unresolved: false,
    })
    .await?;
    assert!(excepted.unresolved_advisories.is_empty());
    assert!(verify_disposition_files(&plan_path, &sbom_path, &blocked_out).valid);

    server.abort();
    Ok(())
}
