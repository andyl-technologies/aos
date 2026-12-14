//! Unit tests for offline assessment reproduction and policy evaluation.

use std::collections::BTreeSet;

use aos_assessment::model::{
    AdvisoryObservation, AdvisoryProvider, AdvisoryRecord, AssessmentProfile, ComponentDeclaration,
    ObservationStatus, SecurityIdentity, Severity, SubjectDeclaration, Timestamp,
    UpstreamObservation,
};

use super::*;
use aos_assessment::evaluator::DEFAULT_FRESHNESS_TTL_SECONDS;
use aos_assessment::model::{
    AdvisoryPackage, AffectedRange, ComponentSecurity, CpePart, UpstreamCandidate, VersionScheme,
};

#[test]
fn offline_reproduce_enforces_fail_on_exit_code_20_and_rejects_tampering() {
    let now = Timestamp::from_unix_seconds(1_770_000_000).expect("ts");
    let input = AssessmentInput {
        profiles: vec![
            AssessmentProfile::Updates,
            AssessmentProfile::Vulnerabilities,
        ],
        evaluated_at: now,
        freshness_ttl_seconds: DEFAULT_FRESHNESS_TTL_SECONDS,
        subjects: vec![SubjectDeclaration {
            subject_ref: "unit:zlib-1".into(),
            package_name: "zlib".into(),
            current_version: "1.3.1".into(),
            components: vec![ComponentDeclaration {
                name: "main".into(),
                current_version: "1.3.1".into(),
                version_scheme: VersionScheme::Semver,
                series_major: Some(1),
                series_minor: None,
                allow_prerelease: false,
                minimum_age_days: 0,
                upstream_source: Some("github-releases:madler/zlib".into()),
                security: Some(ComponentSecurity {
                    identities: vec![SecurityIdentity::Cpe {
                        part: CpePart::Application,
                        vendor: "zlib".into(),
                        product: "zlib".into(),
                        edition: None,
                        target_software: None,
                        target_hardware: None,
                    }],
                    advisory_sources: vec![AdvisoryProvider::Nvd],
                    dependency_coverage: None,
                }),
            }],
        }],
        upstream_observations: vec![UpstreamObservation {
            subject_ref: "unit:zlib-1".into(),
            component_name: "main".into(),
            provider: "github-releases".into(),
            observed_at: now,
            status: ObservationStatus::Complete,
            candidates: vec![UpstreamCandidate {
                upstream_id: "v1.3.2".into(),
                version: "1.3.2".into(),
                prerelease: false,
                published_at: Some(now),
            }],
            diagnostic: None,
        }],
        advisory_observations: vec![AdvisoryObservation {
            subject_ref: "unit:zlib-1".into(),
            component_name: "main".into(),
            provider: AdvisoryProvider::Nvd,
            observed_at: now,
            status: ObservationStatus::Complete,
            diagnostic: None,
        }],
        advisories: vec![AdvisoryRecord {
            provider: AdvisoryProvider::Nvd,
            advisory_id: "CVE-2026-9999".into(),
            aliases: BTreeSet::new(),
            severity: Severity::High,
            cvss_tenths: Some(75),
            summary: "Test vulnerability".into(),
            withdrawn: false,
            modified_at: Some(now),
            affected: vec![AdvisoryPackage {
                ecosystem: None,
                name: None,
                purl: None,
                cpe_prefix: Some("cpe:2.3:a:zlib:zlib".into()),
                ranges: vec![AffectedRange {
                    scheme: VersionScheme::Semver,
                    introduced: Some("1.0.0".into()),
                    fixed: Some("1.3.2".into()),
                    last_affected: None,
                    exact_versions: Vec::new(),
                }],
            }],
            references: Vec::new(),
        }],
        kev_cves: BTreeSet::new(),
        dispositions: Vec::new(),
    };

    let assessment = evaluate(&input).expect("eval");
    let bundle = AssessmentBundleV1::from_evaluation("local", input, &assessment).expect("bundle");

    let dir = tempfile::tempdir().expect("tempdir");
    let bundle_path = dir.path().join("bundle.json");
    write_pretty_json(&bundle_path, &bundle).expect("write");

    let cli = Cli::default();
    let printer = Printer::new(0, true, false);
    let cmd = MaintainAssessReproduceArgs {
        bundle: bundle_path.clone(),
        fail_on: Some("vulnerabilities".into()),
        min_severity: "high".into(),
    };
    let completed = run_reproduce(&cli, &cmd, &printer).expect("reproduce");
    assert_eq!(
        completed.result.disposition,
        CommandDisposition::PolicyFailed
    );
    assert_eq!(completed.result.exit_code, 20);

    // Tamper with persisted bundle and verify fail-closed rejection.
    let mut tampered = bundle;
    tampered.input.evaluated_at = Timestamp::from_unix_seconds(1_770_000_005).expect("ts");
    write_pretty_json(&bundle_path, &tampered).expect("write tampered");
    let rejected = run_reproduce(&cli, &cmd, &printer).expect("reproduce tampered");
    assert_eq!(
        rejected.result.disposition,
        CommandDisposition::OperationFailed
    );
}
