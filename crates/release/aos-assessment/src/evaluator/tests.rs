//! Unit tests for the deterministic assessment evaluator.

use std::collections::BTreeSet;

use super::*;
use crate::model::{
    AdvisoryObservation, AdvisoryPackage, AdvisoryProvider, AdvisoryRecord, AffectedRange,
    AssessmentProfile, ComponentDeclaration, ComponentSecurity, CoverageState, CpePart,
    DispositionDecision, ObservationStatus, SecurityDisposition, SecurityIdentity, Severity,
    SubjectDeclaration, Timestamp, UpstreamCandidate, UpstreamObservation, VersionScheme,
};

fn sample_input() -> AssessmentInput {
    let now = Timestamp::from_unix_seconds(1_770_000_000).expect("valid ts");
    AssessmentInput {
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
                upstream_source: Some("github:madler/zlib".into()),
                security: Some(ComponentSecurity {
                    identities: vec![SecurityIdentity::Cpe {
                        part: CpePart::Application,
                        vendor: "zlib".into(),
                        product: "zlib".into(),
                        edition: None,
                        target_software: None,
                        target_hardware: None,
                    }],
                    advisory_sources: vec![AdvisoryProvider::Nvd, AdvisoryProvider::Osv],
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
            candidates: vec![
                UpstreamCandidate {
                    upstream_id: "v1.3.2".into(),
                    version: "1.3.2".into(),
                    prerelease: false,
                    published_at: Some(now),
                },
                UpstreamCandidate {
                    upstream_id: "v2.0.0".into(),
                    version: "2.0.0".into(),
                    prerelease: false,
                    published_at: Some(now),
                },
            ],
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
            advisory_id: "CVE-2026-1000".into(),
            aliases: BTreeSet::from(["GHSA-aaaa-bbbb-cccc".into()]),
            severity: Severity::High,
            cvss_tenths: Some(81),
            summary: "Heap overflow in inflate".into(),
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
            references: vec!["https://nvd.nist.gov/vuln/detail/CVE-2026-1000".into()],
        }],
        kev_cves: BTreeSet::from(["CVE-2026-1000".into()]),
        dispositions: Vec::new(),
    }
}

#[test]
fn equal_frozen_inputs_yield_identical_digest() {
    let input = sample_input();
    let first = evaluate(&input).expect("first eval");
    let second = evaluate(&input).expect("second eval");
    assert_eq!(first, second);
    assert_eq!(first.assessment_digest, second.assessment_digest);
    assert_eq!(first.summary.subjects_with_updates, 1);
    assert_eq!(first.summary.unresolved_vulnerabilities, 1);
    assert_eq!(first.summary.coverage_gaps, 0);
    assert_eq!(first.subjects[0].updates[0].candidate_version, "1.3.2");
    assert!(first.subjects[0].vulnerabilities[0].known_exploited);
}

#[test]
fn active_disposition_marks_finding_without_erasing_it() {
    let mut input = sample_input();
    let expires_at = input
        .evaluated_at
        .checked_add_seconds(3_600)
        .expect("valid expiry");
    input.dispositions.push(SecurityDisposition {
        disposition_id: "disp-1".into(),
        subject_ref: "unit:zlib-1".into(),
        advisory_id: "CVE-2026-1000".into(),
        decision: DispositionDecision::Mitigated,
        justification: "Backported patch applied".into(),
        expires_at,
    });

    let result = evaluate(&input).expect("eval");
    assert_eq!(result.subjects[0].vulnerabilities.len(), 1);
    assert!(!result.subjects[0].vulnerabilities[0].is_unresolved());
    assert_eq!(result.summary.unresolved_vulnerabilities, 0);
    assert_eq!(result.summary.dispositioned_vulnerabilities, 1);
}

#[test]
fn stale_or_missing_observations_never_become_complete() {
    let mut input = sample_input();
    input.upstream_observations[0].observed_at =
        Timestamp::from_unix_seconds(1_769_000_000).expect("older ts");
    input.advisory_observations.clear();

    let result = evaluate(&input).expect("eval");
    let updates_cov = result.subjects[0]
        .coverage
        .iter()
        .find(|c| c.profile == AssessmentProfile::Updates)
        .expect("updates coverage");
    let vulns_cov = result.subjects[0]
        .coverage
        .iter()
        .find(|c| c.profile == AssessmentProfile::Vulnerabilities)
        .expect("vulns coverage");
    assert_eq!(updates_cov.state, CoverageState::Stale);
    assert_eq!(vulns_cov.state, CoverageState::Unassessed);
    assert_eq!(result.summary.coverage_gaps, 2);
}
