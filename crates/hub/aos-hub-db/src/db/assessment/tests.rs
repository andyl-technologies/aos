//! Persistence tests for Hub package assessments.

use std::collections::BTreeSet;

use aos_assessment::evaluator::{AssessmentInput, DEFAULT_FRESHNESS_TTL_SECONDS, evaluate};
use aos_assessment::model::{
    AdvisoryObservation, AdvisoryPackage, AdvisoryProvider, AdvisoryRecord, AffectedRange,
    AssessmentProfile, ComponentDeclaration, ComponentSecurity, CpePart, DispositionDecision,
    ObservationStatus, Severity, SubjectDeclaration, Timestamp, VersionScheme,
};

use crate::db::Database;

use super::AssessmentAlertState;

#[tokio::test]
async fn scan_lifecycle_heads_alerts_schedules_and_dispositions() {
    let db = Database::open_in_memory().await.expect("open in-memory db");
    let org_id = db.create_org("acme", "Acme").await.expect("create org");
    let reg_id = db
        .create_managed_registry(org_id, "", "os", "public", &[], false)
        .await
        .expect("create registry");
    let reg = db
        .registry_by_id(reg_id)
        .await
        .expect("load reg")
        .expect("reg exists");

    let now = 1_770_000_000_i64;
    let ts = Timestamp::from_unix_seconds(now as u64).expect("ts");
    let subjects = vec![SubjectDeclaration {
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
            upstream_source: None,
            security: Some(ComponentSecurity {
                identities: vec![aos_assessment::model::SecurityIdentity::Cpe {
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
    }];

    let inv = db
        .admit_assessment_inventory(reg.id, &subjects, now)
        .await
        .expect("admit inventory");
    // Re-admitting the same digest reuses revision 1 cleanly.
    let inv2 = db
        .admit_assessment_inventory(reg.id, &subjects, now + 10)
        .await
        .expect("idempotent admit");
    assert_eq!(inv.id, inv2.id);

    // Idempotent scan creation.
    let (scan, created) = db
        .create_assessment_scan(
            reg.id,
            inv.id,
            &[AssessmentProfile::Vulnerabilities],
            "user:1",
            Some("req-1"),
            now,
        )
        .await
        .expect("create scan");
    assert!(created);
    let (scan_replay, created_replay) = db
        .create_assessment_scan(
            reg.id,
            inv.id,
            &[AssessmentProfile::Vulnerabilities],
            "user:1",
            Some("req-1"),
            now + 1,
        )
        .await
        .expect("replay scan");
    assert!(!created_replay);
    assert_eq!(scan.scan_id, scan_replay.scan_id);

    assert!(
        db.claim_assessment_scan(reg.id, &scan.scan_id, now + 2)
            .await
            .expect("claim")
    );

    let assessment = evaluate(&AssessmentInput {
        profiles: vec![AssessmentProfile::Vulnerabilities],
        evaluated_at: ts,
        freshness_ttl_seconds: DEFAULT_FRESHNESS_TTL_SECONDS,
        subjects: subjects.clone(),
        upstream_observations: Vec::new(),
        advisory_observations: vec![AdvisoryObservation {
            subject_ref: "unit:zlib-1".into(),
            component_name: "main".into(),
            provider: AdvisoryProvider::Nvd,
            observed_at: ts,
            status: ObservationStatus::Complete,
            diagnostic: None,
        }],
        advisories: vec![AdvisoryRecord {
            provider: AdvisoryProvider::Nvd,
            advisory_id: "CVE-2026-5000".into(),
            aliases: BTreeSet::new(),
            severity: Severity::Critical,
            cvss_tenths: Some(98),
            summary: "Critical inflate bug".into(),
            withdrawn: false,
            modified_at: Some(ts),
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
    })
    .expect("evaluate");

    let transitions = db
        .complete_assessment_scan(reg.id, &scan.scan_id, &assessment, 86_400, now + 5)
        .await
        .expect("complete scan");
    assert_eq!(transitions.opened.len(), 1);
    assert!(transitions.resolved.is_empty());

    let heads = db
        .list_assessment_heads(reg.id, None, 50, None)
        .await
        .expect("heads");
    assert_eq!(heads.items.len(), 1);
    assert_eq!(heads.items[0].vulnerability_count, 1);
    assert_eq!(heads.items[0].highest_severity, Severity::Critical);

    let alert = &transitions.opened[0];
    let acked = db
        .acknowledge_assessment_alert(
            reg.id,
            &alert.alert_id,
            alert.revision,
            "user:1",
            Some("Mitigation underway"),
            now + 10,
        )
        .await
        .expect("ack")
        .expect("alert updated");
    assert_eq!(acked.state, AssessmentAlertState::Acknowledged);
    assert_eq!(acked.revision, 2);

    // Stale revision fails closed.
    let stale = db
        .acknowledge_assessment_alert(reg.id, &alert.alert_id, 1, "user:1", None, now + 11)
        .await
        .expect("stale ack");
    assert!(stale.is_none());

    // Schedules and dispositions round-trip cleanly.
    let sched = db
        .upsert_assessment_schedule(
            reg.id,
            "nightly",
            &[
                AssessmentProfile::Updates,
                AssessmentProfile::Vulnerabilities,
            ],
            3600,
            true,
            None,
            "user:1",
            now,
        )
        .await
        .expect("upsert schedule");
    assert_eq!(sched.revision, 1);
    let due = db
        .list_due_assessment_schedules(now + 3600, 10)
        .await
        .expect("due schedules");
    assert_eq!(due.len(), 1);

    let disp = db
        .create_assessment_disposition(
            reg.id,
            "unit:zlib-1",
            "CVE-2026-5000",
            DispositionDecision::Mitigated,
            "Patched in AOS recipe",
            now + 86_400,
            "user:1",
            now,
        )
        .await
        .expect("create disposition");
    let active = db
        .list_assessment_dispositions(reg.id, Some(now + 100))
        .await
        .expect("active dispositions");
    assert_eq!(active.len(), 1);
    assert!(
        db.revoke_assessment_disposition(reg.id, &disp.disposition_id, now + 200)
            .await
            .expect("revoke")
    );
    assert!(
        db.list_assessment_dispositions(reg.id, Some(now + 201))
            .await
            .expect("after revoke")
            .is_empty()
    );
}

fn sample_zlib_subject(version: &str) -> SubjectDeclaration {
    SubjectDeclaration {
        subject_ref: "unit:zlib-1".into(),
        package_name: "zlib".into(),
        current_version: version.into(),
        components: vec![ComponentDeclaration {
            name: "main".into(),
            current_version: version.into(),
            version_scheme: VersionScheme::Semver,
            series_major: Some(1),
            series_minor: None,
            allow_prerelease: false,
            minimum_age_days: 0,
            upstream_source: None,
            security: Some(ComponentSecurity {
                identities: vec![aos_assessment::model::SecurityIdentity::Cpe {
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
    }
}

fn eval_zlib_assessment(
    subject: SubjectDeclaration,
    now: i64,
    include_vuln: bool,
) -> aos_assessment::evaluator::PackageAssessmentV1 {
    let ts = Timestamp::from_unix_seconds(now as u64).expect("ts");
    let advisories = if include_vuln {
        vec![AdvisoryRecord {
            provider: AdvisoryProvider::Nvd,
            advisory_id: "CVE-2026-5000".into(),
            aliases: BTreeSet::new(),
            severity: Severity::Critical,
            cvss_tenths: Some(98),
            summary: "Critical inflate bug".into(),
            withdrawn: false,
            modified_at: Some(ts),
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
        }]
    } else {
        Vec::new()
    };
    evaluate(&AssessmentInput {
        profiles: vec![AssessmentProfile::Vulnerabilities],
        evaluated_at: ts,
        freshness_ttl_seconds: DEFAULT_FRESHNESS_TTL_SECONDS,
        subjects: vec![subject],
        upstream_observations: Vec::new(),
        advisory_observations: vec![AdvisoryObservation {
            subject_ref: "unit:zlib-1".into(),
            component_name: "main".into(),
            provider: AdvisoryProvider::Nvd,
            observed_at: ts,
            status: ObservationStatus::Complete,
            diagnostic: None,
        }],
        advisories,
        kev_cves: BTreeSet::new(),
        dispositions: Vec::new(),
    })
    .expect("evaluate")
}

#[tokio::test]
async fn complete_assessment_scan_preserves_concurrent_alert_ack_and_monotonic_revisions() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("assessment-alert-cas.sqlite");
    let db = Database::open(&path).await.expect("open db");
    let org_id = db.create_org("acme-cas", "Acme CAS").await.expect("org");
    let reg_id = db
        .create_managed_registry(org_id, "", "os", "public", &[], false)
        .await
        .expect("registry");

    let now = 1_770_000_000_i64;
    let vulnerable = sample_zlib_subject("1.3.1");
    let inv = db
        .admit_assessment_inventory(reg_id, std::slice::from_ref(&vulnerable), now)
        .await
        .expect("admit");

    // Scan 1 opens CVE-2026-5000 at revision 1.
    let (scan1, _) = db
        .create_assessment_scan(
            reg_id,
            inv.id,
            &[AssessmentProfile::Vulnerabilities],
            "user:1",
            Some("cas-scan-1"),
            now,
        )
        .await
        .expect("scan1");
    assert!(
        db.claim_assessment_scan(reg_id, &scan1.scan_id, now + 1)
            .await
            .expect("claim1")
    );
    let assessment1 = eval_zlib_assessment(vulnerable.clone(), now + 2, true);
    let opened = db
        .complete_assessment_scan(reg_id, &scan1.scan_id, &assessment1, 86_400, now + 2)
        .await
        .expect("complete1");
    assert_eq!(opened.opened.len(), 1);
    let alert = &opened.opened[0];
    assert_eq!(alert.revision, 1);

    // Race concurrent alert acknowledgement against a second scan that still
    // reproduces the finding: ack metadata and monotonic revision must survive.
    let (scan2, _) = db
        .create_assessment_scan(
            reg_id,
            inv.id,
            &[AssessmentProfile::Vulnerabilities],
            "user:1",
            Some("cas-scan-2"),
            now + 5,
        )
        .await
        .expect("scan2");
    assert!(
        db.claim_assessment_scan(reg_id, &scan2.scan_id, now + 6)
            .await
            .expect("claim2")
    );
    let assessment2 = eval_zlib_assessment(vulnerable.clone(), now + 7, true);

    let (ack_res, complete2_res) = tokio::join!(
        db.acknowledge_assessment_alert(
            reg_id,
            &alert.alert_id,
            alert.revision,
            "user:triage",
            Some("tracking fix"),
            now + 8,
        ),
        db.complete_assessment_scan(reg_id, &scan2.scan_id, &assessment2, 86_400, now + 8),
    );
    let acked = ack_res.expect("ack").expect("ack succeeded");
    assert_eq!(acked.revision, 2);
    assert_eq!(acked.state, AssessmentAlertState::Acknowledged);
    complete2_res.expect("complete2 succeeded after CAS retry");

    let alerts = db
        .list_assessment_alerts(reg_id, None, 10, None)
        .await
        .expect("list alerts");
    assert_eq!(alerts.items.len(), 1);
    let persisted = &alerts.items[0];
    assert_eq!(persisted.state, AssessmentAlertState::Acknowledged);
    assert_eq!(persisted.acknowledged_by.as_deref(), Some("user:triage"));
    assert_eq!(
        persisted.acknowledgement_note.as_deref(),
        Some("tracking fix")
    );
    assert_eq!(persisted.revision, 2);
    assert_eq!(persisted.last_scan_id, scan2.scan_id);

    // Scan 3 clears the finding while a concurrent second acknowledgement runs.
    // Revisions must stay strictly monotonic (never regressing or overwriting).
    let patched = sample_zlib_subject("1.3.2");
    let inv2 = db
        .admit_assessment_inventory(reg_id, std::slice::from_ref(&patched), now + 15)
        .await
        .expect("admit2");
    let (scan3, _) = db
        .create_assessment_scan(
            reg_id,
            inv2.id,
            &[AssessmentProfile::Vulnerabilities],
            "user:1",
            Some("cas-scan-3"),
            now + 16,
        )
        .await
        .expect("scan3");
    assert!(
        db.claim_assessment_scan(reg_id, &scan3.scan_id, now + 17)
            .await
            .expect("claim3")
    );
    let assessment3 = eval_zlib_assessment(patched, now + 18, false);

    let (ack2_res, complete3_res) = tokio::join!(
        db.acknowledge_assessment_alert(
            reg_id,
            &alert.alert_id,
            persisted.revision,
            "user:triage-2",
            Some("second note"),
            now + 19,
        ),
        db.complete_assessment_scan(reg_id, &scan3.scan_id, &assessment3, 86_400, now + 19),
    );
    let maybe_ack2 = ack2_res.expect("ack2");
    let resolved = complete3_res.expect("complete3");
    assert_eq!(resolved.resolved.len(), 1);

    let final_alert = &db
        .list_assessment_alerts(reg_id, None, 10, None)
        .await
        .expect("final alerts")
        .items[0];
    assert_eq!(final_alert.state, AssessmentAlertState::Resolved);
    let expected_min_rev = if maybe_ack2.is_some() { 4 } else { 3 };
    assert_eq!(final_alert.revision, expected_min_rev);
    assert_eq!(resolved.resolved[0].revision, expected_min_rev);
}

#[tokio::test]
async fn upsert_assessment_schedule_cas_preserves_concurrent_due_advance() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("assessment-schedule-cas.sqlite");
    let db = Database::open(&path).await.expect("open db");
    let org_id = db
        .create_org("acme-sched", "Acme Sched")
        .await
        .expect("org");
    let reg_id = db
        .create_managed_registry(org_id, "", "os", "public", &[], false)
        .await
        .expect("registry");

    let now = 1_770_000_000_i64;
    let initial = db
        .upsert_assessment_schedule(
            reg_id,
            "nightly",
            &[AssessmentProfile::Vulnerabilities],
            3600,
            true,
            None,
            "user:1",
            now,
        )
        .await
        .expect("initial upsert");
    assert_eq!(initial.revision, 1);

    // Race `advance_assessment_schedule_due` against `upsert_assessment_schedule`.
    let (advanced, upserted) = tokio::join!(
        db.advance_assessment_schedule_due(
            &initial.schedule_id,
            initial.revision,
            Some("scan-due-1"),
            now + 7200,
            now + 3600,
        ),
        db.upsert_assessment_schedule(
            reg_id,
            "nightly",
            &[
                AssessmentProfile::Updates,
                AssessmentProfile::Vulnerabilities,
            ],
            1800,
            true,
            None,
            "user:2",
            now + 3601,
        ),
    );
    let advanced = advanced.expect("advance");
    let upserted = upserted.expect("upsert");

    let stored = db
        .list_assessment_schedules(reg_id)
        .await
        .expect("list schedules");
    assert_eq!(stored.len(), 1);
    let current = &stored[0];
    if advanced {
        // When the due advance won rev 1 -> 2, the upsert must have retried
        // against rev 2 -> 3 and preserved `last_run_at` / `last_scan_id`.
        assert_eq!(upserted.revision, 3);
        assert_eq!(current.revision, 3);
        assert_eq!(current.last_scan_id.as_deref(), Some("scan-due-1"));
        assert_eq!(current.last_run_at, Some(now + 3600));
    } else {
        // When the upsert won rev 1 -> 2 first, advance failed CAS cleanly.
        assert_eq!(upserted.revision, 2);
        assert_eq!(current.revision, 2);
        assert_eq!(current.last_scan_id, None);
    }
    assert_eq!(current.interval_seconds, 1800);
}

#[tokio::test]
async fn concurrent_inventory_admission_and_idempotent_scan_creation_succeed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("assessment-idempotent.sqlite");
    let db = Database::open(&path).await.expect("open db");
    let org_id = db.create_org("acme-idem", "Acme Idem").await.expect("org");
    let reg_id = db
        .create_managed_registry(org_id, "", "os", "public", &[], false)
        .await
        .expect("registry");

    let now = 1_770_000_000_i64;
    let s1 = vec![sample_zlib_subject("1.3.1")];
    let s2 = vec![sample_zlib_subject("1.3.2")];
    let s3 = vec![sample_zlib_subject("1.3.3")];

    // Concurrent identical + distinct inventory admissions must not fail on
    // UNIQUE(registry_id, inventory_digest) or UNIQUE(registry_id, revision).
    let (a1, a1_dup, a2, a3) = tokio::join!(
        db.admit_assessment_inventory(reg_id, &s1, now),
        db.admit_assessment_inventory(reg_id, &s1, now + 1),
        db.admit_assessment_inventory(reg_id, &s2, now + 2),
        db.admit_assessment_inventory(reg_id, &s3, now + 3),
    );
    let a1 = a1.expect("a1");
    let a1_dup = a1_dup.expect("a1_dup");
    let a2 = a2.expect("a2");
    let a3 = a3.expect("a3");
    assert_eq!(a1.id, a1_dup.id);
    assert_eq!(a1.revision, a1_dup.revision);
    let distinct_revs: BTreeSet<i64> = [a1.revision, a2.revision, a3.revision]
        .into_iter()
        .collect();
    assert_eq!(distinct_revs, BTreeSet::from([1, 2, 3]));

    // Concurrent idempotent scan creation with the same key must return the
    // exact same scan_id with exactly one `created = true`.
    let (c1, c2, c3) = tokio::join!(
        db.create_assessment_scan(
            reg_id,
            a1.id,
            &[AssessmentProfile::Vulnerabilities],
            "user:1",
            Some("same-key"),
            now + 10,
        ),
        db.create_assessment_scan(
            reg_id,
            a1.id,
            &[AssessmentProfile::Vulnerabilities],
            "user:1",
            Some("same-key"),
            now + 11,
        ),
        db.create_assessment_scan(
            reg_id,
            a1.id,
            &[AssessmentProfile::Vulnerabilities],
            "user:1",
            Some("same-key"),
            now + 12,
        ),
    );
    let (r1, created1) = c1.expect("c1");
    let (r2, created2) = c2.expect("c2");
    let (r3, created3) = c3.expect("c3");
    assert_eq!(r1.scan_id, r2.scan_id);
    assert_eq!(r2.scan_id, r3.scan_id);
    assert_eq!(
        usize::from(created1) + usize::from(created2) + usize::from(created3),
        1
    );
}

#[tokio::test]
async fn assessment_hardening_invariants_enforced_in_sql() {
    use aos_assessment::model::SecurityDisposition;

    let db = Database::open_in_memory().await.expect("db");
    let org_a = db.create_org("org-a", "Org A").await.expect("org_a");
    let org_b = db.create_org("org-b", "Org B").await.expect("org_b");
    let reg_a = db
        .create_managed_registry(org_a, "", "os", "public", &[], false)
        .await
        .expect("reg_a");
    let reg_b = db
        .create_managed_registry(org_b, "", "os", "public", &[], false)
        .await
        .expect("reg_b");
    let sa_a = db
        .create_service_account(org_a, "sa-a")
        .await
        .expect("sa_a");
    let sa_b = db
        .create_service_account(org_b, "sa-b")
        .await
        .expect("sa_b");

    let now = 1_770_000_000_i64;
    let subject = sample_zlib_subject("1.3.1");
    let inv_a = db
        .admit_assessment_inventory(reg_a, std::slice::from_ref(&subject), now)
        .await
        .expect("inv_a");
    let inv_b = db
        .admit_assessment_inventory(reg_b, std::slice::from_ref(&subject), now)
        .await
        .expect("inv_b");

    // NEW-CTL-1: `create_assessment_scan` rejects an inventory from another registry.
    assert!(
        db.create_assessment_scan(
            reg_a,
            inv_b.id,
            &[AssessmentProfile::Vulnerabilities],
            "user:1",
            Some("cross-reg"),
            now,
        )
        .await
        .is_err()
    );

    // NEW-CTL-9: `upsert_assessment_schedule` rejects a service account from another org.
    assert!(
        db.upsert_assessment_schedule(
            reg_a,
            "foreign-sa",
            &[AssessmentProfile::Vulnerabilities],
            3600,
            true,
            Some(sa_b),
            "user:1",
            now,
        )
        .await
        .is_err()
    );
    db.upsert_assessment_schedule(
        reg_a,
        "own-sa",
        &[AssessmentProfile::Vulnerabilities],
        3600,
        true,
        Some(sa_a),
        "user:1",
        now,
    )
    .await
    .expect("same-org service account succeeds");

    // NEW-CTL-3: `complete_assessment_scan` rejects unrequested profiles in assessment/heads.
    let (updates_only_scan, _) = db
        .create_assessment_scan(
            reg_a,
            inv_a.id,
            &[AssessmentProfile::Updates],
            "user:1",
            Some("updates-only"),
            now,
        )
        .await
        .expect("updates-only scan");
    assert!(
        db.claim_assessment_scan(reg_a, &updates_only_scan.scan_id, now + 1)
            .await
            .expect("claim")
    );
    let vuln_assessment = eval_zlib_assessment(subject.clone(), now + 2, true);
    assert!(
        db.complete_assessment_scan(
            reg_a,
            &updates_only_scan.scan_id,
            &vuln_assessment,
            86_400,
            now + 2,
        )
        .await
        .is_err()
    );

    // NEW-CTL-4: `reclaim_stale_assessment_scans` fails only expired `running` scans.
    let (fresh_scan, _) = db
        .create_assessment_scan(
            reg_a,
            inv_a.id,
            &[AssessmentProfile::Vulnerabilities],
            "user:1",
            Some("fresh-running"),
            now + 800,
        )
        .await
        .expect("fresh scan");
    assert!(
        db.claim_assessment_scan(reg_a, &fresh_scan.scan_id, now + 800)
            .await
            .expect("claim fresh")
    );
    let reclaimed = db
        .reclaim_stale_assessment_scans(now + 1000, 900, 50)
        .await
        .expect("reclaim");
    assert_eq!(reclaimed, 1);
    assert_eq!(
        db.get_assessment_scan(reg_a, &updates_only_scan.scan_id)
            .await
            .expect("get stale")
            .expect("stale exists")
            .state,
        super::AssessmentScanState::Failed
    );
    assert_eq!(
        db.get_assessment_scan(reg_a, &fresh_scan.scan_id)
            .await
            .expect("get fresh")
            .expect("fresh exists")
            .state,
        super::AssessmentScanState::Running
    );

    // NEW-CTL-2: Revoking a disposition mid-scan prevents `complete_assessment_scan`
    // from suppressing the finding or resolving the open alert.
    let opening_assessment = eval_zlib_assessment(subject.clone(), now + 801, true);
    let opened = db
        .complete_assessment_scan(
            reg_a,
            &fresh_scan.scan_id,
            &opening_assessment,
            86_400,
            now + 801,
        )
        .await
        .expect("open alert");
    assert_eq!(opened.opened.len(), 1);

    let disp = db
        .create_assessment_disposition(
            reg_a,
            "unit:zlib-1",
            "CVE-2026-5000",
            DispositionDecision::Mitigated,
            "Temporary mitigation",
            now + 86_400,
            "user:1",
            now + 810,
        )
        .await
        .expect("create disp");

    let (midscan, _) = db
        .create_assessment_scan(
            reg_a,
            inv_a.id,
            &[AssessmentProfile::Vulnerabilities],
            "user:1",
            Some("midscan-revoke"),
            now + 811,
        )
        .await
        .expect("midscan");
    assert!(
        db.claim_assessment_scan(reg_a, &midscan.scan_id, now + 812)
            .await
            .expect("claim midscan")
    );

    // Evaluate while the disposition was active, then revoke it BEFORE commit.
    let ts = Timestamp::from_unix_seconds((now + 813) as u64).expect("ts");
    let eval_with_disp = evaluate(&AssessmentInput {
        profiles: vec![AssessmentProfile::Vulnerabilities],
        evaluated_at: ts,
        freshness_ttl_seconds: DEFAULT_FRESHNESS_TTL_SECONDS,
        subjects: vec![subject],
        upstream_observations: Vec::new(),
        advisory_observations: vec![AdvisoryObservation {
            subject_ref: "unit:zlib-1".into(),
            component_name: "main".into(),
            provider: AdvisoryProvider::Nvd,
            observed_at: ts,
            status: ObservationStatus::Complete,
            diagnostic: None,
        }],
        advisories: vec![AdvisoryRecord {
            provider: AdvisoryProvider::Nvd,
            advisory_id: "CVE-2026-5000".into(),
            aliases: BTreeSet::new(),
            severity: Severity::Critical,
            cvss_tenths: Some(98),
            summary: "Critical inflate bug".into(),
            withdrawn: false,
            modified_at: Some(ts),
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
        dispositions: vec![SecurityDisposition {
            disposition_id: disp.disposition_id.clone(),
            subject_ref: "unit:zlib-1".into(),
            advisory_id: "CVE-2026-5000".into(),
            decision: DispositionDecision::Mitigated,
            justification: "Temporary mitigation".into(),
            expires_at: Timestamp::from_unix_seconds((now + 86_400) as u64).expect("exp"),
        }],
    })
    .expect("eval with disp");
    assert_eq!(eval_with_disp.summary.unresolved_vulnerabilities, 0);

    // Revoke mid-scan!
    assert!(
        db.revoke_assessment_disposition(reg_a, &disp.disposition_id, now + 814)
            .await
            .expect("revoke disp")
    );
    let transitions = db
        .complete_assessment_scan(reg_a, &midscan.scan_id, &eval_with_disp, 86_400, now + 815)
        .await
        .expect("complete after midscan revoke");
    assert!(
        transitions.resolved.is_empty(),
        "mid-scan revoked disposition must NOT resolve the open alert"
    );
    let completed = db
        .get_assessment_scan(reg_a, &midscan.scan_id)
        .await
        .expect("get completed")
        .expect("completed exists");
    assert_eq!(
        completed.summary_vulns, 1,
        "stripped revoked disposition must keep vulnerability unresolved"
    );
    let open_alerts = db
        .list_assessment_alerts(reg_a, Some(AssessmentAlertState::Open), 10, None)
        .await
        .expect("open alerts");
    assert_eq!(open_alerts.items.len(), 1);
}
