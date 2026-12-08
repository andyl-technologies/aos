//! Persistence tests for Hub package assessments.

use std::collections::BTreeSet;

use aos_assessment::evaluator::{evaluate, AssessmentInput, DEFAULT_FRESHNESS_TTL_SECONDS};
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

    assert!(db
        .claim_assessment_scan(reg.id, &scan.scan_id, now + 2)
        .await
        .expect("claim"));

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
    assert!(db
        .revoke_assessment_disposition(reg.id, &disp.disposition_id, now + 200)
        .await
        .expect("revoke"));
    assert!(db
        .list_assessment_dispositions(reg.id, Some(now + 201))
        .await
        .expect("after revoke")
        .is_empty());
}
