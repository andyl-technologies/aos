//! End-to-end Connect RPC tests for assessment RBAC, scans, alerts, dispositions, and schedules.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Result;
use aos_assessment::model::{
    AdvisoryPackage, AdvisoryProvider, AdvisoryRecord, AffectedRange, ComponentDeclaration,
    ComponentSecurity, SecurityIdentity, Severity, SubjectDeclaration, UpstreamCandidate,
    VersionScheme,
};
use aos_hub_api::{CONNECT_PROTOCOL_VERSION, CONNECT_PROTOCOL_VERSION_HEADER};
use aos_hub_db::db::Database;
use aos_hub_model::domain::{role_grants, Principal, Role};
use serde::de::DeserializeOwned;
use serde::Serialize;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use crate::assessment::AssessmentProviderPort;
use crate::connect::rpc_router;
use crate::service::cache_upload_tests::delivery_test_service;

use super::super::{clock, pb, RpcService};

struct MockProvider;

#[async_trait::async_trait]
impl AssessmentProviderPort for MockProvider {
    async fn fetch_upstream(&self, _source_descriptor: &str) -> Result<Vec<UpstreamCandidate>> {
        Ok(vec![UpstreamCandidate {
            version: "1.2.0".to_owned(),
            upstream_id: "v1.2.0".to_owned(),
            published_at: None,
            prerelease: false,
        }])
    }

    async fn query_osv_batch(&self, queries: &[serde_json::Value]) -> Result<Vec<Vec<String>>> {
        Ok(queries
            .iter()
            .map(|_| vec!["GHSA-e2e-9999".to_owned()])
            .collect())
    }

    async fn fetch_osv_vuln(&self, advisory_id: &str) -> Result<AdvisoryRecord> {
        Ok(AdvisoryRecord {
            advisory_id: advisory_id.to_owned(),
            aliases: BTreeSet::from(["CVE-2026-9999".to_owned()]),
            provider: AdvisoryProvider::Osv,
            summary: "Critical remote bug in openssl".to_owned(),
            severity: Severity::Critical,
            cvss_tenths: Some(98),
            withdrawn: false,
            affected: vec![AdvisoryPackage {
                ecosystem: Some("OSS-Fuzz".to_owned()),
                name: Some("openssl".to_owned()),
                purl: None,
                cpe_prefix: None,
                ranges: vec![AffectedRange {
                    scheme: VersionScheme::Semver,
                    introduced: Some("1.0.0".to_owned()),
                    fixed: Some("1.2.0".to_owned()),
                    last_affected: None,
                    exact_versions: Vec::new(),
                }],
            }],
            references: vec!["https://example.test/advisories/CVE-2026-9999".to_owned()],
            modified_at: None,
        })
    }

    async fn fetch_nvd_by_cpe(&self, _cpe_prefix: &str) -> Result<Vec<AdvisoryRecord>> {
        Ok(Vec::new())
    }

    async fn fetch_kev_catalog(&self) -> Result<BTreeSet<String>> {
        Ok(BTreeSet::from(["CVE-2026-9999".to_owned()]))
    }
}

async fn mint_role_bearer(
    service: &RpcService,
    db: &Database,
    email: &str,
    scope_key: &str,
    role: Role,
) -> String {
    let user_id = db.create_user(email, None).await.unwrap();
    db.grant_membership("user", user_id, scope_key, role.as_str())
        .await
        .unwrap();
    let perms = role_grants(role);
    let (_, secret) = db
        .create_token(Principal::user(user_id), scope_key, perms, None, None)
        .await
        .unwrap();
    let auth = db.validate_token(&secret).await.unwrap().unwrap();
    let jwt = service.jwt_keys.mint(&auth, 3600).unwrap();
    format!("Bearer {jwt}")
}

async fn call_connect_raw<Req: Serialize>(
    addr: SocketAddr,
    path: &str,
    bearer: &str,
    body: &Req,
) -> (u16, Vec<u8>) {
    let payload = serde_json::to_vec(body).unwrap();
    let request = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {addr}\r\n\
         Content-Type: application/json\r\n\
         {CONNECT_PROTOCOL_VERSION_HEADER}: {CONNECT_PROTOCOL_VERSION}\r\n\
         Authorization: {bearer}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        payload.len()
    );
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    stream.write_all(&payload).await.unwrap();
    stream.flush().await.unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response header separator");
    let head = std::str::from_utf8(&raw[..split]).unwrap();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, raw[split + 4..].to_vec())
}

async fn call_connect<Req: Serialize, Resp: DeserializeOwned>(
    addr: SocketAddr,
    path: &str,
    bearer: &str,
    body: &Req,
) -> Resp {
    let (status, bytes) = call_connect_raw(addr, path, bearer, body).await;
    assert_eq!(
        status,
        200,
        "RPC {path} failed with {status}: {}",
        String::from_utf8_lossy(&bytes)
    );
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn end_to_end_connect_rbac_scan_alerts_dispositions_schedules_and_webhooks() {
    let (service, db) = delivery_test_service().await;
    let provider: Arc<dyn AssessmentProviderPort> = Arc::new(MockProvider);
    let service = Arc::new(service.with_assessment_provider(Arc::clone(&provider)));
    let router = rpc_router(Arc::clone(&service));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    // Create organization, registry, and webhook subscription.
    let org_id = db.create_org("acme", "Acme Corp").await.unwrap();
    db.create_managed_registry(org_id, "", "os", "private", &[], false)
        .await
        .unwrap();
    let registry = db.registry_by_slug("acme/os").await.unwrap().unwrap();
    let scope_key = db.registry_authorization_scope(registry.id).await.unwrap();

    db.seed_webhook_for_test(
        org_id,
        "https://hooks.example.test/assessment",
        "vault://acme/assessment-webhook/v1",
        &"a".repeat(64),
        &[
            "assessment.scan.completed".to_owned(),
            "assessment.alert.opened".to_owned(),
            "assessment.alert.resolved".to_owned(),
        ],
    )
    .await
    .unwrap();

    // Admit a verified package inventory with one upstream + OSV component.
    let subjects = vec![SubjectDeclaration {
        subject_ref: "unit:openssl-1".to_owned(),
        package_name: "openssl".to_owned(),
        current_version: "1.1.0".to_owned(),
        components: vec![ComponentDeclaration {
            name: "openssl".to_owned(),
            current_version: "1.1.0".to_owned(),
            version_scheme: VersionScheme::Semver,
            series_major: Some(1),
            series_minor: None,
            allow_prerelease: false,
            minimum_age_days: 0,
            upstream_source: Some("github-releases:openssl/openssl".to_owned()),
            security: Some(ComponentSecurity {
                identities: vec![SecurityIdentity::Ecosystem {
                    ecosystem: "OSS-Fuzz".to_owned(),
                    name: "openssl".to_owned(),
                }],
                advisory_sources: Vec::new(),
                dependency_coverage: None,
            }),
        }],
    }];
    db.admit_assessment_inventory(registry.id, &subjects, clock::now_unix_secs())
        .await
        .unwrap();

    // Mint real JWTs for Viewer, Developer, Maintainer, and Admin.
    let viewer =
        mint_role_bearer(&service, &db, "viewer@acme.test", &scope_key, Role::Viewer).await;
    let developer =
        mint_role_bearer(&service, &db, "dev@acme.test", &scope_key, Role::Developer).await;
    let maintainer = mint_role_bearer(
        &service,
        &db,
        "maint@acme.test",
        &scope_key,
        Role::Maintainer,
    )
    .await;
    let admin = mint_role_bearer(&service, &db, "admin@acme.test", &scope_key, Role::Admin).await;

    // 1. Viewer can read status, but cannot request scans, manage schedules, or create dispositions.
    let status_resp: pb::GetAssessmentStatusResponse = call_connect(
        addr,
        pb::ASSESSMENT_SERVICE_GET_ASSESSMENT_STATUS_PATH,
        &viewer,
        &pb::GetAssessmentStatusRequest {
            registry_slug: "acme/os".to_owned(),
            profile: String::new(),
            page_size: 50,
            page_token: String::new(),
        },
    )
    .await;
    assert_eq!(status_resp.inventory_revision, 1);
    assert!(status_resp.heads.is_empty());

    let (viewer_scan_status, _) = call_connect_raw(
        addr,
        pb::SCAN_SERVICE_PLAN_REQUEST_SCAN_PATH,
        &viewer,
        &pb::PlanRequestScanRequest {
            registry_slug: "acme/os".to_owned(),
            profiles: vec!["updates".to_owned(), "vulnerabilities".to_owned()],
            expected_resource_version: String::new(),
            idempotency_key: "viewer-scan-1".to_owned(),
        },
    )
    .await;
    assert_eq!(viewer_scan_status, 403);

    // 2. Developer plans and requests a scan; cannot create schedules or dispositions.
    let (dev_sched_status, _) = call_connect_raw(
        addr,
        pb::ASSESSMENT_SERVICE_PLAN_UPSERT_ASSESSMENT_SCHEDULE_PATH,
        &developer,
        &pb::PlanUpsertAssessmentScheduleRequest {
            registry_slug: "acme/os".to_owned(),
            name: "nightly".to_owned(),
            profiles: vec!["vulnerabilities".to_owned()],
            interval_seconds: 3600,
            enabled: true,
            service_account_id: 0,
            expected_resource_version: String::new(),
            idempotency_key: "dev-sched-1".to_owned(),
        },
    )
    .await;
    assert_eq!(dev_sched_status, 403);

    let (dev_disp_status, _) = call_connect_raw(
        addr,
        pb::ASSESSMENT_SERVICE_PLAN_CREATE_ASSESSMENT_DISPOSITION_PATH,
        &developer,
        &pb::PlanCreateAssessmentDispositionRequest {
            registry_slug: "acme/os".to_owned(),
            subject_ref: "unit:openssl-1".to_owned(),
            advisory_id: "CVE-2026-9999".to_owned(),
            decision: "mitigated".to_owned(),
            justification: "test".to_owned(),
            expires_at: clock::now_unix_secs() + 86_400,
            expected_resource_version: String::new(),
            idempotency_key: "dev-disp-1".to_owned(),
        },
    )
    .await;
    assert_eq!(dev_disp_status, 403);

    let scan_plan: pb::TopologyPlanResponse = call_connect(
        addr,
        pb::SCAN_SERVICE_PLAN_REQUEST_SCAN_PATH,
        &developer,
        &pb::PlanRequestScanRequest {
            registry_slug: "acme/os".to_owned(),
            profiles: vec!["updates".to_owned(), "vulnerabilities".to_owned()],
            expected_resource_version: String::new(),
            idempotency_key: "dev-scan-plan-1".to_owned(),
        },
    )
    .await;
    let plan = scan_plan.plan.unwrap();
    let requested: pb::AssessmentScanResponse = call_connect(
        addr,
        pb::SCAN_SERVICE_REQUEST_SCAN_PATH,
        &developer,
        &pb::ApplyTopologyPlanRequest {
            plan_id: plan.plan_id,
            confirmation_hash: plan.confirmation_hash,
            idempotency_key: "dev-scan-apply-1".to_owned(),
        },
    )
    .await;
    let scan1 = requested.scan.unwrap();
    assert_eq!(scan1.state, "completed");

    // 3. Verify heads, assessment detail, alerts, and webhooks produced by RequestScan.
    let status_after: pb::GetAssessmentStatusResponse = call_connect(
        addr,
        pb::ASSESSMENT_SERVICE_GET_ASSESSMENT_STATUS_PATH,
        &viewer,
        &pb::GetAssessmentStatusRequest {
            registry_slug: "acme/os".to_owned(),
            profile: String::new(),
            page_size: 50,
            page_token: String::new(),
        },
    )
    .await;
    assert_eq!(status_after.heads.len(), 2);

    let detail: pb::GetAssessmentResponse = call_connect(
        addr,
        pb::ASSESSMENT_SERVICE_GET_ASSESSMENT_PATH,
        &viewer,
        &pb::GetAssessmentRequest {
            registry_slug: "acme/os".to_owned(),
            scan_id: scan1.scan_id.clone(),
            assessment_digest: String::new(),
        },
    )
    .await;
    assert_eq!(detail.subjects_with_updates, 1);
    assert_eq!(detail.unresolved_vulnerabilities, 1);

    let alerts_resp: pb::ListAssessmentAlertsResponse = call_connect(
        addr,
        pb::ASSESSMENT_SERVICE_LIST_ASSESSMENT_ALERTS_PATH,
        &viewer,
        &pb::ListAssessmentAlertsRequest {
            registry_slug: "acme/os".to_owned(),
            state: "open".to_owned(),
            page_size: 50,
            page_token: String::new(),
        },
    )
    .await;
    assert_eq!(alerts_resp.alerts.len(), 1);
    let alert = &alerts_resp.alerts[0];
    assert_eq!(alert.severity, "critical");

    // Materialize topology outbox and verify scan.completed + alert.opened webhooks were fanned out.
    db.materialize_topology_events().await.unwrap();
    let now = clock::now_unix_secs() + 10;
    let due_ids = db.list_due_delivery_ids(now, 50).await.unwrap();
    let mut events = BTreeSet::new();
    for id in due_ids {
        if let Some(d) = db.claim_delivery_by_stable_id(&id, now, 60).await.unwrap() {
            events.insert(d.event);
        }
    }
    assert!(
        events.contains("assessment.scan.completed"),
        "events={events:?}"
    );
    assert!(
        events.contains("assessment.alert.opened"),
        "events={events:?}"
    );

    // 4. Developer acknowledges the alert with exact revision CAS.
    let ack_plan: pb::TopologyPlanResponse = call_connect(
        addr,
        pb::ASSESSMENT_SERVICE_PLAN_ACKNOWLEDGE_ASSESSMENT_ALERT_PATH,
        &developer,
        &pb::PlanAcknowledgeAssessmentAlertRequest {
            registry_slug: "acme/os".to_owned(),
            alert_id: alert.alert_id.clone(),
            note: "Investigating patch".to_owned(),
            expected_resource_version: alert.revision.to_string(),
            idempotency_key: "ack-plan-1".to_owned(),
        },
    )
    .await;
    let ack_p = ack_plan.plan.unwrap();
    let acked: pb::AssessmentAlertResponse = call_connect(
        addr,
        pb::ASSESSMENT_SERVICE_ACKNOWLEDGE_ASSESSMENT_ALERT_PATH,
        &developer,
        &pb::ApplyTopologyPlanRequest {
            plan_id: ack_p.plan_id,
            confirmation_hash: ack_p.confirmation_hash,
            idempotency_key: "ack-apply-1".to_owned(),
        },
    )
    .await;
    assert_eq!(acked.alert.unwrap().state, "acknowledged");

    // 5. Maintainer records a time-bounded disposition; Admin cannot create dispositions.
    let (admin_disp_status, _) = call_connect_raw(
        addr,
        pb::ASSESSMENT_SERVICE_PLAN_CREATE_ASSESSMENT_DISPOSITION_PATH,
        &admin,
        &pb::PlanCreateAssessmentDispositionRequest {
            registry_slug: "acme/os".to_owned(),
            subject_ref: "unit:openssl-1".to_owned(),
            advisory_id: "CVE-2026-9999".to_owned(),
            decision: "mitigated".to_owned(),
            justification: "test".to_owned(),
            expires_at: clock::now_unix_secs() + 86_400,
            expected_resource_version: String::new(),
            idempotency_key: "admin-disp-1".to_owned(),
        },
    )
    .await;
    assert_eq!(admin_disp_status, 403);

    let disp_plan: pb::TopologyPlanResponse = call_connect(
        addr,
        pb::ASSESSMENT_SERVICE_PLAN_CREATE_ASSESSMENT_DISPOSITION_PATH,
        &maintainer,
        &pb::PlanCreateAssessmentDispositionRequest {
            registry_slug: "acme/os".to_owned(),
            subject_ref: "unit:openssl-1".to_owned(),
            advisory_id: "CVE-2026-9999".to_owned(),
            decision: "mitigated".to_owned(),
            justification: "Backported fix in AOS patch".to_owned(),
            expires_at: clock::now_unix_secs() + 86_400,
            expected_resource_version: String::new(),
            idempotency_key: "maint-disp-plan-1".to_owned(),
        },
    )
    .await;
    let dp = disp_plan.plan.unwrap();
    let created_disp: pb::AssessmentDispositionResponse = call_connect(
        addr,
        pb::ASSESSMENT_SERVICE_CREATE_ASSESSMENT_DISPOSITION_PATH,
        &maintainer,
        &pb::ApplyTopologyPlanRequest {
            plan_id: dp.plan_id,
            confirmation_hash: dp.confirmation_hash,
            idempotency_key: "maint-disp-apply-1".to_owned(),
        },
    )
    .await;
    assert!(created_disp.disposition.is_some());

    // 6. Rescan applies disposition, resolves the alert, and enqueues assessment.alert.resolved.
    let scan2_plan: pb::TopologyPlanResponse = call_connect(
        addr,
        pb::SCAN_SERVICE_PLAN_REQUEST_SCAN_PATH,
        &developer,
        &pb::PlanRequestScanRequest {
            registry_slug: "acme/os".to_owned(),
            profiles: vec!["vulnerabilities".to_owned()],
            expected_resource_version: String::new(),
            idempotency_key: "dev-scan-plan-2".to_owned(),
        },
    )
    .await;
    let sp2 = scan2_plan.plan.unwrap();
    let scan2: pb::AssessmentScanResponse = call_connect(
        addr,
        pb::SCAN_SERVICE_REQUEST_SCAN_PATH,
        &developer,
        &pb::ApplyTopologyPlanRequest {
            plan_id: sp2.plan_id,
            confirmation_hash: sp2.confirmation_hash,
            idempotency_key: "dev-scan-apply-2".to_owned(),
        },
    )
    .await;
    let scan2_record = scan2.scan.unwrap();
    assert_eq!(scan2_record.state, "completed");

    let resolved_alerts: pb::ListAssessmentAlertsResponse = call_connect(
        addr,
        pb::ASSESSMENT_SERVICE_LIST_ASSESSMENT_ALERTS_PATH,
        &viewer,
        &pb::ListAssessmentAlertsRequest {
            registry_slug: "acme/os".to_owned(),
            state: "resolved".to_owned(),
            page_size: 50,
            page_token: String::new(),
        },
    )
    .await;
    assert_eq!(resolved_alerts.alerts.len(), 1);

    db.materialize_topology_events().await.unwrap();
    let now2 = clock::now_unix_secs() + 120;
    let due_ids2 = db.list_due_delivery_ids(now2, 50).await.unwrap();
    let mut events2 = BTreeSet::new();
    for id in due_ids2 {
        if let Some(d) = db.claim_delivery_by_stable_id(&id, now2, 60).await.unwrap() {
            events2.insert(d.event);
        }
    }
    assert!(
        events2.contains("assessment.alert.resolved"),
        "events2={events2:?}"
    );

    // 7. Admin creates and deletes a recurring schedule; Maintainer cannot manage schedules.
    let (maint_sched_status, _) = call_connect_raw(
        addr,
        pb::ASSESSMENT_SERVICE_PLAN_UPSERT_ASSESSMENT_SCHEDULE_PATH,
        &maintainer,
        &pb::PlanUpsertAssessmentScheduleRequest {
            registry_slug: "acme/os".to_owned(),
            name: "nightly".to_owned(),
            profiles: vec!["vulnerabilities".to_owned()],
            interval_seconds: 3600,
            enabled: true,
            service_account_id: 0,
            expected_resource_version: String::new(),
            idempotency_key: "maint-sched-1".to_owned(),
        },
    )
    .await;
    assert_eq!(maint_sched_status, 403);

    let sched_plan: pb::TopologyPlanResponse = call_connect(
        addr,
        pb::ASSESSMENT_SERVICE_PLAN_UPSERT_ASSESSMENT_SCHEDULE_PATH,
        &admin,
        &pb::PlanUpsertAssessmentScheduleRequest {
            registry_slug: "acme/os".to_owned(),
            name: "nightly".to_owned(),
            profiles: vec!["updates".to_owned(), "vulnerabilities".to_owned()],
            interval_seconds: 3600,
            enabled: true,
            service_account_id: 0,
            expected_resource_version: String::new(),
            idempotency_key: "admin-sched-plan-1".to_owned(),
        },
    )
    .await;
    let scp = sched_plan.plan.unwrap();
    let saved_sched: pb::AssessmentScheduleResponse = call_connect(
        addr,
        pb::ASSESSMENT_SERVICE_UPSERT_ASSESSMENT_SCHEDULE_PATH,
        &admin,
        &pb::ApplyTopologyPlanRequest {
            plan_id: scp.plan_id,
            confirmation_hash: scp.confirmation_hash,
            idempotency_key: "admin-sched-apply-1".to_owned(),
        },
    )
    .await;
    let sched_id = saved_sched.schedule.unwrap().schedule_id;

    let del_plan: pb::TopologyPlanResponse = call_connect(
        addr,
        pb::ASSESSMENT_SERVICE_PLAN_DELETE_ASSESSMENT_SCHEDULE_PATH,
        &admin,
        &pb::PlanDeleteAssessmentScheduleRequest {
            registry_slug: "acme/os".to_owned(),
            schedule_id: sched_id,
            expected_resource_version: String::new(),
            idempotency_key: "admin-sched-del-plan-1".to_owned(),
        },
    )
    .await;
    let sdp = del_plan.plan.unwrap();
    let deleted: pb::DeleteAssessmentScheduleResponse = call_connect(
        addr,
        pb::ASSESSMENT_SERVICE_DELETE_ASSESSMENT_SCHEDULE_PATH,
        &admin,
        &pb::ApplyTopologyPlanRequest {
            plan_id: sdp.plan_id,
            confirmation_hash: sdp.confirmation_hash,
            idempotency_key: "admin-sched-del-apply-1".to_owned(),
        },
    )
    .await;
    assert!(deleted.deleted);

    // NEW-CTL-8: Verify durable audit records were written for assessment mutations.
    let audits = db.list_audit(&scope_key).await.unwrap();
    let audit_actions: BTreeSet<&str> = audits.iter().map(|a| a.action.as_str()).collect();
    for expected in [
        "assessment.scan.request",
        "assessment.alert.acknowledge",
        "assessment.disposition.create",
        "assessment.schedule.upsert",
        "assessment.schedule.delete",
    ] {
        assert!(
            audit_actions.contains(expected),
            "missing audit action '{expected}' in {audit_actions:?}"
        );
    }

    // NEW-CTL-9: Planning a schedule with a foreign-org service account is rejected.
    let other_org = db.create_org("other-org", "Other Org").await.unwrap();
    let foreign_sa = db
        .create_service_account(other_org, "foreign-bot")
        .await
        .unwrap();
    let (foreign_sa_status, _) = call_connect_raw(
        addr,
        pb::ASSESSMENT_SERVICE_PLAN_UPSERT_ASSESSMENT_SCHEDULE_PATH,
        &admin,
        &pb::PlanUpsertAssessmentScheduleRequest {
            registry_slug: "acme/os".to_owned(),
            name: "bad-sa".to_owned(),
            profiles: vec!["vulnerabilities".to_owned()],
            interval_seconds: 3600,
            enabled: true,
            service_account_id: foreign_sa,
            expected_resource_version: String::new(),
            idempotency_key: "admin-foreign-sa".to_owned(),
        },
    )
    .await;
    assert_eq!(foreign_sa_status, 400);

    // NEW-CTL-7: `retry_scan` rejects non-failed/non-cancelled scans, accepts
    // failed/cancelled scans once against latest inventory, and rejects second retry.
    let (retry_completed_status, retry_completed_body) = call_connect_raw(
        addr,
        pb::SCAN_SERVICE_RETRY_SCAN_PATH,
        &developer,
        &pb::RetryScanRequest {
            registry_slug: "acme/os".to_owned(),
            scan_id: scan1.scan_id.clone(),
            idempotency_key: "retry-completed".to_owned(),
        },
    )
    .await;
    assert_eq!(retry_completed_status, 400);
    assert!(
        String::from_utf8_lossy(&retry_completed_body).contains("failed_precondition"),
        "body={}",
        String::from_utf8_lossy(&retry_completed_body)
    );

    let latest_inv = db
        .latest_assessment_inventory(registry.id)
        .await
        .unwrap()
        .unwrap();
    let (queued_scan, _) = db
        .create_assessment_scan(
            registry.id,
            latest_inv.id,
            &[aos_assessment::model::AssessmentProfile::Vulnerabilities],
            "user:dev",
            Some("to-cancel"),
            clock::now_unix_secs(),
        )
        .await
        .unwrap();
    let cancelled: pb::AssessmentScanResponse = call_connect(
        addr,
        pb::SCAN_SERVICE_CANCEL_SCAN_PATH,
        &developer,
        &pb::CancelScanRequest {
            registry_slug: "acme/os".to_owned(),
            scan_id: queued_scan.scan_id.clone(),
        },
    )
    .await;
    assert_eq!(cancelled.scan.unwrap().state, "cancelled");

    // Admit a newer inventory revision and verify `retry_scan` binds to it once.
    let mut updated_subjects = subjects.clone();
    updated_subjects[0].current_version = "1.1.1".to_owned();
    let inv_v2 = db
        .admit_assessment_inventory(registry.id, &updated_subjects, clock::now_unix_secs() + 1)
        .await
        .unwrap();
    let retried: pb::AssessmentScanResponse = call_connect(
        addr,
        pb::SCAN_SERVICE_RETRY_SCAN_PATH,
        &developer,
        &pb::RetryScanRequest {
            registry_slug: "acme/os".to_owned(),
            scan_id: queued_scan.scan_id.clone(),
            idempotency_key: "retry-1".to_owned(),
        },
    )
    .await;
    let retried_id = retried.scan.unwrap().scan_id;
    let retried_row = db
        .get_assessment_scan(registry.id, &retried_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retried_row.inventory_id, inv_v2.id);

    // Second retry of the same scan is rejected even with a fresh idempotency_key.
    let (second_retry_status, second_retry_body) = call_connect_raw(
        addr,
        pb::SCAN_SERVICE_RETRY_SCAN_PATH,
        &developer,
        &pb::RetryScanRequest {
            registry_slug: "acme/os".to_owned(),
            scan_id: queued_scan.scan_id.clone(),
            idempotency_key: "retry-2".to_owned(),
        },
    )
    .await;
    assert_eq!(second_retry_status, 400);
    assert!(
        String::from_utf8_lossy(&second_retry_body).contains("failed_precondition"),
        "body={}",
        String::from_utf8_lossy(&second_retry_body)
    );

    // Verify cancel & retry audits were also written.
    let audits_after = db.list_audit(&scope_key).await.unwrap();
    let audit_actions_after: BTreeSet<&str> =
        audits_after.iter().map(|a| a.action.as_str()).collect();
    assert!(audit_actions_after.contains("assessment.scan.cancel"));
    assert!(audit_actions_after.contains("assessment.scan.retry"));

    server.abort();
}
