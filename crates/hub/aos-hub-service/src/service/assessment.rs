//! Typed Connect RPC handlers for `AssessmentService` and `ScanService`.
//!
//! Every read verifies [`Permission::AssessmentRead`] over the registry's
//! non-reusable authorization scope and never triggers outbound provider I/O.
//! Desired-state mutations follow the Hub's immutable plan/apply protocol using
//! [`Permission::AssessmentScan`], [`Permission::AssessmentAlertAcknowledge`],
//! [`Permission::AssessmentScheduleManage`], and
//! [`Permission::AssessmentDispositionReview`].

use aos_assessment::evaluator::PackageAssessmentV1;
use aos_assessment::model::{AssessmentProfile, DispositionDecision};
use aos_hub_db::db::{
    AssessmentAlertRecord, AssessmentAlertState, AssessmentDispositionRecord, AssessmentHeadRecord,
    AssessmentScanRecord, AssessmentScheduleRecord,
};
use serde::{Deserialize, Serialize};
use sha2::Digest as _;

use super::{clock, pb, Claims, Job, Permission, RegistryRecord, RpcError, RpcService, Sha256};

const PLAN_REQUEST_SCAN: &str = "request_assessment_scan";
const PLAN_ACK_ALERT: &str = "acknowledge_assessment_alert";
const PLAN_UPSERT_SCHEDULE: &str = "upsert_assessment_schedule";
const PLAN_DELETE_SCHEDULE: &str = "delete_assessment_schedule";
const PLAN_CREATE_DISPOSITION: &str = "create_assessment_disposition";
const PLAN_REVOKE_DISPOSITION: &str = "revoke_assessment_disposition";

#[derive(Serialize, Deserialize)]
struct RequestScanPlan {
    registry_id: i64,
    slug: String,
    inventory_id: i64,
    profiles: Vec<AssessmentProfile>,
}

#[derive(Serialize, Deserialize)]
struct AckAlertPlan {
    registry_id: i64,
    slug: String,
    alert_id: String,
    expected_revision: i64,
    note: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct UpsertSchedulePlan {
    registry_id: i64,
    slug: String,
    name: String,
    profiles: Vec<AssessmentProfile>,
    interval_seconds: i64,
    enabled: bool,
    service_account_id: Option<i64>,
}

#[derive(Serialize, Deserialize)]
struct DeleteSchedulePlan {
    registry_id: i64,
    slug: String,
    schedule_id: String,
}

#[derive(Serialize, Deserialize)]
struct CreateDispositionPlan {
    registry_id: i64,
    slug: String,
    subject_ref: String,
    advisory_id: String,
    decision: DispositionDecision,
    justification: String,
    expires_at: i64,
}

#[derive(Serialize, Deserialize)]
struct RevokeDispositionPlan {
    registry_id: i64,
    slug: String,
    disposition_id: String,
}

impl RpcService {
    async fn authorize_assessment(
        &self,
        auth: Option<&str>,
        registry: &RegistryRecord,
        permission: Permission,
    ) -> Result<Claims, RpcError> {
        let claims = self.require_claims(auth)?;
        if let Some(org_id) = registry.org_id {
            if !self
                .db
                .org_is_active(org_id)
                .await
                .map_err(RpcError::internal)?
            {
                return Err(RpcError::not_found("registry"));
            }
        }
        let scope = self.registry_scope(registry).await?;
        self.require_permission(&claims, permission, &scope).await?;
        Ok(claims)
    }

    /// Returns keyset-paginated latest assessment heads for a registry.
    pub async fn get_assessment_status(
        &self,
        auth: Option<&str>,
        req: pb::GetAssessmentStatusRequest,
    ) -> Result<pb::GetAssessmentStatusResponse, RpcError> {
        let registry = self.registry_or_not_found(&req.registry_slug).await?;
        self.authorize_assessment(auth, &registry, Permission::AssessmentRead)
            .await?;

        let profile_filter = if req.profile.trim().is_empty() {
            None
        } else {
            Some(AssessmentProfile::parse(&req.profile).ok_or_else(|| {
                RpcError::invalid(format!("unsupported assessment profile '{}'", req.profile))
            })?)
        };

        let inventory = self
            .db
            .latest_assessment_inventory(registry.id)
            .await
            .map_err(RpcError::internal)?;
        let page_size = if req.page_size == 0 {
            100
        } else {
            req.page_size
        };
        let page_token = (!req.page_token.is_empty()).then_some(req.page_token.as_str());
        let page = self
            .db
            .list_assessment_heads(registry.id, profile_filter, page_size, page_token)
            .await
            .map_err(|err| RpcError::invalid(format!("{err:#}")))?;

        Ok(pb::GetAssessmentStatusResponse {
            registry_slug: registry.slug,
            inventory_digest: inventory
                .as_ref()
                .map(|inv| inv.inventory_digest.clone())
                .unwrap_or_default(),
            inventory_revision: inventory.as_ref().map_or(0, |inv| inv.revision),
            heads: page.items.into_iter().map(head_to_pb).collect(),
            next_page_token: page.next_page_token.unwrap_or_default(),
        })
    }

    /// Returns one immutable assessment result by `scan_id` or `assessment_digest`.
    pub async fn get_assessment(
        &self,
        auth: Option<&str>,
        req: pb::GetAssessmentRequest,
    ) -> Result<pb::GetAssessmentResponse, RpcError> {
        let registry = self.registry_or_not_found(&req.registry_slug).await?;
        self.authorize_assessment(auth, &registry, Permission::AssessmentRead)
            .await?;

        let scan = if !req.scan_id.is_empty() {
            self.db
                .get_assessment_scan(registry.id, &req.scan_id)
                .await
                .map_err(RpcError::internal)?
        } else if !req.assessment_digest.is_empty() {
            self.db
                .get_assessment_by_digest(registry.id, &req.assessment_digest)
                .await
                .map_err(RpcError::internal)?
        } else {
            return Err(RpcError::invalid(
                "either scan_id or assessment_digest is required",
            ));
        }
        .ok_or_else(|| RpcError::not_found("assessment"))?;

        let raw = scan.result_json.as_deref().ok_or_else(|| {
            RpcError::FailedPrecondition("scan has not committed an assessment result yet".into())
        })?;
        let parsed: PackageAssessmentV1 = serde_json::from_str(raw).map_err(RpcError::internal)?;
        Ok(assessment_to_pb(&scan.scan_id, &parsed))
    }

    /// Lists assessment alerts using keyset pagination and optional state filtering.
    pub async fn list_assessment_alerts(
        &self,
        auth: Option<&str>,
        req: pb::ListAssessmentAlertsRequest,
    ) -> Result<pb::ListAssessmentAlertsResponse, RpcError> {
        let registry = self.registry_or_not_found(&req.registry_slug).await?;
        self.authorize_assessment(auth, &registry, Permission::AssessmentRead)
            .await?;

        let state_filter = if req.state.trim().is_empty() {
            None
        } else {
            Some(AssessmentAlertState::parse(&req.state).ok_or_else(|| {
                RpcError::invalid(format!("unsupported alert state '{}'", req.state))
            })?)
        };
        let page_size = if req.page_size == 0 {
            100
        } else {
            req.page_size
        };
        let page_token = (!req.page_token.is_empty()).then_some(req.page_token.as_str());
        let page = self
            .db
            .list_assessment_alerts(registry.id, state_filter, page_size, page_token)
            .await
            .map_err(RpcError::internal)?;

        Ok(pb::ListAssessmentAlertsResponse {
            alerts: page
                .items
                .into_iter()
                .map(|a| alert_to_pb(&registry.slug, a))
                .collect(),
            next_page_token: page.next_page_token.unwrap_or_default(),
        })
    }

    /// Plans an optimistic-locked alert acknowledgement.
    pub async fn plan_acknowledge_assessment_alert(
        &self,
        auth: Option<&str>,
        req: pb::PlanAcknowledgeAssessmentAlertRequest,
    ) -> Result<pb::TopologyPlanResponse, RpcError> {
        let registry = self.registry_or_not_found(&req.registry_slug).await?;
        let claims = self
            .authorize_assessment(auth, &registry, Permission::AssessmentAlertAcknowledge)
            .await?;
        let expected_revision: i64 = req.expected_resource_version.parse().map_err(|_| {
            RpcError::invalid("expected_resource_version must be an alert revision integer")
        })?;
        if req.alert_id.trim().is_empty() {
            return Err(RpcError::invalid("alert_id is required"));
        }

        let input = AckAlertPlan {
            registry_id: registry.id,
            slug: registry.slug.clone(),
            alert_id: req.alert_id.clone(),
            expected_revision,
            note: (!req.note.trim().is_empty()).then(|| req.note.clone()),
        };
        let confirmation_hash = plan_hash(&input)?;
        self.create_control_plan(
            &claims,
            PLAN_ACK_ALERT,
            self.registry_scope(&registry).await?.as_str(),
            &input,
            &req.idempotency_key,
            vec![format!(
                "Acknowledge assessment alert {} at revision {}",
                req.alert_id, expected_revision
            )],
            Vec::new(),
            Some(confirmation_hash),
        )
        .await
    }

    /// Applies a reviewed alert acknowledgement plan.
    pub async fn acknowledge_assessment_alert(
        &self,
        auth: Option<&str>,
        req: pb::ApplyTopologyPlanRequest,
    ) -> Result<pb::AssessmentAlertResponse, RpcError> {
        self.require_control_plan_permission(
            auth,
            &req.plan_id,
            Permission::AssessmentAlertAcknowledge,
        )
        .await?;
        if let Some(response) = self
            .replayed_control_result(
                auth,
                &req.plan_id,
                PLAN_ACK_ALERT,
                Some(&req.confirmation_hash),
                &req.idempotency_key,
            )
            .await?
        {
            return Ok(response);
        }

        self.begin_control_plan_apply(
            auth,
            &req.plan_id,
            PLAN_ACK_ALERT,
            &req.idempotency_key,
            Some(&req.confirmation_hash),
        )
        .await?;
        let (plan, input): (_, AckAlertPlan) = self
            .load_control_plan(
                auth,
                &req.plan_id,
                PLAN_ACK_ALERT,
                Some(&req.confirmation_hash),
            )
            .await?;
        let registry = self.registry_or_not_found(&input.slug).await?;
        let claims = self
            .authorize_assessment(auth, &registry, Permission::AssessmentAlertAcknowledge)
            .await?;
        let updated = self
            .db
            .acknowledge_assessment_alert(
                registry.id,
                &input.alert_id,
                input.expected_revision,
                &claims.sub,
                input.note.as_deref(),
                clock::now_unix_secs(),
            )
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| {
                RpcError::FailedPrecondition(
                    "alert was not found, already resolved, or its revision changed".into(),
                )
            })?;

        let response = pb::AssessmentAlertResponse {
            alert: Some(alert_to_pb(&registry.slug, updated)),
        };
        self.complete_control_plan(&plan.plan_id, &req.idempotency_key, &response)
            .await?;
        Ok(response)
    }

    /// Lists recurring assessment schedules for a registry.
    pub async fn list_assessment_schedules(
        &self,
        auth: Option<&str>,
        req: pb::ListAssessmentSchedulesRequest,
    ) -> Result<pb::ListAssessmentSchedulesResponse, RpcError> {
        let registry = self.registry_or_not_found(&req.registry_slug).await?;
        self.authorize_assessment(auth, &registry, Permission::AssessmentRead)
            .await?;
        let schedules = self
            .db
            .list_assessment_schedules(registry.id)
            .await
            .map_err(RpcError::internal)?;
        Ok(pb::ListAssessmentSchedulesResponse {
            schedules: schedules
                .into_iter()
                .map(|s| schedule_to_pb(&registry.slug, s))
                .collect(),
        })
    }

    /// Plans creation or update of a named recurring assessment schedule.
    pub async fn plan_upsert_assessment_schedule(
        &self,
        auth: Option<&str>,
        req: pb::PlanUpsertAssessmentScheduleRequest,
    ) -> Result<pb::TopologyPlanResponse, RpcError> {
        let registry = self.registry_or_not_found(&req.registry_slug).await?;
        let claims = self
            .authorize_assessment(auth, &registry, Permission::AssessmentScheduleManage)
            .await?;
        let profiles = parse_proto_profiles(&req.profiles)?;
        if !(300..=2_592_000).contains(&req.interval_seconds) {
            return Err(RpcError::invalid(
                "interval_seconds must be between 300 and 2592000",
            ));
        }
        let service_account_id = (req.service_account_id > 0).then_some(req.service_account_id);
        let input = UpsertSchedulePlan {
            registry_id: registry.id,
            slug: registry.slug.clone(),
            name: req.name.clone(),
            profiles,
            interval_seconds: req.interval_seconds,
            enabled: req.enabled,
            service_account_id,
        };
        let confirmation_hash = plan_hash(&input)?;
        self.create_control_plan(
            &claims,
            PLAN_UPSERT_SCHEDULE,
            self.registry_scope(&registry).await?.as_str(),
            &input,
            &req.idempotency_key,
            vec![format!(
                "Upsert assessment schedule '{}' every {}s (enabled={})",
                req.name, req.interval_seconds, req.enabled
            )],
            Vec::new(),
            Some(confirmation_hash),
        )
        .await
    }

    /// Applies a reviewed schedule upsert plan.
    pub async fn upsert_assessment_schedule(
        &self,
        auth: Option<&str>,
        req: pb::ApplyTopologyPlanRequest,
    ) -> Result<pb::AssessmentScheduleResponse, RpcError> {
        self.require_control_plan_permission(
            auth,
            &req.plan_id,
            Permission::AssessmentScheduleManage,
        )
        .await?;
        if let Some(response) = self
            .replayed_control_result(
                auth,
                &req.plan_id,
                PLAN_UPSERT_SCHEDULE,
                Some(&req.confirmation_hash),
                &req.idempotency_key,
            )
            .await?
        {
            return Ok(response);
        }

        self.begin_control_plan_apply(
            auth,
            &req.plan_id,
            PLAN_UPSERT_SCHEDULE,
            &req.idempotency_key,
            Some(&req.confirmation_hash),
        )
        .await?;
        let (plan, input): (_, UpsertSchedulePlan) = self
            .load_control_plan(
                auth,
                &req.plan_id,
                PLAN_UPSERT_SCHEDULE,
                Some(&req.confirmation_hash),
            )
            .await?;
        let registry = self.registry_or_not_found(&input.slug).await?;
        let claims = self
            .authorize_assessment(auth, &registry, Permission::AssessmentScheduleManage)
            .await?;
        let schedule = self
            .db
            .upsert_assessment_schedule(
                registry.id,
                &input.name,
                &input.profiles,
                input.interval_seconds,
                input.enabled,
                input.service_account_id,
                &claims.sub,
                clock::now_unix_secs(),
            )
            .await
            .map_err(|err| RpcError::invalid(format!("{err:#}")))?;

        let response = pb::AssessmentScheduleResponse {
            schedule: Some(schedule_to_pb(&registry.slug, schedule)),
        };
        self.complete_control_plan(&plan.plan_id, &req.idempotency_key, &response)
            .await?;
        Ok(response)
    }

    /// Plans deletion of a recurring schedule.
    pub async fn plan_delete_assessment_schedule(
        &self,
        auth: Option<&str>,
        req: pb::PlanDeleteAssessmentScheduleRequest,
    ) -> Result<pb::TopologyPlanResponse, RpcError> {
        let registry = self.registry_or_not_found(&req.registry_slug).await?;
        let claims = self
            .authorize_assessment(auth, &registry, Permission::AssessmentScheduleManage)
            .await?;
        if req.schedule_id.trim().is_empty() {
            return Err(RpcError::invalid("schedule_id is required"));
        }
        let input = DeleteSchedulePlan {
            registry_id: registry.id,
            slug: registry.slug.clone(),
            schedule_id: req.schedule_id.clone(),
        };
        let confirmation_hash = plan_hash(&input)?;
        self.create_control_plan(
            &claims,
            PLAN_DELETE_SCHEDULE,
            self.registry_scope(&registry).await?.as_str(),
            &input,
            &req.idempotency_key,
            vec![format!("Delete assessment schedule {}", req.schedule_id)],
            Vec::new(),
            Some(confirmation_hash),
        )
        .await
    }

    /// Applies a reviewed schedule deletion plan.
    pub async fn delete_assessment_schedule(
        &self,
        auth: Option<&str>,
        req: pb::ApplyTopologyPlanRequest,
    ) -> Result<pb::DeleteAssessmentScheduleResponse, RpcError> {
        self.require_control_plan_permission(
            auth,
            &req.plan_id,
            Permission::AssessmentScheduleManage,
        )
        .await?;
        if let Some(response) = self
            .replayed_control_result(
                auth,
                &req.plan_id,
                PLAN_DELETE_SCHEDULE,
                Some(&req.confirmation_hash),
                &req.idempotency_key,
            )
            .await?
        {
            return Ok(response);
        }

        self.begin_control_plan_apply(
            auth,
            &req.plan_id,
            PLAN_DELETE_SCHEDULE,
            &req.idempotency_key,
            Some(&req.confirmation_hash),
        )
        .await?;
        let (plan, input): (_, DeleteSchedulePlan) = self
            .load_control_plan(
                auth,
                &req.plan_id,
                PLAN_DELETE_SCHEDULE,
                Some(&req.confirmation_hash),
            )
            .await?;
        let registry = self.registry_or_not_found(&input.slug).await?;
        self.authorize_assessment(auth, &registry, Permission::AssessmentScheduleManage)
            .await?;
        let deleted = self
            .db
            .delete_assessment_schedule(registry.id, &input.schedule_id)
            .await
            .map_err(RpcError::internal)?;
        let response = pb::DeleteAssessmentScheduleResponse {
            schedule_id: input.schedule_id,
            deleted,
        };
        self.complete_control_plan(&plan.plan_id, &req.idempotency_key, &response)
            .await?;
        Ok(response)
    }

    /// Lists reviewed security dispositions for a registry.
    pub async fn list_assessment_dispositions(
        &self,
        auth: Option<&str>,
        req: pb::ListAssessmentDispositionsRequest,
    ) -> Result<pb::ListAssessmentDispositionsResponse, RpcError> {
        let registry = self.registry_or_not_found(&req.registry_slug).await?;
        self.authorize_assessment(auth, &registry, Permission::AssessmentRead)
            .await?;
        let active_at = req.active_only.then(clock::now_unix_secs);
        let dispositions = self
            .db
            .list_assessment_dispositions(registry.id, active_at)
            .await
            .map_err(RpcError::internal)?;
        Ok(pb::ListAssessmentDispositionsResponse {
            dispositions: dispositions
                .into_iter()
                .map(|d| disposition_to_pb(&registry.slug, d))
                .collect(),
        })
    }

    /// Plans creation of a time-bounded security disposition.
    pub async fn plan_create_assessment_disposition(
        &self,
        auth: Option<&str>,
        req: pb::PlanCreateAssessmentDispositionRequest,
    ) -> Result<pb::TopologyPlanResponse, RpcError> {
        let registry = self.registry_or_not_found(&req.registry_slug).await?;
        let claims = self
            .authorize_assessment(auth, &registry, Permission::AssessmentDispositionReview)
            .await?;
        let decision = DispositionDecision::parse(&req.decision).ok_or_else(|| {
            RpcError::invalid(format!(
                "unsupported disposition decision '{}'; expected not-affected, mitigated, or accepted-risk",
                req.decision
            ))
        })?;
        let input = CreateDispositionPlan {
            registry_id: registry.id,
            slug: registry.slug.clone(),
            subject_ref: req.subject_ref.clone(),
            advisory_id: req.advisory_id.clone(),
            decision,
            justification: req.justification.clone(),
            expires_at: req.expires_at,
        };
        let confirmation_hash = plan_hash(&input)?;
        self.create_control_plan(
            &claims,
            PLAN_CREATE_DISPOSITION,
            self.registry_scope(&registry).await?.as_str(),
            &input,
            &req.idempotency_key,
            vec![format!(
                "Record {} disposition for {} on {} until {}",
                decision.as_str(),
                req.advisory_id,
                req.subject_ref,
                req.expires_at
            )],
            Vec::new(),
            Some(confirmation_hash),
        )
        .await
    }

    /// Applies a reviewed security disposition creation plan.
    pub async fn create_assessment_disposition(
        &self,
        auth: Option<&str>,
        req: pb::ApplyTopologyPlanRequest,
    ) -> Result<pb::AssessmentDispositionResponse, RpcError> {
        self.require_control_plan_permission(
            auth,
            &req.plan_id,
            Permission::AssessmentDispositionReview,
        )
        .await?;
        if let Some(response) = self
            .replayed_control_result(
                auth,
                &req.plan_id,
                PLAN_CREATE_DISPOSITION,
                Some(&req.confirmation_hash),
                &req.idempotency_key,
            )
            .await?
        {
            return Ok(response);
        }

        self.begin_control_plan_apply(
            auth,
            &req.plan_id,
            PLAN_CREATE_DISPOSITION,
            &req.idempotency_key,
            Some(&req.confirmation_hash),
        )
        .await?;
        let (plan, input): (_, CreateDispositionPlan) = self
            .load_control_plan(
                auth,
                &req.plan_id,
                PLAN_CREATE_DISPOSITION,
                Some(&req.confirmation_hash),
            )
            .await?;
        let registry = self.registry_or_not_found(&input.slug).await?;
        let claims = self
            .authorize_assessment(auth, &registry, Permission::AssessmentDispositionReview)
            .await?;
        let disposition = self
            .db
            .create_assessment_disposition(
                registry.id,
                &input.subject_ref,
                &input.advisory_id,
                input.decision,
                &input.justification,
                input.expires_at,
                &claims.sub,
                clock::now_unix_secs(),
            )
            .await
            .map_err(|err| RpcError::invalid(format!("{err:#}")))?;

        let response = pb::AssessmentDispositionResponse {
            disposition: Some(disposition_to_pb(&registry.slug, disposition)),
        };
        self.complete_control_plan(&plan.plan_id, &req.idempotency_key, &response)
            .await?;
        Ok(response)
    }

    /// Plans revocation of an active security disposition.
    pub async fn plan_revoke_assessment_disposition(
        &self,
        auth: Option<&str>,
        req: pb::PlanRevokeAssessmentDispositionRequest,
    ) -> Result<pb::TopologyPlanResponse, RpcError> {
        let registry = self.registry_or_not_found(&req.registry_slug).await?;
        let claims = self
            .authorize_assessment(auth, &registry, Permission::AssessmentDispositionReview)
            .await?;
        if req.disposition_id.trim().is_empty() {
            return Err(RpcError::invalid("disposition_id is required"));
        }
        let input = RevokeDispositionPlan {
            registry_id: registry.id,
            slug: registry.slug.clone(),
            disposition_id: req.disposition_id.clone(),
        };
        let confirmation_hash = plan_hash(&input)?;
        self.create_control_plan(
            &claims,
            PLAN_REVOKE_DISPOSITION,
            self.registry_scope(&registry).await?.as_str(),
            &input,
            &req.idempotency_key,
            vec![format!(
                "Revoke assessment disposition {}",
                req.disposition_id
            )],
            Vec::new(),
            Some(confirmation_hash),
        )
        .await
    }

    /// Applies a reviewed disposition revocation plan.
    pub async fn revoke_assessment_disposition(
        &self,
        auth: Option<&str>,
        req: pb::ApplyTopologyPlanRequest,
    ) -> Result<pb::AssessmentDispositionResponse, RpcError> {
        self.require_control_plan_permission(
            auth,
            &req.plan_id,
            Permission::AssessmentDispositionReview,
        )
        .await?;
        if let Some(response) = self
            .replayed_control_result(
                auth,
                &req.plan_id,
                PLAN_REVOKE_DISPOSITION,
                Some(&req.confirmation_hash),
                &req.idempotency_key,
            )
            .await?
        {
            return Ok(response);
        }

        self.begin_control_plan_apply(
            auth,
            &req.plan_id,
            PLAN_REVOKE_DISPOSITION,
            &req.idempotency_key,
            Some(&req.confirmation_hash),
        )
        .await?;
        let (plan, input): (_, RevokeDispositionPlan) = self
            .load_control_plan(
                auth,
                &req.plan_id,
                PLAN_REVOKE_DISPOSITION,
                Some(&req.confirmation_hash),
            )
            .await?;
        let registry = self.registry_or_not_found(&input.slug).await?;
        self.authorize_assessment(auth, &registry, Permission::AssessmentDispositionReview)
            .await?;
        let now = clock::now_unix_secs();
        let revoked = self
            .db
            .revoke_assessment_disposition(registry.id, &input.disposition_id, now)
            .await
            .map_err(RpcError::internal)?;
        if !revoked {
            return Err(RpcError::not_found("active assessment disposition"));
        }
        let all = self
            .db
            .list_assessment_dispositions(registry.id, None)
            .await
            .map_err(RpcError::internal)?;
        let record = all
            .into_iter()
            .find(|d| d.disposition_id == input.disposition_id)
            .ok_or_else(|| RpcError::not_found("assessment disposition"))?;
        let response = pb::AssessmentDispositionResponse {
            disposition: Some(disposition_to_pb(&registry.slug, record)),
        };
        self.complete_control_plan(&plan.plan_id, &req.idempotency_key, &response)
            .await?;
        Ok(response)
    }

    // --- ScanService ---------------------------------------------------------

    /// Plans a new package assessment scan against the registry's latest inventory.
    pub async fn plan_request_scan(
        &self,
        auth: Option<&str>,
        req: pb::PlanRequestScanRequest,
    ) -> Result<pb::TopologyPlanResponse, RpcError> {
        let registry = self.registry_or_not_found(&req.registry_slug).await?;
        let claims = self
            .authorize_assessment(auth, &registry, Permission::AssessmentScan)
            .await?;
        let profiles = parse_proto_profiles(&req.profiles)?;
        let inventory = self
            .db
            .latest_assessment_inventory(registry.id)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| {
                RpcError::FailedPrecondition(
                    "no package assessment inventory has been admitted for this registry".into(),
                )
            })?;
        let input = RequestScanPlan {
            registry_id: registry.id,
            slug: registry.slug.clone(),
            inventory_id: inventory.id,
            profiles: profiles.clone(),
        };
        let confirmation_hash = plan_hash(&input)?;
        self.create_control_plan(
            &claims,
            PLAN_REQUEST_SCAN,
            self.registry_scope(&registry).await?.as_str(),
            &input,
            &req.idempotency_key,
            vec![format!(
                "Queue assessment scan on {} (inventory rev {}, {} subject(s))",
                registry.slug, inventory.revision, inventory.subject_count
            )],
            Vec::new(),
            Some(confirmation_hash),
        )
        .await
    }

    /// Applies a reviewed scan request plan and schedules execution.
    pub async fn request_scan(
        &self,
        auth: Option<&str>,
        req: pb::ApplyTopologyPlanRequest,
    ) -> Result<pb::AssessmentScanResponse, RpcError> {
        self.require_control_plan_permission(auth, &req.plan_id, Permission::AssessmentScan)
            .await?;
        if let Some(response) = self
            .replayed_control_result(
                auth,
                &req.plan_id,
                PLAN_REQUEST_SCAN,
                Some(&req.confirmation_hash),
                &req.idempotency_key,
            )
            .await?
        {
            return Ok(response);
        }

        self.begin_control_plan_apply(
            auth,
            &req.plan_id,
            PLAN_REQUEST_SCAN,
            &req.idempotency_key,
            Some(&req.confirmation_hash),
        )
        .await?;
        let (plan, input): (_, RequestScanPlan) = self
            .load_control_plan(
                auth,
                &req.plan_id,
                PLAN_REQUEST_SCAN,
                Some(&req.confirmation_hash),
            )
            .await?;
        let registry = self.registry_or_not_found(&input.slug).await?;
        let claims = self
            .authorize_assessment(auth, &registry, Permission::AssessmentScan)
            .await?;
        let now = clock::now_unix_secs();
        let (mut scan, created) = self
            .db
            .create_assessment_scan(
                registry.id,
                input.inventory_id,
                &input.profiles,
                &claims.sub,
                Some(&plan.plan_id),
                now,
            )
            .await
            .map_err(RpcError::internal)?;

        if created {
            scan = self.dispatch_scan_execution(registry.id, scan, now).await?;
        }

        let response = pb::AssessmentScanResponse {
            scan: Some(scan_to_pb(&registry.slug, scan)),
        };
        self.complete_control_plan(&plan.plan_id, &req.idempotency_key, &response)
            .await?;
        Ok(response)
    }

    /// Reads one scan receipt scoped to `registry_slug`.
    pub async fn get_scan(
        &self,
        auth: Option<&str>,
        req: pb::GetScanRequest,
    ) -> Result<pb::AssessmentScanResponse, RpcError> {
        let registry = self.registry_or_not_found(&req.registry_slug).await?;
        self.authorize_assessment(auth, &registry, Permission::AssessmentRead)
            .await?;
        let scan = self
            .db
            .get_assessment_scan(registry.id, &req.scan_id)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("assessment scan"))?;
        Ok(pb::AssessmentScanResponse {
            scan: Some(scan_to_pb(&registry.slug, scan)),
        })
    }

    /// Lists scan receipts newest-first using keyset pagination.
    pub async fn list_scans(
        &self,
        auth: Option<&str>,
        req: pb::ListScansRequest,
    ) -> Result<pb::ListScansResponse, RpcError> {
        let registry = self.registry_or_not_found(&req.registry_slug).await?;
        self.authorize_assessment(auth, &registry, Permission::AssessmentRead)
            .await?;
        let page_size = if req.page_size == 0 {
            50
        } else {
            req.page_size
        };
        let page_token = (!req.page_token.is_empty()).then_some(req.page_token.as_str());
        let page = self
            .db
            .list_assessment_scans(registry.id, page_size, page_token)
            .await
            .map_err(|err| RpcError::invalid(format!("{err:#}")))?;
        Ok(pb::ListScansResponse {
            scans: page
                .items
                .into_iter()
                .map(|s| scan_to_pb(&registry.slug, s))
                .collect(),
            next_page_token: page.next_page_token.unwrap_or_default(),
        })
    }

    /// Cancels a queued or running scan.
    pub async fn cancel_scan(
        &self,
        auth: Option<&str>,
        req: pb::CancelScanRequest,
    ) -> Result<pb::AssessmentScanResponse, RpcError> {
        let registry = self.registry_or_not_found(&req.registry_slug).await?;
        self.authorize_assessment(auth, &registry, Permission::AssessmentScan)
            .await?;
        let cancelled = self
            .db
            .cancel_assessment_scan(registry.id, &req.scan_id, clock::now_unix_secs())
            .await
            .map_err(RpcError::internal)?;
        if !cancelled {
            return Err(RpcError::FailedPrecondition(
                "scan was not found or is already in a terminal state".into(),
            ));
        }
        let scan = self
            .db
            .get_assessment_scan(registry.id, &req.scan_id)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("assessment scan"))?;
        Ok(pb::AssessmentScanResponse {
            scan: Some(scan_to_pb(&registry.slug, scan)),
        })
    }

    /// Creates a new scan retrying the same pinned inventory and profiles as a prior scan.
    pub async fn retry_scan(
        &self,
        auth: Option<&str>,
        req: pb::RetryScanRequest,
    ) -> Result<pb::AssessmentScanResponse, RpcError> {
        let registry = self.registry_or_not_found(&req.registry_slug).await?;
        let claims = self
            .authorize_assessment(auth, &registry, Permission::AssessmentScan)
            .await?;
        let prior = self
            .db
            .get_assessment_scan(registry.id, &req.scan_id)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("assessment scan"))?;
        let now = clock::now_unix_secs();
        let idempotency = (!req.idempotency_key.is_empty()).then_some(req.idempotency_key.as_str());
        let (mut scan, created) = self
            .db
            .create_assessment_scan(
                registry.id,
                prior.inventory_id,
                &prior.profiles,
                &claims.sub,
                idempotency,
                now,
            )
            .await
            .map_err(RpcError::internal)?;
        if created {
            scan = self.dispatch_scan_execution(registry.id, scan, now).await?;
        }
        Ok(pb::AssessmentScanResponse {
            scan: Some(scan_to_pb(&registry.slug, scan)),
        })
    }

    async fn dispatch_scan_execution(
        &self,
        registry_id: i64,
        scan: AssessmentScanRecord,
        now: i64,
    ) -> Result<AssessmentScanRecord, RpcError> {
        if let Some(queue) = &self.maintenance_jobs {
            queue
                .enqueue(&Job::RunAssessmentScan {
                    registry_id,
                    scan_id: scan.scan_id.clone(),
                })
                .await
                .map_err(RpcError::internal)?;
            return Ok(scan);
        }
        if let Some(provider) = &self.assessment_provider {
            if let Some(updated) = crate::assessment::execute_assessment_scan(
                &self.db,
                provider.as_ref(),
                registry_id,
                &scan.scan_id,
                now,
            )
            .await
            .map_err(RpcError::internal)?
            {
                return Ok(updated);
            }
        }
        Ok(scan)
    }
}

fn plan_hash<T: Serialize>(input: &T) -> Result<String, RpcError> {
    let bytes = serde_json::to_vec(input).map_err(RpcError::internal)?;
    Ok(hex::encode(Sha256::digest(bytes)))
}

fn parse_proto_profiles(raw: &[String]) -> Result<Vec<AssessmentProfile>, RpcError> {
    if raw.is_empty() {
        return Ok(vec![
            AssessmentProfile::Updates,
            AssessmentProfile::Vulnerabilities,
        ]);
    }
    let mut out = Vec::with_capacity(raw.len());
    for item in raw {
        if item == "all" {
            out.push(AssessmentProfile::Updates);
            out.push(AssessmentProfile::Vulnerabilities);
        } else {
            let parsed = AssessmentProfile::parse(item).ok_or_else(|| {
                RpcError::invalid(format!(
                    "unsupported assessment profile '{item}'; expected updates, vulnerabilities, or all"
                ))
            })?;
            out.push(parsed);
        }
    }
    Ok(out)
}

fn head_to_pb(head: AssessmentHeadRecord) -> pb::AssessmentHead {
    pb::AssessmentHead {
        subject_ref: head.subject_ref,
        package_name: head.package_name,
        current_version: head.current_version,
        profile: head.profile.as_str().to_owned(),
        scan_id: head.scan_id,
        assessment_digest: head.assessment_digest,
        coverage_state: head.coverage_state.as_str().to_owned(),
        update_count: head.update_count,
        vulnerability_count: head.vulnerability_count,
        highest_severity: head.highest_severity.as_str().to_owned(),
        evaluated_at: head.evaluated_at,
        expires_at: head.expires_at,
    }
}

fn scan_to_pb(slug: &str, scan: AssessmentScanRecord) -> pb::AssessmentScan {
    pb::AssessmentScan {
        scan_id: scan.scan_id,
        registry_slug: slug.to_owned(),
        profiles: scan
            .profiles
            .into_iter()
            .map(|p| p.as_str().to_owned())
            .collect(),
        state: scan.state.as_str().to_owned(),
        requested_by: scan.requested_by,
        assessment_digest: scan.assessment_digest.unwrap_or_default(),
        summary_updates: scan.summary_updates,
        summary_vulnerabilities: scan.summary_vulns,
        summary_coverage_gaps: scan.summary_coverage_gaps,
        error_summary: scan.error_summary.unwrap_or_default(),
        created_at: scan.created_at,
        started_at: scan.started_at.unwrap_or(0),
        completed_at: scan.completed_at.unwrap_or(0),
    }
}

fn alert_to_pb(slug: &str, alert: AssessmentAlertRecord) -> pb::AssessmentAlert {
    pb::AssessmentAlert {
        alert_id: alert.alert_id,
        registry_slug: slug.to_owned(),
        subject_ref: alert.subject_ref,
        profile: alert.profile.as_str().to_owned(),
        finding_key: alert.finding_key,
        severity: alert.severity.as_str().to_owned(),
        state: alert.state.as_str().to_owned(),
        title: alert.title,
        first_seen_at: alert.first_seen_at,
        last_seen_at: alert.last_seen_at,
        resolved_at: alert.resolved_at.unwrap_or(0),
        acknowledged_by: alert.acknowledged_by.unwrap_or_default(),
        acknowledged_at: alert.acknowledged_at.unwrap_or(0),
        acknowledgement_note: alert.acknowledgement_note.unwrap_or_default(),
        revision: alert.revision,
        last_scan_id: alert.last_scan_id,
    }
}

fn schedule_to_pb(slug: &str, s: AssessmentScheduleRecord) -> pb::AssessmentSchedule {
    pb::AssessmentSchedule {
        schedule_id: s.schedule_id,
        registry_slug: slug.to_owned(),
        name: s.name,
        profiles: s
            .profiles
            .into_iter()
            .map(|p| p.as_str().to_owned())
            .collect(),
        interval_seconds: s.interval_seconds,
        enabled: s.enabled,
        service_account_id: s.service_account_id.unwrap_or(0),
        next_due_at: s.next_due_at,
        last_run_at: s.last_run_at.unwrap_or(0),
        last_scan_id: s.last_scan_id.unwrap_or_default(),
        revision: s.revision,
        created_by: s.created_by,
        updated_at: s.updated_at,
    }
}

fn disposition_to_pb(slug: &str, d: AssessmentDispositionRecord) -> pb::AssessmentDisposition {
    pb::AssessmentDisposition {
        disposition_id: d.disposition_id,
        registry_slug: slug.to_owned(),
        subject_ref: d.subject_ref,
        advisory_id: d.advisory_id,
        decision: d.decision.as_str().to_owned(),
        justification: d.justification,
        expires_at: d.expires_at,
        reviewed_by: d.reviewed_by,
        reviewed_at: d.reviewed_at,
        revoked_at: d.revoked_at.unwrap_or(0),
    }
}

fn assessment_to_pb(scan_id: &str, a: &PackageAssessmentV1) -> pb::GetAssessmentResponse {
    pb::GetAssessmentResponse {
        scan_id: scan_id.to_owned(),
        assessment_digest: a.assessment_digest.to_string(),
        evaluated_at: i64::try_from(a.evaluated_at.unix_seconds()).unwrap_or(0),
        subjects_total: a.summary.subjects_total,
        subjects_with_updates: a.summary.subjects_with_updates,
        unresolved_vulnerabilities: a.summary.unresolved_vulnerabilities,
        dispositioned_vulnerabilities: a.summary.dispositioned_vulnerabilities,
        coverage_gaps: a.summary.coverage_gaps,
        subjects: a
            .subjects
            .iter()
            .map(|s| pb::AssessmentSubjectResult {
                subject_ref: s.subject_ref.clone(),
                package_name: s.package_name.clone(),
                current_version: s.current_version.clone(),
                coverage: s
                    .coverage
                    .iter()
                    .map(|c| pb::AssessmentProfileCoverage {
                        profile: c.profile.as_str().to_owned(),
                        state: c.state.as_str().to_owned(),
                        components_total: c.components_total,
                        components_evaluated: c.components_evaluated,
                        reasons: c.reasons.clone(),
                    })
                    .collect(),
                updates: s
                    .updates
                    .iter()
                    .map(|u| pb::AssessmentUpdateFinding {
                        component_name: u.component_name.clone(),
                        current_version: u.current_version.clone(),
                        candidate_version: u.candidate_version.clone(),
                        candidate_upstream_id: u.candidate_upstream_id.clone(),
                        provider: u.provider.clone(),
                    })
                    .collect(),
                vulnerabilities: s
                    .vulnerabilities
                    .iter()
                    .map(|v| pb::AssessmentVulnerabilityFinding {
                        component_name: v.component_name.clone(),
                        advisory_id: v.advisory_id.clone(),
                        aliases: v.aliases.iter().cloned().collect(),
                        severity: v.severity.as_str().to_owned(),
                        cvss_tenths: u32::from(v.cvss_tenths.unwrap_or(0)),
                        known_exploited: v.known_exploited,
                        summary: v.summary.clone(),
                        fixed_version: v.fixed_version.clone().unwrap_or_default(),
                        disposition_id: v
                            .disposition
                            .as_ref()
                            .map(|d| d.disposition_id.clone())
                            .unwrap_or_default(),
                        disposition_decision: v
                            .disposition
                            .as_ref()
                            .map(|d| d.decision.as_str().to_owned())
                            .unwrap_or_default(),
                        references: v.references.clone(),
                    })
                    .collect(),
            })
            .collect(),
    }
}
