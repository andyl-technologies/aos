//! Connect RPC handlers for recurring assessment schedule management.

use aos_assessment::model::AssessmentProfile;
use aos_hub_db::db::AssessmentScheduleRecord;
use serde::{Deserialize, Serialize};

use super::super::{clock, pb, Permission, RpcError, RpcService};
use super::{parse_proto_profiles, plan_hash};

const PLAN_UPSERT_SCHEDULE: &str = "upsert_assessment_schedule";
const PLAN_DELETE_SCHEDULE: &str = "delete_assessment_schedule";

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

impl RpcService {
    /// Lists recurring assessment schedules for a registry.
    ///
    /// # Errors
    ///
    /// Returns an error if the registry does not exist, the caller lacks
    /// [`Permission::AssessmentRead`], or the backing database query fails.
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
    ///
    /// # Errors
    ///
    /// Returns an error if the registry does not exist, the caller lacks
    /// [`Permission::AssessmentScheduleManage`], the requested profiles or
    /// `interval_seconds` are out of bounds, or creating the control plan fails.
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
        if let Some(sa_id) = service_account_id {
            self.require_schedule_service_account_org(&registry, sa_id)
                .await?;
        }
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
    ///
    /// # Errors
    ///
    /// Returns an error if the caller lacks [`Permission::AssessmentScheduleManage`],
    /// the plan or confirmation hash is invalid, validation fails, or persisting
    /// the schedule fails.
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

        let (plan, input): (_, UpsertSchedulePlan) = self
            .load_control_plan(
                auth,
                &req.plan_id,
                PLAN_UPSERT_SCHEDULE,
                Some(&req.confirmation_hash),
            )
            .await?;
        let registry = self.registry_or_not_found(&input.slug).await?;
        if registry.id != input.registry_id {
            return Err(RpcError::FailedPrecondition(
                "registry identity changed after planning".into(),
            ));
        }
        let claims = self
            .authorize_assessment(auth, &registry, Permission::AssessmentScheduleManage)
            .await?;
        if let Some(sa_id) = input.service_account_id {
            self.require_schedule_service_account_org(&registry, sa_id)
                .await?;
        }
        self.begin_control_plan_apply(
            auth,
            &req.plan_id,
            PLAN_UPSERT_SCHEDULE,
            &req.idempotency_key,
            Some(&req.confirmation_hash),
        )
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

        self.record_assessment_audit(
            &claims,
            &registry,
            Some(&plan.plan_id),
            "assessment.schedule.upsert",
            &format!(
                "schedule_id={} name={} revision={}",
                schedule.schedule_id, schedule.name, schedule.revision
            ),
        )
        .await;
        let response = pb::AssessmentScheduleResponse {
            schedule: Some(schedule_to_pb(&registry.slug, schedule)),
        };
        self.complete_control_plan(&plan.plan_id, &req.idempotency_key, &response)
            .await?;
        Ok(response)
    }

    /// Plans deletion of a recurring schedule.
    ///
    /// # Errors
    ///
    /// Returns an error if the registry does not exist, the caller lacks
    /// [`Permission::AssessmentScheduleManage`], `schedule_id` is empty, or
    /// creating the control plan fails.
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
    ///
    /// # Errors
    ///
    /// Returns an error if the caller lacks [`Permission::AssessmentScheduleManage`],
    /// the plan or confirmation hash is invalid, or deleting the schedule fails.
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

        let (plan, input): (_, DeleteSchedulePlan) = self
            .load_control_plan(
                auth,
                &req.plan_id,
                PLAN_DELETE_SCHEDULE,
                Some(&req.confirmation_hash),
            )
            .await?;
        let registry = self.registry_or_not_found(&input.slug).await?;
        if registry.id != input.registry_id {
            return Err(RpcError::FailedPrecondition(
                "registry identity changed after planning".into(),
            ));
        }
        let claims = self
            .authorize_assessment(auth, &registry, Permission::AssessmentScheduleManage)
            .await?;
        self.begin_control_plan_apply(
            auth,
            &req.plan_id,
            PLAN_DELETE_SCHEDULE,
            &req.idempotency_key,
            Some(&req.confirmation_hash),
        )
        .await?;
        let deleted = self
            .db
            .delete_assessment_schedule(registry.id, &input.schedule_id)
            .await
            .map_err(RpcError::internal)?;
        self.record_assessment_audit(
            &claims,
            &registry,
            Some(&plan.plan_id),
            "assessment.schedule.delete",
            &format!("schedule_id={} deleted={deleted}", input.schedule_id),
        )
        .await;
        let response = pb::DeleteAssessmentScheduleResponse {
            schedule_id: input.schedule_id,
            deleted,
        };
        self.complete_control_plan(&plan.plan_id, &req.idempotency_key, &response)
            .await?;
        Ok(response)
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
