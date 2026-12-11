//! Connect RPC handlers for recurring assessment schedule management.

use aos_assessment::model::AssessmentProfile;
use aos_hub_db::db::AssessmentScheduleRecord;
use serde::{Deserialize, Serialize};

use super::super::{Permission, RpcError, RpcService, clock, pb};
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
        let claims = self.require_claims(auth)?;
        let profiles = parse_proto_profiles(&req.profiles)?;
        if !(300..=2_592_000).contains(&req.interval_seconds) {
            return Err(RpcError::invalid(
                "interval_seconds must be between 300 and 2592000",
            ));
        }
        let service_account_id = (req.service_account_id > 0).then_some(req.service_account_id);
        if let Some((plan, stored)) = self
            .try_replayed_control_plan_input::<UpsertSchedulePlan>(
                &claims,
                PLAN_UPSERT_SCHEDULE,
                &req.idempotency_key,
            )
            .await?
        {
            if stored.slug != req.registry_slug
                || stored.name != req.name
                || stored.profiles != profiles
                || stored.interval_seconds != req.interval_seconds
                || stored.enabled != req.enabled
                || stored.service_account_id != service_account_id
            {
                return Err(RpcError::FailedPrecondition(
                    "plan idempotency key was already used for different input".into(),
                ));
            }
            return Self::control_plan_response(plan);
        }
        let registry = self.registry_or_not_found(&req.registry_slug).await?;
        let claims = self
            .authorize_assessment(auth, &registry, Permission::AssessmentScheduleManage)
            .await?;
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
        let sorted_profiles: Vec<AssessmentProfile> = input
            .profiles
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        let scope = self.assessment_audit_scope(&registry).await;
        let actor_id = super::super::claims_principal(&claims).map(|principal| principal.id);
        let mut last_error = None;
        for _ in 0..8 {
            let now = clock::now_unix_secs();
            let existing = self
                .db
                .get_assessment_schedule_by_name(registry.id, &input.name)
                .await
                .map_err(RpcError::internal)?;
            let schedule_id = existing.as_ref().map_or_else(
                || format!("sched-{}", uuid::Uuid::new_v4().simple()),
                |s| s.schedule_id.clone(),
            );
            let next_revision = existing.as_ref().map_or(1, |s| s.revision + 1);
            let schedule = AssessmentScheduleRecord {
                schedule_id: schedule_id.clone(),
                registry_id: registry.id,
                name: input.name.clone(),
                profiles: sorted_profiles.clone(),
                interval_seconds: input.interval_seconds,
                enabled: input.enabled,
                service_account_id: input.service_account_id,
                next_due_at: now.saturating_add(input.interval_seconds),
                last_run_at: existing.as_ref().and_then(|s| s.last_run_at),
                last_scan_id: existing.as_ref().and_then(|s| s.last_scan_id.clone()),
                revision: next_revision,
                created_by: claims.sub.clone(),
                updated_at: now,
            };
            let detail = format!(
                "schedule_id={} name={} revision={}",
                schedule.schedule_id, schedule.name, schedule.revision
            );
            let response = pb::AssessmentScheduleResponse {
                schedule: Some(schedule_to_pb(&registry.slug, schedule)),
            };
            let result_json = serde_json::to_string(&response).map_err(RpcError::internal)?;
            let audit = aos_hub_db::db::NewAuditLogEntry {
                actor_kind: &claims.owner_kind,
                actor_id,
                actor_label: &claims.sub,
                action: "assessment.schedule.upsert",
                scope: &scope,
                change_id: Some(&plan.plan_id),
                result_commit: None,
                result_tag: None,
                detail: Some(&detail),
                created_at: now,
            };
            let commit = Self::atomic_plan_commit_with_permission(
                &plan,
                &claims,
                &req.idempotency_key,
                Some(&req.confirmation_hash),
                &result_json,
                now,
                &scope,
                Permission::AssessmentScheduleManage,
            )?;
            match self
                .db
                .upsert_assessment_schedule_with_plan(
                    existing.as_ref(),
                    &schedule_id,
                    registry.id,
                    &input.name,
                    &sorted_profiles,
                    input.interval_seconds,
                    input.enabled,
                    input.service_account_id,
                    &claims.sub,
                    now,
                    &audit,
                    &commit,
                )
                .await
            {
                Ok(()) => return Ok(response),
                Err(error) => {
                    if let Some(replayed) = self
                        .replayed_control_result(
                            auth,
                            &req.plan_id,
                            PLAN_UPSERT_SCHEDULE,
                            Some(&req.confirmation_hash),
                            &req.idempotency_key,
                        )
                        .await?
                    {
                        return Ok(replayed);
                    }
                    let current = self
                        .db
                        .get_assessment_schedule_by_name(registry.id, &input.name)
                        .await
                        .map_err(RpcError::internal)?;
                    if current.as_ref().map(|s| s.revision) != existing.as_ref().map(|s| s.revision)
                    {
                        last_error = Some(error);
                        continue;
                    }
                    return Err(RpcError::invalid(format!("{error:#}")));
                }
            }
        }
        Err(RpcError::FailedPrecondition(format!(
            "schedule upsert conflicted repeatedly: {}",
            last_error
                .map(|e| format!("{e:#}"))
                .unwrap_or_else(|| "concurrent update".into())
        )))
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
        let claims = self.require_claims(auth)?;
        if req.schedule_id.trim().is_empty() {
            return Err(RpcError::invalid("schedule_id is required"));
        }
        if let Some((plan, stored)) = self
            .try_replayed_control_plan_input::<DeleteSchedulePlan>(
                &claims,
                PLAN_DELETE_SCHEDULE,
                &req.idempotency_key,
            )
            .await?
        {
            if stored.slug != req.registry_slug || stored.schedule_id != req.schedule_id {
                return Err(RpcError::FailedPrecondition(
                    "plan idempotency key was already used for different input".into(),
                ));
            }
            return Self::control_plan_response(plan);
        }
        let registry = self.registry_or_not_found(&req.registry_slug).await?;
        let claims = self
            .authorize_assessment(auth, &registry, Permission::AssessmentScheduleManage)
            .await?;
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
        let deleted = self
            .db
            .get_assessment_schedule(registry.id, &input.schedule_id)
            .await
            .map_err(RpcError::internal)?
            .is_some();
        let now = clock::now_unix_secs();
        let detail = format!("schedule_id={} deleted={deleted}", input.schedule_id);
        let response = pb::DeleteAssessmentScheduleResponse {
            schedule_id: input.schedule_id.clone(),
            deleted,
        };
        let result_json = serde_json::to_string(&response).map_err(RpcError::internal)?;
        let scope = self.assessment_audit_scope(&registry).await;
        let actor_id = super::super::claims_principal(&claims).map(|principal| principal.id);
        let audit = aos_hub_db::db::NewAuditLogEntry {
            actor_kind: &claims.owner_kind,
            actor_id,
            actor_label: &claims.sub,
            action: "assessment.schedule.delete",
            scope: &scope,
            change_id: Some(&plan.plan_id),
            result_commit: None,
            result_tag: None,
            detail: Some(&detail),
            created_at: now,
        };
        let commit = Self::atomic_plan_commit_with_permission(
            &plan,
            &claims,
            &req.idempotency_key,
            Some(&req.confirmation_hash),
            &result_json,
            now,
            &scope,
            Permission::AssessmentScheduleManage,
        )?;
        if let Err(error) = self
            .db
            .delete_assessment_schedule_with_plan(
                registry.id,
                &input.schedule_id,
                deleted,
                &audit,
                &commit,
            )
            .await
        {
            if let Some(replayed) = self
                .replayed_control_result(
                    auth,
                    &req.plan_id,
                    PLAN_DELETE_SCHEDULE,
                    Some(&req.confirmation_hash),
                    &req.idempotency_key,
                )
                .await?
            {
                return Ok(replayed);
            }
            return Err(RpcError::FailedPrecondition(format!("{error:#}")));
        }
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
