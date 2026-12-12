//! Connect RPC handlers for listing and acknowledging assessment alerts.

use aos_hub_db::db::{AssessmentAlertRecord, AssessmentAlertState};
use serde::{Deserialize, Serialize};

use super::super::{Permission, RpcError, RpcService, clock, pb};
use super::plan_hash;

const PLAN_ACK_ALERT: &str = "acknowledge_assessment_alert";

#[derive(Serialize, Deserialize)]
struct AckAlertPlan {
    registry_id: i64,
    slug: String,
    alert_id: String,
    expected_revision: i64,
    note: Option<String>,
}

impl RpcService {
    /// Lists assessment alerts using keyset pagination and optional state filtering.
    ///
    /// # Errors
    ///
    /// Returns an error if the registry does not exist, the caller lacks
    /// [`Permission::AssessmentRead`], `req.state` is unsupported, or the
    /// backing database query fails.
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
    ///
    /// # Errors
    ///
    /// Returns an error if the registry does not exist, the caller lacks
    /// [`Permission::AssessmentAlertAcknowledge`], `expected_resource_version`
    /// is not an integer, `alert_id` is empty, or creating the control plan fails.
    pub async fn plan_acknowledge_assessment_alert(
        &self,
        auth: Option<&str>,
        req: pb::PlanAcknowledgeAssessmentAlertRequest,
    ) -> Result<pb::TopologyPlanResponse, RpcError> {
        let claims = self.require_claims(auth)?;
        let expected_revision: i64 = req.expected_resource_version.parse().map_err(|_| {
            RpcError::invalid("expected_resource_version must be an alert revision integer")
        })?;
        if req.alert_id.trim().is_empty() {
            return Err(RpcError::invalid("alert_id is required"));
        }
        let note = (!req.note.trim().is_empty()).then(|| req.note.clone());
        if let Some((plan, stored)) = self
            .try_replayed_control_plan_input::<AckAlertPlan>(
                &claims,
                PLAN_ACK_ALERT,
                &req.idempotency_key,
            )
            .await?
        {
            if stored.slug != req.registry_slug
                || stored.alert_id != req.alert_id
                || stored.expected_revision != expected_revision
                || stored.note != note
            {
                return Err(RpcError::FailedPrecondition(
                    "plan idempotency key was already used for different input".into(),
                ));
            }
            return Self::control_plan_response(plan);
        }
        let registry = self.registry_or_not_found(&req.registry_slug).await?;
        let claims = self
            .authorize_assessment(auth, &registry, Permission::AssessmentAlertAcknowledge)
            .await?;

        let input = AckAlertPlan {
            registry_id: registry.id,
            slug: registry.slug.clone(),
            alert_id: req.alert_id.clone(),
            expected_revision,
            note,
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
    ///
    /// # Errors
    ///
    /// Returns an error if the caller lacks [`Permission::AssessmentAlertAcknowledge`],
    /// the plan or confirmation hash is invalid, the alert does not exist or is
    /// already resolved or changed revision, or persisting the acknowledgement fails.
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

        let (plan, input): (_, AckAlertPlan) = self
            .load_control_plan(
                auth,
                &req.plan_id,
                PLAN_ACK_ALERT,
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
            .authorize_assessment(auth, &registry, Permission::AssessmentAlertAcknowledge)
            .await?;
        let current = self
            .db
            .get_assessment_alert(registry.id, &input.alert_id)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| {
                RpcError::FailedPrecondition(
                    "alert was not found, already resolved, or its revision changed".into(),
                )
            })?;
        if current.revision != input.expected_revision
            || !matches!(
                current.state,
                AssessmentAlertState::Open | AssessmentAlertState::Acknowledged
            )
        {
            return Err(RpcError::FailedPrecondition(
                "alert was not found, already resolved, or its revision changed".into(),
            ));
        }
        let now = clock::now_unix_secs();
        let bounded_note = input.note.as_deref().map(|raw| {
            raw.chars()
                .filter(|c| !c.is_control())
                .take(1024)
                .collect::<String>()
        });
        let updated = AssessmentAlertRecord {
            state: AssessmentAlertState::Acknowledged,
            acknowledged_by: Some(claims.sub.clone()),
            acknowledged_at: Some(now),
            acknowledgement_note: bounded_note,
            revision: input.expected_revision + 1,
            ..current
        };
        let detail = format!(
            "alert_id={} revision={}",
            updated.alert_id, updated.revision
        );
        let response = pb::AssessmentAlertResponse {
            alert: Some(alert_to_pb(&registry.slug, updated)),
        };
        let result_json = serde_json::to_string(&response).map_err(RpcError::internal)?;
        let scope = self.assessment_audit_scope(&registry).await;
        let actor_id = super::super::claims_principal(&claims).map(|principal| principal.id);
        let audit = aos_hub_db::db::NewAuditLogEntry {
            actor_kind: &claims.owner_kind,
            actor_id,
            actor_label: &claims.sub,
            action: "assessment.alert.acknowledge",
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
            Permission::AssessmentAlertAcknowledge,
        )?;
        if let Err(error) = self
            .db
            .acknowledge_assessment_alert_with_plan(
                registry.id,
                &input.alert_id,
                input.expected_revision,
                &claims.sub,
                input.note.as_deref(),
                now,
                &audit,
                &commit,
            )
            .await
        {
            if let Some(replayed) = self
                .replayed_control_result(
                    auth,
                    &req.plan_id,
                    PLAN_ACK_ALERT,
                    Some(&req.confirmation_hash),
                    &req.idempotency_key,
                )
                .await?
            {
                return Ok(replayed);
            }
            return Err(RpcError::FailedPrecondition(format!(
                "alert was not found, already resolved, or its revision changed: {error:#}"
            )));
        }
        Ok(response)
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
