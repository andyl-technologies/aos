//! Connect RPC handlers for reviewing and revoking security dispositions.

use aos_assessment::model::DispositionDecision;
use aos_hub_db::db::AssessmentDispositionRecord;
use serde::{Deserialize, Serialize};

use super::super::{Permission, RpcError, RpcService, clock, pb};
use super::plan_hash;

const PLAN_CREATE_DISPOSITION: &str = "create_assessment_disposition";
const PLAN_REVOKE_DISPOSITION: &str = "revoke_assessment_disposition";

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
    /// Lists reviewed security dispositions for a registry.
    ///
    /// # Errors
    ///
    /// Returns an error if the registry does not exist, the caller lacks
    /// [`Permission::AssessmentRead`], or the backing database query fails.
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
    ///
    /// # Errors
    ///
    /// Returns an error if the registry does not exist, the caller lacks
    /// [`Permission::AssessmentDispositionReview`], `req.decision` is
    /// unsupported, or creating the control plan fails.
    pub async fn plan_create_assessment_disposition(
        &self,
        auth: Option<&str>,
        req: pb::PlanCreateAssessmentDispositionRequest,
    ) -> Result<pb::TopologyPlanResponse, RpcError> {
        let claims = self.require_claims(auth)?;
        let decision = DispositionDecision::parse(&req.decision).ok_or_else(|| {
            RpcError::invalid(format!(
                "unsupported disposition decision '{}'; expected not-affected, mitigated, or accepted-risk",
                req.decision
            ))
        })?;
        if let Some((plan, stored)) = self
            .try_replayed_control_plan_input::<CreateDispositionPlan>(
                &claims,
                PLAN_CREATE_DISPOSITION,
                &req.idempotency_key,
            )
            .await?
        {
            if stored.slug != req.registry_slug
                || stored.subject_ref != req.subject_ref
                || stored.advisory_id != req.advisory_id
                || stored.decision != decision
                || stored.justification != req.justification
                || stored.expires_at != req.expires_at
            {
                return Err(RpcError::FailedPrecondition(
                    "plan idempotency key was already used for different input".into(),
                ));
            }
            return Self::control_plan_response(plan);
        }
        let registry = self.registry_or_not_found(&req.registry_slug).await?;
        let claims = self
            .authorize_assessment(auth, &registry, Permission::AssessmentDispositionReview)
            .await?;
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
    ///
    /// # Errors
    ///
    /// Returns an error if the caller lacks [`Permission::AssessmentDispositionReview`],
    /// the plan or confirmation hash is invalid, disposition validation fails,
    /// or persisting the disposition fails.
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

        let (plan, input): (_, CreateDispositionPlan) = self
            .load_control_plan(
                auth,
                &req.plan_id,
                PLAN_CREATE_DISPOSITION,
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
            .authorize_assessment(auth, &registry, Permission::AssessmentDispositionReview)
            .await?;
        let now = clock::now_unix_secs();
        let disposition_id = format!("disp-{}", uuid::Uuid::new_v4().simple());
        let disposition = AssessmentDispositionRecord {
            disposition_id: disposition_id.clone(),
            registry_id: registry.id,
            subject_ref: input.subject_ref.clone(),
            advisory_id: input.advisory_id.clone(),
            decision: input.decision,
            justification: input.justification.clone(),
            expires_at: input.expires_at,
            reviewed_by: claims.sub.clone(),
            reviewed_at: now,
            revoked_at: None,
        };
        let detail = format!(
            "disposition_id={} subject_ref={} advisory_id={} decision={}",
            disposition.disposition_id,
            disposition.subject_ref,
            disposition.advisory_id,
            disposition.decision.as_str()
        );
        let response = pb::AssessmentDispositionResponse {
            disposition: Some(disposition_to_pb(&registry.slug, disposition)),
        };
        let result_json = serde_json::to_string(&response).map_err(RpcError::internal)?;
        let scope = self.assessment_audit_scope(&registry).await;
        let actor_id = super::super::claims_principal(&claims).map(|principal| principal.id);
        let audit = aos_hub_db::db::NewAuditLogEntry {
            actor_kind: &claims.owner_kind,
            actor_id,
            actor_label: &claims.sub,
            action: "assessment.disposition.create",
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
            Permission::AssessmentDispositionReview,
        )?;
        if let Err(err) = self
            .db
            .create_assessment_disposition_with_plan(
                &disposition_id,
                registry.id,
                &input.subject_ref,
                &input.advisory_id,
                input.decision,
                &input.justification,
                input.expires_at,
                &claims.sub,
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
                    PLAN_CREATE_DISPOSITION,
                    Some(&req.confirmation_hash),
                    &req.idempotency_key,
                )
                .await?
            {
                return Ok(replayed);
            }
            return Err(RpcError::invalid(format!("{err:#}")));
        }
        Ok(response)
    }

    /// Plans revocation of an active security disposition.
    ///
    /// # Errors
    ///
    /// Returns an error if the registry does not exist, the caller lacks
    /// [`Permission::AssessmentDispositionReview`], `disposition_id` is empty,
    /// or creating the control plan fails.
    pub async fn plan_revoke_assessment_disposition(
        &self,
        auth: Option<&str>,
        req: pb::PlanRevokeAssessmentDispositionRequest,
    ) -> Result<pb::TopologyPlanResponse, RpcError> {
        let claims = self.require_claims(auth)?;
        if req.disposition_id.trim().is_empty() {
            return Err(RpcError::invalid("disposition_id is required"));
        }
        if let Some((plan, stored)) = self
            .try_replayed_control_plan_input::<RevokeDispositionPlan>(
                &claims,
                PLAN_REVOKE_DISPOSITION,
                &req.idempotency_key,
            )
            .await?
        {
            if stored.slug != req.registry_slug || stored.disposition_id != req.disposition_id {
                return Err(RpcError::FailedPrecondition(
                    "plan idempotency key was already used for different input".into(),
                ));
            }
            return Self::control_plan_response(plan);
        }
        let registry = self.registry_or_not_found(&req.registry_slug).await?;
        let claims = self
            .authorize_assessment(auth, &registry, Permission::AssessmentDispositionReview)
            .await?;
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
    ///
    /// # Errors
    ///
    /// Returns an error if the caller lacks [`Permission::AssessmentDispositionReview`],
    /// the plan or confirmation hash is invalid, the disposition is not active
    /// or not found, or updating the database fails.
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

        let (plan, input): (_, RevokeDispositionPlan) = self
            .load_control_plan(
                auth,
                &req.plan_id,
                PLAN_REVOKE_DISPOSITION,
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
            .authorize_assessment(auth, &registry, Permission::AssessmentDispositionReview)
            .await?;
        let all = self
            .db
            .list_assessment_dispositions(registry.id, None)
            .await
            .map_err(RpcError::internal)?;
        let current = all
            .into_iter()
            .find(|d| d.disposition_id == input.disposition_id && d.revoked_at.is_none())
            .ok_or_else(|| RpcError::not_found("active assessment disposition"))?;
        let now = clock::now_unix_secs();
        let record = AssessmentDispositionRecord {
            revoked_at: Some(now),
            ..current
        };
        let detail = format!("disposition_id={}", record.disposition_id);
        let response = pb::AssessmentDispositionResponse {
            disposition: Some(disposition_to_pb(&registry.slug, record)),
        };
        let result_json = serde_json::to_string(&response).map_err(RpcError::internal)?;
        let scope = self.assessment_audit_scope(&registry).await;
        let actor_id = super::super::claims_principal(&claims).map(|principal| principal.id);
        let audit = aos_hub_db::db::NewAuditLogEntry {
            actor_kind: &claims.owner_kind,
            actor_id,
            actor_label: &claims.sub,
            action: "assessment.disposition.revoke",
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
            Permission::AssessmentDispositionReview,
        )?;
        if let Err(error) = self
            .db
            .revoke_assessment_disposition_with_plan(
                registry.id,
                &input.disposition_id,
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
                    PLAN_REVOKE_DISPOSITION,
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
