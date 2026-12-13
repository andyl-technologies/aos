//! Organizations mutations in the tenancy capability.

use super::*;

impl RpcService {
    /// Applies an organization-creation plan exactly once.
    ///
    /// # Errors
    ///
    /// Returns an authentication, confirmation, signup-policy, quota, conflict,
    /// or persistence error.
    pub async fn apply_create_organization(
        &self,
        auth: Option<&str>,
        req: pb::ApplyOrganizationMutationRequest,
    ) -> Result<pb::OrganizationResponse, RpcError> {
        const KIND: &str = "create_organization";

        let req = &req;
        self.apply_atomic_control_plan(
            auth,
            &req.plan_id,
            KIND,
            Some(&req.confirmation_hash),
            &req.idempotency_key,
            |plan, input: OrganizationCreatePlanInput| async move {
                let claims = self.require_claims(auth)?;
        let owner_user_id = claims_principal(&claims)
            .filter(|principal| principal.kind == PrincipalKind::User)
            .map(|principal| principal.id)
            .ok_or_else(|| {
                RpcError::PermissionDenied(
                    "organizations must be created by a human user so a founder owner is assigned"
                        .to_string(),
                )
            })?;
        let slug = input.request.slug.trim();
        let display_name = input.request.display_name.trim();
        if display_name.is_empty() {
            return Err(RpcError::invalid("displayName is required"));
        }
        iam::validate_org_slug(slug)
            .map_err(|error| RpcError::invalid(format!("organization slug: {error}")))?;
        if self.db.signup_policy().await.map_err(RpcError::internal)?
            == aos_hub_db::db::SignupPolicy::InviteOnly
            && !self.signup_permitted(&claims).await?
        {
            return Err(RpcError::PermissionDenied(
                "organization creation is invite-only on this instance".to_string(),
            ));
        }
        self.enforce_signup_domain(&claims).await?;
        let rl_key = format!("{}:{}", claims.owner_kind, claims.owner_id);
        if let RateDecision::Limited { retry_after } = self
            .ratelimit
            .check(RateClass::CreateOrg, &rl_key, clock::now_unix_secs())
            .await
        {
            return Err(RpcError::ResourceExhausted(format!(
                "org creation rate limit exceeded; retry after {retry_after}s"
            )));
        }

        let incarnation = uuid::Uuid::new_v4();
        let now = clock::now_unix_secs();
        let org = aos_hub_db::db::OrgRecord {
            id: aos_hub_db::db::portable_relational_id(incarnation),
            stable_id: format!("org:{}", incarnation.simple()),
            slug: slug.to_string(),
            name: display_name.to_string(),
            created_at: now,
            updated_at: now,
            resource_version: 1,
        };
        let response = pb::OrganizationResponse {
            organization: Some(organization_message(&org)),
        };
        let result_json = serde_json::to_string(&response).map_err(RpcError::internal)?;
        let event_id = control_audit_event_id("org:create", &plan.plan_id);
        let commit = Self::atomic_plan_commit(
            &plan,
            &claims,
            &req.idempotency_key,
            Some(&req.confirmation_hash),
            &result_json,
            now,
        )?;
        if let Err(error) = self
            .db
            .apply_create_organization_plan(
                &org,
                owner_user_id,
                Some(MAX_ORGS_PER_OWNER),
                &commit,
                &claims.sub,
                &event_id,
            )
            .await
        {
            if let Some(replayed) = self
                .replayed_control_result(
                    auth,
                    &req.plan_id,
                    KIND,
                    Some(&req.confirmation_hash),
                    &req.idempotency_key,
                )
                .await?
            {
                return Ok(replayed);
            }
            if error
                .downcast_ref::<aos_hub_db::db::OrgOwnerLimitExceeded>()
                .is_some()
            {
                return Err(RpcError::ResourceExhausted(format!(
                    "owned-org limit reached ({MAX_ORGS_PER_OWNER} max); contact an instance admin"
                )));
            }
            if !self
                .db
                .principal_is_live("user", owner_user_id)
                .await
                .map_err(RpcError::internal)?
            {
                return Err(RpcError::PermissionDenied(
                    "creating user is no longer live".into(),
                ));
            }
            if self
                .db
                .org_by_slug_including_deleted(slug)
                .await
                .map_err(RpcError::internal)?
                .is_some()
            {
                return Err(RpcError::AlreadyExists(format!("{error:#}")));
            }
            return Err(RpcError::FailedPrecondition(format!("{error:#}")));
        }
        Ok(response)
            },
        )
        .await
    }

    /// Applies an organization profile update exactly once.
    ///
    /// # Errors
    ///
    /// Returns an authentication, confirmation, authorization, stale-plan, or
    /// persistence error.
    pub async fn apply_update_organization(
        &self,
        auth: Option<&str>,
        req: pb::ApplyOrganizationMutationRequest,
    ) -> Result<pb::OrganizationResponse, RpcError> {
        const KIND: &str = "update_organization";

        let req = &req;
        self.apply_atomic_control_plan(
            auth,
            &req.plan_id,
            KIND,
            Some(&req.confirmation_hash),
            &req.idempotency_key,
            |plan, input: OrganizationUpdatePlanInput| async move {
                let mut org = self.org_or_not_found(&input.request.slug).await?;
                let claims = self.require_claims(auth)?;
                self.require_permission(
                    &claims,
                    Permission::MembersManage,
                    &Scope::parse(&org.stable_id),
                )
                .await?;
                if org.id != input.org_id {
                    return Err(RpcError::FailedPrecondition(
                        "organization identity changed after planning".to_string(),
                    ));
                }
                if org.resource_version != input.baseline_resource_version {
                    return Err(RpcError::FailedPrecondition(
                        "organization changed after planning".to_string(),
                    ));
                }
                let now = clock::now_unix_secs();
                org.name = input.request.display_name.clone();
                org.resource_version += 1;
                org.updated_at = now;
                let response = pb::OrganizationResponse {
                    organization: Some(organization_message(&org)),
                };
                let result_json = serde_json::to_string(&response).map_err(RpcError::internal)?;
                let commit = Self::atomic_plan_commit(
                    &plan,
                    &claims,
                    &req.idempotency_key,
                    Some(&req.confirmation_hash),
                    &result_json,
                    now,
                )?;
                if let Err(error) = self
                    .db
                    .apply_update_organization_plan(
                        org.id,
                        &input.request.display_name,
                        input.baseline_resource_version,
                        &commit,
                    )
                    .await
                {
                    if let Some(replayed) = self
                        .replayed_control_result(
                            auth,
                            &req.plan_id,
                            KIND,
                            Some(&req.confirmation_hash),
                            &req.idempotency_key,
                        )
                        .await?
                    {
                        return Ok(replayed);
                    }
                    return Err(RpcError::FailedPrecondition(format!(
                        "organization changed after planning: {error:#}"
                    )));
                }
                Ok(response)
            },
        )
        .await
    }

    /// Applies organization offboarding exactly once.
    ///
    /// # Errors
    ///
    /// Returns an authentication, confirmation, authorization, stale-plan, or
    /// persistence error.
    pub async fn apply_delete_organization(
        &self,
        auth: Option<&str>,
        req: pb::ApplyOrganizationMutationRequest,
    ) -> Result<pb::DeleteTopologyResourceResponse, RpcError> {
        const KIND: &str = "delete_organization";

        let req = &req;
        self.apply_atomic_control_plan(
            auth,
            &req.plan_id,
            KIND,
            Some(&req.confirmation_hash),
            &req.idempotency_key,
            |plan, input: OrganizationDeletePlanInput| async move {
                let org = self
                    .db
                    .org_by_slug_including_deleted(&input.request.slug)
                    .await
                    .map_err(RpcError::internal)?
                    .ok_or_else(|| RpcError::not_found("organization"))?;
                let claims = self.require_claims(auth)?;
                self.require_permission(
                    &claims,
                    Permission::IamAdmin,
                    &Scope::parse(&org.stable_id),
                )
                .await?;
                if org.id != input.org_id {
                    return Err(RpcError::FailedPrecondition(
                        "organization identity changed after planning".to_string(),
                    ));
                }
                if org.resource_version != input.baseline_resource_version {
                    return Err(RpcError::FailedPrecondition(
                        "organization changed after planning".to_string(),
                    ));
                }
                let now = clock::now_unix_secs();
                let response = pb::DeleteTopologyResourceResponse { deleted: true };
                let result_json = serde_json::to_string(&response).map_err(RpcError::internal)?;
                let event_id = control_audit_event_id("org:delete", &plan.plan_id);
                let commit = Self::atomic_plan_commit(
                    &plan,
                    &claims,
                    &req.idempotency_key,
                    Some(&req.confirmation_hash),
                    &result_json,
                    now,
                )?;
                if let Err(error) = self
                    .db
                    .apply_delete_organization_plan(
                        org.id,
                        &org.stable_id,
                        &org.slug,
                        ORGANIZATION_DELETE_GRACE_SECS,
                        input.baseline_resource_version,
                        &commit,
                        &claims.sub,
                        &event_id,
                    )
                    .await
                {
                    if let Some(replayed) = self
                        .replayed_control_result(
                            auth,
                            &req.plan_id,
                            KIND,
                            Some(&req.confirmation_hash),
                            &req.idempotency_key,
                        )
                        .await?
                    {
                        return Ok(replayed);
                    }
                    return Err(RpcError::FailedPrecondition(format!(
                        "organization changed after planning: {error:#}"
                    )));
                }
                Ok(response)
            },
        )
        .await
    }
}
