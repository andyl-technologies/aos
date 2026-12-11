//! Projects mutations in the tenancy capability.

use super::*;

impl RpcService {
    /// Applies one reviewed service-account creation plan exactly once.
    ///
    /// # Errors
    ///
    /// Returns an authentication or authorization error for an invalid caller,
    /// [`RpcError::FailedPrecondition`] when the reviewed baseline changed, and
    /// an internal or plan-lifecycle error when the operation cannot be applied.
    pub async fn apply_create_service_account(
        &self,
        auth: Option<&str>,
        req: pb::ApplyTopologyPlanRequest,
    ) -> Result<pb::ServiceAccountResponse, RpcError> {
        const PLAN_KIND: &str = "create_service_account";
        let claims = self
            .require_control_plan_permission(auth, &req.plan_id, Permission::IamAdmin)
            .await?;
        if let Some(response) = self
            .replayed_control_result(
                auth,
                &req.plan_id,
                PLAN_KIND,
                Some(&req.confirmation_hash),
                &req.idempotency_key,
            )
            .await?
        {
            return Ok(response);
        }
        let (plan, input): (_, ServiceAccountCreatePlanInput) = self
            .load_control_plan(auth, &req.plan_id, PLAN_KIND, Some(&req.confirmation_hash))
            .await?;
        let org = self
            .db
            .org_by_slug(&input.org_slug)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("organization"))?;
        if org.id != input.org_id {
            return Err(RpcError::FailedPrecondition(
                "organization identity changed after planning".into(),
            ));
        }
        self.require_permission(&claims, Permission::IamAdmin, &Scope::parse(&org.stable_id))
            .await?;
        if self
            .db
            .service_account_by_name(org.id, &input.name)
            .await
            .map_err(RpcError::internal)?
            != input.baseline_principal_id
        {
            return Err(RpcError::FailedPrecondition(
                "service account changed after planning".into(),
            ));
        }
        let now = clock::now_unix_secs();
        let id = aos_hub_db::db::portable_relational_id(uuid::Uuid::new_v4());
        let record = aos_hub_db::db::ServiceAccountRecord {
            id,
            org_id: org.id,
            name: input.name.clone(),
            created_at: now,
        };
        let response = pb::ServiceAccountResponse {
            service_account: Some(service_account_message(&input.org_slug, record)?),
        };
        let result_json = serde_json::to_string(&response).map_err(RpcError::internal)?;
        let commit = Self::atomic_plan_commit_with_permission(
            &plan,
            &claims,
            &req.idempotency_key,
            Some(&req.confirmation_hash),
            &result_json,
            now,
            &org.stable_id,
            Permission::IamAdmin,
        )?;
        if let Err(error) = self
            .db
            .create_service_account_with_plan(id, org.id, &input.name, now, &commit)
            .await
        {
            if let Some(replayed) = self
                .replayed_control_result(
                    auth,
                    &req.plan_id,
                    PLAN_KIND,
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

    /// Applies one reviewed service-account update plan exactly once.
    ///
    /// # Errors
    ///
    /// Returns an authentication or authorization error for an invalid caller,
    /// [`RpcError::FailedPrecondition`] when the reviewed baseline changed, and
    /// an internal or plan-lifecycle error when the operation cannot be applied.
    pub async fn apply_update_service_account(
        &self,
        auth: Option<&str>,
        req: pb::ApplyTopologyPlanRequest,
    ) -> Result<pb::ServiceAccountResponse, RpcError> {
        const PLAN_KIND: &str = "update_service_account";
        let claims = self
            .require_control_plan_permission(auth, &req.plan_id, Permission::IamAdmin)
            .await?;
        if let Some(response) = self
            .replayed_control_result(
                auth,
                &req.plan_id,
                PLAN_KIND,
                Some(&req.confirmation_hash),
                &req.idempotency_key,
            )
            .await?
        {
            return Ok(response);
        }
        let (plan, input): (_, ServiceAccountUpdatePlanInput) = self
            .load_control_plan(auth, &req.plan_id, PLAN_KIND, Some(&req.confirmation_hash))
            .await?;
        let org = self
            .db
            .org_by_slug(&input.org_slug)
            .await
            .map_err(RpcError::internal)?
            .filter(|org| org.id == input.org_id)
            .ok_or_else(|| {
                RpcError::FailedPrecondition("organization changed after planning".into())
            })?;
        self.require_permission(&claims, Permission::IamAdmin, &Scope::parse(&org.stable_id))
            .await?;
        let current = self
            .db
            .service_account_record(org.id, &input.current_name)
            .await
            .map_err(RpcError::internal)?
            .filter(|record| record.id == input.service_account_id)
            .ok_or_else(|| {
                RpcError::FailedPrecondition("service account changed after planning".into())
            })?;
        if service_account_resource_version(&current)? != input.baseline_resource_version {
            return Err(RpcError::FailedPrecondition(
                "service account changed after planning".into(),
            ));
        }
        let updated = aos_hub_db::db::ServiceAccountRecord {
            id: current.id,
            org_id: current.org_id,
            name: input.new_name.clone(),
            created_at: current.created_at,
        };
        let response = pb::ServiceAccountResponse {
            service_account: Some(service_account_message(&org.slug, updated)?),
        };
        let result_json = serde_json::to_string(&response).map_err(RpcError::internal)?;
        let commit = Self::atomic_plan_commit_with_permission(
            &plan,
            &claims,
            &req.idempotency_key,
            Some(&req.confirmation_hash),
            &result_json,
            clock::now_unix_secs(),
            &org.stable_id,
            Permission::IamAdmin,
        )?;
        if let Err(error) = self
            .db
            .rename_service_account_with_plan(
                current.id,
                &input.current_name,
                &input.new_name,
                &commit,
            )
            .await
        {
            if let Some(replayed) = self
                .replayed_control_result(
                    auth,
                    &req.plan_id,
                    PLAN_KIND,
                    Some(&req.confirmation_hash),
                    &req.idempotency_key,
                )
                .await?
            {
                return Ok(replayed);
            }
            return Err(RpcError::FailedPrecondition(format!(
                "service account changed during apply: {error:#}"
            )));
        }
        Ok(response)
    }

    /// Applies one reviewed service-account deletion plan exactly once.
    ///
    /// # Errors
    ///
    /// Returns an authentication or authorization error for an invalid caller,
    /// [`RpcError::FailedPrecondition`] when the reviewed baseline changed, and
    /// an internal or plan-lifecycle error when the operation cannot be applied.
    pub async fn apply_delete_service_account(
        &self,
        auth: Option<&str>,
        req: pb::ApplyTopologyPlanRequest,
    ) -> Result<pb::DeleteTopologyResourceResponse, RpcError> {
        const PLAN_KIND: &str = "delete_service_account";
        let claims = self
            .require_control_plan_permission(auth, &req.plan_id, Permission::IamAdmin)
            .await?;
        if let Some(response) = self
            .replayed_control_result(
                auth,
                &req.plan_id,
                PLAN_KIND,
                Some(&req.confirmation_hash),
                &req.idempotency_key,
            )
            .await?
        {
            return Ok(response);
        }
        let (plan, input): (_, ServiceAccountDeletePlanInput) = self
            .load_control_plan(auth, &req.plan_id, PLAN_KIND, Some(&req.confirmation_hash))
            .await?;
        let org = self
            .db
            .org_by_slug(&input.org_slug)
            .await
            .map_err(RpcError::internal)?
            .filter(|org| org.id == input.org_id)
            .ok_or_else(|| {
                RpcError::FailedPrecondition("organization changed after planning".into())
            })?;
        self.require_permission(&claims, Permission::IamAdmin, &Scope::parse(&org.stable_id))
            .await?;
        let current = self
            .db
            .service_account_record(org.id, &input.name)
            .await
            .map_err(RpcError::internal)?
            .filter(|record| record.id == input.service_account_id)
            .ok_or_else(|| {
                RpcError::FailedPrecondition("service account changed after planning".into())
            })?;
        if service_account_resource_version(&current)? != input.baseline_resource_version {
            return Err(RpcError::FailedPrecondition(
                "service account changed after planning".into(),
            ));
        }
        let response = pb::DeleteTopologyResourceResponse { deleted: true };
        let result_json = serde_json::to_string(&response).map_err(RpcError::internal)?;
        let commit = Self::atomic_plan_commit_with_permission(
            &plan,
            &claims,
            &req.idempotency_key,
            Some(&req.confirmation_hash),
            &result_json,
            clock::now_unix_secs(),
            &org.stable_id,
            Permission::IamAdmin,
        )?;
        if let Err(error) = self
            .db
            .delete_service_account_with_plan(current.id, &input.name, &commit)
            .await
        {
            if let Some(replayed) = self
                .replayed_control_result(
                    auth,
                    &req.plan_id,
                    PLAN_KIND,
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

    /// Applies one project creation plan exactly once.
    pub async fn apply_create_project(
        &self,
        auth: Option<&str>,
        req: pb::ApplyProjectMutationRequest,
    ) -> Result<pb::ProjectResponse, RpcError> {
        const PLAN_KIND: &str = "create_project";
        if let Some(response) = self
            .replayed_control_result(
                auth,
                &req.plan_id,
                PLAN_KIND,
                Some(&req.confirmation_hash),
                &req.idempotency_key,
            )
            .await?
        {
            return Ok(response);
        }
        let (plan, input): (_, ProjectCreatePlanInput) = self
            .load_control_plan(auth, &req.plan_id, PLAN_KIND, Some(&req.confirmation_hash))
            .await?;
        let claims = self.require_claims(auth)?;
        let org = self.org_or_not_found(&input.request.org_slug).await?;
        self.require_permission(
            &claims,
            Permission::RegistryConfigure,
            &Scope::parse(&input.owner_scope_key),
        )
        .await?;
        if org.id != input.org_id || org.stable_id != input.owner_scope_key {
            return Err(RpcError::FailedPrecondition(
                "project owner identity changed after planning".to_string(),
            ));
        }
        let now = clock::now_unix_secs();
        if let Some(project) = self
            .db
            .project_by_path(org.id, &input.request.path)
            .await
            .map_err(RpcError::internal)?
        {
            if !self
                .db
                .project_matches_creation_plan(project.id, &plan.plan_id)
                .await
                .map_err(RpcError::internal)?
            {
                return Err(RpcError::FailedPrecondition(
                    "project path was claimed after planning".to_string(),
                ));
            }
            let response = pb::ProjectResponse {
                project: Some(project_message(org.slug, project)),
            };
            let result_json = serde_json::to_string(&response).map_err(RpcError::internal)?;
            let commit = Self::atomic_plan_commit_with_permission(
                &plan,
                &claims,
                &req.idempotency_key,
                Some(&req.confirmation_hash),
                &result_json,
                now,
                &input.owner_scope_key,
                Permission::RegistryConfigure,
            )?;
            self.db
                .commit_topology_plan_only(&commit, None)
                .await
                .map_err(|error| RpcError::FailedPrecondition(format!("{error:#}")))?;
            return Ok(response);
        }
        let incarnation = uuid::Uuid::new_v4();
        let stable_id = format!("project:{}", incarnation.simple());
        let project = aos_hub_db::db::ProjectRecord {
            id: aos_hub_db::db::portable_relational_id(incarnation),
            stable_id: stable_id.clone(),
            scope_key: stable_id,
            owner_scope_key: input.owner_scope_key.clone(),
            org_id: org.id,
            path: input.request.path.clone(),
            name: input.request.name.clone(),
            created_at: now,
            resource_version: 1,
            updated_at: now,
        };
        let response = pb::ProjectResponse {
            project: Some(project_message(org.slug, project.clone())),
        };
        let result_json = serde_json::to_string(&response).map_err(RpcError::internal)?;
        let commit = Self::atomic_plan_commit_with_permission(
            &plan,
            &claims,
            &req.idempotency_key,
            Some(&req.confirmation_hash),
            &result_json,
            now,
            &input.owner_scope_key,
            Permission::RegistryConfigure,
        )?;
        if let Err(error) = self
            .db
            .apply_create_project_plan(
                &project,
                &plan.plan_id,
                &claims.owner_kind,
                Some(claims.owner_id),
                &claims.sub,
                &commit,
            )
            .await
        {
            if let Some(replayed) = self
                .replayed_control_result(
                    auth,
                    &req.plan_id,
                    PLAN_KIND,
                    Some(&req.confirmation_hash),
                    &req.idempotency_key,
                )
                .await?
            {
                return Ok(replayed);
            }
            if self
                .db
                .project_by_path(org.id, &input.request.path)
                .await
                .map_err(RpcError::internal)?
                .is_some()
            {
                return Err(RpcError::AlreadyExists(format!("{error:#}")));
            }
            return Err(RpcError::FailedPrecondition(format!("{error:#}")));
        }
        Ok(response)
    }

    /// Applies one empty-project deletion plan exactly once.
    pub async fn apply_delete_project(
        &self,
        auth: Option<&str>,
        req: pb::ApplyProjectMutationRequest,
    ) -> Result<pb::DeleteTopologyResourceResponse, RpcError> {
        const PLAN_KIND: &str = "delete_project";
        if let Some(response) = self
            .replayed_control_result(
                auth,
                &req.plan_id,
                PLAN_KIND,
                Some(&req.confirmation_hash),
                &req.idempotency_key,
            )
            .await?
        {
            return Ok(response);
        }
        let (plan, input): (_, ProjectDeletePlanInput) = self
            .load_control_plan(auth, &req.plan_id, PLAN_KIND, Some(&req.confirmation_hash))
            .await?;
        let claims = self.require_claims(auth)?;
        let org = self.org_or_not_found(&input.org_slug).await?;
        if org.id != input.org_id {
            return Err(RpcError::FailedPrecondition(
                "project owner identity changed after planning".to_string(),
            ));
        }
        self.require_permission(
            &claims,
            Permission::RegistryConfigure,
            &Scope::parse(&input.stable_id),
        )
        .await?;
        let response = pb::DeleteTopologyResourceResponse { deleted: true };
        let result_json = serde_json::to_string(&response).map_err(RpcError::internal)?;
        let now = clock::now_unix_secs();
        let commit = Self::atomic_plan_commit_with_permission(
            &plan,
            &claims,
            &req.idempotency_key,
            Some(&req.confirmation_hash),
            &result_json,
            now,
            &input.stable_id,
            Permission::RegistryConfigure,
        )?;
        if let Some(project) = self
            .db
            .project_by_path(input.org_id, &input.path)
            .await
            .map_err(RpcError::internal)?
        {
            if project.id != input.project_id || project.stable_id != input.stable_id {
                return Err(RpcError::FailedPrecondition(
                    "project identity changed after planning".to_string(),
                ));
            }
            match self
                .db
                .delete_project_at_version_with_plan(
                    input.org_id,
                    project.id,
                    input.expected_resource_version,
                    &plan.plan_id,
                    &claims.owner_kind,
                    Some(claims.owner_id),
                    &claims.sub,
                    &commit,
                )
                .await
            {
                Ok(true) => return Ok(response),
                Ok(false) => {
                    return Err(RpcError::FailedPrecondition(
                        "project changed after planning".to_string(),
                    ));
                }
                Err(error) => {
                    if let Some(replayed) = self
                        .replayed_control_result(
                            auth,
                            &req.plan_id,
                            PLAN_KIND,
                            Some(&req.confirmation_hash),
                            &req.idempotency_key,
                        )
                        .await?
                    {
                        return Ok(replayed);
                    }
                    return Err(RpcError::FailedPrecondition(format!("{error:#}")));
                }
            }
        }
        self.db
            .commit_topology_plan_only(&commit, None)
            .await
            .map_err(|error| RpcError::FailedPrecondition(format!("{error:#}")))?;
        Ok(response)
    }
}
