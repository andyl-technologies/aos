//! Delivery mutations in the webhooks capability.

use super::*;

impl RpcService {
    /// Applies one webhook creation plan without resolving signing material.
    pub async fn apply_create_webhook(
        &self,
        auth: Option<&str>,
        req: pb::ApplyWebhookMutationRequest,
    ) -> Result<pb::CreateWebhookResponse, RpcError> {
        const PLAN_KIND: &str = "create_webhook";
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
        let (plan, input): (_, WebhookCreatePlanInput) = self
            .load_control_plan(auth, &req.plan_id, PLAN_KIND, Some(&req.confirmation_hash))
            .await?;
        let claims = self.require_claims(auth)?;
        let org = self.org_or_not_found(&input.request.org_slug).await?;
        self.require_permission(
            &claims,
            Permission::MembersManage,
            &Scope::parse(&input.owner_scope_key),
        )
        .await?;
        if org.id != input.org_id || org.stable_id != input.owner_scope_key {
            return Err(RpcError::FailedPrecondition(
                "webhook owner identity changed after planning".to_string(),
            ));
        }
        let now = clock::now_unix_secs();
        if let Some(record) = self
            .db
            .webhook_by_creation_plan(&plan.plan_id)
            .await
            .map_err(RpcError::internal)?
        {
            if record.org_id != org.id
                || record.url != input.request.url
                || record.events != input.request.events
                || record.secret_version_ref != input.request.secret_version_ref
                || record.credential_fingerprint != input.request.credential_fingerprint
            {
                return Err(RpcError::FailedPrecondition(
                    "webhook plan result does not match the sealed request".to_string(),
                ));
            }
            let response = pb::CreateWebhookResponse {
                webhook: Some(webhook_message(
                    record.id,
                    org.slug,
                    record.url,
                    record.events,
                    record.active,
                    record.created_at,
                    record.resource_version,
                    record.updated_at,
                    record.secret_version_ref,
                    record.credential_fingerprint,
                )),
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
                Permission::MembersManage,
            )?;
            self.db
                .commit_topology_plan_only(&commit, None)
                .await
                .map_err(|error| RpcError::FailedPrecondition(format!("{error:#}")))?;
            return Ok(response);
        }
        let id = aos_hub_db::db::portable_relational_id(uuid::Uuid::new_v4());
        let response = pb::CreateWebhookResponse {
            webhook: Some(webhook_message(
                id,
                org.slug,
                input.request.url.clone(),
                input.request.events.clone(),
                true,
                now,
                1,
                now,
                input.request.secret_version_ref.clone(),
                input.request.credential_fingerprint.clone(),
            )),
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
            Permission::MembersManage,
        )?;
        if let Err(error) = self
            .db
            .apply_create_webhook_plan(
                id,
                org.id,
                &input.owner_scope_key,
                &input.request.url,
                &input.request.secret_version_ref,
                &input.request.credential_fingerprint,
                &input.request.events,
                now,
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
            return Err(RpcError::FailedPrecondition(format!("{error:#}")));
        }
        Ok(response)
    }

    /// Applies one webhook deletion plan exactly once.
    pub async fn apply_delete_webhook(
        &self,
        auth: Option<&str>,
        req: pb::ApplyWebhookMutationRequest,
    ) -> Result<pb::DeleteTopologyResourceResponse, RpcError> {
        const PLAN_KIND: &str = "delete_webhook";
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
        let (plan, input): (_, WebhookDeletePlanInput) = self
            .load_control_plan(auth, &req.plan_id, PLAN_KIND, Some(&req.confirmation_hash))
            .await?;
        let claims = self.require_claims(auth)?;
        let org = self
            .db
            .org_by_id(input.org_id)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("organization"))?;
        self.require_permission(
            &claims,
            Permission::MembersManage,
            &Scope::parse(&input.owner_scope_key),
        )
        .await?;
        if org.stable_id != input.owner_scope_key {
            return Err(RpcError::FailedPrecondition(
                "webhook owner identity changed after planning".to_string(),
            ));
        }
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
            &input.owner_scope_key,
            Permission::MembersManage,
        )?;
        if let Some(webhook) = self
            .db
            .webhook(input.webhook_id)
            .await
            .map_err(RpcError::internal)?
        {
            if webhook.org_id != input.org_id {
                return Err(RpcError::FailedPrecondition(
                    "webhook owner changed after planning".to_string(),
                ));
            }
            match self
                .db
                .delete_webhook_at_version_with_plan(
                    webhook.id,
                    input.expected_resource_version,
                    &plan.plan_id,
                    &input.owner_scope_key,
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
                        "webhook changed after planning".to_string(),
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
