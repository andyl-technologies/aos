//! Signing mutations in the releases capability.

use super::*;

impl RpcService {
    /// Applies one reviewed signing-key enrollment exactly once.
    pub async fn apply_enroll_signing_key(
        &self,
        auth: Option<&str>,
        req: pb::ApplyTopologyPlanRequest,
    ) -> Result<pb::SigningKeyResponse, RpcError> {
        const KIND: &str = "enroll_signing_key";
        if let Some(response) = self
            .replayed_control_result(
                auth,
                &req.plan_id,
                KIND,
                Some(&req.confirmation_hash),
                &req.idempotency_key,
            )
            .await?
        {
            return Ok(response);
        }
        let (plan, input): (_, SigningKeyMutationPlanInput) = self
            .load_control_plan(auth, &req.plan_id, KIND, Some(&req.confirmation_hash))
            .await?;
        let claims = self.require_claims(auth)?;
        let scope = parse_authorization_scope(&input.request.scope_key)?;
        self.require_permission(&claims, Permission::KeysManage, &scope)
            .await?;
        let now = clock::now_unix_secs();
        if let Some(existing) = self
            .db
            .signing_key(scope.as_str(), &input.request.name)
            .await
            .map_err(RpcError::internal)?
        {
            if existing.resource_version != 1
                || existing.generation != 1
                || existing.public_key != input.request.public_key
                || existing.public_key_fingerprint != input.request.public_key_fingerprint
                || existing.custody != input.request.custody
            {
                return Err(RpcError::FailedPrecondition(
                    "signing-key identity was claimed after planning".into(),
                ));
            }
            let response = pb::SigningKeyResponse {
                signing_key: Some(signing_key_message(existing)),
            };
            let result_json = serde_json::to_string(&response).map_err(RpcError::internal)?;
            let commit = Self::atomic_plan_commit_with_permission(
                &plan,
                &claims,
                &req.idempotency_key,
                Some(&req.confirmation_hash),
                &result_json,
                now,
                scope.as_str(),
                Permission::KeysManage,
            )?;
            self.db
                .commit_topology_plan_only(&commit, None)
                .await
                .map_err(|error| RpcError::FailedPrecondition(format!("{error:#}")))?;
            return Ok(response);
        }
        let stable_id = format!("signing-key:{}", uuid::Uuid::new_v4().simple());
        let key = aos_hub_db::db::SigningKeyRecord {
            stable_id: stable_id.clone(),
            scope_key: scope.as_str().to_string(),
            name: input.request.name.clone(),
            resource_version: 1,
            generation: 1,
            algorithm: "ed25519".to_string(),
            public_key: input.request.public_key.clone(),
            public_key_fingerprint: input.request.public_key_fingerprint.clone(),
            custody: input.request.custody.clone(),
            state: "active".to_string(),
            generation_created_at: now,
            created_at: now,
            updated_at: now,
            retired_at: None,
        };
        let response = pb::SigningKeyResponse {
            signing_key: Some(signing_key_message(key)),
        };
        let result_json = serde_json::to_string(&response).map_err(RpcError::internal)?;
        let commit = Self::atomic_plan_commit_with_permission(
            &plan,
            &claims,
            &req.idempotency_key,
            Some(&req.confirmation_hash),
            &result_json,
            now,
            scope.as_str(),
            Permission::KeysManage,
        )?;
        if let Err(error) = self
            .db
            .enroll_signing_key_with_plan(
                &stable_id,
                scope.as_str(),
                &input.request.name,
                &input.request.public_key,
                &input.request.public_key_fingerprint,
                &input.request.custody,
                now,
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
            return Err(RpcError::FailedPrecondition(format!("{error:#}")));
        }
        Ok(response)
    }

    /// Applies one reviewed signing-key rotation exactly once.
    pub async fn apply_rotate_signing_key(
        &self,
        auth: Option<&str>,
        req: pb::ApplyTopologyPlanRequest,
    ) -> Result<pb::SigningKeyResponse, RpcError> {
        self.apply_signing_key_head_mutation(auth, req, "rotate_signing_key", false)
            .await
    }

    /// Applies one reviewed signing-key retirement exactly once.
    pub async fn apply_retire_signing_key(
        &self,
        auth: Option<&str>,
        req: pb::ApplyTopologyPlanRequest,
    ) -> Result<pb::SigningKeyResponse, RpcError> {
        self.apply_signing_key_head_mutation(auth, req, "retire_signing_key", true)
            .await
    }

    /// Applies one reviewed typed signing-key usage exactly once.
    pub async fn apply_set_signing_key_usage(
        &self,
        auth: Option<&str>,
        req: pb::ApplyTopologyPlanRequest,
    ) -> Result<pb::SigningKeyUsageResponse, RpcError> {
        const KIND: &str = "set_signing_key_usage";
        if let Some(response) = self
            .replayed_control_result(
                auth,
                &req.plan_id,
                KIND,
                Some(&req.confirmation_hash),
                &req.idempotency_key,
            )
            .await?
        {
            return Ok(response);
        }
        let (plan, input): (_, SigningKeyUsagePlanInput) = self
            .load_control_plan(auth, &req.plan_id, KIND, Some(&req.confirmation_hash))
            .await?;
        let consumer = self
            .db
            .resolve_signing_key_consumer(&input.request.consumer_stable_id, &input.request.purpose)
            .await
            .map_err(|error| {
                RpcError::FailedPrecondition(format!(
                    "signing consumer changed or disappeared after planning: {error:#}"
                ))
            })?;
        if consumer != input.consumer {
            return Err(RpcError::FailedPrecondition(
                "signing consumer identity or authorization scope changed after planning".into(),
            ));
        }
        let generation = i64::try_from(input.request.signing_key_generation)
            .map_err(|_| RpcError::invalid("signing_key_generation is too large"))?;
        let key = self
            .db
            .signing_key_generation(&input.request.signing_key_stable_id, generation)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("signing key"))?;
        if key != input.key {
            return Err(RpcError::FailedPrecondition(
                "signing-key head changed after planning".into(),
            ));
        }
        validate_signing_key_consumer_compatibility(&key, &consumer)?;
        let claims = self.require_claims(auth)?;
        let key_scope = parse_authorization_scope(&key.scope_key)?;
        let consumer_scope = parse_authorization_scope(&consumer.scope_key)?;
        self.require_permission(&claims, Permission::KeysManage, &key_scope)
            .await?;
        self.require_permission(&claims, Permission::KeysManage, &consumer_scope)
            .await?;
        let current = self
            .db
            .signing_key_usage(&input.request.consumer_stable_id, &input.request.purpose)
            .await
            .map_err(RpcError::internal)?;
        let now = clock::now_unix_secs();
        if current != input.baseline {
            let recovered = current.as_ref().is_some_and(|usage| {
                input
                    .baseline
                    .as_ref()
                    .map_or(usage.resource_version == 1, |baseline| {
                        usage.resource_version == baseline.resource_version + 1
                    })
                    && usage.signing_key_id == input.request.signing_key_stable_id
                    && u64::try_from(usage.signing_key_generation).ok()
                        == Some(input.request.signing_key_generation)
                    && usage.state == input.request.state
                    && usage.consumer_kind == consumer.kind
                    && usage.consumer_scope_key == consumer.scope_key
                    && usage.consumer_name == consumer.name
            });
            if !recovered {
                return Err(RpcError::FailedPrecondition(
                    "signing-key usage changed after planning".into(),
                ));
            }
            let usage = current
                .ok_or_else(|| RpcError::internal(anyhow::anyhow!("signing usage disappeared")))?;
            let response = pb::SigningKeyUsageResponse {
                usage: Some(signing_key_usage_message(usage)),
            };
            let result_json = serde_json::to_string(&response).map_err(RpcError::internal)?;
            let commit = Self::atomic_plan_commit_with_permission(
                &plan,
                &claims,
                &req.idempotency_key,
                Some(&req.confirmation_hash),
                &result_json,
                now,
                consumer_scope.as_str(),
                Permission::KeysManage,
            )?;
            self.db
                .commit_topology_plan_only(&commit, None)
                .await
                .map_err(|error| RpcError::FailedPrecondition(format!("{error:#}")))?;
            return Ok(response);
        }
        let stable_id = current.as_ref().map_or_else(
            || format!("signing-usage:{}", uuid::Uuid::new_v4().simple()),
            |usage| usage.stable_id.clone(),
        );
        let usage = aos_hub_db::db::SigningKeyUsageRecord {
            stable_id: stable_id.clone(),
            consumer_stable_id: consumer.stable_id.clone(),
            consumer_kind: consumer.kind.clone(),
            consumer_scope_key: consumer.scope_key.clone(),
            consumer_name: consumer.name.clone(),
            purpose: input.request.purpose.clone(),
            signing_key_id: input.request.signing_key_stable_id.clone(),
            signing_key_generation: generation,
            state: input.request.state.clone(),
            resource_version: current.as_ref().map_or(1, |u| u.resource_version + 1),
            created_at: current.as_ref().map_or(now, |u| u.created_at),
            updated_at: now,
        };
        let response = pb::SigningKeyUsageResponse {
            usage: Some(signing_key_usage_message(usage)),
        };
        let result_json = serde_json::to_string(&response).map_err(RpcError::internal)?;
        let commit = Self::atomic_plan_commit_with_permission(
            &plan,
            &claims,
            &req.idempotency_key,
            Some(&req.confirmation_hash),
            &result_json,
            now,
            consumer_scope.as_str(),
            Permission::KeysManage,
        )?;
        if let Err(error) = self
            .db
            .set_signing_key_usage_with_plan(
                &stable_id,
                current.as_ref(),
                &consumer,
                &input.request.purpose,
                &input.request.signing_key_stable_id,
                generation,
                &input.request.state,
                now,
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
            return Err(RpcError::FailedPrecondition(format!("{error:#}")));
        }
        Ok(response)
    }
}
