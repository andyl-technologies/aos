//! Signing helpers in the releases capability.

use super::*;

impl RpcService {
    pub(in crate::service) async fn apply_signing_key_head_mutation(
        &self,
        auth: Option<&str>,
        req: pb::ApplyTopologyPlanRequest,
        kind: &'static str,
        retire: bool,
    ) -> Result<pb::SigningKeyResponse, RpcError> {
        if let Some(response) = self
            .replayed_control_result(
                auth,
                &req.plan_id,
                kind,
                Some(&req.confirmation_hash),
                &req.idempotency_key,
            )
            .await?
        {
            return Ok(response);
        }
        let (plan, baseline, scope_key, name, mutation) = if retire {
            let (plan, input): (_, SigningKeyRetirementPlanInput) = self
                .load_control_plan(auth, &req.plan_id, kind, Some(&req.confirmation_hash))
                .await?;
            (
                plan,
                input.baseline,
                input.request.scope_key,
                input.request.name,
                None,
            )
        } else {
            let (plan, input): (_, SigningKeyMutationPlanInput) = self
                .load_control_plan(auth, &req.plan_id, kind, Some(&req.confirmation_hash))
                .await?;
            let baseline = input.baseline.ok_or_else(|| {
                RpcError::internal(anyhow::anyhow!("rotation plan omitted baseline"))
            })?;
            (
                plan,
                baseline,
                input.request.scope_key,
                input.request.name,
                Some((
                    input.request.public_key,
                    input.request.public_key_fingerprint,
                    input.request.custody,
                )),
            )
        };
        let claims = self.require_claims(auth)?;
        let scope = parse_authorization_scope(&scope_key)?;
        self.require_permission(&claims, Permission::KeysManage, &scope)
            .await?;
        let current = self
            .db
            .signing_key(scope.as_str(), &name)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("signing key"))?;
        let now = clock::now_unix_secs();
        let recovered = current.resource_version == baseline.resource_version + 1
            && if retire {
                current.state == "retired" && current.generation == baseline.generation
            } else if let Some((public_key, fingerprint, custody)) = mutation.as_ref() {
                current.state == "active"
                    && current.generation == baseline.generation + 1
                    && current.public_key == *public_key
                    && current.public_key_fingerprint == *fingerprint
                    && current.custody == *custody
            } else {
                false
            };
        if recovered {
            let response = pb::SigningKeyResponse {
                signing_key: Some(signing_key_message(current)),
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
        if current != baseline {
            return Err(RpcError::FailedPrecondition(
                "signing-key head changed after planning".into(),
            ));
        }
        let next = if retire {
            aos_hub_db::db::SigningKeyRecord {
                resource_version: baseline.resource_version + 1,
                state: "retired".to_string(),
                updated_at: now,
                retired_at: Some(now),
                ..baseline.clone()
            }
        } else if let Some((public_key, fingerprint, custody)) = mutation.as_ref() {
            aos_hub_db::db::SigningKeyRecord {
                resource_version: baseline.resource_version + 1,
                generation: baseline.generation + 1,
                public_key: public_key.clone(),
                public_key_fingerprint: fingerprint.clone(),
                custody: custody.clone(),
                state: "active".to_string(),
                generation_created_at: now,
                updated_at: now,
                retired_at: None,
                ..baseline.clone()
            }
        } else {
            return Err(RpcError::internal(anyhow::anyhow!(
                "missing signing-key mutation payload"
            )));
        };
        let response = pb::SigningKeyResponse {
            signing_key: Some(signing_key_message(next)),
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
        let result = if retire {
            self.db
                .retire_signing_key_with_plan(&baseline, now, &commit)
                .await
        } else if let Some((public_key, fingerprint, custody)) = mutation {
            self.db
                .rotate_signing_key_with_plan(
                    &baseline,
                    &public_key,
                    &fingerprint,
                    &custody,
                    now,
                    &commit,
                )
                .await
        } else {
            return Err(RpcError::internal(anyhow::anyhow!(
                "missing signing-key mutation payload"
            )));
        };
        if let Err(error) = result {
            if let Some(replayed) = self
                .replayed_control_result(
                    auth,
                    &req.plan_id,
                    kind,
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
