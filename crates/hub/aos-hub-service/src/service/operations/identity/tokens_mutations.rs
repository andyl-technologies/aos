//! Tokens mutations in the identity capability.

use super::*;

impl RpcService {
    /// Validates an API-token secret, caching only its secret-to-id resolution
    /// in KV when one is attached (`tok:{hash}` + `tokrev:{token_id}`).
    ///
    /// Token auth runs on every API request; this serves the validated
    /// [`TokenAuth`](aos_hub_db::db::TokenAuth) secret resolution from KV for
    /// [`HOT_TTL_SECS`](crate::cache::HOT_TTL_SECS), then authoritatively
    /// reloads its lifecycle and grants from the database. Cache hits skip the
    /// `last_used_at` bookkeeping write performed by `validate_token`.
    ///
    /// [`RpcService::invalidate_token_cache`] tombstones remain a fast rejection
    /// path. The database recheck is authoritative when invalidation is delayed
    /// or absent, including expiry and the end of a rotation grace period.
    /// This check governs issuance of a new derived credential. Previously
    /// minted bearer credentials have their own lifetime and are evaluated by
    /// the bearer authorization path.
    ///
    /// With no `kv` attached this is exactly
    /// [`validate_token`](aos_hub_db::db::Database::validate_token).
    ///
    /// # Errors
    ///
    /// Returns an error on a KV read or database failure.
    pub async fn validate_token_cached(
        &self,
        secret: &str,
    ) -> anyhow::Result<Option<aos_hub_db::db::TokenAuth>> {
        let Some(kv) = &self.kv else {
            return self.db.validate_token(secret).await;
        };
        let key = format!("tok:{}", aos_hub_model::auth::token::sha256_hex(secret));
        let db = &self.db;
        let cached: Option<aos_hub_db::db::TokenAuth> = crate::cache::read_through(
            kv.as_ref(),
            &key,
            Some(crate::cache::HOT_TTL_SECS),
            || async move { db.validate_token(secret).await },
        )
        .await?;
        let Some(auth) = cached else {
            return Ok(None);
        };
        let tomb = format!("tokrev:{}", auth.token_id);
        if kv.get(&tomb).await?.is_some() {
            return Ok(None);
        }

        self.db.revalidate_token(&auth.token_id).await
    }

    /// Validates an API-token secret using the KV secret-to-id cache and
    /// authoritatively filters its live permissions against `target_scope`
    /// (`IAM-3`).
    ///
    /// # Errors
    ///
    /// Returns an error on a KV read or database failure.
    pub async fn validate_token_cached_for_target(
        &self,
        secret: &str,
        target_scope: &str,
    ) -> anyhow::Result<Option<aos_hub_db::db::TokenAuth>> {
        let Some(kv) = &self.kv else {
            return self
                .db
                .validate_token_for_target(secret, target_scope)
                .await;
        };
        let key = format!("tok:{}", aos_hub_model::auth::token::sha256_hex(secret));
        let db = &self.db;
        let cached: Option<aos_hub_db::db::TokenAuth> = crate::cache::read_through(
            kv.as_ref(),
            &key,
            Some(crate::cache::HOT_TTL_SECS),
            || async move { db.validate_token(secret).await },
        )
        .await?;
        let Some(auth) = cached else {
            return Ok(None);
        };
        let tomb = format!("tokrev:{}", auth.token_id);
        if kv.get(&tomb).await?.is_some() {
            return Ok(None);
        }

        self.db
            .revalidate_token_for_target(&auth.token_id, target_scope)
            .await
    }

    /// Applies one reviewed access-token issuance plan exactly once.
    pub async fn apply_issue_access_token(
        &self,
        auth: Option<&str>,
        req: pb::ApplyTopologyPlanRequest,
    ) -> Result<pb::AccessTokenResponse, RpcError> {
        const PLAN_KIND: &str = "issue_access_token";
        let claims = self.require_claims(auth)?;
        if let Some(response) = self
            .replayed_control_result::<pb::AccessTokenResponse>(
                auth,
                &req.plan_id,
                PLAN_KIND,
                Some(&req.confirmation_hash),
                &req.idempotency_key,
            )
            .await?
        {
            if response.secret.is_empty() {
                return Err(RpcError::FailedPrecondition(
                    "access token secret was delivered once and cannot be replayed; retire the token if delivery was interrupted"
                        .to_string(),
                ));
            }
            return Ok(response);
        }
        let (plan, input): (_, AccessTokenIssuePlanInput) = self
            .load_control_plan(auth, &req.plan_id, PLAN_KIND, Some(&req.confirmation_hash))
            .await?;
        let scope = parse_authorization_scope(&input.scope)?;
        let owner_id = self
            .resolve_existing_principal_id(&input.owner_kind, &input.owner_ref)
            .await?;
        if owner_id != input.owner_id {
            return Err(RpcError::FailedPrecondition(
                "token owner changed after planning".into(),
            ));
        }
        let owner = match input.owner_kind.as_str() {
            "user" => aos_hub_model::domain::Principal::user(owner_id),
            "service_account" => aos_hub_model::domain::Principal::service_account(owner_id),
            other => return Err(RpcError::invalid(format!("unknown owner kind '{other}'"))),
        };
        let permissions = input
            .permissions
            .iter()
            .map(|verb| {
                Permission::parse(verb)
                    .ok_or_else(|| RpcError::invalid(format!("unknown permission '{verb}'")))
            })
            .collect::<Result<Vec<_>, _>>()?;
        // Capture owner_guard_version across the target scope's ancestry
        // *before* checking caller and owner grants so any intervening
        // membership revocation or org deletion trips the committing batch.
        let guard_versions = self
            .db
            .scope_guard_versions(&input.scope)
            .await
            .map_err(RpcError::internal)?;
        self.authorize_access_token_issue(&claims, owner, &scope, &permissions)
            .await
            .map_err(|error| match error {
                RpcError::PermissionDenied(_) => RpcError::FailedPrecondition(
                    "token issuance authority changed after planning".into(),
                ),
                other => other,
            })?;
        self.require_token_quota_available(owner, &scope).await?;
        let actor = self.current_principal(&claims).await?;
        let minter_incarnation = self
            .db
            .principal_incarnation(actor)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::FailedPrecondition("token minter is no longer live".into()))?;
        let now = clock::now_unix_secs();
        let expires_at = (input.ttl_secs > 0).then_some(now.saturating_add(input.ttl_secs));
        let token_id = uuid::Uuid::new_v4().to_string();
        let (secret, secret_hash) = aos_hub_model::auth::token::generate_token();
        let response = pb::AccessTokenResponse {
            token_id: token_id.clone(),
            secret,
        };
        let persisted = pb::AccessTokenResponse {
            token_id: token_id.clone(),
            secret: String::new(),
        };
        let result_json = serde_json::to_string(&persisted).map_err(RpcError::internal)?;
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
            .create_token_fenced_with_plan(
                &token_id,
                &secret_hash,
                owner,
                &input.scope,
                &permissions,
                input.comment.as_deref(),
                expires_at,
                &guard_versions,
                Some((actor, &minter_incarnation)),
                &commit,
            )
            .await
        {
            if let Some(replayed) = self
                .replayed_control_result::<pb::AccessTokenResponse>(
                    auth,
                    &req.plan_id,
                    PLAN_KIND,
                    Some(&req.confirmation_hash),
                    &req.idempotency_key,
                )
                .await?
            {
                if replayed.secret.is_empty() {
                    return Err(RpcError::FailedPrecondition(
                        "access token secret was delivered once and cannot be replayed; retire the token if delivery was interrupted"
                            .to_string(),
                    ));
                }
                return Ok(replayed);
            }
            let message = format!("{error:#}");
            if message.contains("org token quota") {
                return Err(RpcError::ResourceExhausted(message));
            }
            return Err(RpcError::FailedPrecondition(format!(
                "token issuance authority changed after planning: {message}"
            )));
        }
        Ok(response)
    }

    /// Applies one reviewed access-token retirement plan exactly once.
    pub async fn apply_retire_access_token(
        &self,
        auth: Option<&str>,
        req: pb::ApplyTopologyPlanRequest,
    ) -> Result<pb::AccessTokenRetirementResponse, RpcError> {
        const PLAN_KIND: &str = "retire_access_token";
        let claims = self.require_claims(auth)?;
        let plan_record = self
            .db
            .topology_plan(&req.plan_id)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("topology plan"))?;
        if plan_record.plan_kind != PLAN_KIND || !Self::plan_actor_matches(&plan_record, &claims) {
            return Err(RpcError::FailedPrecondition(
                "plan is expired, consumed, or belongs to another actor/operation".into(),
            ));
        }
        let planned_input: AccessTokenRetirementPlanInput =
            serde_json::from_str(&plan_record.input_versions_json).map_err(RpcError::internal)?;
        self.authorize_access_token_retire(&claims, &planned_input.token_id, &plan_record.scope)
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
        let (plan, input): (_, AccessTokenRetirementPlanInput) = self
            .load_control_plan(auth, &req.plan_id, PLAN_KIND, Some(&req.confirmation_hash))
            .await?;
        if self
            .db
            .token_lifecycle_version(&input.token_id)
            .await
            .map_err(RpcError::internal)?
            .as_deref()
            != Some("active")
        {
            return Err(RpcError::FailedPrecondition(
                "access token changed after planning".into(),
            ));
        }
        let response = pb::AccessTokenRetirementResponse {};
        let result_json = serde_json::to_string(&response).map_err(RpcError::internal)?;
        let commit = Self::atomic_plan_commit(
            &plan,
            &claims,
            &req.idempotency_key,
            Some(&req.confirmation_hash),
            &result_json,
            clock::now_unix_secs(),
        )?;
        if let Err(error) = self
            .db
            .revoke_token_with_plan(&input.token_id, &commit)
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
                "access token changed after planning: {error:#}"
            )));
        }
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tokens_self_holder_can_retire_own_token_and_cannot_retire_others() {
        let (service, db) = crate::service::cache_upload_tests::delivery_test_service().await;
        let org_id = db
            .create_org("token-self-retire", "Token self retire")
            .await
            .unwrap();
        let org_scope = db.org_by_id(org_id).await.unwrap().unwrap().stable_id;

        let admin_id = db
            .create_user("admin-self@example.test", None)
            .await
            .unwrap();
        let alice_id = db
            .create_user("alice-self@example.test", None)
            .await
            .unwrap();
        let bob_id = db.create_user("bob-self@example.test", None).await.unwrap();
        db.grant_membership("user", admin_id, &org_scope, Role::Owner.as_str())
            .await
            .unwrap();
        db.grant_membership("user", alice_id, &org_scope, Role::Developer.as_str())
            .await
            .unwrap();
        db.grant_membership("user", bob_id, &org_scope, Role::Viewer.as_str())
            .await
            .unwrap();

        let sa_id = db.create_service_account(org_id, "ci-bot").await.unwrap();
        db.grant_membership("service_account", sa_id, &org_scope, Role::Viewer.as_str())
            .await
            .unwrap();

        let (alice_target_id, _) = db
            .create_token(
                Principal::user(alice_id),
                &org_scope,
                &[Permission::Read],
                Some("alice target"),
                None,
            )
            .await
            .unwrap();
        let (bob_target_id, _) = db
            .create_token(
                Principal::user(bob_id),
                &org_scope,
                &[Permission::Read],
                Some("bob target"),
                None,
            )
            .await
            .unwrap();
        let (sa_target_id, _) = db
            .create_token(
                Principal::service_account(sa_id),
                &org_scope,
                &[Permission::Read],
                Some("sa target"),
                None,
            )
            .await
            .unwrap();

        let alice_auth_token = crate::service::authentication::browser_test_auth(
            &db,
            alice_id,
            vec![Permission::Read, Permission::TokensSelf],
        )
        .await;
        let alice_bearer = format!(
            "Bearer {}",
            service
                .jwt_keys
                .mint_browser_session(&alice_auth_token, 300)
                .unwrap()
        );

        let admin_auth_token = crate::service::authentication::browser_test_auth(
            &db,
            admin_id,
            vec![Permission::Read, Permission::TokensManage],
        )
        .await;
        let admin_auth = format!(
            "Bearer {}",
            service
                .jwt_keys
                .mint_browser_session(&admin_auth_token, 300)
                .unwrap()
        );

        // Alice can plan and apply retirement of her own token with `tokens.self`.
        let plan = service
            .plan_retire_access_token(
                Some(&alice_bearer),
                pb::PlanRetireAccessTokenRequest {
                    token_id: alice_target_id.clone(),
                    expected_resource_version: "active".into(),
                    idempotency_key: "plan-self-retire-alice".into(),
                },
            )
            .await
            .unwrap()
            .plan
            .unwrap();

        service
            .apply_retire_access_token(
                Some(&alice_bearer),
                pb::ApplyTopologyPlanRequest {
                    plan_id: plan.plan_id,
                    idempotency_key: "apply-self-retire-alice".into(),
                    confirmation_hash: plan.confirmation_hash,
                },
            )
            .await
            .unwrap();

        assert_eq!(
            db.token_lifecycle_version(&alice_target_id)
                .await
                .unwrap()
                .as_deref(),
            Some("retired")
        );

        // Alice is rejected with 403 PermissionDenied when trying to retire Bob's token.
        let cross_user_err = service
            .plan_retire_access_token(
                Some(&alice_bearer),
                pb::PlanRetireAccessTokenRequest {
                    token_id: bob_target_id.clone(),
                    expected_resource_version: "active".into(),
                    idempotency_key: "plan-cross-user-retire".into(),
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(cross_user_err, RpcError::PermissionDenied(_)),
            "expected PermissionDenied, got {cross_user_err:?}"
        );
        assert_eq!(
            db.token_lifecycle_version(&bob_target_id)
                .await
                .unwrap()
                .as_deref(),
            Some("active")
        );

        // Alice is also rejected with 403 PermissionDenied for a service account's token.
        let sa_err = service
            .plan_retire_access_token(
                Some(&alice_bearer),
                pb::PlanRetireAccessTokenRequest {
                    token_id: sa_target_id.clone(),
                    expected_resource_version: "active".into(),
                    idempotency_key: "plan-sa-retire-by-self".into(),
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(sa_err, RpcError::PermissionDenied(_)),
            "expected PermissionDenied, got {sa_err:?}"
        );

        // Admin holding `tokens.manage` can still retire Bob's token.
        let admin_plan = service
            .plan_retire_access_token(
                Some(&admin_auth),
                pb::PlanRetireAccessTokenRequest {
                    token_id: bob_target_id.clone(),
                    expected_resource_version: "active".into(),
                    idempotency_key: "plan-admin-retire-bob".into(),
                },
            )
            .await
            .unwrap()
            .plan
            .unwrap();
        service
            .apply_retire_access_token(
                Some(&admin_auth),
                pb::ApplyTopologyPlanRequest {
                    plan_id: admin_plan.plan_id,
                    idempotency_key: "apply-admin-retire-bob".into(),
                    confirmation_hash: admin_plan.confirmation_hash,
                },
            )
            .await
            .unwrap();
        assert_eq!(
            db.token_lifecycle_version(&bob_target_id)
                .await
                .unwrap()
                .as_deref(),
            Some("retired")
        );
    }
}
