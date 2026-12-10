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
        self.begin_control_plan_apply(
            auth,
            &req.plan_id,
            PLAN_KIND,
            &req.idempotency_key,
            Some(&req.confirmation_hash),
        )
        .await?;
        let expires_at =
            (input.ttl_secs > 0).then_some(clock::now_unix_secs().saturating_add(input.ttl_secs));
        let (token_id, secret) = self
            .db
            .create_token_fenced_with_minter(
                owner,
                &input.scope,
                &permissions,
                input.comment.as_deref(),
                expires_at,
                &guard_versions,
                Some((actor, &minter_incarnation)),
            )
            .await
            .map_err(|error| {
                let message = format!("{error:#}");
                if message.contains("org token quota") {
                    RpcError::ResourceExhausted(message)
                } else {
                    RpcError::FailedPrecondition(format!(
                        "token issuance authority changed after planning: {message}"
                    ))
                }
            })?;
        let response = pb::AccessTokenResponse { token_id, secret };
        let persisted = pb::AccessTokenResponse {
            token_id: response.token_id.clone(),
            secret: String::new(),
        };
        self.complete_control_plan(&plan.plan_id, &req.idempotency_key, &persisted)
            .await?;
        Ok(response)
    }

    /// Applies one reviewed access-token retirement plan exactly once.
    pub async fn apply_retire_access_token(
        &self,
        auth: Option<&str>,
        req: pb::ApplyTopologyPlanRequest,
    ) -> Result<pb::AccessTokenRetirementResponse, RpcError> {
        const PLAN_KIND: &str = "retire_access_token";
        self.require_control_plan_permission(auth, &req.plan_id, Permission::TokensManage)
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
        self.begin_control_plan_apply(
            auth,
            &req.plan_id,
            PLAN_KIND,
            &req.idempotency_key,
            Some(&req.confirmation_hash),
        )
        .await?;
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
        self.db
            .revoke_token(&input.token_id)
            .await
            .map_err(RpcError::internal)?;
        let response = pb::AccessTokenRetirementResponse {};
        self.complete_control_plan(&plan.plan_id, &req.idempotency_key, &response)
            .await?;
        Ok(response)
    }
}
