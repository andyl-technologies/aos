//! Tokens helpers in the identity capability.

use super::*;

impl Database {
    async fn live_token_stored_by_id(
        &self,
        id: &str,
    ) -> Result<
        Option<(
            TokenAuth,
            aos_hub_model::domain::iam::AuthorizationContext,
            Option<i64>,
        )>,
    > {
        if !direct_identity::canonical_token_id(id) {
            return Ok(None);
        }
        let now = unix_now();
        let row = self
            .backend
            .query_opt(
                "SELECT t.owner_kind, t.owner_id, t.scope_key, t.permissions,
                        t.expires_at, t.revoked_at, t.rotated_at, t.owner_incarnation,
                        t.created_at
                 FROM tokens t
                 JOIN authorization_scopes a ON a.scope_key = t.scope_key
                 LEFT JOIN orgs o ON o.id = a.org_id
                 WHERE t.id = ?1 AND a.retired_at IS NULL
                   AND (a.org_id IS NULL OR o.deleted_at IS NULL)
                   AND ((t.owner_kind = 'user' AND EXISTS (
                          SELECT 1 FROM users u
                           WHERE u.id = t.owner_id AND u.deleted_at IS NULL
                             AND u.principal_incarnation = t.owner_incarnation))
                     OR (t.owner_kind = 'service_account' AND EXISTS (
                          SELECT 1 FROM service_accounts s
                          JOIN orgs owner_org ON owner_org.id = s.org_id
                           WHERE s.id = t.owner_id AND owner_org.deleted_at IS NULL
                             AND s.principal_incarnation = t.owner_incarnation)))",
                &vals![id],
            )
            .await
            .context("loading live token by id")?;
        let Some(row) = row else {
            return Ok(None);
        };
        let owner_kind: String = row.get(0)?;
        let owner_id: i64 = row.get(1)?;
        let scope: String = row.get(2)?;
        let perms_json: String = row.get(3)?;
        let expires_at: Option<i64> = row.get(4)?;
        let revoked_at: Option<i64> = row.get(5)?;
        let rotated_at: Option<i64> = row.get(6)?;
        let created_at: i64 = row.get(8)?;
        if let Some(exp) = expires_at
            && now >= exp
        {
            return Ok(None);
        }
        // LIFE-14 / LIFE-18: fail closed on pre-restore credentials while
        // external revocation-log sync is pending, and refuse any token whose
        // expiry falls at or before the monotonic revocation pruning horizon.
        let restore_rev = self.restore_revocation_state().await?;
        if restore_rev.sync_pending && restore_rev.floor_at.is_none_or(|floor| created_at <= floor)
        {
            return Ok(None);
        }
        if let Some(horizon) = restore_rev.horizon_at
            && let Some(exp) = expires_at
            && exp <= horizon
        {
            return Ok(None);
        }
        // A hard revocation cuts off immediately; a rotation grants the
        // grace window so in-flight clients can finish.
        if revoked_at.is_some() {
            return Ok(None);
        }
        if let Some(rotated) = rotated_at
            && now.saturating_sub(rotated) >= ROTATION_GRACE_SECS
        {
            return Ok(None);
        }
        let Some(kind) = aos_hub_model::domain::PrincipalKind::parse(&owner_kind) else {
            return Ok(None);
        };
        let principal = aos_hub_model::domain::Principal { kind, id: owner_id };
        let Some(owner_incarnation) = row.get::<Option<String>>(7)? else {
            return Ok(None);
        };
        if direct_identity::validate_actor_incarnation(principal, &owner_incarnation).is_err() {
            return Ok(None);
        }
        if !self
            .principal_is_live(principal.kind.as_str(), principal.id)
            .await?
        {
            return Ok(None);
        }
        let Some(context) = self.authorization_context(&scope).await? else {
            return Ok(None);
        };
        let stored_permissions = parse_permission_names(&perms_json);
        if stored_permissions.is_empty() {
            return Ok(None);
        }
        let latest = unix_now();
        if expires_at.is_some_and(|expiry| latest >= expiry)
            || rotated_at
                .is_some_and(|rotated| latest.saturating_sub(rotated) >= ROTATION_GRACE_SECS)
        {
            return Ok(None);
        }
        Ok(Some((
            TokenAuth {
                token_id: id.to_string(),
                owner: principal,
                owner_incarnation: Some(owner_incarnation),
                browser_session_id_hash: None,
                scope: aos_hub_model::domain::Scope::parse(&scope),
                permissions: stored_permissions,
                expires_at,
            },
            context,
            rotated_at,
        )))
    }

    /// Loads a live token's stored provenance without filtering by current
    /// owner memberships.
    ///
    /// Bearer provenance verification checks this persisted grant set rather
    /// than today's filtered memberships so losing one unrelated permission
    /// (for example `publish`) does not invalidate unrelated grants (such as
    /// `read`) on the same bearer JWT. Request authorization separately
    /// intersects each requested `(permission, target_scope)` with the owner's
    /// live IAM memberships.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or a malformed stored row.
    pub async fn token_provenance(&self, token_id: &str) -> Result<Option<TokenAuth>> {
        Ok(self
            .live_token_stored_by_id(token_id)
            .await?
            .map(|(auth, _, _)| auth))
    }

    pub(in crate::db) async fn live_token_auth_by_id(
        &self,
        id: &str,
        touch: bool,
    ) -> Result<Option<TokenAuth>> {
        let Some((mut auth, context, rotated_at)) = self.live_token_stored_by_id(id).await? else {
            return Ok(None);
        };
        let now = unix_now();
        let grants = self.effective_scopes(auth.owner).await?;
        // Also collect active memberships held on live descendants of
        // `auth.scope`. If a principal loses an org- or instance-level grant
        // while keeping grants on a child scope (for example, a project or
        // registry beneath it), the token stays valid for permissions held on
        // those descendants; downstream request authorization always intersects
        // with the target's live IAM grants so permissions are never widened.
        let descendant_roles: Vec<aos_hub_model::domain::Role> = self
            .backend
            .query(
                "SELECT DISTINCT m.role
                   FROM memberships m
                   JOIN authorization_scope_ancestors a
                     ON a.descendant_scope_key = m.scope_key
                   JOIN authorization_scopes s
                     ON s.scope_key = m.scope_key
                   LEFT JOIN orgs o ON o.id = s.org_id
                  WHERE m.principal_kind = ?1
                    AND m.principal_id = ?2
                    AND a.ancestor_scope_key = ?3
                    AND s.retired_at IS NULL
                    AND (s.org_id IS NULL OR o.deleted_at IS NULL)",
                &vals![auth.owner.kind.as_str(), auth.owner.id, auth.scope.as_str()],
            )
            .await
            .context("loading descendant grants for token scope")?
            .iter()
            .filter_map(|row| {
                row.get::<String>(0)
                    .ok()
                    .and_then(|role| aos_hub_model::domain::Role::parse(&role))
            })
            .collect();
        auth.permissions.retain(|permission| {
            aos_hub_model::domain::iam::allow(&grants, *permission, &context)
                || descendant_roles
                    .iter()
                    .any(|role| aos_hub_model::domain::role_grants(*role).contains(permission))
        });
        if auth.permissions.is_empty() {
            return Ok(None);
        }
        // Stamping `last_used_at` is bookkeeping, not part of the validation
        // decision: a failure here (e.g. a schema drift on the touch column)
        // must never turn a valid token into an authentication error. Log and
        // continue so the caller still receives the resolved `TokenAuth`.
        if touch
            && let Err(e) = self
                .backend
                .execute(
                    "UPDATE tokens SET last_used_at = ?2 WHERE id = ?1",
                    &vals![id, now],
                )
                .await
        {
            tracing::warn!(error = %e, token_id = %id, "failed to stamp token last_used_at");
        }
        let latest = unix_now();
        if auth.expires_at.is_some_and(|expiry| latest >= expiry)
            || rotated_at
                .is_some_and(|rotated| latest.saturating_sub(rotated) >= ROTATION_GRACE_SECS)
        {
            return Ok(None);
        }
        Ok(Some(auth))
    }

    /// Loads live token authority filtered strictly against the owner's current
    /// memberships at one exact `target_scope` (`IAM-3`).
    ///
    /// Unlike [`Self::live_token_auth_by_id`], which unions permissions across
    /// the token's scope subtree for token-wide lifecycle checks (such as
    /// refresh rotation), this evaluates `iam::allow` at `target_scope` alone
    /// and verifies that `target_scope` lies within the token's bound scope.
    pub(in crate::db) async fn live_token_auth_by_id_for_target(
        &self,
        id: &str,
        target_scope: &str,
        touch: bool,
    ) -> Result<Option<TokenAuth>> {
        let Some((mut auth, _token_context, rotated_at)) = self.live_token_stored_by_id(id).await?
        else {
            return Ok(None);
        };
        let Some(target_context) = self.authorization_context(target_scope).await? else {
            return Ok(None);
        };
        if !target_context.is_covered_by(&auth.scope) {
            return Ok(None);
        }
        let now = unix_now();
        let grants = self.effective_scopes(auth.owner).await?;
        auth.permissions.retain(|permission| {
            aos_hub_model::domain::iam::allow(&grants, *permission, &target_context)
        });
        if auth.permissions.is_empty() {
            return Ok(None);
        }
        if touch
            && let Err(e) = self
                .backend
                .execute(
                    "UPDATE tokens SET last_used_at = ?2 WHERE id = ?1",
                    &vals![id, now],
                )
                .await
        {
            tracing::warn!(error = %e, token_id = %id, "failed to stamp token last_used_at");
        }
        let latest = unix_now();
        if auth.expires_at.is_some_and(|expiry| latest >= expiry)
            || rotated_at
                .is_some_and(|rotated| latest.saturating_sub(rotated) >= ROTATION_GRACE_SECS)
        {
            return Ok(None);
        }
        Ok(Some(auth))
    }
}
