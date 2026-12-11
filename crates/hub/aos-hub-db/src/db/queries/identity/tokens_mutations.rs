//! Tokens mutations in the identity capability.

use super::*;

impl Database {
    /// The number of active (non-revoked, non-expired) tokens belonging to an
    /// org — either bound to a scope owned by the org or owned by one of the
    /// org's service accounts.
    ///
    /// Used by the per-org `org_quotas.max_tokens` gate.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn org_active_token_count(&self, org_id: i64) -> Result<i64> {
        let now = unix_now();
        self.backend
            .query_opt(
                "SELECT COUNT(*) FROM tokens t
                 JOIN authorization_scopes s ON s.scope_key = t.scope_key
                 WHERE t.revoked_at IS NULL
                   AND (t.expires_at IS NULL OR t.expires_at > ?2)
                   AND (
                     s.org_id = ?1
                     OR (t.owner_kind = 'service_account'
                         AND t.owner_id IN (SELECT id FROM service_accounts WHERE org_id = ?1))
                   )",
                &vals![org_id, now],
            )
            .await?
            .context("token count query returned no row")?
            .get(0)
    }

    /// Returns the sorted unique organization IDs whose `max_tokens` quota
    /// applies to a token owned by `owner` and bound to `scope`.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn token_quota_org_ids(
        &self,
        owner: aos_hub_model::domain::Principal,
        scope: &str,
    ) -> Result<Vec<i64>> {
        let mut org_ids = std::collections::BTreeSet::new();
        if let Some(row) = self
            .backend
            .query_opt(
                "SELECT org_id FROM authorization_scopes
                  WHERE scope_key = ?1 AND retired_at IS NULL",
                &vals![scope],
            )
            .await?
            && let Some(org_id) = row.get::<Option<i64>>(0)?
        {
            org_ids.insert(org_id);
        }
        if owner.kind == aos_hub_model::domain::PrincipalKind::ServiceAccount
            && let Some(row) = self
                .backend
                .query_opt(
                    "SELECT org_id FROM service_accounts WHERE id = ?1",
                    &vals![owner.id],
                )
                .await?
        {
            org_ids.insert(row.get::<i64>(0)?);
        }
        Ok(org_ids.into_iter().collect())
    }

    /// List token *metadata* (never the hash/secret) for an org's service
    /// accounts, for export.
    ///
    /// Returns `(token_id, owner_kind, owner_id, scope, permissions_json,
    /// created_at, expires_at, last_used_at)` for every token owned by a
    /// service account in `org_id`. The `hash` column is deliberately excluded
    /// — an export carries no usable credential.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    #[allow(clippy::type_complexity)]
    pub async fn export_org_token_metadata(
        &self,
        org_id: i64,
    ) -> Result<
        Vec<(
            String,
            String,
            i64,
            String,
            String,
            i64,
            Option<i64>,
            Option<i64>,
        )>,
    > {
        let rows = self
            .backend
            .query(
                "SELECT id, owner_kind, owner_id, scope_key, permissions, created_at, expires_at,
                    last_used_at
             FROM tokens
             WHERE owner_kind = 'service_account'
               AND owner_id IN (SELECT id FROM service_accounts WHERE org_id = ?1)
             ORDER BY created_at, id",
                &vals![org_id],
            )
            .await?;
        rows.iter()
            .map(|row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                ))
            })
            .collect()
    }

    // -- auth: provisioning tokens ------------------------------------------

    /// Captures the current `owner_guard_version` for `scope` and every
    /// ancestor scope up to `instance`, ordered from `scope` to `instance`.
    ///
    /// Callers must capture these versions *before* reading memberships so any
    /// intervening membership or organization-lifecycle mutation bumps at
    /// least one captured version and trips the committing `checked_batch`
    /// fence.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn scope_guard_versions(&self, scope: &str) -> Result<Vec<(String, i64)>> {
        if !aos_hub_model::domain::Scope::is_canonical(scope) {
            return Ok(Vec::new());
        }
        let rows = self
            .backend
            .query(
                "SELECT a.scope_key, a.owner_guard_version
                   FROM authorization_scope_ancestors c
                   JOIN authorization_scopes a ON a.scope_key = c.ancestor_scope_key
                  WHERE c.descendant_scope_key = ?1
                    AND a.retired_at IS NULL
                  ORDER BY c.depth",
                &vals![scope],
            )
            .await?;
        rows.iter()
            .map(|row| Ok((row.get::<String>(0)?, row.get::<i64>(1)?)))
            .collect()
    }

    /// Mint a provisioning token owned by `owner`, returning `(id, secret)`.
    ///
    /// The caller is handed the plaintext `secret` exactly once; only its
    /// SHA-256 hash is stored. `scope` is the immutable resource identity the token is
    /// bound to and `permissions` the verbs it carries; `expires_at`, when
    /// set, is the Unix time after which [`Database::validate_token`] stops
    /// accepting the secret.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure, a concurrent grant change, or a
    /// hash collision.
    pub async fn create_token(
        &self,
        owner: aos_hub_model::domain::Principal,
        scope: &str,
        permissions: &[aos_hub_model::domain::Permission],
        comment: Option<&str>,
        expires_at: Option<i64>,
    ) -> Result<(String, String)> {
        if !aos_hub_model::domain::Scope::is_canonical(scope) {
            bail!("invalid stable authorization scope");
        }
        // Capture guard versions *before* reading memberships so any concurrent
        // revoke/demote/org-delete bumps a captured version and rolls back the
        // committing batch.
        let guard_versions = self.scope_guard_versions(scope).await?;
        self.create_token_fenced(
            owner,
            scope,
            permissions,
            comment,
            expires_at,
            &guard_versions,
        )
        .await
    }

    /// Mint a provisioning token fenced by previously captured
    /// `owner_guard_version` values for `scope` and its ancestors.
    ///
    /// RPC callers capture [`Database::scope_guard_versions`] before checking
    /// caller and owner memberships, then pass those versions here so any
    /// concurrent membership change fails the committing `checked_batch`.
    ///
    /// # Errors
    ///
    /// Returns an error on invalid scope, insufficient owner grants, a changed
    /// `owner_guard_version`, an exhausted `org_quotas.max_tokens` cap, or
    /// database failure.
    pub async fn create_token_fenced(
        &self,
        owner: aos_hub_model::domain::Principal,
        scope: &str,
        permissions: &[aos_hub_model::domain::Permission],
        comment: Option<&str>,
        expires_at: Option<i64>,
        guard_versions: &[(String, i64)],
    ) -> Result<(String, String)> {
        self.create_token_fenced_with_minter(
            owner,
            scope,
            permissions,
            comment,
            expires_at,
            guard_versions,
            None,
        )
        .await
    }

    /// Mint a provisioning token fenced by `owner_guard_version` values, an
    /// optional separate minter principal incarnation, and any applicable
    /// `org_quotas.max_tokens` cap.
    ///
    /// When `minter` is `Some((principal, incarnation))` and differs from
    /// `owner`, the committing SQL batch verifies that the minter principal is
    /// still live with the exact `incarnation` observed during authorization.
    /// Owning organization rows are locked before evaluating `max_tokens` so
    /// concurrent mints cannot race past the quota under `READ COMMITTED`.
    ///
    /// # Errors
    ///
    /// Returns an error on invalid scope, insufficient owner grants, a changed
    /// `owner_guard_version` or minter incarnation, an exhausted per-org
    /// `max_tokens` quota, or database failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_token_fenced_with_minter(
        &self,
        owner: aos_hub_model::domain::Principal,
        scope: &str,
        permissions: &[aos_hub_model::domain::Permission],
        comment: Option<&str>,
        expires_at: Option<i64>,
        guard_versions: &[(String, i64)],
        minter: Option<(aos_hub_model::domain::Principal, &str)>,
    ) -> Result<(String, String)> {
        let id = uuid::Uuid::new_v4().to_string();
        let (secret, hash) = aos_hub_model::auth::token::generate_token();
        self.create_token_fenced_inner(
            &id,
            &hash,
            owner,
            scope,
            permissions,
            comment,
            expires_at,
            guard_versions,
            minter,
            None,
        )
        .await?;
        Ok((id, secret))
    }

    /// Atomically mints a fenced access token with caller-allocated `token_id`
    /// and commits its `topology_plans` row in one checked SQL batch (`CTL-2`,
    /// `CTL-5`).
    ///
    /// # Errors
    ///
    /// Returns an error on invalid scope, insufficient owner grants, changed
    /// `owner_guard_version` or minter incarnation, exhausted per-org
    /// `max_tokens` quota, plan commit predicate failure, or database error.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_token_fenced_with_plan(
        &self,
        token_id: &str,
        secret_hash: &str,
        owner: aos_hub_model::domain::Principal,
        scope: &str,
        permissions: &[aos_hub_model::domain::Permission],
        comment: Option<&str>,
        expires_at: Option<i64>,
        guard_versions: &[(String, i64)],
        minter: Option<(aos_hub_model::domain::Principal, &str)>,
        commit: &AtomicPlanCommit<'_>,
    ) -> Result<()> {
        self.create_token_fenced_inner(
            token_id,
            secret_hash,
            owner,
            scope,
            permissions,
            comment,
            expires_at,
            guard_versions,
            minter,
            Some(commit),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn create_token_fenced_inner(
        &self,
        id: &str,
        hash: &str,
        owner: aos_hub_model::domain::Principal,
        scope: &str,
        permissions: &[aos_hub_model::domain::Permission],
        comment: Option<&str>,
        expires_at: Option<i64>,
        guard_versions: &[(String, i64)],
        minter: Option<(aos_hub_model::domain::Principal, &str)>,
        commit: Option<&AtomicPlanCommit<'_>>,
    ) -> Result<()> {
        if !aos_hub_model::domain::Scope::is_canonical(scope) {
            bail!("invalid stable authorization scope");
        }
        self.require_not_restore_quarantined().await?;
        if let Some(horizon) = self.restore_revocation_state().await?.horizon_at
            && let Some(exp) = expires_at
            && exp <= horizon
        {
            bail!("token expiry must exceed the post-restore revocation horizon");
        }
        // Capture the owner incarnation before authorization reads. The
        // final INSERT must still observe that exact owner after every await.
        let owner_incarnation = self.ensure_principal_incarnation(owner).await?;
        if !self
            .principal_is_live(owner.kind.as_str(), owner.id)
            .await?
        {
            bail!("token owner does not identify a live principal");
        }
        if let Some((minter_principal, minter_incarnation)) = minter {
            if !self
                .principal_is_live(minter_principal.kind.as_str(), minter_principal.id)
                .await?
                || self
                    .principal_incarnation(minter_principal)
                    .await?
                    .as_deref()
                    != Some(minter_incarnation)
            {
                bail!("token minter is no longer live");
            }
        }
        let context = self
            .authorization_context(scope)
            .await?
            .context("token scope does not identify a live authorization scope")?;
        let grants = self.effective_scopes(owner).await?;
        if permissions.is_empty()
            || permissions.iter().any(|permission| {
                !aos_hub_model::domain::iam::allow(&grants, *permission, &context)
            })
        {
            bail!("token permissions exceed the owner's current grants");
        }
        let perms_json = serde_json::to_string(&permission_names(permissions))?;
        let canonical_scope = aos_hub_model::domain::Scope::parse(scope);
        let now = commit.map_or_else(unix_now, |c| c.applied_at);
        let quota_org_ids = self
            .token_quota_org_ids(owner, canonical_scope.as_str())
            .await?;

        let mut sql = String::from(
            "INSERT INTO tokens
             (id, hash, owner_kind, owner_id, scope_key, permissions, comment, created_at,
              expires_at, revoked_at, last_used_at, owner_incarnation)
             SELECT ?1, ?2, ?3, ?4, a.scope_key, ?6, ?7, ?8, ?9, NULL, NULL,
                    CAST(?10 AS TEXT)
             FROM authorization_scopes a LEFT JOIN orgs o ON o.id = a.org_id
             WHERE a.scope_key = ?5 AND a.retired_at IS NULL
               AND (a.org_id IS NULL OR o.deleted_at IS NULL)
               AND ((?3 = 'user' AND EXISTS (
                      SELECT 1 FROM users u WHERE u.id = ?4 AND u.deleted_at IS NULL
                        AND u.principal_incarnation = CAST(?10 AS TEXT)))
                 OR (?3 = 'service_account' AND EXISTS (
                      SELECT 1 FROM service_accounts s
                      JOIN orgs owner_org ON owner_org.id = s.org_id
                       WHERE s.id = ?4 AND owner_org.deleted_at IS NULL
                         AND s.principal_incarnation = CAST(?10 AS TEXT))))",
        );
        let mut params = vals![
            id,
            hash,
            owner.kind.as_str(),
            owner.id,
            canonical_scope.as_str(),
            perms_json,
            comment,
            now,
            expires_at,
            owner_incarnation,
        ]
        .to_vec();
        if let Some((minter_principal, minter_incarnation)) = minter
            && minter_principal != owner
        {
            let kind_param = params.len() + 1;
            params.push(crate::value::Value::Text(
                minter_principal.kind.as_str().to_string(),
            ));
            let id_param = params.len() + 1;
            params.push(crate::value::Value::Int(minter_principal.id));
            let inc_param = params.len() + 1;
            params.push(crate::value::Value::Text(minter_incarnation.to_string()));
            sql.push_str(&format!(
                " AND ((?{kind_param} = 'user' AND EXISTS ( \
                       SELECT 1 FROM users mu WHERE mu.id = ?{id_param} \
                         AND mu.deleted_at IS NULL \
                         AND mu.principal_incarnation = CAST(?{inc_param} AS TEXT))) \
                   OR (?{kind_param} = 'service_account' AND EXISTS ( \
                       SELECT 1 FROM service_accounts ms \
                       JOIN orgs mo ON mo.id = ms.org_id \
                        WHERE ms.id = ?{id_param} AND mo.deleted_at IS NULL \
                          AND ms.principal_incarnation = CAST(?{inc_param} AS TEXT))))"
            ));
        }
        append_guard_version_predicates(
            &mut sql,
            &mut params,
            canonical_scope.as_str(),
            guard_versions,
            "a",
        )?;
        for org_id in &quota_org_ids {
            let org_param = params.len() + 1;
            params.push(crate::value::Value::Int(*org_id));
            sql.push_str(&format!(
                " AND NOT EXISTS ( \
                    SELECT 1 FROM org_quotas q \
                     WHERE q.org_id = ?{org_param} \
                       AND q.max_tokens IS NOT NULL \
                       AND ( \
                         SELECT COUNT(*) FROM tokens existing \
                           JOIN authorization_scopes es ON es.scope_key = existing.scope_key \
                          WHERE existing.revoked_at IS NULL \
                            AND (existing.expires_at IS NULL OR existing.expires_at > ?8) \
                            AND ( \
                              es.org_id = q.org_id \
                              OR (existing.owner_kind = 'service_account' \
                                  AND existing.owner_id IN ( \
                                    SELECT id FROM service_accounts WHERE org_id = q.org_id \
                                  )) \
                            ) \
                       ) >= q.max_tokens \
                  )"
            ));
        }

        let mut statements = Vec::with_capacity(quota_org_ids.len() + 2);
        if let Some(commit) = commit {
            statements.push(Self::atomic_commit_topology_plan_statement(commit)?);
        }
        for org_id in &quota_org_ids {
            statements.push(CheckedStatement::row_lock(
                "orgs",
                "updated_at",
                "id = ?1 AND deleted_at IS NULL",
                vals![*org_id],
                1,
            ));
        }
        statements.push(Statement::new(sql, params).expecting(1));

        let batch_result = self.backend.checked_batch(&statements).await;
        if let Err(error) = batch_result {
            for org_id in &quota_org_ids {
                if let Some(max_tokens) = self.org_quota(*org_id).await?.max_tokens
                    && self.org_active_token_count(*org_id).await? >= max_tokens
                {
                    bail!("org token quota of {max_tokens} reached");
                }
            }
            return Err(error).context("token scope or owner grants changed before token creation");
        }
        Ok(())
    }

    /// Validate a token secret, returning its [`TokenAuth`] when live.
    ///
    /// A secret is accepted when its hash is known, it is not expired, and
    /// it is either not revoked or still inside the
    /// `ROTATION_GRACE_SECS` window after its `revoked_at` stamp (so a
    /// rotated token's old secret keeps working briefly). On success
    /// `last_used_at` is bumped to now. Returns `Ok(None)` for any
    /// unknown, expired, or fully-revoked secret without distinguishing
    /// the reason.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or a malformed stored row.
    pub async fn validate_token(&self, secret: &str) -> Result<Option<TokenAuth>> {
        let hash = aos_hub_model::auth::token::sha256_hex(secret);
        let row = self
            .backend
            .query_opt("SELECT id FROM tokens WHERE hash = ?1", &vals![hash])
            .await
            .context("loading token by hash")?;
        let Some(row) = row else {
            return Ok(None);
        };
        let id: String = row.get(0)?;
        self.live_token_auth_by_id(&id, true).await
    }

    /// Revalidates a previously resolved token against its current lifecycle.
    ///
    /// This is the authoritative follow-up for callers that cache the mapping
    /// from a presented secret to a token id. It reloads expiry, retirement,
    /// rotation grace, principal state, and effective grants, returning the
    /// current [`TokenAuth`] rather than trusting the cached grant projection.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or a malformed stored row.
    pub async fn revalidate_token(&self, token_id: &str) -> Result<Option<TokenAuth>> {
        self.live_token_auth_by_id(token_id, false).await
    }

    /// Validates an API token secret and filters its live authority against one
    /// exact `target_scope` (`IAM-3`).
    ///
    /// Returns `Ok(None)` when the secret is invalid, expired, revoked, out of
    /// scope for `target_scope`, or the owner holds no overlapping live
    /// permissions at `target_scope`.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or a malformed stored row.
    pub async fn validate_token_for_target(
        &self,
        secret: &str,
        target_scope: &str,
    ) -> Result<Option<TokenAuth>> {
        let hash = aos_hub_model::auth::token::sha256_hex(secret);
        let row = self
            .backend
            .query_opt("SELECT id FROM tokens WHERE hash = ?1", &vals![hash])
            .await
            .context("loading token by hash")?;
        let Some(row) = row else {
            return Ok(None);
        };
        let id: String = row.get(0)?;
        self.live_token_auth_by_id_for_target(&id, target_scope, true)
            .await
    }

    /// Revalidates a previously resolved token id against one exact
    /// `target_scope` without mutating `last_used_at` (`IAM-3`).
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or a malformed stored row.
    pub async fn revalidate_token_for_target(
        &self,
        token_id: &str,
        target_scope: &str,
    ) -> Result<Option<TokenAuth>> {
        self.live_token_auth_by_id_for_target(token_id, target_scope, false)
            .await
    }

    /// Revoke a token by id, stamping `revoked_at = now` on the token and any
    /// active refresh-token families backed by it in one atomic batch.
    ///
    /// A no-op when the id is unknown or already revoked.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn revoke_token(&self, token_id: &str) -> Result<()> {
        let now = unix_now();
        self.backend
            .checked_batch(&[
                Statement::new(
                    "UPDATE tokens SET revoked_at = ?2 WHERE id = ?1 AND revoked_at IS NULL",
                    vals![token_id, now],
                )
                .unchecked(),
                Statement::new(
                    "UPDATE refresh_token_families SET revoked_at = ?2
                      WHERE token_id = ?1 AND revoked_at IS NULL",
                    vals![token_id, now],
                )
                .unchecked(),
                Statement::new(
                    "UPDATE device_codes SET denied = 1
                      WHERE issued_token_id = ?1 AND delivered_at IS NULL AND denied = 0",
                    vals![token_id],
                )
                .unchecked(),
            ])
            .await?;
        Ok(())
    }

    /// Atomically revokes an active access token (and its refresh families and
    /// uncollected device grants) and commits its `topology_plans` row in one
    /// checked SQL batch (`CTL-2`, `CTL-5`, `IAM-33`).
    ///
    /// # Errors
    ///
    /// Returns an error when the plan commit predicates fail, the token is no
    /// longer active, or on database failure.
    pub async fn revoke_token_with_plan(
        &self,
        token_id: &str,
        commit: &AtomicPlanCommit<'_>,
    ) -> Result<()> {
        let now = commit.applied_at;
        self.backend
            .checked_batch(&[
                Self::atomic_commit_topology_plan_statement(commit)?,
                Statement::new(
                    "UPDATE tokens SET revoked_at = ?2
                      WHERE id = ?1 AND revoked_at IS NULL AND rotated_at IS NULL
                        AND (expires_at IS NULL OR expires_at > ?2)",
                    vals![token_id, now],
                )
                .expecting(1),
                Statement::new(
                    "UPDATE refresh_token_families SET revoked_at = ?2
                      WHERE token_id = ?1 AND revoked_at IS NULL",
                    vals![token_id, now],
                )
                .unchecked(),
                Statement::new(
                    "UPDATE device_codes SET denied = 1
                      WHERE issued_token_id = ?1 AND delivered_at IS NULL AND denied = 0",
                    vals![token_id],
                )
                .unchecked(),
            ])
            .await
    }

    /// Returns the immutable lifecycle revision of an access-token generation.
    ///
    /// The revision is `active`, `rotated`, or `retired`; `None` means the
    /// stable token id does not exist. Callers use this value as an exact
    /// plan/apply compare-and-swap precondition without exposing credential
    /// material.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed stored values.
    pub async fn token_lifecycle_version(&self, token_id: &str) -> Result<Option<String>> {
        Ok(self
            .token_scope_and_lifecycle(token_id)
            .await?
            .map(|(_, lifecycle)| lifecycle))
    }

    /// Returns the exact authorization scope and lifecycle revision for one token.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed stored values.
    pub async fn token_scope_and_lifecycle(
        &self,
        token_id: &str,
    ) -> Result<Option<(String, String)>> {
        let row = self
            .backend
            .query_opt(
                "SELECT scope_key, revoked_at, rotated_at FROM tokens WHERE id = ?1",
                &vals![token_id],
            )
            .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let scope: String = row.get(0)?;
        let revoked_at: Option<i64> = row.get(1)?;
        let rotated_at: Option<i64> = row.get(2)?;
        let lifecycle = if revoked_at.is_some() {
            "retired"
        } else if rotated_at.is_some() {
            "rotated"
        } else {
            "active"
        };
        Ok(Some((scope, lifecycle.to_string())))
    }

    /// Rotate a token: revoke the old one and mint a replacement with the
    /// same owner, scope, permissions, comment, and expiry.
    ///
    /// The old secret keeps validating for `ROTATION_GRACE_SECS` after
    /// rotation (its `revoked_at` is stamped now, and
    /// [`Database::validate_token`] honors the grace window) so in-flight
    /// clients are not cut off mid-request. Returns `(new_id, new_secret)`,
    /// or `Ok(None)` when the id is unknown or already revoked.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or a malformed stored row.
    pub async fn rotate_token(&self, token_id: &str) -> Result<Option<(String, String)>> {
        let now = unix_now();
        // Read the live token first; the checked batch below then proves that
        // this exact incarnation is still rotatable and that its stable
        // authorization scope is still live before it mints the replacement.
        // A concurrent rotation, revocation, or organization deletion makes
        // one of those checks affect zero rows and rolls the whole batch back.
        let Some(old) = self
            .backend
            .query_opt(
                "SELECT owner_kind, owner_id, scope_key, permissions, comment, expires_at, owner_incarnation
             FROM tokens WHERE id = ?1 AND revoked_at IS NULL",
                &vals![token_id],
            )
            .await?
        else {
            return Ok(None);
        };
        let owner_kind: String = old.get(0)?;
        let owner_id: i64 = old.get(1)?;
        let scope: String = old.get(2)?;
        let perms_json: String = old.get(3)?;
        let comment: Option<String> = old.get(4)?;
        let expires_at: Option<i64> = old.get(5)?;
        let Some(kind) = aos_hub_model::domain::PrincipalKind::parse(&owner_kind) else {
            return Ok(None);
        };
        let owner = aos_hub_model::domain::Principal { kind, id: owner_id };
        let Some(owner_incarnation) = old.get::<Option<String>>(6)? else {
            return Ok(None);
        };
        if self.principal_incarnation(owner).await?.as_ref() != Some(&owner_incarnation) {
            return Ok(None);
        }
        if !self.principal_is_live(&owner_kind, owner_id).await? {
            return Ok(None);
        }
        let guard_versions = self.scope_guard_versions(&scope).await?;
        let Some(context) = self.authorization_context(&scope).await? else {
            return Ok(None);
        };
        let grants = self.effective_scopes(owner).await?;
        let permissions = parse_permission_names(&perms_json);
        if permissions.is_empty()
            || permissions.iter().any(|permission| {
                !aos_hub_model::domain::iam::allow(&grants, *permission, &context)
            })
        {
            return Ok(None);
        }
        let (secret, hash) = aos_hub_model::auth::token::generate_token();
        let new_id = uuid::Uuid::new_v4().to_string();
        let mut insert_sql = String::from(
            "INSERT INTO tokens
                 (id, hash, owner_kind, owner_id, scope_key, permissions, comment, created_at,
                  expires_at, revoked_at, last_used_at, owner_incarnation)
                 SELECT ?1, ?2, ?3, ?4, a.scope_key, ?6, ?7, ?8, ?9, NULL, NULL, ?10
                 FROM authorization_scopes a LEFT JOIN orgs o ON o.id = a.org_id
                 WHERE a.scope_key = ?5 AND a.retired_at IS NULL
                   AND (a.org_id IS NULL OR o.deleted_at IS NULL)
                   AND ((?3 = 'user' AND EXISTS (
                          SELECT 1 FROM users u WHERE u.id = ?4 AND u.deleted_at IS NULL AND u.principal_incarnation = ?10))
                     OR (?3 = 'service_account' AND EXISTS (
                          SELECT 1 FROM service_accounts s
                          JOIN orgs owner_org ON owner_org.id = s.org_id
                           WHERE s.id = ?4 AND owner_org.deleted_at IS NULL AND s.principal_incarnation = ?10)))",
        );
        let mut insert_params = vals![
            new_id,
            hash,
            owner_kind,
            owner_id,
            scope,
            perms_json,
            comment,
            now,
            expires_at,
            owner_incarnation
        ]
        .to_vec();
        append_guard_version_predicates(
            &mut insert_sql,
            &mut insert_params,
            &scope,
            &guard_versions,
            "a",
        )?;
        self.backend
            .checked_batch(&[
                Statement::new(
                    "UPDATE tokens SET rotated_at = ?2
                     WHERE id = ?1 AND revoked_at IS NULL AND rotated_at IS NULL
                       AND owner_incarnation = ?3",
                    vals![token_id, now, owner_incarnation].to_vec(),
                )
                .expecting(1),
                Statement::new(insert_sql, insert_params).expecting(1),
            ])
            .await?;
        Ok(Some((new_id, secret)))
    }

    /// Rotates one OAuth refresh credential and returns a fresh credential pair.
    ///
    /// Refresh credentials are single-use. Presenting a consumed credential
    /// revokes its complete family, preventing an attacker and the legitimate
    /// client from racing indefinitely after credential theft.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed stored credential
    /// metadata.
    pub async fn rotate_refresh_token(&self, secret: &str) -> Result<RefreshTokenResult> {
        let hash = aos_hub_model::auth::token::sha256_hex(secret);
        let now = unix_now();
        let row = self
            .backend
            .query_opt(
                "SELECT refresh.family_id, refresh.expires_at, refresh.consumed_at,
                        family.token_id, family.absolute_expires_at, family.revoked_at
                 FROM refresh_tokens refresh
                 JOIN refresh_token_families family ON family.id = refresh.family_id
                 WHERE refresh.hash = ?1",
                &vals![hash],
            )
            .await
            .context("loading OAuth refresh credential")?;
        let Some(row) = row else {
            return Ok(RefreshTokenResult::Invalid);
        };
        let family_id: String = row.get(0)?;
        let expires_at: i64 = row.get(1)?;
        let consumed_at: Option<i64> = row.get(2)?;
        let token_id: String = row.get(3)?;
        let absolute_expires_at: i64 = row.get(4)?;
        let revoked_at: Option<i64> = row.get(5)?;
        // Match `Hub.Iam.Refresh.outcome`: a revoked family always returns
        // `Invalid` before reuse detection runs.
        if revoked_at.is_some() {
            return Ok(RefreshTokenResult::Invalid);
        }
        if consumed_at.is_some() {
            self.revoke_refresh_family(&family_id, now).await?;
            return Ok(RefreshTokenResult::Reused);
        }
        if expires_at <= now || absolute_expires_at <= now {
            return Ok(RefreshTokenResult::Invalid);
        }
        let Some(auth) = self.live_token_auth_by_id(&token_id, false).await? else {
            self.revoke_refresh_family(&family_id, now).await?;
            return Ok(RefreshTokenResult::Invalid);
        };

        let (refresh_token, refresh_hash) = aos_hub_model::auth::token::generate_refresh_token();
        let next_expires_at = (now + aos_hub_model::auth::token::REFRESH_TOKEN_IDLE_TTL_SECS)
            .min(absolute_expires_at);
        let rotation_grace_cutoff = now.saturating_sub(ROTATION_GRACE_SECS);
        let rotated = self
            .backend
            .checked_batch(&[
                Statement::new(
                    "UPDATE refresh_tokens SET consumed_at = ?2
                     WHERE hash = ?1 AND consumed_at IS NULL AND expires_at > ?2",
                    vals![hash, now],
                )
                .expecting(1),
                Statement::new(
                    "INSERT INTO refresh_tokens
                     (hash, family_id, created_at, expires_at, consumed_at)
                     VALUES (?1, ?2, ?3, ?4, NULL)",
                    vals![refresh_hash, family_id, now, next_expires_at],
                )
                .expecting(1),
                Statement::new(
                    "UPDATE refresh_token_families SET last_used_at = ?2
                     WHERE id = ?1 AND token_id = ?4
                       AND revoked_at IS NULL AND absolute_expires_at > ?2
                       AND EXISTS (
                         SELECT 1 FROM tokens t
                         JOIN authorization_scopes a ON a.scope_key = t.scope_key
                         LEFT JOIN orgs o ON o.id = a.org_id
                          WHERE t.id = ?4
                            AND t.revoked_at IS NULL
                            AND (t.expires_at IS NULL OR t.expires_at > ?2)
                            AND (t.rotated_at IS NULL OR t.rotated_at > ?3)
                            AND a.retired_at IS NULL
                            AND (a.org_id IS NULL OR o.deleted_at IS NULL)
                            AND ((t.owner_kind = 'user' AND EXISTS (
                                   SELECT 1 FROM users u
                                    WHERE u.id = t.owner_id AND u.deleted_at IS NULL
                                      AND u.principal_incarnation = t.owner_incarnation))
                              OR (t.owner_kind = 'service_account' AND EXISTS (
                                   SELECT 1 FROM service_accounts s
                                   JOIN orgs owner_org ON owner_org.id = s.org_id
                                    WHERE s.id = t.owner_id AND owner_org.deleted_at IS NULL
                                      AND s.principal_incarnation = t.owner_incarnation))))",
                    vals![family_id, now, rotation_grace_cutoff, token_id],
                )
                .expecting(1),
            ])
            .await;
        match rotated {
            Ok(()) => Ok(RefreshTokenResult::Rotated(DeviceTokenGrant {
                auth,
                refresh_token,
                refresh_expires_in: next_expires_at - now,
            })),
            Err(error) => {
                let family_revoked = self
                    .backend
                    .query_opt(
                        "SELECT revoked_at FROM refresh_token_families WHERE id = ?1",
                        &vals![family_id],
                    )
                    .await?
                    .and_then(|row| row.get::<Option<i64>>(0).ok())
                    .flatten()
                    .is_some();
                if family_revoked {
                    return Ok(RefreshTokenResult::Invalid);
                }
                let consumed = self
                    .backend
                    .query_opt(
                        "SELECT consumed_at FROM refresh_tokens WHERE hash = ?1",
                        &vals![aos_hub_model::auth::token::sha256_hex(secret)],
                    )
                    .await?
                    .and_then(|row| row.get::<Option<i64>>(0).ok())
                    .flatten()
                    .is_some();
                if consumed {
                    self.revoke_refresh_family(&family_id, now).await?;
                    return Ok(RefreshTokenResult::Reused);
                }
                if self
                    .live_token_auth_by_id(&token_id, false)
                    .await?
                    .is_none()
                {
                    self.revoke_refresh_family(&family_id, now).await?;
                    Ok(RefreshTokenResult::Invalid)
                } else {
                    Err(error)
                }
            }
        }
    }

    /// Revokes the refresh-token family containing `secret`.
    ///
    /// Returns `false` for an unknown credential and `true` when the family is
    /// known, including an already-revoked family.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn revoke_refresh_token(&self, secret: &str) -> Result<bool> {
        let hash = aos_hub_model::auth::token::sha256_hex(secret);
        let row = self
            .backend
            .query_opt(
                "SELECT family_id FROM refresh_tokens WHERE hash = ?1",
                &vals![hash],
            )
            .await?;
        let Some(row) = row else {
            return Ok(false);
        };
        let family_id: String = row.get(0)?;
        self.revoke_refresh_family(&family_id, unix_now()).await?;
        Ok(true)
    }

    // -- auth: device authorization (RFC 8628) ------------------------------

    /// Start a device-authorization grant, storing only secret hashes.
    ///
    /// Returns `(device_code_secret, user_code, expires_in_secs)`: the
    /// device code is the long secret the CLI polls with, the `user_code`
    /// is the short string the human types into `/activate`. `scope` and
    /// `permissions` record what the CLI *requested*; approval clamps them
    /// to the approver's grants.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure, including a `user_code`
    /// collision.
    pub async fn start_device_authorization(
        &self,
        scope: &str,
        permissions: &[aos_hub_model::domain::Permission],
    ) -> Result<(String, String, i64)> {
        if !aos_hub_model::domain::Scope::is_canonical(scope) {
            bail!("invalid stable authorization scope");
        }
        self.require_not_restore_quarantined().await?;
        let secret = aos_hub_model::auth::device::new_device_code();
        let hash = aos_hub_model::auth::token::sha256_hex(&secret);
        let user_code = aos_hub_model::auth::device::new_user_code();
        let now = unix_now();
        let ttl = aos_hub_model::auth::device::DEVICE_CODE_TTL_SECS;
        let perms_json = serde_json::to_string(&permission_names(permissions))?;
        let affected = self
            .backend
            .execute(
                "INSERT INTO device_codes
             (device_code_hash, user_code, scope_key, permissions, created_at, expires_at,
              approved_by_user, denied, issued_token_id)
             SELECT ?1, ?2, a.scope_key, ?4, ?5, ?6, NULL, 0, NULL
             FROM authorization_scopes a LEFT JOIN orgs o ON o.id = a.org_id
             WHERE a.scope_key = ?3 AND a.retired_at IS NULL
               AND (a.org_id IS NULL OR o.deleted_at IS NULL)",
                &vals![
                    hash,
                    user_code,
                    aos_hub_model::domain::Scope::parse(scope).as_str(),
                    perms_json,
                    now,
                    now + ttl,
                ],
            )
            .await?;
        if affected != 1 {
            bail!("device scope does not identify a live authorization scope");
        }
        Ok((secret, user_code, ttl))
    }

    /// Approve a device grant by its `user_code`, minting a token owned by
    /// `approver` and clamped to the approver's current live grants.
    ///
    /// The requested scope is clamped to the smallest scope the approver
    /// may grant (if the approver holds no grant covering it, the request
    /// is denied), and the requested permissions are intersected with what
    /// the approver actually holds at that scope. The minted token reuses the
    /// device-code secret as its bearer secret, so no recoverable token secret
    /// is persisted for [`Database::poll_device`].
    /// Returns `Ok(false)` when the `user_code` is unknown, already
    /// resolved (approved or denied), or expired.
    ///
    /// # Atomicity
    ///
    /// The claim, token mint, and token-id link happen inside one transaction.
    /// The grant is claimed by a conditional
    /// `UPDATE … WHERE approved_by_user IS NULL AND denied = 0 AND
    /// expires_at > ?` stamping `approved_by_user`; the mint proceeds only
    /// when that update touches exactly one row. Two concurrent approvals of
    /// the same `user_code` therefore cannot both mint — the loser's
    /// conditional claim stamps zero rows and it returns `Ok(false)` without
    /// minting, so no orphaned-but-live provisioning token is ever issued
    /// (the failure mode this method was hardened against). This mirrors the
    /// claim-then-act idiom of [`Database::consume_magic_link`] and
    /// [`Database::deny_device`].
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn approve_device(
        &self,
        user_code: &str,
        approver: aos_hub_model::domain::Principal,
        _approver_grants: &[(aos_hub_model::domain::Scope, aos_hub_model::domain::Role)],
    ) -> Result<bool> {
        let now = unix_now();
        if !self
            .principal_is_live(approver.kind.as_str(), approver.id)
            .await?
        {
            return Ok(false);
        }
        let owner_incarnation = self.ensure_principal_incarnation(approver).await?;
        let Some(row) = self
            .backend
            .query_opt(
                "SELECT scope_key, permissions FROM device_codes
                  WHERE user_code = ?1 AND approved_by_user IS NULL
                    AND denied = 0 AND expires_at > ?2",
                &vals![user_code, now],
            )
            .await?
        else {
            return Ok(false);
        };
        let scope: String = row.get(0)?;
        let perms_json: String = row.get(1)?;
        let requested_scope = aos_hub_model::domain::Scope::parse(&scope);
        let guard_versions = self.scope_guard_versions(requested_scope.as_str()).await?;
        let requested_context = self
            .authorization_context(requested_scope.as_str())
            .await?
            .context("device code references a missing authorization scope")?;
        let requested = parse_permission_names(&perms_json);
        let current_grants = self.effective_scopes(approver).await?;
        // Clamp: keep only requested permissions the approver may actually
        // grant at the requested scope (downward inheritance via `allow`).
        let granted: Vec<aos_hub_model::domain::Permission> = requested
            .into_iter()
            .filter(|perm| {
                aos_hub_model::domain::iam::allow(&current_grants, *perm, &requested_context)
            })
            .collect();
        if granted.is_empty() {
            return Ok(false);
        }
        let token_id = uuid::Uuid::new_v4().to_string();
        let perms_out = serde_json::to_string(&permission_names(&granted))?;
        // This token is the durable authority behind short-lived access JWTs
        // and refresh-token families. Discard its generated plaintext so the
        // one-time device code can never be replayed as an ordinary bearer.
        let (_discarded_secret, authority_hash) = aos_hub_model::auth::token::generate_token();
        let mut insert_sql = String::from(
            "INSERT INTO tokens
                 (id, hash, owner_kind, owner_id, scope_key, permissions, comment, created_at,
                  expires_at, revoked_at, last_used_at, owner_incarnation)
                 SELECT ?1, ?8, ?2, ?3, a.scope_key, ?5,
                        'OAuth device authorization', ?6, ?9, NULL, NULL, ?10
                 FROM device_codes device
                 JOIN authorization_scopes a ON a.scope_key = ?4
                 LEFT JOIN orgs o ON o.id = a.org_id
                 WHERE a.retired_at IS NULL
                   AND (a.org_id IS NULL OR o.deleted_at IS NULL)
                   AND device.user_code = ?7 AND device.approved_by_user = ?3
                   AND device.expires_at > ?6
                   AND ((?2 = 'user' AND EXISTS (
                          SELECT 1 FROM users u WHERE u.id = ?3 AND u.deleted_at IS NULL AND u.principal_incarnation = ?10))
                     OR (?2 = 'service_account' AND EXISTS (
                          SELECT 1 FROM service_accounts s
                          JOIN orgs owner_org ON owner_org.id = s.org_id
                           WHERE s.id = ?3 AND owner_org.deleted_at IS NULL AND s.principal_incarnation = ?10)))",
        );
        let mut insert_params = vals![
            token_id,
            approver.kind.as_str(),
            approver.id,
            requested_scope.as_str(),
            perms_out,
            now,
            user_code,
            authority_hash,
            now + aos_hub_model::auth::token::REFRESH_TOKEN_ABSOLUTE_TTL_SECS,
            owner_incarnation,
        ]
        .to_vec();
        append_guard_version_predicates(
            &mut insert_sql,
            &mut insert_params,
            requested_scope.as_str(),
            &guard_versions,
            "a",
        )?;
        self.backend
            .checked_batch(&[
                Statement::new(
                    "UPDATE device_codes SET approved_by_user = ?2
                      WHERE user_code = ?1 AND approved_by_user IS NULL AND denied = 0
                        AND expires_at > ?3",
                    vals![user_code, approver.id, now],
                )
                .expecting(1),
                Statement::new(insert_sql, insert_params).expecting(1),
                Statement::new(
                    "UPDATE device_codes SET issued_token_id = ?2
                 WHERE user_code = ?1 AND approved_by_user = ?3
                   AND issued_token_id IS NULL",
                    vals![user_code, token_id, approver.id].to_vec(),
                )
                .expecting(1),
            ])
            .await?;
        Ok(true)
    }

    /// Deny a device grant by its `user_code`, including withdrawing an
    /// approval that has not yet been collected by [`Database::poll_device`].
    ///
    /// Atomically marks `denied = 1` when `delivered_at IS NULL AND denied = 0`
    /// and revokes any uncollected backing token (and refresh families) already
    /// minted for this device code. Returns `Ok(false)` when the code is
    /// unknown, already denied, or already collected.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn deny_device(&self, user_code: &str) -> Result<bool> {
        let now = unix_now();
        let result = self
            .backend
            .checked_batch(&[
                Statement::new(
                    "UPDATE device_codes SET denied = 1
                      WHERE user_code = ?1 AND delivered_at IS NULL AND denied = 0",
                    vals![user_code],
                )
                .expecting(1),
                Statement::new(
                    "UPDATE tokens SET revoked_at = ?2
                      WHERE revoked_at IS NULL
                        AND id IN (
                          SELECT issued_token_id FROM device_codes
                           WHERE user_code = ?1 AND issued_token_id IS NOT NULL
                        )",
                    vals![user_code, now],
                )
                .unchecked(),
                Statement::new(
                    "UPDATE refresh_token_families SET revoked_at = ?2
                      WHERE revoked_at IS NULL
                        AND token_id IN (
                          SELECT issued_token_id FROM device_codes
                           WHERE user_code = ?1 AND issued_token_id IS NOT NULL
                        )",
                    vals![user_code, now],
                )
                .unchecked(),
            ])
            .await;
        match result {
            Ok(()) => Ok(true),
            Err(error) => {
                let still_deniable = self
                    .backend
                    .query_opt(
                        "SELECT 1 FROM device_codes
                          WHERE user_code = ?1 AND delivered_at IS NULL AND denied = 0",
                        &vals![user_code],
                    )
                    .await?
                    .is_some();
                if still_deniable {
                    Err(error)
                } else {
                    Ok(false)
                }
            }
        }
    }

    /// Poll a device grant by its device-code secret.
    ///
    /// Returns [`DevicePollResult::Pending`] while the user has neither
    /// approved nor denied, [`DevicePollResult::SlowDown`] when the caller
    /// polls faster than the advertised interval, [`DevicePollResult::Denied`]
    /// or [`DevicePollResult::Expired`] for terminal failures, and
    /// [`DevicePollResult::Approved`] with a live token identity and new
    /// rotating refresh credential after approval.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn poll_device(&self, device_code_secret: &str) -> Result<DevicePollResult> {
        let hash = aos_hub_model::auth::token::sha256_hex(device_code_secret);
        let row = self
            .backend
            .query_opt(
                "SELECT denied, approved_by_user, expires_at, delivered_at, issued_token_id,
                        last_polled_at
                 FROM device_codes WHERE device_code_hash = ?1",
                &vals![hash],
            )
            .await
            .context("loading device code for poll")?;
        let Some(row) = row else {
            return Ok(DevicePollResult::Expired);
        };
        let denied: i64 = row.get(0)?;
        let approved_by: Option<i64> = row.get(1)?;
        let expires_at: i64 = row.get(2)?;
        let delivered_at: Option<i64> = row.get(3)?;
        let issued_token_id: Option<String> = row.get(4)?;
        let last_polled_at: Option<i64> = row.get(5)?;
        let now = unix_now();
        if expires_at <= now || delivered_at.is_some() {
            return Ok(DevicePollResult::Expired);
        }
        if last_polled_at.is_some_and(|last| now.saturating_sub(last) < 5) {
            return Ok(DevicePollResult::SlowDown);
        }
        if denied != 0 {
            return Ok(DevicePollResult::Denied);
        }
        if approved_by.is_none() || issued_token_id.is_none() {
            self.backend
                .execute(
                    "UPDATE device_codes SET last_polled_at = ?2
                     WHERE device_code_hash = ?1 AND delivered_at IS NULL",
                    &vals![hash, now],
                )
                .await?;
            return Ok(DevicePollResult::Pending);
        }
        let token_id = issued_token_id.context("approved device has no token id")?;
        let Some(scope_row) = self
            .backend
            .query_opt(
                "SELECT scope_key FROM tokens WHERE id = ?1",
                &vals![token_id],
            )
            .await?
        else {
            return Ok(DevicePollResult::Expired);
        };
        let token_scope: String = scope_row.get(0)?;
        // Snapshot ancestor guard versions BEFORE evaluating live token
        // authority so any concurrent membership revocation or scope change
        // invalidates the committing delivery batch (`IAM-34`).
        for attempt in 0..2 {
            let guard_versions = self.scope_guard_versions(&token_scope).await?;
            let Some(auth) = self.live_token_auth_by_id(&token_id, false).await? else {
                return Ok(DevicePollResult::Expired);
            };
            match self
                .deliver_device_token_fenced(
                    &hash,
                    &token_id,
                    &token_scope,
                    &guard_versions,
                    auth,
                    now,
                )
                .await
            {
                Ok(grant) => return Ok(DevicePollResult::Approved(grant)),
                Err(error) => {
                    let state = self
                        .backend
                        .query_opt(
                            "SELECT denied, delivered_at, expires_at FROM device_codes
                              WHERE device_code_hash = ?1",
                            &vals![hash],
                        )
                        .await?;
                    if let Some(row) = state {
                        let denied: i64 = row.get(0)?;
                        let delivered_at: Option<i64> = row.get(1)?;
                        let expires_at: i64 = row.get(2)?;
                        if denied != 0 {
                            return Ok(DevicePollResult::Denied);
                        }
                        if delivered_at.is_some()
                            || expires_at <= now
                            || self
                                .live_token_auth_by_id(&token_id, false)
                                .await?
                                .is_none()
                        {
                            return Ok(DevicePollResult::Expired);
                        }
                        // If an ancestor guard version bumped concurrently,
                        // re-evaluate live token authority once before failing.
                        let current_versions = self.scope_guard_versions(&token_scope).await?;
                        if attempt == 0 && current_versions != guard_versions {
                            continue;
                        }
                    }
                    return Err(error);
                }
            }
        }
        Ok(DevicePollResult::Expired)
    }

    /// Atomically delivers an approved device token while fencing on the
    /// ancestor `owner_guard_version` snapshot read prior to live-authority
    /// evaluation.
    pub(in crate::db) async fn deliver_device_token_fenced(
        &self,
        device_code_hash: &str,
        token_id: &str,
        token_scope: &str,
        guard_versions: &[(String, i64)],
        auth: TokenAuth,
        now: i64,
    ) -> Result<DeviceTokenGrant> {
        let family_id = uuid::Uuid::new_v4().to_string();
        let (refresh_token, refresh_hash) = aos_hub_model::auth::token::generate_refresh_token();
        let absolute_expires_at = now + aos_hub_model::auth::token::REFRESH_TOKEN_ABSOLUTE_TTL_SECS;
        let refresh_expires_at = now + aos_hub_model::auth::token::REFRESH_TOKEN_IDLE_TTL_SECS;
        let rotation_grace_cutoff = now.saturating_sub(ROTATION_GRACE_SECS);
        let mut update_sql = String::from(
            "UPDATE device_codes SET delivered_at = ?2, last_polled_at = ?2
             WHERE device_code_hash = ?1
               AND denied = 0
               AND delivered_at IS NULL
               AND expires_at > ?2
               AND approved_by_user IS NOT NULL
               AND issued_token_id = ?3
               AND EXISTS (
                 SELECT 1 FROM tokens t
                 JOIN authorization_scopes a ON a.scope_key = t.scope_key
                 LEFT JOIN orgs o ON o.id = a.org_id
                  WHERE t.id = ?3
                    AND t.revoked_at IS NULL
                    AND (t.expires_at IS NULL OR t.expires_at > ?2)
                    AND (t.rotated_at IS NULL OR t.rotated_at > ?4)
                    AND a.retired_at IS NULL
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
        );
        let mut update_params =
            vals![device_code_hash, now, token_id, rotation_grace_cutoff].to_vec();
        append_guard_version_predicates(
            &mut update_sql,
            &mut update_params,
            token_scope,
            guard_versions,
            "a",
        )?;
        update_sql.push(')');
        self.backend
            .checked_batch(&[
                Statement::new(update_sql, update_params).expecting(1),
                Statement::new(
                    "INSERT INTO refresh_token_families
                     (id, token_id, created_at, last_used_at, absolute_expires_at, revoked_at)
                     VALUES (?1, ?2, ?3, ?3, ?4, NULL)",
                    vals![family_id, token_id, now, absolute_expires_at],
                )
                .expecting(1),
                Statement::new(
                    "INSERT INTO refresh_tokens
                     (hash, family_id, created_at, expires_at, consumed_at)
                     VALUES (?1, ?2, ?3, ?4, NULL)",
                    vals![refresh_hash, family_id, now, refresh_expires_at],
                )
                .expecting(1),
            ])
            .await?;
        Ok(DeviceTokenGrant {
            auth,
            refresh_token,
            refresh_expires_in: refresh_expires_at - now,
        })
    }
}

fn append_guard_version_predicates(
    sql: &mut String,
    params: &mut Vec<crate::value::Value>,
    scope: &str,
    guard_versions: &[(String, i64)],
    target_alias: &str,
) -> Result<()> {
    let Some((target_scope, target_version)) = guard_versions.first() else {
        bail!("authorization scope guard versions are unavailable for '{scope}'");
    };
    if target_scope != scope {
        bail!("authorization scope guard versions do not match target scope '{scope}'");
    }
    let version_param = params.len() + 1;
    params.push(crate::value::Value::Int(*target_version));
    sql.push_str(&format!(
        " AND {target_alias}.owner_guard_version = ?{version_param}"
    ));
    for (ancestor_scope, ancestor_version) in &guard_versions[1..] {
        let scope_param = params.len() + 1;
        params.push(crate::value::Value::Text(ancestor_scope.clone()));
        let ver_param = params.len() + 1;
        params.push(crate::value::Value::Int(*ancestor_version));
        sql.push_str(&format!(
            " AND EXISTS (SELECT 1 FROM authorization_scopes g \
             WHERE g.scope_key = ?{scope_param} AND g.retired_at IS NULL \
               AND g.owner_guard_version = ?{ver_param})"
        ));
    }
    Ok(())
}
