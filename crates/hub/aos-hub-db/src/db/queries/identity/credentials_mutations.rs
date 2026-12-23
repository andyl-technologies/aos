//! Credentials mutations in the identity capability.

use super::*;

/// Largest number of expired OIDC flows removed by one maintenance pass.
const MAX_OIDC_FLOW_PRUNE_BATCH: i64 = 1_000;

impl Database {
    // -- auth: passwords (migration v18) -------------------------------------

    /// Set (or replace) a user's password hash.
    ///
    /// `password_hash` is an Argon2id PHC string from
    /// [`aos_hub_model::auth::password::hash_password`] — never a plaintext password.
    /// Overwriting an existing hash is how a password change is recorded; a
    /// later `NULL` (not exposed here) would clear it. Targets only a
    /// non-deleted user.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn set_user_password(&self, user_id: i64, password_hash: &str) -> Result<()> {
        self.backend
            .execute(
                "UPDATE users SET password_hash = ?2 WHERE id = ?1 AND deleted_at IS NULL",
                &vals![user_id, password_hash],
            )
            .await?;
        Ok(())
    }

    /// Looks up a verified mailbox owner's id and stored password hash for login.
    ///
    /// Returns `Ok(Some((user_id, phc)))` only when a non-deleted user exists
    /// for `email` **and** has a password set; returns `Ok(None)` when no such
    /// mailbox owner exists or the user has no password (`password_hash IS NULL`).
    /// The caller verifies `phc` with
    /// [`aos_hub_model::auth::password::verify_password`] and must surface the same
    /// generic "invalid email or password" outcome for both the `None` and the
    /// wrong-password cases, so the password login path never reveals whether
    /// an email is registered.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn user_for_password(&self, email: &str) -> Result<Option<(i64, String)>> {
        let row = self
            .backend
            .query_opt(
                "SELECT u.id, u.password_hash FROM user_mailboxes mailbox
                 JOIN users u ON u.id = mailbox.user_id
                 WHERE mailbox.email = ?1 AND u.deleted_at IS NULL
                   AND u.password_hash IS NOT NULL",
                &vals![email],
            )
            .await
            .context("loading user for password login")?;
        let Some(row) = row else {
            return Ok(None);
        };
        let user_id: i64 = row.get(0)?;
        let hash: String = row.get(1)?;
        Ok(Some((user_id, hash)))
    }

    /// Report whether a non-deleted user has a password set.
    ///
    /// Used by the account page to show whether a password is currently
    /// configured. Returns `Ok(false)` for an unknown or soft-deleted user, or
    /// a user whose `password_hash IS NULL`.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn user_has_password(&self, user_id: i64) -> Result<bool> {
        let row = self
            .backend
            .query_opt(
                "SELECT 1 FROM users
                 WHERE id = ?1 AND deleted_at IS NULL AND password_hash IS NOT NULL",
                &vals![user_id],
            )
            .await
            .context("checking whether user has a password")?;
        Ok(row.is_some())
    }

    // -- auth: magic links --------------------------------------------------

    /// Create a single-use email magic link, returning the link secret.
    ///
    /// Only the SHA-256 hash is stored; the link expires in
    /// [`aos_hub_model::auth::magic::MAGIC_LINK_TTL_SECS`].
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn create_magic_link(&self, email: &str) -> Result<String> {
        let secret = aos_hub_model::auth::magic::new_magic_secret();
        let hash = aos_hub_model::auth::token::sha256_hex(&secret);
        let now = unix_now();
        self.backend
            .execute(
                "INSERT INTO magic_links (token_hash, email, created_at, expires_at, consumed_at)
             VALUES (?1, ?2, ?3, ?4, NULL)",
                &vals![
                    hash,
                    email,
                    now,
                    now + aos_hub_model::auth::magic::MAGIC_LINK_TTL_SECS
                ],
            )
            .await?;
        Ok(secret)
    }

    /// Consume a magic link by its secret, returning the bound email once.
    ///
    /// Succeeds only for a link that is unexpired and not already consumed;
    /// on success it stamps `consumed_at` so the same secret cannot be used
    /// twice. Returns `Ok(None)` for unknown, expired, or replayed links.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn consume_magic_link(&self, secret: &str) -> Result<Option<String>> {
        let hash = aos_hub_model::auth::token::sha256_hex(secret);
        let now = unix_now();
        // Claim-then-read: the conditional UPDATE is the single-use gate, so
        // two concurrent consumptions of the same link cannot both succeed
        // (the second stamps zero rows). On sqlite/postgres a single
        // `UPDATE … RETURNING email` ties the claim to the email atomically;
        // MySQL has no `UPDATE … RETURNING`, so a transactional
        // select-claim-then-read preserves the same single-use guarantee.
        if self.dialect() == Dialect::Mysql {
            // MySQL lacks `UPDATE … RETURNING`; the conditional UPDATE is still
            // the single-use claim gate (a replay stamps zero rows), so the
            // follow-up read only fires — and only returns an email — when this
            // call won the claim.
            let claimed = self
                .backend
                .execute(
                    "UPDATE magic_links SET consumed_at = ?2
                     WHERE token_hash = ?1 AND consumed_at IS NULL AND expires_at > ?2",
                    &vals![hash, now],
                )
                .await
                .context("consuming magic link by hash")?;
            if claimed == 0 {
                return Ok(None);
            }
            let email = self
                .backend
                .query_opt(
                    "SELECT email FROM magic_links WHERE token_hash = ?1",
                    &vals![hash],
                )
                .await?
                .map(|r| r.get(0))
                .transpose()?;
            return Ok(email);
        }
        let email: Option<String> = self
            .backend
            .query_opt(
                "UPDATE magic_links SET consumed_at = ?2
                 WHERE token_hash = ?1 AND consumed_at IS NULL AND expires_at > ?2
                 RETURNING email",
                &vals![hash, now],
            )
            .await
            .context("consuming magic link by hash")?
            .map(|row| row.get(0))
            .transpose()?;
        Ok(email)
    }

    // -- auth: per-org OIDC SSO ---------------------------------------------

    /// Seeds an org's OIDC identity-provider configuration for a test fixture.
    ///
    /// One IdP per org (the `org_id` primary key); re-calling overwrites the
    /// existing configuration and bumps `updated_at`. `client_secret_enc`
    /// must already be **sealed** by a [`aos_hub_model::auth::seal::SecretSealer`] —
    /// this method stores the value verbatim and never sees the plaintext.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure, including a foreign-key
    /// violation when `org_id` does not reference an org.
    #[cfg(any(test, feature = "test-fixtures"))]
    pub async fn upsert_idp_config(&self, config: &IdpConfigRecord) -> Result<()> {
        aos_hub_model::identity::validate_idp_config_record(config)?;
        let now = unix_now();
        self.backend
            .execute(
                "INSERT INTO org_idp_configs
             (org_id, issuer, authorization_endpoint, token_endpoint, jwks_uri,
              client_id, client_secret_enc, scopes, groups_claim, role_map_json,
              allow_jit, enforce_sso, default_role, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?14)
             ON CONFLICT(org_id) DO UPDATE SET
                 issuer = excluded.issuer,
                 authorization_endpoint = excluded.authorization_endpoint,
                 token_endpoint = excluded.token_endpoint,
                 jwks_uri = excluded.jwks_uri,
                 client_id = excluded.client_id,
                 client_secret_enc = excluded.client_secret_enc,
                 scopes = excluded.scopes,
                 groups_claim = excluded.groups_claim,
                 role_map_json = excluded.role_map_json,
                 allow_jit = excluded.allow_jit,
                 enforce_sso = excluded.enforce_sso,
                 default_role = excluded.default_role,
                 resource_version = org_idp_configs.resource_version + 1,
                 mutation_plan_id = NULL,
                 updated_at = excluded.updated_at",
                &vals![
                    config.org_id,
                    config.issuer,
                    config.authorization_endpoint,
                    config.token_endpoint,
                    config.jwks_uri,
                    config.client_id,
                    config.client_secret_enc,
                    config.scopes,
                    config.groups_claim,
                    config.role_map_json,
                    config.allow_jit,
                    config.enforce_sso,
                    config.default_role,
                    now,
                ],
            )
            .await?;
        Ok(())
    }

    /// Removes an identity-provider row while constructing a test fixture.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    #[cfg(any(test, feature = "test-fixtures"))]
    pub async fn delete_idp_config(&self, org_id: i64) -> Result<bool> {
        let n = self
            .backend
            .execute(
                "DELETE FROM org_idp_configs WHERE org_id = ?1",
                &vals![org_id],
            )
            .await?;
        Ok(n > 0)
    }

    /// Load an org's OIDC identity-provider configuration, if configured.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn idp_config(&self, org_id: i64) -> Result<Option<IdpConfigRecord>> {
        self.backend
            .query_opt(
                "SELECT org_id, issuer, authorization_endpoint, token_endpoint, jwks_uri,
                        client_id, client_secret_enc, scopes, groups_claim, role_map_json,
                        allow_jit, enforce_sso, default_role,
                        resource_version, incarnation_id, mutation_plan_id
                 FROM org_idp_configs WHERE org_id = ?1",
                &vals![org_id],
            )
            .await
            .context("loading idp config by org id")?
            .map(|row| row_to_idp_config(&row))
            .transpose()
    }

    /// Returns whether any organization has its own identity provider.
    ///
    /// The sign-in page uses this to offer single sign-on only where it exists.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn has_idp_config(&self) -> Result<bool> {
        let row = self
            .backend
            .query_opt("SELECT 1 FROM org_idp_configs LIMIT 1", &[])
            .await
            .context("checking for identity providers")?;
        Ok(row.is_some())
    }

    /// Lists all `org_idp_configs` rows carrying a sealed `client_secret_enc`.
    ///
    /// Returns `(org_id, client_secret_enc, resource_version)` tuples ordered by
    /// `org_id` for offline or online sealing-key rotation (`aos-hub re-seal`).
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn list_sealed_idp_secrets(&self) -> Result<Vec<(i64, String, i64)>> {
        let rows = self
            .backend
            .query(
                "SELECT org_id, client_secret_enc, resource_version
                 FROM org_idp_configs
                 WHERE client_secret_enc IS NOT NULL
                 ORDER BY org_id",
                &[],
            )
            .await
            .context("listing sealed org idp client secrets")?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push((row.get(0)?, row.get(1)?, row.get(2)?));
        }
        Ok(out)
    }

    /// Atomically updates one `org_idp_configs.client_secret_enc` row guarded by
    /// its expected `resource_version`.
    ///
    /// Returns `Ok(true)` when the row was updated or `Ok(false)` when a
    /// concurrent mutation already advanced `resource_version`.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn reseal_idp_secret(
        &self,
        org_id: i64,
        expected_resource_version: i64,
        sealed_secret: &str,
    ) -> Result<bool> {
        let now = unix_now();
        let updated = self
            .backend
            .execute(
                "UPDATE org_idp_configs
                 SET client_secret_enc = ?1,
                     resource_version = resource_version + 1,
                     updated_at = ?2
                 WHERE org_id = ?3 AND resource_version = ?4",
                &vals![sealed_secret, now, org_id, expected_resource_version],
            )
            .await
            .context("updating re-sealed org idp client secret")?;
        Ok(updated == 1)
    }

    /// Lists all live `invitations` rows carrying a sealed `secret_enc`.
    ///
    /// Only unaccepted, uncancelled, unexpired invitations are returned,
    /// ordered by `id`, matching [`Database::recoverable_invitation_sealed_secret`].
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn list_sealed_invitation_secrets(&self) -> Result<Vec<(i64, String)>> {
        let now = unix_now();
        let rows = self
            .backend
            .query(
                "SELECT id, secret_enc
                 FROM invitations
                 WHERE accepted_at IS NULL
                   AND cancelled_at IS NULL
                   AND expires_at > ?1
                   AND secret_enc IS NOT NULL
                 ORDER BY id",
                &vals![now],
            )
            .await
            .context("listing sealed invitation secrets")?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push((row.get(0)?, row.get(1)?));
        }
        Ok(out)
    }

    /// Atomically updates one live `invitations.secret_enc` row guarded by its
    /// expected ciphertext and live state.
    ///
    /// Returns `Ok(true)` when updated or `Ok(false)` if the invitation was
    /// accepted, cancelled, expired, pruned, or updated concurrently.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn reseal_invitation_secret(
        &self,
        invitation_id: i64,
        expected_sealed: &str,
        new_sealed: &str,
    ) -> Result<bool> {
        let now = unix_now();
        let updated = self
            .backend
            .execute(
                "UPDATE invitations
                 SET secret_enc = ?1
                 WHERE id = ?2
                   AND secret_enc = ?3
                   AND accepted_at IS NULL
                   AND cancelled_at IS NULL
                   AND expires_at > ?4",
                &vals![new_sealed, invitation_id, expected_sealed, now],
            )
            .await
            .context("updating re-sealed invitation secret")?;
        Ok(updated == 1)
    }

    /// Record an in-flight OIDC authorization-code request.
    ///
    /// Stores the opaque `state`, the verifier configuration, the `nonce` the
    /// id_token will be checked against, the PKCE `code_verifier`, and the
    /// browser-binding digest, with an `expires_at` `ttl_secs` from now. The
    /// row is consumed exactly once at
    /// the callback by [`Database::take_oidc_flow`].
    ///
    /// # Errors
    ///
    /// Returns an error on database failure, a `state` collision, or when the
    /// pending-flow limit for the organization or hub has been reached.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_oidc_flow(
        &self,
        state: &str,
        org_id: i64,
        verifier_id: &str,
        nonce: &str,
        code_verifier: &str,
        browser_binding_hash: &str,
        redirect_after: Option<&str>,
        ttl_secs: i64,
    ) -> Result<()> {
        let now = unix_now();
        self.backend
            .checked_batch(&[
                CheckedStatement::unchecked(
                    "UPDATE hub_schema_identity SET identity = identity WHERE identity = ?1",
                    vals![SCHEMA_IDENTITY],
                ),
                CheckedStatement::exact(
                    "INSERT INTO oidc_flows
             (state, org_id, verifier_id, nonce, code_verifier,
              browser_binding_hash, redirect_after, created_at, expires_at)
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9
             WHERE (SELECT COUNT(*) FROM oidc_flows
                    WHERE org_id = ?2 AND expires_at > ?8) < ?10
               AND (SELECT COUNT(*) FROM oidc_flows
                    WHERE expires_at > ?8) < ?11",
                    vals![
                        state,
                        org_id,
                        verifier_id,
                        nonce,
                        code_verifier,
                        browser_binding_hash,
                        redirect_after,
                        now,
                        now + ttl_secs,
                        MAX_PENDING_OIDC_FLOWS_PER_ORG,
                        MAX_PENDING_OIDC_FLOWS_TOTAL
                    ],
                    1,
                ),
            ])
            .await
            .context("staging OIDC flow within pending-flow limits")?;
        Ok(())
    }

    /// Removes a bounded batch of expired OIDC login flows.
    ///
    /// Rows are selected through the expiry index in oldest-first order. The
    /// nested selection remains portable to MySQL, which rejects deleting
    /// directly from a table referenced by the same statement's subquery.
    ///
    /// # Errors
    ///
    /// Returns an error when `limit` is outside `1..=1000` or on database
    /// failure.
    pub async fn prune_expired_oidc_flows(&self, now: i64, limit: i64) -> Result<u64> {
        anyhow::ensure!(
            (1..=MAX_OIDC_FLOW_PRUNE_BATCH).contains(&limit),
            "OIDC flow prune limit must be between 1 and {MAX_OIDC_FLOW_PRUNE_BATCH}"
        );

        let deleted = self
            .backend
            .execute(
                "DELETE FROM oidc_flows
                 WHERE state IN (
                   SELECT state FROM (
                     SELECT state FROM oidc_flows
                     WHERE expires_at <= ?1
                     ORDER BY expires_at, state
                     LIMIT ?2
                   ) AS expired_oidc_flows
                 )",
                &vals![now, limit],
            )
            .await?;
        Ok(deleted)
    }

    /// Consumes an OIDC flow by its `state` and browser-binding digest.
    ///
    /// Deletes the row and returns it in one statement (`DELETE … RETURNING`),
    /// so a replayed or forged `state` finds nothing — the single-use,
    /// CSRF-defeating gate. Returns `Ok(None)` for an unknown, mismatched,
    /// already-consumed, or expired flow. A mismatched digest leaves the row
    /// available for its initiating browser.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn take_oidc_flow(
        &self,
        state: &str,
        browser_binding_hash: &str,
    ) -> Result<Option<OidcFlowRecord>> {
        let now = unix_now();
        // sqlite/postgres do the delete-and-read in one `DELETE … RETURNING`;
        // MySQL lacks it, so select-then-delete inside a transaction keeps the
        // single-use, CSRF-defeating gate (the delete claims the state).
        let row: Option<OidcFlowRecord> = if self.dialect() == Dialect::Mysql {
            // MySQL lacks `DELETE … RETURNING`; read the row, then DELETE — the
            // DELETE is the single-use claim gate. Only return the row if the
            // DELETE affected a row, so a concurrent consumer that already
            // claimed the state gets `None` here.
            let selected = self
                .backend
                .query_opt(
                    "SELECT state, org_id, verifier_id, nonce, code_verifier, redirect_after, expires_at
                     FROM oidc_flows
                     WHERE state = ?1 AND browser_binding_hash = ?2",
                    &vals![state, browser_binding_hash],
                )
                .await?;
            if let Some(r) = selected {
                let claimed = self
                    .backend
                    .execute(
                        "DELETE FROM oidc_flows
                         WHERE state = ?1 AND browser_binding_hash = ?2",
                        &vals![state, browser_binding_hash],
                    )
                    .await?;
                if claimed > 0 {
                    Some(row_to_oidc_flow(&r)?)
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            self.backend
                .query_opt(
                    "DELETE FROM oidc_flows
                     WHERE state = ?1 AND browser_binding_hash = ?2
                     RETURNING state, org_id, verifier_id, nonce, code_verifier, redirect_after, expires_at",
                    &vals![state, browser_binding_hash],
                )
                .await
                .context("consuming oidc flow by state")?
                .map(|row| row_to_oidc_flow(&row))
                .transpose()?
        };
        // Even though the row is deleted, an expired flow must not authenticate.
        match row {
            Some(flow) if now < flow.expires_at => Ok(Some(flow)),
            _ => Ok(None),
        }
    }

    /// Reads an unexpired OIDC flow by `state` and browser-binding digest
    /// without consuming it.
    ///
    /// Used by atomic OIDC callback completion so code exchange, `id_token`
    /// verification, and policy evaluation happen before the single checked
    /// batch in [`Database::complete_oidc_flow_atomic`] consumes `oidc_flows`
    /// alongside identity persistence and session creation.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn peek_oidc_flow(
        &self,
        state: &str,
        browser_binding_hash: &str,
    ) -> Result<Option<OidcFlowRecord>> {
        let now = unix_now();
        self.backend
            .query_opt(
                "SELECT state, org_id, verifier_id, nonce, code_verifier, redirect_after, expires_at
                   FROM oidc_flows
                  WHERE state = ?1 AND browser_binding_hash = ?2 AND expires_at > ?3",
                &vals![state, browser_binding_hash, now],
            )
            .await
            .context("loading oidc flow by state")?
            .map(|row| row_to_oidc_flow(&row))
            .transpose()
    }

    /// Resolves the existing live user id (if any) and candidate policy email
    /// for a verified OIDC subject without mutating database state.
    ///
    /// Mirrors the exact precedence of [`Database::link_or_create_identity`] so
    /// callers can run cross-account and SSO-policy checks before the atomic
    /// commit batch in [`Database::complete_oidc_flow_atomic`].
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn resolve_oidc_candidate_user(
        &self,
        verifier_id: &str,
        issuer: &str,
        subject: &str,
        email: Option<&str>,
        email_verified: bool,
        org_id: i64,
    ) -> Result<(Option<i64>, Option<String>)> {
        if let Some(user_id) = self.identity_user(verifier_id, subject).await? {
            let user_email = self.user_email(user_id).await?;
            return Ok((Some(user_id), user_email));
        }

        if self.issuer_has_single_verifier(issuer, verifier_id).await?
            && let Some(user_id) = self.legacy_identity_user(issuer, subject).await?
        {
            let user_email = self.user_email(user_id).await?;
            return Ok((Some(user_id), user_email));
        }

        let captured_email = self
            .captured_oidc_email(email, email_verified, org_id)
            .await?;
        if let Some(address) = captured_email.as_deref()
            && let Some(user_id) = self.user_by_email(address).await?
        {
            let user_email = self.user_email(user_id).await?;
            return Ok((Some(user_id), user_email));
        }

        if let Some(address) = captured_email {
            return Ok((None, Some(address)));
        }

        let digest = aos_hub_model::auth::token::sha256_hex(&format!("{verifier_id}\n{subject}"));
        Ok((None, Some(format!("oidc-{digest}@identity.invalid"))))
    }

    async fn captured_oidc_email(
        &self,
        email: Option<&str>,
        email_verified: bool,
        org_id: i64,
    ) -> Result<Option<String>> {
        if !email_verified {
            return Ok(None);
        }
        let Some(address) = email else {
            return Ok(None);
        };
        let Some((_, domain)) = address.rsplit_once('@') else {
            return Ok(None);
        };
        if self.org_for_domain(&domain.to_lowercase()).await? == Some(org_id) {
            Ok(Some(address.to_string()))
        } else {
            Ok(None)
        }
    }

    /// Atomically consumes a live OIDC flow, links or provisions the verified
    /// user identity, and (when `session` is `Some`) mints the browser session
    /// in a single checked SQL batch.
    ///
    /// Guarantees that consuming `oidc_flows` and creating the session cannot
    /// split across a crash or allow concurrent callback replays to mint two
    /// sessions from one OIDC state (`IAM-12`).
    ///
    /// # Errors
    ///
    /// Returns an error if the session issuer metadata is invalid or on an
    /// unexpected database failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn complete_oidc_flow_atomic(
        &self,
        state: &str,
        browser_binding_hash: &str,
        org_id: i64,
        verifier_id: &str,
        issuer: &str,
        subject: &str,
        email: Option<&str>,
        email_verified: bool,
        allow_jit: bool,
        session: Option<OidcSessionSpec>,
    ) -> Result<OidcFlowCompletion> {
        let auth_meta = if session.is_some() {
            let auth = SessionAuthentication::Oidc(issuer.to_string());
            let (method, provider) = auth.database_values();
            if let Some(provider) = provider {
                anyhow::ensure!(
                    !provider.is_empty()
                        && provider.len() <= 2048
                        && !provider.chars().any(char::is_control),
                    "session authentication provider is invalid"
                );
            }
            Some((method.to_string(), provider.map(str::to_string)))
        } else {
            None
        };

        let Some(flow) = self.peek_oidc_flow(state, browser_binding_hash).await? else {
            return Ok(OidcFlowCompletion::FlowUnavailable);
        };
        if flow.org_id != org_id || flow.verifier_id != verifier_id {
            return Ok(OidcFlowCompletion::FlowUnavailable);
        }

        enum Resolution {
            Existing {
                user_id: i64,
                owner_incarnation: String,
            },
            AdoptLegacy {
                user_id: i64,
                owner_incarnation: String,
            },
            LinkCaptured {
                user_id: i64,
                owner_incarnation: String,
            },
            CreateCaptured {
                user_id: i64,
                owner_incarnation: String,
                email: String,
            },
            CreateProvisional {
                user_id: i64,
                owner_incarnation: String,
                email: String,
            },
        }

        let resolution = if let Some(user_id) = self.identity_user(verifier_id, subject).await? {
            if !self.principal_is_live("user", user_id).await? {
                return Ok(OidcFlowCompletion::FlowUnavailable);
            }
            let owner_incarnation = self
                .ensure_principal_incarnation(aos_hub_model::domain::Principal::user(user_id))
                .await?;
            Resolution::Existing {
                user_id,
                owner_incarnation,
            }
        } else if self.issuer_has_single_verifier(issuer, verifier_id).await?
            && let Some(user_id) = self.legacy_identity_user(issuer, subject).await?
        {
            if !self.principal_is_live("user", user_id).await? {
                return Ok(OidcFlowCompletion::FlowUnavailable);
            }
            let owner_incarnation = self
                .ensure_principal_incarnation(aos_hub_model::domain::Principal::user(user_id))
                .await?;
            Resolution::AdoptLegacy {
                user_id,
                owner_incarnation,
            }
        } else {
            let captured_email = self
                .captured_oidc_email(email, email_verified, org_id)
                .await?;
            if let Some(address) = captured_email.as_deref()
                && let Some(user_id) = self.user_by_email(address).await?
            {
                let owner_incarnation = self
                    .ensure_principal_incarnation(aos_hub_model::domain::Principal::user(user_id))
                    .await?;
                Resolution::LinkCaptured {
                    user_id,
                    owner_incarnation,
                }
            } else if !allow_jit {
                return Ok(OidcFlowCompletion::JitDisabled);
            } else {
                let user_id = portable_relational_id(uuid::Uuid::new_v4());
                let owner_incarnation = uuid::Uuid::new_v4().to_string();
                if let Some(address) = captured_email {
                    Resolution::CreateCaptured {
                        user_id,
                        owner_incarnation,
                        email: address,
                    }
                } else {
                    let digest = aos_hub_model::auth::token::sha256_hex(&format!(
                        "{verifier_id}\n{subject}"
                    ));
                    Resolution::CreateProvisional {
                        user_id,
                        owner_incarnation,
                        email: format!("oidc-{digest}@identity.invalid"),
                    }
                }
            }
        };

        let now = unix_now();
        let mut statements = vec![
            Statement::new(
                "DELETE FROM oidc_flows
                  WHERE state = ?1
                    AND browser_binding_hash = ?2
                    AND org_id = ?3
                    AND verifier_id = ?4
                    AND expires_at > ?5",
                vals![state, browser_binding_hash, org_id, verifier_id, now],
            )
            .expecting(1),
        ];

        let (link, user_id, owner_incarnation) = match resolution {
            Resolution::Existing {
                user_id,
                owner_incarnation,
            } => {
                statements.push(
                    Statement::new(
                        "UPDATE oidc_identities
                            SET email = ?3, last_login = ?4
                          WHERE verifier_id = ?1 AND subject = ?2 AND user_id = ?5
                            AND EXISTS (
                              SELECT 1 FROM users u
                               WHERE u.id = ?5 AND u.deleted_at IS NULL
                                 AND u.principal_incarnation = ?6
                            )",
                        vals![verifier_id, subject, email, now, user_id, owner_incarnation],
                    )
                    .expecting(1),
                );
                (IdentityLink::Existing(user_id), user_id, owner_incarnation)
            }
            Resolution::AdoptLegacy {
                user_id,
                owner_incarnation,
            } => {
                statements.push(
                    Statement::new(
                        "INSERT INTO oidc_identities
                           (user_id, verifier_id, issuer, subject, email, last_login)
                         SELECT u.id, ?2, ?3, ?4, ?5, ?6
                           FROM users u
                          WHERE u.id = ?1 AND u.deleted_at IS NULL
                            AND u.principal_incarnation = ?7",
                        vals![
                            user_id,
                            verifier_id,
                            issuer,
                            subject,
                            email,
                            now,
                            owner_incarnation
                        ],
                    )
                    .expecting(1),
                );
                (IdentityLink::Existing(user_id), user_id, owner_incarnation)
            }
            Resolution::LinkCaptured {
                user_id,
                owner_incarnation,
            } => {
                statements.push(
                    Statement::new(
                        "INSERT INTO oidc_identities
                           (user_id, verifier_id, issuer, subject, email, last_login)
                         SELECT u.id, ?2, ?3, ?4, ?5, ?6
                           FROM users u
                          WHERE u.id = ?1 AND u.deleted_at IS NULL
                            AND u.principal_incarnation = ?7",
                        vals![
                            user_id,
                            verifier_id,
                            issuer,
                            subject,
                            email,
                            now,
                            owner_incarnation
                        ],
                    )
                    .expecting(1),
                );
                (IdentityLink::Linked(user_id), user_id, owner_incarnation)
            }
            Resolution::CreateCaptured {
                user_id,
                owner_incarnation,
                email: mailbox_email,
            } => {
                statements.push(
                    Statement::new(
                        "INSERT INTO users (id, email, display_name, created_at, principal_incarnation)
                         VALUES (?1, ?2, NULL, ?3, ?4)",
                        vals![user_id, mailbox_email, now, owner_incarnation],
                    )
                    .expecting(1),
                );
                statements.push(
                    Statement::new(
                        "INSERT INTO user_mailboxes (email, user_id, verified_at)
                         VALUES (?1, ?2, ?3)",
                        vals![mailbox_email, user_id, now],
                    )
                    .expecting(1),
                );
                statements.push(
                    Statement::new(
                        "INSERT INTO oidc_identities
                           (user_id, verifier_id, issuer, subject, email, last_login)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                        vals![user_id, verifier_id, issuer, subject, email, now],
                    )
                    .expecting(1),
                );
                (IdentityLink::Created(user_id), user_id, owner_incarnation)
            }
            Resolution::CreateProvisional {
                user_id,
                owner_incarnation,
                email: provisional_email,
            } => {
                statements.push(
                    Statement::new(
                        "INSERT INTO users (id, email, display_name, created_at, principal_incarnation)
                         VALUES (?1, ?2, NULL, ?3, ?4)",
                        vals![user_id, provisional_email, now, owner_incarnation],
                    )
                    .expecting(1),
                );
                statements.push(
                    Statement::new(
                        "INSERT INTO oidc_identities
                           (user_id, verifier_id, issuer, subject, email, last_login)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                        vals![user_id, verifier_id, issuer, subject, email, now],
                    )
                    .expecting(1),
                );
                (IdentityLink::Created(user_id), user_id, owner_incarnation)
            }
        };

        let session_secret = if let (Some(spec), Some((method, provider))) = (session, auth_meta) {
            let secret = aos_hub_model::auth::session::new_session_secret();
            let session_hash = aos_hub_model::auth::token::sha256_hex(&secret);
            statements.push(
                Statement::new(
                    "INSERT INTO sessions
                       (id_hash, user_id, created_at, last_seen_at, expires_at, auth_level,
                        last_authenticated_at, authentication_method, authentication_provider,
                        owner_incarnation)
                     SELECT ?1, u.id, ?3, ?3, ?4, ?5, ?3, ?6, ?7, u.principal_incarnation
                       FROM users u
                      WHERE u.id = ?2 AND u.deleted_at IS NULL
                        AND u.principal_incarnation = ?8",
                    vals![
                        session_hash,
                        user_id,
                        now,
                        now + spec.ttl_secs,
                        spec.auth_level,
                        method,
                        provider,
                        owner_incarnation
                    ],
                )
                .expecting(1),
            );
            Some(secret)
        } else {
            None
        };

        match self.backend.checked_batch(&statements).await {
            Ok(()) => Ok(OidcFlowCompletion::Completed {
                link,
                session_secret,
            }),
            Err(error) => {
                let flow_still_live = self
                    .peek_oidc_flow(state, browser_binding_hash)
                    .await?
                    .is_some_and(|f| f.org_id == org_id && f.verifier_id == verifier_id);
                if !flow_still_live {
                    return Ok(OidcFlowCompletion::FlowUnavailable);
                }
                Err(error)
            }
        }
    }

    // -- WebAuthn / passkeys (migration v17) --------------------------------

    /// Stage a WebAuthn ceremony challenge with a short TTL.
    ///
    /// `kind` is `"registration"` or `"assertion"`; `user_id` is the
    /// registering user for a registration ceremony, or `None` for a
    /// usernameless assertion ceremony (the user is resolved from the presented
    /// credential at verify). Registration ceremonies carry the browser-session
    /// binding that authorized them; assertion ceremonies pass `None`. The
    /// challenge is consumed exactly once by
    /// [`Database::take_webauthn_challenge`].
    ///
    /// # Errors
    ///
    /// Returns an error on database failure (including a `challenge` collision,
    /// which cannot happen for a 256-bit random value in practice).
    pub async fn create_webauthn_challenge(
        &self,
        challenge: &str,
        user_id: Option<i64>,
        kind: &str,
        ttl_secs: i64,
        registration_binding: Option<&WebauthnChallengeBinding>,
    ) -> Result<()> {
        let now = unix_now();
        let (session_id_hash, reauthentication_generation) =
            registration_binding.map_or((None, None), |binding| {
                (
                    Some(binding.session_id_hash.as_str()),
                    Some(binding.reauthentication_generation),
                )
            });
        self.backend
            .execute(
                "INSERT INTO webauthn_challenges
                 (challenge, user_id, kind, created_at, expires_at,
                  session_id_hash, reauthentication_generation)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                &vals![
                    challenge,
                    user_id,
                    kind,
                    now,
                    now + ttl_secs,
                    session_id_hash,
                    reauthentication_generation
                ],
            )
            .await?;
        Ok(())
    }

    /// Consume a WebAuthn challenge by value *and kind*, returning it once.
    ///
    /// Deletes the row and returns it (`DELETE … RETURNING` on sqlite/postgres,
    /// a select-then-delete transaction on MySQL), so a replayed challenge finds
    /// nothing — the single-use, anti-replay gate. Returns `Ok(None)` for an
    /// unknown, already-consumed, expired, or wrong-`kind` challenge.
    ///
    /// The delete is scoped to **both** `challenge` and `kind`: a submission of
    /// a known challenge value through the *other* ceremony's endpoint (the
    /// wrong `kind`) matches no row and therefore deletes nothing, so it cannot
    /// consume a victim's in-flight challenge of the other kind. (A challenge is
    /// a 256-bit random value, so a cross-kind collision is implausible, but the
    /// kind-scoped delete makes the property explicit and robust.)
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn take_webauthn_challenge(
        &self,
        challenge: &str,
        kind: &str,
    ) -> Result<Option<WebauthnChallengeRecord>> {
        let now = unix_now();
        let row: Option<WebauthnChallengeRecord> = if self.dialect() == Dialect::Mysql {
            // mysql lacks DELETE ... RETURNING: read the row, then claim it via
            // the delete's rows-affected (sequential statements — mysql is never
            // Worker HubDb, which uses the single-statement RETURNING path).
            let selected = self
                .backend
                .query_opt(
                    "SELECT challenge, user_id, kind, expires_at,
                            session_id_hash, reauthentication_generation
                     FROM webauthn_challenges WHERE challenge = ?1 AND kind = ?2",
                    &vals![challenge, kind],
                )
                .await?;
            if let Some(r) = selected {
                let n = self
                    .backend
                    .execute(
                        "DELETE FROM webauthn_challenges WHERE challenge = ?1 AND kind = ?2",
                        &vals![challenge, kind],
                    )
                    .await?;
                if n > 0 {
                    Some(row_to_webauthn_challenge(&r)?)
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            self.backend
                .query_opt(
                    "DELETE FROM webauthn_challenges WHERE challenge = ?1 AND kind = ?2
                     RETURNING challenge, user_id, kind, expires_at,
                               session_id_hash, reauthentication_generation",
                    &vals![challenge, kind],
                )
                .await
                .context("consuming webauthn challenge")?
                .map(|row| row_to_webauthn_challenge(&row))
                .transpose()?
        };
        // The row is deleted (already kind-scoped), but an expired challenge
        // must still not authenticate.
        match row {
            Some(rec) if now < rec.expires_at => Ok(Some(rec)),
            _ => Ok(None),
        }
    }
}
