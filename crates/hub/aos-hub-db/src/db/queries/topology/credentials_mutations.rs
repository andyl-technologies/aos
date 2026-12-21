//! Credentials mutations in the topology capability.

use super::*;

impl Database {
    /// Persist a newly-registered WebAuthn credential bound to the user's
    /// current `owner_incarnation`, returning its id.
    ///
    /// `credential_id` is the base64url of the authenticator's raw credential
    /// id; `public_key` is the base64 of its COSE public key. `sign_count` is
    /// the authenticator's initial signature counter.
    ///
    /// # Errors
    ///
    /// Returns an error if `sign_count` is negative, the user is not live, a
    /// `UNIQUE(credential_id)` violation occurs (including against a retained
    /// soft-deleted credential counter row), or on database failure.
    pub async fn add_webauthn_credential(
        &self,
        user_id: i64,
        credential_id: &str,
        public_key: &str,
        sign_count: i64,
        transports: Option<&str>,
        label: Option<&str>,
    ) -> Result<i64> {
        if sign_count < 0 {
            bail!("webauthn signature counter must be non-negative");
        }
        let owner_incarnation = self
            .ensure_principal_incarnation(aos_hub_model::domain::Principal::user(user_id))
            .await?;
        self.backend
            .execute_insert(
                "INSERT INTO webauthn_credentials
             (user_id, credential_id, public_key, sign_count, transports, label, created_at, owner_incarnation)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                &vals![
                    user_id,
                    credential_id,
                    public_key,
                    sign_count,
                    transports,
                    label,
                    unix_now(),
                    owner_incarnation
                ],
            )
            .await
    }

    /// Soft-deletes one of a user's passkeys by its row id while retaining its
    /// `credential_id` reservation and monotonic `sign_count` floor (`IAM-36`).
    ///
    /// Scoped to `user_id` so a caller can only remove their own credential.
    /// Retaining the tombstone row prevents a removed credential identifier
    /// from being re-registered from counter zero. Returns `false` when no
    /// active matching credential exists (already removed, or not owned by the
    /// user).
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn delete_webauthn_credential(&self, user_id: i64, id: i64) -> Result<bool> {
        let n = self
            .backend
            .execute(
                "UPDATE webauthn_credentials
                    SET deleted_at = ?3
                  WHERE id = ?1 AND user_id = ?2 AND deleted_at IS NULL",
                &vals![id, user_id, unix_now()],
            )
            .await?;
        Ok(n > 0)
    }

    /// Renames one of a user's active passkeys by its row id.
    ///
    /// Scoped to `user_id` so a caller can only rename their own credential.
    /// Returns `false` when no active matching credential exists.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn rename_webauthn_credential(
        &self,
        user_id: i64,
        id: i64,
        label: &str,
    ) -> Result<bool> {
        let renamed = self
            .backend
            .execute(
                "UPDATE webauthn_credentials
                    SET label = ?3
                  WHERE id = ?1 AND user_id = ?2 AND deleted_at IS NULL",
                &vals![id, user_id, label],
            )
            .await?;
        Ok(renamed > 0)
    }

    /// Atomically advances an active credential's stored signature counter via
    /// compare-and-swap.
    ///
    /// Called after a successful assertion to advance the monotonic counter
    /// the next assertion is checked against. Returns `Ok(true)` only when the
    /// new counter strictly exceeds the stored counter, or when both stored and
    /// asserted counters are `0` (for authenticators that do not implement a
    /// signature counter). Returns `Ok(false)` when the credential is missing,
    /// soft-deleted, or a concurrent login already advanced the counter to at
    /// least `sign_count`.
    ///
    /// # Errors
    ///
    /// Returns an error if `sign_count` is negative or on database failure.
    pub async fn update_credential_sign_count(&self, id: i64, sign_count: i64) -> Result<bool> {
        if sign_count < 0 {
            bail!("webauthn signature counter must be non-negative");
        }
        let updated = self
            .backend
            .execute(
                "UPDATE webauthn_credentials SET sign_count = ?2
                 WHERE id = ?1
                   AND deleted_at IS NULL
                   AND (sign_count < ?2 OR (sign_count = 0 AND ?2 = 0))",
                &vals![id, sign_count],
            )
            .await?;
        Ok(updated == 1)
    }

    /// Stamp an active credential's `last_used_at` to now.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn touch_credential(&self, id: i64) -> Result<()> {
        self.backend
            .execute(
                "UPDATE webauthn_credentials SET last_used_at = ?2
                  WHERE id = ?1 AND deleted_at IS NULL",
                &vals![id, unix_now()],
            )
            .await?;
        Ok(())
    }

    /// Atomically consumes a staged WebAuthn registration challenge and inserts
    /// the newly attested passkey credential bound to the user's current
    /// `owner_incarnation` in one checked batch (`IAM-36`).
    ///
    /// Returns `Ok(true)` when both statements committed, or `Ok(false)` when
    /// the challenge was already consumed/expired or the user is no longer
    /// live. Propagates unique-constraint failures (including attempts to
    /// re-register a previously deleted `credential_id` whose counter tombstone
    /// is retained) and other database failures.
    ///
    /// # Errors
    ///
    /// Returns an error if `sign_count` is negative, the credential id is
    /// already registered or retired, or on database failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn complete_webauthn_registration(
        &self,
        challenge: &str,
        kind: &str,
        user_id: i64,
        credential_id: &str,
        public_key: &str,
        sign_count: i64,
        transports: Option<&str>,
        label: Option<&str>,
    ) -> Result<bool> {
        if sign_count < 0 {
            bail!("webauthn signature counter must be non-negative");
        }
        if !self.principal_is_live("user", user_id).await? {
            return Ok(false);
        }
        let owner_incarnation = self
            .ensure_principal_incarnation(aos_hub_model::domain::Principal::user(user_id))
            .await?;
        let now = unix_now();
        let result = self
            .backend
            .checked_batch(&[
                Statement::new(
                    "DELETE FROM webauthn_challenges
                      WHERE challenge = ?1 AND kind = ?2 AND user_id = ?3
                        AND expires_at > ?4",
                    vals![challenge, kind, user_id, now],
                )
                .expecting(1),
                Statement::new(
                    "INSERT INTO webauthn_credentials
                       (user_id, credential_id, public_key, sign_count, transports, label,
                        created_at, owner_incarnation)
                     SELECT u.id, ?2, ?3, ?4, ?5, ?6, ?7, u.principal_incarnation
                       FROM users u
                      WHERE u.id = ?1 AND u.deleted_at IS NULL
                        AND u.principal_incarnation = ?8",
                    vals![
                        user_id,
                        credential_id,
                        public_key,
                        sign_count,
                        transports,
                        label,
                        now,
                        owner_incarnation
                    ],
                )
                .expecting(1),
            ])
            .await;
        match result {
            Ok(()) => Ok(true),
            Err(error) => {
                let duplicate = self
                    .backend
                    .query_opt(
                        "SELECT 1 FROM webauthn_credentials WHERE credential_id = ?1",
                        &vals![credential_id],
                    )
                    .await?
                    .is_some();
                if duplicate {
                    return Err(error);
                }
                let challenge_live = self
                    .backend
                    .query_opt(
                        "SELECT 1 FROM webauthn_challenges
                          WHERE challenge = ?1 AND kind = ?2 AND user_id = ?3
                            AND expires_at > ?4",
                        &vals![challenge, kind, user_id, now],
                    )
                    .await?
                    .is_some();
                let user_live = self.principal_is_live("user", user_id).await?;
                if !challenge_live || !user_live {
                    return Ok(false);
                }
                Err(error)
            }
        }
    }

    /// Atomically consumes a staged WebAuthn assertion challenge, verifies
    /// signature-counter monotonicity (`new_sign_count > stored` or `0 -> 0`),
    /// active passkey state (`deleted_at IS NULL`), and matching live user
    /// `owner_incarnation`, and updates `sign_count` and `last_used_at` in one
    /// checked batch (`IAM-36`).
    ///
    /// Returns `Ok(true)` when the ceremony committed, or `Ok(false)` when the
    /// challenge was missing/expired/replayed, the passkey was removed, the
    /// user was deleted or recreated under a new incarnation, or the signature
    /// counter regressed/raced.
    ///
    /// # Errors
    ///
    /// Returns an error if `new_sign_count` is negative or on database failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn complete_webauthn_assertion(
        &self,
        challenge: &str,
        kind: &str,
        credential_row_id: i64,
        user_id: i64,
        owner_incarnation: &str,
        new_sign_count: i64,
    ) -> Result<bool> {
        if new_sign_count < 0 {
            bail!("webauthn signature counter must be non-negative");
        }
        let now = unix_now();
        let result = self
            .backend
            .checked_batch(&[
                Statement::new(
                    "DELETE FROM webauthn_challenges
                      WHERE challenge = ?1 AND kind = ?2 AND expires_at > ?3",
                    vals![challenge, kind, now],
                )
                .expecting(1),
                Statement::new(
                    "UPDATE webauthn_credentials
                        SET sign_count = ?2, last_used_at = ?3
                      WHERE id = ?1 AND user_id = ?4
                        AND deleted_at IS NULL
                        AND owner_incarnation = ?5
                        AND (sign_count < ?2 OR (sign_count = 0 AND ?2 = 0))
                        AND EXISTS (
                          SELECT 1 FROM users u
                           WHERE u.id = ?4 AND u.deleted_at IS NULL
                             AND u.principal_incarnation = ?5
                        )",
                    vals![
                        credential_row_id,
                        new_sign_count,
                        now,
                        user_id,
                        owner_incarnation
                    ],
                )
                .expecting(1),
            ])
            .await;
        match result {
            Ok(()) => Ok(true),
            Err(error) => {
                let eligible = self
                    .webauthn_assertion_eligible(
                        challenge,
                        kind,
                        credential_row_id,
                        user_id,
                        owner_incarnation,
                        now,
                        new_sign_count,
                    )
                    .await?;
                if eligible { Err(error) } else { Ok(false) }
            }
        }
    }

    /// Atomically consumes a staged WebAuthn assertion challenge, advances the
    /// passkey's monotonic signature counter under an `owner_incarnation`
    /// guard, and creates a [`SessionAuthentication::Passkey`] browser session
    /// in a single checked SQL batch (`IAM-36`).
    ///
    /// Returns `Ok(Some(session_secret))` on commit, or `Ok(None)` when the
    /// challenge was missing/expired/replayed, the passkey was removed, the
    /// user was deleted or changed incarnation, or the signature counter
    /// regressed/raced.
    ///
    /// # Errors
    ///
    /// Returns an error if `new_sign_count` is negative or on database failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn complete_webauthn_assertion_and_create_session(
        &self,
        challenge: &str,
        kind: &str,
        credential_row_id: i64,
        user_id: i64,
        owner_incarnation: &str,
        new_sign_count: i64,
        ttl_secs: i64,
        auth_level: i64,
    ) -> Result<Option<String>> {
        if new_sign_count < 0 {
            bail!("webauthn signature counter must be non-negative");
        }
        let session_secret = aos_hub_model::auth::session::new_session_secret();
        let session_hash = aos_hub_model::auth::token::sha256_hex(&session_secret);
        let now = unix_now();
        let (method, provider) = SessionAuthentication::Passkey.database_values();
        let result = self
            .backend
            .checked_batch(&[
                Statement::new(
                    "DELETE FROM webauthn_challenges
                      WHERE challenge = ?1 AND kind = ?2 AND expires_at > ?3",
                    vals![challenge, kind, now],
                )
                .expecting(1),
                Statement::new(
                    "UPDATE webauthn_credentials
                        SET sign_count = ?2, last_used_at = ?3
                      WHERE id = ?1 AND user_id = ?4
                        AND deleted_at IS NULL
                        AND owner_incarnation = ?5
                        AND (sign_count < ?2 OR (sign_count = 0 AND ?2 = 0))
                        AND EXISTS (
                          SELECT 1 FROM users u
                           WHERE u.id = ?4 AND u.deleted_at IS NULL
                             AND u.principal_incarnation = ?5
                        )",
                    vals![
                        credential_row_id,
                        new_sign_count,
                        now,
                        user_id,
                        owner_incarnation
                    ],
                )
                .expecting(1),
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
                        now + ttl_secs,
                        auth_level,
                        method,
                        provider,
                        owner_incarnation
                    ],
                )
                .expecting(1),
            ])
            .await;
        match result {
            Ok(()) => Ok(Some(session_secret)),
            Err(error) => {
                let eligible = self
                    .webauthn_assertion_eligible(
                        challenge,
                        kind,
                        credential_row_id,
                        user_id,
                        owner_incarnation,
                        now,
                        new_sign_count,
                    )
                    .await?;
                if eligible { Err(error) } else { Ok(None) }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn webauthn_assertion_eligible(
        &self,
        challenge: &str,
        kind: &str,
        credential_row_id: i64,
        user_id: i64,
        owner_incarnation: &str,
        now: i64,
        new_sign_count: i64,
    ) -> Result<bool> {
        Ok(self
            .backend
            .query_opt(
                "SELECT 1 FROM webauthn_challenges ch
                   JOIN webauthn_credentials c ON c.id = ?3 AND c.user_id = ?4
                   JOIN users u ON u.id = c.user_id
                  WHERE ch.challenge = ?1 AND ch.kind = ?2 AND ch.expires_at > ?5
                    AND c.deleted_at IS NULL
                    AND c.owner_incarnation = ?7
                    AND u.deleted_at IS NULL
                    AND u.principal_incarnation = ?7
                    AND (c.sign_count < ?6 OR (c.sign_count = 0 AND ?6 = 0))",
                &vals![
                    challenge,
                    kind,
                    credential_row_id,
                    user_id,
                    now,
                    new_sign_count,
                    owner_incarnation
                ],
            )
            .await?
            .is_some())
    }

    /// Atomically consumes a live email magic link and creates a
    /// [`SessionAuthentication::MagicLink`] session for `user_id` in one
    /// checked batch.
    ///
    /// Guarantees that consuming a magic link and creating its session cannot
    /// split across a crash (`IAM-12`). Also verifies inside the batch that
    /// `user_id` is live, matches `owner_incarnation`, and owns the link's
    /// bound email address (primary email or verified mailbox). Returns
    /// `Ok(Some(session_secret))` on commit, or `Ok(None)` when the link is
    /// unknown, already consumed, expired, or bound to another account.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn consume_magic_link_and_create_session(
        &self,
        magic_secret: &str,
        user_id: i64,
        ttl_secs: i64,
        auth_level: i64,
    ) -> Result<Option<String>> {
        if !self.principal_is_live("user", user_id).await? {
            return Ok(None);
        }
        let owner_incarnation = self
            .ensure_principal_incarnation(aos_hub_model::domain::Principal::user(user_id))
            .await?;
        let token_hash = aos_hub_model::auth::token::sha256_hex(magic_secret);
        let session_secret = aos_hub_model::auth::session::new_session_secret();
        let session_hash = aos_hub_model::auth::token::sha256_hex(&session_secret);
        let now = unix_now();
        let (method, provider) = SessionAuthentication::MagicLink.database_values();
        let result = self
            .backend
            .checked_batch(&[
                Statement::new(
                    "UPDATE magic_links SET consumed_at = ?2
                      WHERE token_hash = ?1 AND consumed_at IS NULL AND expires_at > ?2
                        AND EXISTS (
                          SELECT 1 FROM users u
                           WHERE u.id = ?3 AND u.deleted_at IS NULL
                             AND u.principal_incarnation = ?4
                             AND (u.email = magic_links.email
                               OR EXISTS (
                                 SELECT 1 FROM user_mailboxes mb
                                  WHERE mb.user_id = u.id
                                    AND mb.email = magic_links.email
                               ))
                        )",
                    vals![token_hash, now, user_id, owner_incarnation],
                )
                .expecting(1),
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
                        now + ttl_secs,
                        auth_level,
                        method,
                        provider,
                        owner_incarnation
                    ],
                )
                .expecting(1),
            ])
            .await;
        match result {
            Ok(()) => Ok(Some(session_secret)),
            Err(error) => {
                let link_usable = self
                    .backend
                    .query_opt(
                        "SELECT 1 FROM magic_links
                          WHERE token_hash = ?1 AND consumed_at IS NULL AND expires_at > ?2
                            AND EXISTS (
                              SELECT 1 FROM users u
                               WHERE u.id = ?3 AND u.deleted_at IS NULL
                                 AND u.principal_incarnation = ?4
                                 AND (u.email = magic_links.email
                                   OR EXISTS (
                                     SELECT 1 FROM user_mailboxes mb
                                      WHERE mb.user_id = u.id
                                        AND mb.email = magic_links.email
                                   ))
                            )",
                        &vals![token_hash, now, user_id, owner_incarnation],
                    )
                    .await?
                    .is_some();
                if link_usable { Err(error) } else { Ok(None) }
            }
        }
    }

    /// Lists storage-credential probes eligible for a controller claim.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn due_storage_credential_probe_operations(
        &self,
        stale_before: i64,
        limit: usize,
    ) -> Result<Vec<TopologyOperationRecord>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let now = unix_now();
        self.backend
            .query(
                &format!(
                    "SELECT {OPERATION_COLUMNS} FROM topology_operations o
                     WHERE o.operation_kind = 'storage_credential_probe'
                       AND (o.state = 'pending'
                         OR (o.state = 'running'
                             AND ((EXISTS (SELECT 1 FROM placement_scan_claims c
                                            WHERE c.operation_id = o.operation_id
                                              AND c.lease_expires_at <= ?2))
                                  OR (NOT EXISTS (SELECT 1 FROM placement_scan_claims c
                                                   WHERE c.operation_id = o.operation_id)
                                      AND o.started_at <= ?1))))
                     ORDER BY o.created_at, o.operation_id LIMIT ?3"
                ),
                &vals![stale_before, now, i64::try_from(limit)?],
            )
            .await?
            .iter()
            .map(row_to_topology_operation)
            .collect()
    }

    /// Claims a pending or stale-running storage-credential probe with a
    /// durable owner lease and claim-limit enforcement (`CO-13`, `CO-15`).
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid lease, post-restore quarantine, or
    /// database failure.
    pub async fn claim_storage_credential_probe_operation(
        &self,
        operation_id: &str,
        expected_version: i64,
        lease_seconds: i64,
    ) -> Result<Option<TopologyOperationRecord>> {
        if lease_seconds <= 0 {
            bail!("storage-credential probe claim lease must be positive");
        }
        Ok(self
            .claim_topology_operation_with_owner(
                operation_id,
                "storage_credential_probe",
                expected_version,
                lease_seconds,
            )
            .await?
            .map(|(operation, _claim)| operation))
    }

    /// Returns one credential revision and its current-head resource version.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn binding_credential_revision(
        &self,
        binding_id: i64,
        purpose: &str,
        generation: i64,
    ) -> Result<Option<BindingCredentialRevisionRecord>> {
        self.backend
            .query_opt(
                "SELECT r.binding_id, r.purpose, r.generation,
                   r.secret_version_ref, r.validation_state, r.validated_at,
                   r.validation_error, r.credential_fingerprint, r.created_by,
                   r.created_at, h.resource_version
                 FROM binding_credential_revisions r
                 JOIN binding_credential_heads h
                   ON h.binding_id = r.binding_id AND h.purpose = r.purpose
                 WHERE r.binding_id = ?1 AND r.purpose = ?2 AND r.generation = ?3",
                &vals![binding_id, purpose, generation],
            )
            .await?
            .map(|row| {
                Ok(BindingCredentialRevisionRecord {
                    binding_id: row.get(0)?,
                    purpose: row.get(1)?,
                    generation: row.get(2)?,
                    secret_version_ref: row.get(3)?,
                    validation_state: row.get(4)?,
                    validated_at: row.get(5)?,
                    validation_error: row.get(6)?,
                    credential_fingerprint: row.get(7)?,
                    created_by: row.get(8)?,
                    created_at: row.get(9)?,
                    head_resource_version: row.get(10)?,
                })
            })
            .transpose()
    }

    /// Creates and selects one immutable credential revision under a head CAS.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid fields, a stale expected generation,
    /// conflicting reuse, or database failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn set_binding_credential_revision(
        &self,
        binding_id: i64,
        purpose: &str,
        secret_version_ref: &str,
        expected_current_generation: i64,
        credential_fingerprint: &str,
        actor: &str,
    ) -> Result<BindingCredentialRevisionRecord> {
        self.set_binding_credential_revision_inner(
            binding_id,
            purpose,
            secret_version_ref,
            expected_current_generation,
            credential_fingerprint,
            actor,
            None,
            unix_now(),
            None,
        )
        .await
    }

    /// Records controller validation under the credential-head version CAS.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid state, stale version, a non-current
    /// generation, or database failure.
    pub async fn validate_binding_credential_revision(
        &self,
        binding_id: i64,
        purpose: &str,
        generation: i64,
        state: &str,
        validation_error: Option<&str>,
        expected_resource_version: i64,
    ) -> Result<BindingCredentialRevisionRecord> {
        self.validate_binding_credential_with_fence(
            binding_id,
            purpose,
            generation,
            state,
            validation_error,
            expected_resource_version,
            Vec::new(),
        )
        .await
    }
}

impl Database {
    #[allow(clippy::too_many_arguments)]
    pub(in crate::db) async fn set_binding_credential_revision_inner(
        &self,
        binding_id: i64,
        purpose: &str,
        secret_version_ref: &str,
        expected_current_generation: i64,
        credential_fingerprint: &str,
        actor: &str,
        binding: Option<&BindingRecord>,
        now: i64,
        plan_commit: Option<&AtomicPlanCommit<'_>>,
    ) -> Result<BindingCredentialRevisionRecord> {
        if !matches!(purpose, "read" | "write" | "delete" | "list" | "presign") {
            bail!("invalid storage credential purpose '{purpose}'");
        }
        aos_hub_model::secret_version::validate_secret_version_ref(secret_version_ref)?;
        anyhow::ensure!(
            credential_fingerprint.len() == 64
                && credential_fingerprint
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit()),
            "credential fingerprint must be a 64-character SHA-256 hex digest"
        );
        if let Some(row) = self
            .backend
            .query_opt(
                "SELECT generation FROM binding_credential_revisions
                 WHERE binding_id = ?1 AND purpose = ?2 AND secret_version_ref = ?3",
                &vals![binding_id, purpose, secret_version_ref],
            )
            .await?
        {
            let generation = row.get(0)?;
            let existing = self
                .binding_credential_revision(binding_id, purpose, generation)
                .await?
                .context("credential revision disappeared")?;
            let current = self.current_binding_credential(binding_id, purpose).await?;
            if existing.credential_fingerprint == credential_fingerprint
                && current.as_ref().map(|head| head.generation) == Some(existing.generation)
                && existing.generation == expected_current_generation + 1
            {
                let mut statements = Vec::with_capacity(3);
                if let Some(commit) = plan_commit {
                    statements.push(Self::atomic_commit_topology_plan_statement(commit)?);
                }
                if let Some(binding) = binding {
                    statements.push(credential_registration::binding_fence(binding));
                    statements.push(
                        Statement::new(
                            "UPDATE binding_credential_heads SET updated_at = updated_at
                             WHERE binding_id = ?1 AND purpose = ?2 AND current_generation = ?3
                               AND resource_version = ?4
                               AND EXISTS (SELECT 1 FROM binding_credential_revisions r
                                 WHERE r.binding_id = ?1 AND r.purpose = ?2 AND r.generation = ?3
                                   AND r.secret_version_ref = ?5 AND r.credential_fingerprint = ?6)",
                            vals![
                                binding_id,
                                purpose,
                                existing.generation,
                                existing.head_resource_version,
                                secret_version_ref,
                                credential_fingerprint
                            ]
                            .to_vec(),
                        )
                        .expecting(1),
                    );
                }
                if !statements.is_empty() {
                    self.backend.checked_batch(&statements).await?;
                }
                return Ok(existing);
            }
            if existing.credential_fingerprint == credential_fingerprint {
                bail!("secret version reference replay does not match the current credential head");
            }
            bail!("secret version reference is already bound to different content");
        }
        let head = self.current_binding_credential(binding_id, purpose).await?;
        let current_generation = head.as_ref().map_or(0, |head| head.generation);
        if current_generation != expected_current_generation {
            bail!("credential head generation is stale");
        }
        let generation = current_generation + 1;
        let insert_sql = if current_generation == 0 {
            "INSERT INTO binding_credential_revisions
             (binding_id, purpose, generation, secret_version_ref,
              validation_state, credential_fingerprint, created_by, created_at)
             SELECT id, ?2, ?3, ?4, 'unknown', ?5, ?6, ?7
             FROM bindings WHERE id = ?1
               AND NOT EXISTS (SELECT 1 FROM binding_credential_heads
                 WHERE binding_id = ?1 AND purpose = ?2)"
        } else {
            "INSERT INTO binding_credential_revisions
             (binding_id, purpose, generation, secret_version_ref,
              validation_state, credential_fingerprint, created_by, created_at)
             SELECT id, ?2, ?3, ?4, 'unknown', ?5, ?6, ?7
             FROM bindings WHERE id = ?1
               AND EXISTS (SELECT 1 FROM binding_credential_heads
                 WHERE binding_id = ?1 AND purpose = ?2
                   AND current_generation = ?8)"
        };
        let insert_values = if current_generation == 0 {
            vals![
                binding_id,
                purpose,
                generation,
                secret_version_ref,
                credential_fingerprint,
                actor,
                now
            ]
            .to_vec()
        } else {
            vals![
                binding_id,
                purpose,
                generation,
                secret_version_ref,
                credential_fingerprint,
                actor,
                now,
                current_generation
            ]
            .to_vec()
        };
        let mut statements = Vec::with_capacity(4);
        if let Some(commit) = plan_commit {
            statements.push(Self::atomic_commit_topology_plan_statement(commit)?);
        }
        if let Some(binding) = binding {
            statements.push(credential_registration::binding_fence(binding));
        }
        statements.push(Statement::new(insert_sql, insert_values).expecting(1));
        if current_generation == 0 {
            statements.push(
                Statement::new(
                    "INSERT INTO binding_credential_heads
                 (binding_id, purpose, current_generation, updated_at)
                 VALUES (?1, ?2, ?3, ?4)",
                    vals![binding_id, purpose, generation, now].to_vec(),
                )
                .expecting(1),
            );
        } else {
            statements.push(
                Statement::new(
                    "UPDATE binding_credential_heads
                 SET current_generation = ?3, resource_version = resource_version + 1,
                     updated_at = ?4
                 WHERE binding_id = ?1 AND purpose = ?2
                   AND current_generation = ?5
                   AND NOT EXISTS (SELECT 1 FROM cache_write_tickets ticket
                     WHERE ticket.binding_id = ?1
                       AND (ticket.write_credential_purpose = ?2
                         OR (?2 = 'presign'
                           AND ticket.presign_credential_generation IS NOT NULL))
                       AND (ticket.active_cache_slot = 1 OR
                         (ticket.state = 'completed'
                           AND ticket.covered_inventory_generation IS NULL)))
                   AND NOT EXISTS (SELECT 1 FROM object_deletion_jobs job
                     JOIN surface_placements placement
                       ON placement.id = job.placement_id
                     WHERE placement.binding_id = ?1
                       AND ?2 = 'delete' AND job.active_slot = 1)",
                    vals![binding_id, purpose, generation, now, current_generation].to_vec(),
                )
                .expecting(1),
            );
        }
        self.backend.checked_batch(&statements).await?;
        self.binding_credential_revision(binding_id, purpose, generation)
            .await?
            .context("created credential revision disappeared")
    }
}

impl Database {
    #[allow(clippy::too_many_arguments)]
    pub(in crate::db) async fn validate_binding_credential_with_fence(
        &self,
        binding_id: i64,
        purpose: &str,
        generation: i64,
        state: &str,
        validation_error: Option<&str>,
        expected_resource_version: i64,
        mut fences: Vec<crate::backend::CheckedStatement>,
    ) -> Result<BindingCredentialRevisionRecord> {
        if !matches!(state, "valid" | "invalid") || (state == "valid") != validation_error.is_none()
        {
            bail!("credential validation must be valid without an error or invalid with an error");
        }
        let binding = self
            .binding(binding_id)
            .await?
            .context("binding does not exist")?;
        let now = unix_now();
        let event_id = format!("topology-event:{}", uuid::Uuid::new_v4().simple());
        let event_name = if state == "valid" {
            "topology.storage_credential.validated"
        } else {
            "topology.storage_credential.rejected"
        };
        let payload_json = serde_json::to_string(&serde_json::json!({
            "type": event_name,
            "resource_kind": "binding_credential",
            "binding_id": binding.stable_id,
            "purpose": purpose,
            "generation": generation,
            "result": state,
        }))?;
        fences.extend([
            Statement::new(
                "UPDATE binding_credential_revisions
                     SET validation_state = ?4, validated_at = ?5, validation_error = ?6
                     WHERE binding_id = ?1 AND purpose = ?2 AND generation = ?3
                       AND EXISTS (SELECT 1 FROM binding_credential_heads h
                         WHERE h.binding_id = ?1 AND h.purpose = ?2
                           AND h.current_generation = ?3 AND h.resource_version = ?7)",
                vals![
                    binding_id,
                    purpose,
                    generation,
                    state,
                    now,
                    validation_error,
                    expected_resource_version
                ]
                .to_vec(),
            )
            .expecting(1),
            Statement::new(
                "UPDATE binding_credential_heads
                     SET resource_version = resource_version + 1, updated_at = ?4
                     WHERE binding_id = ?1 AND purpose = ?2
                       AND current_generation = ?3 AND resource_version = ?5",
                vals![
                    binding_id,
                    purpose,
                    generation,
                    now,
                    expected_resource_version
                ]
                .to_vec(),
            )
            .expecting(1),
            Database::topology_event_statement(&NewTopologyEvent {
                event_id: &event_id,
                event_name,
                owner_scope_key: &binding.owner_scope_key,
                resource_kind: "binding_credential",
                resource_stable_id: &binding.stable_id,
                resource_generation_key: generation,
                actor_kind: "system",
                actor_id: None,
                actor_label: "storage-credential-controller",
                payload_json: &payload_json,
                occurred_at: now,
            }),
        ]);
        self.backend.checked_batch(&fences).await?;
        let record = self
            .binding_credential_revision(binding_id, purpose, generation)
            .await?
            .context("validated credential revision disappeared")?;
        if record.validation_state != state
            || record.validation_error.as_deref() != validation_error
            || record.head_resource_version != expected_resource_version + 1
        {
            bail!("credential validation resource version is stale");
        }
        Ok(record)
    }
}
