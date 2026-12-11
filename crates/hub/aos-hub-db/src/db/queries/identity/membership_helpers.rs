//! Membership helpers in the identity capability.

use super::*;

impl Database {
    /// Checks whether `principal` currently satisfies `Hub.Iam.Ceiling.mayManage`
    /// at `scope`: holds `members.manage`, outranks or matches `expected_role`,
    /// and covers both rank and permissions of `desired_role`.
    pub(in crate::db) async fn principal_has_membership_authority(
        &self,
        principal: aos_hub_model::domain::Principal,
        scope: &str,
        expected_role: Option<aos_hub_model::domain::Role>,
        desired_role: Option<aos_hub_model::domain::Role>,
    ) -> Result<bool> {
        use aos_hub_model::domain::{Permission, iam};

        if !self
            .principal_is_live(principal.kind.as_str(), principal.id)
            .await?
        {
            return Ok(false);
        }
        let Some(context) = self.authorization_context(scope).await? else {
            return Ok(false);
        };
        let grants = self.effective_scopes(principal).await?;
        Ok(iam::allow(&grants, Permission::MembersManage, &context)
            && expected_role.is_none_or(|role| iam::grants_cover_rank(&grants, role, &context))
            && desired_role.is_none_or(|role| {
                iam::grants_cover_rank(&grants, role, &context)
                    && iam::grants_cover_role(&grants, role, &context)
            }))
    }

    /// Writes one already-validated membership role at a live scope and bumps
    /// the scope's `owner_guard_version` atomically.
    ///
    /// When granting `owner` to a human user on an organization scope, locks
    /// the user's `users` row and enforces [`MAX_ORGS_PER_OWNER`] inside the
    /// committing transaction so concurrent grants cannot bypass the cap.
    pub(in crate::db) async fn upsert_live_membership_role(
        &self,
        principal_kind: &str,
        principal_id: i64,
        scope: &str,
        role: &str,
    ) -> Result<()> {
        let incarnation_id = uuid::Uuid::new_v4().simple().to_string();
        let now = unix_now();
        let enforce_owner_cap = principal_kind == "user" && role == "owner";
        let mut statements = Vec::with_capacity(3);
        if enforce_owner_cap {
            statements.push(CheckedStatement::row_lock(
                "users",
                "created_at",
                "id = ?1 AND deleted_at IS NULL",
                vals![principal_id],
                1,
            ));
        }
        statements.push(
            Statement::new(
                "UPDATE authorization_scopes
                    SET owner_guard_version = owner_guard_version + 1
                  WHERE scope_key = ?3 AND retired_at IS NULL
                    AND (org_id IS NULL OR EXISTS (
                          SELECT 1 FROM orgs o
                           WHERE o.id = authorization_scopes.org_id
                             AND o.deleted_at IS NULL))
                    AND ((?1 = 'user' AND EXISTS (
                           SELECT 1 FROM users u WHERE u.id = ?2 AND u.deleted_at IS NULL))
                      OR (?1 = 'service_account' AND EXISTS (
                           SELECT 1 FROM service_accounts s
                           JOIN orgs owner_org ON owner_org.id = s.org_id
                            WHERE s.id = ?2 AND owner_org.deleted_at IS NULL)))
                    AND (?4 = 0 OR kind != 'organization' OR (
                          SELECT COUNT(*)
                            FROM memberships owned_orgs
                            JOIN authorization_scopes owned_scope
                              ON owned_scope.scope_key = owned_orgs.scope_key
                           WHERE owned_orgs.principal_kind = 'user'
                             AND owned_orgs.principal_id = ?2
                             AND owned_orgs.role = 'owner'
                             AND owned_scope.kind = 'organization'
                             AND owned_orgs.scope_key != ?3
                        ) < ?5)",
                vals![
                    principal_kind,
                    principal_id,
                    scope,
                    i64::from(enforce_owner_cap),
                    MAX_ORGS_PER_OWNER
                ],
            )
            .expecting(1),
        );
        statements.push(
            Statement::new(
                "INSERT INTO memberships
                 (principal_kind, principal_id, scope_key, role, created_at, incarnation_id)
                 SELECT ?1, ?2, a.scope_key, ?4, ?5, ?6 FROM authorization_scopes a
                 LEFT JOIN orgs o ON o.id = a.org_id
                 WHERE a.scope_key = ?3 AND a.retired_at IS NULL
                   AND (a.org_id IS NULL OR o.deleted_at IS NULL)
                   AND ((?1 = 'user' AND EXISTS (
                          SELECT 1 FROM users u WHERE u.id = ?2 AND u.deleted_at IS NULL))
                     OR (?1 = 'service_account' AND EXISTS (
                          SELECT 1 FROM service_accounts s
                          JOIN orgs owner_org ON owner_org.id = s.org_id
                           WHERE s.id = ?2 AND owner_org.deleted_at IS NULL)))
                 ON CONFLICT(principal_kind, principal_id, scope_key)
                 DO UPDATE SET role = excluded.role",
                vals![
                    principal_kind,
                    principal_id,
                    scope,
                    role,
                    now,
                    incarnation_id
                ],
            )
            .unchecked(),
        );
        if let Err(error) = self.backend.checked_batch(&statements).await {
            if enforce_owner_cap
                && self.scope_is_organization(scope).await?
                && !self.user_already_owns_scope(principal_id, scope).await?
                && self.count_user_owned_orgs(principal_id).await? >= MAX_ORGS_PER_OWNER
            {
                return Err(OrgOwnerLimitExceeded {
                    max_orgs: MAX_ORGS_PER_OWNER,
                }
                .into());
            }
            return Err(error).context("authorization scope does not identify a live scope");
        }
        Ok(())
    }

    pub(in crate::db) async fn scope_is_organization(&self, scope: &str) -> Result<bool> {
        Ok(self
            .backend
            .query_opt(
                "SELECT 1 FROM authorization_scopes
                  WHERE scope_key = ?1 AND kind = 'organization' AND retired_at IS NULL",
                &vals![scope],
            )
            .await?
            .is_some())
    }

    pub(in crate::db) async fn user_already_owns_scope(
        &self,
        user_id: i64,
        scope: &str,
    ) -> Result<bool> {
        Ok(self
            .backend
            .query_opt(
                "SELECT 1 FROM memberships
                  WHERE principal_kind = 'user' AND principal_id = ?1
                    AND scope_key = ?2 AND role = 'owner'",
                &vals![user_id, scope],
            )
            .await?
            .is_some())
    }

    /// Owner-safety state for a principal at `scope`: `(live_human_owner_count,
    /// target_is_live_human_owner)`.
    ///
    /// Only non-deleted users satisfy the human-owner invariant. Service
    /// accounts may carry an owner role for automation, but can never keep an
    /// organization alive after its final human owner is removed.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub(in crate::db) async fn owner_membership_state(
        &self,
        principal_kind: &str,
        principal_id: i64,
        scope: &str,
    ) -> Result<(i64, bool)> {
        let row = self
            .backend
            .query_opt(
                "SELECT
                   (SELECT COUNT(*) FROM memberships membership
                      WHERE membership.scope_key = ?1
                        AND membership.principal_kind = 'user'
                        AND membership.role = 'owner'
                        AND EXISTS (SELECT 1 FROM users u
                                     WHERE u.id = membership.principal_id
                                       AND u.deleted_at IS NULL)),
                   EXISTS(SELECT 1 FROM memberships membership
                      WHERE membership.scope_key = ?1
                        AND membership.principal_kind = ?2
                        AND membership.principal_id = ?3
                        AND membership.role = 'owner'
                        AND membership.principal_kind = 'user'
                        AND EXISTS (SELECT 1 FROM users u
                                     WHERE u.id = membership.principal_id
                                       AND u.deleted_at IS NULL))",
                &vals![scope, principal_kind, principal_id],
            )
            .await?
            .context("owner-state query returned no row")?;
        let owners: i64 = row.get(0)?;
        let target_owner: i64 = row.get(1)?;
        Ok((owners, principal_kind == "user" && target_owner == 1))
    }

    pub(in crate::db) async fn accept_invitation_inner(
        &self,
        token_hash: &str,
        org_id: i64,
        user_id: i64,
        email: &str,
        audit: Option<(&str, Option<i64>, &str, &str)>,
    ) -> Result<Option<InvitationRecord>> {
        let now = unix_now();
        let record = self
            .backend
            .query_opt(
                "SELECT i.id, i.org_id, i.email, i.scope_key, i.role,
                        i.created_at, i.accepted_at, i.cancelled_at, i.expires_at
                   FROM invitations i JOIN orgs o ON o.id = i.org_id
                  WHERE i.token_hash = ?1 AND i.email = ?2 AND i.org_id = ?5
                    AND i.accepted_at IS NULL AND i.cancelled_at IS NULL
                    AND i.expires_at > ?3 AND o.deleted_at IS NULL
                    AND EXISTS (
                          SELECT 1 FROM user_mailboxes mailbox
                          JOIN users u ON u.id = mailbox.user_id
                           WHERE u.id = ?4 AND mailbox.email = ?2
                             AND u.deleted_at IS NULL
                        )",
                &vals![token_hash, email, now, user_id, org_id],
            )
            .await
            .context("loading invitation by hash")?
            .map(invitation_record_from_row)
            .transpose()?;
        if let Some(record) = &record {
            let membership_incarnation = uuid::Uuid::new_v4().simple().to_string();
            let enforce_owner_cap = record.role == "owner";
            let mut statements = Vec::with_capacity(6);
            if enforce_owner_cap {
                statements.push(CheckedStatement::row_lock(
                    "users",
                    "created_at",
                    "id = ?1 AND deleted_at IS NULL",
                    vals![user_id],
                    1,
                ));
            }
            statements.extend([
                Statement::new(
                    "UPDATE authorization_scopes
                        SET owner_guard_version = owner_guard_version + 1
                      WHERE scope_key = ?1 AND retired_at IS NULL
                        AND (?2 = 0 OR kind != 'organization' OR (
                              SELECT COUNT(*)
                                FROM memberships owned_orgs
                                JOIN authorization_scopes owned_scope
                                  ON owned_scope.scope_key = owned_orgs.scope_key
                               WHERE owned_orgs.principal_kind = 'user'
                                 AND owned_orgs.principal_id = ?3
                                 AND owned_orgs.role = 'owner'
                                 AND owned_scope.kind = 'organization'
                                 AND owned_orgs.scope_key != ?1
                            ) < ?4)",
                    vals![
                        record.scope,
                        i64::from(enforce_owner_cap),
                        user_id,
                        MAX_ORGS_PER_OWNER
                    ],
                )
                .expecting(1),
                Statement::new(
                    "UPDATE invitations SET accepted_at = ?5, secret_enc = NULL
                          WHERE id = ?1 AND token_hash = ?2 AND email = ?3
                            AND accepted_at IS NULL AND cancelled_at IS NULL
                            AND expires_at > ?5 AND org_id = ?6
                            AND EXISTS (
                                  SELECT 1 FROM user_mailboxes mailbox
                                  JOIN users u ON u.id = mailbox.user_id
                                   WHERE u.id = ?4 AND mailbox.email = ?3
                                     AND u.deleted_at IS NULL
                                )",
                    vals![record.id, token_hash, email, user_id, now, org_id],
                )
                .expecting(1),
                Statement::new(
                    "INSERT INTO memberships
                           (principal_kind, principal_id, scope_key, role, created_at,
                            incarnation_id)
                         SELECT 'user', ?1, i.scope_key, i.role, ?3, ?4
                           FROM invitations i
                          WHERE i.id = ?2 AND i.accepted_at = ?3
                            AND NOT EXISTS (
                              SELECT 1 FROM memberships m
                               WHERE m.principal_kind = 'user'
                                 AND m.principal_id = ?1
                                 AND m.scope_key = i.scope_key)",
                    vals![user_id, record.id, now, membership_incarnation],
                )
                .expecting(1),
                Statement::new(
                    "DELETE FROM live_invitations WHERE invitation_id = ?1",
                    vals![record.id],
                )
                .expecting(1),
            ]);
            if let Some((actor_kind, actor_id, actor_label, event_id)) = audit {
                statements.push(
                    Statement::new(
                        "INSERT INTO audit_log
                         (outbox_event_id, actor_kind, actor_id, actor_label,
                          action, scope, detail, created_at)
                         VALUES (?1, ?2, ?3, ?4, 'invitation.accept', ?5, ?6, ?7)",
                        vals![
                            event_id,
                            actor_kind,
                            actor_id,
                            sanitize_log_text(actor_label),
                            sanitize_log_text(&record.scope),
                            format!("invitation_id={}", record.id),
                            now
                        ],
                    )
                    .expecting(1),
                );
            }
            if let Err(error) = self.backend.checked_batch(&statements).await {
                if enforce_owner_cap
                    && self.scope_is_organization(&record.scope).await?
                    && !self.user_already_owns_scope(user_id, &record.scope).await?
                    && self.count_user_owned_orgs(user_id).await? >= MAX_ORGS_PER_OWNER
                {
                    return Err(OrgOwnerLimitExceeded {
                        max_orgs: MAX_ORGS_PER_OWNER,
                    }
                    .into());
                }
                return Err(error);
            }
            let mut accepted = record.clone();
            accepted.accepted_at = Some(now);
            return Ok(Some(accepted));
        }
        Ok(None)
    }
}
