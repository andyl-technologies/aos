//! Membership reads in the identity capability.

use super::*;

impl Database {
    /// Reads one direct membership together with its stable row identity.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed persisted data.
    pub async fn membership_snapshot(
        &self,
        principal_kind: &str,
        principal_id: i64,
        scope: &str,
    ) -> Result<Option<MembershipSnapshot>> {
        self.backend
            .query_opt(
                "SELECT id, incarnation_id, role FROM memberships
                  WHERE principal_kind = ?1 AND principal_id = ?2 AND scope_key = ?3",
                &vals![principal_kind, principal_id, scope],
            )
            .await?
            .map(|row| {
                Ok(MembershipSnapshot {
                    id: row.get(0)?,
                    incarnation_id: row.get(1)?,
                    role: row.get(2)?,
                })
            })
            .transpose()
    }

    /// Lists live direct memberships at `scope`, optionally filtered by
    /// `principal_kind` (`"user"` or `"service_account"`).
    ///
    /// Deleted users and service accounts belonging to deleted organizations
    /// are excluded. Results are ordered deterministically by
    /// `(principal_kind, principal_ref)`.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed persisted data.
    pub async fn list_memberships_at_scope(
        &self,
        scope: &str,
        principal_kind: Option<&str>,
    ) -> Result<Vec<ScopeMembershipRecord>> {
        let mut records = Vec::new();
        if principal_kind.is_none() || principal_kind == Some("user") {
            let rows = self
                .backend
                .query(
                    "SELECT u.email, m.scope_key, m.role
                       FROM memberships m
                       JOIN users u ON u.id = m.principal_id
                      WHERE m.scope_key = ?1
                        AND m.principal_kind = 'user'
                        AND u.deleted_at IS NULL
                      ORDER BY u.email ASC, m.id ASC",
                    &vals![scope],
                )
                .await?;
            for row in rows {
                records.push(ScopeMembershipRecord {
                    principal_kind: "user".to_string(),
                    principal_ref: row.get(0)?,
                    scope: row.get(1)?,
                    role: row.get(2)?,
                });
            }
        }
        if principal_kind.is_none() || principal_kind == Some("service_account") {
            let rows = self
                .backend
                .query(
                    "SELECT o.slug, s.name, m.scope_key, m.role
                       FROM memberships m
                       JOIN service_accounts s ON s.id = m.principal_id
                       JOIN orgs o ON o.id = s.org_id
                      WHERE m.scope_key = ?1
                        AND m.principal_kind = 'service_account'
                        AND o.deleted_at IS NULL
                      ORDER BY o.slug ASC, s.name ASC, m.id ASC",
                    &vals![scope],
                )
                .await?;
            for row in rows {
                let org_slug: String = row.get(0)?;
                let name: String = row.get(1)?;
                records.push(ScopeMembershipRecord {
                    principal_kind: "service_account".to_string(),
                    principal_ref: format!("{org_slug}/{name}"),
                    scope: row.get(2)?,
                    role: row.get(3)?,
                });
            }
        }
        records.sort_by(|left, right| {
            left.principal_kind
                .cmp(&right.principal_kind)
                .then_with(|| left.principal_ref.cmp(&right.principal_ref))
        });
        Ok(records)
    }

    /// Whether a live (unexpired, unaccepted) invitation exists for `email`.
    ///
    /// Used by the `invite_only` signup gate. A user invited to any org may
    /// create their own org (RFC-0004 "open membership-by-invitation").
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn has_pending_invitation(&self, email: &str) -> Result<bool> {
        let now = unix_now();
        let count: i64 = self
            .backend
            .query_opt(
                "SELECT COUNT(*) FROM invitations
                 WHERE email = ?1 AND accepted_at IS NULL
                   AND cancelled_at IS NULL AND expires_at > ?2",
                &vals![email, now],
            )
            .await?
            .context("invitation count query returned no row")?
            .get(0)?;
        Ok(count > 0)
    }

    // -- tenancy: invitations ------------------------------------------------

    /// Lists every invitation owned by an organization, newest first.
    ///
    /// Terminal invitations remain visible for audit. Expiry is derived from
    /// the stored deadline rather than materialized by a background job.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed persisted data.
    pub async fn list_invitations(&self, org_id: i64) -> Result<Vec<InvitationRecord>> {
        self.backend
            .query(
                "SELECT id, org_id, email, scope_key, role, created_at,
                        accepted_at, cancelled_at, expires_at
                   FROM invitations WHERE org_id = ?1
                  ORDER BY created_at DESC, id DESC",
                &vals![org_id],
            )
            .await?
            .into_iter()
            .map(invitation_record_from_row)
            .collect()
    }

    /// Finds a live invitation for the same email and membership scope.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn pending_invitation_for(
        &self,
        org_id: i64,
        email: &str,
        scope: &str,
    ) -> Result<Option<i64>> {
        let now = unix_now();
        self.backend
            .query_opt(
                "SELECT id FROM invitations
                  WHERE org_id = ?1 AND email = ?2 AND scope_key = ?3
                    AND accepted_at IS NULL AND cancelled_at IS NULL
                    AND expires_at > ?4
                  ORDER BY created_at DESC, id DESC LIMIT 1",
                &vals![org_id, email, scope, now],
            )
            .await?
            .map(|row| row.get(0))
            .transpose()
    }
}
