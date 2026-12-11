//! Sessions helpers in the identity capability.

use super::*;

impl Database {
    /// Validates the cookie's original UUID without adopting a recycled owner.
    pub(in crate::db) async fn validate_session_at(
        &self,
        secret: &str,
        now: i64,
    ) -> Result<Option<SessionAuth>> {
        use aos_hub_model::auth::session::ABSOLUTE_LIFETIME_SECS;
        use aos_hub_model::auth::session::IDLE_TIMEOUT_SECS;

        let hash = aos_hub_model::auth::token::sha256_hex(secret);
        let Some(row) = self
            .backend
            .query_opt(
                "SELECT s.user_id, s.auth_level, s.last_authenticated_at, s.expires_at,
                    s.created_at, s.last_seen_at, s.owner_incarnation,
                    s.authentication_method, s.authentication_provider, s.reauthentication_generation
             FROM sessions s JOIN users u ON u.id = s.user_id
             WHERE s.id_hash = ?1 AND u.deleted_at IS NULL
               AND s.owner_incarnation IS NOT NULL
               AND s.owner_incarnation = u.principal_incarnation",
                &vals![hash],
            )
            .await
            .context("loading session by hash")?
        else {
            return Ok(None);
        };
        let user_id: i64 = row.get(0)?;
        let owner_incarnation: String = row.get(6)?;
        if direct_identity::validate_actor_incarnation(
            aos_hub_model::domain::Principal::user(user_id),
            &owner_incarnation,
        )
        .is_err()
        {
            return Ok(None);
        }
        let created_at: i64 = row.get(4)?;
        let last_seen_at: i64 = row.get(5)?;
        let expires_at: i64 = row.get(3)?;
        // LIFE-14: sessions created at or before a snapshot restore floor never
        // survive across a restore even if copied outside the archive filter.
        let restore_rev = self.restore_revocation_state().await?;
        if restore_rev
            .floor_at
            .is_some_and(|floor| created_at <= floor)
        {
            return Ok(None);
        }
        // Strict inequality matches `Hub.Iam.Session.live`: a session is live
        // iff `now < expires_at && now < last_seen_at + idle && now < created_at + absolute`.
        let dead = now >= expires_at
            || now >= last_seen_at.saturating_add(IDLE_TIMEOUT_SECS)
            || now >= created_at.saturating_add(ABSOLUTE_LIFETIME_SECS);
        if dead {
            // Respect `Hub.Iam.Session.prunable_dead`: never delete a dead row
            // until it is strictly past its death boundary by the clock-skew
            // grace margin so a slower replica within skew is never cut off.
            let skew = crate::db::retention_prune::RETENTION_CLOCK_SKEW_GRACE_SECS;
            let prunable = now > expires_at.saturating_add(skew)
                || now
                    > last_seen_at
                        .saturating_add(IDLE_TIMEOUT_SECS)
                        .saturating_add(skew)
                || now
                    > created_at
                        .saturating_add(ABSOLUTE_LIFETIME_SECS)
                        .saturating_add(skew);
            if prunable {
                self.backend
                    .execute(
                        "DELETE FROM sessions WHERE id_hash = ?1 AND user_id = ?2
                           AND owner_incarnation = ?3 AND created_at = ?4 AND expires_at = ?5",
                        &vals![hash, user_id, owner_incarnation, created_at, expires_at],
                    )
                    .await?;
            }
            return Ok(None);
        }

        // Same-second or slower-clock reads avoid a bookkeeping write and never
        // move `last_seen_at` backwards. Every actual update remains tied to
        // the original session UUID and live account UUID.
        self.backend
            .execute(
                "UPDATE sessions SET last_seen_at = ?2
             WHERE id_hash = ?1 AND user_id = ?3 AND created_at = ?4
               AND expires_at = ?5 AND owner_incarnation = ?6
               AND (last_seen_at IS NULL OR last_seen_at < ?2)
               AND EXISTS (SELECT 1 FROM users u WHERE u.id = sessions.user_id
                 AND u.deleted_at IS NULL AND u.principal_incarnation = ?6)",
                &vals![
                    hash,
                    now,
                    user_id,
                    created_at,
                    expires_at,
                    owner_incarnation
                ],
            )
            .await?;
        let auth = SessionAuth {
            owner_incarnation,
            session_id_hash: hash,
            user_id,
            auth_level: row.get(1)?,
            last_authenticated_at: row.get(2)?,
            expires_at,
            authentication: SessionAuthentication::from_database(
                &row.get::<String>(7)?,
                row.get(8)?,
            )?,
            reauthentication_generation: row.get(9)?,
        };
        if !self.session_auth_is_current_at(&auth, now).await? {
            return Ok(None);
        }
        Ok(Some(auth))
    }
}
