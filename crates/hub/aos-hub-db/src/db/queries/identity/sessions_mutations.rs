//! Sessions mutations in the identity capability.

use super::*;

impl Database {
    // -- auth: human sessions -----------------------------------------------

    /// Create a session for `user_id`, returning the opaque cookie secret.
    ///
    /// The original user UUID is pinned at mint; only the SHA-256 hash of the
    /// cookie secret is stored. `ttl_secs` is the
    /// session's **absolute** lifetime: `expires_at` is stamped to
    /// `now + ttl_secs` (callers pass
    /// [`ABSOLUTE_LIFETIME_SECS`](aos_hub_model::auth::session::ABSOLUTE_LIFETIME_SECS)).
    /// An independent idle timeout is enforced in
    /// [`validate_session`](Self::validate_session) via `last_seen_at`.
    /// `auth_level` is `1` for a sudo-capable session (the user
    /// re-authenticated) and `0` otherwise; `last_authenticated_at` is stamped
    /// to now so the sudo window is meaningful.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or an unavailable live canonical owner.
    pub async fn create_session(
        &self,
        user_id: i64,
        ttl_secs: i64,
        auth_level: i64,
    ) -> Result<String> {
        self.create_session_with_authentication(
            user_id,
            ttl_secs,
            auth_level,
            &SessionAuthentication::LegacyLocal,
        )
        .await
    }

    /// Creates a session and retains the evidence that authenticated it.
    ///
    /// # Errors
    ///
    /// Returns an error when the evidence is malformed or on database failure.
    pub async fn create_session_with_authentication(
        &self,
        user_id: i64,
        ttl_secs: i64,
        auth_level: i64,
        authentication: &SessionAuthentication,
    ) -> Result<String> {
        // This port is reached after fresh authentication. Establish a legacy
        // user's UUID here, never while accepting an old cookie; the insert
        // below pins the winning UUID and refuses a changed numeric owner.
        let owner_incarnation = self
            .ensure_principal_incarnation(aos_hub_model::domain::Principal::user(user_id))
            .await?;
        let secret = aos_hub_model::auth::session::new_session_secret();
        let hash = aos_hub_model::auth::token::sha256_hex(&secret);
        let now = unix_now();
        let (method, provider) = authentication.database_values();
        if let Some(provider) = provider {
            anyhow::ensure!(
                !provider.is_empty()
                    && provider.len() <= 2048
                    && !provider.chars().any(char::is_control),
                "session authentication provider is invalid"
            );
        }
        let affected = self
            .backend
            .execute(
                "INSERT INTO sessions
             (id_hash, user_id, created_at, last_seen_at, expires_at, auth_level,
              last_authenticated_at, authentication_method, authentication_provider, owner_incarnation)
             SELECT ?1, u.id, ?3, ?3, ?4, ?5, ?3, ?6, ?7, u.principal_incarnation FROM users u
              WHERE u.id = ?2 AND u.deleted_at IS NULL AND u.principal_incarnation = ?8",
                &vals![
                    hash,
                    user_id,
                    now,
                    now + ttl_secs,
                    auth_level,
                    method,
                    provider,
                    owner_incarnation
                ],
            )
            .await?;
        if affected != 1 {
            bail!("session owner does not identify a live user");
        }
        Ok(secret)
    }

    /// Validate a session cookie secret, returning its [`SessionAuth`].
    ///
    /// Accepts the secret when its hash is known and the session is live under
    /// all three lifetime bounds, then bumps `last_seen_at` to now (sliding
    /// the idle window). Returns `Ok(None)` for an unknown session or one that
    /// has crossed any bound:
    ///
    /// - **absolute deadline**: `now >= expires_at` (the
    ///   [`ABSOLUTE_LIFETIME_SECS`](aos_hub_model::auth::session::ABSOLUTE_LIFETIME_SECS)
    ///   cap stamped at creation, also covered by `created_at`);
    /// - **idle timeout**: `now - last_seen_at` exceeds
    ///   [`IDLE_TIMEOUT_SECS`](aos_hub_model::auth::session::IDLE_TIMEOUT_SECS);
    /// - **absolute lifetime**: `now - created_at` exceeds
    ///   [`ABSOLUTE_LIFETIME_SECS`](aos_hub_model::auth::session::ABSOLUTE_LIFETIME_SECS).
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn validate_session(&self, secret: &str) -> Result<Option<SessionAuth>> {
        self.validate_session_at(secret, unix_now()).await
    }

    /// The signed-in user's email for a session secret, without bumping
    /// `last_seen_at` (the masthead reads this on every page render).
    ///
    /// Returns `None` when the secret is unknown, the session is expired, or
    /// the user was deleted, or its original canonical owner pin is missing,
    /// malformed, or differs from the current user.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn session_email(&self, secret: &str) -> Result<Option<String>> {
        use aos_hub_model::auth::session::{ABSOLUTE_LIFETIME_SECS, IDLE_TIMEOUT_SECS};

        let hash = aos_hub_model::auth::token::sha256_hex(secret);
        let now = unix_now();
        let Some(row) = self
            .backend
            .query_opt(
                "SELECT u.email, s.user_id, s.owner_incarnation, s.created_at
                 FROM sessions s JOIN users u ON u.id = s.user_id
                 WHERE s.id_hash = ?1
                   AND s.expires_at > ?2
                   AND s.last_seen_at + ?3 > ?2
                   AND s.created_at + ?4 > ?2
                   AND u.deleted_at IS NULL
                   AND s.owner_incarnation IS NOT NULL
                   AND s.owner_incarnation = u.principal_incarnation",
                &vals![hash, now, IDLE_TIMEOUT_SECS, ABSOLUTE_LIFETIME_SECS],
            )
            .await
            .context("loading session email")?
        else {
            return Ok(None);
        };
        let user_id: i64 = row.get(1)?;
        let owner_incarnation: String = row.get(2)?;
        let created_at: i64 = row.get(3)?;
        let restore_rev = self.restore_revocation_state().await?;
        if restore_rev
            .floor_at
            .is_some_and(|floor| created_at <= floor)
        {
            return Ok(None);
        }
        if direct_identity::validate_actor_incarnation(
            aos_hub_model::domain::Principal::user(user_id),
            &owner_incarnation,
        )
        .is_err()
        {
            return Ok(None);
        }
        Ok(Some(row.get(0)?))
    }

    /// Revoke a single session by its cookie secret, atomically clearing any
    /// WebAuthn reauthentication challenges bound to that session (`IAM-33`).
    ///
    /// A no-op when the secret is unknown.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn revoke_session(&self, secret: &str) -> Result<()> {
        let hash = aos_hub_model::auth::token::sha256_hex(secret);
        self.backend
            .checked_batch(&[
                Statement::new(
                    "DELETE FROM webauthn_challenges WHERE session_id_hash = ?1",
                    vals![hash],
                )
                .unchecked(),
                Statement::new("DELETE FROM sessions WHERE id_hash = ?1", vals![hash]).unchecked(),
            ])
            .await?;
        Ok(())
    }

    /// Revoke every session belonging to a user ("sign out everywhere"),
    /// atomically clearing any session-bound WebAuthn challenges (`IAM-33`).
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn revoke_all_user_sessions(&self, user_id: i64) -> Result<()> {
        self.backend
            .checked_batch(&[
                Statement::new(
                    "DELETE FROM webauthn_challenges
                      WHERE session_id_hash IN (
                        SELECT id_hash FROM sessions WHERE user_id = ?1
                      )",
                    vals![user_id],
                )
                .unchecked(),
                Statement::new("DELETE FROM sessions WHERE user_id = ?1", vals![user_id])
                    .unchecked(),
            ])
            .await?;
        Ok(())
    }

    /// Elevate a live session to sudo: set `auth_level = 1`, stamp
    /// `last_authenticated_at = now`, and advance `last_seen_at` monotonically.
    ///
    /// # Errors
    ///
    /// Returns an error when the session is unknown, expired, idle-dead,
    /// belongs to a deleted/recycled user, or on database failure.
    pub async fn elevate_session(&self, secret: &str) -> Result<()> {
        self.elevate_session_with_authentication(secret, &SessionAuthentication::LegacyLocal)
            .await
    }

    /// Elevates a live session and replaces its retained authentication evidence.
    ///
    /// Guards the single-row update with every `Hub.Iam.Session.live` predicate
    /// (absolute deadline, idle timeout, absolute lifetime, and live matching
    /// owner incarnation) and advances `last_seen_at` monotonically so an
    /// expired, revoked, or idle-dead session cannot be resurrected by
    /// re-authentication.
    ///
    /// # Errors
    ///
    /// Returns an error when the evidence is malformed, the session is not live
    /// for an active owner, or on database failure.
    pub async fn elevate_session_with_authentication(
        &self,
        secret: &str,
        authentication: &SessionAuthentication,
    ) -> Result<()> {
        use aos_hub_model::auth::session::{ABSOLUTE_LIFETIME_SECS, IDLE_TIMEOUT_SECS};

        let hash = aos_hub_model::auth::token::sha256_hex(secret);
        let now = unix_now();
        let (method, provider) = authentication.database_values();
        if let Some(provider) = provider {
            anyhow::ensure!(
                !provider.is_empty()
                    && provider.len() <= 2048
                    && !provider.chars().any(char::is_control),
                "session authentication provider is invalid"
            );
        }
        self.backend
            .checked_batch(&[Statement::new(
                "UPDATE sessions
                    SET auth_level = 1,
                        last_authenticated_at = ?2,
                        last_seen_at = CASE
                            WHEN last_seen_at IS NULL OR last_seen_at < ?2 THEN ?2
                            ELSE last_seen_at
                        END,
                        authentication_method = ?3,
                        authentication_provider = ?4,
                        reauthentication_generation = reauthentication_generation + 1
                  WHERE id_hash = ?1
                    AND expires_at > ?2
                    AND last_seen_at + ?5 > ?2
                    AND created_at + ?6 > ?2
                    AND owner_incarnation IS NOT NULL
                    AND EXISTS (
                          SELECT 1 FROM users u
                           WHERE u.id = sessions.user_id
                             AND u.deleted_at IS NULL
                             AND u.principal_incarnation = sessions.owner_incarnation)",
                vals![
                    hash,
                    now,
                    method,
                    provider,
                    IDLE_TIMEOUT_SECS,
                    ABSOLUTE_LIFETIME_SECS
                ],
            )
            .expecting(1)])
            .await
            .context("session is unknown, expired, or its owner is no longer live")?;
        Ok(())
    }
}
