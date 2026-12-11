//! Credentials reads in the topology capability.

use super::*;

impl Database {
    /// Look up a WebAuthn credential by its base64url credential id.
    ///
    /// Returns `Ok(None)` when no active credential with that id is registered,
    /// when the passkey was removed (`c.deleted_at IS NOT NULL`), when its
    /// owning user has been soft-deleted (`u.deleted_at IS NULL`), or when the
    /// passkey's recorded `owner_incarnation` does not match the user's current
    /// `principal_incarnation` (`IAM-36`).
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn webauthn_credential_by_id(
        &self,
        credential_id: &str,
    ) -> Result<Option<WebauthnCredentialRecord>> {
        self.backend
            .query_opt(
                "SELECT c.id, c.user_id, c.credential_id, c.public_key, c.sign_count,
                        c.transports, c.label, c.created_at, c.last_used_at,
                        c.owner_incarnation
                  FROM webauthn_credentials c
                  JOIN users u ON u.id = c.user_id
                 WHERE c.credential_id = ?1
                   AND c.deleted_at IS NULL
                   AND u.deleted_at IS NULL
                   AND c.owner_incarnation IS NOT NULL
                   AND c.owner_incarnation = u.principal_incarnation",
                &vals![credential_id],
            )
            .await
            .context("loading webauthn credential by id")?
            .map(|row| row_to_webauthn_credential(&row))
            .transpose()
    }

    /// Reads an unexpired WebAuthn challenge by value and `kind` without
    /// consuming it.
    ///
    /// Used by atomic registration and assertion ceremonies that validate the
    /// response against the staged challenge and then consume the challenge
    /// together with the credential write in one `checked_batch`.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn peek_webauthn_challenge(
        &self,
        challenge: &str,
        kind: &str,
    ) -> Result<Option<WebauthnChallengeRecord>> {
        let now = unix_now();
        self.backend
            .query_opt(
                "SELECT challenge, user_id, kind, expires_at,
                        session_id_hash, reauthentication_generation
                   FROM webauthn_challenges
                  WHERE challenge = ?1 AND kind = ?2 AND expires_at > ?3",
                &vals![challenge, kind, now],
            )
            .await
            .context("loading webauthn challenge")?
            .map(|row| row_to_webauthn_challenge(&row))
            .transpose()
    }

    /// Reads the email address of an unconsumed, unexpired magic link without
    /// consuming it.
    ///
    /// Used by [`Database::consume_magic_link_and_create_session`] callers so
    /// policy checks and user resolution happen before the single atomic
    /// consume-and-create-session transaction.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn peek_magic_link(&self, secret: &str) -> Result<Option<String>> {
        let hash = aos_hub_model::auth::token::sha256_hex(secret);
        let now = unix_now();
        self.backend
            .query_opt(
                "SELECT email FROM magic_links
                  WHERE token_hash = ?1 AND consumed_at IS NULL AND expires_at > ?2",
                &vals![hash, now],
            )
            .await
            .context("loading magic link by hash")?
            .map(|row| row.get(0))
            .transpose()
    }

    /// Returns the current credential generation for one purpose.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn current_binding_credential(
        &self,
        binding_id: i64,
        purpose: &str,
    ) -> Result<Option<BindingCredentialRevisionRecord>> {
        let generation: Option<i64> = self
            .backend
            .query_opt(
                "SELECT current_generation FROM binding_credential_heads
                 WHERE binding_id = ?1 AND purpose = ?2",
                &vals![binding_id, purpose],
            )
            .await?
            .map(|row| row.get(0))
            .transpose()?;
        match generation {
            Some(generation) => {
                self.binding_credential_revision(binding_id, purpose, generation)
                    .await
            }
            None => Ok(None),
        }
    }
}
