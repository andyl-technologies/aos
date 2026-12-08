//! Durable, cross-replica replay admission for hardened egress.
//!
//! The gateway authenticates a request first, then calls
//! [`Database::admit_egress_request`] before it performs any upstream side
//! effect. The nonce primary key is the single-use boundary. All gateway
//! replicas therefore have to share one strongly-consistent database (for
//! example PostgreSQL); a file-backed SQLite database is suitable only for a
//! singleton gateway, while still preserving admission across restarts.

use anyhow::{bail, Result};

use super::Database;

/// Maximum clock skew tolerated between gateway replicas when pruning expired
/// egress nonces (seconds).
///
/// A nonce row is retained until `expires_at + EGRESS_NONCE_SKEW_GRACE_SECS < accepted_at`
/// so a fast-clock replica cannot prune a nonce that a slower replica still
/// considers unexpired and would otherwise accept on replay.
pub const EGRESS_NONCE_SKEW_GRACE_SECS: i64 = 30;

/// Maximum permitted lifetime of an admitted egress nonce ahead of admission
/// (60s replay window plus 30s clock-skew margin).
pub const EGRESS_NONCE_MAX_LIFETIME_SECS: i64 = 90;

impl Database {
    /// Atomically admits one authenticated egress request exactly once.
    ///
    /// Rows that have passed their expiry by more than
    /// [`EGRESS_NONCE_SKEW_GRACE_SECS`] are reclaimed before the guarded
    /// insert. The insert itself is one database statement whose primary-key
    /// conflict is reported as `Ok(false)`, so two replicas cannot both observe
    /// admission. Callers must not start an upstream request unless this method
    /// returns `Ok(true)`.
    ///
    /// # Errors
    ///
    /// Returns an error when the nonce or request digest is malformed, the
    /// expiry is not after admission, the expiry exceeds
    /// [`EGRESS_NONCE_MAX_LIFETIME_SECS`] beyond `accepted_at`, or the database
    /// operation fails.
    pub async fn admit_egress_request(
        &self,
        nonce: &str,
        request_digest: &str,
        accepted_at: i64,
        expires_at: i64,
    ) -> Result<bool> {
        if !(32..=128).contains(&nonce.len())
            || nonce.chars().any(|character| character.is_control())
        {
            bail!("hardened-egress nonce is malformed");
        }
        if request_digest.len() != 64
            || !request_digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
        {
            bail!("hardened-egress request digest is malformed");
        }
        if expires_at <= accepted_at {
            bail!("hardened-egress nonce expiry must be in the future at admission");
        }
        let max_expires_at = accepted_at.saturating_add(EGRESS_NONCE_MAX_LIFETIME_SECS);
        if expires_at > max_expires_at {
            bail!(
                "hardened-egress nonce expiry exceeds maximum lifetime ({EGRESS_NONCE_MAX_LIFETIME_SECS}s)"
            );
        }

        // Only prune nonces whose expiry plus the replica skew bound has
        // strictly passed, so a fast replica never forgets a nonce a slower
        // replica would still honour.
        let prune_before = accepted_at.saturating_sub(EGRESS_NONCE_SKEW_GRACE_SECS);
        self.backend
            .execute(
                "DELETE FROM egress_request_nonces WHERE expires_at < ?1",
                &vals![prune_before],
            )
            .await?;
        let changed = self
            .backend
            .execute(
                "INSERT INTO egress_request_nonces
                   (nonce, request_digest, accepted_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(nonce) DO NOTHING",
                &vals![nonce, request_digest, accepted_at, expires_at],
            )
            .await?;
        Ok(changed == 1)
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use super::*;

    #[tokio::test]
    async fn admission_is_single_effect_across_instances_and_restart() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("egress.db");
        let left = Arc::new(Database::open(&path).await.unwrap());
        let right = Arc::new(Database::open(&path).await.unwrap());
        let effects = Arc::new(AtomicUsize::new(0));
        let nonce = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG";
        let digest = "a".repeat(64);

        let attempt = |database: Arc<Database>, effects: Arc<AtomicUsize>, digest: String| async move {
            if database
                .admit_egress_request(nonce, &digest, 1_700_000_000, 1_700_000_060)
                .await
                .unwrap()
            {
                effects.fetch_add(1, Ordering::SeqCst);
            }
        };
        tokio::join!(
            attempt(Arc::clone(&left), Arc::clone(&effects), digest.clone()),
            attempt(Arc::clone(&right), Arc::clone(&effects), digest.clone()),
        );
        assert_eq!(effects.load(Ordering::SeqCst), 1);

        drop(left);
        drop(right);
        let restarted = Database::open(&path).await.unwrap();
        assert!(!restarted
            .admit_egress_request(nonce, &digest, 1_700_000_001, 1_700_000_061)
            .await
            .unwrap());
        assert_eq!(effects.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn admission_rejects_non_future_expiry_on_every_instance() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("egress-future.db");
        let left = Database::open(&path).await.unwrap();
        let right = Database::open(&path).await.unwrap();
        let digest = "b".repeat(64);
        for database in [&left, &right] {
            assert!(database
                .admit_egress_request(
                    "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG",
                    &digest,
                    1_700_000_060,
                    1_700_000_060,
                )
                .await
                .is_err());
        }
    }

    #[tokio::test]
    async fn skew_grace_prevents_premature_nonce_pruning_and_caps_lifetime() {
        let database = Database::open_in_memory().await.unwrap();
        let digest = "c".repeat(64);
        let nonce_one = "nonceoneabcdefghijklmnopqrstuvwxyz012345678";
        let nonce_two = "noncetwoabcdefghijklmnopqrstuvwxyz012345678";
        let nonce_three = "noncethreeabcdefghijklmnopqrstuvwxyz0123456";

        // Excessive expiry beyond the bounded lifetime is refused.
        assert!(database
            .admit_egress_request(
                nonce_one,
                &digest,
                1_700_000_000,
                1_700_000_000 + EGRESS_NONCE_MAX_LIFETIME_SECS + 1,
            )
            .await
            .is_err());

        // Admit nonce_one expiring at 1_700_000_060.
        assert!(database
            .admit_egress_request(nonce_one, &digest, 1_700_000_000, 1_700_000_060)
            .await
            .unwrap());

        // A fast-clock replica admitting nonce_two within the skew grace window
        // after nonce_one's expiry must not prune nonce_one.
        let within_grace = 1_700_000_060 + EGRESS_NONCE_SKEW_GRACE_SECS;
        assert!(database
            .admit_egress_request(nonce_two, &digest, within_grace, within_grace + 60)
            .await
            .unwrap());

        // A slower replica that still considers nonce_one unexpired must still
        // see the retained row and reject the replay.
        assert!(!database
            .admit_egress_request(nonce_one, &digest, 1_700_000_055, 1_700_000_060)
            .await
            .unwrap());

        // Once the expiry plus skew grace has strictly passed, pruning reclaims
        // nonce_one cleanly.
        let past_grace = 1_700_000_060 + EGRESS_NONCE_SKEW_GRACE_SECS + 1;
        assert!(database
            .admit_egress_request(nonce_three, &digest, past_grace, past_grace + 60)
            .await
            .unwrap());
        let retained = database
            .backend
            .query_opt(
                "SELECT 1 FROM egress_request_nonces WHERE nonce = ?1",
                &vals![nonce_one],
            )
            .await
            .unwrap();
        assert!(retained.is_none());
    }
}
