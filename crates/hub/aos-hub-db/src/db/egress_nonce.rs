//! Durable, cross-replica replay admission for hardened egress.
//!
//! The gateway authenticates a request first, then calls
//! [`Database::admit_egress_request`] before it performs any upstream side
//! effect. The nonce primary key is the single-use boundary. All gateway
//! replicas therefore have to share one strongly-consistent database (for
//! example PostgreSQL); a file-backed SQLite database is suitable only for a
//! singleton gateway, while still preserving admission across restarts.

use anyhow::{Result, bail};
use sha2::{Digest as _, Sha256};

use super::Database;

/// Domain prefix separating hybrid ingress replay nonces from hardened egress
/// nonces within `egress_request_nonces`.
const HYBRID_INGRESS_NONCE_PREFIX: &str = "hybrid-ingress-v1:";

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
    /// The insert itself is one database statement whose primary-key conflict
    /// is reported as `Ok(false)`, so two replicas cannot both observe
    /// admission. Callers must not start an upstream request unless this method
    /// returns `Ok(true)`. Expired rows are reclaimed out-of-band by
    /// [`Self::prune_expired_egress_nonces`] rather than on every hot request.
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
        self.admit_nonce_with_max_lifetime(
            nonce,
            request_digest,
            accepted_at,
            expires_at,
            EGRESS_NONCE_MAX_LIFETIME_SECS,
        )
        .await
    }

    /// Validates and atomically inserts one single-use replay nonce bounded by
    /// `max_lifetime_secs` ahead of `accepted_at`.
    async fn admit_nonce_with_max_lifetime(
        &self,
        nonce: &str,
        request_digest: &str,
        accepted_at: i64,
        expires_at: i64,
        max_lifetime_secs: i64,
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
        if max_lifetime_secs <= 0 {
            bail!("hardened-egress maximum nonce lifetime must be positive");
        }
        let max_expires_at = accepted_at.saturating_add(max_lifetime_secs);
        if expires_at > max_expires_at {
            bail!("hardened-egress nonce expiry exceeds maximum lifetime ({max_lifetime_secs}s)");
        }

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

    /// Reclaims expired rows from `egress_request_nonces` strictly past the
    /// replica clock-skew grace window ([`EGRESS_NONCE_SKEW_GRACE_SECS`]).
    ///
    /// Intended for periodic background housekeeping so hot mutating requests
    /// never incur a table-wide `DELETE` lock or scan on every `POST`.
    ///
    /// # Errors
    ///
    /// Returns an error if the database deletion fails.
    pub async fn prune_expired_egress_nonces(&self, now: i64) -> Result<u64> {
        // Only prune nonces whose expiry plus the replica skew bound has
        // strictly passed, so a fast replica never forgets a nonce a slower
        // replica would still honour.
        let prune_before = now.saturating_sub(EGRESS_NONCE_SKEW_GRACE_SECS);
        self.backend
            .execute(
                "DELETE FROM egress_request_nonces WHERE expires_at < ?1",
                &vals![prune_before],
            )
            .await
    }

    /// Atomically admits one authenticated mutating hybrid ingress envelope
    /// exactly once across replicas and restarts.
    ///
    /// Uses a domain-separated key inside `egress_request_nonces` so captured
    /// mutating requests cannot be replayed inside their route-specific ingress
    /// validity window, while inheriting `EGRESS_NONCE_SKEW_GRACE_SECS` expiry
    /// pruning. The maximum accepted nonce lifetime is bounded by
    /// [`crate::hybrid_ingress::max_assertion_lifetime_secs`] (30s for ordinary
    /// routes, [`crate::hybrid_ingress::LONG_RPC_LIFETIME_SECONDS`] for heavy
    /// publication control RPCs) plus `EGRESS_NONCE_SKEW_GRACE_SECS` (60s for
    /// ordinary routes, 150s for heavy publication control RPCs).
    ///
    /// # Errors
    ///
    /// Returns an error when the assertion lacks request or deployment
    /// identity, is already expired, is refused due to post-restore quarantine,
    /// exceeds the route-specific maximum nonce lifetime, or when database
    /// persistence fails.
    pub async fn admit_hybrid_ingress_request(
        &self,
        assertion: &crate::hybrid_ingress::HybridIngressAssertion,
        accepted_at: i64,
    ) -> Result<bool> {
        if assertion.request_id.is_empty() || assertion.deployment_id.is_empty() {
            bail!("hybrid ingress assertion lacks request or deployment identity");
        }
        if assertion.expires_at < accepted_at {
            bail!("hybrid ingress assertion is already expired");
        }
        // RUN-14 / LIFE-13: refuse mutating hybrid ingress envelopes while
        // post-restore reconciliation is pending, and reject any envelope whose
        // deployment incarnation does not match the current durable incarnation.
        self.require_not_restore_quarantined().await?;
        let current_incarnation = self.deployment_incarnation().await?;
        if assertion.effective_incarnation() != current_incarnation {
            return Ok(false);
        }

        let incarnation_bytes = current_incarnation.to_be_bytes();
        let mut nonce_hasher = Sha256::new();
        for part in [
            assertion.deployment_id.as_bytes(),
            incarnation_bytes.as_slice(),
            assertion.request_id.as_bytes(),
        ] {
            nonce_hasher.update((part.len() as u64).to_be_bytes());
            nonce_hasher.update(part);
        }
        let domain_nonce = format!(
            "{HYBRID_INGRESS_NONCE_PREFIX}{}",
            hex::encode(nonce_hasher.finalize())
        );

        let mut digest_hasher = Sha256::new();
        for part in [
            assertion.deployment_id.as_bytes(),
            incarnation_bytes.as_slice(),
            assertion.method.as_bytes(),
            assertion.path_and_query.as_bytes(),
            assertion.body_sha256.as_bytes(),
            assertion.upload_phase.as_deref().unwrap_or("").as_bytes(),
        ] {
            digest_hasher.update((part.len() as u64).to_be_bytes());
            digest_hasher.update(part);
        }
        let request_digest = hex::encode(digest_hasher.finalize());
        // `HybridIngressKey::verify` allows `expires_at == now`; `egress_request_nonces`
        // enforces `CHECK(expires_at > accepted_at)`, so retain at least 1s (+ skew grace).
        let effective_expires_at = assertion.expires_at.max(accepted_at.saturating_add(1));
        let max_lifetime_secs = crate::hybrid_ingress::max_assertion_lifetime_secs(
            &assertion.method,
            &assertion.path_and_query,
        )
        .saturating_add(EGRESS_NONCE_SKEW_GRACE_SECS);

        self.admit_nonce_with_max_lifetime(
            &domain_nonce,
            &request_digest,
            accepted_at,
            effective_expires_at,
            max_lifetime_secs,
        )
        .await
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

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
        assert!(
            !restarted
                .admit_egress_request(nonce, &digest, 1_700_000_001, 1_700_000_061)
                .await
                .unwrap()
        );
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
            assert!(
                database
                    .admit_egress_request(
                        "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG",
                        &digest,
                        1_700_000_060,
                        1_700_000_060,
                    )
                    .await
                    .is_err()
            );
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
        assert!(
            database
                .admit_egress_request(
                    nonce_one,
                    &digest,
                    1_700_000_000,
                    1_700_000_000 + EGRESS_NONCE_MAX_LIFETIME_SECS + 1,
                )
                .await
                .is_err()
        );

        // Admit nonce_one expiring at 1_700_000_060.
        assert!(
            database
                .admit_egress_request(nonce_one, &digest, 1_700_000_000, 1_700_000_060)
                .await
                .unwrap()
        );

        // Periodic pruning within the skew grace window must not reclaim
        // nonce_one while a slower replica still considers it unexpired.
        let within_grace = 1_700_000_060 + EGRESS_NONCE_SKEW_GRACE_SECS;
        assert_eq!(
            database
                .prune_expired_egress_nonces(within_grace)
                .await
                .unwrap(),
            0
        );
        assert!(
            database
                .admit_egress_request(nonce_two, &digest, within_grace, within_grace + 60)
                .await
                .unwrap()
        );

        // A slower replica that still considers nonce_one unexpired must still
        // see the retained row and reject the replay.
        assert!(
            !database
                .admit_egress_request(nonce_one, &digest, 1_700_000_055, 1_700_000_060)
                .await
                .unwrap()
        );

        // Admission on the hot path does not prune expired rows inline.
        let past_grace = 1_700_000_060 + EGRESS_NONCE_SKEW_GRACE_SECS + 1;
        assert!(
            database
                .admit_egress_request(nonce_three, &digest, past_grace, past_grace + 60)
                .await
                .unwrap()
        );
        let still_present = database
            .backend
            .query_opt(
                "SELECT 1 FROM egress_request_nonces WHERE nonce = ?1",
                &vals![nonce_one],
            )
            .await
            .unwrap();
        assert!(still_present.is_some());

        // Once the expiry plus skew grace has strictly passed, background
        // pruning reclaims nonce_one cleanly while leaving newer nonces intact.
        assert_eq!(
            database
                .prune_expired_egress_nonces(past_grace)
                .await
                .unwrap(),
            1
        );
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

    #[tokio::test]
    async fn hybrid_ingress_mutating_replay_is_rejected_across_restarts_and_respects_skew() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("hybrid-ingress-nonce.db");
        let db = Database::open(&path).await.unwrap();
        let assertion = crate::hybrid_ingress::HybridIngressAssertion {
            version: 1,
            deployment_id: "deploy-1".into(),
            deployment_incarnation: None,
            issued_at: 1_700_000_000,
            expires_at: 1_700_000_030,
            request_id: "req-mutating-1".into(),
            scheme: "https".into(),
            authority: "hub.example.test".into(),
            method: "POST".into(),
            path_and_query: "/aos.hub.v1.OrgService/CreateOrg".into(),
            body_sha256: "a".repeat(64),
            upload_phase: None,
            client_ip: "203.0.113.10".into(),
        };

        assert!(
            db.admit_hybrid_ingress_request(&assertion, 1_700_000_001)
                .await
                .unwrap()
        );
        // Replay within the 35s window is rejected.
        assert!(
            !db.admit_hybrid_ingress_request(&assertion, 1_700_000_010)
                .await
                .unwrap()
        );

        // Replay after database restart is still rejected.
        drop(db);
        let restarted = Database::open(&path).await.unwrap();
        assert!(
            !restarted
                .admit_hybrid_ingress_request(&assertion, 1_700_000_030)
                .await
                .unwrap()
        );

        // A distinct request_id is admitted cleanly.
        let mut second = assertion.clone();
        second.request_id = "req-mutating-2".into();
        assert!(
            restarted
                .admit_hybrid_ingress_request(&second, 1_700_000_030)
                .await
                .unwrap()
        );

        // An already-expired assertion fails closed.
        assert!(
            restarted
                .admit_hybrid_ingress_request(&assertion, 1_700_000_031)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn hybrid_ingress_heavy_publication_rpcs_allow_120s_window_and_bound_skew() {
        let db = Database::open_in_memory().await.unwrap();
        let accepted_at = 1_700_000_000;

        let make_assertion = |method: &str, path: &str, request_id: &str, lifetime_secs: i64| {
            crate::hybrid_ingress::HybridIngressAssertion {
                version: 1,
                deployment_id: "deploy-1".into(),
                deployment_incarnation: None,
                issued_at: accepted_at,
                expires_at: accepted_at + lifetime_secs,
                request_id: request_id.into(),
                scheme: "https".into(),
                authority: "hub.example.test".into(),
                method: method.into(),
                path_and_query: path.into(),
                body_sha256: "a".repeat(64),
                upload_phase: None,
                client_ip: "203.0.113.10".into(),
            }
        };

        // Heavy publication control RPCs admit 120s (and +5s clock-skew) assertions
        // once and reject replays.
        for path in [
            "/aos.hub.v1.DirectUploadService/CompleteBatch",
            "/aos.hub.v1.PublishService/CommitRegistryPublication",
        ] {
            for lifetime in [
                crate::hybrid_ingress::LONG_RPC_LIFETIME_SECONDS,
                crate::hybrid_ingress::LONG_RPC_LIFETIME_SECONDS + 5,
            ] {
                let assertion =
                    make_assertion("POST", path, &format!("heavy-{path}-{lifetime}"), lifetime);
                assert!(
                    db.admit_hybrid_ingress_request(&assertion, accepted_at)
                        .await
                        .unwrap(),
                    "{path} with +{lifetime}s must be admitted"
                );
                assert!(
                    !db.admit_hybrid_ingress_request(&assertion, accepted_at + 1)
                        .await
                        .unwrap(),
                    "{path} with +{lifetime}s must reject replay"
                );
            }

            // Heavy route exceeding 120s + EGRESS_NONCE_SKEW_GRACE_SECS fails closed.
            let over_cap = make_assertion(
                "POST",
                path,
                &format!("heavy-over-cap-{path}"),
                crate::hybrid_ingress::LONG_RPC_LIFETIME_SECONDS + EGRESS_NONCE_SKEW_GRACE_SECS + 1,
            );
            assert!(
                db.admit_hybrid_ingress_request(&over_cap, accepted_at)
                    .await
                    .is_err(),
                "{path} exceeding 120s + skew grace must fail closed"
            );
        }

        // Ordinary mutating routes remain capped at 30s + EGRESS_NONCE_SKEW_GRACE_SECS
        // and reject 120s lifetimes fail-closed.
        let ordinary_over_cap = make_assertion(
            "POST",
            "/aos.hub.v1.RegistryService/CreateRegistry",
            "ordinary-120s",
            crate::hybrid_ingress::LONG_RPC_LIFETIME_SECONDS,
        );
        assert!(
            db.admit_hybrid_ingress_request(&ordinary_over_cap, accepted_at)
                .await
                .is_err()
        );
    }
}
