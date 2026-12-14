//! Runtime-neutral retention and table-pruning sweeper service.
//!
//! Coordinates bounded-batch pruning of expired authentication rows
//! (`sessions`, `device_codes`, `magic_links`, `webauthn_challenges`,
//! `oidc_flows`, `invitations`) and terminal operational tables across both
//! native background loops and Cloudflare Worker Cron/Queue maintenance ticks.

use std::sync::Arc;

use anyhow::{Result, ensure};
use aos_hub_db::db::Database;
use aos_hub_db::db::retention_prune::{
    DEFAULT_PRUNE_BATCH_SIZE, RetentionPrunePolicy, RetentionPruneReport,
};
use serde::{Deserialize, Serialize};

/// Default maximum bounded passes executed in a single controller sweep call.
pub const DEFAULT_MAX_SWEEP_PASSES: usize = 1;

/// Maximum permitted bounded passes in a single sweep call.
pub const MAX_SWEEP_PASSES: usize = 64;

/// Combined summary emitted by [`RetentionPruneController::run_pass`] or
/// [`RetentionPruneController::run_bounded`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionSweepOutcome {
    /// Number of bounded passes executed.
    pub passes: usize,
    /// Expired `oidc_flows` rows pruned across all passes.
    pub oidc_flows: u64,
    /// Abandoned incomplete `registry_publications` failed across all passes (`PUB-P5`).
    #[serde(default)]
    pub abandoned_publications: u64,
    /// Aggregated counts across all unified retention tables.
    pub tables: RetentionPruneReport,
    /// `true` when the final pass hit `batch_size` on at least one table,
    /// signalling that callers should schedule another sweep pass.
    pub has_more: bool,
}

impl RetentionSweepOutcome {
    /// Returns the total rows pruned across `oidc_flows` and all unified tables.
    #[must_use]
    pub fn total_deleted(&self) -> u64 {
        self.oidc_flows.saturating_add(self.tables.total_deleted())
    }
}

/// Bounded-batch retention sweeper shared by Native Hub and Workers-Only Cron.
pub struct RetentionPruneController {
    db: Arc<Database>,
    policy: RetentionPrunePolicy,
}

impl RetentionPruneController {
    /// Creates a retention sweeper with [`RetentionPrunePolicy::default`].
    #[must_use]
    pub fn new(db: Arc<Database>) -> Self {
        Self {
            db,
            policy: RetentionPrunePolicy::default(),
        }
    }

    /// Creates a retention sweeper with an explicit validated policy.
    ///
    /// # Errors
    ///
    /// Returns an error if `policy` fails [`RetentionPrunePolicy::validate`].
    pub fn with_policy(db: Arc<Database>, policy: RetentionPrunePolicy) -> Result<Self> {
        policy.validate()?;
        Ok(Self { db, policy })
    }

    /// Returns the configured pruning policy.
    #[must_use]
    pub fn policy(&self) -> &RetentionPrunePolicy {
        &self.policy
    }

    /// Executes a single bounded pruning pass at timestamp `now` (Unix seconds).
    ///
    /// # Errors
    ///
    /// Returns an error if policy validation or any database pruning query fails.
    pub async fn run_pass(&self, now: i64) -> Result<RetentionSweepOutcome> {
        self.run_bounded(now, DEFAULT_MAX_SWEEP_PASSES).await
    }

    /// Executes up to `max_passes` bounded pruning passes at timestamp `now`,
    /// stopping early as soon as no table hits `batch_size`.
    ///
    /// # Errors
    ///
    /// Returns an error if `max_passes` is outside `1..=MAX_SWEEP_PASSES`,
    /// `policy` is invalid, or any database pruning query fails.
    pub async fn run_bounded(&self, now: i64, max_passes: usize) -> Result<RetentionSweepOutcome> {
        self.policy.validate()?;
        ensure!(
            (1..=MAX_SWEEP_PASSES).contains(&max_passes),
            "max_passes must be between 1 and {MAX_SWEEP_PASSES}"
        );

        let batch_u64 = u64::try_from(self.policy.batch_size)
            .unwrap_or(u64::try_from(DEFAULT_PRUNE_BATCH_SIZE).unwrap_or(500));
        let mut outcome = RetentionSweepOutcome::default();

        let publication_cutoff =
            now.saturating_sub(aos_hub_db::db::DEFAULT_ABANDONED_PUBLICATION_TTL_SECS);
        for _ in 0..max_passes {
            self.db
                .prune_expired_invitation_secrets(now, self.policy.batch_size)
                .await?;
            let oidc_deleted = self
                .db
                .prune_expired_oidc_flows(now, self.policy.batch_size)
                .await?;
            let abandoned_publications = self
                .db
                .fail_abandoned_registry_publications_at(
                    now,
                    publication_cutoff,
                    self.policy.batch_size,
                )
                .await?;
            let report = self.db.prune_retention_batch(now, &self.policy).await?;
            let pass_has_more = oidc_deleted >= batch_u64
                || abandoned_publications >= batch_u64
                || report.has_more_work(batch_u64);

            outcome.passes += 1;
            outcome.oidc_flows = outcome.oidc_flows.saturating_add(oidc_deleted);
            outcome.abandoned_publications = outcome
                .abandoned_publications
                .saturating_add(abandoned_publications);
            outcome.tables.add_assign(&report);
            outcome.has_more = pass_has_more;

            if !pass_has_more {
                break;
            }
        }

        Ok(outcome)
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn controller_drains_across_bounded_passes_and_stops_early() {
        let db = Arc::new(Database::open_in_memory().await.unwrap());
        let user_id = db
            .create_user("svc-prune@example.test", None)
            .await
            .unwrap();

        for _ in 0..5 {
            db.create_session(user_id, 1, 0).await.unwrap();
        }
        let live_cookie = db.create_session(user_id, 7200, 0).await.unwrap();
        let now = aos_hub_model::clock::now_unix_secs()
            + aos_hub_db::db::retention_prune::RETENTION_CLOCK_SKEW_GRACE_SECS
            + 60;

        let controller = RetentionPruneController::with_policy(
            Arc::clone(&db),
            RetentionPrunePolicy {
                batch_size: 2,
                ..RetentionPrunePolicy::default()
            },
        )
        .unwrap();

        // Single pass deletes 2 and signals has_more = true.
        let one = controller.run_pass(now).await.unwrap();
        assert_eq!(one.passes, 1);
        assert_eq!(one.tables.sessions, 2);
        assert!(one.has_more);

        // Bounded multi-pass drains the remaining 3 in 2 passes and stops early (passes < 10).
        let drained = controller.run_bounded(now, 10).await.unwrap();
        assert_eq!(drained.passes, 2);
        assert_eq!(drained.tables.sessions, 3);
        assert!(!drained.has_more);
        assert_eq!(drained.total_deleted(), 3);

        // Live session survives.
        assert!(db.validate_session(&live_cookie).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn controller_rejects_zero_or_excessive_passes() {
        let db = Arc::new(Database::open_in_memory().await.unwrap());
        let controller = RetentionPruneController::new(db);
        assert!(controller.run_bounded(1000, 0).await.is_err());
        assert!(
            controller
                .run_bounded(1000, MAX_SWEEP_PASSES + 1)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn controller_fails_abandoned_publications_past_ttl() {
        let db = Arc::new(Database::open_in_memory().await.unwrap());
        let registry_id = db
            .register_registry("svc-abandoned-pub", &[], false)
            .await
            .unwrap();
        db.create_registry_publication(&aos_hub_db::db::NewRegistryPublication {
            publication_id: "abandoned-pub-1".into(),
            registry_id,
            generation: "gen-abandoned-1".into(),
            manifest_digest: "a".repeat(64),
            refs_digest: "b".repeat(64),
            default_commit: None,
            parent_publication_id: None,
        })
        .await
        .unwrap();
        let now = aos_hub_model::clock::now_unix_secs()
            + aos_hub_db::db::DEFAULT_ABANDONED_PUBLICATION_TTL_SECS
            + 60;

        let controller = RetentionPruneController::new(Arc::clone(&db));
        let outcome = controller.run_pass(now).await.unwrap();
        assert_eq!(outcome.abandoned_publications, 1);
        assert_eq!(
            db.registry_publication("abandoned-pub-1")
                .await
                .unwrap()
                .unwrap()
                .state,
            "failed"
        );
    }
}
