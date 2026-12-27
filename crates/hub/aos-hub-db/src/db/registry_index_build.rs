//! Per-registry leases and generation fences for expensive index builds.
//!
//! The existing `registry_index.generation` row is the atomic visible pointer.
//! This module records the base and intended next generation before provider
//! reads begin, preventing periodic and publication-triggered jobs from walking
//! the same registry concurrently.

use std::sync::Arc;

use anyhow::{Context as _, Result, bail};

use crate::backend::{Backend, CheckedStatement};

use super::Database;

/// Cloneable handle for renewing an active `registry_index_build_heads` lease
/// from a scoped background heartbeat task.
///
/// Shares the underlying [`Backend`] connection pool with the originating
/// [`Database`] without exposing unrelated single-flight or query state.
#[derive(Clone)]
pub struct RegistryIndexBuildLeaseRenewer {
    backend: Arc<dyn Backend>,
    #[cfg(not(target_arch = "wasm32"))]
    _temp_sqlite: Option<Arc<crate::backend::TempSqliteFile>>,
}

impl RegistryIndexBuildLeaseRenewer {
    /// Extends an active `registry_index_build_heads` lease held by
    /// `(build_id, owner_token)`.
    ///
    /// Executes the same atomic fenced SQL update as
    /// [`Database::renew_registry_index_build_lease`]. Returns `Ok(true)` when
    /// the caller still owns an unexpired `'building'` lease and `Ok(false)`
    /// when the lease expired, was stolen, reached a terminal state, or the
    /// database is restore-quarantined.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed identifiers, non-positive `lease_seconds`,
    /// invalid `registry_id` or `now`, or database failure.
    pub async fn renew(
        &self,
        registry_id: i64,
        build_id: &str,
        owner_token: &str,
        now: i64,
        lease_seconds: i64,
    ) -> Result<bool> {
        renew_registry_index_build_lease_on_backend(
            self.backend.as_ref(),
            registry_id,
            build_id,
            owner_token,
            now,
            lease_seconds,
        )
        .await
    }
}

/// Active build-lease identity verified inside an index install transaction
/// (`PUB-I1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryIndexBuildOwnerFence {
    /// Stable build identity (`registry_index_build_heads.build_id`).
    pub build_id: String,
    /// Random owner token returned by [`Database::claim_registry_index_build`].
    pub owner_token: String,
    /// Current Unix timestamp (seconds) used to check `lease_expires_at > now`.
    pub now: i64,
}

/// Build-owner and publication-head fencing conditions verified atomically
/// when installing a freshly built registry index snapshot or empty-index
/// marker (`PUB-I1`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RegistryIndexInstallFence {
    /// Expected pre-fetch `registry_index.generation` compare-and-swap.
    ///
    /// - `Some(Some(generation))` requires an existing row at `generation`.
    /// - `Some(None)` requires no `registry_index` row yet.
    /// - `None` reads the current generation (legacy fallback).
    pub expected_generation: Option<Option<i64>>,
    /// Expected pre-fetch authoritative publication head
    /// (`registry_publication_state.current_publication_id`).
    ///
    /// - `Some(Some(publication_id))` requires that exact `'ready'` publication
    ///   to remain the current head (and matches its `refs_digest` /
    ///   `default_commit` when present) and records it in
    ///   `registry_index_publication_state`.
    /// - `Some(None)` requires no committed publication head to have appeared.
    /// - `None` skips publication-head pinning.
    pub expected_publication_id: Option<Option<String>>,
    /// Optional active `registry_index_build_heads` lease fence.
    ///
    /// When `Some`, installation requires that exact unexpired build claim
    /// inside the committing SQL transaction. When `None`, installation fails
    /// closed if another unexpired `'building'` claim holds the registry.
    pub build_owner: Option<RegistryIndexBuildOwnerFence>,
}

/// Outcome of claiming one registry's next index generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryIndexBuildClaim {
    /// The caller owns the exact next generation.
    Acquired {
        /// Random token fencing terminal writes.
        owner_token: String,
        /// Generation visible when the build began.
        base_generation: i64,
        /// Only generation this build may publish.
        target_generation: i64,
    },
    /// Another unexpired build owns this registry.
    Busy,
    /// This exact stable build identity already reached a terminal state.
    AlreadyFinished,
}

impl Database {
    /// Claims one registry's exact next index generation.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed identity/timing, a missing registry or
    /// index state, generation overflow, or persistence failure.
    pub async fn claim_registry_index_build(
        &self,
        registry_id: i64,
        build_id: &str,
        now: i64,
        lease_seconds: i64,
    ) -> Result<RegistryIndexBuildClaim> {
        validate_hex(build_id, "registry index build id", &[32, 64])?;
        if registry_id <= 0 || now < 0 || !(1..=900).contains(&lease_seconds) {
            bail!("registry index build claim is invalid");
        }
        self.require_not_restore_quarantined().await?;
        let index_status = self
            .index_status(registry_id)
            .await?
            .context("registry has no index state")?;
        let generation = index_status.generation;
        let target_generation = generation
            .checked_add(1)
            .context("registry index generation overflowed")?;
        let lease_expires_at = now
            .checked_add(lease_seconds)
            .context("registry index build lease overflowed")?;
        let owner_token = uuid::Uuid::new_v4().simple().to_string();

        let inserted = self
            .backend
            .execute(
                "INSERT INTO registry_index_build_heads
                   (registry_id, build_id, owner_token, base_generation,
                    target_generation, state, lease_expires_at, started_at,
                    finished_at, content_digest, error, resource_version)
                 SELECT ?1, ?2, ?3, ?4, ?5, 'building', ?6, ?7,
                        NULL, NULL, NULL, 1
                   FROM registries WHERE id = ?1
                 ON CONFLICT(registry_id) DO NOTHING",
                &vals![
                    registry_id,
                    build_id,
                    owner_token,
                    generation,
                    target_generation,
                    lease_expires_at,
                    now
                ],
            )
            .await?;
        if inserted == 1 {
            return Ok(RegistryIndexBuildClaim::Acquired {
                owner_token,
                base_generation: generation,
                target_generation,
            });
        }
        if inserted != 0 {
            bail!("registry index build insert changed an unexpected number of rows");
        }
        let row = self
            .backend
            .query_opt(
                "SELECT build_id, base_generation, target_generation, state,
                        lease_expires_at, resource_version
                   FROM registry_index_build_heads WHERE registry_id = ?1",
                &vals![registry_id],
            )
            .await?
            .context("registry index build head disappeared")?;
        let existing_build_id: String = row.get(0)?;
        let existing_base: i64 = row.get(1)?;
        let existing_target: i64 = row.get(2)?;
        let state: String = row.get(3)?;
        let existing_lease: Option<i64> = row.get(4)?;
        let resource_version: i64 = row.get(5)?;
        if existing_build_id == build_id && matches!(state.as_str(), "published" | "no_change") {
            return Ok(RegistryIndexBuildClaim::AlreadyFinished);
        }
        if existing_build_id == build_id && generation >= existing_target {
            let changed = self
                .backend
                .execute(
                    "UPDATE registry_index_build_heads
                        SET state = 'published', owner_token = NULL,
                            lease_expires_at = NULL, finished_at = ?3,
                            content_digest = ?4, error = NULL,
                            resource_version = resource_version + 1
                      WHERE registry_id = ?1 AND build_id = ?2
                        AND state = 'building' AND target_generation <= ?5",
                    &vals![
                        registry_id,
                        build_id,
                        now,
                        index_status.content_digest,
                        generation
                    ],
                )
                .await?;
            if changed != 1 {
                return Ok(RegistryIndexBuildClaim::Busy);
            }
            return Ok(RegistryIndexBuildClaim::AlreadyFinished);
        }
        if state == "building" && existing_lease.is_some_and(|lease| lease > now) {
            return Ok(RegistryIndexBuildClaim::Busy);
        }

        let (base_generation, target_generation) = if existing_build_id == build_id {
            (existing_base, existing_target)
        } else {
            (generation, target_generation)
        };
        let changed = self
            .backend
            .execute(
                "UPDATE registry_index_build_heads
                    SET build_id = ?2, owner_token = ?3,
                        base_generation = ?4, target_generation = ?5,
                        state = 'building', lease_expires_at = ?6,
                        started_at = ?7, finished_at = NULL,
                        content_digest = NULL, error = NULL,
                        resource_version = resource_version + 1
                  WHERE registry_id = ?1 AND resource_version = ?8
                    AND (state <> 'building' OR lease_expires_at <= ?7)",
                &vals![
                    registry_id,
                    build_id,
                    owner_token,
                    base_generation,
                    target_generation,
                    lease_expires_at,
                    now,
                    resource_version
                ],
            )
            .await?;
        if changed == 0 {
            return Ok(RegistryIndexBuildClaim::Busy);
        }
        if changed != 1 {
            bail!("registry index build claim changed an unexpected number of rows");
        }
        Ok(RegistryIndexBuildClaim::Acquired {
            owner_token,
            base_generation,
            target_generation,
        })
    }

    /// Returns a cloneable handle that can renew active
    /// `registry_index_build_heads` leases from a background heartbeat task.
    #[must_use]
    pub fn registry_index_build_lease_renewer(&self) -> RegistryIndexBuildLeaseRenewer {
        RegistryIndexBuildLeaseRenewer {
            backend: Arc::clone(&self.backend),
            #[cfg(not(target_arch = "wasm32"))]
            _temp_sqlite: self._temp_sqlite.as_ref().map(Arc::clone),
        }
    }

    /// Extends an active `registry_index_build_heads` lease held by
    /// `(build_id, owner_token)`.
    ///
    /// Computes `lease_expires_at = now.saturating_add(lease_seconds)` and
    /// atomically updates the row only when `(registry_id, build_id, owner_token)`
    /// still matches an unexpired `'building'` lease (`lease_expires_at > now`)
    /// and the database is not restore-quarantined. Existing deadlines further
    /// in the future are never shortened.
    ///
    /// Returns `Ok(true)` if the caller's active lease was renewed, or
    /// `Ok(false)` if the lease already expired, was stolen by another replica,
    /// or transitioned out of `'building'`.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed `build_id` or `owner_token`, non-positive
    /// `registry_id` or `lease_seconds`, negative `now`, or database failure.
    pub async fn renew_registry_index_build_lease(
        &self,
        registry_id: i64,
        build_id: &str,
        owner_token: &str,
        now: i64,
        lease_seconds: i64,
    ) -> Result<bool> {
        renew_registry_index_build_lease_on_backend(
            self.backend.as_ref(),
            registry_id,
            build_id,
            owner_token,
            now,
            lease_seconds,
        )
        .await
    }

    /// Completes a build against the generation it exclusively claimed.
    ///
    /// A successful no-op is terminal when the visible generation remains at
    /// the base. A publication is terminal only at the exact target.
    ///
    /// # Errors
    ///
    /// Returns an error for a stale claim, unexpected visible generation,
    /// malformed digest, or persistence failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn complete_registry_index_build(
        &self,
        registry_id: i64,
        build_id: &str,
        owner_token: &str,
        base_generation: i64,
        target_generation: i64,
        actual_generation: i64,
        content_digest: Option<&str>,
        now: i64,
    ) -> Result<()> {
        validate_hex(build_id, "registry index build id", &[32, 64])?;
        validate_hex(owner_token, "registry index build owner token", &[32])?;
        if let Some(digest) = content_digest {
            validate_hex(digest, "registry index content digest", &[64, 128])?;
        }
        let state = if actual_generation == target_generation {
            if content_digest.is_none() {
                bail!("published registry index build requires a content digest");
            }
            "published"
        } else if actual_generation == base_generation {
            "no_change"
        } else {
            bail!("registry index build completed at an unexpected generation");
        };
        self.backend
            .checked_batch(&[CheckedStatement::exact(
                "UPDATE registry_index_build_heads
                    SET state = ?6, owner_token = NULL, lease_expires_at = NULL,
                        finished_at = ?7, content_digest = ?8, error = NULL,
                        resource_version = resource_version + 1
                  WHERE registry_id = ?1 AND build_id = ?2
                    AND owner_token = ?3 AND state = 'building'
                    AND base_generation = ?4 AND target_generation = ?5
                    AND EXISTS (SELECT 1 FROM registry_index current
                      WHERE current.registry_id = ?1
                        AND current.generation = ?9)",
                vals![
                    registry_id,
                    build_id,
                    owner_token,
                    base_generation,
                    target_generation,
                    state,
                    now,
                    content_digest,
                    actual_generation
                ],
                1,
            )])
            .await
    }

    /// Records a failed build and releases its generation lease.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed evidence, a stale claim, or persistence
    /// failure.
    pub async fn fail_registry_index_build(
        &self,
        registry_id: i64,
        build_id: &str,
        owner_token: &str,
        error: &str,
        now: i64,
    ) -> Result<()> {
        validate_hex(build_id, "registry index build id", &[32, 64])?;
        validate_hex(owner_token, "registry index build owner token", &[32])?;
        if error.is_empty() || error.len() > 8_192 || now < 0 {
            bail!("registry index build failure evidence is invalid");
        }
        self.backend
            .checked_batch(&[CheckedStatement::exact(
                "UPDATE registry_index_build_heads
                    SET state = 'failed', owner_token = NULL,
                        lease_expires_at = NULL, finished_at = ?5,
                        content_digest = NULL, error = ?4,
                        resource_version = resource_version + 1
                  WHERE registry_id = ?1 AND build_id = ?2
                    AND owner_token = ?3 AND state = 'building'",
                vals![registry_id, build_id, owner_token, error, now],
                1,
            )])
            .await
    }

    /// Returns the publication ID recorded in `registry_index_publication_state`
    /// for the currently installed registry index, if any (`PUB-I1`).
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn registry_index_publication_id(&self, registry_id: i64) -> Result<Option<String>> {
        self.backend
            .query_opt(
                "SELECT publication_id
                   FROM registry_index_publication_state
                  WHERE registry_id = ?1",
                &vals![registry_id],
            )
            .await?
            .map(|row| row.get(0))
            .transpose()
    }
}

async fn renew_registry_index_build_lease_on_backend(
    backend: &dyn Backend,
    registry_id: i64,
    build_id: &str,
    owner_token: &str,
    now: i64,
    lease_seconds: i64,
) -> Result<bool> {
    validate_hex(build_id, "registry index build id", &[32, 64])?;
    validate_hex(owner_token, "registry index build owner token", &[32])?;
    if registry_id <= 0 || now < 0 || lease_seconds <= 0 {
        bail!("registry index build lease renewal is invalid");
    }

    let lease_expires_at = now.saturating_add(lease_seconds);
    let affected = backend
        .execute(
            "UPDATE registry_index_build_heads
                SET lease_expires_at = CASE
                        WHEN lease_expires_at > ?5 THEN lease_expires_at
                        ELSE ?5
                    END,
                    resource_version = resource_version + 1
              WHERE registry_id = ?1
                AND build_id = ?2
                AND owner_token = ?3
                AND state = 'building'
                AND lease_expires_at > ?4
                AND NOT EXISTS (
                    SELECT 1 FROM instance_config
                     WHERE config_key = 'restore_reconciliation_pending'
                       AND value IN ('1', 'true', 'on')
                )",
            &vals![registry_id, build_id, owner_token, now, lease_expires_at],
        )
        .await?;
    if affected > 1 {
        bail!("registry index build lease renewal changed an unexpected number of rows");
    }
    Ok(affected == 1)
}

pub(in crate::db) fn validate_registry_index_build_hex(
    value: &str,
    label: &str,
    lengths: &[usize],
) -> Result<()> {
    validate_hex(value, label, lengths)
}

fn validate_hex(value: &str, label: &str, lengths: &[usize]) -> Result<()> {
    if !lengths.contains(&value.len())
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        bail!("{label} is malformed");
    }
    Ok(())
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn registry_builds_exclude_competitors_and_record_noops() {
        let db = Database::open_in_memory().await.unwrap();
        let registry_id = db
            .register_registry("build-lease", &[], false)
            .await
            .unwrap();
        let build = "a".repeat(32);
        let claim = db
            .claim_registry_index_build(registry_id, &build, 100, 60)
            .await
            .unwrap();
        let RegistryIndexBuildClaim::Acquired {
            owner_token,
            base_generation,
            target_generation,
        } = claim
        else {
            panic!("first build did not acquire its generation")
        };
        assert_eq!(
            db.claim_registry_index_build(registry_id, &"b".repeat(32), 101, 60)
                .await
                .unwrap(),
            RegistryIndexBuildClaim::Busy
        );
        db.complete_registry_index_build(
            registry_id,
            &build,
            &owner_token,
            base_generation,
            target_generation,
            base_generation,
            None,
            102,
        )
        .await
        .unwrap();
        assert_eq!(
            db.claim_registry_index_build(registry_id, &build, 103, 60)
                .await
                .unwrap(),
            RegistryIndexBuildClaim::AlreadyFinished
        );
    }

    #[tokio::test]
    async fn failed_stable_build_identity_can_be_retried() {
        let db = Database::open_in_memory().await.unwrap();
        let registry_id = db
            .register_registry("build-retry", &[], false)
            .await
            .unwrap();
        let build = "c".repeat(32);
        let RegistryIndexBuildClaim::Acquired { owner_token, .. } = db
            .claim_registry_index_build(registry_id, &build, 100, 60)
            .await
            .unwrap()
        else {
            panic!("first build did not acquire its generation")
        };
        db.fail_registry_index_build(registry_id, &build, &owner_token, "retryable", 101)
            .await
            .unwrap();

        assert!(matches!(
            db.claim_registry_index_build(registry_id, &build, 102, 60)
                .await
                .unwrap(),
            RegistryIndexBuildClaim::Acquired { .. }
        ));
    }

    async fn read_lease_expires_at(db: &Database, registry_id: i64) -> Option<i64> {
        let row = db
            .backend
            .query_opt(
                "SELECT lease_expires_at FROM registry_index_build_heads WHERE registry_id = ?1",
                &vals![registry_id],
            )
            .await
            .unwrap()
            .expect("build head row must exist");
        row.get(0).unwrap()
    }

    async fn assert_registry_index_build_lease_renewal(db: &Database) {
        let slug = format!("build-renew-{}", uuid::Uuid::new_v4().simple());
        let registry_id = db.register_registry(&slug, &[], false).await.unwrap();
        let build = "d".repeat(32);
        let other_build = "e".repeat(32);
        let wrong_token = "f".repeat(32);

        let RegistryIndexBuildClaim::Acquired {
            owner_token,
            base_generation,
            target_generation,
        } = db
            .claim_registry_index_build(registry_id, &build, 1_000, 300)
            .await
            .unwrap()
        else {
            panic!("initial build claim did not acquire");
        };
        assert_eq!(read_lease_expires_at(db, registry_id).await, Some(1_300));

        // Non-positive lease_seconds and invalid parameters fail closed.
        for bad_lease in [0, -1, -300] {
            assert!(
                db.renew_registry_index_build_lease(
                    registry_id,
                    &build,
                    &owner_token,
                    1_100,
                    bad_lease
                )
                .await
                .is_err()
            );
        }
        assert!(
            db.renew_registry_index_build_lease(0, &build, &owner_token, 1_100, 300)
                .await
                .is_err()
        );
        assert!(
            db.renew_registry_index_build_lease(registry_id, &build, &owner_token, -1, 300)
                .await
                .is_err()
        );
        assert!(
            db.renew_registry_index_build_lease(registry_id, "not-hex", &owner_token, 1_100, 300)
                .await
                .is_err()
        );
        assert!(
            db.renew_registry_index_build_lease(registry_id, &build, "short", 1_100, 300)
                .await
                .is_err()
        );

        // Wrong owner_token or build_id returns false and never extends the lease.
        assert!(
            !db.renew_registry_index_build_lease(registry_id, &build, &wrong_token, 1_100, 300)
                .await
                .unwrap()
        );
        assert!(
            !db.renew_registry_index_build_lease(
                registry_id,
                &other_build,
                &owner_token,
                1_100,
                300
            )
            .await
            .unwrap()
        );
        assert_eq!(read_lease_expires_at(db, registry_id).await, Some(1_300));

        // Active owner renewing before expiry advances lease_expires_at and
        // blocks a competitor past the original expiry (1_300).
        assert!(
            db.renew_registry_index_build_lease(registry_id, &build, &owner_token, 1_240, 300)
                .await
                .unwrap()
        );
        assert_eq!(read_lease_expires_at(db, registry_id).await, Some(1_540));
        assert_eq!(
            db.claim_registry_index_build(registry_id, &other_build, 1_350, 300)
                .await
                .unwrap(),
            RegistryIndexBuildClaim::Busy
        );

        // Background renewer handle shares the same fenced update and never
        // shortens an existing further-out deadline on small clock skew.
        let renewer = db.registry_index_build_lease_renewer();
        assert!(
            renewer
                .renew(registry_id, &build, &owner_token, 1_200, 300)
                .await
                .unwrap()
        );
        assert_eq!(read_lease_expires_at(db, registry_id).await, Some(1_540));
        assert!(
            renewer
                .renew(registry_id, &build, &owner_token, 1_400, 300)
                .await
                .unwrap()
        );
        assert_eq!(read_lease_expires_at(db, registry_id).await, Some(1_700));

        // Exact expiry boundary (`now == lease_expires_at`) and past expiry
        // return false and leave the lease stealable by another replica.
        assert!(
            !db.renew_registry_index_build_lease(registry_id, &build, &owner_token, 1_700, 300)
                .await
                .unwrap()
        );
        assert!(
            !db.renew_registry_index_build_lease(registry_id, &build, &owner_token, 1_701, 300)
                .await
                .unwrap()
        );
        assert_eq!(read_lease_expires_at(db, registry_id).await, Some(1_700));

        // A completed (`no_change`) build head refuses further renewals.
        db.complete_registry_index_build(
            registry_id,
            &build,
            &owner_token,
            base_generation,
            target_generation,
            base_generation,
            None,
            1_650,
        )
        .await
        .unwrap();
        assert!(
            !db.renew_registry_index_build_lease(registry_id, &build, &owner_token, 1_651, 300)
                .await
                .unwrap()
        );
        assert_eq!(read_lease_expires_at(db, registry_id).await, None);

        // A failed build head also refuses further renewals.
        let RegistryIndexBuildClaim::Acquired {
            owner_token: second_token,
            ..
        } = db
            .claim_registry_index_build(registry_id, &other_build, 2_000, 300)
            .await
            .unwrap()
        else {
            panic!("second build claim did not acquire");
        };
        db.fail_registry_index_build(registry_id, &other_build, &second_token, "aborted", 2_010)
            .await
            .unwrap();
        assert!(
            !db.renew_registry_index_build_lease(
                registry_id,
                &other_build,
                &second_token,
                2_011,
                300
            )
            .await
            .unwrap()
        );
        assert_eq!(read_lease_expires_at(db, registry_id).await, None);
    }

    #[tokio::test]
    async fn registry_index_build_lease_renewal_fences_expiry_and_ownership() {
        let db = Database::open_in_memory().await.unwrap();
        assert_registry_index_build_lease_renewal(&db).await;
    }

    #[cfg(feature = "postgres")]
    #[tokio::test]
    async fn postgres_registry_index_build_lease_renewal_fences_expiry_and_ownership() {
        let Ok(url) = std::env::var("AOS_HUB_TEST_PG_URL") else {
            eprintln!("live PostgreSQL registry index build lease renewal test was not run");
            return;
        };
        let db = Database::connect(&url).await.unwrap();
        assert_registry_index_build_lease_renewal(&db).await;
    }
}
