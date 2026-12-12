//! Database-backed publication leases shared by Native Hub replicas.
//!
//! The schema already reserves `publish_leases` for one holder per registry.
//! The guarded update and conflict-ignoring insert keep acquisition atomic
//! across independent SQL connections without relying on process memory.

use anyhow::{Context as _, Result, bail};

use aos_hub_model::storage::LEASE_TTL_SECS;

use crate::backend::Statement;

use super::{Database, validate_key_bytes};

/// Default inactivity horizon before failing abandoned incomplete registry
/// publications (`preparing` / `writing_pointers`) during periodic recovery
/// (24 hours, per `PUB-P5`).
pub const DEFAULT_ABANDONED_PUBLICATION_TTL_SECS: i64 = 86_400;

impl Database {
    /// Acquires or refreshes one registry's publication lease.
    ///
    /// Executes acquisition atomically in one `checked_batch` locked on the
    /// owning `registries` row so concurrent callers cannot race between
    /// insert and update. When taking over an expired lease from a different
    /// holder (`deadline <= now`), atomically fails any stale
    /// `writing_pointers` publication on that registry (unless protected by a
    /// `releasing` staged release), clears its pending watermarks, and drops
    /// its manifest session so the new holder never overlaps a lapsed holder's
    /// pointer phase. Returns `None` for the holder and `Some(other_holder)`
    /// for a live conflict. A database failure is distinct from a conflict and
    /// blocks publication.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid identity or clock, a missing registry,
    /// or a failed database operation.
    pub async fn acquire_publish_lease(
        &self,
        registry_id: i64,
        token_id: &str,
        now: i64,
    ) -> Result<Option<String>> {
        if registry_id <= 0 || now < 0 {
            bail!("invalid publication lease registry or time");
        }
        self.require_not_restore_quarantined().await?;
        validate_key_bytes(token_id, "publication lease token", 128)?;
        let token_incarnation = super::claim_token_incarnation(token_id)?.to_string();
        let base_holder =
            super::parse_incarnation_claim_token(token_id).map_or(token_id, |(_, holder)| holder);
        let deadline = now
            .checked_add(LEASE_TTL_SECS)
            .context("publication lease deadline overflowed")?;

        let acquired = self
            .backend
            .checked_batch(&[
                Statement::new(
                    "UPDATE registries SET updated_at = updated_at
                      WHERE id = ?1
                        AND NOT EXISTS (
                          SELECT 1 FROM instance_config
                           WHERE config_key = 'restore_reconciliation_pending'
                             AND value IN ('1', 'true', 'on')
                        )
                        AND COALESCE(
                          (SELECT value FROM instance_config
                            WHERE config_key = 'deployment_incarnation'),
                          '0'
                        ) = ?2",
                    vals![registry_id, token_incarnation],
                )
                .expecting(1),
                // PUB-P1: Failing any stale `writing_pointers` publication
                // before handing over an expired lease guarantees a lapsed
                // holder's pointer phase never overlaps its successor.
                Statement::new(
                    "UPDATE registry_publications
                        SET state = 'failed', completed_at = ?3
                      WHERE registry_id = ?1
                        AND publication_id <> ?2
                        AND publication_id <> ?4
                        AND state = 'writing_pointers'
                        AND EXISTS (
                          SELECT 1 FROM publish_leases pl
                           WHERE pl.registry_id = ?1
                             AND pl.holder_token_id <> ?2
                             AND pl.deadline <= ?3
                        )
                        AND NOT EXISTS (
                          SELECT 1 FROM staged_releases stage
                           WHERE stage.publication_id = registry_publications.publication_id
                             AND stage.state = 'releasing'
                        )",
                    vals![registry_id, token_id, now, base_holder],
                )
                .unchecked(),
                Statement::new(
                    "UPDATE registry_publication_placements
                        SET state = 'failed', observed_at = ?3
                      WHERE registry_id = ?1
                        AND state NOT IN ('ready', 'failed')
                        AND EXISTS (
                          SELECT 1 FROM publish_leases pl
                           WHERE pl.registry_id = ?1
                             AND pl.holder_token_id <> ?2
                             AND pl.deadline <= ?3
                        )
                        AND EXISTS (
                          SELECT 1 FROM registry_publications pub
                           WHERE pub.publication_id = registry_publication_placements.publication_id
                             AND pub.registry_id = ?1
                             AND pub.state = 'failed'
                        )",
                    vals![registry_id, token_id, now],
                )
                .unchecked(),
                Statement::new(
                    "UPDATE registry_placement_publication_watermarks
                        SET pending_publication_id = NULL,
                            observed_at = ?3,
                            resource_version = resource_version + 1
                      WHERE pending_publication_id IS NOT NULL
                        AND EXISTS (
                          SELECT 1 FROM publish_leases pl
                           WHERE pl.registry_id = ?1
                             AND pl.holder_token_id <> ?2
                             AND pl.deadline <= ?3
                        )
                        AND EXISTS (
                          SELECT 1 FROM registry_publications pub
                           WHERE pub.publication_id = registry_placement_publication_watermarks.pending_publication_id
                             AND pub.registry_id = ?1
                             AND pub.state = 'failed'
                        )",
                    vals![registry_id, token_id, now],
                )
                .unchecked(),
                Statement::new(
                    "DELETE FROM registry_publication_manifest_sessions
                      WHERE registry_id = ?1
                        AND EXISTS (
                          SELECT 1 FROM publish_leases pl
                           WHERE pl.registry_id = ?1
                             AND pl.holder_token_id <> ?2
                             AND pl.deadline <= ?3
                        )
                        AND EXISTS (
                          SELECT 1 FROM registry_publications pub
                           WHERE pub.publication_id = registry_publication_manifest_sessions.publication_id
                             AND pub.registry_id = ?1
                             AND pub.state = 'failed'
                        )",
                    vals![registry_id, token_id, now],
                )
                .unchecked(),
                Statement::new(
                    "INSERT INTO publish_leases(registry_id, holder_token_id, deadline)
                     VALUES (?1, ?2, ?3)
                     ON CONFLICT(registry_id) DO NOTHING",
                    vals![registry_id, token_id, deadline],
                )
                .unchecked(),
                Statement::new(
                    "UPDATE publish_leases
                        SET holder_token_id = ?2,
                            deadline = CASE WHEN deadline > ?3 THEN deadline ELSE ?3 END
                      WHERE registry_id = ?1
                        AND (holder_token_id = ?2 OR deadline <= ?4)",
                    vals![registry_id, token_id, deadline, now],
                )
                .expecting(1),
            ])
            .await;

        if acquired.is_ok() {
            return Ok(None);
        }

        // Distinguish an active lease held by another caller from a missing
        // registry or real persistence failure.
        let lease = self
            .backend
            .query_opt(
                "SELECT holder_token_id, deadline
                   FROM publish_leases WHERE registry_id = ?1",
                &vals![registry_id],
            )
            .await?;
        if let Some(lease) = lease {
            let holder: String = lease.get(0)?;
            let observed_deadline: i64 = lease.get(1)?;
            if holder != token_id && observed_deadline > now {
                return Ok(Some(holder));
            }
        }
        acquired?;
        unreachable!("checked_batch returned Err above")
    }

    /// Renews an already-held publication lease without re-acquiring a lost or
    /// expired lease (`PUB-X1` / `PUB-P6`).
    ///
    /// Returns `Ok(true)` only when `publish_leases` currently names
    /// `(registry_id, token_id)` with `deadline > now`, extending `deadline` to
    /// at least `now + LEASE_TTL_SECS`. Returns `Ok(false)` if the lease was
    /// lost, expired, or released.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid inputs, deadline overflow, or database
    /// failure.
    pub async fn renew_publish_lease(
        &self,
        registry_id: i64,
        token_id: &str,
        now: i64,
    ) -> Result<bool> {
        if registry_id <= 0 || now < 0 {
            bail!("invalid publication lease registry or time");
        }
        validate_key_bytes(token_id, "publication lease token", 128)?;
        let token_incarnation = super::claim_token_incarnation(token_id)?.to_string();
        let deadline = now
            .checked_add(LEASE_TTL_SECS)
            .context("publication lease deadline overflowed")?;
        let affected = self
            .backend
            .execute(
                "UPDATE publish_leases
                    SET deadline = CASE WHEN deadline > ?3 THEN deadline ELSE ?3 END
                  WHERE registry_id = ?1
                    AND holder_token_id = ?2
                    AND deadline > ?4
                    AND NOT EXISTS (
                      SELECT 1 FROM instance_config
                       WHERE config_key = 'restore_reconciliation_pending'
                         AND value IN ('1', 'true', 'on')
                    )
                    AND COALESCE(
                      (SELECT value FROM instance_config
                        WHERE config_key = 'deployment_incarnation'),
                      '0'
                    ) = ?5",
                &vals![registry_id, token_id, deadline, now, token_incarnation],
            )
            .await?;
        Ok(affected == 1)
    }

    /// Reports whether `token_id` currently holds an unexpired publication
    /// lease for `registry_id` at `now` in the active deployment incarnation
    /// (`PUB-D1`).
    ///
    /// # Errors
    ///
    /// Returns an error for invalid inputs or database failure.
    pub async fn verify_publish_lease(
        &self,
        registry_id: i64,
        token_id: &str,
        now: i64,
    ) -> Result<bool> {
        if registry_id <= 0 || now < 0 {
            bail!("invalid publication lease registry or time");
        }
        validate_key_bytes(token_id, "publication lease token", 128)?;
        let token_incarnation = super::claim_token_incarnation(token_id)?.to_string();
        Ok(self
            .backend
            .query_opt(
                "SELECT 1 FROM publish_leases
                  WHERE registry_id = ?1
                    AND holder_token_id = ?2
                    AND deadline > ?3
                    AND NOT EXISTS (
                      SELECT 1 FROM instance_config
                       WHERE config_key = 'restore_reconciliation_pending'
                         AND value IN ('1', 'true', 'on')
                    )
                    AND COALESCE(
                      (SELECT value FROM instance_config
                        WHERE config_key = 'deployment_incarnation'),
                      '0'
                    ) = ?4",
                &vals![registry_id, token_id, now, token_incarnation],
            )
            .await?
            .is_some())
    }

    /// Releases a registry's publication lease only for its current holder.
    ///
    /// # Errors
    ///
    /// Returns an error if the database rejects the deletion.
    pub async fn release_publish_lease(&self, registry_id: i64, token_id: &str) -> Result<()> {
        self.backend
            .execute(
                "DELETE FROM publish_leases
                  WHERE registry_id = ?1 AND holder_token_id = ?2",
                &vals![registry_id, token_id],
            )
            .await?;
        Ok(())
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::Database;

    #[tokio::test]
    async fn lease_is_shared_across_database_handles_and_fenced_on_release() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("hub.db");
        let first = Database::open(&path).await.unwrap();
        let second = Database::open(&path).await.unwrap();
        let registry_id = first
            .register_registry("shared-lease", &[], false)
            .await
            .unwrap();

        assert_eq!(
            first
                .acquire_publish_lease(registry_id, "a", 100)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            second
                .acquire_publish_lease(registry_id, "b", 101)
                .await
                .unwrap(),
            Some("a".into())
        );

        second
            .release_publish_lease(registry_id, "b")
            .await
            .unwrap();
        assert_eq!(
            second
                .acquire_publish_lease(registry_id, "b", 102)
                .await
                .unwrap(),
            Some("a".into())
        );

        first.release_publish_lease(registry_id, "a").await.unwrap();
        assert_eq!(
            second
                .acquire_publish_lease(registry_id, "b", 103)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            first
                .acquire_publish_lease(registry_id, "a", 103)
                .await
                .unwrap(),
            Some("b".into())
        );
    }

    #[tokio::test]
    async fn expired_lease_can_be_taken_without_shortening_a_refresh() {
        let db = Database::open_in_memory().await.unwrap();
        let registry_id = db
            .register_registry("expiring-lease", &[], false)
            .await
            .unwrap();

        assert_eq!(
            db.acquire_publish_lease(registry_id, "a", 100)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            db.acquire_publish_lease(registry_id, "a", 110)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            db.acquire_publish_lease(registry_id, "a", 105)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            db.acquire_publish_lease(registry_id, "b", 405)
                .await
                .unwrap(),
            Some("a".into())
        );
        assert_eq!(
            db.acquire_publish_lease(registry_id, "b", 410)
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn expired_lease_takeover_fails_stale_writing_pointers_and_spares_releasing_stage() {
        use crate::db::{NewRegistryPublication, NewSurfacePlacementSpec, SurfaceTarget};

        let db = Database::open_in_memory().await.unwrap();
        let registry_id = db
            .register_registry("takeover-fence", &[], false)
            .await
            .unwrap();
        let binding = db
            .ensure_instance_default_binding("local_fs", Some("/tmp/takeover-fence"), None)
            .await
            .unwrap();
        let placement = db
            .create_surface_placement(&NewSurfacePlacementSpec {
                surface: SurfaceTarget::Registry(registry_id),
                name: "primary".into(),
                binding_id: binding.id,
                prefix: "takeover-fence".into(),
                kind: "complete".into(),
                desired_state: "active".into(),
                hash_range: None,
                desired_read_enabled: true,
                read_order: 0,
                requires_conditional_writes: false,
            })
            .await
            .unwrap();
        let placement = db
            .observe_surface_placement(placement.id, "ready", "complete", 1)
            .await
            .unwrap();

        db.create_registry_publication(&NewRegistryPublication {
            publication_id: "pub-stale".into(),
            registry_id,
            generation: "gen-stale".into(),
            manifest_digest: "a".repeat(64),
            refs_digest: "b".repeat(64),
            default_commit: None,
            parent_publication_id: None,
        })
        .await
        .unwrap();
        db.begin_registry_publication_manifest_session(
            "pub-stale",
            registry_id,
            &"a".repeat(64),
            1,
            "manifest-lease-stale",
            100,
        )
        .await
        .unwrap();
        db.backend
            .execute(
                "UPDATE registry_publication_manifest_sessions
                    SET state = 'sealed', lease_expires_at = NULL
                  WHERE publication_id = 'pub-stale'",
                &[],
            )
            .await
            .unwrap();
        db.set_registry_publication_placement(&crate::db::SetRegistryPublicationPlacement {
            publication_id: "pub-stale".into(),
            placement_id: placement.id,
            required: true,
            state: "preparing".into(),
            observed_at: 100,
        })
        .await
        .unwrap();

        // Holder A acquires lease, enters `writing_pointers` fenced, and begins
        // a pointer advance.
        assert_eq!(
            db.acquire_publish_lease(registry_id, "pub-stale", 100)
                .await
                .unwrap(),
            None
        );
        assert!(
            db.advance_registry_publication_fenced(
                "pub-stale",
                "preparing",
                "writing_pointers",
                100,
                Some("pub-stale"),
            )
            .await
            .unwrap()
        );
        db.begin_registry_pointer_advance(
            "pub-stale",
            placement.id,
            placement.resource_version,
            placement.watermark_resource_version.unwrap(),
            101,
        )
        .await
        .unwrap();

        // Before expiry, Holder B is rejected and `pub-stale` stays in `writing_pointers`.
        assert_eq!(
            db.acquire_publish_lease(registry_id, "pub-next", 200)
                .await
                .unwrap(),
            Some("pub-stale".into())
        );
        assert_eq!(
            db.registry_publication("pub-stale")
                .await
                .unwrap()
                .unwrap()
                .state,
            "writing_pointers"
        );

        // Once expired (100 + 300 = 400 <= 401), Holder B takes over and
        // atomically fails `pub-stale`, clears its pending watermark, and
        // deletes its manifest session.
        assert_eq!(
            db.acquire_publish_lease(registry_id, "pub-next", 401)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            db.registry_publication("pub-stale")
                .await
                .unwrap()
                .unwrap()
                .state,
            "failed"
        );
        assert!(
            db.registry_publication_manifest_session("pub-stale")
                .await
                .unwrap()
                .is_none(),
            "expired lease takeover must drop the failed publication's manifest session"
        );
        let pending_pub: Option<String> = db
            .backend
            .query_opt(
                "SELECT pending_publication_id
                   FROM registry_placement_publication_watermarks
                  WHERE placement_id = ?1",
                &vals![placement.id],
            )
            .await
            .unwrap()
            .unwrap()
            .get(0)
            .unwrap();
        assert_eq!(pending_pub, None);

        // A `writing_pointers` publication protected by a `releasing` staged
        // release must NOT be failed by an expired lease takeover.
        db.create_registry_publication(&NewRegistryPublication {
            publication_id: "pub-staged".into(),
            registry_id,
            generation: "gen-staged".into(),
            manifest_digest: "c".repeat(64),
            refs_digest: "d".repeat(64),
            default_commit: None,
            parent_publication_id: None,
        })
        .await
        .unwrap();
        db.backend
            .execute(
                "INSERT INTO staged_releases
                   (registry_id, stage_id, current_revision, release_id, source_branch,
                    source_commit, inventory_digest, object_count, total_bytes,
                    state, publication_id, created_at, updated_at)
                 VALUES (?1, 'releasing-stage', 1, '1.0.0', 'main', 'commit-1', 'inv-1',
                         1, 10, 'releasing', 'pub-staged', 402, 402)",
                &vals![registry_id],
            )
            .await
            .unwrap();
        db.release_publish_lease(registry_id, "pub-next")
            .await
            .unwrap();
        assert_eq!(
            db.acquire_publish_lease(registry_id, "pub-staged", 402)
                .await
                .unwrap(),
            None
        );
        assert!(
            db.advance_registry_publication_fenced(
                "pub-staged",
                "preparing",
                "writing_pointers",
                402,
                Some("pub-staged"),
            )
            .await
            .unwrap()
        );
        assert_eq!(
            db.acquire_publish_lease(registry_id, "pub-other", 800)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            db.registry_publication("pub-staged")
                .await
                .unwrap()
                .unwrap()
                .state,
            "writing_pointers"
        );
    }

    #[tokio::test]
    async fn fenced_publication_advance_and_commit_require_live_publish_lease() {
        use crate::db::{
            NewRegistryPublication, NewSurfacePlacementSpec, SetRegistryPublicationPlacement,
            SurfaceTarget,
        };

        let db = Database::open_in_memory().await.unwrap();
        let registry_id = db
            .register_registry("fenced-commit", &[], false)
            .await
            .unwrap();
        let binding = db
            .ensure_instance_default_binding("local_fs", Some("/tmp/fenced-commit"), None)
            .await
            .unwrap();
        let placement = db
            .create_surface_placement(&NewSurfacePlacementSpec {
                surface: SurfaceTarget::Registry(registry_id),
                name: "primary".into(),
                binding_id: binding.id,
                prefix: "fenced-commit".into(),
                kind: "complete".into(),
                desired_state: "active".into(),
                hash_range: None,
                desired_read_enabled: true,
                read_order: 0,
                requires_conditional_writes: false,
            })
            .await
            .unwrap();
        let placement = db
            .observe_surface_placement(placement.id, "ready", "complete", 1)
            .await
            .unwrap();

        db.create_registry_publication(&NewRegistryPublication {
            publication_id: "pub-fenced".into(),
            registry_id,
            generation: "gen-fenced".into(),
            manifest_digest: "e".repeat(64),
            refs_digest: "f".repeat(64),
            default_commit: None,
            parent_publication_id: None,
        })
        .await
        .unwrap();
        db.admit_registry_publication_manifest_objects(
            registry_id,
            "pub-fenced",
            &[crate::db::RegistryPublicationManifestObject {
                object_key: "HEAD".into(),
                expected_hash: "e".repeat(64),
                expected_size: 16,
                object_kind: "mutable_pointer".into(),
            }],
        )
        .await
        .unwrap();
        db.set_registry_publication_placement(&SetRegistryPublicationPlacement {
            publication_id: "pub-fenced".into(),
            placement_id: placement.id,
            required: true,
            state: "preparing".into(),
            observed_at: 100,
        })
        .await
        .unwrap();
        let head_obj = db
            .surface_object_named(SurfaceTarget::Registry(registry_id), "HEAD")
            .await
            .unwrap()
            .unwrap();
        db.record_registry_publication_object_presence(
            "pub-fenced",
            head_obj.id,
            placement.id,
            &"e".repeat(64),
            16,
            Some("\"etag-fenced\""),
            100,
        )
        .await
        .unwrap();

        // Without a DB lease row, fenced `preparing -> writing_pointers` fails closed.
        assert!(
            !db.advance_registry_publication_fenced(
                "pub-fenced",
                "preparing",
                "writing_pointers",
                100,
                Some("pub-fenced"),
            )
            .await
            .unwrap()
        );

        // Acquire the lease and advance into `writing_pointers`.
        assert_eq!(
            db.acquire_publish_lease(registry_id, "pub-fenced", 100)
                .await
                .unwrap(),
            None
        );
        assert!(
            db.advance_registry_publication_fenced(
                "pub-fenced",
                "preparing",
                "writing_pointers",
                100,
                Some("pub-fenced"),
            )
            .await
            .unwrap()
        );

        // Complete pointer advance on the required placement.
        let placement = db
            .begin_registry_pointer_advance(
                "pub-fenced",
                placement.id,
                placement.resource_version,
                placement.watermark_resource_version.unwrap(),
                101,
            )
            .await
            .unwrap();
        db.finalize_registry_pointer_advance(
            "pub-fenced",
            placement.id,
            placement.resource_version,
            placement.watermark_resource_version.unwrap(),
            102,
        )
        .await
        .unwrap();
        let state = db
            .registry_publication_state(registry_id)
            .await
            .unwrap()
            .unwrap();

        // Wrong holder token or expired timestamp (`deadline = 400 <= 400`) is rejected.
        assert!(
            db.commit_ready_registry_publication_fenced(
                registry_id,
                "pub-fenced",
                state.resource_version,
                103,
                Some("wrong-holder"),
            )
            .await
            .is_err()
        );
        assert!(
            db.commit_ready_registry_publication_fenced(
                registry_id,
                "pub-fenced",
                state.resource_version,
                400,
                Some("pub-fenced"),
            )
            .await
            .is_err()
        );

        // Live holder commits atomically and releases the publish lease.
        let committed = db
            .commit_ready_registry_publication_fenced(
                registry_id,
                "pub-fenced",
                state.resource_version,
                103,
                Some("pub-fenced"),
            )
            .await
            .unwrap();
        assert_eq!(
            committed.current_publication_id.as_deref(),
            Some("pub-fenced")
        );
        // Lease was released atomically with commit, so another holder can acquire immediately.
        assert_eq!(
            db.acquire_publish_lease(registry_id, "pub-next", 104)
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn renew_and_verify_publish_lease_never_reacquire_expired_or_taken_over_lease() {
        let db = Database::open_in_memory().await.unwrap();
        let registry_id = db
            .register_registry("mirror-lease-renew", &[], false)
            .await
            .unwrap();

        // Renewal before initial acquisition fails closed.
        assert!(
            !db.verify_publish_lease(registry_id, "worker-1", 100)
                .await
                .unwrap()
        );
        assert!(
            !db.renew_publish_lease(registry_id, "worker-1", 100)
                .await
                .unwrap()
        );

        assert_eq!(
            db.acquire_publish_lease(registry_id, "worker-1", 100)
                .await
                .unwrap(),
            None
        );
        assert!(
            db.verify_publish_lease(registry_id, "worker-1", 150)
                .await
                .unwrap()
        );
        assert!(
            !db.verify_publish_lease(registry_id, "worker-2", 150)
                .await
                .unwrap()
        );

        // Active holder can renew before deadline (100 + 300 = 400).
        assert!(
            db.renew_publish_lease(registry_id, "worker-1", 350)
                .await
                .unwrap()
        );
        // Renewing extended deadline to 350 + 300 = 650.
        assert!(
            db.verify_publish_lease(registry_id, "worker-1", 649)
                .await
                .unwrap()
        );

        // Past deadline (650), renew MUST return false rather than silently re-acquiring.
        assert!(
            !db.verify_publish_lease(registry_id, "worker-1", 650)
                .await
                .unwrap()
        );
        assert!(
            !db.renew_publish_lease(registry_id, "worker-1", 650)
                .await
                .unwrap()
        );

        // Peer worker can take over expired lease, fencing worker-1 even after release.
        assert_eq!(
            db.acquire_publish_lease(registry_id, "worker-2", 650)
                .await
                .unwrap(),
            None
        );
        assert!(
            db.verify_publish_lease(registry_id, "worker-2", 651)
                .await
                .unwrap()
        );
        assert!(
            !db.renew_publish_lease(registry_id, "worker-1", 651)
                .await
                .unwrap()
        );
        db.release_publish_lease(registry_id, "worker-2")
            .await
            .unwrap();
        assert!(
            !db.renew_publish_lease(registry_id, "worker-1", 652)
                .await
                .unwrap()
        );
    }
}
