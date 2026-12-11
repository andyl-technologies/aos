//! Post-restore publication incarnation fencing and whole-registry
//! reconciliation (`PUB-D1`, `PUB-D2`).
//!
//! Publication rows carry their creation incarnation via an in-flight
//! `instance_config` key (`publication_incarnation:<publication_id>`) that is
//! stamped atomically on publication creation/retry and removed atomically on
//! every terminal state transition. Publication lease tokens carry the same
//! `"inc:<incarnation>:<holder>"` format used by scan and worker claim tokens
//! so any pre-restore publication step or lease token is immediately rejected
//! after a database restore without requiring a schema migration.

use std::collections::BTreeSet;

use anyhow::{Context as _, Result, bail, ensure};
use sha2::{Digest as _, Sha256};

use crate::backend::{CheckedStatement, Statement};

use super::{Database, validate_key_bytes};

/// `instance_config` key prefix storing an in-flight publication's creation
/// incarnation (`u64`). Deleted atomically when the publication reaches a
/// terminal state (`ready`, `failed`, `retired`) or during post-restore
/// reconciliation.
pub const PUBLICATION_INCARNATION_CONFIG_PREFIX: &str = "publication_incarnation:";

/// `instance_config` key prefix storing a surface write authority's persisted
/// monotonic fenced generation floor (`PUB-A1`).
pub const WRITE_AUTHORITY_FENCED_GENERATION_CONFIG_PREFIX: &str =
    "write_authority_fenced_generation:";

/// Maximum byte length of a `publish_leases.holder_token_id` (`KEYTEXT128`).
const MAX_PUBLISH_LEASE_TOKEN_BYTES: usize = 128;

/// Returns the `instance_config` key recording `publication_id`'s creation
/// incarnation.
#[must_use]
pub(crate) fn publication_incarnation_config_key(publication_id: &str) -> String {
    format!("{PUBLICATION_INCARNATION_CONFIG_PREFIX}{publication_id}")
}

/// Returns the `instance_config` key recording `authority_id`'s persisted
/// monotonic fenced generation floor (`PUB-A1`).
#[must_use]
pub(crate) fn write_authority_fenced_generation_config_key(authority_id: i64) -> String {
    format!("{WRITE_AUTHORITY_FENCED_GENERATION_CONFIG_PREFIX}{authority_id}")
}

/// Formats an incarnation-bound publication lease token
/// (`"inc:<incarnation>:<holder>"`) for `publish_leases` (`PUB-D1`).
///
/// The resulting token is parsed by
/// [`super::parse_incarnation_claim_token`] and
/// [`super::claim_token_incarnation`], matching the scan and worker claim token
/// convention while supporting up to 128 bytes (`KEYTEXT128`).
///
/// # Errors
///
/// Returns an error if `holder` is empty, already carries an `"inc:"` prefix,
/// contains control characters, or causes the formatted token to exceed 128
/// bytes.
pub fn format_incarnation_publish_lease_token(incarnation: u64, holder: &str) -> Result<String> {
    if holder.is_empty() || holder.starts_with("inc:") {
        bail!("publication lease holder must be non-empty and must not carry an 'inc:' prefix");
    }
    let token = format!("inc:{incarnation}:{holder}");
    validate_key_bytes(
        &token,
        "incarnation publication lease token",
        MAX_PUBLISH_LEASE_TOKEN_BYTES,
    )?;
    Ok(token)
}

/// External storage and authority evidence used to reconcile one registry as a
/// whole after a database restore (`PUB-D1`, `PUB-D2`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RegistryPostRestoreEvidence {
    /// Target registry ID to reconcile.
    pub registry_id: i64,
    /// Optional verified authoritative head publication ID observed in
    /// external storage:
    ///
    /// - `Some(Some(pub_id))` verifies that `pub_id` exists on this registry,
    ///   is `'ready'`, is not withdrawn, and matches
    ///   `registry_publication_state.current_publication_id` (failing closed on
    ///   any mismatch).
    /// - `Some(None)` clears `registry_publication_state.current_publication_id`
    ///   and `registry_index_publication_state` when external storage holds no
    ///   committed head.
    /// - `None` keeps the restored `'ready'` head after validating it.
    pub expected_current_publication_id: Option<Option<String>>,
    /// Optional placement IDs confirmed by external storage read-back to hold
    /// the verified current head's pointers.
    ///
    /// When `Some(ids)`, each listed placement's watermark is set to the
    /// verified current head and every other placement on this registry has its
    /// watermark `mutable_publication_id` cleared to `NULL` so dark placements
    /// must catch up before serving (`PUB-D1`).
    pub placements_holding_head: Option<Vec<i64>>,
    /// Optional external minimum `registry_index.generation` floor kept
    /// outside SQL. Raises `registry_index.generation` strictly above both the
    /// restored generation and this floor and marks the index `'stale'` so no
    /// previously published index generation is ever reissued (`PUB-D2`).
    pub external_index_generation_floor: Option<i64>,
    /// Optional external minimum `registry_publication_state.next_ordinal`
    /// floor kept outside SQL. Raises `next_ordinal` strictly above this floor
    /// (`PUB-D1`).
    pub external_publication_ordinal_floor: Option<i64>,
    /// Optional external minimum `surface_write_authorities` generation floor
    /// kept outside SQL. Resets the registry's write authority to `'pending'`
    /// with `desired_generation` strictly above this floor and persists the
    /// fenced generation floor so no writer is active until re-confirmed
    /// (`PUB-D2`, `PUB-A1`).
    pub external_write_authority_generation_floor: Option<i64>,
}

/// Summary of whole-registry state reconciled during post-restore recovery
/// (`PUB-D1`, `PUB-D2`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RegistryPostRestoreReport {
    /// Stranded `preparing` / `writing_pointers` publications transitioned to
    /// `failed`.
    pub failed_stranded_publications: u64,
    /// Pre-restore `registry_publication_manifest_sessions` rows deleted.
    pub cleared_manifest_sessions: u64,
    /// `registry_placement_publication_watermarks` rows whose
    /// `pending_publication_id` was cleared.
    pub cleared_pending_watermarks: u64,
    /// Active `registry_index_build_heads` rows transitioned to `failed`.
    pub failed_active_index_builds: u64,
    /// Stranded `releasing` staged releases returned to `draft`.
    pub reset_releasing_stages: u64,
    /// Invalid or externally cleared registry head pointers reset to `NULL`.
    pub cleared_invalid_registry_heads: u64,
    /// Registries reconciled with explicit external evidence.
    pub reconciled_registries: u64,
}

impl Database {
    /// Formats a publication lease token stamped with the database's current
    /// `deployment_incarnation` (`PUB-D1`).
    ///
    /// # Errors
    ///
    /// Returns an error if reading `deployment_incarnation` fails or if
    /// `holder` is invalid.
    pub async fn incarnation_publish_lease_token(&self, holder: &str) -> Result<String> {
        let incarnation = self.deployment_incarnation().await?;
        format_incarnation_publish_lease_token(incarnation, holder)
    }

    /// Returns the durable creation incarnation recorded for an in-flight
    /// publication, if one is currently tracked (`PUB-D1`).
    ///
    /// # Errors
    ///
    /// Returns an error if `publication_id` is malformed, the persisted value
    /// is corrupt, or the database fails.
    pub async fn publication_creation_incarnation(
        &self,
        publication_id: &str,
    ) -> Result<Option<u64>> {
        validate_key_bytes(publication_id, "publication id", 64)?;
        let key = publication_incarnation_config_key(publication_id);
        let Some(raw) = self.instance_config_get(&key).await? else {
            return Ok(None);
        };
        let value = raw
            .parse::<u64>()
            .with_context(|| format!("invalid publication incarnation '{raw}'"))?;
        ensure!(
            value.to_string() == raw,
            "publication incarnation must be a canonical non-negative integer"
        );
        Ok(Some(value))
    }

    /// Appends atomic whole-registry reconciliation statements for
    /// [`Database::reconcile_post_restore`] (`PUB-D1`, `PUB-D2`).
    ///
    /// Always retires/fails every stranded `preparing` and `writing_pointers`
    /// publication across all registries, drops all pre-restore manifest
    /// sessions, clears pending placement watermarks, fails active index
    /// builds, returns stranded `releasing` stages to `draft`, verifies
    /// `current_publication_id` integrity, and applies any supplied per-registry
    /// external head/watermark/generation floors.
    pub(crate) async fn append_whole_registry_restore_reconciliation_statements(
        &self,
        statements: &mut Vec<CheckedStatement>,
        registry_evidence: &[RegistryPostRestoreEvidence],
        withdrawn_publication_ids: &[String],
        reconciled_at: i64,
    ) -> Result<RegistryPostRestoreReport> {
        let withdrawn: BTreeSet<&str> = withdrawn_publication_ids
            .iter()
            .map(String::as_str)
            .collect();

        let failed_stranded_publications = self
            .count_query(
                "SELECT COUNT(*) FROM registry_publications
                  WHERE state IN ('preparing', 'writing_pointers')",
            )
            .await?;
        let cleared_manifest_sessions = self
            .count_query("SELECT COUNT(*) FROM registry_publication_manifest_sessions")
            .await?;
        let cleared_pending_watermarks = self
            .count_query(
                "SELECT COUNT(*) FROM registry_placement_publication_watermarks
                  WHERE pending_publication_id IS NOT NULL",
            )
            .await?;
        let failed_active_index_builds = self
            .count_query(
                "SELECT COUNT(*) FROM registry_index_build_heads
                  WHERE state = 'building'",
            )
            .await?;
        let reset_releasing_stages = self
            .count_query(
                "SELECT COUNT(*) FROM staged_releases stage
                  WHERE stage.state = 'releasing'
                    AND (stage.publication_id IS NULL
                      OR EXISTS (
                        SELECT 1 FROM registry_publications pub
                         WHERE pub.publication_id = stage.publication_id
                           AND pub.state <> 'ready'
                      ))",
            )
            .await?;
        let mut cleared_invalid_registry_heads = self
            .count_query(
                "SELECT COUNT(*) FROM registry_publication_state ps
                  WHERE ps.current_publication_id IS NOT NULL
                    AND NOT EXISTS (
                      SELECT 1 FROM registry_publications pub
                       WHERE pub.publication_id = ps.current_publication_id
                         AND pub.registry_id = ps.registry_id
                         AND pub.state = 'ready'
                    )",
            )
            .await?;

        // 1. Fail every stranded in-flight publication and advance its
        //    `mutation_version` so pre-restore manifest epochs can never replay.
        statements.push(
            Statement::new(
                "UPDATE registry_publications
                    SET state = 'failed',
                        completed_at = COALESCE(completed_at, ?1),
                        mutation_version = mutation_version + 1
                  WHERE state IN ('preparing', 'writing_pointers')",
                vals![reconciled_at],
            )
            .unchecked(),
        );
        statements.push(
            Statement::new(
                "UPDATE registry_publication_placements
                    SET state = 'failed', observed_at = ?1
                  WHERE state NOT IN ('ready', 'failed', 'retired')
                    AND EXISTS (
                      SELECT 1 FROM registry_publications pub
                       WHERE pub.publication_id = registry_publication_placements.publication_id
                         AND pub.state = 'failed'
                    )",
                vals![reconciled_at],
            )
            .unchecked(),
        );

        // 2. Drop all pre-restore manifest sessions, clear pending watermarks,
        //    fail active index builds, and clear pre-restore in-flight
        //    publication incarnation tags.
        statements.push(
            Statement::new(
                "DELETE FROM registry_publication_manifest_sessions",
                Vec::new(),
            )
            .unchecked(),
        );
        statements.push(
            Statement::new(
                "UPDATE registry_placement_publication_watermarks
                    SET pending_publication_id = NULL,
                        observed_at = ?1,
                        resource_version = resource_version + 1
                  WHERE pending_publication_id IS NOT NULL",
                vals![reconciled_at],
            )
            .unchecked(),
        );
        statements.push(
            Statement::new(
                "UPDATE registry_index_build_heads
                    SET state = 'failed',
                        owner_token = NULL,
                        lease_expires_at = NULL,
                        finished_at = ?1,
                        content_digest = NULL,
                        error = 'fenced by snapshot restore',
                        resource_version = resource_version + 1
                  WHERE state = 'building'",
                vals![reconciled_at],
            )
            .unchecked(),
        );
        statements.push(
            Statement::new(
                "DELETE FROM instance_config
                  WHERE config_key LIKE 'publication_incarnation:%'",
                Vec::new(),
            )
            .unchecked(),
        );

        // 3. Return any `releasing` stage whose publication was lost or
        //    withdrawn back to `draft` so it never remains stranded (`PUB-D2`).
        statements.push(
            Statement::new(
                "UPDATE staged_releases
                    SET state = 'draft',
                        publication_id = NULL,
                        updated_at = ?1
                  WHERE state = 'releasing'
                    AND (publication_id IS NULL
                      OR NOT EXISTS (
                        SELECT 1 FROM registry_publications pub
                         WHERE pub.publication_id = staged_releases.publication_id
                           AND pub.state = 'ready'
                      ))",
                vals![reconciled_at],
            )
            .unchecked(),
        );

        // 4. Clear any `current_publication_id` pointing at a non-`ready`
        //    publication (including withdrawn publications retired above).
        statements.push(
            Statement::new(
                "UPDATE registry_publication_state
                    SET current_publication_id = NULL,
                        resource_version = resource_version + 1,
                        updated_at = ?1
                  WHERE current_publication_id IS NOT NULL
                    AND NOT EXISTS (
                      SELECT 1 FROM registry_publications pub
                       WHERE pub.publication_id = registry_publication_state.current_publication_id
                         AND pub.registry_id = registry_publication_state.registry_id
                         AND pub.state = 'ready'
                    )",
                vals![reconciled_at],
            )
            .unchecked(),
        );
        statements.push(
            Statement::new(
                "DELETE FROM registry_index_publication_state
                  WHERE NOT EXISTS (
                    SELECT 1 FROM registry_publication_state ps
                     WHERE ps.registry_id = registry_index_publication_state.registry_id
                       AND ps.current_publication_id = registry_index_publication_state.publication_id
                  )",
                Vec::new(),
            )
            .unchecked(),
        );

        // 5. Apply per-registry external head, watermark, and generation-floor
        //    evidence when supplied (`PUB-D1`, `PUB-D2`).
        let mut seen_registries = BTreeSet::new();
        let mut reconciled_registries = 0_u64;
        for entry in registry_evidence {
            ensure!(
                entry.registry_id > 0,
                "registry post-restore evidence requires a positive registry_id"
            );
            ensure!(
                seen_registries.insert(entry.registry_id),
                "duplicate post-restore evidence for registry {}",
                entry.registry_id
            );
            ensure!(
                self.registry_by_id(entry.registry_id).await?.is_some(),
                "post-restore evidence names missing registry {}",
                entry.registry_id
            );

            let restored_head = self
                .registry_publication_state(entry.registry_id)
                .await?
                .and_then(|state| state.current_publication_id)
                .filter(|pub_id| !withdrawn.contains(pub_id.as_str()));

            let verified_head: Option<String> = match &entry.expected_current_publication_id {
                Some(Some(expected_pub_id)) => {
                    validate_key_bytes(expected_pub_id, "expected current publication id", 64)?;
                    ensure!(
                        !withdrawn.contains(expected_pub_id.as_str()),
                        "registry {} expected head '{}' is also marked withdrawn",
                        entry.registry_id,
                        expected_pub_id
                    );
                    let pub_row = self
                        .registry_publication(expected_pub_id)
                        .await?
                        .with_context(|| {
                            format!(
                                "registry {} external head '{}' does not exist in restored database",
                                entry.registry_id, expected_pub_id
                            )
                        })?;
                    ensure!(
                        pub_row.registry_id == entry.registry_id && pub_row.state == "ready",
                        "registry {} external head '{}' is not a committed ready publication",
                        entry.registry_id,
                        expected_pub_id
                    );
                    ensure!(
                        restored_head.as_deref() == Some(expected_pub_id.as_str()),
                        "registry {} restored head {:?} does not match external head '{}'",
                        entry.registry_id,
                        restored_head,
                        expected_pub_id
                    );
                    Some(expected_pub_id.clone())
                }
                Some(None) => {
                    if restored_head.is_some() {
                        cleared_invalid_registry_heads =
                            cleared_invalid_registry_heads.saturating_add(1);
                    }
                    statements.push(
                        Statement::new(
                            "UPDATE registry_publication_state
                                SET current_publication_id = NULL,
                                    resource_version = resource_version + 1,
                                    updated_at = ?2
                              WHERE registry_id = ?1",
                            vals![entry.registry_id, reconciled_at],
                        )
                        .unchecked(),
                    );
                    statements.push(
                        Statement::new(
                            "DELETE FROM registry_index_publication_state
                              WHERE registry_id = ?1",
                            vals![entry.registry_id],
                        )
                        .unchecked(),
                    );
                    None
                }
                None => restored_head,
            };

            if let Some(holding_ids) = &entry.placements_holding_head {
                let mut valid_holding = BTreeSet::new();
                for &placement_id in holding_ids {
                    let placement =
                        self.surface_placement(placement_id)
                            .await?
                            .with_context(|| {
                                format!("post-restore placement {placement_id} does not exist")
                            })?;
                    ensure!(
                        placement.registry_id == Some(entry.registry_id),
                        "post-restore placement {placement_id} does not belong to registry {}",
                        entry.registry_id
                    );
                    valid_holding.insert(placement_id);
                }
                let all_placements = self
                    .backend
                    .query(
                        "SELECT id FROM surface_placements WHERE registry_id = ?1",
                        &vals![entry.registry_id],
                    )
                    .await?;
                for row in all_placements {
                    let placement_id: i64 = row.get(0)?;
                    let target_head = if valid_holding.contains(&placement_id) {
                        verified_head.as_deref()
                    } else {
                        None
                    };
                    statements.push(
                        Statement::new(
                            "UPDATE registry_placement_publication_watermarks
                                SET mutable_publication_id = ?2,
                                    pending_publication_id = NULL,
                                    observed_at = ?3,
                                    resource_version = resource_version + 1
                              WHERE placement_id = ?1",
                            vals![placement_id, target_head, reconciled_at],
                        )
                        .unchecked(),
                    );
                }
            }

            if let Some(index_floor) = entry.external_index_generation_floor {
                ensure!(
                    index_floor >= 0,
                    "external index generation floor must be non-negative"
                );
                let restored_gen = self
                    .index_status(entry.registry_id)
                    .await?
                    .map_or(0, |status| status.generation);
                ensure!(
                    index_floor >= restored_gen,
                    "refusing reconciliation for registry {}: external index generation floor {index_floor} is below restored generation {restored_gen}",
                    entry.registry_id
                );
                let next_gen = index_floor
                    .checked_add(1)
                    .context("registry index generation floor overflowed")?;
                let fallback_digest = hex::encode(Sha256::digest(
                    format!("restore-reconciled-index:{}:{next_gen}", entry.registry_id).as_bytes(),
                ));
                statements.push(
                    Statement::new(
                        "UPDATE registry_index
                            SET state = 'stale',
                                error = 'reconciled after snapshot restore; re-index required',
                                generation = CASE WHEN generation < ?2 THEN ?2 ELSE generation + 1 END,
                                content_digest = COALESCE(content_digest, ?3)
                          WHERE registry_id = ?1",
                        vals![entry.registry_id, next_gen, fallback_digest],
                    )
                    .unchecked(),
                );
            }

            if let Some(ordinal_floor) = entry.external_publication_ordinal_floor {
                ensure!(
                    ordinal_floor >= 0,
                    "external publication ordinal floor must be non-negative"
                );
                let next_ordinal = ordinal_floor
                    .checked_add(1)
                    .context("publication ordinal floor overflowed")?;
                statements.push(
                    Statement::new(
                        "INSERT INTO registry_publication_state
                           (registry_id, current_publication_id, next_ordinal,
                            resource_version, updated_at)
                         VALUES (?1, NULL, ?2, 1, ?3)
                         ON CONFLICT(registry_id) DO UPDATE SET
                           next_ordinal = CASE
                             WHEN registry_publication_state.next_ordinal < excluded.next_ordinal
                             THEN excluded.next_ordinal
                             ELSE registry_publication_state.next_ordinal
                           END,
                           resource_version = registry_publication_state.resource_version + 1,
                           updated_at = excluded.updated_at",
                        vals![entry.registry_id, next_ordinal, reconciled_at],
                    )
                    .unchecked(),
                );
            }

            if let Some(auth_floor) = entry.external_write_authority_generation_floor {
                ensure!(
                    auth_floor >= 0,
                    "external write-authority generation floor must be non-negative"
                );
                if let Some(authority) = self
                    .surface_write_authority(super::SurfaceTarget::Registry(entry.registry_id))
                    .await?
                {
                    if let Some(observed_gen) = authority.observed_generation {
                        ensure!(
                            auth_floor >= observed_gen,
                            "refusing reconciliation for registry {}: external write-authority generation floor {auth_floor} is below restored observed_generation {observed_gen}",
                            entry.registry_id
                        );
                    }
                    let next_desired = authority
                        .desired_generation
                        .max(auth_floor)
                        .checked_add(1)
                        .context("write-authority generation floor overflowed")?;
                    statements.push(
                        Statement::new(
                            "UPDATE surface_write_authorities
                                SET desired_generation = ?2,
                                    observed_placement_id = NULL,
                                    observed_write_spec_version = NULL,
                                    observed_binding_write_revision = NULL,
                                    observed_generation = NULL,
                                    reconciliation_state = 'pending',
                                    reconciliation_error = NULL,
                                    resource_version = resource_version + 1,
                                    updated_at = ?3
                              WHERE id = ?1",
                            vals![authority.id, next_desired, reconciled_at],
                        )
                        .expecting(1),
                    );
                    if auth_floor > 0 {
                        let floor_key =
                            crate::db::write_authority_fenced_generation_config_key(authority.id);
                        statements.push(
                            Statement::new(
                                "INSERT INTO instance_config (config_key, value)
                                 VALUES (?1, ?2)
                                 ON CONFLICT(config_key) DO UPDATE SET value = excluded.value",
                                vals![floor_key, auth_floor.to_string()],
                            )
                            .unchecked(),
                        );
                    }
                }
            }

            reconciled_registries = reconciled_registries.saturating_add(1);
        }

        Ok(RegistryPostRestoreReport {
            failed_stranded_publications,
            cleared_manifest_sessions,
            cleared_pending_watermarks,
            failed_active_index_builds,
            reset_releasing_stages,
            cleared_invalid_registry_heads,
            reconciled_registries,
        })
    }

    async fn count_query(&self, sql: &str) -> Result<u64> {
        let row = self
            .backend
            .query_opt(sql, &[])
            .await?
            .context("count query returned no row")?;
        let count: i64 = row.get(0)?;
        u64::try_from(count).context("count query returned negative value")
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::db::{
        IndexSnapshot, NewRegistryPublication, NewSurfacePlacementSpec,
        PostRestoreReconciliationEvidence, RegistryIndexBuildClaim,
        RegistryPublicationManifestObject, RestoreFencingOptions, RestoreRevocationLog,
        SetRegistryPublicationPlacement, SurfaceTarget,
    };

    #[tokio::test]
    async fn post_restore_fences_prerestore_publications_and_reconciles_whole_registry() {
        let db = Database::open_in_memory().await.unwrap();
        let registry_id = db
            .register_registry("pub-restore-reg", &[], false)
            .await
            .unwrap();
        let binding = db
            .ensure_instance_default_binding("local_fs", Some("/tmp/pub-restore"), None)
            .await
            .unwrap();
        let placement_a = db
            .create_surface_placement(&NewSurfacePlacementSpec {
                surface: SurfaceTarget::Registry(registry_id),
                name: "primary".into(),
                binding_id: binding.id,
                prefix: "primary".into(),
                kind: "complete".into(),
                desired_state: "active".into(),
                hash_range: None,
                desired_read_enabled: true,
                read_order: 0,
                requires_conditional_writes: false,
            })
            .await
            .unwrap();
        let placement_a = db
            .observe_surface_placement(placement_a.id, "ready", "complete", 1)
            .await
            .unwrap();
        let placement_b = db
            .create_surface_placement(&NewSurfacePlacementSpec {
                surface: SurfaceTarget::Registry(registry_id),
                name: "replica".into(),
                binding_id: binding.id,
                prefix: "replica".into(),
                kind: "complete".into(),
                desired_state: "active".into(),
                hash_range: None,
                desired_read_enabled: true,
                read_order: 1,
                requires_conditional_writes: false,
            })
            .await
            .unwrap();
        let placement_b = db
            .observe_surface_placement(placement_b.id, "ready", "complete", 1)
            .await
            .unwrap();

        // Commit pub-1 across both placements and index it.
        let hash1 = "1".repeat(64);
        db.create_registry_publication(&NewRegistryPublication {
            publication_id: "pub-1".into(),
            registry_id,
            generation: "gen-1".into(),
            manifest_digest: "2".repeat(64),
            refs_digest: "3".repeat(64),
            default_commit: Some("a".repeat(40)),
            parent_publication_id: None,
        })
        .await
        .unwrap();
        db.admit_registry_publication_manifest_objects(
            registry_id,
            "pub-1",
            &[RegistryPublicationManifestObject {
                object_key: "HEAD".into(),
                expected_hash: hash1.clone(),
                expected_size: 10,
                object_kind: "mutable_pointer".into(),
            }],
        )
        .await
        .unwrap();
        let head_obj = db
            .surface_object_named(SurfaceTarget::Registry(registry_id), "HEAD")
            .await
            .unwrap()
            .unwrap();
        for placement in [&placement_a, &placement_b] {
            db.set_registry_publication_placement(&SetRegistryPublicationPlacement {
                publication_id: "pub-1".into(),
                placement_id: placement.id,
                required: true,
                state: "preparing".into(),
                observed_at: 10,
            })
            .await
            .unwrap();
            db.record_registry_publication_object_presence(
                "pub-1",
                head_obj.id,
                placement.id,
                &hash1,
                10,
                Some("\"etag-1\""),
                10,
            )
            .await
            .unwrap();
        }
        let lease_pub1 = db.incarnation_publish_lease_token("pub-1").await.unwrap();
        assert!(
            db.acquire_publish_lease(registry_id, &lease_pub1, 11)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            db.advance_registry_publication_fenced(
                "pub-1",
                "preparing",
                "writing_pointers",
                11,
                Some(&lease_pub1),
            )
            .await
            .unwrap()
        );
        for pid in [placement_a.id, placement_b.id] {
            let p = db.surface_placement(pid).await.unwrap().unwrap();
            let p = db
                .begin_registry_pointer_advance(
                    "pub-1",
                    p.id,
                    p.resource_version,
                    p.watermark_resource_version.unwrap(),
                    11,
                )
                .await
                .unwrap();
            db.finalize_registry_pointer_advance(
                "pub-1",
                p.id,
                p.resource_version,
                p.watermark_resource_version.unwrap(),
                12,
            )
            .await
            .unwrap();
        }
        let state = db
            .registry_publication_state(registry_id)
            .await
            .unwrap()
            .unwrap();
        db.commit_ready_registry_publication_fenced(
            registry_id,
            "pub-1",
            state.resource_version,
            13,
            Some(&lease_pub1),
        )
        .await
        .unwrap();
        assert_eq!(
            db.publication_creation_incarnation("pub-1").await.unwrap(),
            None
        );

        db.apply_snapshot_from_placement(
            registry_id,
            &IndexSnapshot {
                commit: "a".repeat(40),
                name: "Restored".into(),
                refs_digest: Some("3".repeat(64)),
                ..Default::default()
            },
            Some(placement_a.id),
        )
        .await
        .unwrap();

        // Start a pre-restore `writing_pointers` publication `pub-2` AND a
        // pre-restore `preparing` publication `pub-3` with a manifest session,
        // plus an active index build claim.
        let hash2 = "4".repeat(64);
        db.create_registry_publication(&NewRegistryPublication {
            publication_id: "pub-2".into(),
            registry_id,
            generation: "gen-2".into(),
            manifest_digest: "5".repeat(64),
            refs_digest: "6".repeat(64),
            default_commit: Some("b".repeat(40)),
            parent_publication_id: Some("pub-1".into()),
        })
        .await
        .unwrap();
        assert_eq!(
            db.publication_creation_incarnation("pub-2").await.unwrap(),
            Some(0)
        );
        db.admit_registry_publication_manifest_objects(
            registry_id,
            "pub-2",
            &[RegistryPublicationManifestObject {
                object_key: "HEAD".into(),
                expected_hash: hash2.clone(),
                expected_size: 12,
                object_kind: "mutable_pointer".into(),
            }],
        )
        .await
        .unwrap();
        db.set_registry_publication_placement(&SetRegistryPublicationPlacement {
            publication_id: "pub-2".into(),
            placement_id: placement_a.id,
            required: true,
            state: "preparing".into(),
            observed_at: 20,
        })
        .await
        .unwrap();
        db.record_registry_publication_object_presence(
            "pub-2",
            head_obj.id,
            placement_a.id,
            &hash2,
            12,
            Some("\"etag-2\""),
            20,
        )
        .await
        .unwrap();
        let lease_pub2_inc0 = db.incarnation_publish_lease_token("pub-2").await.unwrap();
        assert!(
            db.acquire_publish_lease(registry_id, &lease_pub2_inc0, 21)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            db.advance_registry_publication_fenced(
                "pub-2",
                "preparing",
                "writing_pointers",
                21,
                Some(&lease_pub2_inc0),
            )
            .await
            .unwrap()
        );
        let p_a = db.surface_placement(placement_a.id).await.unwrap().unwrap();
        db.begin_registry_pointer_advance(
            "pub-2",
            p_a.id,
            p_a.resource_version,
            p_a.watermark_resource_version.unwrap(),
            21,
        )
        .await
        .unwrap();

        db.create_registry_publication(&NewRegistryPublication {
            publication_id: "pub-3".into(),
            registry_id,
            generation: "gen-3".into(),
            manifest_digest: "7".repeat(64),
            refs_digest: "8".repeat(64),
            default_commit: None,
            parent_publication_id: Some("pub-1".into()),
        })
        .await
        .unwrap();
        db.begin_registry_publication_manifest_session(
            "pub-3",
            registry_id,
            &"7".repeat(64),
            1,
            "pre-restore-manifest-caller",
            22,
        )
        .await
        .unwrap();
        let build_id = "c".repeat(32);
        assert!(matches!(
            db.claim_registry_index_build(registry_id, &build_id, 22, 300)
                .await
                .unwrap(),
            RegistryIndexBuildClaim::Acquired { .. }
        ));

        // Simulate snapshot restore: bumps incarnation 0 -> 1 and quarantines.
        let restore = db
            .apply_post_restore_fencing(&RestoreFencingOptions {
                restore_now: 100,
                revocation_log: Some(RestoreRevocationLog::default()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(restore.deployment_incarnation, 1);

        // PUB-D1: Pre-restore publication steps and tokens are immediately
        // refused after restore — even before reconciliation.
        assert!(
            db.verify_registry_publication_pointer_fence(
                "pub-2",
                registry_id,
                Some(&lease_pub2_inc0),
                101,
            )
            .await
            .is_err()
        );
        assert!(
            db.verify_registry_publication_pointer_fence("pub-2", registry_id, None, 101)
                .await
                .is_err()
        );
        let state_before_rec = db
            .registry_publication_state(registry_id)
            .await
            .unwrap()
            .unwrap();
        assert!(
            db.commit_ready_registry_publication_fenced(
                registry_id,
                "pub-2",
                state_before_rec.resource_version,
                101,
                Some(&lease_pub2_inc0),
            )
            .await
            .is_err()
        );
        assert!(
            db.commit_ready_registry_publication_fenced(
                registry_id,
                "pub-2",
                state_before_rec.resource_version,
                101,
                None,
            )
            .await
            .is_err()
        );
        assert!(
            !db.advance_registry_publication_fenced(
                "pub-3",
                "preparing",
                "writing_pointers",
                101,
                None,
            )
            .await
            .unwrap()
        );

        // PUB-D2: External evidence claiming a mismatched head fails closed.
        assert!(
            db.reconcile_post_restore(&PostRestoreReconciliationEvidence {
                expected_incarnation: 1,
                reconciled_at: 105,
                registry_reconciliation: vec![RegistryPostRestoreEvidence {
                    registry_id,
                    expected_current_publication_id: Some(Some("pub-2".into())),
                    ..Default::default()
                }],
                ..Default::default()
            })
            .await
            .is_err()
        );

        // Whole-registry reconciliation succeeds with verified head `pub-1`,
        // only placement_a confirmed to hold head pointers, and external
        // index/ordinal floors.
        let rec = db
            .reconcile_post_restore(&PostRestoreReconciliationEvidence {
                expected_incarnation: 1,
                reconciled_at: 110,
                registry_reconciliation: vec![RegistryPostRestoreEvidence {
                    registry_id,
                    expected_current_publication_id: Some(Some("pub-1".into())),
                    placements_holding_head: Some(vec![placement_a.id]),
                    external_index_generation_floor: Some(9),
                    external_publication_ordinal_floor: Some(25),
                    external_write_authority_generation_floor: None,
                }],
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(!rec.reconciliation_pending);
        assert_eq!(rec.registry_report.failed_stranded_publications, 2);
        assert_eq!(rec.registry_report.cleared_manifest_sessions, 1);
        assert_eq!(rec.registry_report.cleared_pending_watermarks, 1);
        assert_eq!(rec.registry_report.failed_active_index_builds, 1);
        assert_eq!(rec.registry_report.reconciled_registries, 1);

        // Stranded publications are failed, manifest session is dropped,
        // watermarks reflect external store reality (`placement_a` serves
        // `pub-1`, `placement_b` cleared to `None`), index generation raised
        // strictly above floor (9 -> 10) and marked `stale`, ordinal raised
        // strictly above floor (25 -> 26).
        assert_eq!(
            db.registry_publication("pub-2")
                .await
                .unwrap()
                .unwrap()
                .state,
            "failed"
        );
        assert_eq!(
            db.registry_publication("pub-3")
                .await
                .unwrap()
                .unwrap()
                .state,
            "failed"
        );
        assert!(
            db.registry_publication_manifest_session("pub-3")
                .await
                .unwrap()
                .is_none()
        );
        let p_a_after = db.surface_placement(placement_a.id).await.unwrap().unwrap();
        let p_b_after = db.surface_placement(placement_b.id).await.unwrap().unwrap();
        assert_eq!(p_a_after.mutable_publication_id.as_deref(), Some("pub-1"));
        assert!(p_a_after.watermark_pending_publication_id.is_none());
        assert_eq!(p_b_after.mutable_publication_id, None);
        assert!(p_b_after.watermark_pending_publication_id.is_none());

        let idx_after = db.index_status(registry_id).await.unwrap().unwrap();
        assert_eq!(idx_after.state, "stale");
        assert_eq!(idx_after.generation, 10);

        let pub_state_after = db
            .registry_publication_state(registry_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            pub_state_after.current_publication_id.as_deref(),
            Some("pub-1")
        );
        assert_eq!(pub_state_after.next_ordinal, 26);

        // Pre-restore lease token (`inc:0:...`) is STILL rejected after
        // reconciliation, while a fresh `inc:1:...` token succeeds.
        assert!(
            db.acquire_publish_lease(registry_id, &lease_pub2_inc0, 120)
                .await
                .is_err()
        );
        let post_token = db.incarnation_publish_lease_token("pub-4").await.unwrap();
        assert_eq!(post_token, "inc:1:pub-4");
        assert!(
            db.acquire_publish_lease(registry_id, &post_token, 120)
                .await
                .unwrap()
                .is_none()
        );
    }
}
