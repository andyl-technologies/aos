//! Bounded mark, reviewed plan, and atomic tombstone transitions.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use anyhow::{Context, Result, bail};
use aos_oci_types::Sha256Digest;
use uuid::Uuid;

pub use super::plan_model::{ApplyOciGc, PlanOciGc};
use super::plan_model::{
    EffectivePolicy, FrozenAction, FrozenCandidate, FrozenPlacement, FrozenRoot, PlanBlocker,
    canonical_digest, digest_json, oci_gc_grace_cutoff, oci_gc_snapshot_guard_statement,
    policy_guard_statement, validate_apply_input, validate_plan_input,
};
use super::retirement::{
    ENABLED_OCI_ROUTE_PREDICATE, oci_route_disabled_guard_statement, retire_catalog_root_statements,
};
use super::{
    OCI_GC_MAX_ACTIONS, OCI_GC_MAX_DEPTH, OCI_GC_MAX_EDGES, OCI_GC_MAX_INVENTORY_AGE_SECONDS,
    OCI_GC_MAX_OBJECTS, OCI_GC_MAX_PLACEMENTS, OCI_GC_PLAN_TTL_SECONDS, OCI_GC_SCAN_PAGE_SIZE,
    OciGcGenerationRecord,
};
use crate::backend::Statement;
use crate::db::Database;
use crate::db::OCI_NAMESPACE_EXPOSURE_PREDICATE;
use crate::db::OCI_RETENTION_DEFAULT_DELETED_TAG_HISTORY_SECONDS;
use crate::db::OCI_RETENTION_DEFAULT_RECENT_MANUAL_TAG_REVISIONS;
use crate::db::OCI_RETENTION_DEFAULT_RETAIN_REFERRERS;
use crate::db::OCI_RETENTION_DEFAULT_UNTAGGED_GRACE_SECONDS;
use crate::db::OciRetentionPolicyRecord;
use crate::db::sanitize_log_text;

/// Qualifies a catalog-owned root source within its repository.
///
/// The durable root key intentionally excludes the nullable repository column,
/// so names such as `latest` must not collide when repositories retain the
/// same digest under the same tag or release name.
fn repository_root_source_id(repository_id: i64, source_id: &str) -> String {
    format!("{repository_id}:{source_id}")
}

impl Database {
    /// Produces one durable, actor-bound OCI GC plan.
    ///
    /// Hard safety failures are persisted as a terminal run with bounded
    /// blockers. An optimistic policy mismatch or malformed request returns an
    /// error without creating a misleading plan.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid input, stale policy version, idempotency
    /// conflict, graph bounds, malformed catalog data, or database failure.
    pub async fn plan_oci_gc(&self, input: &PlanOciGc) -> Result<OciGcGenerationRecord> {
        validate_plan_input(input)?;
        if let Some(existing) = self
            .oci_gc_generation_by_plan_key(
                input.registry_id,
                &input.actor_id,
                &input.idempotency_key,
            )
            .await?
        {
            if existing.policy_resource_version != input.expected_resource_version
                || existing.retire_registry != input.retire_registry
            {
                bail!("OCI GC plan idempotency conflict");
            }
            return Ok(existing);
        }

        let policy = self.effective_oci_gc_policy(input.registry_id).await?;
        if policy.resource_version != input.expected_resource_version {
            bail!("OCI retention policy resource version is stale");
        }
        let captured_epoch = self
            .ensure_oci_gc_registry_state(input.registry_id, input.now)
            .await?;
        let mut blockers = Vec::new();

        if input.retire_registry {
            self.collect_oci_gc_retirement_blockers(input.registry_id, &mut blockers)
                .await?;
        } else {
            self.collect_oci_gc_projection_blockers(input.registry_id, &mut blockers)
                .await?;
        }

        let placements = self
            .freeze_oci_gc_placements(input.registry_id, captured_epoch, input.now, &mut blockers)
            .await?;
        let mut roots = self
            .collect_oci_gc_hard_roots(input.registry_id, &policy, input.now, input.retire_registry)
            .await?;
        let blockers_before_traversal = blockers.len();
        let (graph, hard_live) = self
            .traverse_oci_gc_hard_roots(
                input.registry_id,
                policy.retain_referrers,
                &mut roots,
                &mut blockers,
            )
            .await?;
        let graph_clean = blockers.len() == blockers_before_traversal
            && !blockers
                .iter()
                .any(|blocker| blocker.kind == "pending_projection_reconciliation");
        // OCI-3: compute newly-unreferenced digests read-only during planning
        // and stamp `unreferenced_since` inline inside `persist_oci_gc_plan`'s
        // single atomic epoch-guarded batch rather than mutating in a separate
        // post-traversal step.
        let newly_unreferenced = if graph_clean {
            self.collect_newly_unreferenced_oci_digests(
                input.registry_id,
                &hard_live,
                &mut blockers,
            )
            .await?
        } else {
            Vec::new()
        };
        let newly_unreferenced_set: BTreeSet<String> = newly_unreferenced.iter().cloned().collect();
        let cutoff = oci_gc_grace_cutoff(&policy, input.now, input.retire_registry)?;
        let mut grace_roots = self
            .collect_oci_gc_grace_roots(
                input.registry_id,
                &policy,
                input.now,
                input.retire_registry,
            )
            .await?;
        if input.now <= cutoff {
            for digest in &newly_unreferenced_set {
                grace_roots.remove(digest);
            }
        }
        let live = graph.expand_live_with_grace(
            policy.retain_referrers,
            &mut roots,
            hard_live,
            &grace_roots,
        )?;
        let candidates = self
            .collect_oci_gc_candidates(
                input.registry_id,
                &policy,
                input.now,
                input.retire_registry,
                &live,
                &newly_unreferenced_set,
                &mut blockers,
            )
            .await?;
        let actions = self
            .freeze_oci_gc_actions(input.registry_id, &placements, &candidates, &mut blockers)
            .await?;
        if actions.len() > OCI_GC_MAX_ACTIONS {
            bail!("OCI GC plan exceeds the {OCI_GC_MAX_ACTIONS}-action synchronous bound");
        }

        self.persist_oci_gc_plan(
            input,
            captured_epoch,
            &policy,
            &roots,
            &placements,
            &candidates,
            &actions,
            &blockers,
            &newly_unreferenced,
            live.len(),
        )
        .await
    }

    /// Fails closed while exact config/layer projections are incomplete, since
    /// an ordinary plan must keep every runnable manifest's projection intact.
    async fn collect_oci_gc_projection_blockers(
        &self,
        registry_id: i64,
        blockers: &mut Vec<PlanBlocker>,
    ) -> Result<()> {
        let pending_reconciliation = self
            .backend
            .query_opt(
                "SELECT root_digest FROM oci_admin_projection_reconciliations
                 WHERE registry_id = ?1 AND state IN('pending', 'failed')
                 ORDER BY root_digest LIMIT 1",
                &vals![registry_id],
            )
            .await?;
        if let Some(row) = pending_reconciliation {
            blockers.push(PlanBlocker {
                kind: "pending_projection_reconciliation",
                digest: Some(Sha256Digest::parse(&row.get::<String>(0)?)?),
                detail: "exact OCI config/layer projection reconciliation is incomplete".into(),
            });
        }
        if let Some(row) = self
            .backend
            .query_opt(
                "SELECT manifest.digest FROM oci_manifests manifest
                 JOIN oci_repository_objects link
                   ON link.registry_id = manifest.registry_id
                  AND link.digest = manifest.digest
                 WHERE manifest.registry_id = ?1 AND manifest.artifact_type IS NULL
                   AND manifest.config_digest IS NOT NULL
                   AND NOT EXISTS (SELECT 1 FROM oci_image_config_projections projection
                     WHERE projection.registry_id = manifest.registry_id
                       AND projection.repository_id = link.repository_id
                       AND projection.manifest_digest = manifest.digest)
                 ORDER BY manifest.digest LIMIT 1",
                &vals![registry_id],
            )
            .await?
        {
            blockers.push(PlanBlocker {
                kind: "missing_runnable_projection",
                digest: Some(Sha256Digest::parse(&row.get::<String>(0)?)?),
                detail: "a runnable manifest lacks its exact config/layer projection".into(),
            });
        }
        Ok(())
    }

    /// Fails closed while any enabled route still serves the registry's OCI
    /// surface, since retirement collects objects that clients could still
    /// resolve by tag or signed release.
    async fn collect_oci_gc_retirement_blockers(
        &self,
        registry_id: i64,
        blockers: &mut Vec<PlanBlocker>,
    ) -> Result<()> {
        let serving_route = self
            .backend
            .query_opt(
                &format!(
                    "SELECT route.id FROM routes route
                     WHERE {ENABLED_OCI_ROUTE_PREDICATE}
                     ORDER BY route.id LIMIT 1"
                ),
                &vals![registry_id],
            )
            .await?;
        if let Some(row) = serving_route {
            blockers.push(PlanBlocker {
                kind: "oci_route_enabled",
                digest: None,
                detail: format!(
                    "route '{}' still serves the OCI surface; disable it before retirement",
                    sanitize_log_text(&row.get::<String>(0)?)
                ),
            });
        }
        // An instance OCI route exposes the registry through its namespace or
        // as the route's default registry; both are live routes to clients.
        let namespace_exposed = self
            .backend
            .query_opt(
                &format!("SELECT 1 WHERE {OCI_NAMESPACE_EXPOSURE_PREDICATE}"),
                &vals![registry_id],
            )
            .await?
            .is_some();
        if namespace_exposed {
            blockers.push(PlanBlocker {
                kind: "oci_route_enabled",
                digest: None,
                detail: "the registry OCI namespace is enabled or an instance OCI route serves \
                         it as the default registry; disable both before retirement"
                    .to_string(),
            });
        }
        Ok(())
    }

    /// Applies one reviewed plan and atomically hides every candidate.
    ///
    /// The caller supplies no registry selector. Durable plan ownership is
    /// actor-bound, and the transaction revalidates policy, roots, epoch,
    /// topology, inventory, and conditional-delete capability before changing
    /// any catalog visibility.
    ///
    /// # Errors
    ///
    /// Returns an error for actor mismatch, expiry, confirmation mismatch,
    /// stale frozen state, idempotency conflict, blockers, or database failure.
    pub async fn apply_oci_gc(&self, input: &ApplyOciGc) -> Result<OciGcGenerationRecord> {
        validate_apply_input(input)?;
        let plan = self
            .oci_gc_generation_for_actor(&input.generation_id, &input.actor_id)
            .await?
            .context("OCI GC generation does not exist for this actor")?;
        if plan.state == "applying" || plan.state == "complete" {
            let replay = self
                .backend
                .query_opt(
                    "SELECT apply_idempotency_key FROM oci_gc_runs WHERE id = ?1",
                    &vals![input.generation_id],
                )
                .await?
                .and_then(|row| row.get::<Option<String>>(0).ok())
                .flatten();
            if replay.as_deref() == Some(input.idempotency_key.as_str()) {
                return Ok(plan);
            }
            bail!("OCI GC apply idempotency conflict");
        }
        if plan.state != "planned" {
            bail!("OCI GC generation is not applicable");
        }
        if plan.expires_at <= input.now {
            bail!("OCI GC plan has expired");
        }
        if plan.confirmation_hash != input.confirmation_hash {
            bail!("OCI GC confirmation hash does not match the reviewed plan");
        }
        if !self
            .list_oci_gc_blockers(&input.generation_id)
            .await?
            .is_empty()
        {
            bail!("OCI GC generation is blocked");
        }

        let current_policy = self.effective_oci_gc_policy(plan.registry_id).await?;
        let mut current_roots = self
            .collect_oci_gc_hard_roots(
                plan.registry_id,
                &current_policy,
                input.now,
                plan.retire_registry,
            )
            .await?;
        let current_grace_roots = self
            .collect_oci_gc_grace_roots(
                plan.registry_id,
                &current_policy,
                input.now,
                plan.retire_registry,
            )
            .await?;
        let mut current_blockers = Vec::new();
        let (current_graph, current_hard_live) = self
            .traverse_oci_gc_hard_roots(
                plan.registry_id,
                current_policy.retain_referrers,
                &mut current_roots,
                &mut current_blockers,
            )
            .await?;
        current_graph.expand_live_with_grace(
            current_policy.retain_referrers,
            &mut current_roots,
            current_hard_live,
            &current_grace_roots,
        )?;
        if !current_blockers.is_empty() {
            bail!("OCI GC root graph became incomplete after review");
        }
        let current_root_digest = digest_json(&current_roots)?;
        if current_policy.resource_version != plan.policy_resource_version
            || digest_json(&current_policy)? != plan.policy_digest
            || current_root_digest != plan.root_set_digest
        {
            bail!("OCI GC policy or root set changed after review");
        }

        let candidate_rows = self
            .backend
            .query(
                "SELECT digest, surface_object_id, catalog_object_resource_version
                 FROM oci_gc_candidates WHERE run_id = ?1 ORDER BY digest",
                &vals![input.generation_id],
            )
            .await?;
        let applied_epoch = plan
            .captured_mutation_epoch
            .checked_add(1)
            .context("OCI mutation epoch overflowed")?;
        let mut statements = Vec::with_capacity(candidate_rows.len() * 5 + 8);
        // Lock and advance oci_registry_state FIRST so apply serializes against
        // concurrent purge-fence acquisition and OCI writers before acquiring
        // oci_gc_registry_locks.
        statements.push(
            Statement::new(
                "UPDATE oci_registry_state
                 SET mutation_epoch = mutation_epoch + 1, updated_at = ?2
                 WHERE registry_id = ?1 AND mutation_epoch = ?3
                   AND NOT EXISTS (SELECT 1 FROM oci_registry_purge_fences purge_fence
                     WHERE purge_fence.registry_id = ?1
                       AND purge_fence.state = 'collecting')
                   AND NOT EXISTS (SELECT 1 FROM oci_gc_registry_locks registry_lock
                     WHERE registry_lock.registry_id = ?1)",
                vals![plan.registry_id, input.now, plan.captured_mutation_epoch],
            )
            .expecting(1),
        );
        statements.push(
            Statement::new(
                "INSERT INTO oci_gc_registry_locks(registry_id, run_id, acquired_at)
                 SELECT registry_id, id, ?2 FROM oci_gc_runs
                 WHERE id = ?1 AND state = 'planned'
                   AND NOT EXISTS (SELECT 1 FROM oci_gc_registry_locks registry_lock
                    WHERE registry_lock.registry_id = oci_gc_runs.registry_id)
                   AND NOT EXISTS (SELECT 1 FROM oci_registry_purge_fences purge_fence
                    WHERE purge_fence.registry_id = oci_gc_runs.registry_id
                      AND purge_fence.state = 'collecting')",
                vals![input.generation_id, input.now],
            )
            .expecting(1),
        );
        statements.push(
            Statement::new(
                "INSERT INTO oci_gc_credential_holds
                   (run_id, binding_id, purpose, generation)
                 SELECT DISTINCT snapshot.run_id, snapshot.binding_id,
                                 snapshot.delete_credential_purpose,
                                 snapshot.delete_credential_generation
                 FROM oci_gc_placement_snapshots snapshot
                 WHERE snapshot.run_id = ?1
                   AND snapshot.delete_credential_purpose IS NOT NULL
                   AND snapshot.delete_credential_generation IS NOT NULL
                 ON CONFLICT(run_id, binding_id, purpose, generation) DO NOTHING",
                vals![input.generation_id],
            )
            .unchecked(),
        );
        statements.push(policy_guard_statement(
            plan.registry_id,
            plan.policy_resource_version,
        ));
        statements.extend(
            self.oci_gc_snapshot_guard_statements(&input.generation_id, input.now)
                .await?,
        );
        if plan.retire_registry {
            statements.push(oci_route_disabled_guard_statement(plan.registry_id));
        }
        for row in &candidate_rows {
            let digest: String = row.get(0)?;
            let surface_object_id: i64 = row.get(1)?;
            let object_resource_version: i64 = row.get(2)?;
            if plan.retire_registry {
                statements.extend(retire_catalog_root_statements(plan.registry_id, &digest));
            }
            statements.extend([
                Statement::new(
                    "UPDATE oci_registry_state SET updated_at = updated_at
                     WHERE registry_id = ?1 AND mutation_epoch = ?4
                       AND NOT EXISTS (
                         SELECT 1 FROM staged_release_objects staged_object
                         JOIN staged_release_revisions staged_revision
                           ON staged_revision.registry_id = staged_object.registry_id
                          AND staged_revision.stage_id = staged_object.stage_id
                          AND staged_revision.revision = staged_object.revision
                         WHERE staged_object.registry_id = ?1
                           AND staged_object.sha256 = substr(?2, 8)
                           AND (staged_revision.retire_after IS NULL
                             OR staged_revision.retire_after > ?3))
                       AND NOT EXISTS (SELECT 1 FROM oci_tags tag
                         WHERE tag.registry_id = ?1 AND tag.digest = ?2)
                       AND NOT EXISTS (SELECT 1 FROM oci_release_roots root
                         WHERE root.registry_id = ?1 AND root.index_digest = ?2)
                       AND NOT EXISTS (SELECT 1 FROM oci_release_evidence evidence
                         WHERE evidence.registry_id = ?1
                           AND evidence.referrer_digest = ?2
                           AND evidence.verification = 'verified')
                       AND NOT EXISTS (SELECT 1 FROM oci_leases lease
                         WHERE lease.registry_id = ?1 AND lease.digest = ?2
                           AND lease.expires_at > ?3)
                       AND NOT EXISTS (SELECT 1 FROM oci_upload_sessions upload
                         WHERE upload.registry_id = ?1
                           AND upload.state IN('active', 'completing')
                           AND (upload.expected_digest = ?2 OR upload.final_digest = ?2))
                       AND NOT EXISTS (SELECT 1
                         FROM oci_publication_sessions publication
                         JOIN oci_publication_objects object
                           ON object.publication_id = publication.id
                         WHERE publication.registry_id = ?1
                           AND publication.state IN('preparing', 'committing')
                           AND object.digest = ?2)
                       AND NOT EXISTS (SELECT 1 FROM oci_publication_sessions publication
                         WHERE publication.registry_id = ?1
                           AND publication.state IN('preparing', 'committing')
                           AND publication.root_digest = ?2)
                       AND NOT EXISTS (SELECT 1 FROM oci_descriptor_edges edge
                         WHERE edge.registry_id = ?1 AND edge.target_digest = ?2
                           AND NOT EXISTS (SELECT 1 FROM oci_gc_candidates source
                             WHERE source.run_id = ?5 AND source.registry_id = ?1
                               AND source.digest = edge.manifest_digest))
                       AND NOT EXISTS (SELECT 1 FROM oci_manifests manifest
                         WHERE manifest.registry_id = ?1
                           AND (manifest.config_digest = ?2 OR manifest.subject_digest = ?2)
                           AND NOT EXISTS (SELECT 1 FROM oci_gc_candidates source
                             WHERE source.run_id = ?5 AND source.registry_id = ?1
                               AND source.digest = manifest.digest))",
                    vals![
                        plan.registry_id,
                        digest,
                        input.now,
                        applied_epoch,
                        input.generation_id
                    ],
                )
                .expecting(1),
                Statement::new(
                    "DELETE FROM oci_leases WHERE registry_id = ?1 AND digest = ?2
                       AND expires_at <= ?3",
                    vals![plan.registry_id, digest, input.now],
                )
                .unchecked(),
                Statement::new(
                    "DELETE FROM oci_repository_objects
                     WHERE registry_id = ?1 AND digest = ?2
                       AND NOT EXISTS (
                         SELECT 1 FROM staged_release_objects staged_object
                         JOIN staged_release_revisions staged_revision
                           ON staged_revision.registry_id = staged_object.registry_id
                          AND staged_revision.stage_id = staged_object.stage_id
                          AND staged_revision.revision = staged_object.revision
                         WHERE staged_object.registry_id = ?1
                           AND staged_object.sha256 = substr(?2, 8)
                           AND (staged_revision.retire_after IS NULL
                             OR staged_revision.retire_after > ?3))
                       AND NOT EXISTS (SELECT 1 FROM oci_tags tag
                         WHERE tag.registry_id = ?1 AND tag.digest = ?2)
                       AND NOT EXISTS (SELECT 1 FROM oci_release_roots root
                         WHERE root.registry_id = ?1 AND root.index_digest = ?2)",
                    vals![plan.registry_id, digest, input.now],
                )
                .unchecked(),
                Statement::new(
                    "UPDATE oci_blobs SET lifecycle_state = 'deleting', updated_at = ?3
                     WHERE registry_id = ?1 AND digest = ?2
                       AND lifecycle_state = 'active' AND surface_object_id = ?4",
                    vals![plan.registry_id, digest, input.now, surface_object_id],
                )
                .expecting(1),
                Statement::new(
                    "UPDATE surface_objects
                     SET lifecycle_state = 'tombstoned', tombstoned_at = ?3,
                         updated_at = ?3, resource_version = resource_version + 1
                     WHERE id = ?1 AND registry_id = ?2
                       AND lifecycle_state = 'active' AND resource_version = ?4",
                    vals![
                        surface_object_id,
                        plan.registry_id,
                        input.now,
                        object_resource_version
                    ],
                )
                .expecting(1),
                Statement::new(
                    "UPDATE oci_gc_candidates
                     SET state = 'deleting', resource_version = resource_version + 1
                     WHERE run_id = ?1 AND digest = ?2 AND state = 'planned'",
                    vals![input.generation_id, digest],
                )
                .expecting(1),
                // Stamp `unreferenced_since` on direct child blobs that lost
                // their last active parent manifest when this candidate entered
                // `deleting` (`OCI-3`).
                Statement::new(
                    format!(
                        "UPDATE oci_blobs
                         SET unreferenced_since = COALESCE(unreferenced_since, ?3),
                             updated_at = ?3
                         WHERE registry_id = ?1
                           AND lifecycle_state = 'active'
                           AND unreferenced_since IS NULL
                           AND (
                             EXISTS (
                               SELECT 1 FROM oci_descriptor_edges edge
                               WHERE edge.registry_id = ?1
                                 AND edge.manifest_digest = ?2
                                 AND edge.target_digest = oci_blobs.digest
                             )
                             OR EXISTS (
                               SELECT 1 FROM oci_manifests parent
                               WHERE parent.registry_id = ?1
                                 AND parent.digest = ?2
                                 AND (parent.config_digest = oci_blobs.digest
                                   OR parent.subject_digest = oci_blobs.digest)
                             )
                           )
                           {}",
                        crate::db::oci::oci_blob_unreferenced_predicate("?3")
                    ),
                    vals![plan.registry_id, digest, input.now],
                )
                .unchecked(),
            ]);
        }
        statements.push(
            Statement::new(
                "UPDATE oci_gc_runs SET state = 'applying', apply_idempotency_key = ?2,
                    applied_mutation_epoch = captured_mutation_epoch + 1,
                    applied_at = ?3, resource_version = resource_version + 1
                 WHERE id = ?1 AND actor_id = ?4 AND state = 'planned'
                   AND expires_at > ?3 AND confirmation_hash = ?5",
                vals![
                    input.generation_id,
                    input.idempotency_key,
                    input.now,
                    input.actor_id,
                    input.confirmation_hash.to_string()
                ],
            )
            .expecting(1),
        );
        self.backend.checked_batch(&statements).await?;
        self.oci_gc_generation(plan.registry_id, &input.generation_id)
            .await?
            .context("OCI GC generation disappeared after apply")
    }

    async fn effective_oci_gc_policy(&self, registry_id: i64) -> Result<EffectivePolicy> {
        let configured = self.oci_admin_retention_policy(registry_id).await?;
        Ok(match configured {
            Some(OciRetentionPolicyRecord {
                untagged_grace_seconds,
                deleted_tag_history_seconds,
                recent_manual_tag_revisions,
                retain_referrers,
                resource_version,
                ..
            }) => EffectivePolicy {
                untagged_grace_seconds,
                deleted_tag_history_seconds,
                recent_manual_tag_revisions,
                retain_referrers,
                resource_version,
            },
            None => EffectivePolicy {
                untagged_grace_seconds: OCI_RETENTION_DEFAULT_UNTAGGED_GRACE_SECONDS,
                deleted_tag_history_seconds: OCI_RETENTION_DEFAULT_DELETED_TAG_HISTORY_SECONDS,
                recent_manual_tag_revisions: OCI_RETENTION_DEFAULT_RECENT_MANUAL_TAG_REVISIONS,
                retain_referrers: OCI_RETENTION_DEFAULT_RETAIN_REFERRERS,
                resource_version: 0,
            },
        })
    }

    async fn ensure_oci_gc_registry_state(&self, registry_id: i64, now: i64) -> Result<i64> {
        self.backend
            .execute(
                "INSERT INTO oci_registry_state
                   (registry_id, mutation_epoch, charged_bytes, charged_objects, updated_at)
                 SELECT ?1, 0, 0, 0, ?2 FROM registries WHERE id = ?1
                 ON CONFLICT(registry_id) DO NOTHING",
                &vals![registry_id, now],
            )
            .await?;
        self.backend
            .query_opt(
                "SELECT mutation_epoch FROM oci_registry_state WHERE registry_id = ?1",
                &vals![registry_id],
            )
            .await?
            .context("OCI registry does not exist")?
            .get(0)
    }

    #[allow(clippy::too_many_arguments)]
    #[cfg(test)]
    pub(super) async fn effective_oci_gc_policy_for_test(
        &self,
        registry_id: i64,
    ) -> Result<EffectivePolicy> {
        self.effective_oci_gc_policy(registry_id).await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn persist_oci_gc_plan(
        &self,
        input: &PlanOciGc,
        captured_epoch: i64,
        policy: &EffectivePolicy,
        roots: &BTreeSet<FrozenRoot>,
        placements: &[FrozenPlacement],
        candidates: &[FrozenCandidate],
        actions: &[FrozenAction],
        blockers: &[PlanBlocker],
        newly_unreferenced: &[String],
        reachable_object_count: usize,
    ) -> Result<OciGcGenerationRecord> {
        let generation_id = format!("ocigc-{}", Uuid::new_v4().simple());
        let expires_at = input.now.saturating_add(OCI_GC_PLAN_TTL_SECONDS);
        let policy_digest = digest_json(policy)?;
        let root_set_digest = digest_json(roots)?;
        let placement_inventory_digest = digest_json(
            &placements
                .iter()
                .map(|placement| {
                    (
                        placement.placement_id,
                        placement.inventory_generation_id.as_str(),
                        placement.inventory_digest.as_str(),
                        placement.inventory_observed_at,
                    )
                })
                .collect::<Vec<_>>(),
        )?;
        let topology_digest = digest_json(placements)?;
        let plan_digest = digest_json(&(
            policy,
            roots,
            placements,
            candidates,
            actions,
            blockers,
            captured_epoch,
            input.retire_registry,
        ))?;
        let confirmation_hash = digest_json(&(
            generation_id.as_str(),
            input.actor_id.as_str(),
            plan_digest.to_string(),
            expires_at,
        ))?;
        let blocked = !blockers.is_empty();
        let planned_bytes = if blocked {
            0
        } else {
            candidates.iter().try_fold(0_u64, |total, candidate| {
                total
                    .checked_add(candidate.byte_size)
                    .context("OCI GC planned bytes overflowed")
            })?
        };
        let planned_objects = if blocked { 0 } else { candidates.len() };
        let action_count = if blocked { 0 } else { actions.len() };
        let inventory_object_count = placements.iter().try_fold(0_u64, |total, placement| {
            total
                .checked_add(placement.inventory_object_count)
                .context("OCI GC inventory object count overflowed")
        })?;
        let inventory_byte_size = placements.iter().try_fold(0_u64, |total, placement| {
            total
                .checked_add(placement.inventory_byte_size)
                .context("OCI GC inventory byte size overflowed")
        })?;
        let planned_bytes = i64::try_from(planned_bytes).context("OCI GC bytes exceed int64")?;
        let planned_objects = i64::try_from(planned_objects)?;
        let action_count = i64::try_from(action_count)?;
        let inventory_object_count = i64::try_from(inventory_object_count)?;
        let inventory_byte_size = i64::try_from(inventory_byte_size)?;
        let reachable_object_count = i64::try_from(reachable_object_count)?;
        let last_error = blocked.then_some(sanitize_log_text(
            "OCI GC planning failed closed; inspect durable blockers",
        ));

        let mut statements = Vec::new();
        statements.push(
            Statement::new(
                "INSERT INTO oci_gc_runs
                   (id, registry_id, actor_id, plan_idempotency_key,
                    apply_idempotency_key, state, captured_mutation_epoch,
                    applied_mutation_epoch, policy_resource_version,
                    policy_digest, root_set_digest, placement_inventory_digest,
                    topology_digest, plan_digest, confirmation_hash,
                    inventory_object_count, inventory_byte_size,
                    reachable_object_count,
                    planned_bytes, planned_objects, placement_action_count,
                    deleted_object_count, deleted_byte_size,
                    expires_at, created_at, applied_at, finished_at, last_error,
                    resource_version, retire_registry)
                 SELECT ?1, ?2, ?3, ?4, NULL, ?5, ?6, NULL, ?7, ?8, ?9,
                        ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18,
                        ?19, 0, 0, ?20, ?21, NULL, ?22, ?23, 1, ?24
                 FROM registries registry WHERE registry.id = ?2
                   AND NOT EXISTS (SELECT 1 FROM oci_gc_runs run
                     WHERE run.registry_id = ?2 AND run.actor_id = ?3
                       AND run.plan_idempotency_key = ?4)",
                vals![
                    generation_id,
                    input.registry_id,
                    input.actor_id,
                    input.idempotency_key,
                    if blocked { "failed" } else { "planned" },
                    captured_epoch,
                    policy.resource_version,
                    policy_digest.to_string(),
                    root_set_digest.to_string(),
                    placement_inventory_digest.to_string(),
                    topology_digest.to_string(),
                    plan_digest.to_string(),
                    confirmation_hash.to_string(),
                    inventory_object_count,
                    inventory_byte_size,
                    reachable_object_count,
                    planned_bytes,
                    planned_objects,
                    action_count,
                    expires_at,
                    input.now,
                    blocked.then_some(input.now),
                    last_error,
                    i64::from(input.retire_registry)
                ],
            )
            .expecting(1),
        );
        statements.push(
            Statement::new(
                "UPDATE oci_registry_state SET updated_at = updated_at
                 WHERE registry_id = ?1 AND mutation_epoch = ?2",
                vals![input.registry_id, captured_epoch],
            )
            .expecting(1),
        );
        statements.push(policy_guard_statement(
            input.registry_id,
            policy.resource_version,
        ));
        // OCI-3: stamp newly-unreferenced digests atomically inside the same
        // epoch-guarded planning transaction so stale snapshots never leak
        // partial `unreferenced_since` updates.
        for digest in newly_unreferenced {
            statements.push(
                Statement::new(
                    "UPDATE oci_blobs
                     SET unreferenced_since = COALESCE(unreferenced_since, ?3),
                         updated_at = ?3
                     WHERE registry_id = ?1 AND digest = ?2
                       AND lifecycle_state = 'active' AND unreferenced_since IS NULL
                       AND EXISTS (SELECT 1 FROM oci_registry_state
                         WHERE registry_id = ?1 AND mutation_epoch = ?4)",
                    vals![input.registry_id, digest, input.now, captured_epoch],
                )
                .unchecked(),
            );
        }
        for root in roots {
            statements.push(
                Statement::new(
                    "INSERT INTO oci_gc_roots
                       (run_id, root_kind, digest, source_id, repository_id)
                     VALUES(?1, ?2, ?3, ?4, ?5)",
                    vals![
                        generation_id,
                        root.kind,
                        root.digest,
                        root.source_id,
                        root.repository_id
                    ],
                )
                .expecting(1),
            );
        }
        for (ordinal, blocker) in blockers.iter().enumerate() {
            statements.push(
                Statement::new(
                    "INSERT INTO oci_gc_blockers
                       (run_id, ordinal, blocker_kind, digest, detail)
                     VALUES(?1, ?2, ?3, ?4, ?5)",
                    vals![
                        generation_id,
                        i64::try_from(ordinal)?,
                        blocker.kind,
                        blocker.digest.map(|digest| digest.to_string()),
                        sanitize_log_text(&blocker.detail)
                    ],
                )
                .expecting(1),
            );
        }
        if !blocked {
            for placement in placements {
                statements.push(
                    Statement::new(
                        "INSERT INTO oci_gc_placement_snapshots
                           (run_id, registry_id, placement_id, placement_name,
                            placement_prefix, placement_resource_version,
                            placement_write_spec_version,
                            placement_observation_version, binding_id,
                            binding_resource_version, binding_write_revision,
                            delete_credential_purpose, delete_credential_generation,
                            delete_capability_fingerprint,
                            delete_capability_resource_version,
                            delete_capability_observed_at,
                            inventory_generation_id, inventory_digest,
                            inventory_observed_at)
                         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10,
                                ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
                        vals![
                            generation_id,
                            input.registry_id,
                            placement.placement_id,
                            placement.placement_name,
                            placement.placement_prefix,
                            placement.placement_resource_version,
                            placement.placement_write_spec_version,
                            placement.placement_observation_version,
                            placement.binding_id,
                            placement.binding_resource_version,
                            placement.binding_write_revision,
                            placement.delete_credential_purpose,
                            placement.delete_credential_generation,
                            placement.delete_capability_fingerprint,
                            placement.delete_capability_resource_version,
                            placement.delete_capability_observed_at,
                            placement.inventory_generation_id,
                            placement.inventory_digest,
                            placement.inventory_observed_at
                        ],
                    )
                    .expecting(1),
                );
            }
            for candidate in candidates {
                statements.push(
                    Statement::new(
                        "INSERT INTO oci_gc_candidates
                           (run_id, registry_id, digest, media_type, byte_size,
                            object_key, surface_object_id,
                            catalog_object_resource_version, repository_count,
                            eligible_at, state, finalized_at, last_error,
                            resource_version)
                         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10,
                                'planned', NULL, NULL, 1)",
                        vals![
                            generation_id,
                            input.registry_id,
                            candidate.digest,
                            candidate.media_type,
                            i64::try_from(candidate.byte_size)?,
                            candidate.object_key,
                            candidate.surface_object_id,
                            candidate.catalog_object_resource_version,
                            i64::try_from(candidate.repositories.len())?,
                            candidate.eligible_at
                        ],
                    )
                    .expecting(1),
                );
                for (repository_id, repository_name) in &candidate.repositories {
                    statements.push(
                        Statement::new(
                            "INSERT INTO oci_gc_candidate_repositories
                               (run_id, digest, repository_id, repository_name)
                             VALUES(?1, ?2, ?3, ?4)",
                            vals![
                                generation_id,
                                candidate.digest,
                                repository_id,
                                repository_name
                            ],
                        )
                        .expecting(1),
                    );
                }
            }
            for action in actions {
                statements.push(
                    Statement::new(
                        "INSERT INTO oci_gc_placement_actions
                           (id, run_id, registry_id, digest, placement_id,
                            object_key, expected_hash, expected_size,
                            expected_strong_etag, inventory_generation_id,
                            inventory_entry_present, state, worker_id, claim_token,
                            lease_expires_at, attempt_count, max_attempts,
                            next_attempt_at, last_error, confirmed_at,
                            resource_version, expected_provider_version)
                         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10,
                                ?11, 'pending', NULL, NULL, NULL, 0, 8, ?12,
                                NULL, NULL, 1, ?13)",
                        vals![
                            action.id,
                            generation_id,
                            input.registry_id,
                            action.digest,
                            action.placement_id,
                            action.object_key,
                            action.expected_hash,
                            i64::try_from(action.expected_size)?,
                            action.expected_strong_etag,
                            action.inventory_generation_id,
                            i64::from(action.inventory_entry_present),
                            input.now,
                            action.expected_provider_version
                        ],
                    )
                    .expecting(1),
                );
            }
            for placement in placements {
                statements.push(oci_gc_snapshot_guard_statement(
                    &generation_id,
                    placement.placement_id,
                    input.now,
                ));
            }
        }

        if let Err(error) = self.backend.checked_batch(&statements).await {
            if let Some(existing) = self
                .oci_gc_generation_by_plan_key(
                    input.registry_id,
                    &input.actor_id,
                    &input.idempotency_key,
                )
                .await?
                && existing.policy_resource_version == input.expected_resource_version
            {
                return Ok(existing);
            }
            return Err(error);
        }
        self.oci_gc_generation(input.registry_id, &generation_id)
            .await?
            .context("OCI GC generation disappeared after planning")
    }
}

impl Database {
    async fn freeze_oci_gc_placements(
        &self,
        registry_id: i64,
        captured_epoch: i64,
        now: i64,
        blockers: &mut Vec<PlanBlocker>,
    ) -> Result<Vec<FrozenPlacement>> {
        let rows = self
            .backend
            .query(
                "SELECT placement.id, placement.name, placement.prefix,
                        placement.resource_version, placement.write_spec_version,
                        placement.desired_state, observation.state,
                        observation.completeness, observation.observation_version,
                        placement.binding_id, binding.resource_version,
                        write_state.current_write_revision,
                        capability.delete_credential_purpose,
                        capability.delete_credential_generation,
                        capability.capability_fingerprint, capability.state,
                        capability.resource_version, head.generation_id,
                        inventory.inventory_digest, inventory.observed_at,
                        inventory.captured_mutation_epoch,
                        inventory.placement_resource_version,
                        inventory.placement_write_spec_version,
                        inventory.placement_observation_version,
                        inventory.binding_resource_version,
                        inventory.binding_write_revision, inventory.state,
                        capability.observed_at, inventory.object_count,
                        inventory.byte_count, delete_credential.validation_state,
                        delete_credential_head.current_generation, binding.kind
                 FROM surface_placements placement
                 LEFT JOIN surface_placement_observations observation
                   ON observation.placement_id = placement.id
                 JOIN bindings binding ON binding.id = placement.binding_id
                 LEFT JOIN binding_write_state write_state
                   ON write_state.binding_id = binding.id
                 LEFT JOIN oci_conditional_delete_capabilities capability
                   ON capability.binding_id = placement.binding_id
                  AND capability.binding_write_revision = write_state.current_write_revision
                 LEFT JOIN binding_credential_revisions delete_credential
                   ON delete_credential.binding_id = capability.binding_id
                  AND delete_credential.purpose = capability.delete_credential_purpose
                  AND delete_credential.generation = capability.delete_credential_generation
                 LEFT JOIN binding_credential_heads delete_credential_head
                   ON delete_credential_head.binding_id = capability.binding_id
                  AND delete_credential_head.purpose = capability.delete_credential_purpose
                  AND delete_credential_head.current_generation =
                    capability.delete_credential_generation
                 LEFT JOIN oci_provider_inventory_heads head
                   ON head.placement_id = placement.id
                  AND head.registry_id = placement.registry_id
                 LEFT JOIN oci_provider_inventory_generations inventory
                   ON inventory.id = head.generation_id
                  AND inventory.registry_id = placement.registry_id
                  AND inventory.placement_id = placement.id
                 WHERE placement.registry_id = ?1
                 ORDER BY placement.name, placement.id LIMIT ?2",
                &vals![registry_id, i64::try_from(OCI_GC_MAX_PLACEMENTS + 1)?],
            )
            .await?;
        if rows.len() > OCI_GC_MAX_PLACEMENTS {
            bail!("OCI GC placement set exceeds the {OCI_GC_MAX_PLACEMENTS}-placement bound");
        }
        if rows.is_empty() {
            blockers.push(PlanBlocker {
                kind: "missing_placement_inventory",
                digest: None,
                detail: "registry has no provider-enumerated placement".into(),
            });
            return Ok(Vec::new());
        }
        let oldest_allowed = now.saturating_sub(OCI_GC_MAX_INVENTORY_AGE_SECONDS);
        let mut placements = Vec::with_capacity(rows.len());
        for row in &rows {
            let placement_id: i64 = row.get(0)?;
            let placement_name: String = row.get(1)?;
            let placement_prefix: String = row.get(2)?;
            let placement_resource_version: i64 = row.get(3)?;
            let placement_write_spec_version: i64 = row.get(4)?;
            let desired_state: String = row.get(5)?;
            let observation_state: Option<String> = row.get(6)?;
            let completeness: Option<String> = row.get(7)?;
            let observation_version: Option<i64> = row.get(8)?;
            let binding_id: i64 = row.get(9)?;
            let binding_resource_version: i64 = row.get(10)?;
            let binding_write_revision: Option<i64> = row.get(11)?;
            let credential_purpose: Option<String> = row.get(12)?;
            let credential_generation: Option<i64> = row.get(13)?;
            let capability_fingerprint: Option<String> = row.get(14)?;
            let capability_state: Option<String> = row.get(15)?;
            let capability_resource_version: Option<i64> = row.get(16)?;
            let inventory_generation_id: Option<String> = row.get(17)?;
            let inventory_digest: Option<String> = row.get(18)?;
            let inventory_observed_at: Option<i64> = row.get(19)?;
            let inventory_epoch: Option<i64> = row.get(20)?;
            let inventory_placement_version: Option<i64> = row.get(21)?;
            let inventory_write_spec: Option<i64> = row.get(22)?;
            let inventory_observation: Option<i64> = row.get(23)?;
            let inventory_binding_version: Option<i64> = row.get(24)?;
            let inventory_write_revision: Option<i64> = row.get(25)?;
            let inventory_state: Option<String> = row.get(26)?;
            let capability_observed_at: Option<i64> = row.get(27)?;
            let inventory_object_count: Option<i64> = row.get(28)?;
            let inventory_byte_size: Option<i64> = row.get(29)?;
            let delete_credential_state: Option<String> = row.get(30)?;
            let current_delete_credential_generation: Option<i64> = row.get(31)?;
            let binding_kind: String = row.get(32)?;

            if desired_state == "offline"
                || observation_state.as_deref() != Some("ready")
                || completeness.as_deref() != Some("complete")
                || observation_version.is_none()
            {
                blockers.push(PlanBlocker {
                    kind: "incomplete_placement_inventory",
                    digest: None,
                    detail: format!(
                        "placement '{placement_name}' is offline or lacks a ready/complete observation"
                    ),
                });
                continue;
            }
            let Some(binding_write_revision) = binding_write_revision else {
                blockers.push(PlanBlocker {
                    kind: "conditional_delete_unsupported",
                    digest: None,
                    detail: format!(
                        "placement '{placement_name}' has no immutable binding write revision"
                    ),
                });
                continue;
            };
            if capability_state.as_deref() != Some("valid")
                || capability_fingerprint.is_none()
                || capability_resource_version.is_none()
                || capability_observed_at.is_none_or(|observed| observed < oldest_allowed)
                || (credential_purpose.is_none()
                    && !matches!(binding_kind.as_str(), "local_fs" | "deployment_r2"))
                || (credential_purpose.is_some()
                    && (delete_credential_state.as_deref() != Some("valid")
                        || current_delete_credential_generation != credential_generation))
            {
                blockers.push(PlanBlocker {
                    kind: "conditional_delete_unsupported",
                    digest: None,
                    detail: format!(
                        "placement '{placement_name}' lacks an observed conditional-delete capability"
                    ),
                });
                continue;
            }
            let exact_inventory = inventory_state.as_deref() == Some("complete")
                && inventory_epoch == Some(captured_epoch)
                && inventory_placement_version == Some(placement_resource_version)
                && inventory_write_spec == Some(placement_write_spec_version)
                && inventory_observation == observation_version
                && inventory_binding_version == Some(binding_resource_version)
                && inventory_write_revision == Some(binding_write_revision)
                && inventory_observed_at.is_some_and(|observed| observed >= oldest_allowed);
            if !exact_inventory || inventory_generation_id.is_none() || inventory_digest.is_none() {
                blockers.push(PlanBlocker {
                    kind: "stale_provider_inventory",
                    digest: None,
                    detail: format!(
                        "placement '{placement_name}' lacks a current epoch/topology-bound provider inventory"
                    ),
                });
                continue;
            }
            placements.push(FrozenPlacement {
                placement_id,
                placement_name,
                placement_prefix,
                placement_resource_version,
                placement_write_spec_version,
                placement_observation_version: observation_version
                    .context("ready placement observation version is absent")?,
                binding_id,
                binding_resource_version,
                binding_write_revision,
                delete_credential_purpose: credential_purpose,
                delete_credential_generation: credential_generation,
                delete_capability_fingerprint: capability_fingerprint
                    .context("valid delete capability fingerprint is absent")?,
                delete_capability_resource_version: capability_resource_version
                    .context("valid delete capability version is absent")?,
                delete_capability_observed_at: capability_observed_at
                    .context("valid delete capability observation time is absent")?,
                inventory_generation_id: inventory_generation_id
                    .context("complete inventory generation is absent")?,
                inventory_digest: inventory_digest
                    .context("complete inventory digest is absent")?,
                inventory_observed_at: inventory_observed_at
                    .context("complete inventory observation time is absent")?,
                inventory_object_count: u64::try_from(
                    inventory_object_count.context("complete inventory count is absent")?,
                )
                .context("complete inventory count is negative")?,
                inventory_byte_size: u64::try_from(
                    inventory_byte_size.context("complete inventory bytes are absent")?,
                )
                .context("complete inventory bytes are negative")?,
            });
        }
        Ok(placements)
    }

    /// Collects the roots that keep objects alive regardless of grace.
    ///
    /// A retiring run drops the catalog-owned roots (tags, signed releases, and
    /// retained tag history) because the registry is being deleted. In-flight
    /// leases, uploads, publication sessions, and staged releases stay roots in
    /// both modes: they belong to writers that still hold the objects.
    async fn collect_oci_gc_hard_roots(
        &self,
        registry_id: i64,
        policy: &EffectivePolicy,
        now: i64,
        retire_registry: bool,
    ) -> Result<BTreeSet<FrozenRoot>> {
        let mut roots = BTreeSet::new();
        if !retire_registry {
            self.collect_oci_gc_catalog_roots(registry_id, policy, now, &mut roots)
                .await?;
        }
        self.collect_oci_gc_writer_roots(registry_id, now, &mut roots)
            .await?;
        if roots.len() > OCI_GC_MAX_OBJECTS {
            bail!("OCI GC hard-root set exceeds the {OCI_GC_MAX_OBJECTS}-object bound");
        }
        Ok(roots)
    }

    /// Adds tag, signed-release, and retained tag-history roots in bounded pages.
    async fn collect_oci_gc_catalog_roots(
        &self,
        registry_id: i64,
        policy: &EffectivePolicy,
        now: i64,
        roots: &mut BTreeSet<FrozenRoot>,
    ) -> Result<()> {
        let page_limit = i64::try_from(OCI_GC_SCAN_PAGE_SIZE)?;

        let mut tag_cursor: Option<(i64, String)> = None;
        loop {
            let (after_repo, after_name) = match &tag_cursor {
                Some((repo, name)) => (Some(*repo), Some(name.as_str())),
                None => (None, None),
            };
            let rows = self
                .backend
                .query(
                    "SELECT tag.digest, tag.repository_id, tag.name
                     FROM oci_tags tag
                     WHERE tag.registry_id = ?1
                       AND (CAST(?2 AS BIGINT) IS NULL
                         OR tag.repository_id > ?2
                         OR (tag.repository_id = ?2 AND tag.name > ?3))
                     ORDER BY tag.repository_id, tag.name LIMIT ?4",
                    &vals![registry_id, after_repo, after_name, page_limit],
                )
                .await?;
            if rows.is_empty() {
                break;
            }
            for row in &rows {
                let repository_id: i64 = row.get(1)?;
                let name: String = row.get(2)?;
                tag_cursor = Some((repository_id, name.clone()));
                roots.insert(FrozenRoot {
                    kind: "tag".into(),
                    digest: canonical_digest(row.get(0)?)?,
                    source_id: repository_root_source_id(repository_id, &name),
                    repository_id: Some(repository_id),
                });
                if roots.len() > OCI_GC_MAX_OBJECTS {
                    bail!("OCI GC hard-root set exceeds the {OCI_GC_MAX_OBJECTS}-object bound");
                }
            }
            if rows.len() < OCI_GC_SCAN_PAGE_SIZE {
                break;
            }
        }

        let mut evidence_cursor: Option<(String, String, String, i64)> = None;
        loop {
            let (after_tag, after_kind, after_digest, after_repo) = match &evidence_cursor {
                Some((tag, kind, digest, repo)) => (
                    Some(tag.as_str()),
                    Some(kind.as_str()),
                    Some(digest.as_str()),
                    Some(*repo),
                ),
                None => (None, None, None, None),
            };
            let rows = self
                .backend
                .query(
                    "SELECT evidence.referrer_digest, evidence.repository_id,
                            evidence.release_tag, evidence.evidence_kind
                     FROM oci_release_evidence evidence
                     JOIN oci_release_roots root
                       ON root.registry_id = evidence.registry_id
                      AND root.repository_id = evidence.repository_id
                      AND root.index_digest = evidence.root_digest
                      AND root.release_tag = evidence.release_tag
                     WHERE evidence.registry_id = ?1 AND evidence.verification = 'verified'
                       AND (CAST(?2 AS VARCHAR) IS NULL
                         OR evidence.release_tag > ?2
                         OR (evidence.release_tag = ?2 AND (
                           evidence.evidence_kind > ?3
                           OR (evidence.evidence_kind = ?3 AND (
                             evidence.referrer_digest > ?4
                             OR (evidence.referrer_digest = ?4 AND evidence.repository_id > ?5)
                           ))
                         )))
                     ORDER BY evidence.release_tag, evidence.evidence_kind,
                              evidence.referrer_digest, evidence.repository_id LIMIT ?6",
                    &vals![
                        registry_id,
                        after_tag,
                        after_kind,
                        after_digest,
                        after_repo,
                        page_limit
                    ],
                )
                .await?;
            if rows.is_empty() {
                break;
            }
            for row in &rows {
                let raw_digest: String = row.get(0)?;
                let repository_id: i64 = row.get(1)?;
                let release_tag: String = row.get(2)?;
                let evidence_kind: String = row.get(3)?;
                evidence_cursor = Some((
                    release_tag.clone(),
                    evidence_kind.clone(),
                    raw_digest.clone(),
                    repository_id,
                ));
                roots.insert(FrozenRoot {
                    kind: "signed_release".into(),
                    digest: canonical_digest(raw_digest)?,
                    source_id: repository_root_source_id(
                        repository_id,
                        &format!("{release_tag}:{evidence_kind}"),
                    ),
                    repository_id: Some(repository_id),
                });
                if roots.len() > OCI_GC_MAX_OBJECTS {
                    bail!("OCI GC hard-root set exceeds the {OCI_GC_MAX_OBJECTS}-object bound");
                }
            }
            if rows.len() < OCI_GC_SCAN_PAGE_SIZE {
                break;
            }
        }

        let mut release_cursor: Option<(String, i64, String)> = None;
        loop {
            let (after_tag, after_repo, after_digest) = match &release_cursor {
                Some((tag, repo, digest)) => {
                    (Some(tag.as_str()), Some(*repo), Some(digest.as_str()))
                }
                None => (None, None, None),
            };
            let rows = self
                .backend
                .query(
                    "SELECT index_digest, repository_id, release_tag
                     FROM oci_release_roots
                     WHERE registry_id = ?1
                       AND (CAST(?2 AS VARCHAR) IS NULL
                         OR release_tag > ?2
                         OR (release_tag = ?2 AND (
                           repository_id > ?3
                           OR (repository_id = ?3 AND index_digest > ?4)
                         )))
                     ORDER BY release_tag, repository_id, index_digest LIMIT ?5",
                    &vals![registry_id, after_tag, after_repo, after_digest, page_limit],
                )
                .await?;
            if rows.is_empty() {
                break;
            }
            for row in &rows {
                let raw_digest: String = row.get(0)?;
                let repository_id: i64 = row.get(1)?;
                let release_tag: String = row.get(2)?;
                release_cursor = Some((release_tag.clone(), repository_id, raw_digest.clone()));
                roots.insert(FrozenRoot {
                    kind: "signed_release".into(),
                    digest: canonical_digest(raw_digest)?,
                    source_id: repository_root_source_id(repository_id, &release_tag),
                    repository_id: Some(repository_id),
                });
                if roots.len() > OCI_GC_MAX_OBJECTS {
                    bail!("OCI GC hard-root set exceeds the {OCI_GC_MAX_OBJECTS}-object bound");
                }
            }
            if rows.len() < OCI_GC_SCAN_PAGE_SIZE {
                break;
            }
        }

        self.collect_oci_gc_history_roots(registry_id, policy, now, roots)
            .await
    }

    /// Adds lease, upload, publication-session, and staged-release roots in bounded pages.
    async fn collect_oci_gc_writer_roots(
        &self,
        registry_id: i64,
        now: i64,
        roots: &mut BTreeSet<FrozenRoot>,
    ) -> Result<()> {
        let page_limit = i64::try_from(OCI_GC_SCAN_PAGE_SIZE)?;

        let mut lease_cursor: Option<(String, String)> = None;
        loop {
            let (after_digest, after_id) = match &lease_cursor {
                Some((digest, id)) => (Some(digest.as_str()), Some(id.as_str())),
                None => (None, None),
            };
            let rows = self
                .backend
                .query(
                    "SELECT digest, id FROM oci_leases
                     WHERE registry_id = ?1 AND expires_at > ?2
                       AND (CAST(?3 AS VARCHAR) IS NULL
                         OR digest > ?3
                         OR (digest = ?3 AND id > ?4))
                     ORDER BY digest, id LIMIT ?5",
                    &vals![registry_id, now, after_digest, after_id, page_limit],
                )
                .await?;
            if rows.is_empty() {
                break;
            }
            for row in &rows {
                let raw_digest: String = row.get(0)?;
                let id: String = row.get(1)?;
                lease_cursor = Some((raw_digest.clone(), id.clone()));
                roots.insert(FrozenRoot {
                    kind: "lease".into(),
                    digest: canonical_digest(raw_digest)?,
                    source_id: id,
                    repository_id: None,
                });
                if roots.len() > OCI_GC_MAX_OBJECTS {
                    bail!("OCI GC hard-root set exceeds the {OCI_GC_MAX_OBJECTS}-object bound");
                }
            }
            if rows.len() < OCI_GC_SCAN_PAGE_SIZE {
                break;
            }
        }

        let mut upload_cursor: Option<(String, String)> = None;
        loop {
            let (after_digest, after_id) = match &upload_cursor {
                Some((digest, id)) => (Some(digest.as_str()), Some(id.as_str())),
                None => (None, None),
            };
            let rows = self
                .backend
                .query(
                    "SELECT digest, upload_id FROM (
                       SELECT expected_digest AS digest, id AS upload_id
                       FROM oci_upload_sessions
                       WHERE registry_id = ?1 AND state IN('active', 'completing')
                         AND expected_digest IS NOT NULL
                       UNION
                       SELECT final_digest AS digest, id AS upload_id
                       FROM oci_upload_sessions
                       WHERE registry_id = ?1 AND state IN('active', 'completing')
                         AND final_digest IS NOT NULL
                     ) active_uploads
                     WHERE CAST(?2 AS VARCHAR) IS NULL
                        OR digest > ?2
                        OR (digest = ?2 AND upload_id > ?3)
                     ORDER BY digest, upload_id LIMIT ?4",
                    &vals![registry_id, after_digest, after_id, page_limit],
                )
                .await?;
            if rows.is_empty() {
                break;
            }
            for row in &rows {
                let raw_digest: String = row.get(0)?;
                let upload_id: String = row.get(1)?;
                upload_cursor = Some((raw_digest.clone(), upload_id.clone()));
                roots.insert(FrozenRoot {
                    kind: "upload".into(),
                    digest: canonical_digest(raw_digest)?,
                    source_id: upload_id,
                    repository_id: None,
                });
                if roots.len() > OCI_GC_MAX_OBJECTS {
                    bail!("OCI GC hard-root set exceeds the {OCI_GC_MAX_OBJECTS}-object bound");
                }
            }
            if rows.len() < OCI_GC_SCAN_PAGE_SIZE {
                break;
            }
        }

        let mut pub_obj_cursor: Option<(String, String)> = None;
        loop {
            let (after_digest, after_id) = match &pub_obj_cursor {
                Some((digest, id)) => (Some(digest.as_str()), Some(id.as_str())),
                None => (None, None),
            };
            let rows = self
                .backend
                .query(
                    "SELECT object.digest, publication.id, publication.repository_id
                     FROM oci_publication_sessions publication
                     JOIN oci_publication_objects object
                       ON object.publication_id = publication.id
                     WHERE publication.registry_id = ?1
                       AND publication.state IN('preparing', 'committing')
                       AND (CAST(?2 AS VARCHAR) IS NULL
                         OR object.digest > ?2
                         OR (object.digest = ?2 AND publication.id > ?3))
                     ORDER BY object.digest, publication.id LIMIT ?4",
                    &vals![registry_id, after_digest, after_id, page_limit],
                )
                .await?;
            if rows.is_empty() {
                break;
            }
            for row in &rows {
                let raw_digest: String = row.get(0)?;
                let pub_id: String = row.get(1)?;
                let repository_id: i64 = row.get(2)?;
                pub_obj_cursor = Some((raw_digest.clone(), pub_id.clone()));
                roots.insert(FrozenRoot {
                    kind: "publication".into(),
                    digest: canonical_digest(raw_digest)?,
                    source_id: pub_id,
                    repository_id: Some(repository_id),
                });
                if roots.len() > OCI_GC_MAX_OBJECTS {
                    bail!("OCI GC hard-root set exceeds the {OCI_GC_MAX_OBJECTS}-object bound");
                }
            }
            if rows.len() < OCI_GC_SCAN_PAGE_SIZE {
                break;
            }
        }

        let mut pub_root_cursor: Option<(String, String)> = None;
        loop {
            let (after_digest, after_id) = match &pub_root_cursor {
                Some((digest, id)) => (Some(digest.as_str()), Some(id.as_str())),
                None => (None, None),
            };
            let rows = self
                .backend
                .query(
                    "SELECT root_digest, id, repository_id
                     FROM oci_publication_sessions
                     WHERE registry_id = ?1 AND state IN('preparing', 'committing')
                       AND (CAST(?2 AS VARCHAR) IS NULL
                         OR root_digest > ?2
                         OR (root_digest = ?2 AND id > ?3))
                     ORDER BY root_digest, id LIMIT ?4",
                    &vals![registry_id, after_digest, after_id, page_limit],
                )
                .await?;
            if rows.is_empty() {
                break;
            }
            for row in &rows {
                let raw_digest: String = row.get(0)?;
                let pub_id: String = row.get(1)?;
                let repository_id: i64 = row.get(2)?;
                pub_root_cursor = Some((raw_digest.clone(), pub_id.clone()));
                roots.insert(FrozenRoot {
                    kind: "publication".into(),
                    digest: canonical_digest(raw_digest)?,
                    source_id: pub_id,
                    repository_id: Some(repository_id),
                });
                if roots.len() > OCI_GC_MAX_OBJECTS {
                    bail!("OCI GC hard-root set exceeds the {OCI_GC_MAX_OBJECTS}-object bound");
                }
            }
            if rows.len() < OCI_GC_SCAN_PAGE_SIZE {
                break;
            }
        }

        // Stages own immutable object inventories before their signed release
        // becomes a public root. Retired revisions keep that ownership through
        // their explicit grace deadline; shared OCI digests remain hard roots.
        let mut stage_cursor: Option<(String, String, i64)> = None;
        loop {
            let (after_sha, after_stage, after_rev) = match &stage_cursor {
                Some((sha, stage, rev)) => (Some(sha.as_str()), Some(stage.as_str()), Some(*rev)),
                None => (None, None, None),
            };
            let rows = self
                .backend
                .query(
                    "SELECT object.sha256, object.stage_id, object.revision
                     FROM staged_release_objects object
                     JOIN staged_release_revisions revision
                       ON revision.registry_id = object.registry_id
                      AND revision.stage_id = object.stage_id
                      AND revision.revision = object.revision
                     WHERE object.registry_id = ?1
                       AND object.object_key = 'oci/blobs/sha256/' || object.sha256
                       AND (revision.retire_after IS NULL OR revision.retire_after > ?2)
                       AND (CAST(?3 AS VARCHAR) IS NULL
                         OR object.sha256 > ?3
                         OR (object.sha256 = ?3 AND (
                           object.stage_id > ?4
                           OR (object.stage_id = ?4 AND object.revision > ?5)
                         )))
                     ORDER BY object.sha256, object.stage_id, object.revision LIMIT ?6",
                    &vals![
                        registry_id,
                        now,
                        after_sha,
                        after_stage,
                        after_rev,
                        page_limit
                    ],
                )
                .await?;
            if rows.is_empty() {
                break;
            }
            for row in &rows {
                let sha256: String = row.get(0)?;
                let stage_id: String = row.get(1)?;
                let revision: i64 = row.get(2)?;
                stage_cursor = Some((sha256.clone(), stage_id.clone(), revision));
                roots.insert(FrozenRoot {
                    kind: "publication".into(),
                    digest: canonical_digest(format!("sha256:{sha256}"))?,
                    source_id: format!("stage:{stage_id}:{revision}"),
                    repository_id: None,
                });
                if roots.len() > OCI_GC_MAX_OBJECTS {
                    bail!("OCI GC hard-root set exceeds the {OCI_GC_MAX_OBJECTS}-object bound");
                }
            }
            if rows.len() < OCI_GC_SCAN_PAGE_SIZE {
                break;
            }
        }
        Ok(())
    }

    /// Identifies active `oci_blobs` rows with `unreferenced_since IS NULL`
    /// that are not reachable from current hard roots in bounded batches
    /// (`OCI-3`).
    ///
    /// Pure read-only computation: the returned digests are stamped atomically
    /// inside [`Self::persist_oci_gc_plan`] under the `mutation_epoch` guard.
    pub(super) async fn collect_newly_unreferenced_oci_digests(
        &self,
        registry_id: i64,
        hard_live: &BTreeSet<String>,
        blockers: &mut Vec<PlanBlocker>,
    ) -> Result<Vec<String>> {
        const RECONCILE_BATCH: usize = 100;
        let mut cursor: Option<String> = None;
        let mut unreferenced = Vec::with_capacity(RECONCILE_BATCH + 1);
        while unreferenced.len() <= RECONCILE_BATCH {
            let rows = self
                .backend
                .query(
                    "SELECT digest FROM oci_blobs
                     WHERE registry_id = ?1 AND lifecycle_state = 'active'
                       AND unreferenced_since IS NULL
                       AND (CAST(?2 AS VARCHAR) IS NULL OR digest > ?2)
                     ORDER BY digest LIMIT ?3",
                    &vals![
                        registry_id,
                        cursor.as_deref(),
                        i64::try_from(RECONCILE_BATCH + 1)?
                    ],
                )
                .await?;
            if rows.is_empty() {
                break;
            }
            for row in &rows {
                let digest: String = row.get(0)?;
                cursor = Some(digest.clone());
                if !hard_live.contains(digest.as_str()) {
                    unreferenced.push(digest);
                    if unreferenced.len() > RECONCILE_BATCH {
                        break;
                    }
                }
            }
            if rows.len() <= RECONCILE_BATCH || unreferenced.len() > RECONCILE_BATCH {
                break;
            }
        }
        if unreferenced.len() > RECONCILE_BATCH {
            blockers.push(PlanBlocker {
                kind: "pending_unreferenced_reconciliation",
                digest: None,
                detail: "bounded unreferenced-time reconciliation requires another pass".into(),
            });
            unreferenced.truncate(RECONCILE_BATCH);
        }
        Ok(unreferenced)
    }

    /// Returns every active object still inside grace (including fail-closed
    /// unknown history) so traversal protects its complete forward closure.
    async fn collect_oci_gc_grace_roots(
        &self,
        registry_id: i64,
        policy: &EffectivePolicy,
        now: i64,
        retire_registry: bool,
    ) -> Result<BTreeSet<String>> {
        let cutoff = oci_gc_grace_cutoff(policy, now, retire_registry)?;
        let page_limit = i64::try_from(OCI_GC_SCAN_PAGE_SIZE)?;
        let mut grace = BTreeSet::new();
        let mut cursor: Option<String> = None;
        loop {
            let rows = self
                .backend
                .query(
                    "SELECT stored_blob.digest FROM oci_blobs stored_blob
                     JOIN oci_manifests manifest
                       ON manifest.registry_id = stored_blob.registry_id
                      AND manifest.digest = stored_blob.digest
                     WHERE stored_blob.registry_id = ?1
                       AND stored_blob.lifecycle_state = 'active'
                       AND (stored_blob.unreferenced_since IS NULL
                         OR stored_blob.unreferenced_since > ?2)
                       AND (CAST(?3 AS VARCHAR) IS NULL OR stored_blob.digest > ?3)
                     ORDER BY stored_blob.digest LIMIT ?4",
                    &vals![registry_id, cutoff, cursor.as_deref(), page_limit],
                )
                .await?;
            if rows.is_empty() {
                break;
            }
            for row in &rows {
                let raw: String = row.get(0)?;
                cursor = Some(raw.clone());
                grace.insert(canonical_digest(raw)?);
                if grace.len() > OCI_GC_MAX_EDGES {
                    bail!("OCI grace-protected manifest frontier exceeds the graph bound");
                }
            }
            if rows.len() < OCI_GC_SCAN_PAGE_SIZE {
                break;
            }
        }
        Ok(grace)
    }

    async fn traverse_oci_gc_hard_roots(
        &self,
        registry_id: i64,
        retain_referrers: bool,
        roots: &mut BTreeSet<FrozenRoot>,
        blockers: &mut Vec<PlanBlocker>,
    ) -> Result<(OciGcGraph, BTreeSet<String>)> {
        for root in roots.iter() {
            let exists = self
                .backend
                .query_opt(
                    "SELECT 1 FROM oci_blobs stored_blob
                     WHERE stored_blob.registry_id = ?1 AND stored_blob.digest = ?2
                       AND stored_blob.lifecycle_state = 'active'
                       AND (CAST(?3 AS BIGINT) IS NULL OR EXISTS (SELECT 1 FROM oci_repository_objects link
                         WHERE link.registry_id = stored_blob.registry_id
                           AND link.repository_id = ?3
                           AND link.digest = stored_blob.digest))",
                    &vals![registry_id, root.digest, root.repository_id],
                )
                .await?
                .is_some();
            if !exists {
                blockers.push(PlanBlocker {
                    kind: "stale_root_identity",
                    digest: Some(Sha256Digest::parse(&root.digest)?),
                    detail: format!(
                        "{} root '{}' lacks an active catalog identity or repository link",
                        root.kind, root.source_id
                    ),
                });
            }
        }

        let page_limit = i64::try_from(OCI_GC_SCAN_PAGE_SIZE)?;
        let mut declared = BTreeMap::new();
        let mut manifest_cursor: Option<String> = None;
        loop {
            let rows = self
                .backend
                .query(
                    "SELECT manifest.digest, manifest.descriptor_count
                     FROM oci_manifests manifest
                     JOIN oci_blobs manifest_blob
                       ON manifest_blob.registry_id = manifest.registry_id
                      AND manifest_blob.digest = manifest.digest
                      AND manifest_blob.lifecycle_state = 'active'
                     WHERE manifest.registry_id = ?1
                       AND (CAST(?2 AS VARCHAR) IS NULL OR manifest.digest > ?2)
                     ORDER BY manifest.digest LIMIT ?3",
                    &vals![registry_id, manifest_cursor.as_deref(), page_limit],
                )
                .await?;
            if rows.is_empty() {
                break;
            }
            for row in &rows {
                let raw_digest: String = row.get(0)?;
                manifest_cursor = Some(raw_digest.clone());
                let manifest = canonical_digest(raw_digest)?;
                declared.insert(manifest, row.get::<i64>(1)?);
                if declared.len() > OCI_GC_MAX_OBJECTS {
                    bail!("OCI manifest graph exceeds the {OCI_GC_MAX_OBJECTS}-object bound");
                }
            }
            if rows.len() < OCI_GC_SCAN_PAGE_SIZE {
                break;
            }
        }

        let mut forward: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut reverse_referrers: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut observed = BTreeMap::<String, usize>::new();
        let mut edge_count = 0_usize;
        let mut edge_cursor: Option<(String, String, i64)> = None;
        loop {
            let (after_manifest, after_role, after_ordinal) = match &edge_cursor {
                Some((manifest, role, ordinal)) => {
                    (Some(manifest.as_str()), Some(role.as_str()), Some(*ordinal))
                }
                None => (None, None, None),
            };
            let rows = self
                .backend
                .query(
                    "SELECT edge.manifest_digest, edge.edge_role, edge.ordinal,
                            edge.target_digest,
                            CASE WHEN target.digest IS NULL THEN 0 ELSE 1 END
                     FROM oci_descriptor_edges edge
                     JOIN oci_manifests manifest
                       ON manifest.registry_id = edge.registry_id
                      AND manifest.digest = edge.manifest_digest
                     JOIN oci_blobs manifest_blob
                       ON manifest_blob.registry_id = manifest.registry_id
                      AND manifest_blob.digest = manifest.digest
                      AND manifest_blob.lifecycle_state = 'active'
                     LEFT JOIN oci_blobs target
                       ON target.registry_id = edge.registry_id
                      AND target.digest = edge.target_digest
                      AND target.lifecycle_state = 'active'
                     WHERE edge.registry_id = ?1
                       AND (CAST(?2 AS VARCHAR) IS NULL
                         OR edge.manifest_digest > ?2
                         OR (edge.manifest_digest = ?2 AND (
                           edge.edge_role > ?3
                           OR (edge.edge_role = ?3 AND edge.ordinal > ?4)
                         )))
                     ORDER BY edge.manifest_digest, edge.edge_role, edge.ordinal
                     LIMIT ?5",
                    &vals![
                        registry_id,
                        after_manifest,
                        after_role,
                        after_ordinal,
                        page_limit
                    ],
                )
                .await?;
            if rows.is_empty() {
                break;
            }
            for row in &rows {
                let raw_manifest: String = row.get(0)?;
                let role: String = row.get(1)?;
                let ordinal: i64 = row.get(2)?;
                edge_cursor = Some((raw_manifest.clone(), role.clone(), ordinal));
                edge_count = edge_count
                    .checked_add(1)
                    .context("OCI descriptor edge count overflowed")?;
                if edge_count > OCI_GC_MAX_EDGES {
                    bail!("OCI descriptor graph exceeds the {OCI_GC_MAX_EDGES}-edge bound");
                }
                let manifest = canonical_digest(raw_manifest)?;
                let target = canonical_digest(row.get::<String>(3)?)?;
                *observed.entry(manifest.clone()).or_default() += 1;
                if row.get::<i64>(4)? == 0 {
                    blockers.push(PlanBlocker {
                        kind: "missing_descriptor_target",
                        digest: Some(Sha256Digest::parse(&target)?),
                        detail: format!("manifest {manifest} has a missing/inactive {role} target"),
                    });
                    continue;
                }
                forward
                    .entry(manifest.clone())
                    .or_default()
                    .push(target.clone());
                if role == "subject" {
                    reverse_referrers.entry(target).or_default().push(manifest);
                }
            }
            if rows.len() < OCI_GC_SCAN_PAGE_SIZE {
                break;
            }
        }
        for (manifest, count) in declared {
            let count = usize::try_from(count).context("negative OCI descriptor count")?;
            if observed.get(&manifest).copied().unwrap_or(0) != count {
                blockers.push(PlanBlocker {
                    kind: "incomplete_descriptor_graph",
                    digest: Some(Sha256Digest::parse(&manifest)?),
                    detail: "manifest descriptor count conflicts with persisted edges".into(),
                });
            }
        }

        let graph = OciGcGraph {
            forward,
            reverse_referrers,
        };
        let mut hard_live = BTreeSet::new();
        let initial_seeds: Vec<String> = roots.iter().map(|root| root.digest.clone()).collect();
        graph.expand_frontier(retain_referrers, roots, &mut hard_live, initial_seeds)?;
        Ok((graph, hard_live))
    }

    async fn freeze_oci_gc_actions(
        &self,
        registry_id: i64,
        placements: &[FrozenPlacement],
        candidates: &[FrozenCandidate],
        blockers: &mut Vec<PlanBlocker>,
    ) -> Result<Vec<FrozenAction>> {
        let mut actions = Vec::new();
        for candidate in candidates {
            for placement in placements {
                let inventory = self
                    .backend
                    .query_opt(
                        "SELECT object_digest, observed_hash, byte_size, strong_etag,
                                surface_object_id, catalog_object_resource_version,
                                inventory.classification, inventory.deleted_at, inventory.provider_version, binding.kind
                         FROM oci_provider_inventory_entries inventory
                         JOIN bindings binding ON binding.id = ?5
                         WHERE generation_id = ?1 AND registry_id = ?2
                           AND placement_id = ?3 AND object_key = ?4",
                        &vals![
                            placement.inventory_generation_id,
                            registry_id,
                            placement.placement_id,
                            candidate.object_key,
                            placement.binding_id
                        ],
                    )
                    .await?;
                let expected_strong_etag = if let Some(row) = inventory.as_ref() {
                    let exact = row.get::<String>(0)? == candidate.digest
                        && row.get::<String>(1)? == candidate.digest
                        && u64::try_from(row.get::<i64>(2)?)? == candidate.byte_size
                        && row.get::<Option<i64>>(4)? == Some(candidate.surface_object_id)
                        && row.get::<Option<i64>>(5)?
                            == Some(candidate.catalog_object_resource_version)
                        && row.get::<String>(6)? == "tracked"
                        && row.get::<Option<i64>>(7)?.is_none();
                    if !exact {
                        blockers.push(PlanBlocker {
                            kind: "provider_inventory_conflict",
                            digest: Some(Sha256Digest::parse(&candidate.digest)?),
                            detail: format!(
                                "placement '{}' inventory conflicts with catalog identity",
                                placement.placement_name
                            ),
                        });
                    }
                    Some(row.get(3)?)
                } else {
                    None
                };
                let expected_provider_version = inventory
                    .as_ref()
                    .map(|row| row.get::<Option<String>>(8))
                    .transpose()?
                    .flatten();
                let requires_provider_version = inventory
                    .as_ref()
                    .map(|row| row.get::<String>(9))
                    .transpose()?
                    .is_some_and(|kind| kind == "deployment_r2");
                if requires_provider_version
                    && !expected_provider_version
                        .as_deref()
                        .is_some_and(crate::storage_work::valid_provider_version)
                {
                    blockers.push(PlanBlocker {
                        kind: "provider_inventory_incarnation_missing",
                        digest: Some(Sha256Digest::parse(&candidate.digest)?),
                        detail: format!(
                            "placement '{}' requires a fresh R2 upload-version inventory",
                            placement.placement_name
                        ),
                    });
                }
                actions.push(FrozenAction {
                    id: format!("ocigca-{}", Uuid::new_v4().simple()),
                    digest: candidate.digest.clone(),
                    placement_id: placement.placement_id,
                    object_key: candidate.object_key.clone(),
                    expected_hash: candidate.digest.clone(),
                    expected_size: candidate.byte_size,
                    expected_strong_etag,
                    expected_provider_version,
                    inventory_generation_id: placement.inventory_generation_id.clone(),
                    inventory_entry_present: inventory.is_some(),
                });
            }
        }
        Ok(actions)
    }
}

/// Loaded OCI descriptor graph for bounded hard-root and grace-root traversal.
struct OciGcGraph {
    forward: BTreeMap<String, Vec<String>>,
    reverse_referrers: BTreeMap<String, Vec<String>>,
}

impl OciGcGraph {
    fn expand_frontier<I>(
        &self,
        retain_referrers: bool,
        roots: &mut BTreeSet<FrozenRoot>,
        visited: &mut BTreeSet<String>,
        seeds: I,
    ) -> Result<()>
    where
        I: IntoIterator<Item = String>,
    {
        let mut queue = VecDeque::new();
        for digest in seeds {
            queue.push_back((digest, 0_usize));
        }
        while let Some((digest, depth)) = queue.pop_front() {
            if !visited.insert(digest.clone()) {
                continue;
            }
            if visited.len() > OCI_GC_MAX_OBJECTS.saturating_add(OCI_GC_MAX_EDGES) {
                bail!("OCI live graph exceeds the bounded root-plus-edge frontier");
            }
            if depth > OCI_GC_MAX_DEPTH {
                bail!("OCI live graph exceeds the {OCI_GC_MAX_DEPTH}-level bound");
            }
            if let Some(targets) = self.forward.get(&digest) {
                for target in targets {
                    queue.push_back((target.clone(), depth + 1));
                }
            }
            if retain_referrers && let Some(referrers) = self.reverse_referrers.get(&digest) {
                for referrer in referrers {
                    roots.insert(FrozenRoot {
                        kind: "referrer".into(),
                        digest: referrer.clone(),
                        source_id: digest.clone(),
                        repository_id: None,
                    });
                    queue.push_back((referrer.clone(), depth + 1));
                }
            }
        }
        Ok(())
    }

    fn expand_live_with_grace(
        &self,
        retain_referrers: bool,
        roots: &mut BTreeSet<FrozenRoot>,
        mut live: BTreeSet<String>,
        grace_roots: &BTreeSet<String>,
    ) -> Result<BTreeSet<String>> {
        self.expand_frontier(
            retain_referrers,
            roots,
            &mut live,
            grace_roots.iter().cloned(),
        )?;
        Ok(live)
    }
}

#[cfg(test)]
mod tests {
    use super::repository_root_source_id;

    #[tokio::test]
    async fn staged_oci_inventory_remains_a_hard_root_until_discard_grace() {
        use super::EffectivePolicy;
        use crate::db::Database;
        use crate::db::STAGED_RELEASE_GRACE_SECONDS;
        use aos_registry_format::staging::{STAGE_SCHEMA, StageRevision, inventory_digest};

        let db = Database::open_in_memory().await.unwrap();
        let registry_id = db
            .register_registry("oci-staged-retention", &[], false)
            .await
            .unwrap();
        let registry = db.registry_by_id(registry_id).await.unwrap().unwrap();
        let digest = "a".repeat(64);
        let revision = StageRevision {
            schema: STAGE_SCHEMA.into(),
            id: "candidate".into(),
            registry: registry.slug,
            revision: 1,
            release_id: "1.0.0".into(),
            source_branch: "maintainer/candidate".into(),
            commit: "c".repeat(64),
            container: None,
            inventory_digest: inventory_digest(&[]).unwrap(),
            inventory: vec![],
            publication: vec![],
            store_roots: vec![],
        };
        let policy = EffectivePolicy {
            untagged_grace_seconds: 3600,
            deleted_tag_history_seconds: 3600,
            recent_manual_tag_revisions: 1,
            retain_referrers: true,
            resource_version: 0,
        };
        db.upsert_staged_release(registry_id, &revision, 0, None, 100)
            .await
            .unwrap();

        // This test exercises the admitted inventory ledger used by GC. Typed
        // container graph validation has its own surface admission tests.
        db.backend
            .execute(
                "INSERT INTO staged_release_objects
             (registry_id, stage_id, revision, object_key, sha256, media_type, byte_size)
             VALUES (?1, 'candidate', 1, ?2, ?3, 'application/octet-stream', 1)",
                &vals![registry_id, format!("oci/blobs/sha256/{digest}"), digest],
            )
            .await
            .unwrap();

        let roots = db
            .collect_oci_gc_hard_roots(registry_id, &policy, 200, false)
            .await
            .unwrap();
        assert!(roots.iter().any(|root| root.kind == "publication"
            && root.source_id.starts_with("stage:")
            && root.digest == format!("sha256:{digest}")));

        db.discard_staged_release(registry_id, "candidate", 1, 300)
            .await
            .unwrap();
        assert!(
            !db.collect_oci_gc_hard_roots(
                registry_id,
                &policy,
                300 + STAGED_RELEASE_GRACE_SECONDS - 1,
                false
            )
            .await
            .unwrap()
            .is_empty()
        );
        assert!(
            db.collect_oci_gc_hard_roots(
                registry_id,
                &policy,
                300 + STAGED_RELEASE_GRACE_SECONDS,
                false
            )
            .await
            .unwrap()
            .is_empty()
        );
    }

    #[test]
    fn repository_root_sources_do_not_collide_across_repositories() {
        assert_ne!(
            repository_root_source_id(7, "latest"),
            repository_root_source_id(11, "latest")
        );
        assert_eq!(repository_root_source_id(7, "latest"), "7:latest");
    }
}
