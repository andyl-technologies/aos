//! Target and immutable dependency locks held through direct logical commit.
//!
//! Parent rows precede writer topology. Dependency sets are locked with bounded
//! statement counts, including large sealed manifests, before eligibility runs.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use anyhow::{Context as _, Result, ensure};

use super::super::{Database, DirectSqlOwner, DirectUploadSessionRecord};
use crate::backend::CheckedStatement;
use crate::direct_upload::DirectUploadTarget;
use crate::value::Value;

// Stay within SQLite/MySQL's 96-parameter bound while batching full PostgreSQL
// groups in a single query.
const PORTABLE_OBJECT_KIND_BATCH_SIZE: usize = 64;
const POSTGRES_OBJECT_KIND_BATCH_SIZE: usize = 512;

/// Immutable dependency locks split around the shared cached provenance plan.
pub(super) struct PublicationDependencyLocks {
    pub(super) prefix: Vec<CheckedStatement>,
    pub(super) provenance: Arc<[CheckedStatement]>,
    pub(super) suffix: Vec<CheckedStatement>,
}

/// Builds an immutable dependency lock using `FOR SHARE` on PostgreSQL.
///
/// Pointer commits never mutate immutable objects, so sharing immutable
/// dependency locks prevents exclusive lock contention against concurrent
/// pointer authorizations while still blocking every writer to immutable rows.
fn shared_dependency_lock(
    table: &str,
    column: &str,
    predicate: impl Into<String>,
    params: Vec<Value>,
    expected_rows: u64,
) -> CheckedStatement {
    let mut lock = CheckedStatement::row_lock(table, column, predicate, params, expected_rows);
    lock.share_postgres_authority();
    lock
}

impl Database {
    /// Locks the selected cache content and signing revision before metadata eligibility.
    ///
    /// # Errors
    /// Returns an error for SQL failure or a missing selected signing revision.
    pub async fn direct_cache_dependency_locks(
        &self,
        cache_id: i64,
        path: &str,
        signing: Option<&super::super::SigningKeyRecord>,
    ) -> Result<Vec<CheckedStatement>> {
        let optional_shared = |table: &str, column: &str, predicate: &str, params: Vec<Value>| {
            let mut lock = shared_dependency_lock(table, column, predicate, params, 0);
            lock.expected_rows = None;
            lock
        };
        let mut statements = vec![
            optional_shared(
                "surface_objects",
                "updated_at",
                "cache_id = ?1 AND object_key = ?2",
                vals![cache_id, path],
            ),
            optional_shared(
                "object_placements",
                "observed_at",
                "surface_object_id IN (SELECT id FROM surface_objects WHERE cache_id = ?1 AND object_key = ?2)",
                vals![cache_id, path],
            ),
            optional_shared(
                "signing_key_usages",
                "updated_at",
                "purpose = 'narinfo' AND consumer_stable_id = (SELECT stable_id FROM binary_caches WHERE id = ?1)",
                vals![cache_id],
            ),
        ];
        if let Some(key) = signing {
            statements.push(shared_dependency_lock(
                "signing_key_generations",
                "created_at",
                "signing_key_id = ?1 AND generation = ?2 AND public_key_fingerprint = ?3",
                vals![key.stable_id, key.generation, key.public_key_fingerprint],
                1,
            ));
        }
        Ok(statements)
    }

    pub(crate) async fn direct_target_parent_locks(
        &self,
        record: &DirectUploadSessionRecord,
    ) -> Result<Vec<CheckedStatement>> {
        Ok(match (&record.owner, &record.admission.intent.target) {
            (DirectSqlOwner::Cache { cache_id, .. }, DirectUploadTarget::CacheObject { .. }) => {
                let mut cache = CheckedStatement::point_lock(
                    "binary_caches",
                    "updated_at",
                    "id = ?1",
                    vals![cache_id],
                );
                cache.share_postgres_authority();
                // `cache_gc_state` is mutated during cache commits (`epoch = epoch + 1`),
                // so it stays FOR UPDATE in commit/settlement mode and shares only
                // in read-only session progress batches.
                let gc_state = CheckedStatement::point_lock(
                    "cache_gc_state",
                    "epoch",
                    "cache_id = ?1",
                    vals![cache_id],
                );
                vec![cache, gc_state]
            }
            (
                DirectSqlOwner::Publication,
                DirectUploadTarget::PublicationObject {
                    publication_id,
                    surface_object_id,
                    ..
                },
            ) => {
                let registry = self.direct_publication_registry_id(publication_id).await?;
                super::publication::parent_locks(
                    publication_id,
                    i64::try_from(surface_object_id.get())?,
                    registry,
                )
            }
            (DirectSqlOwner::Oci, DirectUploadTarget::OciBlob { upload_id }) => {
                let row = self
                    .backend
                    .query_opt(
                        "SELECT registry_id FROM oci_upload_sessions WHERE id = ?1",
                        &vals![upload_id],
                    )
                    .await?
                    .context("direct OCI parent disappeared")?;
                let mut registry = CheckedStatement::point_lock(
                    "registries",
                    "updated_at",
                    "id = ?1",
                    vals![row.get::<i64>(0)?],
                );
                registry.share_postgres_authority();
                vec![registry]
            }
            _ => anyhow::bail!("direct original target owner differs"),
        })
    }

    pub(super) async fn direct_publication_registry_id(&self, publication_id: &str) -> Result<i64> {
        let row = self
            .backend
            .query_opt(
                "SELECT registry_id FROM registry_publications WHERE publication_id = ?1",
                &vals![publication_id],
            )
            .await?
            .context("direct publication parent disappeared")?;
        row.get(0)
    }

    /// Batch-loads `object_kind` for all distinct publication objects in a group.
    pub(super) async fn direct_publication_object_kinds_batch(
        &self,
        publication_id: &str,
        object_ids: &BTreeSet<i64>,
    ) -> Result<HashMap<i64, String>> {
        if object_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let ids: Vec<i64> = object_ids.iter().copied().collect();
        let chunk_size = if self.backend.dialect() == crate::dialect::Dialect::Postgres {
            POSTGRES_OBJECT_KIND_BATCH_SIZE
        } else {
            PORTABLE_OBJECT_KIND_BATCH_SIZE
        };
        let mut kinds = HashMap::with_capacity(ids.len());
        for chunk in ids.chunks(chunk_size) {
            let placeholders = (0..chunk.len())
                .map(|index| format!("?{}", index + 2))
                .collect::<Vec<_>>()
                .join(", ");
            let mut params = Vec::with_capacity(chunk.len() + 1);
            params.push(Value::Text(publication_id.to_owned()));
            params.extend(chunk.iter().copied().map(Value::Int));
            let sql = format!(
                "SELECT surface_object_id, object_kind
                   FROM registry_publication_objects
                  WHERE publication_id = ?1 AND surface_object_id IN ({placeholders})"
            );
            for row in self.backend.query(&sql, &params).await? {
                kinds.insert(row.get::<i64>(0)?, row.get::<String>(1)?);
            }
        }
        Ok(kinds)
    }

    /// Locks every required immutable dependency before the pointer eligibility fence.
    ///
    /// The sealed manifest and exact row counts prevent missing rows or concurrent
    /// manifest edits from reducing the dependency set. Eligibility still checks
    /// current content and presence after these locks; a lock is not evidence.
    ///
    /// # Errors
    /// Rejects an absent or invalid manifest, missing dependencies or SQL failure.
    pub async fn direct_publication_dependency_locks(
        &self,
        publication: &str,
    ) -> Result<Vec<CheckedStatement>> {
        let parts = self
            .direct_publication_dependency_locks_parts(publication)
            .await?;
        let mut locks =
            Vec::with_capacity(parts.prefix.len() + parts.provenance.len() + parts.suffix.len());
        locks.extend(parts.prefix);
        locks.extend(parts.provenance.iter().cloned());
        locks.extend(parts.suffix);
        Ok(locks)
    }

    /// Builds immutable dependency locks while keeping the cached provenance
    /// plan behind an `Arc` slice until it is appended once to a transaction.
    pub(super) async fn direct_publication_dependency_locks_parts(
        &self,
        publication: &str,
    ) -> Result<PublicationDependencyLocks> {
        let counts = self.backend.query_opt(
            "SELECT (SELECT COUNT(*) FROM registry_publication_objects WHERE publication_id = ?1 AND object_kind = 'immutable'),
                    (SELECT COUNT(*) FROM registry_publication_placements WHERE publication_id = ?1 AND required = 1)",
            &vals![publication],
        ).await?.context("direct publication dependency set disappeared")?;
        let objects: i64 = counts.get(0)?;
        let placements: i64 = counts.get(1)?;
        ensure!(
            objects >= 0 && (1..=64).contains(&placements),
            "direct publication dependency set is invalid"
        );
        let copies = objects
            .checked_mul(placements)
            .context("direct dependency count overflow")?;
        let prefix = vec![
            shared_dependency_lock(
                "registry_publication_placements",
                "observed_at",
                "publication_id = ?1 AND required = 1",
                vals![publication],
                u64::try_from(placements)?,
            ),
            shared_dependency_lock(
                "registry_publication_objects",
                "expected_size",
                "publication_id = ?1 AND object_kind = 'immutable'",
                vals![publication],
                u64::try_from(objects)?,
            ),
            shared_dependency_lock(
                "registry_publication_manifest_sessions",
                "resource_version",
                "publication_id = ?1 AND state = 'sealed'",
                vals![publication],
                1,
            ),
            shared_dependency_lock(
                "surface_objects",
                "updated_at",
                "id IN (SELECT surface_object_id FROM registry_publication_objects
                  WHERE publication_id = ?1 AND object_kind = 'immutable')",
                vals![publication],
                u64::try_from(objects)?,
            ),
        ];
        let provenance = self
            .direct_publication_provenance_locks_shared(publication)
            .await?;
        let direct_copies = super::provenance::provenance_direct_copy_count(&provenance)?;
        if direct_copies > copies {
            self.invalidate_direct_dependency_plan();
            anyhow::bail!("direct publication dependency count mismatch");
        }
        let non_direct_copies = copies - direct_copies;

        let mut suffix = Vec::with_capacity(3);
        // Every direct-uploaded immutable copy is already locked by the exact
        // tuple fences in `provenance`. Lock only non-direct copies here so
        // immutable `object_placements` rows are never locked twice.
        if non_direct_copies > 0 {
            suffix.push(shared_dependency_lock(
                "object_placements",
                "observed_at",
                "surface_object_id IN (SELECT surface_object_id FROM registry_publication_objects
                   WHERE publication_id = ?1 AND object_kind = 'immutable')
                 AND placement_id IN (SELECT placement_id FROM registry_publication_placements
                   WHERE publication_id = ?1 AND required = 1)
                 AND direct_upload_session_id IS NULL",
                vals![publication],
                u64::try_from(non_direct_copies)?,
            ));
        }
        suffix.extend([
            shared_dependency_lock(
                "registry_publication_object_evidence",
                "observed_at",
                "publication_id = ?1 AND surface_object_id IN
                   (SELECT surface_object_id FROM registry_publication_objects
                    WHERE publication_id = ?1 AND object_kind = 'immutable')
                 AND placement_id IN (SELECT placement_id FROM registry_publication_placements
                   WHERE publication_id = ?1 AND required = 1)",
                vals![publication],
                u64::try_from(copies)?,
            ),
            shared_dependency_lock(
                "registry_placement_publication_watermarks",
                "observed_at",
                "placement_id IN (SELECT placement_id FROM registry_publication_placements
                   WHERE publication_id = ?1 AND required = 1)",
                vals![publication],
                u64::try_from(placements)?,
            ),
        ]);
        Ok(PublicationDependencyLocks {
            prefix,
            provenance,
            suffix,
        })
    }
}
