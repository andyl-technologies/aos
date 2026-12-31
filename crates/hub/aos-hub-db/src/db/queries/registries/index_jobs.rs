//! Durable post-publish registry index job tracking and incremental-index
//! catalog read helpers.

use super::*;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use aos_module_docs::SearchDocument;
use aos_registry_format::manifest::PackageToml;
use sha2::Sha256;

/// Generates a 32-character lowercase hexadecimal job ID whose high 64 bits
/// increase monotonically (microseconds since UNIX epoch from the portable
/// hub clock with an in-process monotonic floor) and whose low 64 bits carry
/// random entropy.
///
/// Because `latest_registry_index_job` orders by `created_at DESC, id DESC`
/// and `created_at` has 1-second resolution, a time-ordered ID ensures rapid
/// retries within the same second always sort after earlier failed jobs, and
/// using [`aos_hub_model::clock::observation_unix_micros`] avoids panicking on
/// `wasm32-unknown-unknown`.
fn next_registry_index_job_id() -> String {
    static LAST_ORDER: AtomicU64 = AtomicU64::new(0);
    let now_micros = aos_hub_model::clock::observation_unix_micros()
        .and_then(|us| u64::try_from(us).ok())
        .unwrap_or(0);
    let order = loop {
        let prev = LAST_ORDER.load(Ordering::Relaxed);
        let candidate = now_micros.max(prev.saturating_add(1));
        if LAST_ORDER
            .compare_exchange_weak(prev, candidate, Ordering::SeqCst, Ordering::Relaxed)
            .is_ok()
        {
            break candidate;
        }
    };
    let random_low = uuid::Uuid::new_v4().as_u128() as u64;
    format!("{order:016x}{random_low:016x}")
}

/// Maps a `registry_index_jobs` query row into [`RegistryIndexJobRecord`].
fn row_to_registry_index_job(row: &crate::value::Row) -> Result<RegistryIndexJobRecord> {
    Ok(RegistryIndexJobRecord {
        id: row.get(0)?,
        registry_id: row.get(1)?,
        target_publication_id: row.get(2)?,
        target_commit_oid: row.get(3)?,
        state: row.get(4)?,
        error_message: row.get(5)?,
        created_at: row.get(6)?,
        updated_at: row.get(7)?,
        completed_at: row.get(8)?,
    })
}

impl Database {
    /// Durably enqueues a pending registry index job.
    ///
    /// # Errors
    ///
    /// Returns an error for negative timestamps or database failure.
    pub async fn enqueue_registry_index_job(
        &self,
        registry_id: i64,
        target_publication_id: Option<&str>,
        target_commit_oid: Option<&str>,
        now: i64,
    ) -> Result<RegistryIndexJobRecord> {
        anyhow::ensure!(now >= 0, "index job timestamp cannot be negative");
        let id = next_registry_index_job_id();
        self.backend
            .execute(
                "INSERT INTO registry_index_jobs
                   (id, registry_id, target_publication_id, target_commit_oid, state,
                    error_message, created_at, updated_at, completed_at)
                 VALUES (?1, ?2, ?3, ?4, 'pending', NULL, ?5, ?5, NULL)",
                &vals![
                    id,
                    registry_id,
                    target_publication_id,
                    target_commit_oid,
                    now
                ],
            )
            .await?;
        Ok(RegistryIndexJobRecord {
            id,
            registry_id,
            target_publication_id: target_publication_id.map(str::to_owned),
            target_commit_oid: target_commit_oid.map(str::to_owned),
            state: "pending".to_owned(),
            error_message: None,
            created_at: now,
            updated_at: now,
            completed_at: None,
        })
    }

    /// Atomically claims one pending registry index job, transitioning it from
    /// `pending` to `running`.
    ///
    /// Returns `Ok(true)` if this caller claimed the job, or `Ok(false)` if it
    /// was already claimed, terminal, or absent.
    ///
    /// # Errors
    ///
    /// Returns an error for negative timestamps or database failure.
    pub async fn claim_registry_index_job(&self, job_id: &str, now: i64) -> Result<bool> {
        anyhow::ensure!(now >= 0, "index job timestamp cannot be negative");
        let affected = self
            .backend
            .execute(
                "UPDATE registry_index_jobs
                 SET state = 'running',
                     updated_at = CASE WHEN ?2 >= created_at THEN ?2 ELSE created_at END
                 WHERE id = ?1 AND state = 'pending'",
                &vals![job_id, now],
            )
            .await?;
        Ok(affected == 1)
    }

    /// Claims the most recently enqueued pending job for `registry_id`.
    ///
    /// # Errors
    ///
    /// Returns an error for negative timestamps or database failure.
    pub async fn claim_next_pending_registry_index_job(
        &self,
        registry_id: i64,
        now: i64,
    ) -> Result<Option<RegistryIndexJobRecord>> {
        anyhow::ensure!(now >= 0, "index job timestamp cannot be negative");
        let Some(row) = self
            .backend
            .query_opt(
                "SELECT id FROM registry_index_jobs
                 WHERE registry_id = ?1 AND state = 'pending'
                 ORDER BY created_at DESC, id DESC
                 LIMIT 1",
                &vals![registry_id],
            )
            .await?
        else {
            return Ok(None);
        };
        let job_id: String = row.get(0)?;
        if !self.claim_registry_index_job(&job_id, now).await? {
            return Ok(None);
        }
        self.registry_index_job_by_id(&job_id).await
    }

    /// Returns a `running` registry index job back to `pending` when an
    /// indexing attempt deferred or observed a benign `pending` surface state.
    ///
    /// # Errors
    ///
    /// Returns an error for negative timestamps or database failure.
    pub async fn release_registry_index_job_to_pending(
        &self,
        job_id: &str,
        now: i64,
    ) -> Result<bool> {
        anyhow::ensure!(now >= 0, "index job timestamp cannot be negative");
        let affected = self
            .backend
            .execute(
                "UPDATE registry_index_jobs
                 SET state = 'pending',
                     updated_at = CASE WHEN ?2 >= created_at THEN ?2 ELSE created_at END
                 WHERE id = ?1 AND state = 'running'",
                &vals![job_id, now],
            )
            .await?;
        Ok(affected == 1)
    }

    /// Marks an open (`pending` or `running`) registry index job `succeeded`.
    ///
    /// Empty `target_commit_oid` strings are ignored so an existing commit OID
    /// is never overwritten with `""`.
    ///
    /// # Errors
    ///
    /// Returns an error for negative timestamps or database failure.
    pub async fn mark_registry_index_job_succeeded(
        &self,
        job_id: &str,
        target_commit_oid: Option<&str>,
        now: i64,
    ) -> Result<bool> {
        anyhow::ensure!(now >= 0, "index job timestamp cannot be negative");
        let target_commit_oid = target_commit_oid.filter(|commit| !commit.is_empty());
        let affected = self
            .backend
            .execute(
                "UPDATE registry_index_jobs
                 SET state = 'succeeded',
                     error_message = NULL,
                     target_commit_oid = COALESCE(?2, target_commit_oid),
                     updated_at = CASE WHEN ?3 >= created_at THEN ?3 ELSE created_at END,
                     completed_at = CASE WHEN ?3 >= created_at THEN ?3 ELSE created_at END
                 WHERE id = ?1 AND state IN ('pending', 'running')",
                &vals![job_id, target_commit_oid, now],
            )
            .await?;
        Ok(affected == 1)
    }

    /// Marks an open (`pending` or `running`) registry index job `failed` with
    /// an exact non-empty error message.
    ///
    /// # Errors
    ///
    /// Returns an error for negative timestamps or database failure.
    pub async fn mark_registry_index_job_failed(
        &self,
        job_id: &str,
        error_message: &str,
        now: i64,
    ) -> Result<bool> {
        anyhow::ensure!(now >= 0, "index job timestamp cannot be negative");
        let detail = if error_message.trim().is_empty() {
            "registry indexing failed"
        } else {
            error_message
        };
        let affected = self
            .backend
            .execute(
                "UPDATE registry_index_jobs
                 SET state = 'failed',
                     error_message = ?2,
                     updated_at = CASE WHEN ?3 >= created_at THEN ?3 ELSE created_at END,
                     completed_at = CASE WHEN ?3 >= created_at THEN ?3 ELSE created_at END
                 WHERE id = ?1 AND state IN ('pending', 'running')",
                &vals![job_id, detail, now],
            )
            .await?;
        Ok(affected == 1)
    }

    /// Settles open (`pending` or `running`) index jobs targeting
    /// `publication_id` (or untargeted jobs) as `succeeded`.
    ///
    /// Restricting settlement to the publication that was actually indexed
    /// avoids prematurely closing a job enqueued for a newer publication.
    ///
    /// # Errors
    ///
    /// Returns an error for negative timestamps or database failure.
    pub async fn settle_open_registry_index_jobs_succeeded(
        &self,
        registry_id: i64,
        publication_id: Option<&str>,
        commit_oid: Option<&str>,
        now: i64,
    ) -> Result<u64> {
        anyhow::ensure!(now >= 0, "index job timestamp cannot be negative");
        let commit_oid = commit_oid.filter(|commit| !commit.is_empty());
        match publication_id {
            Some(pub_id) => {
                self.backend
                    .execute(
                        "UPDATE registry_index_jobs
                         SET state = 'succeeded',
                             error_message = NULL,
                             target_commit_oid = COALESCE(?3, target_commit_oid),
                             updated_at = CASE WHEN ?4 >= created_at THEN ?4 ELSE created_at END,
                             completed_at = CASE WHEN ?4 >= created_at THEN ?4 ELSE created_at END
                         WHERE registry_id = ?1
                           AND state IN ('pending', 'running')
                           AND (target_publication_id = ?2 OR target_publication_id IS NULL)",
                        &vals![registry_id, pub_id, commit_oid, now],
                    )
                    .await
            }
            None => {
                self.backend
                    .execute(
                        "UPDATE registry_index_jobs
                         SET state = 'succeeded',
                             error_message = NULL,
                             target_commit_oid = COALESCE(?2, target_commit_oid),
                             updated_at = CASE WHEN ?3 >= created_at THEN ?3 ELSE created_at END,
                             completed_at = CASE WHEN ?3 >= created_at THEN ?3 ELSE created_at END
                         WHERE registry_id = ?1
                           AND state IN ('pending', 'running')
                           AND target_publication_id IS NULL",
                        &vals![registry_id, commit_oid, now],
                    )
                    .await
            }
        }
    }

    /// Settles open (`pending` or `running`) index jobs targeting
    /// `publication_id` (or untargeted jobs) as `failed`.
    ///
    /// # Errors
    ///
    /// Returns an error for negative timestamps or database failure.
    pub async fn settle_open_registry_index_jobs_failed(
        &self,
        registry_id: i64,
        publication_id: Option<&str>,
        error_message: &str,
        now: i64,
    ) -> Result<u64> {
        anyhow::ensure!(now >= 0, "index job timestamp cannot be negative");
        let detail = if error_message.trim().is_empty() {
            "registry indexing failed"
        } else {
            error_message
        };
        match publication_id {
            Some(pub_id) => {
                self.backend
                    .execute(
                        "UPDATE registry_index_jobs
                         SET state = 'failed',
                             error_message = ?3,
                             updated_at = CASE WHEN ?4 >= created_at THEN ?4 ELSE created_at END,
                             completed_at = CASE WHEN ?4 >= created_at THEN ?4 ELSE created_at END
                         WHERE registry_id = ?1
                           AND state IN ('pending', 'running')
                           AND (target_publication_id = ?2 OR target_publication_id IS NULL)",
                        &vals![registry_id, pub_id, detail, now],
                    )
                    .await
            }
            None => {
                self.backend
                    .execute(
                        "UPDATE registry_index_jobs
                         SET state = 'failed',
                             error_message = ?2,
                             updated_at = CASE WHEN ?3 >= created_at THEN ?3 ELSE created_at END,
                             completed_at = CASE WHEN ?3 >= created_at THEN ?3 ELSE created_at END
                         WHERE registry_id = ?1
                           AND state IN ('pending', 'running')
                           AND target_publication_id IS NULL",
                        &vals![registry_id, detail, now],
                    )
                    .await
            }
        }
    }

    /// Reports whether a `pending`, `running`, or `succeeded` durable index
    /// job already exists for `(registry_id, publication_id)`.
    ///
    /// Used by idempotent `CommitRegistryPublication` retries to avoid
    /// enqueueing duplicate index jobs or spawning redundant reindex work.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn has_active_or_succeeded_registry_index_job(
        &self,
        registry_id: i64,
        publication_id: &str,
    ) -> Result<bool> {
        Ok(self
            .backend
            .query_opt(
                "SELECT 1 FROM registry_index_jobs
                  WHERE registry_id = ?1
                    AND target_publication_id = ?2
                    AND state IN ('pending', 'running', 'succeeded')
                  LIMIT 1",
                &vals![registry_id, publication_id],
            )
            .await?
            .is_some())
    }

    /// Loads one durable registry index job by its unique `job_id`.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn registry_index_job_by_id(
        &self,
        job_id: &str,
    ) -> Result<Option<RegistryIndexJobRecord>> {
        self.backend
            .query_opt(
                "SELECT id, registry_id, target_publication_id, target_commit_oid,
                        state, error_message, created_at, updated_at, completed_at
                 FROM registry_index_jobs
                 WHERE id = ?1",
                &vals![job_id],
            )
            .await?
            .as_ref()
            .map(row_to_registry_index_job)
            .transpose()
    }

    /// Returns the latest durable index job for `registry_id`, optionally
    /// filtered to a specific `publication_id`.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn latest_registry_index_job(
        &self,
        registry_id: i64,
        publication_id: Option<&str>,
    ) -> Result<Option<RegistryIndexJobRecord>> {
        let row = match publication_id {
            Some(pub_id) => {
                self.backend
                    .query_opt(
                        "SELECT id, registry_id, target_publication_id, target_commit_oid,
                                state, error_message, created_at, updated_at, completed_at
                         FROM registry_index_jobs
                         WHERE registry_id = ?1 AND target_publication_id = ?2
                         ORDER BY created_at DESC, id DESC
                         LIMIT 1",
                        &vals![registry_id, pub_id],
                    )
                    .await?
            }
            None => {
                self.backend
                    .query_opt(
                        "SELECT id, registry_id, target_publication_id, target_commit_oid,
                                state, error_message, created_at, updated_at, completed_at
                         FROM registry_index_jobs
                         WHERE registry_id = ?1
                         ORDER BY created_at DESC, id DESC
                         LIMIT 1",
                        &vals![registry_id],
                    )
                    .await?
            }
        };
        row.as_ref().map(row_to_registry_index_job).transpose()
    }

    /// Counts how many objects changed (`added + updated + removed`) in
    /// `publication_id` relative to its parent publication (or total declared
    /// objects when there is no parent).
    ///
    /// Used to decide whether `CommitRegistryPublication` should run bounded
    /// synchronous inline indexing (`<= INLINE_INDEX_MAX_OBJECTS`) or defer to
    /// the durable asynchronous index job.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn registry_publication_changed_object_count(
        &self,
        publication_id: &str,
    ) -> Result<usize> {
        let Some(publication) = self.registry_publication(publication_id).await? else {
            return Ok(0);
        };
        let count: i64 = match publication.parent_publication_id {
            Some(parent_id) => self
                .backend
                .query(
                    "SELECT
                       (SELECT COUNT(*)
                        FROM registry_publication_objects cur
                        WHERE cur.publication_id = ?1
                          AND NOT EXISTS (
                            SELECT 1
                            FROM registry_publication_objects prev
                            WHERE prev.publication_id = ?2
                              AND prev.surface_object_id = cur.surface_object_id
                              AND prev.object_kind = cur.object_kind
                              AND prev.expected_hash = cur.expected_hash
                              AND prev.expected_size = cur.expected_size
                          ))
                       +
                       (SELECT COUNT(*)
                        FROM registry_publication_objects prev
                        WHERE prev.publication_id = ?2
                          AND NOT EXISTS (
                            SELECT 1
                            FROM registry_publication_objects cur
                            WHERE cur.publication_id = ?1
                              AND cur.surface_object_id = prev.surface_object_id
                          ))",
                    &vals![publication_id, parent_id],
                )
                .await?
                .into_iter()
                .next()
                .context("changed object count query returned no row")?
                .get(0)?,
            None => self
                .backend
                .query(
                    "SELECT COUNT(*)
                     FROM registry_publication_objects
                     WHERE publication_id = ?1",
                    &vals![publication_id],
                )
                .await?
                .into_iter()
                .next()
                .context("publication object count query returned no row")?
                .get(0)?,
        };
        usize::try_from(count).context("changed object count out of usize range")
    }

    /// Returns the `documentation_projection_generation` (index schema version)
    /// recorded on `registry_index` for `registry_id`.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn registry_index_schema_version(&self, registry_id: i64) -> Result<Option<i64>> {
        self.backend
            .query_opt(
                "SELECT documentation_projection_generation
                 FROM registry_index
                 WHERE registry_id = ?1",
                &vals![registry_id],
            )
            .await?
            .map(|row| row.get(0))
            .transpose()
    }

    /// Loads the retained verified `PackageToml` catalog for one exact
    /// `(registry_id, source_commit)` pair, verifying its stored digest.
    ///
    /// Returns `Ok(None)` if no retained catalog exists for `source_commit` or
    /// if its stored JSON cannot be parsed cleanly (triggering a safe full
    /// reindex fallback).
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn release_browse_catalog_by_commit(
        &self,
        registry_id: i64,
        source_commit: &str,
    ) -> Result<Option<Vec<PackageToml>>> {
        let Some(row) = self
            .backend
            .query_opt(
                "SELECT packages_json, content_digest
                 FROM release_browse_catalogs
                 WHERE registry_id = ?1 AND source_commit = ?2",
                &vals![registry_id, source_commit],
            )
            .await?
        else {
            return Ok(None);
        };
        let packages_json: String = row.get(0)?;
        let expected_digest: String = row.get(1)?;
        let actual_digest = hex::encode(Sha256::digest(packages_json.as_bytes()));
        if actual_digest != expected_digest {
            return Ok(None);
        }
        Ok(serde_json::from_str::<Vec<PackageToml>>(&packages_json).ok())
    }

    /// Loads retained verified native documentation search rows for one exact
    /// `(registry_id, source_commit)` pair, keyed by
    /// `(package, version, platform)`.
    ///
    /// Rows with corrupted JSON or mismatched digests are skipped so callers
    /// re-verify those entries from object storage.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn native_documentation_by_commit(
        &self,
        registry_id: i64,
        source_commit: &str,
    ) -> Result<BTreeMap<(String, String, String), NativeDocumentationIndex>> {
        let rows = self
            .backend
            .query(
                "SELECT package_name, package_version, platform,
                        document_sha256, store_path, search_json, content_digest
                 FROM release_native_documentation
                 WHERE registry_id = ?1 AND source_commit = ?2",
                &vals![registry_id, source_commit],
            )
            .await?;
        let mut docs = BTreeMap::new();
        for row in rows {
            let package: String = row.get(0)?;
            let version: String = row.get(1)?;
            let platform: String = row.get(2)?;
            let document_sha256: String = row.get(3)?;
            let store_path: String = row.get(4)?;
            let search_json: String = row.get(5)?;
            let expected_digest: String = row.get(6)?;
            if hex::encode(Sha256::digest(search_json.as_bytes())) != expected_digest {
                continue;
            }
            let Ok(search) = serde_json::from_str::<Vec<SearchDocument>>(&search_json) else {
                continue;
            };
            docs.insert(
                (package.clone(), version.clone(), platform.clone()),
                NativeDocumentationIndex {
                    package,
                    version,
                    platform,
                    document_sha256,
                    store_path,
                    search,
                },
            );
        }
        Ok(docs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn registry_index_job_lifecycle_enqueue_claim_succeed_and_fail() {
        let db = Database::open_in_memory().await.unwrap();
        db.register_registry("index-jobs", &[], false)
            .await
            .unwrap();
        let registry = db.registry_by_slug("index-jobs").await.unwrap().unwrap();

        let job = db
            .enqueue_registry_index_job(
                registry.id,
                Some("pub-1"),
                Some("a".repeat(64).as_str()),
                100,
            )
            .await
            .unwrap();
        assert_eq!(job.state, "pending");
        assert_eq!(job.target_publication_id.as_deref(), Some("pub-1"));
        assert_eq!(job.completed_at, None);

        // Claiming once succeeds; claiming again fails closed.
        assert!(db.claim_registry_index_job(&job.id, 101).await.unwrap());
        assert!(!db.claim_registry_index_job(&job.id, 102).await.unwrap());
        let running = db.registry_index_job_by_id(&job.id).await.unwrap().unwrap();
        assert_eq!(running.state, "running");
        assert_eq!(running.updated_at, 101);
        assert_eq!(running.completed_at, None);

        // Mark succeeded and verify terminal state.
        let final_commit = "b".repeat(64);
        assert!(
            db.mark_registry_index_job_succeeded(&job.id, Some(&final_commit), 105)
                .await
                .unwrap()
        );
        assert!(
            !db.mark_registry_index_job_failed(&job.id, "late error", 106)
                .await
                .unwrap()
        );
        let latest = db
            .latest_registry_index_job(registry.id, Some("pub-1"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(latest.state, "succeeded");
        assert_eq!(
            latest.target_commit_oid.as_deref(),
            Some(final_commit.as_str())
        );
        assert_eq!(latest.error_message, None);
        assert_eq!(latest.completed_at, Some(105));

        // Second publication job fails and preserves exact error message.
        let job2 = db
            .enqueue_registry_index_job(registry.id, Some("pub-2"), None, 200)
            .await
            .unwrap();
        assert!(
            db.claim_next_pending_registry_index_job(registry.id, 201)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            db.mark_registry_index_job_failed(&job2.id, "signature check failed: bad key", 205)
                .await
                .unwrap()
        );
        let failed = db
            .latest_registry_index_job(registry.id, Some("pub-2"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(failed.state, "failed");
        assert_eq!(
            failed.error_message.as_deref(),
            Some("signature check failed: bad key")
        );
        assert_eq!(failed.completed_at, Some(205));

        // Unfiltered query returns the newest job across publications.
        let newest = db
            .latest_registry_index_job(registry.id, None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(newest.id, job2.id);
    }
}
