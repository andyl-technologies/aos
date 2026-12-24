//! Index helpers in the registries capability.

use super::*;

impl RpcService {
    /// Reconciles the derived registry index after a publication is visible.
    ///
    /// Every publication commit durably records a `registry_index_jobs` row
    /// before indexing begins so operators and clients (`GetRegistryIndexStatus`)
    /// can always observe convergence or the exact indexer failure.
    ///
    /// In hybrid delivery mode:
    /// - Small/delta publications (`<= INLINE_INDEX_MAX_OBJECTS` changed
    ///   objects) await index convergence synchronously up to
    ///   `self.inline_index_budget` (25 seconds by default) so routine
    ///   publications converge before `CommitRegistryPublication` returns.
    /// - Larger publications — or small publications whose inline budget
    ///   expires — return while the durable `registry_index_jobs` row stays
    ///   `pending`/`running` and the indexing task completes cleanly, recording
    ///   `succeeded` or `failed` with the exact error message.
    pub(in crate::service) async fn refresh_registry_index_after_publication(
        &self,
        registry: &aos_hub_db::db::RegistryRecord,
        publication_id: &str,
    ) {
        let now = clock::now_unix_secs();
        let target_commit_oid = self
            .db
            .registry_publication(publication_id)
            .await
            .ok()
            .flatten()
            .and_then(|publication| publication.default_commit);
        let changed_objects = match self
            .db
            .registry_publication_changed_object_count(publication_id)
            .await
        {
            Ok(count) => count,
            Err(error) => {
                tracing::warn!(
                    registry = %registry.slug,
                    publication_id,
                    error = %format!("{error:#}"),
                    "could not count changed publication objects; treating as large publication"
                );
                aos_hub_api::limits::INLINE_INDEX_MAX_OBJECTS.saturating_add(1)
            }
        };

        let job_id = match self
            .db
            .enqueue_registry_index_job(
                registry.id,
                Some(publication_id),
                target_commit_oid.as_deref(),
                now,
            )
            .await
        {
            Ok(job) => Some(job.id),
            Err(error) => {
                tracing::warn!(
                    registry = %registry.slug,
                    publication_id,
                    error = %format!("{error:#}"),
                    "failed to enqueue durable registry_index_jobs row"
                );
                None
            }
        };

        #[cfg(not(target_arch = "wasm32"))]
        if self.hybrid_delivery {
            let run_inline = changed_objects <= aos_hub_api::limits::INLINE_INDEX_MAX_OBJECTS;
            let budget = self.inline_index_budget;
            let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
            let db = Arc::clone(&self.db);
            let reindexer = Arc::clone(&self.reindexer);
            let registry_owned = registry.clone();
            let publication_id_owned = publication_id.to_owned();
            let job_id_owned = job_id.clone();

            tokio::spawn(async move {
                if let Some(ref jid) = job_id_owned
                    && let Err(error) = db
                        .claim_registry_index_job(jid, clock::now_unix_secs())
                        .await
                {
                    tracing::warn!(
                        registry = %registry_owned.slug,
                        publication_id = %publication_id_owned,
                        job_id = %jid,
                        error = %format!("{error:#}"),
                        "failed to claim registry index job"
                    );
                }

                match reindexer.reindex(&registry_owned).await {
                    Ok(commit) => {
                        if let Some(ref jid) = job_id_owned
                            && let Err(error) = db
                                .mark_registry_index_job_succeeded(
                                    jid,
                                    commit.as_deref(),
                                    clock::now_unix_secs(),
                                )
                                .await
                        {
                            tracing::warn!(
                                registry = %registry_owned.slug,
                                publication_id = %publication_id_owned,
                                job_id = %jid,
                                error = %format!("{error:#}"),
                                "failed to mark registry index job succeeded"
                            );
                        }
                    }
                    Err(error) => {
                        let detail = format!("{error:#}");
                        tracing::warn!(
                            registry = %registry_owned.slug,
                            publication_id = %publication_id_owned,
                            error = %detail,
                            "hybrid publication index refresh failed"
                        );
                        if let Some(ref jid) = job_id_owned
                            && let Err(mark_error) = db
                                .mark_registry_index_job_failed(
                                    jid,
                                    &detail,
                                    clock::now_unix_secs(),
                                )
                                .await
                        {
                            tracing::warn!(
                                registry = %registry_owned.slug,
                                publication_id = %publication_id_owned,
                                job_id = %jid,
                                error = %format!("{mark_error:#}"),
                                "failed to mark registry index job failed"
                            );
                        }
                    }
                }
                let _ = done_tx.send(());
            });

            if run_inline && tokio::time::timeout(budget, done_rx).await.is_err() {
                tracing::info!(
                    registry = %registry.slug,
                    publication_id,
                    changed_objects,
                    budget_ms = budget.as_millis() as u64,
                    "inline publication index refresh exceeded budget; continuing asynchronously"
                );
            }
            return;
        }

        if let Some(ref jid) = job_id {
            let _ = self
                .db
                .claim_registry_index_job(jid, clock::now_unix_secs())
                .await;
        }
        match self.reindexer.reindex(registry).await {
            Ok(commit) => {
                if let Some(ref jid) = job_id {
                    let converged = commit.is_some()
                        || self
                            .db
                            .index_status(registry.id)
                            .await
                            .ok()
                            .flatten()
                            .is_some_and(|status| {
                                status.state == "fresh" || status.state == "empty"
                            });
                    if converged {
                        let _ = self
                            .db
                            .mark_registry_index_job_succeeded(
                                jid,
                                commit.as_deref(),
                                clock::now_unix_secs(),
                            )
                            .await;
                    }
                }
            }
            Err(error) => {
                let detail = format!("{error:#}");
                tracing::warn!(
                    registry = %registry.slug,
                    publication_id,
                    error = %detail,
                    "registry publication could not schedule index reconciliation"
                );
                if let Some(ref jid) = job_id {
                    let _ = self
                        .db
                        .mark_registry_index_job_failed(jid, &detail, clock::now_unix_secs())
                        .await;
                }
            }
        }
    }
}
