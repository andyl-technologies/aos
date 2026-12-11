//! Shared scheduled maintenance primitives for native and Worker Hub deployments.
//!
//! Both deployments execute the same expired-organization purge, full-mirror
//! schedule eligibility check, and due-mirror batch coordination over
//! [`Database`], while supplying their own runtime-specific sync executors.

use std::future::Future;
use std::sync::Arc;

use anyhow::Result;
use aos_hub_db::db::{Database, MirrorSource, RegistryRecord};

/// Outcome of one scheduled full-mirror synchronization batch.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct MirrorSyncBatchReport {
    /// Registry IDs whose full mirror synced successfully.
    pub synced: Vec<i64>,
    /// Registry IDs whose sync attempt failed.
    pub failed: Vec<i64>,
    /// Registry IDs skipped because another replica or publisher holds a live
    /// `publish_leases` row (`PUB-X1`).
    pub skipped_leased: Vec<i64>,
}

/// Hard-deletes every soft-deleted organization whose grace window elapsed by `now`.
///
/// Errors on any single organization are logged without aborting remaining
/// purgeable organizations.
///
/// # Errors
///
/// Returns an error if listing purgeable organizations fails.
pub async fn purge_expired_orgs(db: &Database, now: i64) -> Result<Vec<String>> {
    let mut purged = Vec::new();
    for org in db.list_purgeable_orgs(now).await? {
        match db.hard_purge_org(org.id, now).await {
            Ok(true) => purged.push(org.slug),
            Ok(false) => {}
            Err(error) => {
                tracing::warn!(
                    org = %org.slug,
                    error = %format!("{error:#}"),
                    "maintenance: purging expired org failed"
                );
            }
        }
    }
    Ok(purged)
}

/// Reports whether a mirror source is a scheduled full mirror due at `now`.
///
/// Pull-through mirrors are served on demand and are never scheduled here.
/// Uses saturating subtraction so clock skew cannot overflow or falsely treat a
/// future `last_sync_at` as elapsed.
#[must_use]
pub fn is_mirror_due(source: &MirrorSource, now: i64) -> bool {
    source.mode == "full"
        && match source.last_sync_at {
            None => true,
            Some(last) => now.saturating_sub(last) >= source.schedule_secs,
        }
}

/// Selects registry IDs for every full mirror due for synchronization at `now`.
#[must_use]
pub fn due_full_mirror_registry_ids(sources: &[(i64, MirrorSource)], now: i64) -> Vec<i64> {
    sources
        .iter()
        .filter(|(_, source)| is_mirror_due(source, now))
        .map(|(registry_id, _)| *registry_id)
        .collect()
}

/// Lists all mirror sources, filters to due full mirrors at `now`, acquires a
/// durable `publish_leases` row per registry (`PUB-X1`), re-checks schedule
/// eligibility under the lease, and invokes `sync_one` with the held lease
/// token.
///
/// Concurrent replicas racing on the same due mirror observe the live lease and
/// skip the registry (`report.skipped_leased`) instead of running overlapping
/// mirror publications. The lease is always released on exit. Listing or
/// per-registry load errors are logged without aborting the batch; `sync_one`
/// returns `Ok(())` on success or `Err(())` when it handled and recorded a
/// failure.
pub async fn sync_due_mirrors<F, Fut>(
    db: &Arc<Database>,
    now: i64,
    mut sync_one: F,
) -> MirrorSyncBatchReport
where
    F: FnMut(RegistryRecord, MirrorSource, String) -> Fut,
    Fut: Future<Output = std::result::Result<(), ()>>,
{
    let mut report = MirrorSyncBatchReport::default();
    let sources = match db.list_mirror_sources().await {
        Ok(sources) => sources,
        Err(error) => {
            tracing::warn!(
                error = %format!("{error:#}"),
                "maintenance: listing mirror sources failed"
            );
            return report;
        }
    };

    for (registry_id, source) in sources {
        if !is_mirror_due(&source, now) {
            continue;
        }
        let raw_holder = format!(
            "mirror-sync:{registry_id}:{}",
            uuid::Uuid::new_v4().simple()
        );
        let lease_token = match db.incarnation_publish_lease_token(&raw_holder).await {
            Ok(token) => token,
            Err(error) => {
                tracing::warn!(
                    registry_id,
                    error = %format!("{error:#}"),
                    "maintenance: failed to format incarnation publish lease token; skipping mirror sync"
                );
                report.failed.push(registry_id);
                continue;
            }
        };
        match db
            .acquire_publish_lease(registry_id, &lease_token, now)
            .await
        {
            Ok(None) => {}
            Ok(Some(holder)) => {
                tracing::debug!(
                    registry_id,
                    holder = %holder,
                    "maintenance: skipping due mirror held by active publish lease"
                );
                report.skipped_leased.push(registry_id);
                continue;
            }
            Err(error) => {
                tracing::warn!(
                    registry_id,
                    error = %format!("{error:#}"),
                    "maintenance: acquiring mirror publish lease failed"
                );
                report.failed.push(registry_id);
                continue;
            }
        }

        let outcome = async {
            // Re-read the mirror source under the lease so a peer that finished
            // syncing just before we acquired the lease is not re-synced.
            let fresh_source = match db.mirror_source(registry_id).await {
                Ok(Some(fresh)) => fresh,
                Ok(None) => return None,
                Err(error) => {
                    tracing::warn!(
                        registry_id,
                        error = %format!("{error:#}"),
                        "maintenance: reloading mirror source under lease failed"
                    );
                    return Some(Err(()));
                }
            };
            if !is_mirror_due(&fresh_source, now) {
                return None;
            }
            let registry = match db.registry_by_id(registry_id).await {
                Ok(Some(registry)) => registry,
                Ok(None) => return None,
                Err(error) => {
                    tracing::warn!(
                        registry_id,
                        error = %format!("{error:#}"),
                        "maintenance: loading mirror registry failed"
                    );
                    return Some(Err(()));
                }
            };
            Some(sync_one(registry, fresh_source, lease_token.clone()).await)
        }
        .await;

        if let Err(error) = db.release_publish_lease(registry_id, &lease_token).await {
            tracing::warn!(
                registry_id,
                lease_token = %lease_token,
                error = %format!("{error:#}"),
                "maintenance: releasing mirror publish lease failed"
            );
        }

        match outcome {
            Some(Ok(())) => report.synced.push(registry_id),
            Some(Err(())) => report.failed.push(registry_id),
            None => {}
        }
    }

    report
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mirror_source(mode: &str, last_sync_at: Option<i64>, schedule_secs: i64) -> MirrorSource {
        MirrorSource {
            upstream_url: "https://upstream.example.test/org/reg".into(),
            mode: mode.into(),
            verify: true,
            schedule_secs,
            last_sync_at,
            last_sync_status: None,
            last_sync_error: None,
            upstream_frontier: None,
        }
    }

    #[test]
    fn is_mirror_due_handles_mode_boundaries_and_clock_skew() {
        assert!(is_mirror_due(&mirror_source("full", None, 300), 1000));
        assert!(is_mirror_due(&mirror_source("full", Some(700), 300), 1000));
        assert!(!is_mirror_due(&mirror_source("full", Some(701), 300), 1000));
        assert!(!is_mirror_due(
            &mirror_source("pullthrough", None, 300),
            1000
        ));
        // Clock skew / extreme timestamps must not overflow.
        assert!(!is_mirror_due(
            &mirror_source("full", Some(i64::MAX), 300),
            i64::MIN
        ));
    }

    #[test]
    fn due_full_mirror_registry_ids_filters_due_full_entries() {
        let sources = vec![
            (1, mirror_source("full", None, 300)),
            (2, mirror_source("full", Some(700), 300)),
            (3, mirror_source("full", Some(850), 300)),
            (4, mirror_source("pullthrough", None, 300)),
        ];
        assert_eq!(due_full_mirror_registry_ids(&sources, 1000), vec![1, 2]);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn sync_due_mirrors_acquires_publish_lease_skips_held_and_releases() {
        let db = Arc::new(Database::open_in_memory().await.unwrap());
        let org_id = db.create_org("maint-lease", "Maint Lease").await.unwrap();
        let leased_id = db
            .create_managed_registry(org_id, "", "already-leased", "public", &[], false)
            .await
            .unwrap();
        let free_id = db
            .create_managed_registry(org_id, "", "free-mirror", "public", &[], false)
            .await
            .unwrap();
        for reg_id in [leased_id, free_id] {
            db.create_mirror_source(
                reg_id,
                "https://upstream.example.test/org/reg",
                "full",
                true,
                300,
            )
            .await
            .unwrap();
        }
        // Another replica already holds the durable lease for `leased_id`.
        assert_eq!(
            db.acquire_publish_lease(leased_id, "peer-replica-1", 1_000)
                .await
                .unwrap(),
            None
        );

        let mut seen = Vec::new();
        let report = sync_due_mirrors(&db, 1_050, |registry, _source, lease_token| {
            let db = Arc::clone(&db);
            seen.push((registry.id, lease_token.clone()));
            async move {
                // Inside `sync_one`, the scheduler must actively hold the durable lease.
                assert!(
                    db.verify_publish_lease(registry.id, &lease_token, 1_050)
                        .await
                        .unwrap()
                );
                Ok(())
            }
        })
        .await;

        assert_eq!(report.skipped_leased, vec![leased_id]);
        assert_eq!(report.synced, vec![free_id]);
        assert!(report.failed.is_empty());
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].0, free_id);

        // The scheduler released `free_id`'s lease upon completion while leaving
        // `leased_id`'s peer lease untouched.
        assert!(
            !db.verify_publish_lease(free_id, &seen[0].1, 1_050)
                .await
                .unwrap()
        );
        assert!(
            db.verify_publish_lease(leased_id, "peer-replica-1", 1_050)
                .await
                .unwrap()
        );
    }
}
