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

/// Lists all mirror sources, filters to due full mirrors at `now`, loads each
/// registry, and invokes `sync_one` for each eligible entry.
///
/// Listing or per-registry load errors are logged without aborting the batch;
/// `sync_one` returns `Ok(())` on success or `Err(())` when it handled and
/// recorded a failure.
pub async fn sync_due_mirrors<F, Fut>(
    db: &Arc<Database>,
    now: i64,
    mut sync_one: F,
) -> MirrorSyncBatchReport
where
    F: FnMut(RegistryRecord, MirrorSource) -> Fut,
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
        let registry = match db.registry_by_id(registry_id).await {
            Ok(Some(registry)) => registry,
            Ok(None) => continue,
            Err(error) => {
                tracing::warn!(
                    registry_id,
                    error = %format!("{error:#}"),
                    "maintenance: loading mirror registry failed"
                );
                report.failed.push(registry_id);
                continue;
            }
        };
        match sync_one(registry, source).await {
            Ok(()) => report.synced.push(registry_id),
            Err(()) => report.failed.push(registry_id),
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
}
