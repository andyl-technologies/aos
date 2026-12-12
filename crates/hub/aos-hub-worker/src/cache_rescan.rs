//! Bounded Worker execution and queue-continuation helpers for `RescanCache`.
//!
//! A Cloudflare Worker invocation has a hard 1,000-subrequest limit and a 4 MiB
//! retained-memory budget. Rescanning a binary cache with more than ~200 store
//! paths in a single invocation exceeds those limits. This module runs one
//! bounded pass through [`aos_hub_service::cache_scan::rescan_cache_bounded`]
//! using [`WORKER_RESCAN_CACHE_BUDGET`] and enqueues a deterministic follow-up
//! [`JobEnvelope`] whenever additional pages or finalization remain.

use anyhow::{Result, bail};
use aos_hub_service::cache_scan::{RescanCacheContinuation, WORKER_RESCAN_CACHE_BUDGET};
use aos_hub_service::jobs::{Job, JobEnvelope};

/// Hard ceiling on chained `RescanCache` follow-up dispatches per scheduled run.
///
/// At 64 objects per pass this covers over 128,000 objects per cache while
/// still guaranteeing a malformed or stuck continuation cannot spin the queue
/// indefinitely.
pub(crate) const MAX_CACHE_RESCAN_FOLLOW_UPS: u32 = 2_000;

/// Extracts a JSON [`RescanCacheContinuation`] from a queue envelope, if present.
///
/// The maintenance fan-out dispatcher labels initial per-cache jobs with a
/// plain label cursor such as `"cache:42"`; only canonical JSON cursors
/// produced by a previous bounded pass resume an active inventory generation.
///
/// # Errors
///
/// Returns an error if a JSON-prefixed cursor is malformed or does not target
/// `cache_id`.
pub(crate) fn parse_rescan_continuation(
    envelope: &JobEnvelope,
    cache_id: i64,
) -> Result<Option<RescanCacheContinuation>> {
    let Some(cursor) = envelope
        .continuation
        .as_ref()
        .map(|continuation| continuation.cursor.as_str())
        .filter(|cursor| cursor.starts_with('{'))
    else {
        return Ok(None);
    };
    let parsed = RescanCacheContinuation::decode(cursor)?;
    anyhow::ensure!(
        parsed.cache_id == cache_id,
        "cache rescan continuation targets cache {}, expected {cache_id}",
        parsed.cache_id
    );
    Ok(Some(parsed))
}

/// Builds the next deterministic queue envelope for a continuing cache rescan.
///
/// # Errors
///
/// Returns an error when the continuation chain exceeds
/// [`MAX_CACHE_RESCAN_FOLLOW_UPS`], the cursor fails encoding, or envelope
/// construction fails.
pub(crate) fn cache_rescan_follow_up(
    envelope: &JobEnvelope,
    cache_id: i64,
    next: &RescanCacheContinuation,
) -> Result<JobEnvelope> {
    let sequence = envelope
        .continuation
        .as_ref()
        .map_or(0, |continuation| continuation.sequence);
    if sequence >= MAX_CACHE_RESCAN_FOLLOW_UPS {
        bail!(
            "cache rescan {cache_id} exceeded {MAX_CACHE_RESCAN_FOLLOW_UPS} bounded follow-up passes"
        );
    }
    let cursor = next.encode()?;
    envelope.continued(Job::RescanCache { cache_id }, cursor)
}

/// Executes one bounded `RescanCache` pass on the Worker and enqueues any follow-up.
///
/// # Errors
///
/// Returns a `worker::Error` when loading the cache, executing the bounded
/// scan, encoding a continuation, or enqueuing the follow-up fails.
#[cfg(target_arch = "wasm32")]
pub(crate) async fn run_rescan_cache_job(
    env: &worker::Env,
    db: std::sync::Arc<aos_hub_db::db::Database>,
    provider: &dyn aos_hub_service::fetch::SurfaceProvider,
    envelope: &JobEnvelope,
    parent_claim_token: &str,
    cache_id: i64,
) -> worker::Result<()> {
    let Some(cache) = db.binary_cache_by_id(cache_id).await.map_err(|error| {
        worker::Error::RustError(format!("job rescan cache load {cache_id}: {error:#}"))
    })?
    else {
        worker::console_log!("job rescan cache {cache_id}: cache gone");
        return Ok(());
    };
    if cache.deleted_at.is_some() {
        worker::console_log!("job rescan cache {cache_id}: cache deleted");
        return Ok(());
    }
    let continuation = parse_rescan_continuation(envelope, cache_id).map_err(|error| {
        worker::Error::RustError(format!("job rescan cache cursor {cache_id}: {error:#}"))
    })?;
    let progress = aos_hub_service::cache_scan::rescan_cache_bounded(
        &db,
        provider,
        &cache,
        continuation.as_ref(),
        WORKER_RESCAN_CACHE_BUDGET,
    )
    .await
    .map_err(|error| worker::Error::RustError(format!("job rescan cache {cache_id}: {error:#}")))?;
    match progress {
        aos_hub_service::cache_scan::RescanCacheProgress::Complete(stats) => {
            worker::console_log!(
                "job rescan cache {}: +{} -{} ={}",
                cache_id,
                stats.added,
                stats.removed,
                stats.unchanged
            );
        }
        aos_hub_service::cache_scan::RescanCacheProgress::Continue(next) => {
            let follow_up = cache_rescan_follow_up(envelope, cache_id, &next).map_err(|error| {
                worker::Error::RustError(format!(
                    "build cache rescan continuation {cache_id}: {error:#}"
                ))
            })?;
            crate::workerqueue::WorkerQueue::from_env_with_db(env, std::sync::Arc::clone(&db))?
                .enqueue_envelopes_under_claim(
                    &envelope.operation_id,
                    parent_claim_token,
                    &[follow_up],
                )
                .await
                .map_err(|error| {
                    worker::Error::RustError(format!(
                        "enqueue cache rescan continuation {cache_id}: {error:#}"
                    ))
                })?;
            worker::console_log!(
                "job rescan cache {}: enqueued bounded continuation (gen={}, objects={})",
                cache_id,
                next.generation,
                next.total_objects
            );
        }
        aos_hub_service::cache_scan::RescanCacheProgress::Stale => {
            worker::console_log!("job rescan cache {cache_id}: continuation no longer active");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aos_hub_service::cache_scan::RescanCachePhase;

    fn sample_continuation(cache_id: i64) -> RescanCacheContinuation {
        RescanCacheContinuation {
            version: 1,
            cache_id,
            generation: 3,
            owner_token: "owner-token-123".into(),
            phase: RescanCachePhase::Listing,
            placement_index: 0,
            placement_id: 7,
            list_cursor: Some("cursor-page-2".into()),
            prior_path: Some("nar/0000.nar.zst".into()),
            placement_pages: 2,
            total_objects: 64,
            total_path_bytes: 2_048,
        }
    }

    #[test]
    fn plain_maintenance_cursor_starts_fresh_while_json_cursor_resumes() {
        let root = JobEnvelope::new(Job::RescanCache { cache_id: 5 })
            .continued(Job::RescanCache { cache_id: 5 }, "cache:5".into())
            .unwrap();
        assert_eq!(parse_rescan_continuation(&root, 5).unwrap(), None);

        let next = sample_continuation(5);
        let child = cache_rescan_follow_up(&root, 5, &next).unwrap();
        assert_eq!(child.job, Job::RescanCache { cache_id: 5 });
        assert_eq!(child.continuation.as_ref().unwrap().sequence, 2);
        assert_eq!(parse_rescan_continuation(&child, 5).unwrap(), Some(next));
    }

    #[test]
    fn continuation_rejects_mismatched_cache_and_runaway_chain() {
        let root = JobEnvelope::new(Job::RescanCache { cache_id: 5 });
        let child = cache_rescan_follow_up(&root, 5, &sample_continuation(5)).unwrap();
        assert!(parse_rescan_continuation(&child, 9).is_err());

        let mut capped = child;
        capped.continuation.as_mut().unwrap().sequence = MAX_CACHE_RESCAN_FOLLOW_UPS;
        assert!(cache_rescan_follow_up(&capped, 5, &sample_continuation(5)).is_err());
    }

    #[test]
    fn worker_rescan_budget_stays_strictly_bounded() {
        WORKER_RESCAN_CACHE_BUDGET.validate().unwrap();
        assert!(WORKER_RESCAN_CACHE_BUDGET.max_objects <= 64);
        assert!(WORKER_RESCAN_CACHE_BUDGET.page_size <= 64);
    }
}
