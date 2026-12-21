//! One cleanup's progress, and repairing deletions that got stuck.

use aos_hub_api as pb;
use maud::{Html, html};

use super::super::Page;
use super::super::cache::shared::{bytes, count, topology};
use super::gc::{EXECUTE, state};
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::{Cx, PAGE_SIZE, with_query};
use crate::web::console::manage::form::{Field, Form};
use crate::web::console::manage::problem::{ActionError, PageError, sentence};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

/// Returns whether a cleanup may still change by itself.
pub(super) fn is_active(run: &pb::CacheGcRun) -> bool {
    run.finished_at.is_none()
        && !matches!(
            run.state.as_str(),
            "succeeded" | "failed" | "cancelled" | "completed"
        )
}

/// Renders one cleanup and its deletions.
pub(super) async fn run_page(cx: &Cx, operation: &str) -> Result<Page, PageError> {
    let slug = cx.cache_slug()?.to_string();
    let request = pb::GetCacheOperationRequest {
        cache_id: slug.clone(),
        operation_id: operation.to_string(),
    };
    let run = cx
        .svc
        .get_cache_gc_run(cx.auth(), request)
        .await?
        .run
        .ok_or(PageError::NotFound)?;
    let (policy, _) = state(cx).await?;

    let page = cx.query.get("page");
    let request = pb::ListCacheGcDeletionJobsRequest {
        cache_id: slug,
        operation_id: operation.to_string(),
        page_size: PAGE_SIZE,
        page_token: page.to_string(),
    };
    let found = cx
        .svc
        .list_cache_gc_deletion_jobs(cx.auth(), request)
        .await?;
    let can_repair = cx.allows(EXECUTE);
    let rows: Vec<Vec<Html>> = found
        .jobs
        .iter()
        .map(|job| job_row(cx, job, can_repair, policy.retry_max_attempts))
        .collect();
    let first = (!page.is_empty()).then(|| cx.here_with(&[("run", operation)]));
    let next = (!found.next_page_token.is_empty())
        .then(|| cx.here_with(&[("run", operation), ("page", &found.next_page_token)]));

    let progress = html! {
        @if !run.error.is_empty() {
            (ui::note(Tone::Bad, "This cleanup had a problem", html! { p { (sentence(&run.error)) } }))
        }
        (ui::section("Progress", "", ui::facts(&[
            ("Status", ui::status(&run.state)),
            ("Started", ui::time(run.created_at)),
            ("Finished", html! { @if let Some(finished) = run.finished_at { (ui::time(finished)) } @else { "Not yet" } }),
            ("Checked", html! { (count(run.scanned_objects, "object")) }),
            ("Protected", html! { (count(run.retained_objects, "object")) }),
            ("Removed from the cache", html! { (count(run.tombstoned_objects, "object")) }),
            ("Size of removed objects", html! { (bytes(run.logical_bytes_reclaimed)) }),
        ])))
        (ui::section("Deletions", "Each file is deleted separately in each storage location. Clients stop seeing an object before its files go.", html! {
            (ui::table("Deletions", &["Object", "Status", "Tries", "Last problem", ""], &rows,
                html! { p.dim { "This cleanup had no files to delete." } }))
            (ui::pager(first.as_deref(), next.as_deref()))
        }))
    };
    Ok(
        Page::new("Cleanup", ui::live("gc-run", is_active(&run), progress))
            .lead("Progress updates by itself.")
            .action(ui::button_secondary("All cleanups", &cx.here_with(&[]))),
    )
}

fn job_row(cx: &Cx, job: &pb::CacheGcDeletionJob, can_repair: bool, tries: u32) -> Vec<Html> {
    let link = |key: &str| cx.action_href_with(key, &[("job", &job.job_id)]);
    let retry = can_repair && can_retry(job, tries);
    let abandon = can_repair && can_abandon(job);
    let waits = matches!(job.state.as_str(), "pending" | "failed") && job.next_attempt_at > 0;
    vec![
        html! { @if job.store_hash.is_empty() { span.dim { "Unknown" } } @else { (ui::hash(&job.store_hash)) } },
        html! {
            @if job.state == "abandoned" { (ui::badge(Tone::Warn, "Given up")) } @else { (ui::status(&job.state)) }
            @if waits { div.dim { "Next try " (ui::time(job.next_attempt_at)) } }
        },
        html! { (job.attempts) " of " (tries) },
        html! { @if job.last_error.is_empty() { span.dim { "None" } } @else { (sentence(&job.last_error)) } },
        html! {
            @if retry { a href=(link("gc-retry")) { "Retry now" } }
            @if retry && abandon { " · " }
            @if abandon { a href=(link("gc-abandon")) { "Give up" } }
        },
    ]
}

fn can_retry(job: &pb::CacheGcDeletionJob, tries: u32) -> bool {
    job.state == "failed" && job.attempts < tries
}

fn can_abandon(job: &pb::CacheGcDeletionJob) -> bool {
    matches!(job.state.as_str(), "pending" | "failed" | "blocked")
}

/// Loads the deletion that a repair acts on.
async fn existing(cx: &Cx, values: &Values) -> Result<pb::CacheGcDeletionJob, PageError> {
    let request = pb::GetCacheGcDeletionJobRequest {
        cache_id: cx.cache_slug()?.to_string(),
        job_id: values.get("job").to_string(),
    };
    cx.svc
        .get_cache_gc_deletion_job(cx.auth(), request)
        .await?
        .job
        .ok_or(PageError::NotFound)
}

fn run_href(cx: &Cx, operation: &str) -> String {
    with_query(&cx.page_href("gc"), &[("run", operation)])
}

/// Names the storage location a deletion works on, when it can be told.
///
/// Deletions carry an internal number, while locations are known by name, so
/// only a cache with a single location can be named with certainty.
async fn location(cx: &Cx) -> Result<String, PageError> {
    let placements = topology(cx)
        .await?
        .map(|topology| topology.placements)
        .unwrap_or_default();
    Ok(match placements.as_slice() {
        [only] => format!("the storage location {}", only.name),
        _ => "one storage location".to_string(),
    })
}

/// Tries a failed deletion again.
pub(super) struct RetryDeletion;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for RetryDeletion {
    fn meta(&self) -> Meta {
        Meta {
            key: "gc-retry",
            permission: EXECUTE,
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let job = existing(cx, values).await?;
        Ok(Form::new("Retry deletion", run_href(cx, &job.operation_id))
            .field(Field::hidden("job", job.job_id)))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let job = existing(cx, values).await?;
        let (policy, _) = state(cx).await?;
        let summary = format!("try deleting {} again.", job.store_hash);
        if !can_retry(&job, policy.retry_max_attempts) {
            return Ok(Review::direct(summary).blocker(
                "This deletion isn't waiting for a retry. Either it's already running or done, or it has used all its tries. Allow more tries in the cleanup settings to retry it.",
            ));
        }
        let request = pb::PlanRetryCacheGcDeletionJobRequest {
            cache_id: cx.cache_slug()?.to_string(),
            job_id: job.job_id,
            expected_resource_version: job.resource_version,
            idempotency_key: key.to_string(),
        };
        let response = cx
            .svc
            .plan_retry_cache_gc_deletion_job(cx.auth(), request)
            .await?;
        let mut review = Review::planned(response, summary)?;
        review.warnings.clear();
        let review = if job.last_error.is_empty() {
            review
        } else {
            review.warning(format!(
                "Last time it failed with: {}",
                sentence(&job.last_error)
            ))
        };
        Ok(review
            .consequence("The file is deleted only if it's still the version that was checked.")
            .confirm("Retry now"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let response = cx
            .svc
            .retry_cache_gc_deletion_job(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await?;
        let operation = response.operation.unwrap_or_default().operation_id;
        Ok(Receipt::done(
            "Deletion will be retried",
            run_href(cx, &operation),
        ))
    }
}

/// Stops trying to delete a file and leaves it in storage.
pub(super) struct AbandonDeletion;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for AbandonDeletion {
    fn meta(&self) -> Meta {
        Meta {
            key: "gc-abandon",
            permission: EXECUTE,
            risk: Risk::Destructive,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let job = existing(cx, values).await?;
        Ok(
            Form::new("Give up on a deletion", run_href(cx, &job.operation_id))
                .field(Field::hidden("job", job.job_id)),
        )
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let job = existing(cx, values).await?;
        let summary = format!("stop trying to delete {}.", job.store_hash);
        if !can_abandon(&job) {
            return Ok(Review::direct(summary).blocker(
                "This deletion is running or already finished, so there's nothing to stop.",
            ));
        }
        let location = location(cx).await?;
        let request = pb::PlanAbandonCacheGcDeletionJobRequest {
            cache_id: cx.cache_slug()?.to_string(),
            job_id: job.job_id,
            expected_resource_version: job.resource_version,
            idempotency_key: key.to_string(),
        };
        let response = cx
            .svc
            .plan_abandon_cache_gc_deletion_job(cx.auth(), request)
            .await?;
        let mut review = Review::planned(response, summary)?;
        review.warnings.clear();
        Ok(review
            .changes([Change::update("Deletion", ui::humanize(&job.state), "Given up")])
            .warning(format!(
                "The file may stay in {location} for good, and you keep paying for it. Delete it there by hand."
            ))
            .consequence("Clients no longer see the object either way.")
            .consequence("Deletions that depend on this one are given up too. The space isn't counted as freed.")
            .consequence("This can't be undone.")
            .confirm("Give up"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let response = cx
            .svc
            .abandon_cache_gc_deletion_job(cx.auth(), confirm!(confirmed, ApplyCachePlanRequest))
            .await?;
        let operation = response.job.unwrap_or_default().operation_id;
        Ok(Receipt::done(
            "The Hub stopped trying",
            run_href(cx, &operation),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repairs_are_offered_only_where_the_service_accepts_them() {
        let job = |state: &str, attempts: u32| pb::CacheGcDeletionJob {
            state: state.into(),
            attempts,
            ..Default::default()
        };
        assert!(can_retry(&job("failed", 1), 3));
        assert!(!can_retry(&job("failed", 3), 3));
        assert!(!can_retry(&job("running", 1), 3));
        assert!(can_abandon(&job("blocked", 0)));
        assert!(!can_abandon(&job("succeeded", 1)));
    }

    #[test]
    fn a_finished_cleanup_stops_refreshing() {
        let run = |state: &str, finished_at: Option<i64>| pb::CacheGcRun {
            state: state.into(),
            finished_at,
            ..Default::default()
        };
        assert!(is_active(&run("running", None)));
        assert!(!is_active(&run("failed", None)));
        assert!(!is_active(&run("running", Some(1))));
    }
}
