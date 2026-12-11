//! Cache GC physical-deletion job recovery workflows.
//!
//! Logical tombstoning and physical placement deletion are separate. Failed
//! physical jobs remain auditable and require reviewed retry or abandonment.

use crate::mutation::spawn_workflow_task as spawn_local;
use leptos::ev::SubmitEvent;
use leptos::prelude::*;

use crate::cache_models::{
    deletion_job_can_abandon, deletion_job_can_retry, deletion_job_is_positive,
};
use crate::components::{HashValue, HelpTooltip, InlineError, ReviewedPlanCard, StatusBadge};
use crate::formatting::{display_or, format_utc_timestamp};
use crate::mutation::{PendingPlan, idempotency_key};
use crate::transport::ApiClient;

/// Renders deletion-job lookup and reviewed recovery controls.
#[component]
pub(super) fn GcDeletionJobs(
    client: ApiClient,
    cache_id: String,
    #[prop(optional)] max_attempts: Option<RwSignal<Option<u32>>>,
) -> impl IntoView {
    let operation_id = RwSignal::new(String::new());
    let jobs = RwSignal::new(None::<Vec<aos_hub_api::CacheGcDeletionJob>>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let list_client = client.clone();
    let list_cache = cache_id.clone();

    let reload = Callback::new(move |()| {
        let client = list_client.clone();
        let cache_id = list_cache.clone();
        let operation_id = operation_id.get_untracked().trim().to_string();
        error.set(None);
        busy.set(true);
        spawn_local(async move {
            match client
                .collect_pages::<_, aos_hub_api::ListCacheGcDeletionJobsResponse, _, _, _>(
                    aos_hub_api::BINARY_CACHE_SERVICE_LIST_CACHE_GC_DELETION_JOBS_PATH,
                    move |page_token| aos_hub_api::ListCacheGcDeletionJobsRequest {
                        cache_id: cache_id.clone(),
                        operation_id: operation_id.clone(),
                        page_size: 100,
                        page_token,
                    },
                    |response| (response.jobs, response.next_page_token),
                )
                .await
            {
                Ok(response) => jobs.set(Some(response)),
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    });

    let on_submit = move |event: SubmitEvent| {
        event.prevent_default();
        jobs.set(None);
        reload.run(());
    };
    let view_client = client;
    let view_cache = cache_id;

    view! {
        <section class="panel resource-panel">
            <div class="section-heading">
                <div>
                    <p class="section-kicker">"Physical deletion recovery"</p>
                    <h2>"Deletion jobs"<HelpTooltip term="Deletion jobs" summary="Retry transient placement failures or explicitly abandon a permanently failed physical deletion while preserving its audit record."/></h2>
                </div>
            </div>
            <form class="editor-form" on:submit=on_submit>
                <label>
                    <span>"GC operation ID (optional)"</span>
                    <input prop:value=move || operation_id.get() on:input=move |event| operation_id.set(event_target_value(&event))/>
                </label>
                <button class="secondary-button" type="submit" disabled=move || busy.get()>"Load deletion jobs"</button>
            </form>
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || jobs.get().map(|jobs| {
                if jobs.is_empty() {
                    view! { <div class="empty-state"><h3>"No matching deletion jobs"</h3><p>"Deletion jobs appear after a reviewed sweep starts and remain here until the bound placements finish or report an error."</p></div> }.into_any()
                } else {
                    let limit = max_attempts.and_then(|signal| signal.get());
                    view! {
                        <div class="binding-list">
                            {jobs.into_iter().map(|job| view! {
                                <DeletionJobCard
                                    client=view_client.clone()
                                    cache_id=view_cache.clone()
                                    job=job
                                    max_attempts=limit
                                    on_done=reload
                                />
                            }).collect_view()}
                        </div>
                    }
                    .into_any()
                }
            })}
        </section>
    }
}

#[component]
fn DeletionJobCard(
    client: ApiClient,
    cache_id: String,
    job: aos_hub_api::CacheGcDeletionJob,
    max_attempts: Option<u32>,
    on_done: Callback<()>,
) -> impl IntoView {
    let can_execute = client.allows("cache.gc.execute");
    let positive = deletion_job_is_positive(&job.state);
    let can_retry = can_execute && deletion_job_can_retry(&job, max_attempts);
    let can_abandon = can_execute && deletion_job_can_abandon(&job);
    let attempts_label = match max_attempts {
        Some(limit) => format!("{} / {}", job.attempts, limit),
        None => job.attempts.to_string(),
    };
    let provider_version = display_or(
        job.expected_provider_version.as_deref().unwrap_or_default(),
        "none",
    );
    let job_id = job.job_id.clone();
    let version = job.resource_version.clone();
    view! {
        <article class="revision-card">
            <div class="compact-list-row">
                <div><strong>{job.job_id}</strong><HashValue value=job.store_hash/></div>
                <StatusBadge state=job.state positive=positive/>
            </div>
            <div class="resource-identity">
                <div><span>"Operation"</span><code>{job.operation_id}</code></div>
                <div><span>"Placement"</span><code>{job.placement_id}</code></div>
                <div><span>"Attempts"</span><strong>{attempts_label}</strong></div>
                <div><span>"Next attempt"</span><strong>{format_utc_timestamp(job.next_attempt_at, "not scheduled")}</strong></div>
                <div><span>"Provider version"</span><code>{provider_version}</code></div>
                <div><span>"Resource version"</span><code>{job.resource_version}</code></div>
            </div>
            {(!job.last_error.is_empty()).then(|| view! { <InlineError detail=job.last_error/> })}
            {(can_retry || can_abandon).then(|| view! {
                <div class="form-actions">
                    {can_retry.then(|| view! {
                        <JobAction
                            client=client.clone()
                            cache_id=cache_id.clone()
                            job_id=job_id.clone()
                            version=version.clone()
                            action=JobActionKind::Retry
                            on_done=on_done
                        />
                    })}
                    {can_abandon.then(|| view! {
                        <JobAction
                            client=client.clone()
                            cache_id=cache_id.clone()
                            job_id=job_id.clone()
                            version=version.clone()
                            action=JobActionKind::Abandon
                            on_done=on_done
                        />
                    })}
                </div>
            })}
        </article>
    }
}

#[derive(Clone, Copy)]
enum JobActionKind {
    Retry,
    Abandon,
}

#[component]
fn JobAction(
    client: ApiClient,
    cache_id: String,
    job_id: String,
    version: String,
    action: JobActionKind,
    on_done: Callback<()>,
) -> impl IntoView {
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let plan_client = client.clone();
    let on_plan = move |_| {
        let key = idempotency_key(match action {
            JobActionKind::Retry => "gc-job-retry",
            JobActionKind::Abandon => "gc-job-abandon",
        });
        let client = plan_client.clone();
        let cache_id = cache_id.clone();
        let job_id = job_id.clone();
        let version = version.clone();
        error.set(None);
        pending.set(None);
        busy.set(true);
        spawn_local(async move {
            let response = match action {
                JobActionKind::Retry => {
                    client
                        .call::<_, aos_hub_api::TopologyPlanResponse>(
                            aos_hub_api::BINARY_CACHE_SERVICE_PLAN_RETRY_CACHE_GC_DELETION_JOB_PATH,
                            &aos_hub_api::PlanRetryCacheGcDeletionJobRequest {
                                cache_id,
                                job_id,
                                expected_resource_version: version,
                                idempotency_key: key.clone(),
                            },
                        )
                        .await
                }
                JobActionKind::Abandon => client
                    .call::<_, aos_hub_api::TopologyPlanResponse>(
                        aos_hub_api::BINARY_CACHE_SERVICE_PLAN_ABANDON_CACHE_GC_DELETION_JOB_PATH,
                        &aos_hub_api::PlanAbandonCacheGcDeletionJobRequest {
                            cache_id,
                            job_id,
                            expected_resource_version: version,
                            idempotency_key: key.clone(),
                        },
                    )
                    .await,
            };
            let result = response
                .map_err(|failure| failure.to_string())
                .and_then(|response| PendingPlan::from_response(response, key));
            match result {
                Ok(reviewed) => pending.set(Some(reviewed)),
                Err(detail) => error.set(Some(detail)),
            }
            busy.set(false);
        });
    };
    let on_apply = Callback::new(move |()| {
        let Some(reviewed) = pending.get_untracked() else {
            return;
        };
        let client = client.clone();
        busy.set(true);
        spawn_local(async move {
            let result = match action {
                JobActionKind::Retry => client
                    .call::<_, aos_hub_api::OperationResponse>(
                        aos_hub_api::BINARY_CACHE_SERVICE_RETRY_CACHE_GC_DELETION_JOB_PATH,
                        &reviewed.topology_apply(),
                    )
                    .await
                    .map(|_| ()),
                JobActionKind::Abandon => client
                    .call::<_, aos_hub_api::CacheGcDeletionJobResponse>(
                        aos_hub_api::BINARY_CACHE_SERVICE_ABANDON_CACHE_GC_DELETION_JOB_PATH,
                        &reviewed.cache_plan_apply(),
                    )
                    .await
                    .map(|_| ()),
            };
            match result {
                Ok(()) => {
                    pending.set(None);
                    on_done.run(());
                }
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    });
    let label = match action {
        JobActionKind::Retry => "Review retry",
        JobActionKind::Abandon => "Review abandonment",
    };
    view! {
        <div class="subworkflow">
            <button class=if matches!(action, JobActionKind::Abandon) { "danger-button" } else { "table-action" } type="button" disabled=move || busy.get() on:click=on_plan>{label}</button>
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || pending.get().map(|reviewed| view! { <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/> })}
        </div>
    }
}
