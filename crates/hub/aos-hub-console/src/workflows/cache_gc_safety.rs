//! GC candidate-plan inspection and first-sweep acknowledgement.
//!
//! These controls make the fail-closed first-sweep interlock visible. The
//! operator can inspect the exact immutable candidate manifest before creating
//! and applying a separate acknowledgement plan.

use crate::mutation::spawn_workflow_task as spawn_local;
use leptos::ev::SubmitEvent;
use leptos::prelude::*;

use crate::cache_models::{GC_PLAN_PREVIEW_LIMIT, format_plan_candidates_summary};
use crate::components::{HashValue, HelpTooltip, InlineError, ReviewedPlanCard, StatusBadge};
use crate::formatting::{format_bytes, format_utc_timestamp};
use crate::mutation::{PendingPlan, idempotency_key};
use crate::transport::ApiClient;

/// Renders immutable plan inspection and first-sweep acknowledgement controls.
#[component]
pub(super) fn GcSafetyControls(
    client: ApiClient,
    cache_id: String,
    generation_version: String,
    exact_plan: RwSignal<Option<aos_hub_api::CacheGcPlan>>,
    acknowledgement_required: bool,
) -> impl IntoView {
    let can_execute = client.allows("cache.gc.execute");
    let ack_client = client.clone();
    let ack_cache = cache_id.clone();
    view! {
        <div class="workflow-stack">
            <details class="panel advanced-controls"><summary>"Load an existing candidate plan"</summary>
                <GcPlanInspector client=client cache_id=cache_id selected=exact_plan/>
            </details>
            {move || if acknowledgement_required && can_execute {
                exact_plan.get().map(|plan| view! {
                    <FirstSweepAcknowledgement client=ack_client.clone() cache_id=ack_cache.clone() generation_version=generation_version.clone() gc_plan_id=plan.plan_id/>
                }).into_any()
            } else { ().into_any() }}
        </div>
    }
}

#[component]
fn GcPlanInspector(
    client: ApiClient,
    cache_id: String,
    selected: RwSignal<Option<aos_hub_api::CacheGcPlan>>,
) -> impl IntoView {
    let plan_id = RwSignal::new(String::new());
    let loaded_id = RwSignal::new(None::<String>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let on_submit = move |event: SubmitEvent| {
        event.prevent_default();
        let plan_id = plan_id.get_untracked().trim().to_string();
        if plan_id.is_empty() {
            error.set(Some("GC plan ID is required".to_string()));
            return;
        }
        let client = client.clone();
        let cache_id = cache_id.clone();
        loaded_id.set(None);
        selected.set(None);
        error.set(None);
        busy.set(true);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::CacheGcPlanResponse>(
                    aos_hub_api::BINARY_CACHE_SERVICE_GET_CACHE_GC_PLAN_PATH,
                    &aos_hub_api::GetCacheGcPlanRequest { cache_id, plan_id },
                )
                .await
            {
                Ok(response) => match response.plan {
                    Some(value) => {
                        loaded_id.set(Some(value.plan_id.clone()));
                        selected.set(Some(value));
                    }
                    None => error.set(Some("The Hub omitted the GC plan".to_string())),
                },
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    };

    view! {
        <section class="panel resource-panel">
            <div class="section-heading">
                <div>
                    <p class="section-kicker">"Frozen deletion manifest"</p>
                    <h2>"Inspect a GC plan"</h2>
                </div>
            </div>
            <form class="editor-form" on:submit=on_submit>
                <label>
                    <span>"GC plan ID"</span>
                    <input required prop:value=move || plan_id.get() on:input=move |event| plan_id.set(event_target_value(&event))/>
                </label>
                <div class="form-actions"><button class="secondary-button" type="submit" disabled=move || busy.get()>"Load exact plan"</button></div>
            </form>
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || loaded_id.get().map(|id| view! {
                <p class="muted" role="status">
                    "Loaded candidate plan "<code>{id}</code>". The exact manifest is displayed above in Plan a sweep."
                </p>
            })}
        </section>
    }
}

#[component]
pub(super) fn GcPlanDetail(plan: aos_hub_api::CacheGcPlan) -> impl IntoView {
    let candidate_summary = format_plan_candidates_summary(&plan.candidates);
    let total_candidates = plan.candidates.len();
    let total_actions = plan.placement_actions.len();
    let visible_candidates = RwSignal::new(GC_PLAN_PREVIEW_LIMIT);
    let visible_actions = RwSignal::new(GC_PLAN_PREVIEW_LIMIT);
    let candidates = StoredValue::new(plan.candidates);
    let placement_actions = StoredValue::new(plan.placement_actions);

    view! {
        <article class="revision-card">
            <div class="compact-list-row">
                <div><strong>{plan.plan_id}</strong><HashValue value=plan.candidate_manifest_hash/></div>
                <StatusBadge state=format!("epoch {}", plan.gc_epoch) positive=plan.coverage_failures.is_empty()/>
            </div>
            <div class="resource-identity">
                <div><span>"Policy version"</span><strong>{plan.policy_version}</strong></div>
                <div><span>"Root set"</span><code>{plan.root_set_version}</code></div>
                <div><span>"Object set"</span><code>{plan.object_set_version}</code></div>
                <div><span>"Topology"</span><code>{plan.topology_version}</code></div>
                <div><span>"Expires"</span><strong>{format_utc_timestamp(plan.expires_at, "no expiry")}</strong></div>
            </div>
            <h4>{candidate_summary}</h4>
            {move || {
                let limit = visible_candidates.get();
                let slice = candidates.with_value(|all| {
                    all.iter().take(limit).cloned().collect::<Vec<_>>()
                });
                let shown = slice.len();
                let remaining = total_candidates.saturating_sub(shown);
                view! {
                    <div class="compact-list">
                        {slice.into_iter().map(|candidate| view! {
                            <div class="compact-list-row">
                                <HashValue value=candidate.store_hash/>
                                <span>{format_bytes(candidate.logical_bytes)}</span>
                                {(!candidate.blocking_reasons.is_empty()).then(|| view! {
                                    <span>{format!("blocked: {}", candidate.blocking_reasons.join(", "))}</span>
                                })}
                            </div>
                        }).collect_view()}
                    </div>
                    {(remaining > 0).then(|| view! {
                        <div class="form-actions">
                            <span class="muted">{format!("Showing {shown} of {total_candidates} candidates ({remaining} more).")}</span>
                            <button
                                class="table-action"
                                type="button"
                                on:click=move |_| visible_candidates.update(|n| *n = n.saturating_add(GC_PLAN_PREVIEW_LIMIT))
                            >
                                {format!("Show next {}", remaining.min(GC_PLAN_PREVIEW_LIMIT))}
                            </button>
                        </div>
                    })}
                }
            }}
            <h4>{format!("{total_actions} placement action{}", if total_actions == 1 { "" } else { "s" })}</h4>
            {move || {
                let limit = visible_actions.get();
                let slice = placement_actions.with_value(|all| {
                    all.iter().take(limit).cloned().collect::<Vec<_>>()
                });
                let shown = slice.len();
                let remaining = total_actions.saturating_sub(shown);
                view! {
                    <div class="compact-list">
                        {slice.into_iter().map(|action| view! {
                            <div class="compact-list-row">
                                <code>{action.placement_id}</code><span>{action.action}</span><HashValue value=action.store_hash/>
                            </div>
                        }).collect_view()}
                    </div>
                    {(remaining > 0).then(|| view! {
                        <div class="form-actions">
                            <span class="muted">{format!("Showing {shown} of {total_actions} placement actions ({remaining} more).")}</span>
                            <button
                                class="table-action"
                                type="button"
                                on:click=move |_| visible_actions.update(|n| *n = n.saturating_add(GC_PLAN_PREVIEW_LIMIT))
                            >
                                {format!("Show next {}", remaining.min(GC_PLAN_PREVIEW_LIMIT))}
                            </button>
                        </div>
                    })}
                }
            }}
            {(!plan.coverage_failures.is_empty()).then(|| view! {
                <div class="warning-list">
                    <h4>"Coverage failures"</h4>
                    {plan.coverage_failures.into_iter().map(|failure| view! { <p>{failure}</p> }).collect_view()}
                </div>
            })}
        </article>
    }
}

#[component]
fn FirstSweepAcknowledgement(
    client: ApiClient,
    cache_id: String,
    generation_version: String,
    gc_plan_id: String,
) -> impl IntoView {
    let display_plan_id = gc_plan_id.clone();
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let plan_client = client.clone();
    let plan_version = generation_version.clone();
    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();
        let gc_plan = gc_plan_id.clone();
        if gc_plan.is_empty() {
            error.set(Some("GC plan ID is required".to_string()));
            return;
        }
        let key = idempotency_key("gc-first-sweep-ack");
        let request = aos_hub_api::PlanAcknowledgeCacheGcFirstSweepRequest {
            cache_id: cache_id.clone(),
            gc_plan_id: gc_plan,
            expected_resource_version: plan_version.clone(),
            idempotency_key: key.clone(),
        };
        let client = plan_client.clone();
        error.set(None);
        pending.set(None);
        busy.set(true);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::BINARY_CACHE_SERVICE_PLAN_ACKNOWLEDGE_CACHE_GC_FIRST_SWEEP_PATH,
                    &request,
                )
                .await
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
            match client
                .call::<_, aos_hub_api::CacheGcGenerationResponse>(
                    aos_hub_api::BINARY_CACHE_SERVICE_ACKNOWLEDGE_CACHE_GC_FIRST_SWEEP_PATH,
                    &reviewed.cache_plan_apply(),
                )
                .await
            {
                Ok(_) => crate::app::refresh(),
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    });

    view! {
        <section class="panel resource-panel danger-subworkflow">
            <div class="section-heading">
                <div>
                    <p class="section-kicker">"One-time safety interlock"</p>
                    <h2>"Acknowledge the first sweep"<HelpTooltip term="Acknowledge the first sweep" summary="Acknowledge only after inspecting the exact candidate manifest above. Later plans remain version-bound but do not repeat this bootstrap gate."/></h2>
                </div>
            </div>
            <form class="editor-form" on:submit=on_plan>
                <div class="compact-list-row"><span>"Inspected candidate plan"</span><code>{display_plan_id}</code></div>
                <div class="compact-list-row"><span>"Bound GC resource version"</span><code>{generation_version}</code></div>
                <div class="form-actions"><button class="danger-button" type="submit" disabled=move || busy.get()>"Review first-sweep acknowledgement"</button></div>
            </form>
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || pending.get().map(|reviewed| view! {
                <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/>
            })}
        </section>
    }
}
