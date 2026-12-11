//! Effective cache-retention explanation workflows.
//!
//! Root reasons expose the provenance that makes an object live: registry
//! subscriptions, release identities, manual roots, and leases. This is the
//! operator-facing bridge between retention configuration and safe GC.

use crate::cache_models::explain_retention_summary;
use crate::components::{HashValue, HelpTooltip, InlineError, StatusBadge};
use crate::formatting::display_or;
use crate::mutation::spawn_workflow_task as spawn_local;
use crate::transport::ApiClient;
use leptos::ev::SubmitEvent;
use leptos::prelude::*;

const ROOT_REASONS_PAGE_SIZE: u32 = 50;

/// Renders filters and provenance for effective retention roots.
#[component]
pub(super) fn RetentionReasons(client: ApiClient, cache_id: String) -> impl IntoView {
    let registry_id = RwSignal::new(String::new());
    let store_hash = RwSignal::new(String::new());
    let active_registry_filter = RwSignal::new(String::new());
    let active_store_hash = RwSignal::new(String::new());
    let reasons = RwSignal::new(None::<Vec<aos_hub_api::RootReason>>);
    let next_page_token = RwSignal::new(String::new());
    let explanation = RwSignal::new(None::<aos_hub_api::ExplainRetentionResponse>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);

    let submit_client = client.clone();
    let submit_cache = cache_id.clone();
    let on_submit = move |event: SubmitEvent| {
        event.prevent_default();
        let client = submit_client.clone();
        let cache_id = submit_cache.clone();
        let registry_filter = registry_id.get_untracked().trim().to_string();
        let hash_filter = store_hash.get_untracked().trim().to_string();
        active_registry_filter.set(registry_filter.clone());
        active_store_hash.set(hash_filter.clone());
        error.set(None);
        reasons.set(None);
        next_page_token.set(String::new());
        explanation.set(None);
        busy.set(true);
        spawn_local(async move {
            let listed = client
                .call::<_, aos_hub_api::ListRootReasonsResponse>(
                    aos_hub_api::BINARY_CACHE_SERVICE_LIST_ROOT_REASONS_PATH,
                    &aos_hub_api::ListRootReasonsRequest {
                        cache_id: cache_id.clone(),
                        registry_id: registry_filter,
                        store_hash: hash_filter.clone(),
                        page_size: ROOT_REASONS_PAGE_SIZE,
                        page_token: String::new(),
                    },
                )
                .await;
            match listed {
                Ok(response) => {
                    next_page_token.set(response.next_page_token);
                    reasons.set(Some(response.reasons));
                }
                Err(failure) => {
                    error.set(Some(failure.to_string()));
                    busy.set(false);
                    return;
                }
            }
            if !hash_filter.is_empty() {
                match client
                    .call::<_, aos_hub_api::ExplainRetentionResponse>(
                        aos_hub_api::CACHE_INTEGRATION_SERVICE_EXPLAIN_RETENTION_PATH,
                        &aos_hub_api::ExplainRetentionRequest {
                            cache_id,
                            store_hash: hash_filter,
                        },
                    )
                    .await
                {
                    Ok(response) => explanation.set(Some(response)),
                    Err(failure) => error.set(Some(failure.to_string())),
                }
            }
            busy.set(false);
        });
    };

    let on_load_more = Callback::new(move |()| {
        let token = next_page_token.get_untracked();
        if token.is_empty() || busy.get_untracked() {
            return;
        }
        let client = client.clone();
        let cache_id = cache_id.clone();
        let registry_filter = active_registry_filter.get_untracked();
        let hash_filter = active_store_hash.get_untracked();
        error.set(None);
        busy.set(true);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::ListRootReasonsResponse>(
                    aos_hub_api::BINARY_CACHE_SERVICE_LIST_ROOT_REASONS_PATH,
                    &aos_hub_api::ListRootReasonsRequest {
                        cache_id,
                        registry_id: registry_filter,
                        store_hash: hash_filter,
                        page_size: ROOT_REASONS_PAGE_SIZE,
                        page_token: token.clone(),
                    },
                )
                .await
            {
                Ok(response) => {
                    if response.next_page_token == token {
                        next_page_token.set(String::new());
                        error.set(Some(
                            "The Hub repeated a pagination cursor; stopped loading further pages."
                                .to_string(),
                        ));
                    } else {
                        next_page_token.set(response.next_page_token);
                        reasons.update(|existing| {
                            existing
                                .get_or_insert_with(Vec::new)
                                .extend(response.reasons);
                        });
                    }
                }
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    });

    view! {
        <section class="panel resource-panel">
            <div class="section-heading">
                <div>
                    <p class="section-kicker">"GC provenance"</p>
                    <h2>"Explain effective roots"<HelpTooltip term="Explain effective roots" summary="Inspect every reason an object remains live before changing retention or running garbage collection."/></h2>
                </div>
            </div>
            <form class="editor-form" on:submit=on_submit>
                <label>
                    <span>"Registry stable ID or slug (optional)"</span>
                    <input prop:value=move || registry_id.get() on:input=move |event| registry_id.set(event_target_value(&event))/>
                </label>
                <label>
                    <span>"Store hash (optional)"</span>
                    <input prop:value=move || store_hash.get() on:input=move |event| store_hash.set(event_target_value(&event))/>
                </label>
                <button class="secondary-button" type="submit" disabled=move || busy.get()>
                    {move || if busy.get() { "Inspecting…" } else { "Inspect root reasons" }}
                </button>
            </form>
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || explanation.get().map(|response| {
                let filter = active_registry_filter.get();
                let filtered_count = reasons.get().map(|items| items.len()).unwrap_or(0);
                let summary = explain_retention_summary(&response, &filter, filtered_count);
                let retained = response.retained;
                let explain_reasons = response.reasons;
                view! {
                    <div class="subworkflow">
                        <div class="compact-list-row">
                            <strong>"Cache-wide retention status for selected object"</strong>
                            <StatusBadge
                                state=if retained { "retained" } else { "collectible" }.to_string()
                                positive=retained
                            />
                        </div>
                        <p class="muted">{summary}</p>
                        {(!explain_reasons.is_empty()).then(|| view! {
                            <div class="binding-list">
                                {explain_reasons.into_iter().map(|reason| view! {
                                    <RootReasonCard reason=reason/>
                                }).collect_view()}
                            </div>
                        })}
                    </div>
                }
            })}
            {move || reasons.get().map(|items| {
                let filter = active_registry_filter.get();
                let has_more = !next_page_token.get().is_empty();
                let heading = if filter.is_empty() {
                    format!("Root reasons ({})", items.len())
                } else {
                    format!("Filtered root reasons for '{filter}' ({})", items.len())
                };
                if items.is_empty() {
                    view! {
                        <p class="muted">
                            {if filter.is_empty() {
                                "No matching retention roots.".to_string()
                            } else {
                                format!("No retention roots matched registry filter '{filter}'.")
                            }}
                        </p>
                    }.into_any()
                } else {
                    view! {
                        <div class="subworkflow">
                            <h4>{heading}</h4>
                            <div class="binding-list">
                                {items.into_iter().map(|reason| view! {
                                    <RootReasonCard reason=reason/>
                                }).collect_view()}
                            </div>
                            {has_more.then(|| view! {
                                <div class="form-actions">
                                    <button
                                        class="secondary-button"
                                        type="button"
                                        disabled=move || busy.get()
                                        on:click=move |_| on_load_more.run(())
                                    >
                                        {move || if busy.get() { "Loading…" } else { "Load more root reasons" }}
                                    </button>
                                </div>
                            })}
                        </div>
                    }
                    .into_any()
                }
            })}
        </section>
    }
}

#[component]
fn RootReasonCard(reason: aos_hub_api::RootReason) -> impl IntoView {
    view! {
        <article class="revision-card">
            <div class="compact-list-row">
                <div><HashValue value=reason.store_hash/><code>{reason.reason_id}</code></div>
                <StatusBadge state=reason.source_kind positive=true/>
            </div>
            <div class="resource-identity">
                <div><span>"Registry"</span><code>{display_or(&reason.registry_id, "none")}</code></div>
                <div><span>"Release"</span><code>{display_or(&reason.release_id, "none")}</code></div>
                <div><span>"Subscription"</span><code>{display_or(&reason.retention_subscription_id, "none")}</code></div>
                <div><span>"Manual root"</span><code>{display_or(&reason.manual_retention_root_id, "none")}</code></div>
                <div><span>"Lease"</span><code>{display_or(&reason.retention_lease_id, "none")}</code></div>
                <div><span>"Reason key"</span><code>{reason.reason_key}</code></div>
            </div>
        </article>
    }
}
