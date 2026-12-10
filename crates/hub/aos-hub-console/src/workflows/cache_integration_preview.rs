//! Cross-resource cache integration preview and reviewed step-by-step apply.
//!
//! Publication, retention, and population remain separate durable resources.
//! This workflow previews their combined topology effects and lets operators
//! review and apply each selected step inline through its owning Plan -> Apply
//! boundary without creating an unsigned aggregate.

use crate::cache_models::{
    find_existing_population_version, find_existing_retention_version, parse_recent_release_count,
    registry_settings_href,
};
use crate::components::{HelpTooltip, InlineError, ReviewedPlanCard, StatusBadge};
use crate::formatting::required;
use crate::mutation::{
    PendingPlan, idempotency_key, spawn_workflow_task as spawn_local, watch_draft,
};
use crate::transport::ApiClient;
use leptos::ev::SubmitEvent;
use leptos::prelude::*;

#[derive(Clone, Copy)]
struct PreviewSignals {
    registry_id: RwSignal<String>,
    use_for_clients: RwSignal<bool>,
    retain_current: RwSignal<bool>,
    retain_recent: RwSignal<String>,
    retain_all: RwSignal<bool>,
    population_mode: RwSignal<String>,
    population_trigger: RwSignal<String>,
}

impl PreviewSignals {
    fn new(initial_registry: Option<String>) -> Self {
        Self {
            registry_id: RwSignal::new(initial_registry.unwrap_or_default()),
            use_for_clients: RwSignal::new(true),
            retain_current: RwSignal::new(true),
            retain_recent: RwSignal::new(String::new()),
            retain_all: RwSignal::new(false),
            population_mode: RwSignal::new("none".to_string()),
            population_trigger: RwSignal::new("release".to_string()),
        }
    }

    fn request(
        self,
        cache_id: &str,
    ) -> Result<aos_hub_api::PreviewCacheIntegrationRequest, String> {
        let registry_id = required(self.registry_id.get_untracked(), "Registry")?;
        let publication = self.use_for_clients.get_untracked().then(|| {
            let entry_id = idempotency_key("cache-stack-entry");
            aos_hub_api::ConsumerCacheChange {
                operation: "add".to_string(),
                entry_id: String::new(),
                desired: Some(aos_hub_api::ConsumerCacheStackEntry {
                    entry_id,
                    source: Some(
                        aos_hub_api::consumer_cache_stack_entry::Source::BinaryCacheId(
                            cache_id.to_string(),
                        ),
                    ),
                    priority: 0,
                    mirror_group_id: String::new(),
                }),
                before_entry_id: String::new(),
                mirror_with_entry_id: String::new(),
            }
        });
        let retention = self.retention()?;
        let population = self.population();
        if publication.is_none() && retention.is_none() && population.is_none() {
            return Err(
                "Select at least one publication, retention, or population relationship"
                    .to_string(),
            );
        }

        Ok(aos_hub_api::PreviewCacheIntegrationRequest {
            cache_id: cache_id.to_string(),
            registry_id,
            publication,
            retention,
            population,
        })
    }

    fn retention(self) -> Result<Option<aos_hub_api::RetentionSubscriptionSpec>, String> {
        let recent = parse_recent_release_count(&self.retain_recent.get_untracked())?;
        let current_catalog = self.retain_current.get_untracked();
        let all_releases = self.retain_all.get_untracked();
        if !current_catalog && recent.is_none() && !all_releases {
            return Ok(None);
        }
        Ok(Some(aos_hub_api::RetentionSubscriptionSpec {
            selector: Some(aos_hub_api::RetentionSelector {
                current_catalog,
                channel_targets: None,
                recent_releases: recent.map(|count| aos_hub_api::RecentReleaseSelector {
                    count,
                    include_prereleases: false,
                }),
                release_tags: Vec::new(),
                semver: None,
                all_releases,
            }),
            removal_grace_seconds: 86_400,
        }))
    }

    fn population(self) -> Option<aos_hub_api::PopulationTargetSpec> {
        let mode = self.population_mode.get_untracked();
        (mode != "none").then(|| aos_hub_api::PopulationTargetSpec {
            trigger: self.population_trigger.get_untracked(),
            required: mode == "required",
            placement_policy_revision_id: String::new(),
            validation_gate: "integrity".to_string(),
        })
    }
}

#[derive(Clone)]
struct PreviewSnapshot {
    request: aos_hub_api::PreviewCacheIntegrationRequest,
    response: aos_hub_api::PreviewCacheIntegrationResponse,
}

/// Resolves a registry stable ID to its slug when looking up cache-owned rows
/// indexed by canonical slug.
async fn resolve_registry_slug(client: &ApiClient, registry_id: &str) -> Option<String> {
    if !registry_id.starts_with("registry:") {
        return None;
    }
    client
        .call::<_, aos_hub_api::GetRegistryResponse>(
            aos_hub_api::REGISTRY_SERVICE_GET_REGISTRY_PATH,
            &aos_hub_api::GetRegistryRequest {
                slug: registry_id.to_string(),
            },
        )
        .await
        .ok()
        .and_then(|response| response.registry)
        .map(|registry| registry.slug)
}

/// Renders a preview and reviewed step-by-step apply editor for cache-to-registry relationships.
#[component]
pub(super) fn CacheIntegrationPreview(
    client: ApiClient,
    cache_id: String,
    #[prop(default = None)] initial_registry: Option<String>,
    #[prop(optional)] on_applied: Option<Callback<()>>,
) -> impl IntoView {
    let can_preview =
        client.allows("registry.configure") || client.allows("cache.retention.manage");
    let locked_registry = initial_registry.is_some();
    let fields = PreviewSignals::new(initial_registry);
    let result = RwSignal::new(None::<PreviewSnapshot>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let list_client = client.clone();
    let registries = LocalResource::new(move || {
        let client = list_client.clone();
        async move {
            if locked_registry || !can_preview {
                return Ok(Vec::new());
            }
            client
                .collect_pages::<_, aos_hub_api::ListRegistriesResponse, _, _, _>(
                    aos_hub_api::REGISTRY_SERVICE_LIST_REGISTRIES_PATH,
                    |page_token| aos_hub_api::ListRegistriesRequest {
                        page_size: 200,
                        page_token,
                    },
                    |response| (response.registries, response.next_page_token),
                )
                .await
        }
    });

    let draft_epoch = watch_draft(
        move || {
            let _ = (
                fields.registry_id.get(),
                fields.use_for_clients.get(),
                fields.retain_current.get(),
                fields.retain_recent.get(),
                fields.retain_all.get(),
                fields.population_mode.get(),
                fields.population_trigger.get(),
            );
        },
        result,
        error,
    );

    let preview_client = client.clone();
    let preview_cache = cache_id.clone();
    let on_submit = move |event: SubmitEvent| {
        event.prevent_default();
        let request = match fields.request(&preview_cache) {
            Ok(request) => request,
            Err(detail) => {
                error.set(Some(detail));
                return;
            }
        };
        let planned_epoch = draft_epoch.get_untracked();
        let client = preview_client.clone();
        error.set(None);
        result.set(None);
        busy.set(true);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::PreviewCacheIntegrationResponse>(
                    aos_hub_api::CACHE_INTEGRATION_SERVICE_PREVIEW_CACHE_INTEGRATION_PATH,
                    &request,
                )
                .await
            {
                Ok(response) if draft_epoch.get_untracked() == planned_epoch => {
                    result.set(Some(PreviewSnapshot { request, response }));
                }
                Ok(_) => {}
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    };

    view! {
        <section class="panel resource-panel">
            <div class="section-heading">
                <div>
                    <p class="section-kicker">"Cross-resource integration"</p>
                    <h2>"Plan & apply cache integration"<HelpTooltip term="Plan & apply cache integration" summary="Preview client stack publication, retention roots, and proactive population together, then review and apply each selected step inline through its owning Plan/Apply API."/></h2>
                </div>
            </div>
            {if !can_preview {
                view! {
                    <p class="muted">"Read only: cache configuration (registry.configure) or retention management (cache.retention.manage) permission on this cache, plus registry.configure on the target registry, is required to preview and apply cross-resource integrations."</p>
                }.into_any()
            } else {
                view! {
                    <form class="editor-form" on:submit=on_submit>
                        {if locked_registry {
                            view! {
                                <label>
                                    <span>"Target registry"</span>
                                    <input disabled prop:value=move || fields.registry_id.get()/>
                                </label>
                            }.into_any()
                        } else {
                            view! {
                                <label>
                                    <span>"Target registry"</span>
                                    <Suspense fallback=move || view! { <select disabled><option>"Loading registries…"</option></select> }>
                                        {move || Suspend::new(async move {
                                            match registries.await.as_ref() {
                                                Ok(items) if !items.is_empty() => view! {
                                                    <select
                                                        required
                                                        prop:value=move || fields.registry_id.get()
                                                        on:change=move |event| fields.registry_id.set(event_target_value(&event))
                                                    >
                                                        <option value="">"Choose a registry…"</option>
                                                        {items.iter().cloned().map(|registry| {
                                                            let label = if registry.name.is_empty() || registry.name == registry.slug {
                                                                registry.slug.clone()
                                                            } else {
                                                                format!("{} ({})", registry.slug, registry.name)
                                                            };
                                                            view! { <option value=registry.slug>{label}</option> }
                                                        }).collect_view()}
                                                    </select>
                                                }.into_any(),
                                                _ => view! {
                                                    <input
                                                        required
                                                        placeholder="org/registry"
                                                        prop:value=move || fields.registry_id.get()
                                                        on:input=move |event| fields.registry_id.set(event_target_value(&event))
                                                    />
                                                }.into_any(),
                                            }
                                        })}
                                    </Suspense>
                                </label>
                            }.into_any()
                        }}
                        <label class="checkbox-row">
                            <input
                                type="checkbox"
                                prop:checked=move || fields.use_for_clients.get()
                                on:change=move |event| fields.use_for_clients.set(event_target_checked(&event))
                            />
                            <span>"Publish this cache in the registry's signed consumer stack"</span>
                        </label>
                        <fieldset>
                            <legend>"Retention roots"</legend>
                            <label class="checkbox-row">
                                <input
                                    type="checkbox"
                                    prop:checked=move || fields.retain_current.get()
                                    on:change=move |event| fields.retain_current.set(event_target_checked(&event))
                                />
                                <span>"Current signed catalog"</span>
                            </label>
                            <label>
                                <span>"Recent releases (optional, 1–100)"</span>
                                <input
                                    type="number"
                                    min="1"
                                    max="100"
                                    prop:value=move || fields.retain_recent.get()
                                    on:input=move |event| fields.retain_recent.set(event_target_value(&event))
                                />
                            </label>
                            <label class="checkbox-row">
                                <input
                                    type="checkbox"
                                    prop:checked=move || fields.retain_all.get()
                                    on:change=move |event| fields.retain_all.set(event_target_checked(&event))
                                />
                                <span>"All signed releases"</span>
                            </label>
                        </fieldset>
                        <label>
                            <span>"Population guarantee"</span>
                            <select
                                prop:value=move || fields.population_mode.get()
                                on:change=move |event| fields.population_mode.set(event_target_value(&event))
                            >
                                <option value="none">"Do not populate"</option>
                                <option value="optional">"Best effort"</option>
                                <option value="required">"Required coverage target"</option>
                            </select>
                        </label>
                        <label>
                            <span>"Population trigger"</span>
                            <select
                                prop:value=move || fields.population_trigger.get()
                                disabled=move || fields.population_mode.get() == "none"
                                on:change=move |event| fields.population_trigger.set(event_target_value(&event))
                            >
                                <option value="release">"Release"</option>
                                <option value="continuous">"Continuous"</option>
                                <option value="manual">"Manual"</option>
                            </select>
                        </label>
                        <div class="form-actions">
                            <button class="button" type="submit" disabled=move || busy.get()>
                                {move || if busy.get() { "Previewing…" } else { "Preview integration steps" }}
                            </button>
                        </div>
                    </form>
                }.into_any()
            }}
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || {
                let apply_client = client.clone();
                result.get().map(move |snapshot| {
                    let req = snapshot.request;
                    let resp = snapshot.response;
                    view! {
                        <div class="review-columns">
                            <PublicationStepCard
                                client=apply_client.clone()
                                registry_id=req.registry_id.clone()
                                change=req.publication
                                plan=resp.publication_plan
                                on_applied=on_applied
                            />
                            <RetentionStepCard
                                client=apply_client.clone()
                                cache_id=req.cache_id.clone()
                                registry_id=req.registry_id.clone()
                                desired=req.retention
                                plan=resp.retention_plan
                                on_applied=on_applied
                            />
                            <PopulationStepCard
                                client=apply_client
                                cache_id=req.cache_id
                                registry_id=req.registry_id
                                desired=req.population
                                plan=resp.population_plan
                                on_applied=on_applied
                            />
                        </div>
                    }
                })
            }}
        </section>
    }
}

#[component]
fn PublicationStepCard(
    client: ApiClient,
    registry_id: String,
    change: Option<aos_hub_api::ConsumerCacheChange>,
    plan: Option<aos_hub_api::TopologyPlan>,
    on_applied: Option<Callback<()>>,
) -> impl IntoView {
    // Registry-side stack edits are authorized by `registry.configure` on the
    // target registry (not on this cache), so we let the registry plan call
    // enforce authority rather than hiding the button on cache-scoped roles.
    let pending = RwSignal::new(None::<PendingPlan>);
    let completed = RwSignal::new(None::<String>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let changes_href = registry_settings_href(&registry_id, "change-requests");

    let plan_client = client.clone();
    let plan_registry = registry_id.clone();
    let plan_change = change.clone();
    let on_plan = move |_| {
        let Some(change) = plan_change.clone() else {
            return;
        };
        let client = plan_client.clone();
        let registry_id = plan_registry.clone();
        let key = idempotency_key("integration-cache-stack");
        error.set(None);
        pending.set(None);
        busy.set(true);
        spawn_local(async move {
            let stack_version = match client
                .call::<_, aos_hub_api::ConsumerCacheStackResponse>(
                    aos_hub_api::CACHE_INTEGRATION_SERVICE_GET_CONSUMER_CACHE_STACK_PATH,
                    &aos_hub_api::GetConsumerCacheStackRequest {
                        registry_id: registry_id.clone(),
                    },
                )
                .await
            {
                Ok(response) => response
                    .stack
                    .map(|stack| stack.resource_version)
                    .unwrap_or_default(),
                Err(failure) => {
                    error.set(Some(failure.to_string()));
                    busy.set(false);
                    return;
                }
            };
            let request = aos_hub_api::PlanCreateConsumerCacheChangesetRequest {
                registry_id,
                change: Some(change),
                expected_resource_version: stack_version,
                idempotency_key: key.clone(),
            };
            let planned = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::CACHE_INTEGRATION_SERVICE_PLAN_CREATE_CONSUMER_CACHE_CHANGESET_PATH,
                    &request,
                )
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|response| PendingPlan::from_response(response, key));
            match planned {
                Ok(reviewed) => pending.set(Some(reviewed)),
                Err(detail) => error.set(Some(detail)),
            }
            busy.set(false);
        });
    };

    let apply_client = client;
    let on_apply = Callback::new(move |()| {
        let Some(reviewed) = pending.get_untracked() else {
            return;
        };
        let client = apply_client.clone();
        error.set(None);
        busy.set(true);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::ConsumerCacheChangesetResponse>(
                    aos_hub_api::CACHE_INTEGRATION_SERVICE_CREATE_CONSUMER_CACHE_CHANGESET_PATH,
                    &reviewed.topology_apply(),
                )
                .await
            {
                Ok(response) => {
                    pending.set(None);
                    completed.set(Some(format!(
                        "Change request {} created ({}).",
                        response.change_id, response.state
                    )));
                    if let Some(callback) = on_applied {
                        callback.run(());
                    }
                }
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    });

    let has_step = change.is_some();
    view! {
        <div class="revision-card">
            <h3>"1. Client stack publication"</h3>
            <PlanEffects plan=plan/>
            {has_step.then(|| view! {
                <div class="form-actions">
                    <button
                        class="secondary-button"
                        type="button"
                        disabled=move || busy.get() || completed.get().is_some()
                        on:click=on_plan
                    >
                        {move || if completed.get().is_some() { "Change request created" } else { "Review stack change" }}
                    </button>
                </div>
            })}
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || completed.get().map(|message| view! {
                <div role="status">
                    <StatusBadge state="applied".to_string() positive=true/>
                    <p>{message}</p>
                    {changes_href.clone().map(|href| view! {
                        <a href=href>"Review & merge change request"</a>
                    })}
                </div>
            })}
            {move || pending.get().map(|reviewed| view! {
                <ReviewedPlanCard
                    plan=reviewed.plan
                    applying=busy.get()
                    on_apply=on_apply
                    on_cancel=Callback::new(move |()| pending.set(None))
                />
            })}
        </div>
    }
}

#[component]
fn RetentionStepCard(
    client: ApiClient,
    cache_id: String,
    registry_id: String,
    desired: Option<aos_hub_api::RetentionSubscriptionSpec>,
    plan: Option<aos_hub_api::TopologyPlan>,
    on_applied: Option<Callback<()>>,
) -> impl IntoView {
    let can_manage = client.allows("cache.retention.manage");
    let pending = RwSignal::new(None::<PendingPlan>);
    let completed = RwSignal::new(false);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);

    let plan_client = client.clone();
    let plan_desired = desired.clone();
    let on_plan = move |_| {
        let Some(spec) = plan_desired.clone() else {
            return;
        };
        let client = plan_client.clone();
        let cache_id = cache_id.clone();
        let registry_id = registry_id.clone();
        let key = idempotency_key("integration-retention");
        error.set(None);
        pending.set(None);
        busy.set(true);
        spawn_local(async move {
            let list_cache_id = cache_id.clone();
            let existing = match client
                .collect_pages::<_, aos_hub_api::ListRetentionSubscriptionsResponse, _, _, _>(
                    aos_hub_api::CACHE_INTEGRATION_SERVICE_LIST_RETENTION_SUBSCRIPTIONS_PATH,
                    move |page_token| aos_hub_api::ListRetentionSubscriptionsRequest {
                        cache_id: list_cache_id.clone(),
                        page_size: 100,
                        page_token,
                    },
                    |response| (response.subscriptions, response.next_page_token),
                )
                .await
            {
                Ok(subscriptions) => subscriptions,
                Err(failure) => {
                    error.set(Some(failure.to_string()));
                    busy.set(false);
                    return;
                }
            };
            let resolved_slug = resolve_registry_slug(&client, &registry_id).await;
            let expected_resource_version =
                find_existing_retention_version(&existing, &registry_id, resolved_slug.as_deref());
            let request = aos_hub_api::PlanRetentionSubscriptionRequest {
                cache_id,
                registry_id,
                desired: Some(spec),
                expected_resource_version,
                idempotency_key: key.clone(),
            };
            let planned = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::CACHE_INTEGRATION_SERVICE_PLAN_SET_RETENTION_SUBSCRIPTION_PATH,
                    &request,
                )
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|response| PendingPlan::from_response(response, key));
            match planned {
                Ok(reviewed) => pending.set(Some(reviewed)),
                Err(detail) => error.set(Some(detail)),
            }
            busy.set(false);
        });
    };

    let apply_client = client;
    let on_apply = Callback::new(move |()| {
        let Some(reviewed) = pending.get_untracked() else {
            return;
        };
        let client = apply_client.clone();
        error.set(None);
        busy.set(true);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::RetentionSubscriptionResponse>(
                    aos_hub_api::CACHE_INTEGRATION_SERVICE_SET_RETENTION_SUBSCRIPTION_PATH,
                    &reviewed.cache_plan_apply(),
                )
                .await
            {
                Ok(_) => {
                    pending.set(None);
                    completed.set(true);
                    if let Some(callback) = on_applied {
                        callback.run(());
                    }
                }
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    });

    let has_step = desired.is_some();
    view! {
        <div class="revision-card">
            <h3>"2. Retention subscription"</h3>
            <PlanEffects plan=plan/>
            {has_step.then(|| if can_manage {
                view! {
                    <div class="form-actions">
                        <button
                            class="secondary-button"
                            type="button"
                            disabled=move || busy.get() || completed.get()
                            on:click=on_plan
                        >
                            {move || if completed.get() { "Retention applied" } else { "Review retention" }}
                        </button>
                    </div>
                }.into_any()
            } else {
                view! {
                    <p class="muted">"Read only: cache retention management permission (cache.retention.manage) is required to apply retention subscriptions."</p>
                }.into_any()
            })}
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || completed.get().then(|| view! {
                <StatusBadge state="retention subscription active".to_string() positive=true/>
            })}
            {move || pending.get().map(|reviewed| view! {
                <ReviewedPlanCard
                    plan=reviewed.plan
                    applying=busy.get()
                    on_apply=on_apply
                    on_cancel=Callback::new(move |()| pending.set(None))
                />
            })}
        </div>
    }
}

#[component]
fn PopulationStepCard(
    client: ApiClient,
    cache_id: String,
    registry_id: String,
    desired: Option<aos_hub_api::PopulationTargetSpec>,
    plan: Option<aos_hub_api::TopologyPlan>,
    on_applied: Option<Callback<()>>,
) -> impl IntoView {
    let can_manage = client.allows("registry.configure");
    let pending = RwSignal::new(None::<PendingPlan>);
    let completed = RwSignal::new(false);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);

    let plan_client = client.clone();
    let plan_desired = desired.clone();
    let on_plan = move |_| {
        let Some(spec) = plan_desired.clone() else {
            return;
        };
        let client = plan_client.clone();
        let cache_id = cache_id.clone();
        let registry_id = registry_id.clone();
        let key = idempotency_key("integration-population");
        error.set(None);
        pending.set(None);
        busy.set(true);
        spawn_local(async move {
            let list_cache_id = cache_id.clone();
            let existing = match client
                .collect_pages::<_, aos_hub_api::ListPopulationTargetsResponse, _, _, _>(
                    aos_hub_api::CACHE_INTEGRATION_SERVICE_LIST_POPULATION_TARGETS_PATH,
                    move |page_token| aos_hub_api::ListPopulationTargetsRequest {
                        cache_id: list_cache_id.clone(),
                        page_size: 100,
                        page_token,
                    },
                    |response| (response.targets, response.next_page_token),
                )
                .await
            {
                Ok(targets) => targets,
                Err(failure) => {
                    error.set(Some(failure.to_string()));
                    busy.set(false);
                    return;
                }
            };
            let resolved_slug = resolve_registry_slug(&client, &registry_id).await;
            let expected_resource_version =
                find_existing_population_version(&existing, &registry_id, resolved_slug.as_deref());
            let request = aos_hub_api::PlanPopulationTargetRequest {
                cache_id,
                registry_id,
                desired: Some(spec),
                expected_resource_version,
                idempotency_key: key.clone(),
            };
            let planned = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::CACHE_INTEGRATION_SERVICE_PLAN_SET_POPULATION_TARGET_PATH,
                    &request,
                )
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|response| PendingPlan::from_response(response, key));
            match planned {
                Ok(reviewed) => pending.set(Some(reviewed)),
                Err(detail) => error.set(Some(detail)),
            }
            busy.set(false);
        });
    };

    let apply_client = client;
    let on_apply = Callback::new(move |()| {
        let Some(reviewed) = pending.get_untracked() else {
            return;
        };
        let client = apply_client.clone();
        error.set(None);
        busy.set(true);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::PopulationTargetResponse>(
                    aos_hub_api::CACHE_INTEGRATION_SERVICE_SET_POPULATION_TARGET_PATH,
                    &reviewed.cache_plan_apply(),
                )
                .await
            {
                Ok(_) => {
                    pending.set(None);
                    completed.set(true);
                    if let Some(callback) = on_applied {
                        callback.run(());
                    }
                }
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    });

    let has_step = desired.is_some();
    view! {
        <div class="revision-card">
            <h3>"3. Proactive population"</h3>
            <PlanEffects plan=plan/>
            {has_step.then(|| if can_manage {
                view! {
                    <div class="form-actions">
                        <button
                            class="secondary-button"
                            type="button"
                            disabled=move || busy.get() || completed.get()
                            on:click=on_plan
                        >
                            {move || if completed.get() { "Population applied" } else { "Review population" }}
                        </button>
                    </div>
                }.into_any()
            } else {
                view! {
                    <p class="muted">"Read only: cache configuration permission (registry.configure) is required to apply population targets."</p>
                }.into_any()
            })}
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || completed.get().then(|| view! {
                <StatusBadge state="population target configured".to_string() positive=true/>
            })}
            {move || pending.get().map(|reviewed| view! {
                <ReviewedPlanCard
                    plan=reviewed.plan
                    applying=busy.get()
                    on_apply=on_apply
                    on_cancel=Callback::new(move |()| pending.set(None))
                />
            })}
        </div>
    }
}

#[component]
fn PlanEffects(plan: Option<aos_hub_api::TopologyPlan>) -> impl IntoView {
    match plan {
        Some(plan) => view! {
            <ul>
                {plan.effects.into_iter().map(|effect| view! { <li>{effect}</li> }).collect_view()}
            </ul>
            {(!plan.warnings.is_empty()).then(|| view! {
                <div class="warning-list">
                    {plan.warnings.into_iter().map(|warning| view! { <p>{warning}</p> }).collect_view()}
                </div>
            })}
        }
        .into_any(),
        None => view! { <p class="muted">"No change selected."</p> }.into_any(),
    }
}
