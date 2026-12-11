//! Registry-derived cache retention subscription workflows.
//!
//! Subscriptions turn selected signed registry releases into GC roots. They
//! remain independent from consumer publication and proactive population.

use crate::formatting::display_or;
use crate::mutation::spawn_workflow_task as spawn_local;
use leptos::ev::SubmitEvent;
use leptos::prelude::*;

use crate::cache_models::{
    RetentionDraft, format_removal_grace, operation_failure_message, parse_retention_spec,
    retention_refresh_is_positive, summarize_retention_spec,
};
use crate::components::{HelpTooltip, InlineError, ReviewedPlanCard, StatusBadge};
use crate::mutation::{PendingPlan, idempotency_key, watch_draft};
use crate::transport::ApiClient;

use super::cache_manual_roots::ManualRetentionRoots;
use super::cache_retention_refresh::RefreshAllRetention;
use super::cache_root_reasons::RetentionReasons;

#[derive(Clone, Copy)]
struct RetentionFields {
    registry_id: RwSignal<String>,
    current_catalog: RwSignal<bool>,
    all_channels: RwSignal<bool>,
    channels: RwSignal<String>,
    recent_count: RwSignal<String>,
    recent_prereleases: RwSignal<bool>,
    release_tags: RwSignal<String>,
    semver: RwSignal<String>,
    semver_prereleases: RwSignal<bool>,
    all_releases: RwSignal<bool>,
    removal_grace: RwSignal<String>,
    expected_version: RwSignal<String>,
}

impl RetentionFields {
    fn new() -> Self {
        Self {
            registry_id: RwSignal::new(String::new()),
            current_catalog: RwSignal::new(true),
            all_channels: RwSignal::new(false),
            channels: RwSignal::new(String::new()),
            recent_count: RwSignal::new("5".to_string()),
            recent_prereleases: RwSignal::new(false),
            release_tags: RwSignal::new(String::new()),
            semver: RwSignal::new(String::new()),
            semver_prereleases: RwSignal::new(false),
            all_releases: RwSignal::new(false),
            removal_grace: RwSignal::new("86400".to_string()),
            expected_version: RwSignal::new(String::new()),
        }
    }

    fn from_subscription(subscription: &aos_hub_api::RetentionSubscription) -> Self {
        let desired = subscription.desired.clone().unwrap_or_default();
        let selector = desired.selector.unwrap_or_default();
        let channels = selector.channel_targets.unwrap_or_default();
        let recent = selector.recent_releases.unwrap_or_default();
        let semver = selector.semver.unwrap_or_default();
        Self {
            registry_id: RwSignal::new(subscription.registry_id.clone()),
            current_catalog: RwSignal::new(selector.current_catalog),
            all_channels: RwSignal::new(channels.all),
            channels: RwSignal::new(if channels.all {
                String::new()
            } else {
                channels.names.join(", ")
            }),
            recent_count: RwSignal::new(
                (recent.count > 0)
                    .then(|| recent.count.to_string())
                    .unwrap_or_default(),
            ),
            recent_prereleases: RwSignal::new(recent.include_prereleases),
            release_tags: RwSignal::new(selector.release_tags.join(", ")),
            semver: RwSignal::new(semver.requirement),
            semver_prereleases: RwSignal::new(semver.include_prereleases),
            all_releases: RwSignal::new(selector.all_releases),
            removal_grace: RwSignal::new(desired.removal_grace_seconds.to_string()),
            expected_version: RwSignal::new(subscription.resource_version.clone()),
        }
    }

    fn desired(self) -> Result<aos_hub_api::RetentionSubscriptionSpec, String> {
        let channels_val = self.channels.get_untracked();
        let recent_val = self.recent_count.get_untracked();
        let tags_val = self.release_tags.get_untracked();
        let semver_val = self.semver.get_untracked();
        let grace_val = self.removal_grace.get_untracked();
        parse_retention_spec(&RetentionDraft {
            current_catalog: self.current_catalog.get_untracked(),
            all_channels: self.all_channels.get_untracked(),
            channels: &channels_val,
            recent_count: &recent_val,
            recent_prereleases: self.recent_prereleases.get_untracked(),
            release_tags: &tags_val,
            semver: &semver_val,
            semver_prereleases: self.semver_prereleases.get_untracked(),
            all_releases: self.all_releases.get_untracked(),
            removal_grace: &grace_val,
        })
    }
}

/// Renders retention subscription inventory and the reviewed set editor.
#[component]
pub(super) fn CacheRetentionWorkflow(client: ApiClient, cache_id: String) -> impl IntoView {
    let can_manage = client.allows("cache.retention.manage");
    let read_client = client.clone();
    let read_cache = cache_id.clone();
    let subscriptions = LocalResource::new(move || {
        let client = read_client.clone();
        let cache_id = read_cache.clone();
        async move {
            client
                .collect_pages::<_, aos_hub_api::ListRetentionSubscriptionsResponse, _, _, _>(
                    aos_hub_api::CACHE_INTEGRATION_SERVICE_LIST_RETENTION_SUBSCRIPTIONS_PATH,
                    move |page_token| aos_hub_api::ListRetentionSubscriptionsRequest {
                        cache_id: cache_id.clone(),
                        page_size: 100,
                        page_token,
                    },
                    |response| (response.subscriptions, response.next_page_token),
                )
                .await
        }
    });
    let view_client = client.clone();
    let view_cache = cache_id.clone();
    let manage_client = client.clone();
    let manage_cache = cache_id.clone();
    let manual_client = client.clone();
    let manual_cache = cache_id.clone();

    view! {
        <div class="workflow-stack">
            <section class="panel resource-panel">
                <div class="section-heading">
                    <div>
                        <p class="section-kicker">"Registry-derived GC roots"</p>
                        <h2>"Retention subscriptions"<HelpTooltip term="Retention subscriptions" summary="Retain signed catalogs, channels, releases, tags, or semantic-version ranges without changing client cache publication. Subscription roots are inherited from registry metadata; manual roots below supplement them for local recovery or incident control."/></h2>
                    </div>
                </div>
                {(!can_manage).then(|| view! {
                    <p class="muted">"Read only: cache retention management permission (cache.retention.manage) is required to edit or refresh subscriptions."</p>
                })}
                <Suspense fallback=move || view! { <p class="loading-row">"Loading subscriptions…"</p> }>
                    {move || {
                        let client = view_client.clone();
                        let cache_id = view_cache.clone();
                        Suspend::new(async move {
                            match subscriptions.await.as_ref() {
                                Ok(subscriptions) if subscriptions.is_empty() => view! {
                                    <div class="empty-state"><h3>"No registry retention subscriptions"</h3><p>"Create a subscription to inherit roots from a registry's signed catalogs, channels, or releases."</p></div>
                                }
                                .into_any(),
                                Ok(subscriptions) => view! {
                                    <div class="binding-list">
                                        {subscriptions.iter().cloned().map(|subscription| view! {
                                            <SubscriptionSummary
                                                client=client.clone()
                                                cache_id=cache_id.clone()
                                                subscription=subscription
                                                can_manage=can_manage
                                            />
                                        }).collect_view()}
                                    </div>
                                }
                                .into_any(),
                                Err(failure) => view! {
                                    <InlineError detail=failure.to_string()/>
                                }
                                .into_any(),
                            }
                        })
                    }}
                </Suspense>
            </section>
            {can_manage.then(|| view! {
                <details class="panel advanced-controls"><summary>"Add a retention subscription"</summary>
                    <RetentionEditor client=manage_client.clone() cache_id=manage_cache.clone()/>
                </details>
                <details class="panel advanced-controls"><summary>"Refresh all subscriptions"</summary>
                    <RefreshAllRetention client=manage_client cache_id=manage_cache/>
                </details>
            })}
            <details class="panel advanced-controls"><summary>"Manual roots and leases"</summary>
                <ManualRetentionRoots client=manual_client cache_id=manual_cache/>
            </details>
            <details class="panel advanced-controls"><summary>"Inspect why an object is retained"</summary>
                <RetentionReasons client=client cache_id=cache_id/>
            </details>
        </div>
    }
}

#[component]
fn SubscriptionSummary(
    client: ApiClient,
    cache_id: String,
    subscription: aos_hub_api::RetentionSubscription,
    can_manage: bool,
) -> impl IntoView {
    let edit_subscription = subscription.clone();
    let registry_id = subscription.registry_id.clone();
    let version = subscription.resource_version.clone();
    let positive = retention_refresh_is_positive(&subscription.refresh_state);
    let selector_rules = summarize_retention_spec(subscription.desired.as_ref());
    let removal_grace = subscription
        .desired
        .as_ref()
        .map(|spec| format_removal_grace(spec.removal_grace_seconds))
        .unwrap_or_else(|| "not configured".to_string());

    view! {
        <article class="revision-card">
            <div class="compact-list-row">
                <div>
                    <strong>{subscription.registry_id}</strong>
                    <code>{subscription.subscription_id}</code>
                </div>
                <StatusBadge
                    state=display_or(&subscription.refresh_state, "not refreshed")
                    positive=positive
                />
            </div>
            <div class="resource-identity">
                <div>
                    <span>"Retention rules"</span>
                    <strong>{if selector_rules.is_empty() { "None".to_string() } else { selector_rules.join(" · ") }}</strong>
                </div>
                <div><span>"Removal grace"</span><strong>{removal_grace}</strong></div>
                <div><span>"Policy version"</span><strong>{subscription.policy_version}</strong></div>
                <div><span>"Resource version"</span><code>{subscription.resource_version}</code></div>
                <div><span>"Refresh operation"</span><code>{display_or(&subscription.current_refresh_id, "none")}</code></div>
            </div>
            {can_manage.then(|| view! { <div class="form-actions">
                <SubscriptionAction
                    client=client.clone()
                    cache_id=cache_id.clone()
                    registry_id=registry_id.clone()
                    version=version.clone()
                    action=SubscriptionActionKind::Refresh
                />
                <SubscriptionAction
                    client=client.clone()
                    cache_id=cache_id.clone()
                    registry_id=registry_id.clone()
                    version=version.clone()
                    action=SubscriptionActionKind::Delete
                />
            </div>
            <details>
                <summary>"Edit this subscription"</summary>
                <RetentionEditor
                    client=client.clone()
                    cache_id=cache_id.clone()
                    initial=edit_subscription
                />
            </details> })}
        </article>
    }
}

#[derive(Clone, Copy)]
enum SubscriptionActionKind {
    Refresh,
    Delete,
}

impl SubscriptionActionKind {
    fn label(self) -> &'static str {
        match self {
            Self::Refresh => "Review refresh",
            Self::Delete => "Review deletion",
        }
    }

    fn button_class(self) -> &'static str {
        match self {
            Self::Refresh => "table-action",
            Self::Delete => "danger-button",
        }
    }
}

#[component]
fn SubscriptionAction(
    client: ApiClient,
    cache_id: String,
    registry_id: String,
    version: String,
    action: SubscriptionActionKind,
) -> impl IntoView {
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let plan_client = client.clone();
    let on_plan = move |_| {
        let key = idempotency_key(match action {
            SubscriptionActionKind::Refresh => "retention-refresh",
            SubscriptionActionKind::Delete => "retention-delete",
        });
        error.set(None);
        pending.set(None);
        busy.set(true);
        let client = plan_client.clone();
        let cache_id = cache_id.clone();
        let registry_id = registry_id.clone();
        let version = version.clone();
        spawn_local(async move {
            let response = match action {
                SubscriptionActionKind::Refresh => {
                    client
                        .call::<_, aos_hub_api::TopologyPlanResponse>(
                            aos_hub_api::CACHE_INTEGRATION_SERVICE_PLAN_REFRESH_RETENTION_SUBSCRIPTION_PATH,
                            &aos_hub_api::PlanRefreshRetentionSubscriptionRequest {
                                cache_id,
                                registry_id,
                                expected_resource_version: version,
                                idempotency_key: key.clone(),
                            },
                        )
                        .await
                }
                SubscriptionActionKind::Delete => {
                    client
                        .call::<_, aos_hub_api::TopologyPlanResponse>(
                            aos_hub_api::CACHE_INTEGRATION_SERVICE_PLAN_DELETE_RETENTION_SUBSCRIPTION_PATH,
                            &aos_hub_api::PlanDeleteRetentionSubscriptionRequest {
                                cache_id,
                                registry_id,
                                expected_resource_version: version,
                                idempotency_key: key.clone(),
                            },
                        )
                        .await
                }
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
        error.set(None);
        busy.set(true);
        spawn_local(async move {
            match action {
                SubscriptionActionKind::Refresh => {
                    match client
                        .call::<_, aos_hub_api::OperationResponse>(
                            aos_hub_api::CACHE_INTEGRATION_SERVICE_REFRESH_RETENTION_SUBSCRIPTION_PATH,
                            &reviewed.topology_apply(),
                        )
                        .await
                    {
                        Ok(response) => {
                            if let Some(detail) =
                                operation_failure_message(&response, "Retention refresh")
                            {
                                pending.set(None);
                                error.set(Some(detail));
                            } else {
                                crate::app::refresh();
                            }
                        }
                        Err(failure) => error.set(Some(failure.to_string())),
                    }
                }
                SubscriptionActionKind::Delete => {
                    match client
                        .call::<_, aos_hub_api::DeleteTopologyResourceResponse>(
                            aos_hub_api::CACHE_INTEGRATION_SERVICE_DELETE_RETENTION_SUBSCRIPTION_PATH,
                            &reviewed.cache_plan_apply(),
                        )
                        .await
                    {
                        Ok(_) => crate::app::refresh(),
                        Err(failure) => error.set(Some(failure.to_string())),
                    }
                }
            }
            busy.set(false);
        });
    });

    view! {
        <div class="subworkflow">
            <button
                class=action.button_class()
                type="button"
                disabled=move || busy.get()
                on:click=on_plan
            >
                {action.label()}
            </button>
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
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
fn RetentionEditor(
    client: ApiClient,
    cache_id: String,
    #[prop(optional)] initial: Option<aos_hub_api::RetentionSubscription>,
) -> impl IntoView {
    let editing = initial.is_some();
    let registry_client = client.clone();
    let registries = LocalResource::new(move || {
        let client = registry_client.clone();
        async move {
            // Existing subscriptions retain their exact registry; only creation
            // needs the selectable inventory.
            if editing {
                return Ok(Vec::new());
            }
            client
                .collect_pages::<_, aos_hub_api::ListRegistriesResponse, _, _, _>(
                    aos_hub_api::REGISTRY_SERVICE_LIST_REGISTRIES_PATH,
                    |page_token| aos_hub_api::ListRegistriesRequest {
                        page_size: 100,
                        page_token,
                    },
                    |response| (response.registries, response.next_page_token),
                )
                .await
        }
    });
    let fields = initial
        .as_ref()
        .map(RetentionFields::from_subscription)
        .unwrap_or_else(RetentionFields::new);
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = (
                fields.registry_id.get(),
                fields.current_catalog.get(),
                fields.all_channels.get(),
                fields.channels.get(),
                fields.recent_count.get(),
                fields.recent_prereleases.get(),
                fields.release_tags.get(),
                fields.semver.get(),
                fields.semver_prereleases.get(),
                fields.all_releases.get(),
                fields.removal_grace.get(),
                fields.expected_version.get(),
            );
        },
        pending,
        error,
    );
    let plan_client = client.clone();
    let on_submit = move |event: SubmitEvent| {
        event.prevent_default();
        pending.set(None);
        let desired = match fields.desired() {
            Ok(desired) => desired,
            Err(detail) => {
                error.set(Some(detail));
                return;
            }
        };
        let registry_id = fields.registry_id.get_untracked().trim().to_string();
        if registry_id.is_empty() {
            error.set(Some("Choose a registry".to_string()));
            return;
        }
        let key = idempotency_key("retention-set");
        let request = aos_hub_api::PlanRetentionSubscriptionRequest {
            cache_id: cache_id.clone(),
            registry_id,
            desired: Some(desired),
            expected_resource_version: fields.expected_version.get_untracked().trim().to_string(),
            idempotency_key: key.clone(),
        };
        error.set(None);
        pending.set(None);
        busy.set(true);
        let client = plan_client.clone();
        let planned_epoch = draft_epoch.get_untracked();
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::CACHE_INTEGRATION_SERVICE_PLAN_SET_RETENTION_SUBSCRIPTION_PATH,
                    &request,
                )
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|response| PendingPlan::from_response(response, key));
            match result {
                Ok(reviewed) if draft_epoch.get_untracked() == planned_epoch => {
                    pending.set(Some(reviewed));
                }
                Ok(_) => {}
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
                .call::<_, aos_hub_api::RetentionSubscriptionResponse>(
                    aos_hub_api::CACHE_INTEGRATION_SERVICE_SET_RETENTION_SUBSCRIPTION_PATH,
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
        <section class="panel resource-panel">
            <div class="section-heading">
                <div><p class="section-kicker">"Signed release selectors"</p><h2>{if editing { "Edit subscription" } else { "Create subscription" }}</h2></div>
            </div>
            <form class="editor-form" on:submit=on_submit>
                <Suspense fallback=move || view! { <p class="loading-row">"Loading accessible registries…"</p> }>
                    {move || Suspend::new(async move {
                        match registries.await.as_ref() {
                            Ok(registries) => {
                                let selected = fields.registry_id.get_untracked();
                                let missing = editing && !registries.iter().any(|registry| registry.stable_id == selected);
                                view! { <label><span>"Registry"</span>
                                    <select required disabled=editing prop:value=move || fields.registry_id.get() on:change=move |event| fields.registry_id.set(event_target_value(&event))>
                                        <option value="">"Choose a registry…"</option>
                                        {missing.then(|| view! { <option value=selected.clone()>{selected.clone()}</option> })}
                                        {registries.iter().map(|registry| view! { <option value=registry.stable_id.clone()>{registry.slug.clone()}</option> }).collect_view()}
                                    </select>
                                    <small>"Retention uses this registry's signed release metadata. Client cache ordering stays unchanged."</small>
                                </label> }.into_any()
                            }
                            Err(failure) => view! { <InlineError detail=failure.to_string()/> }.into_any(),
                        }
                    })}
                </Suspense>
                {editing.then(|| view! { <div class="compact-list-row"><span>"Subscription version"</span><code>{move || fields.expected_version.get()}</code></div> })}
                <label class="checkbox-row">
                    <input
                        type="checkbox"
                        prop:checked=move || fields.current_catalog.get()
                        on:change=move |event| fields.current_catalog.set(event_target_checked(&event))
                    />
                    <span>"Current signed catalog"</span>
                </label>
                <label class="checkbox-row">
                    <input
                        type="checkbox"
                        prop:checked=move || fields.all_channels.get()
                        on:change=move |event| {
                            let checked = event_target_checked(&event);
                            fields.all_channels.set(checked);
                            if checked {
                                fields.channels.set(String::new());
                            }
                        }
                    />
                    <span>"All channels"</span>
                </label>
                <label>
                    <span>"Channel names (comma-separated)"</span>
                    <input
                        disabled=move || fields.all_channels.get()
                        prop:value=move || fields.channels.get()
                        on:input=move |event| fields.channels.set(event_target_value(&event))
                    />
                    <small>"Mutually exclusive with All channels."</small>
                </label>
                <label>
                    <span>"Recent releases (1–100)"</span>
                    <input
                        type="number"
                        min="1"
                        max="100"
                        prop:value=move || fields.recent_count.get()
                        on:input=move |event| fields.recent_count.set(event_target_value(&event))
                    />
                </label>
                <label class="checkbox-row">
                    <input
                        type="checkbox"
                        disabled=move || fields.recent_count.get().trim().is_empty()
                        prop:checked=move || fields.recent_prereleases.get()
                        on:change=move |event| fields.recent_prereleases.set(event_target_checked(&event))
                    />
                    <span>"Include recent prereleases"</span>
                </label>
                <label><span>"Release tags (comma-separated)"</span><input prop:value=move || fields.release_tags.get() on:input=move |event| fields.release_tags.set(event_target_value(&event))/></label>
                <label><span>"Semantic-version requirement"</span><input placeholder=">=1.0, <2.0" prop:value=move || fields.semver.get() on:input=move |event| fields.semver.set(event_target_value(&event))/></label>
                <label class="checkbox-row">
                    <input
                        type="checkbox"
                        disabled=move || fields.semver.get().trim().is_empty()
                        prop:checked=move || fields.semver_prereleases.get()
                        on:change=move |event| fields.semver_prereleases.set(event_target_checked(&event))
                    />
                    <span>"Include matching prereleases"</span>
                </label>
                <label class="checkbox-row">
                    <input
                        type="checkbox"
                        prop:checked=move || fields.all_releases.get()
                        on:change=move |event| fields.all_releases.set(event_target_checked(&event))
                    />
                    <span>"Retain all releases"</span>
                </label>
                <label>
                    <span>"Removal grace (seconds)"</span>
                    <input
                        type="number"
                        min="0"
                        required
                        prop:value=move || fields.removal_grace.get()
                        on:input=move |event| fields.removal_grace.set(event_target_value(&event))
                    />
                </label>
                <div class="form-actions"><button class="secondary-button" type="submit" disabled=move || busy.get()>"Review subscription"</button></div>
            </form>
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || pending.get().map(|reviewed| view! {
                <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/>
            })}
        </section>
    }
}
