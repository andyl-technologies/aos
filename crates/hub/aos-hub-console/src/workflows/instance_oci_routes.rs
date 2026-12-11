//! Deployment-wide instance OCI route administration.
//!
//! Instance OCI routes expose registries under `<host>/<registry-slug>/<repo>`
//! and optionally serve a default registry for unnamespaced repository names.
//! Every method requires `iam.admin` at the instance root and follows the
//! reviewed plan/apply boundary.

use leptos::ev::SubmitEvent;
use leptos::prelude::*;

use crate::components::{HelpTooltip, InlineError, PlanReview, StatusBadge};
use crate::formatting::{HubAuthDraft, display_or};
use crate::mutation::{
    PendingPlan, PlanState, idempotency_key, spawn_workflow_task as spawn_local, watch_draft,
};
use crate::topology_models::{
    build_instance_oci_access_policy, instance_oci_route_ready_badge,
    plan_convert_route_to_instance_oci_route_request, plan_create_instance_oci_route_request,
    plan_delete_instance_oci_route_request, plan_update_instance_oci_route_request,
};
use crate::transport::ApiClient;

use super::access_policy::access_policy_name;

/// Renders instance-wide OCI route inventory, creation, update, deletion, and migration.
#[component]
pub(super) fn InstanceOciRoutesSection(client: ApiClient) -> impl IntoView {
    let refresh_tick = RwSignal::new(0_u64);
    let read_client = client.clone();
    let routes = LocalResource::new(move || {
        let client = read_client.clone();
        let _tick = refresh_tick.get();
        async move {
            client
                .collect_pages::<
                    aos_hub_api::ListInstanceOciRoutesRequest,
                    aos_hub_api::ListInstanceOciRoutesResponse,
                    _,
                    _,
                    _,
                >(
                    aos_hub_api::INSTANCE_SERVICE_LIST_INSTANCE_OCI_ROUTES_PATH,
                    |page_token| aos_hub_api::ListInstanceOciRoutesRequest {
                        page_size: 100,
                        page_token,
                    },
                    |response| (response.routes, response.next_page_token),
                )
                .await
        }
    });

    let on_changed = Callback::new(move |()| {
        refresh_tick.update(|tick| *tick = tick.wrapping_add(1));
    });

    let create_client = client.clone();
    let convert_client = client.clone();

    view! {
        <section class="panel resource-panel">
            <div class="section-heading">
                <div>
                    <p class="section-kicker">"Deployment-wide container distribution"</p>
                    <h2>
                        "Instance OCI routes"
                        <HelpTooltip
                            term="Instance OCI routes"
                            summary="Host-root OCI routes serve enabled registry namespaces as <host>/<registry>/<repository> and optionally map unnamespaced references to one default registry."
                        />
                    </h2>
                </div>
                <button
                    class="secondary-button"
                    type="button"
                    on:click=move |_| refresh_tick.update(|tick| *tick = tick.wrapping_add(1))
                >
                    "Refresh"
                </button>
            </div>
            <Suspense fallback=move || view! { <p class="loading-row">"Loading instance OCI routes…"</p> }>
                {move || {
                    let client = client.clone();
                    Suspend::new(async move {
                        match routes.await.as_ref() {
                            Ok(items) if items.is_empty() => view! {
                                <p class="muted">"No instance OCI routes are configured yet."</p>
                            }
                            .into_any(),
                            Ok(items) => view! {
                                <div class="binding-list">
                                    {items
                                        .iter()
                                        .cloned()
                                        .map(|route| {
                                            view! {
                                                <InstanceOciRouteCard
                                                    client=client.clone()
                                                    route=route
                                                    on_changed=on_changed
                                                />
                                            }
                                        })
                                        .collect_view()}
                                </div>
                            }
                            .into_any(),
                            Err(failure) => {
                                view! { <InlineError detail=failure.to_string()/> }.into_any()
                            }
                        }
                    })
                }}
            </Suspense>
            <CreateInstanceOciRouteForm client=create_client on_changed=on_changed/>
            <ConvertRegistryRouteForm client=convert_client on_changed=on_changed/>
        </section>
    }
}

#[component]
fn InstanceOciRouteCard(
    client: ApiClient,
    route: aos_hub_api::InstanceOciRoute,
    on_changed: Callback<()>,
) -> impl IntoView {
    let current = RwSignal::new(route.clone());
    let inspect_busy = RwSignal::new(false);
    let inspect_error = RwSignal::new(None::<String>);

    let initial_spec = route.spec.clone().unwrap_or_default();
    let (initial_kind, initial_hub) =
        extract_access_policy_draft(initial_spec.access_policy.as_ref());
    let endpoint_generation = RwSignal::new(initial_spec.endpoint_generation.to_string());
    let access_kind = RwSignal::new(initial_kind);
    let hub_principals = RwSignal::new(initial_hub.principals);
    let hub_client_classes = RwSignal::new(initial_hub.client_classes);
    let hub_allow_anonymous_metadata = RwSignal::new(initial_hub.allow_anonymous_metadata);
    let default_registry = RwSignal::new(initial_spec.default_registry);
    let enabled = RwSignal::new(initial_spec.enabled);

    let update_pending = RwSignal::new(None::<PendingPlan>);
    let update_error = RwSignal::new(None::<String>);
    let update_busy = RwSignal::new(false);
    let update_epoch = watch_draft(
        move || {
            let _ = (
                endpoint_generation.get(),
                access_kind.get(),
                hub_principals.get(),
                hub_client_classes.get(),
                hub_allow_anonymous_metadata.get(),
                default_registry.get(),
                enabled.get(),
            );
        },
        update_pending,
        update_error,
    );

    let delete_pending = RwSignal::new(None::<PendingPlan>);
    let delete_error = RwSignal::new(None::<String>);
    let delete_busy = RwSignal::new(false);

    let inspect_client = client.clone();
    let on_inspect = move |_| {
        let client = inspect_client.clone();
        let stable_id = current.get_untracked().stable_id;
        inspect_busy.set(true);
        inspect_error.set(None);
        spawn_local(async move {
            let request = aos_hub_api::GetTopologyResourceRequest { stable_id };
            match client
                .call::<
                    aos_hub_api::GetTopologyResourceRequest,
                    aos_hub_api::InstanceOciRouteResponse,
                >(
                    aos_hub_api::INSTANCE_SERVICE_GET_INSTANCE_OCI_ROUTE_PATH,
                    &request,
                )
                .await
            {
                Ok(response) => {
                    if let Some(refreshed) = response.route {
                        let spec = refreshed.spec.clone().unwrap_or_default();
                        let (kind, hub) = extract_access_policy_draft(spec.access_policy.as_ref());
                        endpoint_generation.set(spec.endpoint_generation.to_string());
                        access_kind.set(kind);
                        hub_principals.set(hub.principals);
                        hub_client_classes.set(hub.client_classes);
                        hub_allow_anonymous_metadata.set(hub.allow_anonymous_metadata);
                        default_registry.set(spec.default_registry);
                        enabled.set(spec.enabled);
                        current.set(refreshed);
                    }
                }
                Err(failure) => inspect_error.set(Some(failure.to_string())),
            }
            inspect_busy.set(false);
        });
    };

    let plan_update_client = client.clone();
    let on_plan_update = move |event: SubmitEvent| {
        event.prevent_default();
        let policy = match build_instance_oci_access_policy(
            &access_kind.get_untracked(),
            &hub_principals.get_untracked(),
            &hub_client_classes.get_untracked(),
            hub_allow_anonymous_metadata.get_untracked(),
        ) {
            Ok(policy) => policy,
            Err(detail) => {
                update_error.set(Some(detail));
                return;
            }
        };
        let key = idempotency_key("instance-oci-route-update");
        let request = match plan_update_instance_oci_route_request(
            &current.get_untracked(),
            &endpoint_generation.get_untracked(),
            policy,
            &default_registry.get_untracked(),
            enabled.get_untracked(),
            key.clone(),
        ) {
            Ok(request) => request,
            Err(detail) => {
                update_error.set(Some(detail));
                return;
            }
        };
        PlanState::from_signals(update_pending, update_error, update_busy).begin(
            plan_update_client.clone(),
            aos_hub_api::INSTANCE_SERVICE_PLAN_UPDATE_INSTANCE_OCI_ROUTE_PATH,
            request,
            key,
            Some(update_epoch),
        );
    };

    let on_apply_update = PlanState::from_signals(update_pending, update_error, update_busy)
        .apply_with_outcome::<
            aos_hub_api::ApplyTopologyPlanRequest,
            aos_hub_api::InstanceOciRouteResponse,
        >(
            client.clone(),
            aos_hub_api::INSTANCE_SERVICE_UPDATE_INSTANCE_OCI_ROUTE_PATH,
            PendingPlan::topology_apply,
            move |response| {
                update_pending.set(None);
                if let Some(updated) = response.route {
                    current.set(updated);
                }
                on_changed.run(());
            },
        );

    let plan_delete_client = client.clone();
    let on_plan_delete = move |_| {
        let key = idempotency_key("instance-oci-route-delete");
        let request =
            match plan_delete_instance_oci_route_request(&current.get_untracked(), key.clone()) {
                Ok(request) => request,
                Err(detail) => {
                    delete_error.set(Some(detail));
                    return;
                }
            };
        PlanState::from_signals(delete_pending, delete_error, delete_busy).begin(
            plan_delete_client.clone(),
            aos_hub_api::INSTANCE_SERVICE_PLAN_DELETE_INSTANCE_OCI_ROUTE_PATH,
            request,
            key,
            None,
        );
    };

    let on_apply_delete = PlanState::from_signals(delete_pending, delete_error, delete_busy)
        .apply_with_outcome::<
            aos_hub_api::ApplyDeleteTopologyResourceRequest,
            aos_hub_api::DeleteTopologyResourceResponse,
        >(
            client,
            aos_hub_api::INSTANCE_SERVICE_DELETE_INSTANCE_OCI_ROUTE_PATH,
            PendingPlan::delete_apply,
            move |_| {
                delete_pending.set(None);
                on_changed.run(());
            },
        );

    view! {
        <article class="revision-card">
            <div class="section-heading">
                <div>
                    <h3><code>{move || current.get().stable_id}</code></h3>
                    <p><code>{move || display_or(&current.get().canonical_rendered_url, "Unrendered URL")}</code></p>
                </div>
                <div class="form-actions">
                    {move || {
                        let snapshot = current.get();
                        let (label, positive) = instance_oci_route_ready_badge(&snapshot);
                        view! { <StatusBadge state=label.to_string() positive=positive/> }
                    }}
                    <button
                        class="secondary-button"
                        type="button"
                        disabled=move || inspect_busy.get()
                        on:click=on_inspect
                    >
                        {move || if inspect_busy.get() { "Inspecting…" } else { "Inspect latest" }}
                    </button>
                </div>
            </div>
            {move || {
                let snapshot = current.get();
                let spec = snapshot.spec.clone().unwrap_or_default();
                view! {
                    <div class="resource-identity">
                        <div><span>"Endpoint"</span><code>{format!("{} · generation {}", spec.endpoint_id, spec.endpoint_generation)}</code></div>
                        <div><span>"Access policy"</span><strong>{access_policy_name(spec.access_policy.as_ref())}</strong></div>
                        <div><span>"Default registry"</span><code>{display_or(&spec.default_registry, "None")}</code></div>
                        <div><span>"Version"</span><code>{display_or(&snapshot.resource_version, "0")}</code></div>
                    </div>
                }
            }}
            {move || inspect_error.get().map(|detail| view! { <InlineError detail=detail/> })}

            <details>
                <summary>"Update route settings"</summary>
                <form class="editor-form" on:submit=on_plan_update>
                    <label>
                        <span>"Endpoint generation"</span>
                        <input
                            required
                            type="number"
                            min="1"
                            prop:value=move || endpoint_generation.get()
                            on:input=move |event| endpoint_generation.set(event_target_value(&event))
                        />
                    </label>
                    <label>
                        <span>"Default registry slug (leave empty to clear)"</span>
                        <input
                            placeholder="acme/core"
                            prop:value=move || default_registry.get()
                            on:input=move |event| default_registry.set(event_target_value(&event))
                        />
                    </label>
                    <InstanceOciAccessFields
                        kind=access_kind
                        principals=hub_principals
                        client_classes=hub_client_classes
                        allow_anonymous_metadata=hub_allow_anonymous_metadata
                    />
                    <label class="checkbox-field full-field">
                        <input
                            type="checkbox"
                            prop:checked=move || enabled.get()
                            on:change=move |event| enabled.set(event_target_checked(&event))
                        />
                        <span>"Enabled"</span>
                    </label>
                    <div class="form-actions">
                        <button class="button" type="submit" disabled=move || update_busy.get()>
                            "Review route update"
                        </button>
                    </div>
                </form>
                <PlanReview
                    pending=update_pending
                    error=update_error
                    busy=update_busy
                    on_apply=on_apply_update
                />
            </details>

            <details>
                <summary>"Delete route"</summary>
                {move || {
                    let is_enabled = current
                        .get()
                        .spec
                        .as_ref()
                        .is_some_and(|spec| spec.enabled);
                    if is_enabled {
                        view! {
                            <p class="muted">"Disable this instance OCI route before planning deletion."</p>
                        }
                        .into_any()
                    } else {
                        let on_plan_delete = on_plan_delete.clone();
                        view! {
                            <div class="form-actions">
                                <button
                                    class="danger-button"
                                    type="button"
                                    disabled=move || delete_busy.get()
                                    on:click=on_plan_delete
                                >
                                    "Review route deletion"
                                </button>
                            </div>
                        }
                        .into_any()
                    }
                }}
                <PlanReview
                    pending=delete_pending
                    error=delete_error
                    busy=delete_busy
                    on_apply=on_apply_delete
                />
            </details>
        </article>
    }
}

#[component]
fn CreateInstanceOciRouteForm(client: ApiClient, on_changed: Callback<()>) -> impl IntoView {
    let stable_id = RwSignal::new(String::new());
    let endpoint_id = RwSignal::new(String::new());
    let endpoint_generation = RwSignal::new("1".to_string());
    let access_kind = RwSignal::new("public".to_string());
    let hub_principals = RwSignal::new(String::new());
    let hub_client_classes = RwSignal::new(String::new());
    let hub_allow_anonymous_metadata = RwSignal::new(false);
    let default_registry = RwSignal::new(String::new());
    let enabled = RwSignal::new(true);
    let bind_existing_reservation = RwSignal::new(false);

    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = (
                stable_id.get(),
                endpoint_id.get(),
                endpoint_generation.get(),
                access_kind.get(),
                hub_principals.get(),
                hub_client_classes.get(),
                hub_allow_anonymous_metadata.get(),
                default_registry.get(),
                enabled.get(),
                bind_existing_reservation.get(),
            );
        },
        pending,
        error,
    );

    let plan_client = client.clone();
    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();
        let policy = match build_instance_oci_access_policy(
            &access_kind.get_untracked(),
            &hub_principals.get_untracked(),
            &hub_client_classes.get_untracked(),
            hub_allow_anonymous_metadata.get_untracked(),
        ) {
            Ok(policy) => policy,
            Err(detail) => {
                error.set(Some(detail));
                return;
            }
        };
        let key = idempotency_key("instance-oci-route-create");
        let request = match plan_create_instance_oci_route_request(
            &stable_id.get_untracked(),
            &endpoint_id.get_untracked(),
            &endpoint_generation.get_untracked(),
            policy,
            &default_registry.get_untracked(),
            enabled.get_untracked(),
            bind_existing_reservation.get_untracked(),
            key.clone(),
        ) {
            Ok(request) => request,
            Err(detail) => {
                error.set(Some(detail));
                return;
            }
        };
        PlanState::from_signals(pending, error, busy).begin(
            plan_client.clone(),
            aos_hub_api::INSTANCE_SERVICE_PLAN_CREATE_INSTANCE_OCI_ROUTE_PATH,
            request,
            key,
            Some(draft_epoch),
        );
    };

    let on_apply = PlanState::from_signals(pending, error, busy)
        .apply_with_outcome::<
            aos_hub_api::ApplyTopologyPlanRequest,
            aos_hub_api::InstanceOciRouteResponse,
        >(
            client,
            aos_hub_api::INSTANCE_SERVICE_CREATE_INSTANCE_OCI_ROUTE_PATH,
            PendingPlan::topology_apply,
            move |_| {
                pending.set(None);
                stable_id.set(String::new());
                endpoint_id.set(String::new());
                endpoint_generation.set("1".to_string());
                default_registry.set(String::new());
                bind_existing_reservation.set(false);
                on_changed.run(());
            },
        );

    view! {
        <details>
            <summary>"Create instance OCI route"</summary>
            <form class="editor-form" on:submit=on_plan>
                <label>
                    <span>"Route stable ID"</span>
                    <input
                        required
                        placeholder="instance-oci-route:primary"
                        prop:value=move || stable_id.get()
                        on:input=move |event| stable_id.set(event_target_value(&event))
                    />
                </label>
                <label>
                    <span>"Endpoint stable ID"</span>
                    <input
                        required
                        placeholder="endpoint:oci-root"
                        prop:value=move || endpoint_id.get()
                        on:input=move |event| endpoint_id.set(event_target_value(&event))
                    />
                </label>
                <label>
                    <span>"Endpoint generation"</span>
                    <input
                        required
                        type="number"
                        min="1"
                        prop:value=move || endpoint_generation.get()
                        on:input=move |event| endpoint_generation.set(event_target_value(&event))
                    />
                </label>
                <label>
                    <span>"Default registry slug (optional)"</span>
                    <input
                        placeholder="acme/core"
                        prop:value=move || default_registry.get()
                        on:input=move |event| default_registry.set(event_target_value(&event))
                    />
                </label>
                <InstanceOciAccessFields
                    kind=access_kind
                    principals=hub_principals
                    client_classes=hub_client_classes
                    allow_anonymous_metadata=hub_allow_anonymous_metadata
                />
                <label class="checkbox-field">
                    <input
                        type="checkbox"
                        prop:checked=move || enabled.get()
                        on:change=move |event| enabled.set(event_target_checked(&event))
                    />
                    <span>"Enable route immediately"</span>
                </label>
                <label class="checkbox-field">
                    <input
                        type="checkbox"
                        prop:checked=move || bind_existing_reservation.get()
                        on:change=move |event| bind_existing_reservation.set(event_target_checked(&event))
                    />
                    <span>"Bind existing host-root URL reservation"</span>
                </label>
                <div class="form-actions">
                    <button class="button" type="submit" disabled=move || busy.get()>
                        "Review new instance OCI route"
                    </button>
                </div>
            </form>
            <PlanReview pending=pending error=error busy=busy on_apply=on_apply/>
        </details>
    }
}

#[component]
fn ConvertRegistryRouteForm(client: ApiClient, on_changed: Callback<()>) -> impl IntoView {
    let route_id = RwSignal::new(String::new());
    let expected_resource_version = RwSignal::new(String::new());
    let stable_id = RwSignal::new(String::new());

    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = (
                route_id.get(),
                expected_resource_version.get(),
                stable_id.get(),
            );
        },
        pending,
        error,
    );

    let plan_client = client.clone();
    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();
        let key = idempotency_key("instance-oci-route-convert");
        let request = match plan_convert_route_to_instance_oci_route_request(
            &route_id.get_untracked(),
            &expected_resource_version.get_untracked(),
            &stable_id.get_untracked(),
            key.clone(),
        ) {
            Ok(request) => request,
            Err(detail) => {
                error.set(Some(detail));
                return;
            }
        };
        PlanState::from_signals(pending, error, busy).begin(
            plan_client.clone(),
            aos_hub_api::INSTANCE_SERVICE_PLAN_CONVERT_ROUTE_TO_INSTANCE_OCI_ROUTE_PATH,
            request,
            key,
            Some(draft_epoch),
        );
    };

    let on_apply = PlanState::from_signals(pending, error, busy)
        .apply_with_outcome::<
            aos_hub_api::ApplyTopologyPlanRequest,
            aos_hub_api::InstanceOciRouteResponse,
        >(
            client,
            aos_hub_api::INSTANCE_SERVICE_CONVERT_ROUTE_TO_INSTANCE_OCI_ROUTE_PATH,
            PendingPlan::topology_apply,
            move |_| {
                pending.set(None);
                route_id.set(String::new());
                expected_resource_version.set(String::new());
                stable_id.set(String::new());
                on_changed.run(());
            },
        );

    view! {
        <details>
            <summary>"Convert registry OCI route in place"</summary>
            <p class="muted">"Converts an existing host-root hub-proxy OCI-only registry route into an instance OCI route while preserving its URL reservation."</p>
            <form class="editor-form" on:submit=on_plan>
                <label>
                    <span>"Existing registry route ID"</span>
                    <input
                        required
                        placeholder="route:oci-root"
                        prop:value=move || route_id.get()
                        on:input=move |event| route_id.set(event_target_value(&event))
                    />
                </label>
                <label>
                    <span>"Route resource version"</span>
                    <input
                        required
                        type="number"
                        min="1"
                        prop:value=move || expected_resource_version.get()
                        on:input=move |event| expected_resource_version.set(event_target_value(&event))
                    />
                </label>
                <label class="full-field">
                    <span>"New instance OCI route stable ID (optional)"</span>
                    <input
                        placeholder="Generated automatically when left empty"
                        prop:value=move || stable_id.get()
                        on:input=move |event| stable_id.set(event_target_value(&event))
                    />
                </label>
                <div class="form-actions">
                    <button class="button" type="submit" disabled=move || busy.get()>
                        "Review route conversion"
                    </button>
                </div>
            </form>
            <PlanReview pending=pending error=error busy=busy on_apply=on_apply/>
        </details>
    }
}

#[component]
fn InstanceOciAccessFields(
    kind: RwSignal<String>,
    principals: RwSignal<String>,
    client_classes: RwSignal<String>,
    allow_anonymous_metadata: RwSignal<bool>,
) -> impl IntoView {
    view! {
        <label>
            <span>"Access policy"</span>
            <select
                prop:value=move || kind.get()
                on:change=move |event| kind.set(event_target_value(&event))
            >
                <option value="public">"Public"</option>
                <option value="hub-auth">"AOS Hub authentication"</option>
            </select>
        </label>
        {move || {
            (kind.get() == "hub-auth").then(|| {
                view! {
                    <label class="full-field">
                        <span>"Allowed principals (one per line; empty uses role grants)"</span>
                        <textarea
                            prop:value=move || principals.get()
                            on:input=move |event| principals.set(event_target_value(&event))
                        ></textarea>
                    </label>
                    <label class="full-field">
                        <span>"Allowed client classes (one per line)"</span>
                        <textarea
                            prop:value=move || client_classes.get()
                            on:input=move |event| client_classes.set(event_target_value(&event))
                        ></textarea>
                    </label>
                    <label class="checkbox-field full-field">
                        <input
                            type="checkbox"
                            prop:checked=move || allow_anonymous_metadata.get()
                            on:change=move |event| {
                                allow_anonymous_metadata.set(event_target_checked(&event))
                            }
                        />
                        <span>"Allow anonymous metadata reads"</span>
                    </label>
                }
            })
        }}
    }
}

fn extract_access_policy_draft(
    policy: Option<&aos_hub_api::DeliveryAccessPolicy>,
) -> (String, HubAuthDraft) {
    use aos_hub_api::delivery_access_policy::Policy;

    match policy.and_then(|value| value.policy.as_ref()) {
        Some(Policy::HubAuth(value)) => ("hub-auth".to_string(), HubAuthDraft::from_policy(value)),
        _ => (
            "public".to_string(),
            HubAuthDraft {
                principals: String::new(),
                client_classes: String::new(),
                allow_anonymous_metadata: false,
            },
        ),
    }
}
