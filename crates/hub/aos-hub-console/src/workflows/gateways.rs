//! Storage-gateway inventory and lifecycle workflows.
//!
//! Gateways bind one binding to an exact delivery-endpoint generation.
//! Inventory follows the API's binding-scoped read model so operators can see
//! which storage origin each direct-delivery path exposes.

use crate::mutation::spawn_workflow_task as spawn_local;
use leptos::ev::SubmitEvent;
use leptos::prelude::*;

use crate::components::{HelpTooltip, InlineError, ReviewedPlanCard, StatusBadge};
use crate::mutation::{PendingPlan, idempotency_key, watch_draft};
use crate::transport::ApiClient;
use aos_hub_ui::{ConsoleRoute, ConsoleScope, owner_controls_visible};

use super::access_policy::{
    AccessPolicyFields, AccessPolicySignals, access_policy_name, canonical_path, required,
};
use super::instance_settings::InstanceSettingsWorkflow;
use super::network_policies::{GrantPinResolutionsSection, PinImpactsList};
use super::organization_scope::organization_authorization_scope;

/// Renders storage-gateway workflows and delegates unrelated pages onward.
#[component]
pub(super) fn GatewayWorkflow(route: ConsoleRoute, client: ApiClient) -> impl IntoView {
    match (&route.scope, route.page.key) {
        (ConsoleScope::Instance, "gateways") => view! {
            <Gateways client=client scope=GatewayScope::Instance creation_only=false/>
        }
        .into_any(),
        (ConsoleScope::Instance, "gateways-new") => view! {
            <Gateways client=client scope=GatewayScope::Instance creation_only=true/>
        }
        .into_any(),
        (ConsoleScope::Organization { slug }, "gateways") => view! {
            <OrganizationGateways client=client organization=slug.clone() creation_only=false/>
        }
        .into_any(),
        (ConsoleScope::Organization { slug }, "gateways-new") => view! {
            <OrganizationGateways client=client organization=slug.clone() creation_only=true/>
        }
        .into_any(),
        _ => view! { <InstanceSettingsWorkflow route=route client=client/> }.into_any(),
    }
}

#[derive(Clone, Debug)]
enum GatewayScope {
    Instance,
    Organization {
        slug: String,
        owner_scope_key: String,
    },
}

impl GatewayScope {
    fn owner_scope_key(&self) -> String {
        match self {
            Self::Instance => "instance".to_string(),
            Self::Organization {
                owner_scope_key, ..
            } => owner_scope_key.clone(),
        }
    }

    fn inventory_path(&self) -> String {
        match self {
            Self::Instance => "/-/instance/gateways".to_string(),
            Self::Organization { slug, .. } => format!("/-/org/{slug}/gateways"),
        }
    }
}

#[derive(Clone, Debug)]
struct GatewayInventory {
    binding_name: String,
    gateways: Vec<aos_hub_api::Gateway>,
}

#[derive(Clone, Debug)]
struct GatewayCreateChoices {
    bindings: Vec<aos_hub_api::Binding>,
    endpoints: Vec<aos_hub_api::Endpoint>,
    boundaries: Vec<aos_hub_api::NetworkPolicy>,
}

#[component]
fn OrganizationGateways(
    client: ApiClient,
    organization: String,
    creation_only: bool,
) -> impl IntoView {
    let resolve_client = client.clone();
    let resolve_slug = organization.clone();
    let scope = LocalResource::new(move || {
        let client = resolve_client.clone();
        let slug = resolve_slug.clone();
        async move { organization_authorization_scope(&client, slug).await }
    });

    view! {
        <Suspense fallback=move || view! { <p class="loading-row">"Resolving organization scope…"</p> }>
            {move || {
                let client = client.clone();
                let slug = organization.clone();
                Suspend::new(async move {
                    match scope.await.as_ref() {
                        Ok(owner_scope_key) => view! {
                            <Gateways
                                client=client
                                scope=GatewayScope::Organization {
                                    slug,
                                    owner_scope_key: owner_scope_key.clone(),
                                }
                                creation_only=creation_only
                            />
                        }
                        .into_any(),
                        Err(detail) => view! { <InlineError detail=detail.clone()/> }.into_any(),
                    }
                })
            }}
        </Suspense>
    }
}

#[component]
fn Gateways(client: ApiClient, scope: GatewayScope, creation_only: bool) -> impl IntoView {
    let refresh_tick = RwSignal::new(0_u64);
    let inventory_client = client.clone();
    let inventory_scope = scope.clone();
    let inventory = LocalResource::new(move || {
        let client = inventory_client.clone();
        let scope = inventory_scope.clone();
        let _tick = refresh_tick.get();
        async move { load_gateway_inventory(&client, &scope).await }
    });
    let view_client = client.clone();
    let consumer_scope_key = scope.owner_scope_key();
    let create_scope = scope;
    let create_href = match (&create_scope, client.allows("gateway.manage")) {
        (GatewayScope::Organization { slug, .. }, true) => {
            Some(format!("/-/org/{slug}/gateways/new"))
        }
        (GatewayScope::Instance, true) => Some("/-/instance/gateways/new".to_string()),
        _ => None,
    };

    view! {
        <div class="workflow-stack">
            {(!creation_only).then(|| view! { <section class="panel resource-panel">
                <div class="section-heading">
                    <div>
                        <p class="section-kicker">"Direct storage delivery"</p>
                        <div class="section-title">
                            <h2>"Gateways"</h2>
                            <HelpTooltip term="Gateways" summary="Each gateway exposes one binding through an exact endpoint generation and access policy."/>
                        </div>
                    </div>
                    <div class="form-actions">
                        <button
                            class="secondary-button"
                            type="button"
                            on:click=move |_| refresh_tick.update(|tick| *tick = tick.wrapping_add(1))
                        >
                            "Refresh"
                        </button>
                        {create_href.map(|href| view! { <a class="button" href=href>"Create gateway"</a> })}
                    </div>
                </div>
                <Suspense fallback=move || view! { <p class="loading-row">"Loading gateways…"</p> }>
                    {move || {
                        let client = view_client.clone();
                        let consumer_scope_key = consumer_scope_key.clone();
                        Suspend::new(async move {
                            match inventory.await.as_ref() {
                                Ok(groups) if groups.iter().all(|group| group.gateways.is_empty()) => {
                                    view! { <p class="muted">"No gateways in this scope."</p> }.into_any()
                                }
                                Ok(groups) => view! {
                                    <div class="binding-list">
                                        {groups.iter().cloned().map(|group| view! {
                            <GatewayBindingGroup client=client.clone() inventory=group consumer_scope_key=consumer_scope_key.clone()/>
                                        }).collect_view()}
                                    </div>
                                }.into_any(),
                                Err(detail) => view! { <InlineError detail=detail.clone()/> }.into_any(),
                            }
                        })
                    }}
                </Suspense>
            </section> })}
            {creation_only.then(|| view! { <GatewayCreate client=client scope=create_scope/> })}
        </div>
    }
}

async fn load_gateway_inventory(
    client: &ApiClient,
    scope: &GatewayScope,
) -> Result<Vec<GatewayInventory>, String> {
    let owner_scope_key = scope.owner_scope_key();
    let gateways = client
        .collect_pages::<_, aos_hub_api::ListGatewaysResponse, _, _, _>(
            aos_hub_api::DELIVERY_SERVICE_LIST_GATEWAYS_PATH,
            move |page_token| aos_hub_api::ListGatewaysRequest {
                binding: None,
                page_size: 100,
                page_token,
                owner_scope_key: owner_scope_key.clone(),
                include_granted: true,
            },
            |response| (response.gateways, response.next_page_token),
        )
        .await
        .map_err(|failure| failure.to_string())?;

    let mut inventory: Vec<GatewayInventory> = Vec::new();
    for gateway in gateways {
        let binding_name = gateway
            .desired
            .as_ref()
            .map(|desired| desired.binding_id.clone())
            .unwrap_or_else(|| "unknown".to_owned());
        if let Some(group) = inventory
            .iter_mut()
            .find(|group| group.binding_name == binding_name)
        {
            group.gateways.push(gateway);
        } else {
            inventory.push(GatewayInventory {
                binding_name,
                gateways: vec![gateway],
            });
        }
    }
    inventory.sort_by(|left, right| left.binding_name.cmp(&right.binding_name));
    Ok(inventory)
}

#[component]
fn GatewayBindingGroup(
    client: ApiClient,
    inventory: GatewayInventory,
    consumer_scope_key: String,
) -> impl IntoView {
    view! {
        <section class="subworkflow">
            <div class="section-heading compact-heading">
                <div>
                    <span>"Binding"</span>
                    <code>{inventory.binding_name}</code>
                </div>
            </div>
            <div class="binding-list">
                {inventory.gateways.into_iter().map(|gateway| view! {
                    <GatewayCard client=client.clone() gateway=gateway consumer_scope_key=consumer_scope_key.clone()/>
                }).collect_view()}
            </div>
        </section>
    }
}

#[component]
fn GatewayCreate(client: ApiClient, scope: GatewayScope) -> impl IntoView {
    let choices_client = client.clone();
    let choices_scope = scope.clone();
    let choices = LocalResource::new(move || {
        let client = choices_client.clone();
        let scope = choices_scope.clone();
        async move { load_gateway_create_choices(&client, &scope).await }
    });

    view! {
        <Suspense fallback=move || view! { <section class="panel editor-panel"><p class="loading-row">"Loading bindings and endpoints…"</p></section> }>
            {move || {
                let client = client.clone();
                let scope = scope.clone();
                Suspend::new(async move {
                    match choices.await.as_ref() {
                        Ok(choices) => view! { <GatewayCreateForm client=client scope=scope choices=choices.clone()/> }.into_any(),
                        Err(detail) => view! { <section class="panel editor-panel"><InlineError detail=detail.clone()/></section> }.into_any(),
                    }
                })
            }}
        </Suspense>
    }
}

async fn load_gateway_create_choices(
    client: &ApiClient,
    scope: &GatewayScope,
) -> Result<GatewayCreateChoices, String> {
    let owner_scope_key = scope.owner_scope_key();
    let can_read_bindings = client.allows("binding.read");
    let can_read_endpoints = client.allows("endpoint.read");
    let can_read_boundaries = client.allows("network_policy.read");
    let binding_scope = owner_scope_key.clone();
    let bindings = async {
        if !can_read_bindings {
            return Ok(Vec::new());
        }
        client
            .collect_pages::<_, aos_hub_api::ListBindingsResponse, _, _, _>(
                aos_hub_api::BINDING_SERVICE_LIST_BINDINGS_PATH,
                move |page_token| aos_hub_api::ListBindingsRequest {
                    owner_scope_key: binding_scope.clone(),
                    page_size: 100,
                    page_token,
                    include_granted: true,
                },
                |response| (response.bindings, response.next_page_token),
            )
            .await
    };
    let endpoint_scope = owner_scope_key.clone();
    let endpoints = async {
        if !can_read_endpoints {
            return Ok(Vec::new());
        }
        client
            .collect_pages::<_, aos_hub_api::ListEndpointsResponse, _, _, _>(
                aos_hub_api::DELIVERY_SERVICE_LIST_ENDPOINTS_PATH,
                move |page_token| aos_hub_api::ListTopologyResourcesRequest {
                    owner_scope_key: endpoint_scope.clone(),
                    page_size: 100,
                    page_token,
                    include_granted: true,
                },
                |response| (response.endpoints, response.next_page_token),
            )
            .await
    };
    let boundaries = async {
        if !can_read_boundaries {
            return Ok(Vec::new());
        }
        client
            .collect_pages::<_, aos_hub_api::ListNetworkPoliciesResponse, _, _, _>(
                aos_hub_api::NETWORK_POLICY_SERVICE_LIST_NETWORK_POLICIES_PATH,
                move |page_token| aos_hub_api::ListTopologyResourcesRequest {
                    owner_scope_key: owner_scope_key.clone(),
                    page_size: 100,
                    page_token,
                    include_granted: true,
                },
                |response| (response.network_policies, response.next_page_token),
            )
            .await
    };
    let (bindings, endpoints, boundaries) = futures::join!(bindings, endpoints, boundaries);
    let bindings = bindings.map_err(|failure| failure.to_string())?;
    let endpoints = endpoints.map_err(|failure| failure.to_string())?;
    let boundaries = boundaries.map_err(|failure| failure.to_string())?;

    Ok(GatewayCreateChoices {
        bindings,
        endpoints,
        boundaries,
    })
}

#[component]
fn GatewayCreateForm(
    client: ApiClient,
    scope: GatewayScope,
    choices: GatewayCreateChoices,
) -> impl IntoView {
    let return_path = scope.inventory_path();
    let stable_id = RwSignal::new(String::new());
    let binding_id = RwSignal::new(
        choices
            .bindings
            .first()
            .map(|binding| binding.stable_id.clone())
            .unwrap_or_default(),
    );
    let endpoint_id = RwSignal::new(
        choices
            .endpoints
            .first()
            .map(|endpoint| endpoint.stable_id.clone())
            .unwrap_or_default(),
    );
    let endpoint_generation = RwSignal::new(
        choices
            .endpoints
            .first()
            .map(|endpoint| endpoint.desired_generation.to_string())
            .unwrap_or_default(),
    );
    let client_base_path = RwSignal::new("/".to_string());
    let origin_prefix = RwSignal::new("/".to_string());
    let access = AccessPolicySignals::public();
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = stable_id.get();
            let _ = binding_id.get();
            let _ = endpoint_id.get();
            let _ = endpoint_generation.get();
            let _ = client_base_path.get();
            let _ = origin_prefix.get();
            let _ = access.draft_key();
        },
        pending,
        error,
    );
    let binding_choices = choices.bindings;
    let endpoint_choices = choices.endpoints.clone();
    let selected_endpoints = choices.endpoints;
    let boundaries = choices.boundaries;
    let on_endpoint_change = move |event| {
        let value = event_target_value(&event);
        endpoint_id.set(value.clone());
        let generation = selected_endpoints
            .iter()
            .find(|endpoint| endpoint.stable_id == value)
            .map(|endpoint| endpoint.desired_generation.to_string())
            .unwrap_or_default();
        endpoint_generation.set(generation);
    };
    let owner_scope_key = scope.owner_scope_key();
    let plan_client = client.clone();
    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();
        let revision = match gateway_revision(
            &binding_id.get_untracked(),
            &endpoint_id.get_untracked(),
            &endpoint_generation.get_untracked(),
            &client_base_path.get_untracked(),
            &origin_prefix.get_untracked(),
            access,
        ) {
            Ok(value) => value,
            Err(detail) => {
                error.set(Some(detail));
                return;
            }
        };
        let client = plan_client.clone();
        let idempotency_key = idempotency_key("gateway-create");
        let request = aos_hub_api::PlanGatewayMutationRequest {
            stable_id: stable_id.get_untracked().trim().to_string(),
            owner_scope_key: owner_scope_key.clone(),
            revision: Some(revision),
            carry_forward_consumer_scopes: Vec::new(),
            expected_resource_version: String::new(),
            idempotency_key: idempotency_key.clone(),
            update_mask: Vec::new(),
        };
        let planned_epoch = draft_epoch.get_untracked();
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::DELIVERY_SERVICE_PLAN_CREATE_GATEWAY_PATH,
                    &request,
                )
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|response| PendingPlan::from_response(response, idempotency_key));
            if draft_epoch.get_untracked() == planned_epoch {
                match result {
                    Ok(reviewed) => pending.set(Some(reviewed)),
                    Err(detail) => error.set(Some(detail)),
                }
            }
            busy.set(false);
        });
    };
    let apply_return_path = return_path.clone();
    let on_apply = Callback::new(move |()| {
        let Some(reviewed) = pending.get_untracked() else {
            return;
        };
        let client = client.clone();
        let destination = apply_return_path.clone();
        busy.set(true);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::GatewayResponse>(
                    aos_hub_api::DELIVERY_SERVICE_CREATE_GATEWAY_PATH,
                    &reviewed.gateway_apply(),
                )
                .await
            {
                Ok(_) => crate::app::navigate(&destination),
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    });

    view! {
        <section class="panel editor-panel">
            <div class="section-heading"><div><p class="section-kicker">"Guided setup"</p><h2>"Create gateway"<HelpTooltip term="Create gateway" summary="Choose the storage and endpoint by name. The gateway pins the endpoint's selected generation automatically."/></h2></div></div>
            <form class="editor-form" on:submit=on_plan>
                <label><span>"Gateway name"</span><input required prop:value=move || stable_id.get() on:input=move |event| stable_id.set(event_target_value(&event))/></label>
                <label><span>"Binding"</span><select required prop:value=move || binding_id.get() on:change=move |event| binding_id.set(event_target_value(&event))>{binding_choices.iter().map(|binding| view! { <option value=binding.stable_id.clone()>{binding_option_label(binding)}</option> }).collect_view()}</select>{binding_choices.is_empty().then(|| view! { <small>"No bindings exist in this scope."</small> })}</label>
                <label><span>"Endpoint"</span><select required prop:value=move || endpoint_id.get() on:change=on_endpoint_change>{endpoint_choices.iter().map(|endpoint| view! { <option value=endpoint.stable_id.clone()>{endpoint_option_label(endpoint)}</option> }).collect_view()}</select>{endpoint_choices.is_empty().then(|| view! { <small>"No endpoints exist in this scope. Create one first."</small> })}</label>
                <label><span>"Endpoint generation"</span><input readonly aria-readonly="true" prop:value=move || endpoint_generation.get()/><small>"Pins the endpoint's currently selected generation."</small></label>
                <label><span>"Client base path"</span><input required prop:value=move || client_base_path.get() on:input=move |event| client_base_path.set(event_target_value(&event))/></label>
                <label><span>"Origin prefix"</span><input required prop:value=move || origin_prefix.get() on:input=move |event| origin_prefix.set(event_target_value(&event))/></label>
                <AccessPolicyFields signals=access boundaries=boundaries/>
                <div class="form-actions"><a class="secondary-button" href=return_path>"Cancel"</a><button class="button" type="submit" disabled=move || busy.get() || binding_id.get().is_empty() || endpoint_id.get().is_empty()>"Review creation"</button></div>
            </form>
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || pending.get().map(|reviewed| view! { <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/> })}
        </section>
    }
}

/// Formats one binding for a scoped resource selector.
pub(super) fn binding_option_label(binding: &aos_hub_api::Binding) -> String {
    let name = binding
        .spec
        .as_ref()
        .map(|spec| spec.name.as_str())
        .unwrap_or("unnamed");
    format!("{name} · {}", storage_provider_label(binding))
}

fn storage_provider_label(binding: &aos_hub_api::Binding) -> &'static str {
    use aos_hub_api::binding_spec::Provider;

    match binding
        .spec
        .as_ref()
        .and_then(|spec| spec.provider.as_ref())
    {
        Some(Provider::LocalFilesystem(_)) => "Local filesystem",
        Some(Provider::S3(_)) => "S3-compatible",
        Some(Provider::R2(_)) => "Cloudflare R2 API",
        Some(Provider::DeploymentR2(_)) => "Worker R2 deployment bucket",
        None => "Unknown provider",
    }
}

/// Formats one endpoint with the generation a new reference will pin.
pub(super) fn endpoint_option_label(endpoint: &aos_hub_api::Endpoint) -> String {
    format!(
        "{} · generation {}",
        super::endpoints::endpoint_identity(endpoint),
        endpoint.desired_generation
    )
}

/// Formats one gateway with its pinned endpoint and desired generation.
pub(super) fn gateway_option_label(gateway: &aos_hub_api::Gateway) -> String {
    let desired = gateway.desired.as_ref();
    let endpoint = desired
        .map(|revision| format!("{}@{}", revision.endpoint_id, revision.endpoint_generation))
        .unwrap_or_else(|| "unconfigured endpoint".to_string());
    format!(
        "{} · generation {} · {endpoint}",
        gateway.stable_id, gateway.desired_generation
    )
}

#[component]
fn GatewayCard(
    client: ApiClient,
    gateway: aos_hub_api::Gateway,
    consumer_scope_key: String,
) -> impl IntoView {
    let desired = gateway.desired.clone().unwrap_or_default();
    let state = if gateway.reconciliation_state.is_empty() {
        "unknown".to_string()
    } else {
        gateway.reconciliation_state.clone()
    };
    let positive = gateway.enabled && state == "ready";
    let owned = gateway.owner_scope_key == consumer_scope_key;
    let can_manage = owner_controls_visible(
        &gateway.owner_scope_key,
        &consumer_scope_key,
        client.allows("gateway.manage"),
    );
    let can_grant = owner_controls_visible(
        &gateway.owner_scope_key,
        &consumer_scope_key,
        client.allows("gateway.grant"),
    );
    let details_requested = RwSignal::new(false);
    let advanced_requested = RwSignal::new(false);

    view! {
        <details class="binding-card" on:toggle=move |_| details_requested.set(true)>
            <summary>
                <div>
                    <span class="resource-kind">{if owned { if gateway.enabled { "enabled" } else { "disabled" } } else { "granted" }}</span>
                    <h3>{gateway.stable_id.clone()}</h3>
                    <code>{format!("{} → {}@{}", desired.binding_id, desired.endpoint_id, desired.endpoint_generation)}</code>
                </div>
                <div class="binding-summary-state"><StatusBadge state=state positive=positive/></div>
            </summary>
            <div class="binding-details">
                <div class="resource-identity">
                    <div><span>"Client path"</span><code>{desired.client_base_path.clone()}</code></div>
                    <div><span>"Origin prefix"</span><code>{desired.origin_prefix.clone()}</code></div>
                    <div><span>"Owner scope"</span><code>{gateway.owner_scope_key.clone()}</code></div>
                    <div><span>"Desired generation"</span><strong>{gateway.desired_generation}</strong></div>
                    <div><span>"Observed generation"</span><strong>{gateway.observed_generation}</strong></div>
                    <div><span>"Access"</span><strong>{access_policy_name(desired.access_policy.as_ref())}</strong></div>
                    <div><span>"Version"</span><code>{gateway.resource_version.clone()}</code></div>
                </div>
                {(!gateway.reconciliation_error.is_empty()).then(|| view! { <InlineError detail=gateway.reconciliation_error.clone()/> })}
                {move || details_requested.get().then(|| {
                    let client = client.clone();
                    let gateway = gateway.clone();
                    view! {
                    <GatewayPreview client=client.clone() gateway_id=gateway.stable_id.clone()/>
                    <details class="advanced-controls" on:toggle=move |_| advanced_requested.set(true)>
                        <summary>"Advanced gateway details"</summary>
                        {move || advanced_requested.get().then(|| view! {
                            <GatewayGrants client=client.clone() gateway=gateway.clone() can_grant=can_grant/>
                            {can_manage.then(|| view! {
                                <div class="subworkflow-grid">
                                    <GatewayUpdate client=client.clone() gateway=gateway.clone()/>
                                    <GatewayState client=client.clone() gateway=gateway.clone()/>
                                </div>
                                <GatewayDelete client=client.clone() gateway=gateway.clone()/>
                            })}
                            {(!can_manage && !can_grant).then(|| view! { <p class="muted">"You have read-only access to this gateway."</p> })}
                        })}
                    </details>
                } })}
            </div>
        </details>
    }
}

#[component]
fn GatewayPreview(client: ApiClient, gateway_id: String) -> impl IntoView {
    let preview = LocalResource::new(move || {
        let client = client.clone();
        let stable_id = gateway_id.clone();
        async move {
            client
                .call::<_, aos_hub_api::GatewayRoutePreviewResponse>(
                    aos_hub_api::DELIVERY_SERVICE_PREVIEW_GATEWAY_ROUTES_PATH,
                    &aos_hub_api::GetTopologyResourceRequest { stable_id },
                )
                .await
        }
    });

    view! {
        <section class="subworkflow">
            <h4>"Direct-route preview"</h4>
            <Suspense fallback=move || view! { <p class="loading-row">"Resolving routes…"</p> }>
                {move || Suspend::new(async move {
                    match preview.await.as_ref() {
                        Ok(response) if response.routes.is_empty() => view! { <p class="muted">"No routes resolve from this gateway yet."</p> }.into_any(),
                        Ok(response) => view! {
                            <div class="compact-list">
                                {response.routes.iter().map(|route| view! {
                                    <div class="compact-list-row">
                                        <div>
                                            <code>{route.canonical_url.clone()}</code>
                                            <span>{format!("placement {} · base {}", route.placement_name, route.base_path)}</span>
                                            {(!route.warnings.is_empty()).then(|| view! { <span>{route.warnings.join(" · ")}</span> })}
                                        </div>
                                    </div>
                                }).collect_view()}
                            </div>
                        }.into_any(),
                        Err(failure) => view! { <InlineError detail=failure.to_string()/> }.into_any(),
                    }
                })}
            </Suspense>
        </section>
    }
}

#[component]
fn GatewayUpdate(client: ApiClient, gateway: aos_hub_api::Gateway) -> impl IntoView {
    let desired = gateway.desired.clone().unwrap_or_default();
    let generations_client = client.clone();
    let generations_endpoint = desired.endpoint_id.clone();
    let endpoint_generations = LocalResource::new(move || {
        let client = generations_client.clone();
        let endpoint_id = generations_endpoint.clone();
        async move {
            client
                .collect_pages::<_, aos_hub_api::ListEndpointGenerationsResponse, _, _, _>(
                    aos_hub_api::DELIVERY_SERVICE_LIST_ENDPOINT_GENERATIONS_PATH,
                    move |page_token| aos_hub_api::ListEndpointGenerationsRequest {
                        endpoint_id: endpoint_id.clone(),
                        page_size: 100,
                        page_token,
                    },
                    |response| (response.generations, response.next_page_token),
                )
                .await
        }
    });
    let boundaries_client = client.clone();
    let boundaries_scope = gateway.owner_scope_key.clone();
    let network_policies = LocalResource::new(move || {
        let client = boundaries_client.clone();
        let owner_scope_key = boundaries_scope.clone();
        async move {
            if !client.allows("network_policy.read") {
                return Ok(Vec::new());
            }
            client
                .collect_pages::<_, aos_hub_api::ListNetworkPoliciesResponse, _, _, _>(
                    aos_hub_api::NETWORK_POLICY_SERVICE_LIST_NETWORK_POLICIES_PATH,
                    move |page_token| aos_hub_api::ListTopologyResourcesRequest {
                        owner_scope_key: owner_scope_key.clone(),
                        page_size: 100,
                        page_token,
                        include_granted: true,
                    },
                    |response| (response.network_policies, response.next_page_token),
                )
                .await
        }
    });
    let endpoint_generation = RwSignal::new(desired.endpoint_generation.to_string());
    let client_base_path = RwSignal::new(desired.client_base_path);
    let origin_prefix = RwSignal::new(desired.origin_prefix);
    let access = AccessPolicySignals::from_policy(desired.access_policy);
    let explicit_grant_scopes =
        crate::topology_models::active_explicit_grant_scopes(&gateway.grants);
    let carry_forward_scopes = RwSignal::new(explicit_grant_scopes.clone());
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = endpoint_generation.get();
            let _ = client_base_path.get();
            let _ = origin_prefix.get();
            let _ = access.draft_key();
            let _ = carry_forward_scopes.get();
        },
        pending,
        error,
    );
    let stable_id = gateway.stable_id;
    let version = gateway.resource_version;
    let binding_id = desired.binding_id;
    let endpoint_id = desired.endpoint_id;
    let plan_client = client.clone();
    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();
        let revision = match gateway_revision(
            &binding_id,
            &endpoint_id,
            &endpoint_generation.get_untracked(),
            &client_base_path.get_untracked(),
            &origin_prefix.get_untracked(),
            access,
        ) {
            Ok(value) => value,
            Err(detail) => {
                error.set(Some(detail));
                return;
            }
        };
        let client = plan_client.clone();
        let idempotency_key = idempotency_key("gateway-update");
        let request = aos_hub_api::PlanGatewayMutationRequest {
            stable_id: stable_id.clone(),
            owner_scope_key: String::new(),
            revision: Some(revision),
            carry_forward_consumer_scopes: carry_forward_scopes.get_untracked(),
            expected_resource_version: version.clone(),
            idempotency_key: idempotency_key.clone(),
            update_mask: vec![
                "revision.endpoint_generation".to_string(),
                "revision.client_base_path".to_string(),
                "revision.origin_prefix".to_string(),
                "revision.access_policy".to_string(),
            ],
        };
        let planned_epoch = draft_epoch.get_untracked();
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::DELIVERY_SERVICE_PLAN_UPDATE_GATEWAY_PATH,
                    &request,
                )
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|response| PendingPlan::from_response(response, idempotency_key));
            if draft_epoch.get_untracked() == planned_epoch {
                match result {
                    Ok(reviewed) => pending.set(Some(reviewed)),
                    Err(detail) => error.set(Some(detail)),
                }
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
                .call::<_, aos_hub_api::GatewayResponse>(
                    aos_hub_api::DELIVERY_SERVICE_UPDATE_GATEWAY_PATH,
                    &reviewed.gateway_apply(),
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
        <section class="subworkflow">
            <h4>"Stage gateway generation"</h4>
            <form class="stacked-form" on:submit=on_plan>
                <label><span>"Endpoint generation"</span><select required prop:value=move || endpoint_generation.get() on:change=move |event| endpoint_generation.set(event_target_value(&event))><Suspense fallback=move || view! { <option value=endpoint_generation.get_untracked()>"Loading endpoint generations…"</option> }>{move || Suspend::new(async move { match endpoint_generations.await.as_ref() { Ok(generations) => generations.iter().map(|generation| view! { <option value=generation.generation.to_string()>{format!("Generation {}{}", generation.generation, if generation.selected { " · selected" } else { "" })}</option> }).collect_view().into_any(), Err(_) => view! { <option value=endpoint_generation.get_untracked()>"Current pinned generation"</option> }.into_any() } })}</Suspense></select></label>
                <label><span>"Client base path"</span><input required prop:value=move || client_base_path.get() on:input=move |event| client_base_path.set(event_target_value(&event))/></label>
                <label><span>"Origin prefix"</span><input required prop:value=move || origin_prefix.get() on:input=move |event| origin_prefix.set(event_target_value(&event))/></label>
                <Suspense fallback=move || view! { <AccessPolicyFields signals=access/> }>
                    {move || Suspend::new(async move {
                        let boundaries = network_policies
                            .await
                            .as_ref()
                            .ok()
                            .cloned()
                            .unwrap_or_default();
                        view! { <AccessPolicyFields signals=access boundaries=boundaries/> }
                    })}
                </Suspense>
                {(!explicit_grant_scopes.is_empty()).then(|| view! {
                    <fieldset class="choice-field full-field">
                        <legend>"Carry forward consumer scopes"</legend>
                        <small>"Selected explicit consumer grants are preserved on the new gateway generation."</small>
                        {explicit_grant_scopes.iter().map(|scope| {
                            let scope_check = scope.clone();
                            let scope_toggle = scope.clone();
                            view! {
                                <label class="checkbox-field">
                                    <input
                                        type="checkbox"
                                        prop:checked=move || carry_forward_scopes.get().iter().any(|item| item == &scope_check)
                                        on:change=move |event| {
                                            let checked = event_target_checked(&event);
                                            carry_forward_scopes.update(|scopes| {
                                                scopes.retain(|item| item != &scope_toggle);
                                                if checked {
                                                    scopes.push(scope_toggle.clone());
                                                }
                                            });
                                        }
                                    />
                                    <span><code>{scope.clone()}</code></span>
                                </label>
                            }
                        }).collect_view()}
                    </fieldset>
                })}
                <button class="secondary-button" type="submit" disabled=move || busy.get()>"Stage generation"</button>
            </form>
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || pending.get().map(|reviewed| view! { <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/> })}
        </section>
    }
}

#[component]
fn GatewayGrants(
    client: ApiClient,
    gateway: aos_hub_api::Gateway,
    can_grant: bool,
) -> impl IntoView {
    let consumer_scope = RwSignal::new(String::new());
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = consumer_scope.get();
        },
        pending,
        error,
    );
    let gateway_id = gateway.stable_id.clone();
    let generation = gateway.desired_generation;
    let plan_client = client.clone();
    let row_client = client.clone();
    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();
        let client = plan_client.clone();
        let idempotency_key = idempotency_key("gateway-grant");
        let request = crate::topology_models::plan_new_consumer_grant_request(
            "gateway",
            &gateway_id,
            generation,
            &consumer_scope.get_untracked(),
            idempotency_key.clone(),
        );
        let planned_epoch = draft_epoch.get_untracked();
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::DELIVERY_SERVICE_PLAN_GRANT_GATEWAY_SCOPE_PATH,
                    &request,
                )
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|response| PendingPlan::from_response(response, idempotency_key));
            if draft_epoch.get_untracked() == planned_epoch {
                match result {
                    Ok(reviewed) => pending.set(Some(reviewed)),
                    Err(detail) => error.set(Some(detail)),
                }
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
                .call::<_, aos_hub_api::ConsumerScopeGrantResponse>(
                    aos_hub_api::DELIVERY_SERVICE_GRANT_GATEWAY_SCOPE_PATH,
                    &reviewed.consumer_grant_apply(),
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
        <section class="subworkflow">
            <h4>"Consumer scopes"</h4>
            <div class="compact-list">
                {gateway.grants.into_iter().filter(|grant| grant.state == "active").map(|grant| view! {
                    <GatewayGrantRow client=row_client.clone() grant=grant can_grant=can_grant/>
                }).collect_view()}
            </div>
            {can_grant.then(|| view! { <form class="stacked-form" on:submit=on_plan>
                <label><span>"Consumer scope key"</span><input required prop:value=move || consumer_scope.get() on:input=move |event| consumer_scope.set(event_target_value(&event))/></label>
                <button class="secondary-button" type="submit" disabled=move || busy.get()>"Grant"</button>
            </form> })}
            {can_grant.then(|| view! {
                {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
                {move || pending.get().map(|reviewed| {
                    let pin_impacts = reviewed.plan.pin_impacts.clone();
                    view! {
                        {(!pin_impacts.is_empty()).then(|| view! { <PinImpactsList impacts=pin_impacts/> })}
                        <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/>
                    }
                })}
            })}
        </section>
    }
}

#[component]
fn GatewayGrantRow(
    client: ApiClient,
    grant: aos_hub_api::ConsumerScopeGrant,
    can_grant: bool,
) -> impl IntoView {
    let pin_resolutions = RwSignal::new(
        crate::topology_models::pin_resolution_drafts_from_impacts(&grant.live_pin_impacts),
    );
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = pin_resolutions.get();
        },
        pending,
        error,
    );
    let request_grant = grant.clone();
    let plan_client = client.clone();
    let on_plan = move |_| {
        let built_resolutions =
            match crate::topology_models::build_pin_resolutions(&pin_resolutions.get_untracked()) {
                Ok(values) => values,
                Err(detail) => {
                    error.set(Some(detail));
                    return;
                }
            };
        let client = plan_client.clone();
        let idempotency_key = idempotency_key("gateway-revoke");
        let request = crate::topology_models::plan_revoke_consumer_grant_request(
            &request_grant,
            idempotency_key.clone(),
            built_resolutions,
        );
        let planned_epoch = draft_epoch.get_untracked();
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::DELIVERY_SERVICE_PLAN_REVOKE_GATEWAY_SCOPE_PATH,
                    &request,
                )
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|response| PendingPlan::from_response(response, idempotency_key));
            if draft_epoch.get_untracked() == planned_epoch {
                match result {
                    Ok(reviewed) => pending.set(Some(reviewed)),
                    Err(detail) => error.set(Some(detail)),
                }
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
                .call::<_, aos_hub_api::ConsumerScopeGrantResponse>(
                    aos_hub_api::DELIVERY_SERVICE_REVOKE_GATEWAY_SCOPE_PATH,
                    &reviewed.consumer_grant_apply(),
                )
                .await
            {
                Ok(_) => crate::app::refresh(),
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    });

    let live_pin_impacts = grant.live_pin_impacts;
    let has_live_pins = !live_pin_impacts.is_empty();
    view! {
        <div class="compact-list-row">
            <div>
                <code>{grant.consumer_scope_key}</code>
                <span>{format!("generation {} · {} live pins", grant.resource_generation, grant.live_pin_count)}</span>
                {has_live_pins.then(|| view! { <PinImpactsList impacts=live_pin_impacts/> })}
            </div>
            {can_grant.then(|| view! { <button class="table-action" type="button" disabled=move || busy.get() on:click=on_plan>"Revoke"</button> })}
        </div>
        {can_grant.then(|| view! {
            <GrantPinResolutionsSection drafts=pin_resolutions expanded_by_default=has_live_pins/>
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || pending.get().map(|reviewed| {
                let pin_impacts = reviewed.plan.pin_impacts.clone();
                let sync_impacts = pin_impacts.clone();
                view! {
                    {(!pin_impacts.is_empty()).then(|| view! {
                        <PinImpactsList impacts=pin_impacts/>
                        <div class="form-actions">
                            <button
                                class="secondary-button"
                                type="button"
                                on:click=move |_| {
                                    pin_resolutions.update(|rows| {
                                        *rows = crate::topology_models::merge_pin_resolution_drafts_from_impacts(
                                            rows,
                                            &sync_impacts,
                                        );
                                    });
                                }
                            >
                                "Populate resolutions from plan impacts"
                            </button>
                        </div>
                    })}
                    <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/>
                }
            })}
        })}
    }
}

#[component]
fn GatewayState(client: ApiClient, gateway: aos_hub_api::Gateway) -> impl IntoView {
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let enabling = !gateway.enabled;
    let stable_id = gateway.stable_id;
    let version = gateway.resource_version;
    let plan_client = client.clone();
    let on_plan = move |_| {
        let client = plan_client.clone();
        let idempotency_key = idempotency_key(if enabling {
            "gateway-enable"
        } else {
            "gateway-disable"
        });
        let request = aos_hub_api::PlanDeleteTopologyResourceRequest {
            stable_id: stable_id.clone(),
            expected_resource_version: Some(version.clone()),
            idempotency_key: idempotency_key.clone(),
        };
        let path = if enabling {
            aos_hub_api::DELIVERY_SERVICE_PLAN_ENABLE_GATEWAY_PATH
        } else {
            aos_hub_api::DELIVERY_SERVICE_PLAN_DISABLE_GATEWAY_PATH
        };
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(path, &request)
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|response| PendingPlan::from_response(response, idempotency_key));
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
        let path = if enabling {
            aos_hub_api::DELIVERY_SERVICE_ENABLE_GATEWAY_PATH
        } else {
            aos_hub_api::DELIVERY_SERVICE_DISABLE_GATEWAY_PATH
        };
        busy.set(true);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::GatewayResponse>(path, &reviewed.delete_apply())
                .await
            {
                Ok(_) => crate::app::refresh(),
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    });

    view! {
        <section class="subworkflow">
            <h4>{if enabling { "Enable gateway" } else { "Disable gateway" }}</h4>
            <p>{if enabling { "Enable this generation for route use after review." } else { "Disable only after all live route pins have drained." }}</p>
            <button class="secondary-button" type="button" disabled=move || busy.get() on:click=on_plan>{if enabling { "Enable" } else { "Disable" }}</button>
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || pending.get().map(|reviewed| view! { <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/> })}
        </section>
    }
}

#[component]
fn GatewayDelete(client: ApiClient, gateway: aos_hub_api::Gateway) -> impl IntoView {
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let enabled = gateway.enabled;
    let stable_id = gateway.stable_id;
    let version = gateway.resource_version;
    let plan_client = client.clone();
    let on_plan = move |_| {
        let client = plan_client.clone();
        let idempotency_key = idempotency_key("gateway-delete");
        let request = aos_hub_api::PlanDeleteTopologyResourceRequest {
            stable_id: stable_id.clone(),
            expected_resource_version: Some(version.clone()),
            idempotency_key: idempotency_key.clone(),
        };
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::DELIVERY_SERVICE_PLAN_DELETE_GATEWAY_PATH,
                    &request,
                )
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|response| PendingPlan::from_response(response, idempotency_key));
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
                .call::<_, aos_hub_api::DeleteTopologyResourceResponse>(
                    aos_hub_api::DELIVERY_SERVICE_DELETE_GATEWAY_PATH,
                    &reviewed.delete_apply(),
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
        <section class="subworkflow danger-subworkflow">
            <h4>"Delete gateway"</h4>
            <p>{if enabled {
                "Disable this gateway before deleting it."
            } else {
                "Deletion remains blocked while the gateway is granted, pinned, or referenced by routes."
            }}</p>
            <button
                class="danger-button"
                type="button"
                disabled=move || crate::topology_models::lifecycle_delete_disabled(busy.get(), enabled)
                on:click=on_plan
            >
                "Review deletion"
            </button>
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || pending.get().map(|reviewed| view! { <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/> })}
        </section>
    }
}

fn gateway_revision(
    binding_id: &str,
    endpoint_id: &str,
    endpoint_generation: &str,
    client_base_path: &str,
    origin_prefix: &str,
    access: AccessPolicySignals,
) -> Result<aos_hub_api::GatewayRevisionSpec, String> {
    let endpoint_generation = endpoint_generation
        .parse::<i64>()
        .map_err(|_| "Endpoint generation must be a positive integer".to_string())?;
    if endpoint_generation <= 0 {
        return Err("Endpoint generation must be a positive integer".to_string());
    }
    Ok(aos_hub_api::GatewayRevisionSpec {
        binding_id: required(binding_id.to_string(), "Binding ID")?,
        endpoint_id: required(endpoint_id.to_string(), "Endpoint ID")?,
        endpoint_generation,
        client_base_path: canonical_path(client_base_path, "Client base path")?,
        origin_prefix: canonical_path(origin_prefix, "Origin prefix")?,
        access_policy: Some(access.build()?),
    })
}
