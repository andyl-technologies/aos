//! Delivery-endpoint identity, generation, health, and grant workflows.
//!
//! Endpoint scheme/host/port identity is stable. Listener, TLS, probe, and
//! boundary-revision intent advances through staged immutable generations.

use std::net::IpAddr;
use std::str::FromStr;

use crate::mutation::spawn_workflow_task as spawn_local;
use leptos::ev::SubmitEvent;
use leptos::prelude::*;

use crate::components::{
    HashValue, HelpTooltip, InlineError, ProviderProbeEditor, ReviewedPlanCard, StatusBadge,
};
use crate::mutation::{PendingPlan, idempotency_key, watch_draft};
use crate::transport::ApiClient;
use aos_hub_ui::{ConsoleRoute, ConsoleScope};

use super::gateways::GatewayWorkflow;
use super::network_policies::PinImpactsList;
use super::organization_scope::organization_authorization_scope;

/// Renders endpoint workflows and delegates unrelated pages onward.
#[component]
pub(super) fn EndpointWorkflow(route: ConsoleRoute, client: ApiClient) -> impl IntoView {
    match (&route.scope, route.page.key) {
        (ConsoleScope::Instance, "endpoints") => view! {
            <Endpoints client=client owner_scope_key="instance".to_string()/>
        }
        .into_any(),
        (ConsoleScope::Instance, "endpoints-new") => view! {
            <Endpoints client=client owner_scope_key="instance".to_string() creation_only=true/>
        }
        .into_any(),
        (ConsoleScope::Organization { slug }, "endpoints") => view! {
            <OrganizationEndpoints client=client organization=slug.clone() creation_only=false/>
        }
        .into_any(),
        (ConsoleScope::Organization { slug }, "endpoints-new") => view! {
            <OrganizationEndpoints client=client organization=slug.clone() creation_only=true/>
        }
        .into_any(),
        _ => view! { <GatewayWorkflow route=route client=client/> }.into_any(),
    }
}

#[component]
fn OrganizationEndpoints(
    client: ApiClient,
    organization: String,
    creation_only: bool,
) -> impl IntoView {
    let resolve_client = client.clone();
    let view_organization = organization.clone();
    let scope = LocalResource::new(move || {
        let client = resolve_client.clone();
        let slug = organization.clone();
        async move { organization_authorization_scope(&client, slug).await }
    });

    view! {
        <Suspense fallback=move || view! { <p class="loading-row">"Resolving organization scope…"</p> }>
            {move || {
                let client = client.clone();
                let organization = view_organization.clone();
                Suspend::new(async move {
                    match scope.await.as_ref() {
                        Ok(owner_scope_key) => view! {
        <Endpoints client=client owner_scope_key=owner_scope_key.clone() organization=organization.clone() creation_only=creation_only/>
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
fn Endpoints(
    client: ApiClient,
    owner_scope_key: String,
    #[prop(optional)] organization: Option<String>,
    #[prop(optional)] creation_only: bool,
) -> impl IntoView {
    let include_granted = organization.is_some();
    let can_create = client.allows("endpoint.manage");
    let create_href = can_create.then(|| {
        organization.as_ref().map_or_else(
            || "/-/instance/endpoints/new".to_string(),
            |slug| format!("/-/org/{slug}/endpoints/new"),
        )
    });
    let refresh_tick = RwSignal::new(0_u64);
    let list_client = client.clone();
    let list_scope = owner_scope_key.clone();
    let inventory = LocalResource::new(move || {
        let client = list_client.clone();
        let owner_scope_key = list_scope.clone();
        let _tick = refresh_tick.get();
        async move {
            client
                .collect_pages::<_, aos_hub_api::ListEndpointsResponse, _, _, _>(
                    aos_hub_api::DELIVERY_SERVICE_LIST_ENDPOINTS_PATH,
                    move |page_token| aos_hub_api::ListTopologyResourcesRequest {
                        owner_scope_key: owner_scope_key.clone(),
                        page_size: 100,
                        page_token,
                        include_granted,
                    },
                    |response| (response.endpoints, response.next_page_token),
                )
                .await
        }
    });
    let view_client = client.clone();
    let card_scope = owner_scope_key.clone();
    let inventory_path = organization.as_ref().map_or_else(
        || "/-/instance/endpoints".to_string(),
        |slug| format!("/-/org/{slug}/endpoints"),
    );
    view! {
        <div class="workflow-stack">
            {(!creation_only).then(|| view! {
                <section class="panel resource-panel">
                    <div class="section-heading">
                        <div>
                            <p class="section-kicker">"Client ingress"</p>
                            <div class="section-title">
                                <h2>"Endpoints"</h2>
                                <HelpTooltip term="Endpoints" summary="Endpoints bind one stable host identity to exact network-boundary and listener or TLS generations."/>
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
                            {create_href.map(|href| view! { <a class="button" href=href>"Create endpoint"</a> })}
                        </div>
                    </div>
                    <Suspense fallback=move || view! { <p class="loading-row">"Loading endpoints…"</p> }>
                        {move || {
                            let client = view_client.clone();
                            let consumer_scope_key = card_scope.clone();
                            Suspend::new(async move {
                                match inventory.await.as_ref() {
                                    Ok(endpoints) if endpoints.is_empty() => view! { <p class="muted">"No endpoints in this scope."</p> }.into_any(),
                                    Ok(endpoints) => view! { <div class="binding-list">{endpoints.iter().cloned().map(|endpoint| view! { <EndpointCard client=client.clone() endpoint=endpoint consumer_scope_key=consumer_scope_key.clone()/> }).collect_view()}</div> }.into_any(),
                                    Err(failure) => view! { <InlineError detail=failure.to_string()/> }.into_any(),
                                }
                            })
                        }}
                    </Suspense>
                </section>
            })}
            {creation_only.then(|| view! { <EndpointCreate client=client owner_scope_key=owner_scope_key return_path=inventory_path/> })}
        </div>
    }
}

#[derive(Clone, Debug)]
struct EndpointCreateChoices {
    domains: Vec<aos_hub_api::Domain>,
    boundaries: Vec<aos_hub_api::NetworkPolicy>,
}

#[component]
fn EndpointCreate(
    client: ApiClient,
    owner_scope_key: String,
    return_path: String,
) -> impl IntoView {
    let choices_client = client.clone();
    let choices_scope = owner_scope_key.clone();
    let choices = LocalResource::new(move || {
        let client = choices_client.clone();
        let owner_scope_key = choices_scope.clone();
        async move { load_endpoint_create_choices(&client, owner_scope_key).await }
    });

    view! {
        <Suspense fallback=move || view! { <section class="panel editor-panel"><p class="loading-row">"Loading domains and network policies…"</p></section> }>
            {move || {
                let client = client.clone();
                let owner_scope_key = owner_scope_key.clone();
                let return_path = return_path.clone();
                Suspend::new(async move {
                    match choices.await.as_ref() {
                        Ok(choices) => view! {
                            <EndpointCreateForm
                                client=client
                                owner_scope_key=owner_scope_key
                                choices=choices.clone()
                                return_path=return_path
                            />
                        }.into_any(),
                        Err(detail) => view! { <section class="panel editor-panel"><InlineError detail=detail.clone()/></section> }.into_any(),
                    }
                })
            }}
        </Suspense>
    }
}

async fn load_endpoint_create_choices(
    client: &ApiClient,
    owner_scope_key: String,
) -> Result<EndpointCreateChoices, String> {
    let domains = if client.allows("domain.read") {
        let domain_scope = owner_scope_key.clone();
        client
            .collect_pages::<_, aos_hub_api::ListDomainsResponse, _, _, _>(
                aos_hub_api::DOMAIN_SERVICE_LIST_DOMAINS_PATH,
                move |page_token| aos_hub_api::ListDomainsRequest {
                    owner_scope_key: domain_scope.clone(),
                    page_size: 100,
                    page_token,
                },
                |response| (response.domains, response.next_page_token),
            )
            .await
            .map_err(|failure| failure.to_string())?
    } else {
        Vec::new()
    };
    let boundaries = if client.allows("network_policy.read") {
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
            .map_err(|failure| failure.to_string())?
    } else {
        Vec::new()
    };

    Ok(EndpointCreateChoices {
        domains,
        boundaries,
    })
}

#[component]
fn EndpointCreateForm(
    client: ApiClient,
    owner_scope_key: String,
    choices: EndpointCreateChoices,
    return_path: String,
) -> impl IntoView {
    let stable_id = RwSignal::new(String::new());
    let scheme = RwSignal::new("https".to_string());
    let host_kind = RwSignal::new("domain".to_string());
    let host = RwSignal::new(
        choices
            .domains
            .first()
            .map(|domain| domain.stable_id.clone())
            .unwrap_or_default(),
    );
    let port = RwSignal::new("443".to_string());
    let boundary_id = RwSignal::new(
        choices
            .boundaries
            .first()
            .map(|boundary| boundary.stable_id.clone())
            .unwrap_or_default(),
    );
    let boundary_revision = RwSignal::new(
        choices
            .boundaries
            .first()
            .map(|boundary| boundary.default_revision.to_string())
            .unwrap_or_default(),
    );
    let ingress = RwSignal::new("external".to_string());
    let listener_ref = RwSignal::new(host.get_untracked());
    let (initial_tls_provider, initial_certificate_ref) = choices
        .domains
        .first()
        .map(domain_tls_defaults)
        .unwrap_or_else(|| ("external".to_string(), String::new()));
    let tls_provider = RwSignal::new(initial_tls_provider);
    let certificate_ref = RwSignal::new(initial_certificate_ref);
    let require_client_certificate = RwSignal::new(false);
    let probe_ref = RwSignal::new(String::new());
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = stable_id.get();
            let _ = scheme.get();
            let _ = host_kind.get();
            let _ = host.get();
            let _ = port.get();
            let _ = boundary_id.get();
            let _ = boundary_revision.get();
            let _ = ingress.get();
            let _ = listener_ref.get();
            let _ = tls_provider.get();
            let _ = certificate_ref.get();
            let _ = require_client_certificate.get();
            let _ = probe_ref.get();
        },
        pending,
        error,
    );
    let domain_choices = choices.domains.clone();
    let boundary_choices = choices.boundaries.clone();
    let selected_domains = choices.domains.clone();
    let host_domains = choices.domains;
    let selected_boundaries = choices.boundaries;
    let on_scheme_change = move |event| {
        let value = event_target_value(&event);
        port.set(if value == "https" { "443" } else { "80" }.to_string());
        scheme.set(value);
    };
    let on_host_kind_change = move |event| {
        let value = event_target_value(&event);
        host_kind.set(value.clone());
        if value == "domain" {
            if let Some(domain) = selected_domains.first() {
                host.set(domain.stable_id.clone());
                listener_ref.set(domain.stable_id.clone());
                let (provider, certificate) = domain_tls_defaults(domain);
                tls_provider.set(provider);
                certificate_ref.set(certificate);
            } else {
                host.set(String::new());
                listener_ref.set(String::new());
            }
        } else {
            host.set(String::new());
            listener_ref.set(String::new());
        }
    };
    let on_domain_change = Callback::new(move |value: String| {
        host.set(value.clone());
        listener_ref.set(value.clone());
        if let Some(domain) = host_domains.iter().find(|domain| domain.stable_id == value) {
            let (provider, certificate) = domain_tls_defaults(domain);
            tls_provider.set(provider);
            certificate_ref.set(certificate);
        }
    });
    let on_boundary_change = move |event| {
        let value = event_target_value(&event);
        boundary_id.set(value.clone());
        let revision = selected_boundaries
            .iter()
            .find(|boundary| boundary.stable_id == value)
            .map(|boundary| boundary.default_revision.to_string())
            .unwrap_or_default();
        boundary_revision.set(revision);
    };
    let plan_client = client.clone();
    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();
        let endpoint_host = match endpoint_host(&host_kind.get_untracked(), &host.get_untracked()) {
            Ok(value) => value,
            Err(detail) => {
                error.set(Some(detail));
                return;
            }
        };
        let effective_port = match port.get_untracked().parse::<u32>() {
            Ok(value) if (1..=65535).contains(&value) => value,
            _ => {
                error.set(Some(
                    "Endpoint port must be between 1 and 65535".to_string(),
                ));
                return;
            }
        };
        let selected_scheme = scheme.get_untracked();
        let revision = match crate::topology_models::build_endpoint_revision(
            &selected_scheme,
            &boundary_revision.get_untracked(),
            &ingress.get_untracked(),
            &listener_ref.get_untracked(),
            &tls_provider.get_untracked(),
            &certificate_ref.get_untracked(),
            require_client_certificate.get_untracked(),
            &probe_ref.get_untracked(),
        ) {
            Ok(value) => value,
            Err(detail) => {
                error.set(Some(detail));
                return;
            }
        };
        let client = plan_client.clone();
        let idempotency_key = idempotency_key("endpoint-create");
        let request = crate::topology_models::plan_create_endpoint_request(
            &stable_id.get_untracked(),
            &owner_scope_key,
            &selected_scheme,
            endpoint_host,
            effective_port,
            &boundary_id.get_untracked(),
            revision,
            idempotency_key.clone(),
        );
        let planned_epoch = draft_epoch.get_untracked();
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::DELIVERY_SERVICE_PLAN_CREATE_ENDPOINT_PATH,
                    &request,
                )
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|response| PendingPlan::from_response(response, idempotency_key));
            if draft_epoch.get_untracked() == planned_epoch {
                match result {
                    Ok(reviewed) => pending.set(Some(reviewed)),
                    Err(detail) => error.set(Some(detail)),
                };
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
                .call::<_, aos_hub_api::EndpointResponse>(
                    aos_hub_api::DELIVERY_SERVICE_CREATE_ENDPOINT_PATH,
                    &reviewed.endpoint_apply(),
                )
                .await
            {
                Ok(_) => crate::app::navigate(&destination),
                Err(failure) => error.set(Some(failure.to_string())),
            };
            busy.set(false);
        });
    });
    view! {
        <section class="panel editor-panel">
            <div class="section-heading"><div><p class="section-kicker">"Guided setup"</p><h2>"Create endpoint"<HelpTooltip term="Create endpoint" summary="Choose resources by name. The endpoint pins their immutable identifiers and current generations for you."/></h2></div></div>
            <form class="editor-form" on:submit=on_plan>
                <label><span>"Endpoint name"</span><input required prop:value=move || stable_id.get() on:input=move |event| stable_id.set(event_target_value(&event))/></label>
                <label><span>"Scheme"</span><select prop:value=move || scheme.get() on:change=on_scheme_change><option value="https">"HTTPS"</option><option value="http">"HTTP"</option></select></label>
                <label><span>"Host kind"</span><select prop:value=move || host_kind.get() on:change=on_host_kind_change><option value="domain">"Managed domain"</option><option value="ipv4">"IPv4 address"</option><option value="ipv6">"IPv6 address"</option></select></label>
                {move || if host_kind.get() == "domain" {
                    let on_domain_change = on_domain_change.clone();
                    view! { <label><span>"Domain"</span><select required prop:value=move || host.get() on:change=move |event| on_domain_change.run(event_target_value(&event))>{domain_choices.iter().map(|domain| view! { <option value=domain.stable_id.clone()>{domain.hostname.clone()}</option> }).collect_view()}</select>{domain_choices.is_empty().then(|| view! { <small>"No domains exist in this scope. Add one from Infrastructure → Domains first."</small> })}</label> }.into_any()
                } else {
                    view! { <label><span>"IP address"</span><input required prop:value=move || host.get() on:input=move |event| host.set(event_target_value(&event))/></label> }.into_any()
                }}
                <label><span>"Port"</span><input required type="number" min="1" max="65535" prop:value=move || port.get() on:input=move |event| port.set(event_target_value(&event))/><small>"Defaults to the scheme's standard port (443 or 80); custom ports 1–65535 are supported."</small></label>
                <label><span>"Network policy"</span><select required prop:value=move || boundary_id.get() on:change=on_boundary_change>{boundary_choices.iter().map(|boundary| view! { <option value=boundary.stable_id.clone()>{format!("{} · {}", boundary.name, boundary.kind)}</option> }).collect_view()}</select>{boundary_choices.is_empty().then(|| view! { <small>"No network policies exist in this scope. Create one before adding an endpoint."</small> })}</label>
                <label><span>"Boundary revision"</span><input readonly aria-readonly="true" prop:value=move || boundary_revision.get()/><small>"Pins the boundary's current default revision."</small></label>
                <label><span>"Ingress kind"</span><select prop:value=move || ingress.get() on:change=move |event| ingress.set(event_target_value(&event))><option value="external">"External ingress (CDN or object storage)"</option><option value="hub">"AOS Hub"</option><option value="layer7">"Layer 7 provider"</option></select></label>
                {move || if host_kind.get() == "domain" {
                    view! { <p class="field-note full-field">"Listener and certificate configuration come from the selected managed domain."</p> }.into_any()
                } else {
                    view! { <label><span>"Provider listener"</span><input required prop:value=move || listener_ref.get() on:input=move |event| listener_ref.set(event_target_value(&event))/><small>"Opaque listener handle supplied by the ingress provider."</small></label> }.into_any()
                }}
                {move || (scheme.get() == "https").then(|| view! {
                    {move || (host_kind.get() != "domain").then(|| view! {
                        <label><span>"TLS provider"</span><input required prop:value=move || tls_provider.get() on:input=move |event| tls_provider.set(event_target_value(&event))/></label>
                        <label><span>"Provider certificate"</span><input required prop:value=move || certificate_ref.get() on:input=move |event| certificate_ref.set(event_target_value(&event))/><small>"Opaque certificate or secret handle supplied by the TLS provider."</small></label>
                    })}
                    <label class="checkbox-field"><input type="checkbox" prop:checked=move || require_client_certificate.get() on:change=move |event| require_client_certificate.set(event_target_checked(&event))/><span>"Require client certificate"</span></label>
                })}
                <ProviderProbeEditor probe_ref=probe_ref/>
                <div class="form-actions"><a class="secondary-button" href=return_path>"Cancel"</a><button class="button" type="submit" disabled=move || busy.get() || host.get().is_empty() || boundary_id.get().is_empty()>"Review creation"</button></div>
            </form>
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || pending.get().map(|reviewed| view! { <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/> })}
        </section>
    }
}

fn domain_tls_defaults(domain: &aos_hub_api::Domain) -> (String, String) {
    use aos_hub_api::certificate_configuration::Configuration;

    match domain
        .desired
        .as_ref()
        .and_then(|desired| desired.certificate_configuration.as_ref())
        .and_then(|certificate| certificate.configuration.as_ref())
    {
        Some(Configuration::HubManaged(configuration)) => {
            (configuration.issuer.clone(), domain.stable_id.clone())
        }
        Some(Configuration::External(configuration)) => (
            "external".to_string(),
            configuration.certificate_secret_ref.clone(),
        ),
        None => ("external".to_string(), domain.stable_id.clone()),
    }
}

#[component]
fn EndpointRevisionFields(
    is_https: bool,
    managed_domain: bool,
    boundary_revision: RwSignal<String>,
    ingress: RwSignal<String>,
    listener_ref: RwSignal<String>,
    tls_provider: RwSignal<String>,
    certificate_ref: RwSignal<String>,
    require_client_certificate: RwSignal<bool>,
    probe_ref: RwSignal<String>,
    #[prop(default = true)] show_boundary: bool,
) -> impl IntoView {
    view! { {show_boundary.then(|| view! { <label><span>"Boundary revision"</span><input required type="number" min="1" prop:value=move || boundary_revision.get() on:input=move |event| boundary_revision.set(event_target_value(&event))/></label> })}<label><span>"Ingress kind"</span><select prop:value=move || ingress.get() on:change=move |event| ingress.set(event_target_value(&event))><option value="hub">"AOS Hub"</option><option value="external">"External ingress"</option><option value="layer7">"Layer 7 provider"</option></select></label>{if managed_domain { view! { <p class="field-note full-field">"Listener and certificate configuration come from this endpoint's managed domain."</p> }.into_any() } else { view! { <label><span>"Provider listener"</span><input required prop:value=move || listener_ref.get() on:input=move |event| listener_ref.set(event_target_value(&event))/><small>"Opaque listener handle supplied by the selected ingress provider."</small></label>{is_https.then(|| view! { <label><span>"TLS provider"</span><input required prop:value=move || tls_provider.get() on:input=move |event| tls_provider.set(event_target_value(&event))/></label><label><span>"Provider certificate"</span><input required prop:value=move || certificate_ref.get() on:input=move |event| certificate_ref.set(event_target_value(&event))/><small>"Opaque certificate or secret handle supplied by the TLS provider."</small></label><label class="checkbox-field"><input type="checkbox" prop:checked=move || require_client_certificate.get() on:change=move |event| require_client_certificate.set(event_target_checked(&event))/><span>"Require client certificate"</span></label> })} }.into_any() }}<ProviderProbeEditor probe_ref=probe_ref/> }
}

#[component]
fn EndpointCard(
    client: ApiClient,
    endpoint: aos_hub_api::Endpoint,
    consumer_scope_key: String,
) -> impl IntoView {
    let observed = endpoint.observed.clone().unwrap_or_default();
    let identity = endpoint_identity(&endpoint);
    let (badge_state, positive) =
        crate::topology_models::endpoint_observed_badge(endpoint.observed.as_ref());
    let owned = endpoint.owner_scope_key == consumer_scope_key;
    let can_manage = owned && client.allows("endpoint.manage");
    let can_grant = owned && client.allows("endpoint.grant");
    let controls_requested = RwSignal::new(false);
    view! { <details class="binding-card" on:toggle=move |_| controls_requested.set(true)><summary><div><span class="resource-kind">{if owned { endpoint.scheme.clone() } else { "granted".to_string() }}</span><h3>{identity}</h3><code>{endpoint.stable_id.clone()}</code></div><div class="binding-summary-state"><StatusBadge state=badge_state positive=positive/></div></summary><div class="binding-details"><div class="resource-identity"><div><span>"Owner"</span><code>{endpoint.owner_scope_key.clone()}</code></div><div><span>"Boundary"</span><code>{format!("{}@{}", endpoint.network_policy_id, endpoint.desired.as_ref().map(|value| value.boundary_revision).unwrap_or_default())}</code></div><div><span>"Desired generation"</span><strong>{endpoint.desired_generation}</strong></div><div><span>"Observed generation"</span><strong>{observed.observed_generation}</strong></div><div><span>"Version"</span><code>{endpoint.resource_version.clone()}</code></div></div>{(!observed.error.is_empty()).then(|| view! { <InlineError detail=observed.error/> })}{move || controls_requested.get().then(|| view! { <EndpointGenerations client=client.clone() endpoint=endpoint.clone() can_manage=can_manage/>{can_manage.then(|| view! { <EndpointStage client=client.clone() endpoint=endpoint.clone()/> })}{owned.then(|| view! { <EndpointGrants client=client.clone() endpoint=endpoint.clone() can_grant=can_grant/> })}{can_manage.then(|| view! { <EndpointDelete client=client.clone() endpoint=endpoint.clone()/> })}{(owned && !can_manage && !can_grant).then(|| view! { <p class="muted">"You have read-only access to this endpoint."</p> })} })}</div></details> }
}

#[component]
fn EndpointGenerations(
    client: ApiClient,
    endpoint: aos_hub_api::Endpoint,
    can_manage: bool,
) -> impl IntoView {
    let endpoint_id = endpoint.stable_id;
    let endpoint_version = endpoint.resource_version;
    let read_client = client.clone();
    let generations = LocalResource::new(move || {
        let client = read_client.clone();
        let endpoint_id = endpoint_id.clone();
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
    view! { <section class="subworkflow"><h4>"Endpoint generations"</h4><Suspense fallback=move || view! { <p class="loading-row">"Loading generations…"</p> }>{move || { let client = client.clone(); let endpoint_version = endpoint_version.clone(); Suspend::new(async move { match generations.await.as_ref() { Ok(generations) => view! { <div class="compact-list">{generations.iter().cloned().map(|generation| view! { <EndpointGenerationRow client=client.clone() generation=generation endpoint_version=endpoint_version.clone() can_manage=can_manage/> }).collect_view()}</div> }.into_any(), Err(failure) => view! { <InlineError detail=failure.to_string()/> }.into_any() } }) }}</Suspense></section> }
}

#[component]
fn EndpointGenerationRow(
    client: ApiClient,
    generation: aos_hub_api::EndpointGeneration,
    endpoint_version: String,
    can_manage: bool,
) -> impl IntoView {
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let request_generation = generation.clone();
    let plan_client = client.clone();
    let on_plan = move |_| {
        let client = plan_client.clone();
        let idempotency_key = idempotency_key("endpoint-activate");
        let request = aos_hub_api::PlanActivateEndpointGenerationRequest {
            endpoint_id: request_generation.endpoint_id.clone(),
            generation: request_generation.generation,
            expected_resource_version: endpoint_version.clone(),
            idempotency_key: idempotency_key.clone(),
        };
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::DELIVERY_SERVICE_PLAN_ACTIVATE_ENDPOINT_GENERATION_PATH,
                    &request,
                )
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|response| PendingPlan::from_response(response, idempotency_key));
            match result {
                Ok(reviewed) => pending.set(Some(reviewed)),
                Err(detail) => error.set(Some(detail)),
            };
            busy.set(false);
        });
    };
    let apply_client = client;
    let on_apply = Callback::new(move |()| {
        let Some(reviewed) = pending.get_untracked() else {
            return;
        };
        let client = apply_client.clone();
        busy.set(true);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::EndpointResponse>(
                    aos_hub_api::DELIVERY_SERVICE_ACTIVATE_ENDPOINT_GENERATION_PATH,
                    &reviewed.endpoint_generation_apply(),
                )
                .await
            {
                Ok(_) => crate::app::refresh(),
                Err(failure) => error.set(Some(failure.to_string())),
            };
            busy.set(false);
        });
    });
    view! { <div class="revision-card"><div class="compact-list-row"><div><strong>{format!("Generation {}", generation.generation)}</strong><span>{format!("boundary revision {}", generation.desired.as_ref().map(|value| value.boundary_revision).unwrap_or_default())}</span><HashValue value=generation.content_digest/></div>{if generation.selected { view! { <StatusBadge state="selected".to_string() positive=true/> }.into_any() } else if can_manage { view! { <button class="secondary-button" type="button" disabled=move || busy.get() on:click=on_plan>"Review activation"</button> }.into_any() } else { ().into_any() }}</div>{move || error.get().map(|detail| view! { <InlineError detail=detail/> })}{move || pending.get().map(|reviewed| view! { <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/> })}</div> }
}

#[component]
fn EndpointStage(client: ApiClient, endpoint: aos_hub_api::Endpoint) -> impl IntoView {
    let scheme = endpoint.scheme.clone();
    let is_https = scheme == "https";
    let managed_domain = matches!(
        endpoint.host.as_ref().and_then(|host| host.host.as_ref()),
        Some(aos_hub_api::endpoint_host::Host::DomainId(_))
    );
    let desired = endpoint.desired.clone().unwrap_or_default();
    let revisions_client = client.clone();
    let revisions_boundary = endpoint.network_policy_id.clone();
    let boundary_revisions = LocalResource::new(move || {
        let client = revisions_client.clone();
        let boundary_id = revisions_boundary.clone();
        async move {
            client
                .collect_pages::<_, aos_hub_api::ListNetworkPolicyRevisionsResponse, _, _, _>(
                    aos_hub_api::NETWORK_POLICY_SERVICE_LIST_NETWORK_POLICY_REVISIONS_PATH,
                    move |page_token| aos_hub_api::ListNetworkPolicyRevisionsRequest {
                        boundary_id: boundary_id.clone(),
                        page_size: 100,
                        page_token,
                    },
                    |response| (response.revisions, response.next_page_token),
                )
                .await
        }
    });
    let boundary_revision = RwSignal::new(desired.boundary_revision.to_string());
    let ingress = RwSignal::new(ingress_name(desired.ingress_kind).to_string());
    let listener_ref = RwSignal::new(desired.listener_configuration_ref);
    let tls = desired.tls.unwrap_or_default();
    let tls_provider = RwSignal::new(tls.provider);
    let certificate_ref = RwSignal::new(tls.certificate_ref);
    let require_client_certificate = RwSignal::new(tls.require_client_certificate);
    let probe_ref = RwSignal::new(desired.probe_configuration_ref);
    let explicit_grant_scopes =
        crate::topology_models::active_explicit_grant_scopes(&endpoint.grants);
    let carry_forward_scopes = RwSignal::new(explicit_grant_scopes.clone());
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = boundary_revision.get();
            let _ = ingress.get();
            let _ = listener_ref.get();
            let _ = tls_provider.get();
            let _ = certificate_ref.get();
            let _ = require_client_certificate.get();
            let _ = probe_ref.get();
            let _ = carry_forward_scopes.get();
        },
        pending,
        error,
    );
    let endpoint_id = endpoint.stable_id;
    let version = endpoint.resource_version;
    let plan_client = client.clone();
    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();
        let revision = match crate::topology_models::build_endpoint_revision(
            &scheme,
            &boundary_revision.get_untracked(),
            &ingress.get_untracked(),
            &listener_ref.get_untracked(),
            &tls_provider.get_untracked(),
            &certificate_ref.get_untracked(),
            require_client_certificate.get_untracked(),
            &probe_ref.get_untracked(),
        ) {
            Ok(value) => value,
            Err(detail) => {
                error.set(Some(detail));
                return;
            }
        };
        let client = plan_client.clone();
        let idempotency_key = idempotency_key("endpoint-stage");
        let request = crate::topology_models::plan_stage_endpoint_generation_request(
            &endpoint_id,
            &scheme,
            revision,
            carry_forward_scopes.get_untracked(),
            &version,
            idempotency_key.clone(),
        );
        let planned_epoch = draft_epoch.get_untracked();
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::DELIVERY_SERVICE_PLAN_STAGE_ENDPOINT_GENERATION_PATH,
                    &request,
                )
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|response| PendingPlan::from_response(response, idempotency_key));
            if draft_epoch.get_untracked() == planned_epoch {
                match result {
                    Ok(reviewed) => pending.set(Some(reviewed)),
                    Err(detail) => error.set(Some(detail)),
                };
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
                .call::<_, aos_hub_api::EndpointGenerationResponse>(
                    aos_hub_api::DELIVERY_SERVICE_STAGE_ENDPOINT_GENERATION_PATH,
                    &reviewed.endpoint_generation_apply(),
                )
                .await
            {
                Ok(_) => crate::app::refresh(),
                Err(failure) => error.set(Some(failure.to_string())),
            };
            busy.set(false);
        });
    });
    view! {
        <section class="subworkflow">
            <h4>"Stage generation"</h4>
            <form class="stacked-form" on:submit=on_plan>
                <label>
                    <span>"Network policy revision"</span>
                    <select required prop:value=move || boundary_revision.get() on:change=move |event| boundary_revision.set(event_target_value(&event))>
                        <Suspense fallback=move || view! { <option value=boundary_revision.get_untracked()>"Loading boundary revisions…"</option> }>
                            {move || Suspend::new(async move {
                                match boundary_revisions.await.as_ref() {
                                    Ok(revisions) => revisions.iter().map(|revision| {
                                        let lifecycle = revision.lifecycle.as_ref().map(|value| value.state.as_str()).unwrap_or("unknown");
                                        view! { <option value=revision.revision.to_string()>{format!("Revision {} · {}", revision.revision, lifecycle)}</option> }
                                    }).collect_view().into_any(),
                                    Err(_) => view! { <option value=boundary_revision.get_untracked()>"Current pinned revision"</option> }.into_any(),
                                }
                            })}
                        </Suspense>
                    </select>
                </label>
                <EndpointRevisionFields is_https=is_https managed_domain=managed_domain boundary_revision=boundary_revision ingress=ingress listener_ref=listener_ref tls_provider=tls_provider certificate_ref=certificate_ref require_client_certificate=require_client_certificate probe_ref=probe_ref show_boundary=false/>
                {(!explicit_grant_scopes.is_empty()).then(|| view! {
                    <fieldset class="choice-field full-field">
                        <legend>"Carry forward consumer scopes"</legend>
                        <small>"Selected explicit consumer grants are preserved on the staged generation."</small>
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
fn EndpointGrants(
    client: ApiClient,
    endpoint: aos_hub_api::Endpoint,
    can_grant: bool,
) -> impl IntoView {
    let scope = RwSignal::new(String::new());
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = scope.get();
        },
        pending,
        error,
    );
    let endpoint_id = endpoint.stable_id.clone();
    let generation = endpoint.desired_generation;
    let plan_client = client.clone();
    let row_client = client.clone();
    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();
        let client = plan_client.clone();
        let idempotency_key = idempotency_key("endpoint-grant");
        let request = crate::topology_models::plan_new_consumer_grant_request(
            "endpoint",
            &endpoint_id,
            generation,
            &scope.get_untracked(),
            idempotency_key.clone(),
        );
        let planned_epoch = draft_epoch.get_untracked();
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::DELIVERY_SERVICE_PLAN_GRANT_ENDPOINT_SCOPE_PATH,
                    &request,
                )
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|response| PendingPlan::from_response(response, idempotency_key));
            if draft_epoch.get_untracked() == planned_epoch {
                match result {
                    Ok(reviewed) => pending.set(Some(reviewed)),
                    Err(detail) => error.set(Some(detail)),
                };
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
                    aos_hub_api::DELIVERY_SERVICE_GRANT_ENDPOINT_SCOPE_PATH,
                    &reviewed.consumer_grant_apply(),
                )
                .await
            {
                Ok(_) => crate::app::refresh(),
                Err(failure) => error.set(Some(failure.to_string())),
            };
            busy.set(false);
        });
    });
    view! {
        <section class="subworkflow">
            <h4>"Consumer scopes"</h4>
            <div class="compact-list">
                {endpoint.grants.into_iter().filter(|grant| grant.state == "active").map(|grant| view! {
                    <EndpointGrantRow client=row_client.clone() grant=grant can_grant=can_grant/>
                }).collect_view()}
            </div>
            {can_grant.then(|| view! {
                <form class="stacked-form" on:submit=on_plan>
                    <label><span>"Consumer scope key"</span><input required prop:value=move || scope.get() on:input=move |event| scope.set(event_target_value(&event))/></label>
                    <button class="secondary-button" type="submit" disabled=move || busy.get()>"Review grant"</button>
                </form>
            })}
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
fn EndpointGrantRow(
    client: ApiClient,
    grant: aos_hub_api::ConsumerScopeGrant,
    can_grant: bool,
) -> impl IntoView {
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let plan_client = client.clone();
    let request_grant = grant.clone();
    let on_plan = move |_| {
        let client = plan_client.clone();
        let idempotency_key = idempotency_key("endpoint-revoke");
        let request = crate::topology_models::plan_revoke_consumer_grant_request(
            &request_grant,
            idempotency_key.clone(),
        );
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::DELIVERY_SERVICE_PLAN_REVOKE_ENDPOINT_SCOPE_PATH,
                    &request,
                )
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|response| PendingPlan::from_response(response, idempotency_key));
            match result {
                Ok(reviewed) => pending.set(Some(reviewed)),
                Err(detail) => error.set(Some(detail)),
            };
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
                    aos_hub_api::DELIVERY_SERVICE_REVOKE_ENDPOINT_SCOPE_PATH,
                    &reviewed.consumer_grant_apply(),
                )
                .await
            {
                Ok(_) => crate::app::refresh(),
                Err(failure) => error.set(Some(failure.to_string())),
            };
            busy.set(false);
        });
    });
    let live_pin_impacts = grant.live_pin_impacts;
    view! {
        <div class="compact-list-row">
            <div>
                <code>{grant.consumer_scope_key}</code>
                <span>{format!("generation {} · {} live pins", grant.resource_generation, grant.live_pin_count)}</span>
                {(!live_pin_impacts.is_empty()).then(|| view! { <PinImpactsList impacts=live_pin_impacts/> })}
            </div>
            {can_grant.then(|| view! {
                <button class="table-action" type="button" disabled=move || busy.get() on:click=on_plan>"Review revoke"</button>
            })}
        </div>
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
    }
}

#[component]
fn EndpointDelete(client: ApiClient, endpoint: aos_hub_api::Endpoint) -> impl IntoView {
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let stable_id = endpoint.stable_id;
    let version = endpoint.resource_version;
    let plan_client = client.clone();
    let on_plan = move |_| {
        let client = plan_client.clone();
        let idempotency_key = idempotency_key("endpoint-delete");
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
                    aos_hub_api::DELIVERY_SERVICE_PLAN_DELETE_ENDPOINT_PATH,
                    &request,
                )
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|response| PendingPlan::from_response(response, idempotency_key));
            match result {
                Ok(reviewed) => pending.set(Some(reviewed)),
                Err(detail) => error.set(Some(detail)),
            };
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
                    aos_hub_api::DELIVERY_SERVICE_DELETE_ENDPOINT_PATH,
                    &reviewed.delete_apply(),
                )
                .await
            {
                Ok(_) => crate::app::refresh(),
                Err(failure) => error.set(Some(failure.to_string())),
            };
            busy.set(false);
        });
    });
    view! { <section class="subworkflow danger-subworkflow"><h4>"Delete endpoint"</h4><p>"Deletion remains blocked by routes, defaults, gateways, grants, and live generation pins."</p><button class="danger-button" type="button" disabled=move || busy.get() on:click=on_plan>"Delete"</button>{move || error.get().map(|detail| view! { <InlineError detail=detail/> })}{move || pending.get().map(|reviewed| view! { <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/> })}</section> }
}

fn endpoint_host(kind: &str, value: &str) -> Result<aos_hub_api::EndpointHost, String> {
    use aos_hub_api::endpoint_host::Host;
    let host = match kind {
        "domain" if !value.trim().is_empty() => Host::DomainId(value.trim().to_string()),
        "ipv4" => match IpAddr::from_str(value.trim())
            .map_err(|_| "Host is not a valid IPv4 address".to_string())?
        {
            IpAddr::V4(address) => Host::Ipv4(address.octets().to_vec()),
            IpAddr::V6(_) => return Err("Host is not an IPv4 address".to_string()),
        },
        "ipv6" => match IpAddr::from_str(value.trim())
            .map_err(|_| "Host is not a valid IPv6 address".to_string())?
        {
            IpAddr::V6(address) => Host::Ipv6(address.octets().to_vec()),
            IpAddr::V4(_) => return Err("Host is not an IPv6 address".to_string()),
        },
        "domain" => return Err("Managed domain ID is required".to_string()),
        _ => return Err("Unsupported endpoint host kind".to_string()),
    };
    Ok(aos_hub_api::EndpointHost { host: Some(host) })
}
fn ingress_name(value: i32) -> &'static str {
    match aos_hub_api::EndpointIngressKind::try_from(value)
        .unwrap_or(aos_hub_api::EndpointIngressKind::Unspecified)
    {
        aos_hub_api::EndpointIngressKind::Hub => "hub",
        aos_hub_api::EndpointIngressKind::External => "external",
        aos_hub_api::EndpointIngressKind::Layer7 => "layer7",
        aos_hub_api::EndpointIngressKind::Unspecified => "hub",
    }
}
/// Formats the actual IP origin or a managed-domain reference without inventing a hostname.
pub(super) fn endpoint_identity(endpoint: &aos_hub_api::Endpoint) -> String {
    let Some(host) = endpoint.host.as_ref().and_then(|value| value.host.as_ref()) else {
        return "Unknown endpoint host".to_string();
    };

    match host {
        aos_hub_api::endpoint_host::Host::DomainId(value) => {
            format!("Managed domain {value}")
        }
        aos_hub_api::endpoint_host::Host::Ipv4(bytes) => {
            let host = bytes
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(".");
            format!("{}://{}:{}", endpoint.scheme, host, endpoint.effective_port)
        }
        aos_hub_api::endpoint_host::Host::Ipv6(bytes) => {
            match <[u8; 16]>::try_from(bytes.as_slice()) {
                Ok(bytes) => format!(
                    "{}://[{}]:{}",
                    endpoint.scheme,
                    std::net::Ipv6Addr::from(bytes),
                    endpoint.effective_port
                ),
                Err(_) => "Invalid IPv6 endpoint".to_string(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_endpoint_revision_omits_tls_configuration() {
        let revision = crate::topology_models::build_endpoint_revision(
            "http",
            "3",
            "external",
            "listener:cdn",
            "ignored",
            "ignored",
            true,
            "",
        )
        .expect("HTTP endpoint revision");
        assert_eq!(revision.boundary_revision, 3);
        assert!(revision.tls.is_none());
    }

    #[test]
    fn https_endpoint_revision_requires_tls_identity() {
        let error = crate::topology_models::build_endpoint_revision(
            "https",
            "1",
            "external",
            "listener:cdn",
            "",
            "",
            false,
            "",
        )
        .expect_err("missing HTTPS TLS identity must fail");
        assert!(error.contains("TLS provider"));
    }

    #[test]
    fn external_domain_supplies_endpoint_tls_defaults() {
        let domain = aos_hub_api::Domain {
            stable_id: "domain:cdn".to_string(),
            desired: Some(aos_hub_api::DomainDesiredState {
                certificate_configuration: Some(aos_hub_api::CertificateConfiguration {
                    configuration: Some(
                        aos_hub_api::certificate_configuration::Configuration::External(
                            aos_hub_api::ExternalCertificateConfiguration {
                                certificate_secret_ref: "secret:cdn-cert".to_string(),
                            },
                        ),
                    ),
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(
            domain_tls_defaults(&domain),
            ("external".to_string(), "secret:cdn-cert".to_string())
        );
    }

    #[test]
    fn managed_domain_identity_is_not_rendered_as_a_hostname() {
        let endpoint = aos_hub_api::Endpoint {
            scheme: "https".to_string(),
            effective_port: 443,
            host: Some(aos_hub_api::EndpointHost {
                host: Some(aos_hub_api::endpoint_host::Host::DomainId(
                    "domain:cdn".to_string(),
                )),
            }),
            ..Default::default()
        };

        assert_eq!(endpoint_identity(&endpoint), "Managed domain domain:cdn");
    }
}
