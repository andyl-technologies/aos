//! Domain and revisioned delivery-network workflows.
//!
//! A domain is naming and certificate intent. Network policies, delivery
//! endpoints, and gateways are separate resources layered above it;
//! this module never presents them as one overloaded frontend.

use crate::mutation::spawn_workflow_task as spawn_local;
use leptos::ev::SubmitEvent;
use leptos::prelude::*;

use crate::components::{HelpTooltip, InlineError, ReviewedPlanCard, StatusBadge};
use crate::mutation::{PendingPlan, idempotency_key, watch_draft};
use crate::transport::ApiClient;
use aos_hub_ui::{ConsoleRoute, ConsoleScope};

use super::network_policies::NetworkPolicyWorkflow;
use super::organization_scope::organization_authorization_scope;

/// Renders networking workflows for instance and organization scopes.
#[component]
pub(super) fn NetworkingWorkflow(route: ConsoleRoute, client: ApiClient) -> impl IntoView {
    match (&route.scope, route.page.key) {
        (ConsoleScope::Instance, "domains") => {
            view! { <Domains client=client owner_scope_key="instance".to_string()/> }.into_any()
        }
        (ConsoleScope::Instance, "domains-new") => view! {
            <Domains client=client owner_scope_key="instance".to_string() creation_only=true/>
        }
        .into_any(),
        (ConsoleScope::Organization { slug }, "domains") => {
            view! { <OrganizationDomains client=client organization=slug.clone() creation_only=false/> }.into_any()
        }
        (ConsoleScope::Organization { slug }, "domains-new") => {
            view! { <OrganizationDomains client=client organization=slug.clone() creation_only=true/> }.into_any()
        }
        _ => view! { <NetworkPolicyWorkflow route=route client=client/> }.into_any(),
    }
}

#[component]
fn OrganizationDomains(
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
        <Domains client=client owner_scope_key=owner_scope_key.clone() organization=organization.clone() creation_only=creation_only/>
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
fn Domains(
    client: ApiClient,
    owner_scope_key: String,
    #[prop(optional)] organization: Option<String>,
    #[prop(optional)] creation_only: bool,
) -> impl IntoView {
    let can_create = client.allows("domain.manage");
    let create_href = can_create.then(|| {
        organization.as_ref().map_or_else(
            || "/-/instance/domains/new".to_string(),
            |slug| format!("/-/org/{slug}/domains/new"),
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
                .collect_pages::<_, aos_hub_api::ListDomainsResponse, _, _, _>(
                    aos_hub_api::DOMAIN_SERVICE_LIST_DOMAINS_PATH,
                    move |page_token| aos_hub_api::ListDomainsRequest {
                        owner_scope_key: owner_scope_key.clone(),
                        page_size: 100,
                        page_token,
                    },
                    |response| (response.domains, response.next_page_token),
                )
                .await
        }
    });
    let inventory_client = client.clone();
    let inventory_path = organization.as_ref().map_or_else(
        || "/-/instance/domains".to_string(),
        |slug| format!("/-/org/{slug}/domains"),
    );

    view! {
        <div class="workflow-stack">
            {(!creation_only).then(|| view! { <section class="panel resource-panel">
                <div class="section-heading">
                    <div>
                        <p class="section-kicker">"Naming and certificates"</p>
                        <div class="section-title">
                            <h2>"Domains"</h2>
                            <HelpTooltip term="Domains" summary="Domains capture DNS and certificate intent. Endpoints choose a domain and a network policy independently."/>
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
                        {create_href.map(|href| view! { <a class="button" href=href>"Add domain"</a> })}
                    </div>
                </div>
                <Suspense fallback=move || view! { <p class="loading-row">"Loading domains…"</p> }>
                    {move || { let client = inventory_client.clone(); Suspend::new(async move {
                        match inventory.await.as_ref() {
                            Ok(domains) if domains.is_empty() => view! { <p class="muted">"No managed domains in this scope."</p> }.into_any(),
                            Ok(domains) => view! { <div class="binding-list">{domains.iter().cloned().map(|domain| view! { <DomainCard client=client.clone() domain=domain/> }).collect_view()}</div> }.into_any(),
                            Err(failure) => view! { <InlineError detail=failure.to_string()/> }.into_any(),
                        }
                    }) }}
                </Suspense>
            </section> })}
            {creation_only.then(|| view! { <DomainCreate client=client owner_scope_key=owner_scope_key return_path=inventory_path/> })}
        </div>
    }
}

#[component]
fn DomainCreate(client: ApiClient, owner_scope_key: String, return_path: String) -> impl IntoView {
    let hostname = RwSignal::new(String::new());
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = hostname.get();
        },
        pending,
        error,
    );
    let plan_client = client.clone();

    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();
        let client = plan_client.clone();
        let idempotency_key = idempotency_key("domain-create");
        let request = aos_hub_api::PlanDomainMutationRequest {
            owner_scope_key: owner_scope_key.clone(),
            hostname: hostname.get_untracked().trim().to_ascii_lowercase(),
            idempotency_key: idempotency_key.clone(),
            expected_resource_version: String::new(),
        };
        let planned_epoch = draft_epoch.get_untracked();
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::DOMAIN_SERVICE_PLAN_CREATE_DOMAIN_PATH,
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
                .call::<_, aos_hub_api::DomainResponse>(
                    aos_hub_api::DOMAIN_SERVICE_CREATE_DOMAIN_PATH,
                    &reviewed.domain_apply(),
                )
                .await
            {
                Ok(_) => crate::app::navigate(&destination),
                Err(failure) => error.set(Some(failure.to_string())),
            };
            busy.set(false);
        });
    });

    view! { <section class="panel editor-panel"><div class="section-heading"><div><p class="section-kicker">"Hostname ownership"</p><h2>"Add domain"<HelpTooltip term="Add domain" summary="Create the durable hostname first, then configure DNS and certificate intent from its card."/></h2></div></div><form class="editor-form" on:submit=on_plan><label class="full-field"><span>"Hostname"<HelpTooltip term="Hostname" summary="Hostname identity is immutable. Configure DNS and certificates after creation."/></span><input required placeholder="packages.example.com" autocomplete="off" prop:value=move || hostname.get() on:input=move |event| hostname.set(event_target_value(&event))/></label><div class="form-actions"><a class="secondary-button" href=return_path>"Cancel"</a><button class="button" type="submit" disabled=move || busy.get()>"Review creation"</button></div></form>{move || error.get().map(|detail| view! { <InlineError detail=detail/> })}{move || pending.get().map(|reviewed| view! { <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/> })}</section> }
}

#[component]
fn DomainCard(client: ApiClient, domain: aos_hub_api::Domain) -> impl IntoView {
    let observed = domain.observed.clone().unwrap_or_default();
    let (badge_state, positive) =
        crate::topology_models::domain_observed_badge(domain.observed.as_ref());
    let can_manage = client.allows("domain.manage");
    let controls_requested = RwSignal::new(false);
    view! { <details class="binding-card" on:toggle=move |_| controls_requested.set(true)><summary><div><span class="resource-kind">"Domain"</span><h3>{domain.hostname.clone()}</h3><code>{domain.stable_id.clone()}</code></div><div class="binding-summary-state"><StatusBadge state=badge_state positive=positive/></div></summary><div class="binding-details"><div class="resource-identity"><div><span>"Owner"</span><code>{domain.owner_scope_key.clone()}</code></div><div><span>"Version"</span><code>{domain.resource_version.clone()}</code></div><div><span>"Observed"</span><strong>{format_timestamp(observed.observed_at)}</strong></div></div>{(!observed.error.is_empty()).then(|| view! { <InlineError detail=observed.error/> })}{move || controls_requested.get().then(|| if can_manage { view! { <div class="subworkflow-grid"><DomainDnsEditor client=client.clone() domain=domain.clone()/><DomainCertificateEditor client=client.clone() domain=domain.clone()/></div><div class="subworkflow-grid"><DomainVerify client=client.clone() domain=domain.clone()/><DomainDelete client=client.clone() domain=domain.clone()/></div> }.into_any() } else { view! { <p class="muted">"You have read-only access to this domain."</p> }.into_any() })}</div></details> }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DomainConfigurationKind {
    Dns,
    Certificate,
}

#[component]
fn DomainDnsEditor(client: ApiClient, domain: aos_hub_api::Domain) -> impl IntoView {
    let current = domain
        .desired
        .as_ref()
        .and_then(|desired| desired.dns_configuration.as_ref())
        .and_then(|configuration| configuration.configuration.as_ref());
    let (mode, expected_target, provider, zone_id, record_mode, target, ttl) = match current {
        Some(aos_hub_api::dns_configuration::Configuration::External(configuration)) => (
            "external".to_string(),
            configuration.expected_target.clone(),
            String::new(),
            String::new(),
            "cname".to_string(),
            String::new(),
            "300".to_string(),
        ),
        Some(aos_hub_api::dns_configuration::Configuration::HubManaged(configuration)) => (
            "hub".to_string(),
            String::new(),
            configuration.provider.clone(),
            configuration.zone_id.clone(),
            configuration.record_mode.clone(),
            configuration.target.clone(),
            configuration.ttl_seconds.to_string(),
        ),
        None => (
            "external".to_string(),
            String::new(),
            String::new(),
            String::new(),
            "cname".to_string(),
            String::new(),
            "300".to_string(),
        ),
    };
    let mode = RwSignal::new(mode);
    let expected_target = RwSignal::new(expected_target);
    let provider = RwSignal::new(provider);
    let zone_id = RwSignal::new(zone_id);
    let record_mode = RwSignal::new(record_mode);
    let target = RwSignal::new(target);
    let ttl = RwSignal::new(ttl);
    let pending = RwSignal::new(None::<(PendingPlan, DomainConfigurationKind)>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = mode.get();
            let _ = expected_target.get();
            let _ = provider.get();
            let _ = zone_id.get();
            let _ = record_mode.get();
            let _ = target.get();
            let _ = ttl.get();
        },
        pending,
        error,
    );
    let plan_client = client.clone();
    let stable_id = domain.stable_id;
    let version = domain.resource_version;
    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();
        let configuration = if mode.get_untracked() == "external" {
            aos_hub_api::dns_configuration::Configuration::External(
                aos_hub_api::ExternalDnsConfiguration {
                    expected_target: expected_target.get_untracked().trim().to_string(),
                },
            )
        } else {
            let ttl_seconds = match ttl.get_untracked().parse::<u32>() {
                Ok(value) => value,
                Err(_) => {
                    error.set(Some("DNS TTL must be an unsigned integer".to_string()));
                    return;
                }
            };
            aos_hub_api::dns_configuration::Configuration::HubManaged(
                aos_hub_api::HubManagedDnsConfiguration {
                    provider: provider.get_untracked().trim().to_string(),
                    zone_id: zone_id.get_untracked().trim().to_string(),
                    record_mode: record_mode.get_untracked(),
                    target: target.get_untracked().trim().to_string(),
                    ttl_seconds,
                },
            )
        };
        let client = plan_client.clone();
        let idempotency_key = idempotency_key("domain-dns");
        let request = aos_hub_api::PlanDomainDnsRequest {
            stable_id: stable_id.clone(),
            configuration: Some(aos_hub_api::DnsConfiguration {
                configuration: Some(configuration),
            }),
            expected_resource_version: version.clone(),
            idempotency_key: idempotency_key.clone(),
        };
        let planned_epoch = draft_epoch.get_untracked();
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::DOMAIN_SERVICE_PLAN_CONFIGURE_DOMAIN_DNS_PATH,
                    &request,
                )
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|response| PendingPlan::from_response(response, idempotency_key));
            if draft_epoch.get_untracked() == planned_epoch {
                match result {
                    Ok(reviewed) => pending.set(Some((reviewed, DomainConfigurationKind::Dns))),
                    Err(detail) => error.set(Some(detail)),
                };
            }
            busy.set(false);
        });
    };
    let on_apply = domain_configuration_apply(client, pending, error, busy);
    view! { <section class="subworkflow"><h4>"DNS intent"</h4><form class="stacked-form" on:submit=on_plan><label><span>"Management"</span><select prop:value=move || mode.get() on:change=move |event| mode.set(event_target_value(&event))><option value="external">"External DNS"</option><option value="hub">"Hub-managed DNS"</option></select></label>{move || if mode.get() == "external" { view! { <label><span>"Expected target"</span><input required prop:value=move || expected_target.get() on:input=move |event| expected_target.set(event_target_value(&event))/></label> }.into_any() } else { view! { <label><span>"Provider"</span><input required prop:value=move || provider.get() on:input=move |event| provider.set(event_target_value(&event))/></label><label><span>"Zone ID"</span><input required prop:value=move || zone_id.get() on:input=move |event| zone_id.set(event_target_value(&event))/></label><label><span>"Record mode"</span><select prop:value=move || record_mode.get() on:change=move |event| record_mode.set(event_target_value(&event))><option value="cname">"CNAME"</option><option value="a_aaaa">"A / AAAA"</option></select></label><label><span>"Target"</span><input required prop:value=move || target.get() on:input=move |event| target.set(event_target_value(&event))/></label><label><span>"TTL seconds"</span><input type="number" min="30" prop:value=move || ttl.get() on:input=move |event| ttl.set(event_target_value(&event))/></label> }.into_any() }}<button class="secondary-button" type="submit" disabled=move || busy.get()>"Review DNS change"</button></form>{move || error.get().map(|detail| view! { <InlineError detail=detail/> })}{move || pending.get().map(|(reviewed, _)| view! { <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/> })}</section> }
}

#[component]
fn DomainCertificateEditor(client: ApiClient, domain: aos_hub_api::Domain) -> impl IntoView {
    let current = domain
        .desired
        .as_ref()
        .and_then(|desired| desired.certificate_configuration.as_ref())
        .and_then(|configuration| configuration.configuration.as_ref());
    let (mode, issuer, challenge_provider, secret_ref) = match current {
        Some(aos_hub_api::certificate_configuration::Configuration::External(configuration)) => (
            "external".to_string(),
            "acme".to_string(),
            String::new(),
            configuration.certificate_secret_ref.clone(),
        ),
        Some(aos_hub_api::certificate_configuration::Configuration::HubManaged(configuration)) => (
            "hub".to_string(),
            configuration.issuer.clone(),
            configuration.dns_challenge_provider.clone(),
            String::new(),
        ),
        None => (
            "hub".to_string(),
            "acme".to_string(),
            String::new(),
            String::new(),
        ),
    };
    let mode = RwSignal::new(mode);
    let issuer = RwSignal::new(issuer);
    let challenge_provider = RwSignal::new(challenge_provider);
    let secret_ref = RwSignal::new(secret_ref);
    let pending = RwSignal::new(None::<(PendingPlan, DomainConfigurationKind)>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = mode.get();
            let _ = issuer.get();
            let _ = challenge_provider.get();
            let _ = secret_ref.get();
        },
        pending,
        error,
    );
    let plan_client = client.clone();
    let stable_id = domain.stable_id;
    let version = domain.resource_version;
    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();
        let configuration = if mode.get_untracked() == "external" {
            aos_hub_api::certificate_configuration::Configuration::External(
                aos_hub_api::ExternalCertificateConfiguration {
                    certificate_secret_ref: secret_ref.get_untracked().trim().to_string(),
                },
            )
        } else {
            aos_hub_api::certificate_configuration::Configuration::HubManaged(
                aos_hub_api::HubManagedCertificateConfiguration {
                    issuer: issuer.get_untracked().trim().to_string(),
                    dns_challenge_provider: challenge_provider.get_untracked().trim().to_string(),
                },
            )
        };
        let client = plan_client.clone();
        let idempotency_key = idempotency_key("domain-certificate");
        let request = aos_hub_api::PlanDomainCertificateRequest {
            stable_id: stable_id.clone(),
            configuration: Some(aos_hub_api::CertificateConfiguration {
                configuration: Some(configuration),
            }),
            expected_resource_version: version.clone(),
            idempotency_key: idempotency_key.clone(),
        };
        let planned_epoch = draft_epoch.get_untracked();
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::DOMAIN_SERVICE_PLAN_CONFIGURE_DOMAIN_CERTIFICATE_PATH,
                    &request,
                )
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|response| PendingPlan::from_response(response, idempotency_key));
            if draft_epoch.get_untracked() == planned_epoch {
                match result {
                    Ok(reviewed) => {
                        pending.set(Some((reviewed, DomainConfigurationKind::Certificate)))
                    }
                    Err(detail) => error.set(Some(detail)),
                };
            }
            busy.set(false);
        });
    };
    let on_apply = domain_configuration_apply(client, pending, error, busy);
    view! { <section class="subworkflow"><h4>"Certificate intent"</h4><form class="stacked-form" on:submit=on_plan><label><span>"Management"</span><select prop:value=move || mode.get() on:change=move |event| mode.set(event_target_value(&event))><option value="hub">"Hub-managed certificate"</option><option value="external">"External certificate secret"</option></select></label>{move || if mode.get() == "external" { view! { <label><span>"Certificate secret reference"</span><input required autocomplete="off" prop:value=move || secret_ref.get() on:input=move |event| secret_ref.set(event_target_value(&event))/></label> }.into_any() } else { view! { <label><span>"Issuer"</span><input required prop:value=move || issuer.get() on:input=move |event| issuer.set(event_target_value(&event))/></label><label><span>"DNS challenge provider"</span><input required prop:value=move || challenge_provider.get() on:input=move |event| challenge_provider.set(event_target_value(&event))/></label> }.into_any() }}<button class="secondary-button" type="submit" disabled=move || busy.get()>"Review certificate change"</button></form>{move || error.get().map(|detail| view! { <InlineError detail=detail/> })}{move || pending.get().map(|(reviewed, _)| view! { <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/> })}</section> }
}

fn domain_configuration_apply(
    client: ApiClient,
    pending: RwSignal<Option<(PendingPlan, DomainConfigurationKind)>>,
    error: RwSignal<Option<String>>,
    busy: RwSignal<bool>,
) -> Callback<()> {
    Callback::new(move |()| {
        let Some((reviewed, kind)) = pending.get_untracked() else {
            return;
        };
        let client = client.clone();
        let path = match kind {
            DomainConfigurationKind::Dns => aos_hub_api::DOMAIN_SERVICE_CONFIGURE_DOMAIN_DNS_PATH,
            DomainConfigurationKind::Certificate => {
                aos_hub_api::DOMAIN_SERVICE_CONFIGURE_DOMAIN_CERTIFICATE_PATH
            }
        };
        busy.set(true);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::DomainResponse>(
                    path,
                    &reviewed.domain_configuration_apply(),
                )
                .await
            {
                Ok(_) => crate::app::refresh(),
                Err(failure) => error.set(Some(failure.to_string())),
            };
            busy.set(false);
        });
    })
}

#[component]
fn DomainVerify(client: ApiClient, domain: aos_hub_api::Domain) -> impl IntoView {
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let stable_id = domain.stable_id;
    let version = domain.resource_version;
    let plan_client = client.clone();
    let on_plan = move |_| {
        let client = plan_client.clone();
        let idempotency_key = idempotency_key("domain-verify");
        let request = aos_hub_api::PlanVerifyDomainRequest {
            stable_id: stable_id.clone(),
            expected_resource_version: version.clone(),
            idempotency_key: idempotency_key.clone(),
        };
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::DOMAIN_SERVICE_PLAN_VERIFY_DOMAIN_PATH,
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
                .call::<_, aos_hub_api::OperationResponse>(
                    aos_hub_api::DOMAIN_SERVICE_VERIFY_DOMAIN_PATH,
                    &reviewed.topology_apply(),
                )
                .await
            {
                Ok(_) => crate::app::refresh(),
                Err(failure) => error.set(Some(failure.to_string())),
            };
            busy.set(false);
        });
    });
    view! { <section class="subworkflow"><h4>"Verify observations"</h4><p>"Probe configured DNS and certificate state; a click cannot assert success."</p><button class="secondary-button" type="button" disabled=move || busy.get() on:click=on_plan>"Verify"</button>{move || error.get().map(|detail| view! { <InlineError detail=detail/> })}{move || pending.get().map(|reviewed| view! { <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/> })}</section> }
}

#[component]
fn DomainDelete(client: ApiClient, domain: aos_hub_api::Domain) -> impl IntoView {
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let stable_id = domain.stable_id;
    let version = domain.resource_version;
    let plan_client = client.clone();
    let on_plan = move |_| {
        let client = plan_client.clone();
        let idempotency_key = idempotency_key("domain-delete");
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
                    aos_hub_api::DOMAIN_SERVICE_PLAN_DELETE_DOMAIN_PATH,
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
                    aos_hub_api::DOMAIN_SERVICE_DELETE_DOMAIN_PATH,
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
    view! { <section class="subworkflow danger-subworkflow"><h4>"Delete domain"</h4><p>"Deletion fails while defaults, endpoints, routes, or live pins reference this identity."</p><button class="danger-button" type="button" disabled=move || busy.get() on:click=on_plan>"Delete"</button>{move || error.get().map(|detail| view! { <InlineError detail=detail/> })}{move || pending.get().map(|reviewed| view! { <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/> })}</section> }
}

fn format_timestamp(value: i64) -> String {
    crate::formatting::format_utc_timestamp(value, "Not observed")
}
