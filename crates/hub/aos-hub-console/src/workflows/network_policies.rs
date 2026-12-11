//! Revisioned network-boundary identity and policy workflows.
//!
//! Stable boundary identity is edited separately from immutable policy
//! revisions. Activation and retirement remain explicit lifecycle operations,
//! so an editor cannot silently replace policy used by live endpoints.

use crate::mutation::spawn_workflow_task as spawn_local;
use leptos::ev::SubmitEvent;
use leptos::prelude::*;

use crate::components::{HashValue, HelpTooltip, InlineError, ReviewedPlanCard, StatusBadge};
use crate::mutation::{PendingPlan, idempotency_key, watch_draft};
use crate::transport::ApiClient;
use aos_hub_ui::{ConsoleRoute, ConsoleScope};

use super::endpoints::EndpointWorkflow;
use super::organization_scope::organization_authorization_scope;

/// Renders boundary workflows and delegates unrelated pages onward.
#[component]
pub(super) fn NetworkPolicyWorkflow(route: ConsoleRoute, client: ApiClient) -> impl IntoView {
    match (&route.scope, route.page.key) {
        (ConsoleScope::Instance, "boundaries") => view! {
            <NetworkPolicies client=client owner_scope_key="instance".to_string()/>
        }
        .into_any(),
        (ConsoleScope::Instance, "boundaries-new") => view! {
            <NetworkPolicies client=client owner_scope_key="instance".to_string() creation_only=true/>
        }
        .into_any(),
        (ConsoleScope::Organization { slug }, "boundaries") => view! {
            <OrganizationNetworkPolicies client=client organization=slug.clone() creation_only=false/>
        }
        .into_any(),
        (ConsoleScope::Organization { slug }, "boundaries-new") => view! {
            <OrganizationNetworkPolicies client=client organization=slug.clone() creation_only=true/>
        }
        .into_any(),
        _ => view! { <EndpointWorkflow route=route client=client/> }.into_any(),
    }
}

#[component]
fn OrganizationNetworkPolicies(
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
        <NetworkPolicies client=client owner_scope_key=owner_scope_key.clone() organization=organization.clone() creation_only=creation_only/>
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
fn NetworkPolicies(
    client: ApiClient,
    owner_scope_key: String,
    #[prop(optional)] organization: Option<String>,
    #[prop(optional)] creation_only: bool,
) -> impl IntoView {
    let include_granted = organization.is_some();
    let can_create = client.allows("network_policy.manage");
    let create_href = can_create.then(|| {
        organization.as_ref().map_or_else(
            || "/-/instance/network-policies/new".to_string(),
            |slug| format!("/-/org/{slug}/network-policies/new"),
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
                .collect_pages::<_, aos_hub_api::ListNetworkPoliciesResponse, _, _, _>(
                    aos_hub_api::NETWORK_POLICY_SERVICE_LIST_NETWORK_POLICIES_PATH,
                    move |page_token| aos_hub_api::ListTopologyResourcesRequest {
                        owner_scope_key: owner_scope_key.clone(),
                        page_size: 100,
                        page_token,
                        include_granted,
                    },
                    |response| (response.network_policies, response.next_page_token),
                )
                .await
        }
    });
    let view_client = client.clone();
    let card_scope = owner_scope_key.clone();
    let inventory_path = organization.as_ref().map_or_else(
        || "/-/instance/network-policies".to_string(),
        |slug| format!("/-/org/{slug}/network-policies"),
    );
    view! {
        <div class="workflow-stack">
            {(!creation_only).then(|| view! {
                <section class="panel resource-panel">
                    <div class="section-heading">
                        <div>
                            <p class="section-kicker">"Trust and reachability"</p>
                            <div class="section-title">
                                <h2>"Network policies"</h2>
                                <HelpTooltip term="Network policies" summary="Boundaries name verifiable network identity. Immutable revisions hold protected-transport, trusted-ingress, source, and probe policy."/>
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
                            {create_href.map(|href| view! { <a class="button" href=href>"Create network policy"</a> })}
                        </div>
                    </div>
                    <Suspense fallback=move || view! { <p class="loading-row">"Loading network policies…"</p> }>
                        {move || {
                            let client = view_client.clone();
                            let consumer_scope_key = card_scope.clone();
                            Suspend::new(async move {
                                match inventory.await.as_ref() {
                                    Ok(boundaries) if boundaries.is_empty() => view! { <p class="muted">"No network policies in this scope."</p> }.into_any(),
                                    Ok(boundaries) => view! { <div class="binding-list">{boundaries.iter().cloned().map(|boundary| view! { <NetworkPolicyCard client=client.clone() boundary=boundary consumer_scope_key=consumer_scope_key.clone()/> }).collect_view()}</div> }.into_any(),
                                    Err(failure) => view! { <InlineError detail=failure.to_string()/> }.into_any(),
                                }
                            })
                        }}
                    </Suspense>
                </section>
            })}
            {creation_only.then(|| view! { <NetworkPolicyCreate client=client owner_scope_key=owner_scope_key return_path=inventory_path/> })}
        </div>
    }
}

#[component]
fn NetworkPolicyCreate(
    client: ApiClient,
    owner_scope_key: String,
    return_path: String,
) -> impl IntoView {
    let stable_id = RwSignal::new(String::new());
    let name = RwSignal::new(String::new());
    let kind = RwSignal::new("vpn".to_string());
    let provider = RwSignal::new(String::new());
    let account = RwSignal::new(String::new());
    let resource_id = RwSignal::new(String::new());
    let listener_id = RwSignal::new(String::new());
    let allowlist_id = RwSignal::new(String::new());
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = stable_id.get();
            let _ = name.get();
            let _ = kind.get();
            let _ = provider.get();
            let _ = account.get();
            let _ = resource_id.get();
            let _ = listener_id.get();
            let _ = allowlist_id.get();
        },
        pending,
        error,
    );
    let plan_client = client.clone();
    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();
        let selected_kind = kind.get_untracked();
        let identity = match crate::topology_models::build_network_policy_identity(
            &selected_kind,
            &provider.get_untracked(),
            &account.get_untracked(),
            &resource_id.get_untracked(),
            &listener_id.get_untracked(),
            &allowlist_id.get_untracked(),
        ) {
            Ok(identity) => identity,
            Err(detail) => {
                error.set(Some(detail));
                return;
            }
        };
        let idempotency_key = idempotency_key("network-boundary-create");
        let request = match crate::topology_models::plan_create_network_policy_request(
            &stable_id.get_untracked(),
            &owner_scope_key,
            &name.get_untracked(),
            &selected_kind,
            identity,
            default_boundary_revision(),
            idempotency_key.clone(),
        ) {
            Ok(request) => request,
            Err(detail) => {
                error.set(Some(detail));
                return;
            }
        };
        let client = plan_client.clone();
        let planned_epoch = draft_epoch.get_untracked();
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::NETWORK_POLICY_SERVICE_PLAN_CREATE_NETWORK_POLICY_PATH,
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
                .call::<_, aos_hub_api::NetworkPolicyResponse>(
                    aos_hub_api::NETWORK_POLICY_SERVICE_CREATE_NETWORK_POLICY_PATH,
                    &reviewed.network_policy_apply(),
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
            <div class="section-heading">
                <div>
                    <p class="section-kicker">"Network identity"</p>
                    <h2>
                        "Create network policy"
                        <HelpTooltip term="Create network policy" summary="Identify the provider boundary first. Transport, trusted-ingress, source, and probe rules advance through reviewed revisions."/>
                    </h2>
                </div>
            </div>
            <form class="editor-form" on:submit=on_plan>
                <label>
                    <span>"Stable ID"</span>
                    <input required placeholder="boundary:corp-vpn" prop:value=move || stable_id.get() on:input=move |event| stable_id.set(event_target_value(&event))/>
                </label>
                <label>
                    <span>"Name"</span>
                    <input required prop:value=move || name.get() on:input=move |event| name.set(event_target_value(&event))/>
                </label>
                <label>
                    <span>"Identity kind"</span>
                    <select prop:value=move || kind.get() on:change=move |event| kind.set(event_target_value(&event))>
                        {crate::topology_models::NETWORK_POLICY_KIND_OPTIONS.iter().map(|(value, label)| view! {
                            <option value=*value>{*label}</option>
                        }).collect_view()}
                    </select>
                </label>
                {move || {
                    let selected_kind = kind.get();
                    if selected_kind == "source_allowlist" {
                        view! {
                            <label class="full-field">
                                <span>"Allowlist resource ID"</span>
                                <input required prop:value=move || allowlist_id.get() on:input=move |event| allowlist_id.set(event_target_value(&event))/>
                            </label>
                        }.into_any()
                    } else {
                        let uses_resource = crate::topology_models::network_policy_kind_uses_resource_id(&selected_kind);
                        let uses_listener = crate::topology_models::network_policy_kind_uses_listener_id(&selected_kind);
                        view! {
                            <label>
                                <span>"Provider"</span>
                                <input required prop:value=move || provider.get() on:input=move |event| provider.set(event_target_value(&event))/>
                            </label>
                            <label>
                                <span>"Account or tenant"</span>
                                <input required prop:value=move || account.get() on:input=move |event| account.set(event_target_value(&event))/>
                            </label>
                            {uses_resource.then(|| view! {
                                <label>
                                    <span>"Provider resource ID"</span>
                                    <input required prop:value=move || resource_id.get() on:input=move |event| resource_id.set(event_target_value(&event))/>
                                </label>
                            })}
                            {uses_listener.then(|| view! {
                                <label>
                                    <span>"Listener ID"</span>
                                    <input required prop:value=move || listener_id.get() on:input=move |event| listener_id.set(event_target_value(&event))/>
                                </label>
                            })}
                        }.into_any()
                    }
                }}
                <div class="form-actions">
                    <a class="secondary-button" href=return_path>"Cancel"</a>
                    <button class="button" type="submit" disabled=move || busy.get()>"Review creation"</button>
                </div>
            </form>
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || pending.get().map(|reviewed| view! { <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/> })}
        </section>
    }
}

#[component]
fn NetworkPolicyCard(
    client: ApiClient,
    boundary: aos_hub_api::NetworkPolicy,
    consumer_scope_key: String,
) -> impl IntoView {
    let has_default_revision = boundary.default_revision > 0;
    let owned = boundary.owner_scope_key == consumer_scope_key;
    let can_manage = owned && client.allows("network_policy.manage");
    let can_grant = owned && client.allows("network_policy.grant");
    let controls_requested = RwSignal::new(false);
    view! { <details class="binding-card" on:toggle=move |_| controls_requested.set(true)><summary><div><span class="resource-kind">{if owned { boundary.kind.clone() } else { "granted".to_string() }}</span><h3>{boundary.name.clone()}</h3><code>{boundary.stable_id.clone()}</code></div><div class="binding-summary-state"><StatusBadge state=format!("revision {}", boundary.default_revision) positive=has_default_revision/></div></summary><div class="binding-details"><div class="resource-identity"><div><span>"Owner"</span><code>{boundary.owner_scope_key.clone()}</code></div><div><span>"Identity fingerprint"</span><HashValue value=boundary.identity_fingerprint.clone()/></div><div><span>"Version"</span><code>{boundary.resource_version.clone()}</code></div></div>{move || controls_requested.get().then(|| view! { <BoundaryRevisions client=client.clone() boundary=boundary.clone() can_manage=can_manage/>{can_manage.then(|| view! { <BoundaryRevisionCreate client=client.clone() boundary=boundary.clone()/> })}{owned.then(|| view! { <BoundaryGrants client=client.clone() boundary=boundary.clone() can_grant=can_grant/> })}{can_manage.then(|| view! { <BoundaryDelete client=client.clone() boundary=boundary.clone()/> })}{(owned && !can_manage && !can_grant).then(|| view! { <p class="muted">"You have read-only access to this network policy."</p> })} })}</div></details> }
}

#[component]
fn BoundaryRevisions(
    client: ApiClient,
    boundary: aos_hub_api::NetworkPolicy,
    can_manage: bool,
) -> impl IntoView {
    let boundary_id = boundary.stable_id;
    let read_client = client.clone();
    let revisions = LocalResource::new(move || {
        let client = read_client.clone();
        let boundary_id = boundary_id.clone();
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
    view! { <section class="subworkflow"><h4>"Immutable revisions"</h4><Suspense fallback=move || view! { <p class="loading-row">"Loading revisions…"</p> }>{move || { let client = client.clone(); Suspend::new(async move { match revisions.await.as_ref() { Ok(revisions) => view! { <div class="compact-list">{revisions.iter().cloned().map(|revision| view! { <BoundaryRevisionRow client=client.clone() revision=revision can_manage=can_manage/> }).collect_view()}</div> }.into_any(), Err(failure) => view! { <InlineError detail=failure.to_string()/> }.into_any() } }) }}</Suspense></section> }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BoundaryLifecycleAction {
    Activate,
    Retire,
}

#[component]
fn BoundaryRevisionRow(
    client: ApiClient,
    revision: aos_hub_api::NetworkPolicyRevision,
    can_manage: bool,
) -> impl IntoView {
    let lifecycle = revision.lifecycle.clone().unwrap_or_default();
    let observation = revision.observation.clone().unwrap_or_default();
    let mode = RwSignal::new("overlap".to_string());
    let make_default = RwSignal::new(true);
    let pin_resolutions = RwSignal::new(Vec::<crate::topology_models::PinResolutionDraft>::new());
    let pending = RwSignal::new(None::<(PendingPlan, BoundaryLifecycleAction)>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = mode.get();
            let _ = make_default.get();
            let _ = pin_resolutions.get();
        },
        pending,
        error,
    );
    let plan_client = client.clone();
    let request_revision = revision.clone();
    let lifecycle_version = lifecycle.resource_version.clone();
    let plan_action = Callback::new(move |action: BoundaryLifecycleAction| {
        let client = plan_client.clone();
        let idempotency_key = idempotency_key(match action {
            BoundaryLifecycleAction::Activate => "boundary-activate",
            BoundaryLifecycleAction::Retire => "boundary-retire",
        });
        let request = match crate::topology_models::plan_network_policy_lifecycle_request(
            &request_revision.boundary_id,
            request_revision.revision,
            action == BoundaryLifecycleAction::Activate,
            &mode.get_untracked(),
            make_default.get_untracked(),
            &lifecycle_version,
            idempotency_key.clone(),
            &pin_resolutions.get_untracked(),
        ) {
            Ok(request) => request,
            Err(detail) => {
                error.set(Some(detail));
                return;
            }
        };
        let path = match action {
            BoundaryLifecycleAction::Activate => {
                aos_hub_api::NETWORK_POLICY_SERVICE_PLAN_ACTIVATE_NETWORK_POLICY_REVISION_PATH
            }
            BoundaryLifecycleAction::Retire => {
                aos_hub_api::NETWORK_POLICY_SERVICE_PLAN_RETIRE_NETWORK_POLICY_REVISION_PATH
            }
        };
        let planned_epoch = draft_epoch.get_untracked();
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(path, &request)
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|response| PendingPlan::from_response(response, idempotency_key));
            if draft_epoch.get_untracked() == planned_epoch {
                match result {
                    Ok(reviewed) => pending.set(Some((reviewed, action))),
                    Err(detail) => error.set(Some(detail)),
                };
            }
            busy.set(false);
        });
    });
    let on_apply = Callback::new(move |()| {
        let Some((reviewed, action)) = pending.get_untracked() else {
            return;
        };
        let client = client.clone();
        let path = match action {
            BoundaryLifecycleAction::Activate => {
                aos_hub_api::NETWORK_POLICY_SERVICE_ACTIVATE_NETWORK_POLICY_REVISION_PATH
            }
            BoundaryLifecycleAction::Retire => {
                aos_hub_api::NETWORK_POLICY_SERVICE_RETIRE_NETWORK_POLICY_REVISION_PATH
            }
        };
        busy.set(true);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::NetworkPolicyRevisionResponse>(
                    path,
                    &reviewed.network_policy_lifecycle_apply(),
                )
                .await
            {
                Ok(_) => crate::app::refresh(),
                Err(failure) => error.set(Some(failure.to_string())),
            };
            busy.set(false);
        });
    });
    let lifecycle_label = crate::topology_models::display_state(&lifecycle.state);
    let observation_label = crate::topology_models::display_state(&observation.state);
    let is_staged = lifecycle.state == "staged";
    view! {
        <div class="revision-card">
            <div class="compact-list-row">
                <div>
                    <strong>{format!("Revision {}", revision.revision)}</strong>
                    <span>{format!("{lifecycle_label} · observation {observation_label}")}</span>
                    <HashValue value=revision.content_digest/>
                </div>
                <StatusBadge state=lifecycle_label positive=lifecycle.state == "active"/>
            </div>
            {(!observation.error.is_empty()).then(|| view! { <InlineError detail=observation.error.clone()/> })}
            {(can_manage && matches!(lifecycle.state.as_str(), "staged" | "active" | "retiring")).then(|| view! {
                <div class="inline-controls">
                    {is_staged.then(|| view! {
                        <select prop:value=move || mode.get() on:change=move |event| mode.set(event_target_value(&event))>
                            <option value="overlap">"Overlap"</option>
                            <option value="coordinated">"Coordinated"</option>
                        </select>
                        <label class="inline-check">
                            <input type="checkbox" prop:checked=move || make_default.get() on:change=move |event| make_default.set(event_target_checked(&event))/>
                            <span>"Default for new plans"</span>
                        </label>
                        <button class="secondary-button" type="button" disabled=move || busy.get() on:click=move |_| plan_action.run(BoundaryLifecycleAction::Activate)>"Review activation"</button>
                    })}
                    {matches!(lifecycle.state.as_str(), "active" | "retiring").then(|| view! {
                        <button class="danger-button" type="button" disabled=move || busy.get() on:click=move |_| plan_action.run(BoundaryLifecycleAction::Retire)>"Review retirement"</button>
                    })}
                </div>
            })}
            {(can_manage && is_staged).then(|| view! {
                {move || (mode.get() == "coordinated").then(|| view! {
                    <PinResolutionEditor
                        drafts=pin_resolutions
                        heading="Coordinated activation pin resolutions"
                    />
                })}
            })}
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || pending.get().map(|(reviewed, _)| {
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
        </div>
    }
}

#[component]
fn BoundaryRevisionCreate(
    client: ApiClient,
    boundary: aos_hub_api::NetworkPolicy,
) -> impl IntoView {
    let protected = RwSignal::new(true);
    let trusted = RwSignal::new("none".to_string());
    let ca_ref = RwSignal::new(String::new());
    let sans = RwSignal::new(String::new());
    let issuer = RwSignal::new(String::new());
    let audience = RwSignal::new(String::new());
    let verification_ref = RwSignal::new(String::new());
    let cidrs = RwSignal::new(String::new());
    let probe_ref = RwSignal::new(String::new());
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = protected.get();
            let _ = trusted.get();
            let _ = ca_ref.get();
            let _ = sans.get();
            let _ = issuer.get();
            let _ = audience.get();
            let _ = verification_ref.get();
            let _ = cidrs.get();
            let _ = probe_ref.get();
        },
        pending,
        error,
    );
    let boundary_id = boundary.stable_id;
    let version = boundary.resource_version;
    let plan_client = client.clone();
    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();
        let trusted_ingress = match trusted_ingress(
            &trusted.get_untracked(),
            &ca_ref.get_untracked(),
            &sans.get_untracked(),
            &issuer.get_untracked(),
            &audience.get_untracked(),
            &verification_ref.get_untracked(),
        ) {
            Ok(value) => value,
            Err(detail) => {
                error.set(Some(detail));
                return;
            }
        };
        let client = plan_client.clone();
        let idempotency_key = idempotency_key("boundary-revision");
        let request = aos_hub_api::PlanNetworkPolicyRevisionRequest {
            boundary_id: boundary_id.clone(),
            spec: Some(aos_hub_api::NetworkPolicyRevisionSpec {
                protected_transport_required: protected.get_untracked(),
                trusted_ingress: Some(trusted_ingress),
                source_allowlist_cidrs: split_values(&cidrs.get_untracked()),
                probe_location_configuration_ref: probe_ref.get_untracked().trim().to_string(),
            }),
            expected_resource_version: version.clone(),
            idempotency_key: idempotency_key.clone(),
            update_mask: vec![
                "protected_transport_required".into(),
                "trusted_ingress".into(),
                "source_allowlist_cidrs".into(),
                "probe_location_configuration_ref".into(),
            ],
        };
        let planned_epoch = draft_epoch.get_untracked();
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::NETWORK_POLICY_SERVICE_PLAN_REVISE_NETWORK_POLICY_PATH,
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
                .call::<_, aos_hub_api::NetworkPolicyRevisionResponse>(
                    aos_hub_api::NETWORK_POLICY_SERVICE_REVISE_NETWORK_POLICY_PATH,
                    &reviewed.network_policy_revision_apply(),
                )
                .await
            {
                Ok(_) => crate::app::refresh(),
                Err(failure) => error.set(Some(failure.to_string())),
            };
            busy.set(false);
        });
    });
    view! { <section class="subworkflow"><h4>"Stage new revision"</h4><form class="stacked-form" on:submit=on_plan><label class="inline-check"><input type="checkbox" prop:checked=move || protected.get() on:change=move |event| protected.set(event_target_checked(&event))/><span>"Require protected transport"</span></label><label><span>"Trusted ingress"</span><select prop:value=move || trusted.get() on:change=move |event| trusted.set(event_target_value(&event))><option value="none">"None"</option><option value="mtls">"mTLS"</option><option value="signed-assertion">"Signed assertion"</option></select></label>{move || match trusted.get().as_str() { "mtls" => view! { <label><span>"CA secret reference"</span><input required prop:value=move || ca_ref.get() on:input=move |event| ca_ref.set(event_target_value(&event))/></label><label><span>"Allowed client SANs"</span><textarea rows="3" prop:value=move || sans.get() on:input=move |event| sans.set(event_target_value(&event))></textarea></label> }.into_any(), "signed-assertion" => view! { <label><span>"Issuer"</span><input required prop:value=move || issuer.get() on:input=move |event| issuer.set(event_target_value(&event))/></label><label><span>"Audience"</span><input required prop:value=move || audience.get() on:input=move |event| audience.set(event_target_value(&event))/></label><label><span>"Verification-key secret reference"</span><input required prop:value=move || verification_ref.get() on:input=move |event| verification_ref.set(event_target_value(&event))/></label> }.into_any(), _ => ().into_any() }}<label><span>"Source CIDRs (one per line)"</span><textarea rows="4" prop:value=move || cidrs.get() on:input=move |event| cidrs.set(event_target_value(&event))></textarea></label><label><span>"Probe-location configuration reference"</span><input prop:value=move || probe_ref.get() on:input=move |event| probe_ref.set(event_target_value(&event))/></label><button class="secondary-button" type="submit" disabled=move || busy.get()>"Review revision"</button></form>{move || error.get().map(|detail| view! { <InlineError detail=detail/> })}{move || pending.get().map(|reviewed| view! { <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/> })}</section> }
}

#[component]
fn BoundaryGrants(
    client: ApiClient,
    boundary: aos_hub_api::NetworkPolicy,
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
    let boundary_id = boundary.stable_id.clone();
    let plan_client = client.clone();
    let row_client = client.clone();
    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();
        let client = plan_client.clone();
        let idempotency_key = idempotency_key("boundary-grant");
        let request = crate::topology_models::plan_new_consumer_grant_request(
            "network_policy",
            &boundary_id,
            0,
            &scope.get_untracked(),
            idempotency_key.clone(),
        );
        let planned_epoch = draft_epoch.get_untracked();
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::NETWORK_POLICY_SERVICE_PLAN_GRANT_NETWORK_POLICY_SCOPE_PATH,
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
                    aos_hub_api::NETWORK_POLICY_SERVICE_GRANT_NETWORK_POLICY_SCOPE_PATH,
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
                {boundary.grants.into_iter().filter(|grant| grant.state == "active").map(|grant| view! {
                    <BoundaryGrantRow client=row_client.clone() grant=grant can_grant=can_grant/>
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
fn BoundaryGrantRow(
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
    let plan_client = client.clone();
    let request_grant = grant.clone();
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
        let idempotency_key = idempotency_key("boundary-revoke");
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
                    aos_hub_api::NETWORK_POLICY_SERVICE_PLAN_REVOKE_NETWORK_POLICY_SCOPE_PATH,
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
                    aos_hub_api::NETWORK_POLICY_SERVICE_REVOKE_NETWORK_POLICY_SCOPE_PATH,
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
    let has_live_pins = !live_pin_impacts.is_empty();
    view! {
        <div class="compact-list-row">
            <div>
                <code>{grant.consumer_scope_key}</code>
                <span>{format!("{} live pins", grant.live_pin_count)}</span>
                {has_live_pins.then(|| view! { <PinImpactsList impacts=live_pin_impacts/> })}
            </div>
            {can_grant.then(|| view! {
                <button class="table-action" type="button" disabled=move || busy.get() on:click=on_plan>"Review revoke"</button>
            })}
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

/// Renders live pin impacts returned on a grant or reviewed plan.
#[component]
pub(super) fn PinImpactsList(impacts: Vec<aos_hub_api::TopologyPinImpact>) -> impl IntoView {
    view! {
        <div class="warning-list">
            <strong>"Live pin impacts"</strong>
            <ul>
                {impacts.into_iter().map(|impact| view! {
                    <li><code>{crate::topology_models::format_pin_impact_summary(&impact)}</code></li>
                }).collect_view()}
            </ul>
        </div>
    }
}

/// Renders grant-revocation pin resolution controls expanded automatically when
/// live pins exist, or collapsed behind an advanced disclosure otherwise.
#[component]
pub(super) fn GrantPinResolutionsSection(
    drafts: RwSignal<Vec<crate::topology_models::PinResolutionDraft>>,
    expanded_by_default: bool,
) -> impl IntoView {
    if expanded_by_default {
        view! {
            <PinResolutionEditor
                drafts=drafts
                heading="Grant revocation pin resolutions"
            />
        }
        .into_any()
    } else {
        view! {
            <details class="advanced-controls">
                <summary>"Pin resolutions (optional when 0 live pins)"</summary>
                <PinResolutionEditor
                    drafts=drafts
                    heading="Grant revocation pin resolutions"
                />
            </details>
        }
        .into_any()
    }
}

/// Interactive editor for exact [`aos_hub_api::PinResolution`] entries submitted
/// during grant revocation and coordinated boundary revision activation.
#[component]
pub(super) fn PinResolutionEditor(
    drafts: RwSignal<Vec<crate::topology_models::PinResolutionDraft>>,
    #[prop(default = true)] allow_add: bool,
    #[prop(default = "Pin resolutions")] heading: &'static str,
) -> impl IntoView {
    view! {
        <div class="subworkflow">
            <div class="compact-list-row">
                <strong>{heading}</strong>
                {allow_add.then(|| view! {
                    <button
                        class="secondary-button"
                        type="button"
                        on:click=move |_| {
                            drafts.update(|rows| {
                                rows.push(crate::topology_models::PinResolutionDraft::blank_manual());
                            });
                        }
                    >
                        "Add pin resolution"
                    </button>
                })}
            </div>
            {move || {
                let rows = drafts.get();
                if rows.is_empty() {
                    return view! {
                        <p class="muted">"No pin resolutions configured."</p>
                    }
                    .into_any();
                }
                view! {
                    <div class="binding-list">
                        {rows
                            .into_iter()
                            .enumerate()
                            .map(|(index, row)| {
                                let action_choices = row.available_actions();
                                let needs_replacement =
                                    matches!(row.action.as_str(), "move_endpoint" | "replace_route");
                                let replacement_label = if row.action == "move_endpoint" {
                                    "Replacement endpoint stable ID"
                                } else {
                                    "Replacement route stable ID"
                                };
                                let target_summary = if row.target_kind.is_empty() {
                                    "Manual pin resolution".to_string()
                                } else {
                                    format!(
                                        "{} {}",
                                        row.target_kind, row.source_target_stable_id
                                    )
                                };
                                view! {
                                    <article class="revision-card">
                                        <div class="compact-list-row">
                                            <strong>{target_summary}</strong>
                                            <button
                                                class="table-action"
                                                type="button"
                                                on:click=move |_| {
                                                    drafts.update(|items| {
                                                        if index < items.len() {
                                                            items.remove(index);
                                                        }
                                                    });
                                                }
                                            >
                                                "Remove"
                                            </button>
                                        </div>
                                        <div class="editor-form compact-form">
                                            <label>
                                                <span>"Pin ID"</span>
                                                <input
                                                    required
                                                    placeholder="pin:..."
                                                    prop:value=row.pin_id
                                                    on:input=move |event| {
                                                        let value = event_target_value(&event);
                                                        drafts.update(|items| {
                                                            if let Some(item) = items.get_mut(index) {
                                                                item.pin_id = value;
                                                            }
                                                        });
                                                    }
                                                />
                                            </label>
                                            <label>
                                                <span>"Resolution action"</span>
                                                <select
                                                    prop:value=row.action
                                                    on:change=move |event| {
                                                        let value = event_target_value(&event);
                                                        drafts.update(|items| {
                                                            if let Some(item) = items.get_mut(index) {
                                                                if value == "move_endpoint"
                                                                    && item.replacement_stable_id.trim().is_empty()
                                                                    && !item.source_target_stable_id.is_empty()
                                                                {
                                                                    item.replacement_stable_id =
                                                                        item.source_target_stable_id.clone();
                                                                }
                                                                if value == "move_endpoint"
                                                                    && item
                                                                        .replacement_expected_resource_version
                                                                        .trim()
                                                                        .is_empty()
                                                                    && !item
                                                                        .expected_source_resource_version
                                                                        .is_empty()
                                                                {
                                                                    item.replacement_expected_resource_version =
                                                                        item.expected_source_resource_version.clone();
                                                                }
                                                                item.action = value;
                                                            }
                                                        });
                                                    }
                                                >
                                                    {action_choices
                                                        .into_iter()
                                                        .map(|choice| {
                                                            let label = match choice {
                                                                "move_endpoint" => "Move endpoint generation",
                                                                "replace_route" => "Replace route",
                                                                _ => "Release pin",
                                                            };
                                                            view! { <option value=choice>{label}</option> }
                                                        })
                                                        .collect_view()}
                                                </select>
                                            </label>
                                            <label>
                                                <span>"Expected source version (CAS)"</span>
                                                <input
                                                    required
                                                    placeholder="1"
                                                    prop:value=row.expected_source_resource_version
                                                    on:input=move |event| {
                                                        let value = event_target_value(&event);
                                                        drafts.update(|items| {
                                                            if let Some(item) = items.get_mut(index) {
                                                                item.expected_source_resource_version = value;
                                                            }
                                                        });
                                                    }
                                                />
                                            </label>
                                            {needs_replacement.then(|| view! {
                                                <label>
                                                    <span>{replacement_label}</span>
                                                    <input
                                                        required
                                                        prop:value=row.replacement_stable_id
                                                        on:input=move |event| {
                                                            let value = event_target_value(&event);
                                                            drafts.update(|items| {
                                                                if let Some(item) = items.get_mut(index) {
                                                                    item.replacement_stable_id = value;
                                                                }
                                                            });
                                                        }
                                                    />
                                                </label>
                                                <label>
                                                    <span>"Replacement generation"</span>
                                                    <input
                                                        type="number"
                                                        min="1"
                                                        required
                                                        prop:value=row.replacement_generation
                                                        on:input=move |event| {
                                                            let value = event_target_value(&event);
                                                            drafts.update(|items| {
                                                                if let Some(item) = items.get_mut(index) {
                                                                    item.replacement_generation = value;
                                                                }
                                                            });
                                                        }
                                                    />
                                                </label>
                                                <label>
                                                    <span>"Replacement configuration digest"</span>
                                                    <input
                                                        required
                                                        placeholder="sha256:..."
                                                        prop:value=row.replacement_configuration_digest
                                                        on:input=move |event| {
                                                            let value = event_target_value(&event);
                                                            drafts.update(|items| {
                                                                if let Some(item) = items.get_mut(index) {
                                                                    item.replacement_configuration_digest = value;
                                                                }
                                                            });
                                                        }
                                                    />
                                                </label>
                                                <label>
                                                    <span>"Replacement resource version (CAS)"</span>
                                                    <input
                                                        required
                                                        placeholder="1"
                                                        prop:value=row.replacement_expected_resource_version
                                                        on:input=move |event| {
                                                            let value = event_target_value(&event);
                                                            drafts.update(|items| {
                                                                if let Some(item) = items.get_mut(index) {
                                                                    item.replacement_expected_resource_version = value;
                                                                }
                                                            });
                                                        }
                                                    />
                                                </label>
                                            })}
                                        </div>
                                    </article>
                                }
                            })
                            .collect_view()}
                    </div>
                }
                .into_any()
            }}
        </div>
    }
}

#[component]
fn BoundaryDelete(client: ApiClient, boundary: aos_hub_api::NetworkPolicy) -> impl IntoView {
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let stable_id = boundary.stable_id;
    let version = boundary.resource_version;
    let plan_client = client.clone();
    let on_plan = move |_| {
        let client = plan_client.clone();
        let idempotency_key = idempotency_key("boundary-delete");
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
                    aos_hub_api::NETWORK_POLICY_SERVICE_PLAN_DELETE_NETWORK_POLICY_PATH,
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
                    aos_hub_api::NETWORK_POLICY_SERVICE_DELETE_NETWORK_POLICY_PATH,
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
    view! { <section class="subworkflow danger-subworkflow"><h4>"Delete network policy"</h4><p>"Public identity is permanent; other network policies remain blocked by endpoints, grants, routes, or live pins."</p><button class="danger-button" type="button" disabled=move || busy.get() on:click=on_plan>"Delete"</button>{move || error.get().map(|detail| view! { <InlineError detail=detail/> })}{move || pending.get().map(|reviewed| view! { <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/> })}</section> }
}

fn default_boundary_revision() -> aos_hub_api::NetworkPolicyRevisionSpec {
    aos_hub_api::NetworkPolicyRevisionSpec {
        protected_transport_required: true,
        trusted_ingress: Some(aos_hub_api::TrustedIngressConfiguration {
            configuration: Some(
                aos_hub_api::trusted_ingress_configuration::Configuration::None(true),
            ),
        }),
        source_allowlist_cidrs: Vec::new(),
        probe_location_configuration_ref: String::new(),
    }
}
fn trusted_ingress(
    kind: &str,
    ca_ref: &str,
    sans: &str,
    issuer: &str,
    audience: &str,
    verification_ref: &str,
) -> Result<aos_hub_api::TrustedIngressConfiguration, String> {
    use aos_hub_api::trusted_ingress_configuration::Configuration;
    let configuration = match kind {
        "none" => Configuration::None(true),
        "mtls" if !ca_ref.trim().is_empty() => {
            Configuration::Mtls(aos_hub_api::MtlsTrustedIngress {
                ca_secret_ref: ca_ref.trim().to_string(),
                client_sans: split_values(sans),
            })
        }
        "signed-assertion"
            if !issuer.trim().is_empty()
                && !audience.trim().is_empty()
                && !verification_ref.trim().is_empty() =>
        {
            Configuration::SignedAssertion(aos_hub_api::SignedAssertionTrustedIngress {
                issuer: issuer.trim().to_string(),
                audience: audience.trim().to_string(),
                verification_key_secret_ref: verification_ref.trim().to_string(),
            })
        }
        "mtls" => return Err("mTLS trusted ingress requires a CA secret reference".to_string()),
        "signed-assertion" => {
            return Err(
                "Signed-assertion ingress requires issuer, audience, and verification key"
                    .to_string(),
            );
        }
        _ => return Err("Unsupported trusted-ingress mode".to_string()),
    };
    Ok(aos_hub_api::TrustedIngressConfiguration {
        configuration: Some(configuration),
    })
}
fn split_values(value: &str) -> Vec<String> {
    value
        .split([',', '\n'])
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .collect()
}
