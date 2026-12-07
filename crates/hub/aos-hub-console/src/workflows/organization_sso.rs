//! Organization OIDC and verified email-domain workflows.
//!
//! Client credentials enter only the reviewed set request and are never
//! repopulated from API responses. Domain verification operates against the
//! exact DNS challenge revision displayed to the operator.

use crate::mutation::spawn_workflow_task as spawn_local;
use leptos::ev::SubmitEvent;
use leptos::prelude::*;

use crate::components::{CopyButton, HelpTooltip, InlineError, ReviewedPlanCard, StatusBadge};
use crate::formatting::{decode_sso_role_map, encode_sso_role_map, SsoRoleMapEntry};
use crate::mutation::{idempotency_key, watch_draft, PendingPlan};
use crate::route::{ConsoleRoute, ConsoleScope};
use crate::transport::{ApiClient, TransportError};

use super::placements::PlacementWorkflow;

/// Renders organization SSO workflows and delegates unrelated pages onward.
#[component]
pub(super) fn OrganizationSsoWorkflow(route: ConsoleRoute, client: ApiClient) -> impl IntoView {
    match (&route.scope, route.page.key) {
        (ConsoleScope::Organization { slug }, "sso") => view! {
            <OrganizationSso client=client organization=slug.clone()/>
        }
        .into_any(),
        _ => view! { <PlacementWorkflow route=route client=client/> }.into_any(),
    }
}

#[component]
fn OrganizationSso(client: ApiClient, organization: String) -> impl IntoView {
    view! {
        <div class="workflow-stack">
            <IdentityProviderEditor client=client.clone() organization=organization.clone()/>
            <OrganizationDomains client=client organization=organization/>
        </div>
    }
}

#[component]
fn IdentityProviderEditor(client: ApiClient, organization: String) -> impl IntoView {
    let read_client = client.clone();
    let read_org = organization.clone();
    let provider = LocalResource::new(move || {
        let client = read_client.clone();
        let org_slug = read_org.clone();
        async move {
            match client
                .call::<_, aos_hub_api::IdentityProviderResponse>(
                    aos_hub_api::IDENTITY_SERVICE_GET_IDENTITY_PROVIDER_PATH,
                    &aos_hub_api::GetIdentityProviderRequest { org_slug },
                )
                .await
            {
                Ok(response) => Ok(response.identity_provider),
                Err(TransportError::Http { status: 404, .. }) => Ok(None),
                Err(failure) => Err(failure.to_string()),
            }
        }
    });

    view! {
        <section class="panel editor-panel">
            <p class="section-kicker">"Federated identity"</p><h2>"OIDC identity provider"</h2>
            <Suspense fallback=move || view! { <p class="loading-row">"Loading identity provider…"</p> }>
                {move || {
                    let client = client.clone();
                    let organization = organization.clone();
                    Suspend::new(async move {
                        match provider.await.as_ref() {
                            Ok(current) => view! { <IdentityProviderForm client=client organization=organization current=current.clone()/> }.into_any(),
                            Err(detail) => view! { <InlineError detail=detail.clone()/> }.into_any(),
                        }
                    })
                }}
            </Suspense>
        </section>
    }
}

#[component]
fn IdentityProviderForm(
    client: ApiClient,
    organization: String,
    current: Option<aos_hub_api::IdentityProvider>,
) -> impl IntoView {
    let existing = current.clone().unwrap_or_default();
    let configured = current.is_some();
    let issuer = RwSignal::new(existing.issuer);
    let authorization_endpoint = RwSignal::new(existing.authorization_endpoint);
    let token_endpoint = RwSignal::new(existing.token_endpoint);
    let jwks_uri = RwSignal::new(existing.jwks_uri);
    let has_existing_secret = existing_client_secret(current.as_ref());
    let client_id = RwSignal::new(existing.client_id);
    let client_secret = RwSignal::new(String::new());
    let clear_client_secret = RwSignal::new(false);
    let scopes = RwSignal::new(if existing.scopes.is_empty() {
        "openid email profile".to_string()
    } else {
        existing.scopes
    });
    let groups_claim = RwSignal::new(existing.groups_claim);
    let initial_role_map = if existing.role_map_json.is_empty() {
        "{}".to_string()
    } else {
        existing.role_map_json
    };
    let parsed_rows = decode_sso_role_map(&initial_role_map);
    let role_map_raw_mode = RwSignal::new(parsed_rows.is_none());
    let role_map_rows = RwSignal::new(parsed_rows.unwrap_or_default());
    let role_map_json = RwSignal::new(initial_role_map);
    let allow_jit = RwSignal::new(existing.allow_jit);
    let enforce_sso = RwSignal::new(existing.enforce_sso);
    let default_role = RwSignal::new(if existing.default_role.is_empty() {
        "viewer".to_string()
    } else {
        existing.default_role
    });
    let expected_version = current
        .as_ref()
        .map(|value| value.resource_version.clone())
        .unwrap_or_else(|| "absent".to_string());
    let pending = RwSignal::new(None::<PendingPlan>);
    let remove_pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = issuer.get();
            let _ = authorization_endpoint.get();
            let _ = token_endpoint.get();
            let _ = jwks_uri.get();
            let _ = client_id.get();
            let _ = client_secret.get();
            let _ = clear_client_secret.get();
            let _ = scopes.get();
            let _ = groups_claim.get();
            let _ = role_map_json.get();
            let _ = role_map_rows.get();
            let _ = role_map_raw_mode.get();
            let _ = allow_jit.get();
            let _ = enforce_sso.get();
            let _ = default_role.get();
        },
        pending,
        error,
    );
    let plan_client = client.clone();
    let plan_org = organization.clone();
    let plan_version = expected_version.clone();
    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();
        let effective_role_map = if role_map_raw_mode.get_untracked() {
            let raw = role_map_json.get_untracked();
            if serde_json::from_str::<serde_json::Value>(&raw)
                .map(|value| !value.is_object())
                .unwrap_or(true)
            {
                error.set(Some("Role mapping must be a JSON object".to_string()));
                return;
            }
            raw
        } else {
            match encode_sso_role_map(&role_map_rows.get_untracked()) {
                Ok(encoded) => encoded,
                Err(detail) => {
                    error.set(Some(detail));
                    return;
                }
            }
        };
        let typed_secret = client_secret.get_untracked();
        let clear_secret = clear_client_secret.get_untracked();
        let (submitted_secret, replace_secret) = if clear_secret {
            (String::new(), true)
        } else if !typed_secret.is_empty() {
            (typed_secret, true)
        } else {
            (String::new(), false)
        };
        let idempotency_key = idempotency_key("identity-provider-set");
        let request = aos_hub_api::PlanSetIdentityProviderRequest {
            org_slug: plan_org.clone(),
            issuer: issuer.get_untracked().trim().to_string(),
            authorization_endpoint: authorization_endpoint.get_untracked().trim().to_string(),
            token_endpoint: token_endpoint.get_untracked().trim().to_string(),
            jwks_uri: jwks_uri.get_untracked().trim().to_string(),
            client_id: client_id.get_untracked().trim().to_string(),
            client_secret: submitted_secret,
            replace_client_secret: replace_secret,
            scopes: scopes.get_untracked().trim().to_string(),
            groups_claim: groups_claim.get_untracked().trim().to_string(),
            role_map_json: effective_role_map,
            allow_jit: allow_jit.get_untracked(),
            enforce_sso: enforce_sso.get_untracked(),
            default_role: default_role.get_untracked(),
            expected_resource_version: plan_version.clone(),
            idempotency_key: idempotency_key.clone(),
        };
        plan(
            plan_client.clone(),
            aos_hub_api::IDENTITY_SERVICE_PLAN_SET_IDENTITY_PROVIDER_PATH,
            request,
            idempotency_key,
            pending,
            error,
            busy,
            Some(draft_epoch),
        );
    };
    let remove_client = client.clone();
    let remove_org = organization;
    let remove_version = expected_version;
    let on_remove = move |_| {
        let idempotency_key = idempotency_key("identity-provider-remove");
        let request = aos_hub_api::PlanRemoveIdentityProviderRequest {
            org_slug: remove_org.clone(),
            expected_resource_version: remove_version.clone(),
            idempotency_key: idempotency_key.clone(),
        };
        plan(
            remove_client.clone(),
            aos_hub_api::IDENTITY_SERVICE_PLAN_REMOVE_IDENTITY_PROVIDER_PATH,
            request,
            idempotency_key,
            remove_pending,
            error,
            busy,
            None,
        );
    };
    let on_apply = apply::<aos_hub_api::IdentityProviderResponse>(
        client.clone(),
        aos_hub_api::IDENTITY_SERVICE_SET_IDENTITY_PROVIDER_PATH,
        pending,
        error,
        busy,
    );
    let remove_apply = apply::<aos_hub_api::DeleteTopologyResourceResponse>(
        client,
        aos_hub_api::IDENTITY_SERVICE_REMOVE_IDENTITY_PROVIDER_PATH,
        remove_pending,
        error,
        busy,
    );

    view! {
        <section class="subworkflow"><h4>"Effective sign-in policy"</h4><div class="resource-identity"><div><span>"Provider"</span><strong>{if configured { "Configured" } else { "Not configured" }}</strong></div><div><span>"Client secret"</span><strong>{if has_existing_secret { "Configured" } else { "Not configured" }}</strong></div><div><span>"SSO enforcement"</span><strong>{if enforce_sso.get_untracked() { "Required" } else { "Optional" }}</strong></div><div><span>"Just-in-time accounts"</span><strong>{if allow_jit.get_untracked() { "Enabled" } else { "Disabled" }}</strong></div></div>{current.is_some().then(|| view! { <details><summary>"Provider metadata"</summary><div class="resource-identity"><div><span>"Version"</span><code>{current.as_ref().map(|value| value.resource_version.clone()).unwrap_or_default()}</code></div></div></details> })}</section>
        <form class="editor-form" on:submit=on_plan>
            <label><span>"Issuer"</span><input required type="url" prop:value=move || issuer.get() on:input=move |event| issuer.set(event_target_value(&event))/></label>
            <label><span>"Authorization endpoint"</span><input required type="url" prop:value=move || authorization_endpoint.get() on:input=move |event| authorization_endpoint.set(event_target_value(&event))/></label>
            <label><span>"Token endpoint"</span><input required type="url" prop:value=move || token_endpoint.get() on:input=move |event| token_endpoint.set(event_target_value(&event))/></label>
            <label><span>"JWKS URI"</span><input required type="url" prop:value=move || jwks_uri.get() on:input=move |event| jwks_uri.set(event_target_value(&event))/></label>
            <label><span>"Client ID"</span><input required prop:value=move || client_id.get() on:input=move |event| client_id.set(event_target_value(&event))/></label>
            <label>
                <span>{if has_existing_secret { "New client secret (leave blank to keep current)" } else { "Client secret (optional for public PKCE clients)" }}</span>
                <input
                    type="password"
                    autocomplete="new-password"
                    disabled=move || clear_client_secret.get()
                    prop:value=move || client_secret.get()
                    on:input=move |event| {
                        let value = event_target_value(&event);
                        if !value.is_empty() {
                            clear_client_secret.set(false);
                        }
                        client_secret.set(value);
                    }
                />
                <small>{if has_existing_secret { "Typing a new secret replaces the stored secret automatically. Leave blank to keep the existing secret." } else { "Leave blank if your provider uses public PKCE without a client secret." }}</small>
            </label>
            {has_existing_secret.then(|| view! {
                <label class="checkbox-field">
                    <input
                        type="checkbox"
                        prop:checked=move || clear_client_secret.get()
                        on:change=move |event| {
                            let checked = event_target_checked(&event);
                            clear_client_secret.set(checked);
                            if checked {
                                client_secret.set(String::new());
                            }
                        }
                    />
                    <span>"Clear client secret"</span>
                </label>
            })}
            <label class="checkbox-field"><input type="checkbox" prop:checked=move || enforce_sso.get() on:change=move |event| enforce_sso.set(event_target_checked(&event))/><span>"Enforce SSO for this organization"</span></label>
            <details class="advanced-controls full-field">
                <summary>"Advanced claims and account mapping"</summary>
                <div class="editor-form">
                    <label><span>"Scopes"</span><input required prop:value=move || scopes.get() on:input=move |event| scopes.set(event_target_value(&event))/></label>
                    <label><span>"Groups claim"</span><input prop:value=move || groups_claim.get() on:input=move |event| groups_claim.set(event_target_value(&event))/></label>
                    <label><span>"Default role"</span><select prop:value=move || default_role.get() on:change=move |event| default_role.set(event_target_value(&event))><option value="owner">"Owner"</option><option value="admin">"Admin"</option><option value="maintainer">"Maintainer"</option><option value="developer">"Developer"</option><option value="viewer">"Viewer"</option></select></label>
                    <label class="checkbox-field"><input type="checkbox" prop:checked=move || allow_jit.get() on:change=move |event| allow_jit.set(event_target_checked(&event))/><span>"Allow just-in-time user creation"</span></label>
                    <fieldset class="choice-field full-field">
                        <legend>"Group-to-role mapping"</legend>
                        <label class="checkbox-field">
                            <input
                                type="checkbox"
                                prop:checked=move || role_map_raw_mode.get()
                                on:change=move |event| {
                                    let checked = event_target_checked(&event);
                                    if checked {
                                        if let Ok(encoded) = encode_sso_role_map(&role_map_rows.get_untracked()) {
                                            role_map_json.set(encoded);
                                        }
                                    } else if let Some(parsed) = decode_sso_role_map(&role_map_json.get_untracked()) {
                                        role_map_rows.set(parsed);
                                    }
                                    role_map_raw_mode.set(checked);
                                }
                            />
                            <span>"Edit raw role-map JSON (advanced)"</span>
                        </label>
                        {move || if role_map_raw_mode.get() {
                            view! {
                                <label class="full-field">
                                    <span>"Group-to-role mapping (JSON object)"</span>
                                    <textarea
                                        required
                                        prop:value=move || role_map_json.get()
                                        on:input=move |event| role_map_json.set(event_target_value(&event))
                                    ></textarea>
                                </label>
                            }.into_any()
                        } else {
                            let rows = role_map_rows.get();
                            view! {
                                <div class="compact-list">
                                    {rows.into_iter().enumerate().map(|(index, entry)| {
                                        view! {
                                            <div class="compact-list-row">
                                                <input
                                                    placeholder="IdP group or claim value"
                                                    prop:value=entry.claim_value
                                                    on:input=move |event| {
                                                        let value = event_target_value(&event);
                                                        role_map_rows.update(|list| {
                                                            if let Some(row) = list.get_mut(index) {
                                                                row.claim_value = value;
                                                            }
                                                        });
                                                    }
                                                />
                                                <select
                                                    prop:value=entry.role
                                                    on:change=move |event| {
                                                        let value = event_target_value(&event);
                                                        role_map_rows.update(|list| {
                                                            if let Some(row) = list.get_mut(index) {
                                                                row.role = value;
                                                            }
                                                        });
                                                    }
                                                >
                                                    <option value="owner">"Owner"</option>
                                                    <option value="admin">"Admin"</option>
                                                    <option value="maintainer">"Maintainer"</option>
                                                    <option value="developer">"Developer"</option>
                                                    <option value="viewer">"Viewer"</option>
                                                </select>
                                                <button
                                                    class="table-action"
                                                    type="button"
                                                    on:click=move |_| {
                                                        role_map_rows.update(|list| {
                                                            if index < list.len() {
                                                                list.remove(index);
                                                            }
                                                        });
                                                    }
                                                >
                                                    "Remove"
                                                </button>
                                            </div>
                                        }
                                    }).collect_view()}
                                </div>
                                <button
                                    class="secondary-button"
                                    type="button"
                                    on:click=move |_| {
                                        role_map_rows.update(|list| {
                                            list.push(SsoRoleMapEntry {
                                                claim_value: String::new(),
                                                role: "viewer".to_string(),
                                            });
                                        });
                                    }
                                >
                                    "Add role mapping row"
                                </button>
                            }.into_any()
                        }}
                    </fieldset>
                </div>
            </details>
            <div class="form-actions"><button class="button" type="submit" disabled=move || busy.get()>"Review OIDC configuration"</button>{current.is_some().then(|| view! { <button class="danger-button" type="button" disabled=move || busy.get() on:click=on_remove>"Review removal"</button> })}</div>
        </form>
        <PlanReview pending=pending error=error busy=busy on_apply=on_apply/>
        <PlanReview pending=remove_pending error=error busy=busy on_apply=remove_apply/>
    }
}

#[component]
fn OrganizationDomains(client: ApiClient, organization: String) -> impl IntoView {
    let list_client = client.clone();
    let list_org = organization.clone();
    let domains = LocalResource::new(move || {
        let client = list_client.clone();
        let org_slug = list_org.clone();
        async move {
            client
                .collect_pages::<_, aos_hub_api::ListOrganizationDomainsResponse, _, _, _>(
                    aos_hub_api::IDENTITY_SERVICE_LIST_ORGANIZATION_DOMAINS_PATH,
                    move |page_token| aos_hub_api::ListOrganizationDomainsRequest {
                        org_slug: org_slug.clone(),
                        page_size: 100,
                        page_token,
                    },
                    |response| (response.domains, response.next_page_token),
                )
                .await
        }
    });
    let view_client = client.clone();
    let claim_org = organization.clone();

    view! {
        <section class="panel resource-panel">
            <div class="section-heading"><div><p class="section-kicker">"Identity ownership"</p><h2>"Organization email domains"<HelpTooltip term="Organization email domains" summary="Verified DNS claims bind email domains to this organization's SSO and invitation policy."/></h2></div></div>
            <Suspense fallback=move || view! { <p class="loading-row">"Loading email domains…"</p> }>
                {move || {
                    let client = view_client.clone();
                    Suspend::new(async move {
                        match domains.await.as_ref() {
                            Ok(domains) if domains.is_empty() => view! { <p class="muted">"No email domains claimed."</p> }.into_any(),
                            Ok(domains) => view! { <div class="binding-list">{domains.iter().cloned().map(|domain| view! { <OrganizationDomainCard client=client.clone() domain=domain/> }).collect_view()}</div> }.into_any(),
                            Err(failure) => view! { <InlineError detail=failure.to_string()/> }.into_any(),
                        }
                    })
                }}
            </Suspense>
            <details class="advanced-controls"><summary>"Claim another email domain"</summary><DomainClaim client=client organization=claim_org/></details>
        </section>
    }
}

#[component]
fn DomainClaim(client: ApiClient, organization: String) -> impl IntoView {
    let domain = RwSignal::new(String::new());
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = domain.get();
        },
        pending,
        error,
    );
    let plan_client = client.clone();
    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();
        let idempotency_key = idempotency_key("organization-domain-claim");
        let request = aos_hub_api::PlanClaimOrganizationDomainRequest {
            org_slug: organization.clone(),
            domain: domain.get_untracked().trim().to_lowercase(),
            expected_resource_version: "absent".to_string(),
            idempotency_key: idempotency_key.clone(),
        };
        plan(
            plan_client.clone(),
            aos_hub_api::IDENTITY_SERVICE_PLAN_CLAIM_ORGANIZATION_DOMAIN_PATH,
            request,
            idempotency_key,
            pending,
            error,
            busy,
            Some(draft_epoch),
        );
    };
    let on_apply = apply::<aos_hub_api::OrganizationDomainResponse>(
        client,
        aos_hub_api::IDENTITY_SERVICE_CLAIM_ORGANIZATION_DOMAIN_PATH,
        pending,
        error,
        busy,
    );

    view! {
        <section class="subworkflow"><h4>"Claim email domain"</h4><form class="stacked-form" on:submit=on_plan><label><span>"Domain"</span><input required prop:value=move || domain.get() on:input=move |event| domain.set(event_target_value(&event))/></label><button class="secondary-button" type="submit" disabled=move || busy.get()>"Review claim"</button></form><PlanReview pending=pending error=error busy=busy on_apply=on_apply/></section>
    }
}

#[component]
fn OrganizationDomainCard(
    client: ApiClient,
    domain: aos_hub_api::OrganizationDomain,
) -> impl IntoView {
    let verify_pending = RwSignal::new(None::<PendingPlan>);
    let rotate_pending = RwSignal::new(None::<PendingPlan>);
    let release_pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);

    let verify_client = client.clone();
    let verify_domain = domain.clone();
    let on_verify = move |_| {
        let idempotency_key = idempotency_key("organization-domain-verify");
        let request = aos_hub_api::PlanVerifyOrganizationDomainRequest {
            org_slug: verify_domain.org_slug.clone(),
            domain: verify_domain.domain.clone(),
            expected_resource_version: verify_domain.resource_version.clone(),
            idempotency_key: idempotency_key.clone(),
        };
        plan(
            verify_client.clone(),
            aos_hub_api::IDENTITY_SERVICE_PLAN_VERIFY_ORGANIZATION_DOMAIN_PATH,
            request,
            idempotency_key,
            verify_pending,
            error,
            busy,
            None,
        );
    };
    let rotate_client = client.clone();
    let rotate_domain = domain.clone();
    let on_rotate = move |_| {
        let idempotency_key = idempotency_key("organization-domain-rotate");
        let request = aos_hub_api::PlanClaimOrganizationDomainRequest {
            org_slug: rotate_domain.org_slug.clone(),
            domain: rotate_domain.domain.clone(),
            expected_resource_version: rotate_domain.resource_version.clone(),
            idempotency_key: idempotency_key.clone(),
        };
        plan(
            rotate_client.clone(),
            aos_hub_api::IDENTITY_SERVICE_PLAN_CLAIM_ORGANIZATION_DOMAIN_PATH,
            request,
            idempotency_key,
            rotate_pending,
            error,
            busy,
            None,
        );
    };
    let release_client = client.clone();
    let release_domain = domain.clone();
    let on_release = move |_| {
        let idempotency_key = idempotency_key("organization-domain-release");
        let request = aos_hub_api::PlanReleaseOrganizationDomainRequest {
            org_slug: release_domain.org_slug.clone(),
            domain: release_domain.domain.clone(),
            expected_resource_version: release_domain.resource_version.clone(),
            idempotency_key: idempotency_key.clone(),
        };
        plan(
            release_client.clone(),
            aos_hub_api::IDENTITY_SERVICE_PLAN_RELEASE_ORGANIZATION_DOMAIN_PATH,
            request,
            idempotency_key,
            release_pending,
            error,
            busy,
            None,
        );
    };
    let verify_apply = apply::<aos_hub_api::OrganizationDomainResponse>(
        client.clone(),
        aos_hub_api::IDENTITY_SERVICE_VERIFY_ORGANIZATION_DOMAIN_PATH,
        verify_pending,
        error,
        busy,
    );
    let rotate_apply = apply::<aos_hub_api::OrganizationDomainResponse>(
        client.clone(),
        aos_hub_api::IDENTITY_SERVICE_CLAIM_ORGANIZATION_DOMAIN_PATH,
        rotate_pending,
        error,
        busy,
    );
    let release_apply = apply::<aos_hub_api::DeleteTopologyResourceResponse>(
        client,
        aos_hub_api::IDENTITY_SERVICE_RELEASE_ORGANIZATION_DOMAIN_PATH,
        release_pending,
        error,
        busy,
    );
    let pending_state = domain.state == "pending";
    let record_name = domain.domain.clone();
    let txt_value = domain.txt_challenge.clone();

    view! {
        <details class="binding-card">
            <summary>
                <div><span class="resource-kind">"email domain"</span><h3>{domain.domain}</h3><code>{domain.resource_version}</code></div>
                <StatusBadge state=domain.state.clone() positive=domain.state == "verified"/>
            </summary>
            <div class="binding-details">
                {pending_state.then(|| view! {
                    <section class="subworkflow">
                        <h4>"DNS TXT challenge"</h4>
                        <div class="copy-row">
                            <span>"TXT record name"</span>
                            <code>{record_name.clone()}</code>
                            <CopyButton value=record_name label="Copy name" aria_label="Copy DNS TXT record name"/>
                        </div>
                        <div class="copy-row">
                            <span>"TXT record value"</span>
                            <code>{txt_value.clone()}</code>
                            <CopyButton value=txt_value label="Copy value" aria_label="Copy DNS TXT record value"/>
                        </div>
                        <p>"Publish this exact TXT record on the domain above before requesting verification."</p>
                    </section>
                })}
                <div class="form-actions">
                    {pending_state.then(|| view! { <button class="secondary-button" type="button" disabled=move || busy.get() on:click=on_verify>"Review verification"</button> })}
                    <button class="secondary-button" type="button" disabled=move || busy.get() on:click=on_rotate>"Review challenge rotation"</button>
                    <button class="danger-button" type="button" disabled=move || busy.get() on:click=on_release>"Review release"</button>
                </div>
                <PlanReview pending=verify_pending error=error busy=busy on_apply=verify_apply/>
                <PlanReview pending=rotate_pending error=error busy=busy on_apply=rotate_apply/>
                <PlanReview pending=release_pending error=error busy=busy on_apply=release_apply/>
            </div>
        </details>
    }
}

#[component]
fn PlanReview(
    pending: RwSignal<Option<PendingPlan>>,
    error: RwSignal<Option<String>>,
    busy: RwSignal<bool>,
    on_apply: Callback<()>,
) -> impl IntoView {
    view! {
        {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
        {move || pending.get().map(|reviewed| view! { <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/> })}
    }
}

#[allow(clippy::too_many_arguments)]
fn plan<Req>(
    client: ApiClient,
    path: &'static str,
    request: Req,
    idempotency_key: String,
    pending: RwSignal<Option<PendingPlan>>,
    error: RwSignal<Option<String>>,
    busy: RwSignal<bool>,
    draft_epoch: Option<RwSignal<u64>>,
) where
    Req: serde::Serialize + 'static,
{
    let planned_epoch = draft_epoch.map(|epoch| epoch.get_untracked());
    busy.set(true);
    error.set(None);
    spawn_local(async move {
        let result = client
            .call::<_, aos_hub_api::TopologyPlanResponse>(path, &request)
            .await
            .map_err(|failure| failure.to_string())
            .and_then(|response| PendingPlan::from_response(response, idempotency_key));
        let is_current = draft_epoch
            .zip(planned_epoch)
            .is_none_or(|(epoch, planned)| epoch.get_untracked() == planned);
        if is_current {
            match result {
                Ok(reviewed) => pending.set(Some(reviewed)),
                Err(detail) => error.set(Some(detail)),
            }
        }
        busy.set(false);
    });
}

fn apply<Resp>(
    client: ApiClient,
    path: &'static str,
    pending: RwSignal<Option<PendingPlan>>,
    error: RwSignal<Option<String>>,
    busy: RwSignal<bool>,
) -> Callback<()>
where
    Resp: serde::de::DeserializeOwned + 'static,
{
    Callback::new(move |()| {
        let Some(reviewed) = pending.get_untracked() else {
            return;
        };
        let client = client.clone();
        busy.set(true);
        spawn_local(async move {
            match client
                .call::<_, Resp>(path, &reviewed.topology_apply())
                .await
            {
                Ok(_) => reload(),
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    })
}

fn existing_client_secret(provider: Option<&aos_hub_api::IdentityProvider>) -> bool {
    provider.is_some_and(|value| value.client_secret_configured)
}

fn reload() {
    crate::app::refresh();
}
