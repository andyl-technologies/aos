//! Organization OIDC and verified email-domain workflows.
//!
//! Client credentials enter only the reviewed set request and are never
//! repopulated from API responses. Domain verification operates against the
//! exact DNS challenge revision displayed to the operator.

use leptos::ev::SubmitEvent;
use leptos::prelude::*;
use wasm_bindgen::JsCast;

use crate::components::{CopyButton, HelpTooltip, InlineError, PlanReview, StatusBadge};
use crate::formatting::{SsoRoleMapEntry, decode_sso_role_map, encode_sso_role_map};
use crate::mutation::{PendingPlan, PlanState, idempotency_key, watch_draft};
use crate::transport::{ApiClient, TransportError};
use aos_hub_ui::{ConsoleRoute, ConsoleScope};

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

#[derive(Clone, Copy)]
struct RoleMapRowSignals {
    id: u64,
    claim_value: RwSignal<String>,
    role: RwSignal<String>,
}

fn role_map_rows_from_entries(
    entries: Vec<SsoRoleMapEntry>,
    next_id: RwSignal<u64>,
) -> Vec<RoleMapRowSignals> {
    entries
        .into_iter()
        .map(|entry| {
            let id = next_id.get_untracked();
            next_id.set(id.wrapping_add(1));
            RoleMapRowSignals {
                id,
                claim_value: RwSignal::new(entry.claim_value),
                role: RwSignal::new(entry.role),
            }
        })
        .collect()
}

fn snapshot_role_map_rows(rows: &[RoleMapRowSignals]) -> Vec<SsoRoleMapEntry> {
    rows.iter()
        .map(|row| SsoRoleMapEntry {
            claim_value: row.claim_value.get_untracked(),
            role: row.role.get_untracked(),
        })
        .collect()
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
    let next_row_id = RwSignal::new(1_u64);
    let role_map_rows = RwSignal::new(role_map_rows_from_entries(
        parsed_rows.unwrap_or_default(),
        next_row_id,
    ));
    let role_map_json = RwSignal::new(initial_role_map);
    let role_map_mode_error = RwSignal::new(None::<String>);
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
    let save_error = RwSignal::new(None::<String>);
    let remove_error = RwSignal::new(None::<String>);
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
            for row in role_map_rows.get() {
                let _ = (row.claim_value.get(), row.role.get());
            }
            let _ = role_map_raw_mode.get();
            let _ = allow_jit.get();
            let _ = enforce_sso.get();
            let _ = default_role.get();
        },
        pending,
        save_error,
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
                save_error.set(Some("Role mapping must be a JSON object".to_string()));
                return;
            }
            raw
        } else {
            let entries = snapshot_role_map_rows(&role_map_rows.get_untracked());
            match encode_sso_role_map(&entries) {
                Ok(encoded) => encoded,
                Err(detail) => {
                    save_error.set(Some(detail));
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
        PlanState::from_signals(pending, save_error, busy).begin(
            plan_client.clone(),
            aos_hub_api::IDENTITY_SERVICE_PLAN_SET_IDENTITY_PROVIDER_PATH,
            request,
            idempotency_key,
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
        PlanState::from_signals(remove_pending, remove_error, busy).begin(
            remove_client.clone(),
            aos_hub_api::IDENTITY_SERVICE_PLAN_REMOVE_IDENTITY_PROVIDER_PATH,
            request,
            idempotency_key,
            None,
        );
    };
    let on_apply = PlanState::from_signals(pending, save_error, busy)
        .apply_topology::<aos_hub_api::IdentityProviderResponse>(
        client.clone(),
        aos_hub_api::IDENTITY_SERVICE_SET_IDENTITY_PROVIDER_PATH,
    );
    let remove_apply = PlanState::from_signals(remove_pending, remove_error, busy)
        .apply_topology::<aos_hub_api::DeleteTopologyResourceResponse>(
        client,
        aos_hub_api::IDENTITY_SERVICE_REMOVE_IDENTITY_PROVIDER_PATH,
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
                                        let entries = snapshot_role_map_rows(&role_map_rows.get_untracked());
                                        match encode_sso_role_map(&entries) {
                                            Ok(encoded) => {
                                                role_map_json.set(encoded);
                                                role_map_mode_error.set(None);
                                                role_map_raw_mode.set(true);
                                            }
                                            Err(detail) => {
                                                role_map_mode_error.set(Some(detail));
                                                if let Some(input) = event
                                                    .target()
                                                    .and_then(|t| t.dyn_into::<leptos::web_sys::HtmlInputElement>().ok())
                                                {
                                                    input.set_checked(false);
                                                }
                                            }
                                        }
                                    } else if let Some(parsed) = decode_sso_role_map(&role_map_json.get_untracked()) {
                                        role_map_rows.set(role_map_rows_from_entries(parsed, next_row_id));
                                        role_map_mode_error.set(None);
                                        role_map_raw_mode.set(false);
                                    } else {
                                        role_map_mode_error.set(Some(
                                            "Fix or clear the raw role-map JSON before switching to structured rows."
                                                .to_string(),
                                        ));
                                        if let Some(input) = event
                                            .target()
                                            .and_then(|t| t.dyn_into::<leptos::web_sys::HtmlInputElement>().ok())
                                        {
                                            input.set_checked(true);
                                        }
                                    }
                                }
                            />
                            <span>"Edit raw role-map JSON (advanced)"</span>
                        </label>
                        {move || role_map_mode_error.get().map(|detail| view! {
                            <p class="field-note" role="alert">{detail}</p>
                        })}
                        {move || if role_map_raw_mode.get() {
                            view! {
                                <label class="full-field">
                                    <span>"Group-to-role mapping (JSON object)"</span>
                                    <textarea
                                        required
                                        prop:value=move || role_map_json.get()
                                        on:input=move |event| {
                                            role_map_mode_error.set(None);
                                            role_map_json.set(event_target_value(&event));
                                        }
                                    ></textarea>
                                </label>
                            }.into_any()
                        } else {
                            view! {
                                <div class="compact-list">
                                    <For
                                        each=move || role_map_rows.get()
                                        key=|row| row.id
                                        children=move |row| {
                                            let row_id = row.id;
                                            let claim_value = row.claim_value;
                                            let role = row.role;
                                            view! {
                                                <div class="compact-list-row">
                                                    <input
                                                        placeholder="IdP group or claim value"
                                                        prop:value=move || claim_value.get()
                                                        on:input=move |event| {
                                                            claim_value.set(event_target_value(&event));
                                                        }
                                                    />
                                                    <select
                                                        prop:value=move || role.get()
                                                        on:change=move |event| {
                                                            role.set(event_target_value(&event));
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
                                                                list.retain(|item| item.id != row_id);
                                                            });
                                                        }
                                                    >
                                                        "Remove"
                                                    </button>
                                                </div>
                                            }
                                        }
                                    />
                                </div>
                                <button
                                    class="secondary-button"
                                    type="button"
                                    on:click=move |_| {
                                        let id = next_row_id.get_untracked();
                                        next_row_id.set(id.wrapping_add(1));
                                        role_map_rows.update(|list| {
                                            list.push(RoleMapRowSignals {
                                                id,
                                                claim_value: RwSignal::new(String::new()),
                                                role: RwSignal::new("viewer".to_string()),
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
        <PlanReview pending=pending error=save_error busy=busy on_apply=on_apply/>
        <PlanReview pending=remove_pending error=remove_error busy=busy on_apply=remove_apply/>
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
        PlanState::from_signals(pending, error, busy).begin(
            plan_client.clone(),
            aos_hub_api::IDENTITY_SERVICE_PLAN_CLAIM_ORGANIZATION_DOMAIN_PATH,
            request,
            idempotency_key,
            Some(draft_epoch),
        );
    };
    let on_apply = PlanState::from_signals(pending, error, busy)
        .apply_topology::<aos_hub_api::OrganizationDomainResponse>(
        client,
        aos_hub_api::IDENTITY_SERVICE_CLAIM_ORGANIZATION_DOMAIN_PATH,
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
    let verify_error = RwSignal::new(None::<String>);
    let rotate_error = RwSignal::new(None::<String>);
    let release_error = RwSignal::new(None::<String>);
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
        PlanState::from_signals(verify_pending, verify_error, busy).begin(
            verify_client.clone(),
            aos_hub_api::IDENTITY_SERVICE_PLAN_VERIFY_ORGANIZATION_DOMAIN_PATH,
            request,
            idempotency_key,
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
        PlanState::from_signals(rotate_pending, rotate_error, busy).begin(
            rotate_client.clone(),
            aos_hub_api::IDENTITY_SERVICE_PLAN_CLAIM_ORGANIZATION_DOMAIN_PATH,
            request,
            idempotency_key,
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
        PlanState::from_signals(release_pending, release_error, busy).begin(
            release_client.clone(),
            aos_hub_api::IDENTITY_SERVICE_PLAN_RELEASE_ORGANIZATION_DOMAIN_PATH,
            request,
            idempotency_key,
            None,
        );
    };
    let verify_apply = PlanState::from_signals(verify_pending, verify_error, busy)
        .apply_topology::<aos_hub_api::OrganizationDomainResponse>(
        client.clone(),
        aos_hub_api::IDENTITY_SERVICE_VERIFY_ORGANIZATION_DOMAIN_PATH,
    );
    let rotate_apply = PlanState::from_signals(rotate_pending, rotate_error, busy)
        .apply_topology::<aos_hub_api::OrganizationDomainResponse>(
        client.clone(),
        aos_hub_api::IDENTITY_SERVICE_CLAIM_ORGANIZATION_DOMAIN_PATH,
    );
    let release_apply = PlanState::from_signals(release_pending, release_error, busy)
        .apply_topology::<aos_hub_api::DeleteTopologyResourceResponse>(
        client,
        aos_hub_api::IDENTITY_SERVICE_RELEASE_ORGANIZATION_DOMAIN_PATH,
    );
    let pending_state = domain.state == "pending";
    let verified_state = domain.state == "verified";
    let record_name = domain.domain.clone();
    let txt_value = domain.txt_challenge.clone();

    view! {
        <details class="binding-card">
            <summary>
                <div><span class="resource-kind">"email domain"</span><h3>{domain.domain}</h3><code>{domain.resource_version}</code></div>
                <StatusBadge state=domain.state.clone() positive=verified_state/>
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
                {verified_state.then(|| view! {
                    <p class="field-note">"Warning: rotating the DNS challenge on a verified domain returns it to pending and requires publishing a new TXT record to re-verify."</p>
                })}
                <div class="form-actions">
                    {pending_state.then(|| view! { <button class="secondary-button" type="button" disabled=move || busy.get() on:click=on_verify>"Review verification"</button> })}
                    <button
                        class="secondary-button"
                        type="button"
                        disabled=move || busy.get()
                        title=if verified_state { "Rotating the challenge resets this verified domain to pending and requires DNS re-verification" } else { "Generate a new DNS TXT challenge" }
                        on:click=on_rotate
                    >
                        {if verified_state { "Review challenge rotation (requires re-verification)" } else { "Review challenge rotation" }}
                    </button>
                    <button class="danger-button" type="button" disabled=move || busy.get() on:click=on_release>"Review release"</button>
                </div>
                <PlanReview pending=verify_pending error=verify_error busy=busy on_apply=verify_apply/>
                <PlanReview pending=rotate_pending error=rotate_error busy=busy on_apply=rotate_apply/>
                <PlanReview pending=release_pending error=release_error busy=busy on_apply=release_apply/>
            </div>
        </details>
    }
}

fn existing_client_secret(provider: Option<&aos_hub_api::IdentityProvider>) -> bool {
    provider.is_some_and(|value| value.client_secret_configured)
}
