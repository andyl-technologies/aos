//! Scope-owned access-token inventory, issuance, and retirement.
//!
//! Tokens are listed by immutable authorization scope, not registry slug.
//! Issuance returns the secret once after an explicit reviewed apply; the
//! browser holds it only in component memory until the operator reloads.

use crate::mutation::spawn_workflow_task as spawn_local;
use leptos::ev::SubmitEvent;
use leptos::prelude::*;

use crate::components::{
    CopyButton, EmptyState, HelpTooltip, InlineError, ReviewedPlanCard, StatusBadge,
};
use crate::mutation::{idempotency_key, watch_draft, PendingPlan};
use crate::transport::{ApiClient, TransportError};

use super::organization_scope::organization_authorization_scope;

/// One console resource whose immutable token scope must be resolved.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum AccessTokenSurface {
    /// Deployment-wide credentials.
    Instance,
    /// Organization-owned credentials.
    Organization(String),
    /// Registry-owned credentials.
    Registry(String),
    /// Binary-cache-owned credentials.
    Cache(String),
}

/// Renders access-token controls for one immutable resource scope.
#[component]
pub(super) fn AccessTokenWorkflow(client: ApiClient, surface: AccessTokenSurface) -> impl IntoView {
    let read_client = client.clone();
    let scope = LocalResource::new(move || {
        let client = read_client.clone();
        let surface = surface.clone();
        async move { resolve_token_scope(&client, surface).await }
    });
    let view_client = client;

    view! {
        <Suspense fallback=move || view! { <p class="loading-row">"Resolving token scope…"</p> }>
            {move || {
                let client = view_client.clone();
                Suspend::new(async move {
                    match scope.await.as_ref() {
                        Ok(scope) => view! {
                            <AccessTokenSettings client=client scope=scope.clone()/>
                        }
                        .into_any(),
                        Err(detail) => view! { <InlineError detail=detail.clone()/> }.into_any(),
                    }
                })
            }}
        </Suspense>
    }
}

async fn resolve_token_scope(
    client: &ApiClient,
    surface: AccessTokenSurface,
) -> Result<String, String> {
    let scope = match surface {
        AccessTokenSurface::Instance => "instance".to_string(),
        AccessTokenSurface::Organization(slug) => {
            organization_authorization_scope(client, slug).await?
        }
        AccessTokenSurface::Registry(slug) => {
            let response = client
                .call::<_, aos_hub_api::GetRegistryResponse>(
                    aos_hub_api::REGISTRY_SERVICE_GET_REGISTRY_PATH,
                    &aos_hub_api::GetRegistryRequest { slug },
                )
                .await
                .map_err(|failure| failure.to_string())?;
            response
                .registry
                .ok_or_else(|| "the Hub omitted the registry".to_string())?
                .authorization_scope_key
        }
        AccessTokenSurface::Cache(cache_id) => {
            let response = client
                .call::<_, aos_hub_api::BinaryCacheResponse>(
                    aos_hub_api::BINARY_CACHE_SERVICE_GET_BINARY_CACHE_PATH,
                    &aos_hub_api::GetBinaryCacheRequest { cache_id },
                )
                .await
                .map_err(|failure| failure.to_string())?;
            response
                .cache
                .ok_or_else(|| "the Hub omitted the binary cache".to_string())?
                .authorization_scope_key
        }
    };
    if scope.is_empty() {
        return Err("the Hub omitted the immutable token scope".to_string());
    }
    Ok(scope)
}

#[derive(Clone)]
enum TokenInventoryResult {
    Listed(Vec<aos_hub_api::TokenInfo>),
    SelfOnlyUnavailable,
}

#[component]
fn AccessTokenSettings(client: ApiClient, scope: String) -> impl IntoView {
    let can_manage = client.allows("tokens.manage");
    let can_self = client.allows("tokens.self");
    let can_list = can_manage || can_self;
    let list_client = client.clone();
    let list_scope = scope.clone();
    let tokens = LocalResource::new(move || {
        let client = list_client.clone();
        let scope = list_scope.clone();
        async move {
            if !can_list {
                return Ok(TokenInventoryResult::Listed(Vec::new()));
            }
            match client
                .collect_pages::<_, aos_hub_api::ListAccessTokensResponse, _, _, _>(
                    aos_hub_api::IDENTITY_SERVICE_LIST_ACCESS_TOKENS_PATH,
                    move |page_token| aos_hub_api::ListAccessTokensRequest {
                        scope: scope.clone(),
                        page_size: 100,
                        page_token,
                    },
                    |response| (response.tokens, response.next_page_token),
                )
                .await
            {
                Ok(tokens) => Ok(TokenInventoryResult::Listed(tokens)),
                Err(TransportError::Http { status: 403, .. }) if can_self && !can_manage => {
                    Ok(TokenInventoryResult::SelfOnlyUnavailable)
                }
                Err(failure) => Err(failure.to_string()),
            }
        }
    });
    let default_owner = client
        .session()
        .principal
        .map(|principal| format!("user:{}", principal.email))
        .unwrap_or_default();
    let inventory_client = client.clone();
    let self_retire_client = client.clone();
    let can_issue = can_self || can_manage;
    let issue_client = client;

    view! {
        <div class="workflow-stack">
            <section class="panel resource-panel">
                <div class="section-heading">
                    <div>
                        <p class="section-kicker">"Scoped credentials"</p>
                        <h2>"Access tokens"<HelpTooltip term="Access tokens" summary="Token authority is bounded by both this resource scope and the owner's current grants."/></h2>
                    </div>
                </div>
                <div class="resource-identity">
                    <div><span>"Authorization scope"</span><code>{scope.clone()}</code></div>
                </div>
                <Suspense fallback=move || view! { <p class="loading-row">"Loading tokens…"</p> }>
                    {move || {
                        let client = inventory_client.clone();
                        let self_retire_client = self_retire_client.clone();
                        Suspend::new(async move {
                            match tokens.await.as_ref() {
                                Ok(TokenInventoryResult::SelfOnlyUnavailable) => view! {
                                    <div class="subworkflow">
                                        <p class="muted">"You can issue and revoke your own tokens at this scope. View your token IDs on your " <a href="/-/account">"Account page"</a> " or revoke one directly by Token ID below."</p>
                                        <RetireOwnTokenById client=self_retire_client/>
                                    </div>
                                }.into_any(),
                                Ok(TokenInventoryResult::Listed(tokens)) if tokens.is_empty() => view! {
                                    <EmptyState
                                        title="No access tokens".to_string()
                                        detail="Issue a short-lived credential for yourself or a service account."
                                            .to_string()
                                        action_label=None
                                        action=None
                                    />
                                }
                                .into_any(),
                                Ok(TokenInventoryResult::Listed(tokens)) => view! {
                                    <div class="binding-list">
                                        {tokens.iter().cloned().map(|token| view! {
                                            <AccessTokenCard client=client.clone() token=token/>
                                        }).collect_view()}
                                    </div>
                                }
                                .into_any(),
                                Err(detail) => view! { <InlineError detail=detail.clone()/> }.into_any(),
                            }
                        })
                    }}
                </Suspense>
                {can_issue.then(|| view! {
                    <details class="advanced-controls">
                        <summary>"Issue an access token"</summary>
                        <IssueAccessToken client=issue_client scope=scope default_owner=default_owner/>
                    </details>
                })}
            </section>
        </div>
    }
}

#[component]
fn RetireOwnTokenById(client: ApiClient) -> impl IntoView {
    let token_id = RwSignal::new(String::new());
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = token_id.get();
        },
        pending,
        error,
    );
    let plan_client = client.clone();
    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();
        let id = token_id.get_untracked().trim().to_string();
        if id.is_empty() {
            error.set(Some("Enter a token ID to retire".to_string()));
            return;
        }
        let key = idempotency_key("access-token-retire-self");
        let request = aos_hub_api::PlanRetireAccessTokenRequest {
            token_id: id,
            expected_resource_version: "active".to_string(),
            idempotency_key: key.clone(),
        };
        begin_plan(
            plan_client.clone(),
            aos_hub_api::IDENTITY_SERVICE_PLAN_RETIRE_ACCESS_TOKEN_PATH,
            request,
            key,
            pending,
            error,
            busy,
            Some(draft_epoch),
        );
    };
    let apply = apply_retirement(client, pending, error, busy);

    view! {
        <form class="stacked-form" on:submit=on_plan>
            <label>
                <span>"Revoke own token by ID"</span>
                <input
                    required
                    placeholder="Token ID from /-/account"
                    prop:value=move || token_id.get()
                    on:input=move |event| token_id.set(event_target_value(&event))
                />
            </label>
            <button class="danger-button" type="submit" disabled=move || busy.get()>
                "Review retirement"
            </button>
        </form>
        {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
        <PlanReview pending=pending busy=busy on_apply=apply/>
    }
}

#[component]
fn AccessTokenCard(client: ApiClient, token: aos_hub_api::TokenInfo) -> impl IntoView {
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let active = token.resource_version == "active";
    let plan_client = client.clone();
    let plan_token_id = token.token_id.clone();
    let plan_version = token.resource_version.clone();

    let on_plan_retire = move |_| {
        if !active {
            return;
        }
        let key = idempotency_key("access-token-retire");
        let request = aos_hub_api::PlanRetireAccessTokenRequest {
            token_id: plan_token_id.clone(),
            expected_resource_version: plan_version.clone(),
            idempotency_key: key.clone(),
        };
        begin_plan(
            plan_client.clone(),
            aos_hub_api::IDENTITY_SERVICE_PLAN_RETIRE_ACCESS_TOKEN_PATH,
            request,
            key,
            pending,
            error,
            busy,
            None,
        );
    };
    let apply = apply_retirement(client, pending, error, busy);

    view! {
        <article class="revision-card">
            <div class="compact-list-row">
                <div>
                    <strong>{display_or(&token.comment, "Access token")}</strong>
                    <code>{token.token_id}</code>
                </div>
                <StatusBadge state=token.resource_version.clone() positive=active/>
            </div>
            <div class="resource-identity">
                <div><span>"Owner"</span><code>{token.owner}</code></div>
                <div><span>"Created"</span><strong>{display_timestamp(token.created_at, "Not recorded")}</strong></div>
                <div><span>"Expires"</span><strong>{display_timestamp(token.expires_at, "never")}</strong></div>
                <div><span>"Last used"</span><strong>{display_timestamp(token.last_used_at, "never")}</strong></div>
            </div>
            <details>
                <summary>"Permissions"</summary>
                <ul>{token.permissions.into_iter().map(|permission| view! { <li><code>{permission}</code></li> }).collect_view()}</ul>
            </details>
            <button
                class="danger-button"
                type="button"
                disabled=move || busy.get() || !active
                on:click=on_plan_retire
            >
                "Review retirement"
            </button>
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            <PlanReview pending=pending busy=busy on_apply=apply/>
        </article>
    }
}

const PERMISSION_GROUPS: &[(&str, &[(&str, &str)])] = &[
    (
        "Registry & publishing",
        &[
            ("read", "Read (read)"),
            ("publish", "Publish releases & cache objects (publish)"),
            ("channel.advance", "Advance channels (channel.advance)"),
            ("keys.manage", "Manage signing keys (keys.manage)"),
            ("registry.configure", "Configure registry / caches (registry.configure)"),
        ],
    ),
    (
        "Infrastructure & delivery",
        &[
            ("binding.read", "Read bindings (binding.read)"),
            ("binding.manage", "Manage bindings (binding.manage)"),
            ("binding.grant", "Grant bindings (binding.grant)"),
            ("domain.read", "Read domains (domain.read)"),
            ("domain.manage", "Manage domains (domain.manage)"),
            ("network_policy.read", "Read network policies (network_policy.read)"),
            ("network_policy.manage", "Manage network policies (network_policy.manage)"),
            ("network_policy.grant", "Grant network policies (network_policy.grant)"),
            ("endpoint.read", "Read endpoints (endpoint.read)"),
            ("endpoint.manage", "Manage endpoints (endpoint.manage)"),
            ("endpoint.grant", "Grant endpoints (endpoint.grant)"),
            ("gateway.read", "Read gateways (gateway.read)"),
            ("gateway.manage", "Manage gateways (gateway.manage)"),
            ("gateway.grant", "Grant gateways (gateway.grant)"),
            ("placement.read", "Read placements (placement.read)"),
            ("placement.manage", "Manage placements (placement.manage)"),
            ("route.read", "Read routes (route.read)"),
            ("route.manage", "Manage routes (route.manage)"),
        ],
    ),
    (
        "Identity & audit",
        &[
            ("tokens.self", "Manage own tokens (tokens.self)"),
            ("tokens.manage", "Manage scope tokens (tokens.manage)"),
            ("members.manage", "Manage members & webhooks (members.manage)"),
            ("audit.read", "Read audit & operations (audit.read)"),
            ("iam.admin", "IAM & danger-zone admin (iam.admin)"),
        ],
    ),
];

#[component]
fn IssueAccessToken(client: ApiClient, scope: String, default_owner: String) -> impl IntoView {
    let can_choose_owner = client.allows("tokens.manage");
    let authenticated_owner = default_owner.clone();
    let owner = RwSignal::new(default_owner);
    let selected_permissions = RwSignal::new(vec!["read".to_string()]);
    let custom_permissions = RwSignal::new(String::new());
    let ttl_seconds = RwSignal::new("3600".to_string());
    let comment = RwSignal::new(String::new());
    let pending = RwSignal::new(None::<PendingPlan>);
    let issued = RwSignal::new(None::<aos_hub_api::AccessTokenResponse>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = owner.get();
            let _ = selected_permissions.get();
            let _ = custom_permissions.get();
            let _ = ttl_seconds.get();
            let _ = comment.get();
        },
        pending,
        error,
    );
    let plan_client = client.clone();

    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();

        let combined = format!(
            "{} {}",
            selected_permissions.get_untracked().join(" "),
            custom_permissions.get_untracked(),
        );
        let permissions = match parse_permissions(&combined) {
            Ok(permissions) => permissions,
            Err(detail) => {
                error.set(Some(detail));
                return;
            }
        };
        let ttl_secs = match parse_ttl(&ttl_seconds.get_untracked()) {
            Ok(ttl) => ttl,
            Err(detail) => {
                error.set(Some(detail));
                return;
            }
        };
        let owner = owner.get_untracked().trim().to_string();
        if !owner.starts_with("user:") && !owner.starts_with("service_account:") {
            error.set(Some(
                "Owner must be user:EMAIL or service_account:ORG/NAME".to_string(),
            ));
            return;
        }
        if owner.starts_with("user:") && owner != authenticated_owner {
            error.set(Some(
                "Human access tokens can only be issued for your own account".to_string(),
            ));
            return;
        }

        let key = idempotency_key("access-token-issue");
        let request = aos_hub_api::PlanIssueAccessTokenRequest {
            owner,
            scope: scope.clone(),
            permissions,
            ttl_secs,
            expected_resource_version: String::new(),
            idempotency_key: key.clone(),
            comment: comment.get_untracked().trim().to_string(),
        };
        issued.set(None);
        begin_plan(
            plan_client.clone(),
            aos_hub_api::IDENTITY_SERVICE_PLAN_ISSUE_ACCESS_TOKEN_PATH,
            request,
            key,
            pending,
            error,
            busy,
            Some(draft_epoch),
        );
    };

    let apply_client = client;
    let on_apply = Callback::new(move |()| {
        let Some(reviewed) = pending.get_untracked() else {
            return;
        };
        let client = apply_client.clone();
        busy.set(true);
        error.set(None);

        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::AccessTokenResponse>(
                    aos_hub_api::IDENTITY_SERVICE_ISSUE_ACCESS_TOKEN_PATH,
                    &reviewed.topology_apply(),
                )
                .await
            {
                Ok(response) if response.secret.is_empty() => {
                    error.set(Some(
                        "The Hub omitted the one-time token secret".to_string(),
                    ));
                }
                Ok(response) => {
                    pending.set(None);
                    issued.set(Some(response));
                }
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    });

    view! {
        <section class="subworkflow">
            <h4>"Issue access token"</h4>
            <form class="editor-form" on:submit=on_plan>
                <label>
                    <span>"Owner"</span>
                    <input
                        required
                        prop:value=move || owner.get()
                        readonly=!can_choose_owner
                        on:input=move |event| owner.set(event_target_value(&event))
                    />
                </label>
                <div class="full-field">
                    <span class="field-label">"Permissions"</span>
                    <small>"The token cannot exceed your current live grants."</small>
                    {PERMISSION_GROUPS.iter().map(|(group_label, verbs)| {
                        let group_label = *group_label;
                        view! {
                            <fieldset class="choice-field">
                                <legend>{group_label}</legend>
                                <div class="checkbox-grid">
                                    {verbs.iter().map(|(verb, label)| {
                                        let verb_str = *verb;
                                        let label = *label;
                                        view! {
                                            <label class="checkbox-field">
                                                <input
                                                    type="checkbox"
                                                    prop:checked=move || selected_permissions.get().iter().any(|item| item == verb_str)
                                                    on:change=move |event| {
                                                        let checked = event_target_checked(&event);
                                                        selected_permissions.update(|items| {
                                                            items.retain(|item| item != verb_str);
                                                            if checked {
                                                                items.push(verb_str.to_string());
                                                            }
                                                        });
                                                    }
                                                />
                                                <span>{label}</span>
                                            </label>
                                        }
                                    }).collect_view()}
                                </div>
                            </fieldset>
                        }
                    }).collect_view()}
                </div>
                <label class="full-field">
                    <span>"Additional custom permissions (optional)"</span>
                    <input
                        placeholder="Comma- or space-separated extra verbs"
                        prop:value=move || custom_permissions.get()
                        on:input=move |event| custom_permissions.set(event_target_value(&event))
                    />
                </label>
                <label>
                    <span>"Lifetime (seconds)"</span>
                    <input
                        required
                        type="number"
                        min="0"
                        prop:value=move || ttl_seconds.get()
                        on:input=move |event| ttl_seconds.set(event_target_value(&event))
                    />
                    <small>"3600 = one hour; 86400 = one day. Use 0 for the Hub default."</small>
                </label>
                <label>
                    <span>"Purpose (non-secret)"</span>
                    <input
                        prop:value=move || comment.get()
                        on:input=move |event| comment.set(event_target_value(&event))
                    />
                </label>
                <button class="secondary-button" type="submit" disabled=move || busy.get()>
                    "Review token issuance"
                </button>
            </form>
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            <PlanReview pending=pending busy=busy on_apply=on_apply/>
            {move || issued.get().map(|token| view! { <IssuedToken token=token/> })}
        </section>
    }
}

#[component]
fn IssuedToken(token: aos_hub_api::AccessTokenResponse) -> impl IntoView {
    view! {
        <section class="panel warning-list" role="status">
            <p class="section-kicker">"One-time credential"</p>
            <h3>"Copy this token now"</h3>
            <p>"The Hub cannot return this secret again after this browser session leaves the page."</p>
            <div class="resource-identity">
                <div class="copy-row">
                    <span>"Token ID"</span>
                    <code>{token.token_id.clone()}</code>
                    <CopyButton value=token.token_id label="Copy ID" aria_label="Copy token ID"/>
                </div>
                <div class="copy-row">
                    <span>"Secret"</span>
                    <code>{token.secret.clone()}</code>
                    <CopyButton value=token.secret label="Copy secret" aria_label="Copy one-time token secret"/>
                </div>
            </div>
            <button class="secondary-button" type="button" on:click=move |_| reload()>
                "I stored the secret"
            </button>
        </section>
    }
}

fn parse_permissions(value: &str) -> Result<Vec<String>, String> {
    let mut permissions = value
        .split(|character: char| character == ',' || character.is_whitespace())
        .map(str::trim)
        .filter(|permission| !permission.is_empty())
        .map(str::to_string)
        .collect::<Vec<_>>();
    permissions.sort();
    permissions.dedup();
    if permissions.is_empty() {
        return Err("At least one permission verb is required".to_string());
    }
    Ok(permissions)
}

fn parse_ttl(value: &str) -> Result<i64, String> {
    value
        .trim()
        .parse::<i64>()
        .ok()
        .filter(|ttl| *ttl >= 0)
        .ok_or_else(|| "Token lifetime must be a non-negative number".to_string())
}

#[allow(clippy::too_many_arguments)]
fn begin_plan<RequestMessage>(
    client: ApiClient,
    path: &'static str,
    request: RequestMessage,
    key: String,
    pending: RwSignal<Option<PendingPlan>>,
    error: RwSignal<Option<String>>,
    busy: RwSignal<bool>,
    draft_epoch: Option<RwSignal<u64>>,
) where
    RequestMessage: serde::Serialize + 'static,
{
    let planned_epoch = draft_epoch.map(|epoch| epoch.get_untracked());
    error.set(None);
    pending.set(None);
    busy.set(true);

    spawn_local(async move {
        let result = client
            .call(path, &request)
            .await
            .map_err(|failure| failure.to_string())
            .and_then(|response| PendingPlan::from_response(response, key));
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

fn apply_retirement(
    client: ApiClient,
    pending: RwSignal<Option<PendingPlan>>,
    error: RwSignal<Option<String>>,
    busy: RwSignal<bool>,
) -> Callback<()> {
    Callback::new(move |()| {
        let Some(reviewed) = pending.get_untracked() else {
            return;
        };
        let client = client.clone();
        busy.set(true);

        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::AccessTokenRetirementResponse>(
                    aos_hub_api::IDENTITY_SERVICE_RETIRE_ACCESS_TOKEN_PATH,
                    &reviewed.topology_apply(),
                )
                .await
            {
                Ok(_) => reload(),
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    })
}

#[component]
fn PlanReview(
    pending: RwSignal<Option<PendingPlan>>,
    busy: RwSignal<bool>,
    on_apply: Callback<()>,
) -> impl IntoView {
    view! {
        {move || pending.get().map(|reviewed| view! {
            <ReviewedPlanCard
                plan=reviewed.plan
                applying=busy.get()
                on_apply=on_apply
                on_cancel=Callback::new(move |()| pending.set(None))
            />
        })}
    }
}

fn display_or(value: &str, fallback: &str) -> String {
    if value.is_empty() {
        fallback.to_string()
    } else {
        value.to_string()
    }
}

fn display_timestamp(value: i64, fallback: &str) -> String {
    crate::components::format_timestamp(value, fallback)
}

fn reload() {
    crate::app::refresh();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permission_editor_canonicalizes_repeated_separators() {
        assert_eq!(
            parse_permissions("write, read\nwrite"),
            Ok(vec!["read".to_string(), "write".to_string()])
        );
        assert!(parse_permissions(" , \n").is_err());
    }
}
