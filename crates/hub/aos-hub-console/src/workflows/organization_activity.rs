//! Organization webhook automation and append-only audit history.
//!
//! Webhook signing material is referenced by immutable secret-provider version
//! and verified fingerprint; plaintext never enters the Hub API. Audit entries
//! and webhook inventory are fully paginated and preserve their stable change,
//! commit, and tag cross-references.

use std::collections::BTreeSet;

use crate::formatting::display_or;
use crate::mutation::spawn_workflow_task as spawn_local;
use leptos::ev::SubmitEvent;
use leptos::prelude::*;

use crate::components::{
    EmptyState, HashValue, HelpTooltip, InlineError, PlanReview, StatusBadge, format_timestamp,
};
use crate::mutation::{PendingPlan, PlanState, idempotency_key, watch_draft};
use crate::transport::ApiClient;

/// Renders the selected organization automation or audit page.
#[component]
pub(super) fn OrganizationActivity(
    client: ApiClient,
    organization: String,
    page: &'static str,
) -> impl IntoView {
    match page {
        "webhooks" => view! {
            <OrganizationWebhooks client=client organization=organization/>
        }
        .into_any(),
        "audit" => view! {
            <OrganizationAudit client=client organization=organization/>
        }
        .into_any(),
        _ => view! { <InlineError detail="Unknown organization activity page".to_string()/> }
            .into_any(),
    }
}

#[derive(Clone, Debug, Default)]
struct WebhookInventory {
    webhooks: Vec<aos_hub_api::Webhook>,
    event_types: Vec<String>,
}

#[component]
fn OrganizationWebhooks(client: ApiClient, organization: String) -> impl IntoView {
    let can_manage = client.allows("members.manage");
    let read_client = client.clone();
    let read_org = organization.clone();
    let inventory = LocalResource::new(move || {
        let client = read_client.clone();
        let organization = read_org.clone();
        async move { load_webhooks(&client, &organization).await }
    });

    view! {
        <section class="panel resource-panel">
            <div class="section-heading">
                <div>
                    <p class="section-kicker">"Signed event delivery"</p>
                    <h2>"Webhooks"<HelpTooltip term="Webhooks" summary="Subscriptions resolve an immutable secret version only while signing outbound deliveries."/></h2>
                </div>
            </div>
            <Suspense fallback=move || view! { <p class="loading-row">"Loading webhooks…"</p> }>
                {move || {
                    let client = client.clone();
                    let organization = organization.clone();
                    Suspend::new(async move {
                        match inventory.await.as_ref() {
                            Ok(inventory) => view! {
                                <WebhookList
                                    client=client.clone()
                                    webhooks=inventory.webhooks.clone()
                                    can_manage=can_manage
                                />
                                {if can_manage { view! { <details class="advanced-controls"><summary>"Create webhook"</summary><CreateWebhook client=client organization=organization event_types=inventory.event_types.clone()/></details> }.into_any() } else { view! { <p class="muted">"You can inspect webhook delivery but cannot change subscriptions."</p> }.into_any() }}
                            }
                            .into_any(),
                            Err(detail) => view! { <InlineError detail=detail.clone()/> }.into_any(),
                        }
                    })
                }}
            </Suspense>
        </section>
    }
}

async fn load_webhooks(client: &ApiClient, organization: &str) -> Result<WebhookInventory, String> {
    let mut page_token = String::new();
    let mut seen = BTreeSet::new();
    let mut inventory = WebhookInventory::default();

    loop {
        let response = client
            .call::<_, aos_hub_api::ListWebhooksResponse>(
                aos_hub_api::WEBHOOK_SERVICE_LIST_WEBHOOKS_PATH,
                &aos_hub_api::ListWebhooksRequest {
                    org_slug: organization.to_string(),
                    page_size: 100,
                    page_token,
                },
            )
            .await
            .map_err(|failure| failure.to_string())?;
        inventory.webhooks.extend(response.webhooks);
        if inventory.event_types.is_empty() {
            inventory.event_types = response.supported_event_types;
        }
        if response.next_page_token.is_empty() {
            return Ok(inventory);
        }
        if !seen.insert(response.next_page_token.clone()) {
            return Err("the Hub repeated a webhook pagination token".to_string());
        }
        page_token = response.next_page_token;
    }
}

#[component]
fn WebhookList(
    client: ApiClient,
    webhooks: Vec<aos_hub_api::Webhook>,
    can_manage: bool,
) -> impl IntoView {
    if webhooks.is_empty() {
        return view! {
            <EmptyState
                title="No webhooks".to_string()
                detail="Create a signed subscription for registry and topology events.".to_string()
                action_label=None
                action=None
            />
        }
        .into_any();
    }

    view! {
        <div class="binding-list">
            {webhooks.into_iter().map(|webhook| view! {
                <WebhookCard client=client.clone() webhook=webhook can_manage=can_manage/>
            }).collect_view()}
        </div>
    }
    .into_any()
}

#[component]
fn WebhookCard(
    client: ApiClient,
    webhook: aos_hub_api::Webhook,
    can_manage: bool,
) -> impl IntoView {
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let plan_client = client.clone();
    let webhook_id = webhook.id;
    let version = webhook.resource_version.clone();

    let on_plan_delete = move |_| {
        let key = idempotency_key("webhook-delete");
        let request = aos_hub_api::PlanDeleteWebhookRequest {
            id: webhook_id,
            expected_resource_version: version.clone(),
            idempotency_key: key.clone(),
        };
        PlanState::from_signals(pending, error, busy).begin(
            plan_client.clone(),
            aos_hub_api::WEBHOOK_SERVICE_PLAN_DELETE_WEBHOOK_PATH,
            request,
            key,
            None,
        );
    };
    let apply = PlanState::from_signals(pending, error, busy)
        .apply_with::<_, aos_hub_api::DeleteTopologyResourceResponse>(
        client,
        aos_hub_api::WEBHOOK_SERVICE_DELETE_WEBHOOK_PATH,
        PendingPlan::webhook_apply,
    );

    view! {
        <article class="revision-card">
            <div class="compact-list-row">
                <div><strong>{webhook.url}</strong><code>{webhook.id}</code></div>
                <StatusBadge
                    state=if webhook.active { "active" } else { "disabled" }.to_string()
                    positive=webhook.active
                />
            </div>
            <div class="resource-identity">
                <div><span>"Secret version"</span><code>{webhook.secret_version_ref}</code></div>
                <div><span>"Credential fingerprint"</span><HashValue value=webhook.credential_fingerprint/></div>
                <div><span>"Created"</span><strong>{format_timestamp(webhook.created_at, "Not recorded")}</strong></div>
                <div><span>"Version"</span><code>{webhook.resource_version}</code></div>
            </div>
            <details>
                <summary>"Subscribed events"</summary>
                {if webhook.events.is_empty() {
                    view! { <p>"All supported events"</p> }.into_any()
                } else {
                    view! {
                        <ul>{webhook.events.into_iter().map(|event| view! { <li><code>{event}</code></li> }).collect_view()}</ul>
                    }
                    .into_any()
                }}
            </details>
            {can_manage.then(|| view! { <button
                class="danger-button"
                type="button"
                disabled=move || busy.get()
                on:click=on_plan_delete
            >
                "Review deletion"
            </button> })}
            {can_manage.then(|| view! { {move || error.get().map(|detail| view! { <InlineError detail=detail/> })} <PlanReview pending=pending busy=busy on_apply=apply/> })}
        </article>
    }
}

#[component]
fn CreateWebhook(
    client: ApiClient,
    organization: String,
    event_types: Vec<String>,
) -> impl IntoView {
    let url = RwSignal::new(String::new());
    let secret_version_ref = RwSignal::new(String::new());
    let fingerprint = RwSignal::new(String::new());
    let selected = RwSignal::new(BTreeSet::<String>::new());
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = url.get();
            let _ = secret_version_ref.get();
            let _ = fingerprint.get();
            let _ = selected.get();
        },
        pending,
        error,
    );
    let plan_client = client.clone();

    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();
        let url = match validate_webhook_url(&url.get_untracked()) {
            Ok(url) => url,
            Err(detail) => {
                error.set(Some(detail));
                return;
            }
        };
        let fingerprint = fingerprint.get_untracked().trim().to_ascii_lowercase();
        if fingerprint.len() != 64 || !fingerprint.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            error.set(Some(
                "Credential fingerprint must be 64 hexadecimal SHA-256 characters".to_string(),
            ));
            return;
        }

        let key = idempotency_key("webhook-create");
        let request = aos_hub_api::PlanCreateWebhookRequest {
            org_slug: organization.clone(),
            url,
            events: selected.get_untracked().into_iter().collect(),
            idempotency_key: key.clone(),
            secret_version_ref: secret_version_ref.get_untracked().trim().to_string(),
            credential_fingerprint: fingerprint,
            expected_resource_version: String::new(),
        };
        PlanState::from_signals(pending, error, busy).begin(
            plan_client.clone(),
            aos_hub_api::WEBHOOK_SERVICE_PLAN_CREATE_WEBHOOK_PATH,
            request,
            key,
            Some(draft_epoch),
        );
    };
    let apply = PlanState::from_signals(pending, error, busy)
        .apply_with::<_, aos_hub_api::CreateWebhookResponse>(
            client,
            aos_hub_api::WEBHOOK_SERVICE_CREATE_WEBHOOK_PATH,
            PendingPlan::webhook_apply,
        );

    view! {
        <section class="subworkflow">
            <h4>"Create webhook"</h4>
            <form class="editor-form" on:submit=on_plan>
                <label>
                    <span>"Public HTTP(S) destination"</span>
                    <input
                        required
                        type="url"
                        prop:value=move || url.get()
                        on:input=move |event| url.set(event_target_value(&event))
                    />
                </label>
                <label>
                    <span>"Immutable secret version reference"</span>
                    <input
                        required
                        prop:value=move || secret_version_ref.get()
                        on:input=move |event| secret_version_ref.set(event_target_value(&event))
                    />
                </label>
                <label>
                    <span>"Resolved secret SHA-256 fingerprint"</span>
                    <input
                        required
                        prop:value=move || fingerprint.get()
                        on:input=move |event| fingerprint.set(event_target_value(&event))
                    />
                </label>
                <fieldset>
                    <legend>"Event filter (none selected means all)"</legend>
                    <div class="checkbox-grid">
                        {event_types.into_iter().map(|event_type| {
                            let checked_event = event_type.clone();
                            let changed_event = event_type.clone();
                            view! {
                                <label class="checkbox-field compact-list-row">
                                    <input
                                        type="checkbox"
                                        prop:checked=move || selected.get().contains(&checked_event)
                                        on:change=move |event| {
                                            let mut values = selected.get_untracked();
                                            if event_target_checked(&event) {
                                                values.insert(changed_event.clone());
                                            } else {
                                                values.remove(&changed_event);
                                            }
                                            selected.set(values);
                                        }
                                    />
                                    <span>{event_type}</span>
                                </label>
                            }
                        }).collect_view()}
                    </div>
                </fieldset>
                <button class="secondary-button" type="submit" disabled=move || busy.get()>
                    "Review webhook"
                </button>
            </form>
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            <PlanReview pending=pending busy=busy on_apply=apply/>
        </section>
    }
}

fn validate_webhook_url(value: &str) -> Result<String, String> {
    let parsed = leptos::web_sys::Url::new(value.trim())
        .map_err(|_| "Webhook destination is malformed".to_string())?;
    if !matches!(parsed.protocol().as_str(), "http:" | "https:")
        || parsed.host().is_empty()
        || !parsed.username().is_empty()
        || !parsed.password().is_empty()
        || !parsed.hash().is_empty()
    {
        return Err(
            "Webhook destination must be a public HTTP(S) URL without credentials or a fragment"
                .to_string(),
        );
    }
    Ok(parsed.href())
}

#[component]
fn OrganizationAudit(client: ApiClient, organization: String) -> impl IntoView {
    let resolved_scope = RwSignal::new(None::<String>);
    let entries = RwSignal::new(Vec::<aos_hub_api::AuditEntry>::new());
    let next_page_token = RwSignal::new(String::new());
    let loading = RwSignal::new(true);
    let error = RwSignal::new(None::<String>);

    let load_page = {
        let client = client.clone();
        let organization = organization.clone();
        move |page_token: String, append: bool| {
            let client = client.clone();
            let organization = organization.clone();
            loading.set(true);
            error.set(None);
            spawn_local(async move {
                let scope = match resolved_scope.get_untracked() {
                    Some(scope) => scope,
                    None => {
                        match client
                            .call::<_, aos_hub_api::OrganizationResponse>(
                                aos_hub_api::ORGANIZATION_SERVICE_GET_ORGANIZATION_PATH,
                                &aos_hub_api::GetOrganizationRequest { slug: organization },
                            )
                            .await
                        {
                            Ok(response) => match response
                                .organization
                                .map(|org| org.authorization_scope_key)
                                .filter(|scope| !scope.is_empty())
                            {
                                Some(scope) => {
                                    resolved_scope.set(Some(scope.clone()));
                                    scope
                                }
                                None => {
                                    error.set(Some(
                                        "the Hub omitted the organization authorization scope"
                                            .to_string(),
                                    ));
                                    loading.set(false);
                                    return;
                                }
                            },
                            Err(failure) => {
                                error.set(Some(failure.to_string()));
                                loading.set(false);
                                return;
                            }
                        }
                    }
                };
                match client
                    .call::<_, aos_hub_api::ListAuditResponse>(
                        aos_hub_api::AUDIT_SERVICE_LIST_AUDIT_PATH,
                        &aos_hub_api::ListAuditRequest {
                            scope,
                            page_size: 50,
                            page_token,
                            ..Default::default()
                        },
                    )
                    .await
                {
                    Ok(response) => {
                        if append {
                            entries.update(|list| list.extend(response.entries));
                        } else {
                            entries.set(response.entries);
                        }
                        next_page_token.set(response.next_page_token);
                    }
                    Err(failure) => error.set(Some(failure.to_string())),
                }
                loading.set(false);
            });
        }
    };

    let initial_load = load_page.clone();
    Effect::new(move |_| {
        initial_load(String::new(), false);
    });

    let refresh_audit = load_page.clone();
    let load_more = load_page;

    view! {
        <section class="panel resource-panel">
            <div class="section-heading">
                <div>
                    <p class="section-kicker">"Append-only history"</p>
                    <h2>"Audit log"<HelpTooltip term="Audit log" summary="Entries link semantic changesets to signed Git history where applicable."/></h2>
                </div>
                <button
                    class="secondary-button"
                    type="button"
                    disabled=move || loading.get()
                    on:click=move |_| refresh_audit(String::new(), false)
                >
                    "Refresh"
                </button>
            </div>
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || {
                let rows = entries.get();
                if loading.get() && rows.is_empty() {
                    view! { <p class="loading-row">"Loading audit history…"</p> }.into_any()
                } else if rows.is_empty() {
                    view! {
                        <EmptyState
                            title="No audit entries".to_string()
                            detail="No retained control-plane activity has been recorded at this scope."
                                .to_string()
                            action_label=None
                            action=None
                        />
                    }
                    .into_any()
                } else {
                    view! {
                        <div class="binding-list">
                            {rows.into_iter().map(|entry| view! {
                                <AuditCard entry=entry/>
                            }).collect_view()}
                        </div>
                    }
                    .into_any()
                }
            }}
            {move || {
                let token = next_page_token.get();
                (!token.is_empty()).then(|| {
                    let load_more = load_more.clone();
                    view! {
                        <div class="form-actions">
                            <button
                                class="secondary-button"
                                type="button"
                                disabled=move || loading.get()
                                on:click=move |_| load_more(token.clone(), true)
                            >
                                "Load more entries"
                            </button>
                        </div>
                    }
                })
            }}
        </section>
    }
}

#[component]
fn AuditCard(entry: aos_hub_api::AuditEntry) -> impl IntoView {
    view! {
        <article class="revision-card">
            <div class="compact-list-row">
                <div><strong>{entry.action}</strong><code>{entry.change_id}</code></div>
                <span>{format_timestamp(entry.created_at, "Time unavailable")}</span>
            </div>
            <div class="resource-identity">
                <div><span>"Actor"</span><strong>{entry.actor_label}</strong></div>
                <div><span>"Scope"</span><code>{entry.scope}</code></div>
                <div><span>"Result commit"</span>{if entry.result_commit.is_empty() { view! { <span>"none"</span> }.into_any() } else { view! { <HashValue value=entry.result_commit/> }.into_any() }}</div>
                <div><span>"Result tag"</span><code>{display_or(&entry.result_tag, "none")}</code></div>
            </div>
            {(!entry.detail.is_empty()).then(|| view! {
                <details><summary>"Detail"</summary><pre class="json-view">{entry.detail}</pre></details>
            })}
        </article>
    }
}
