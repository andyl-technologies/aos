//! Registry upstream-mirror configuration and synchronization.
//!
//! Mirror configuration is exact-version retained state. Source credentials
//! are referenced through immutable secret-provider identifiers and never
//! enter the browser as plaintext. Manual synchronization is a separate,
//! reviewed operation over the currently displayed mirror revision.

use leptos::ev::SubmitEvent;
use leptos::prelude::*;

use crate::components::{
    CopyButton, HashValue, HelpTooltip, InlineError, PlanReview, StatusBadge, format_timestamp,
};
use crate::mutation::{PendingPlan, PlanState, idempotency_key, watch_draft};
use crate::registry_models::{
    MIRROR_SIGNATURE_POLICIES, effective_mirror_interval, mirror_supports_manual_sync,
    normalize_mirror_signature_policy, validate_mirror_signature_policy,
};
use crate::transport::{ApiClient, TransportError};

/// Renders one registry's upstream mirror state and reviewed controls.
#[component]
pub(super) fn RegistryMirrorWorkflow(client: ApiClient, registry_id: String) -> impl IntoView {
    let read_client = client.clone();
    let read_registry = registry_id.clone();
    let mirror = LocalResource::new(move || {
        let client = read_client.clone();
        let registry_id = read_registry.clone();
        async move {
            match client
                .call::<_, aos_hub_api::RegistryMirrorResponse>(
                    aos_hub_api::REGISTRY_MIRROR_SERVICE_GET_REGISTRY_MIRROR_PATH,
                    &aos_hub_api::GetRegistryMirrorRequest { registry_id },
                )
                .await
            {
                Ok(response) => Ok(response.mirror),
                Err(TransportError::Http { status: 404, .. }) => Ok(None),
                Err(failure) => Err(failure.to_string()),
            }
        }
    });

    view! {
        <section class="panel resource-panel">
            <div class="section-heading">
                <div>
                    <p class="section-kicker">"Verified upstream replication"</p>
                    <h2>"Registry mirror"<HelpTooltip term="Registry mirror" summary="Full mirrors synchronize on a schedule. Pull-through mirrors fetch verified objects on demand."/></h2>
                </div>
            </div>
            <Suspense fallback=move || view! { <p class="loading-row">"Loading mirror…"</p> }>
                {move || {
                    let client = client.clone();
                    let registry_id = registry_id.clone();
                    Suspend::new(async move {
                        match mirror.await.as_ref() {
                            Ok(current) => view! {
                                <MirrorEditor
                                    client=client
                                    registry_id=registry_id
                                    current=current.clone()
                                />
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

#[component]
fn MirrorEditor(
    client: ApiClient,
    registry_id: String,
    current: Option<aos_hub_api::RegistryMirror>,
) -> impl IntoView {
    let can_manage = client.allows("registry.configure");
    let existing = current.clone().unwrap_or_default();
    let source_url = RwSignal::new(existing.source_url);
    let refspec = RwSignal::new(existing.refspec);
    let auth_secret_ref = RwSignal::new(existing.auth_secret_ref);
    let interval_seconds = RwSignal::new(existing.interval_seconds.to_string());
    let signature_policy = RwSignal::new(normalize_mirror_signature_policy(
        &existing.signature_policy,
    ));
    let mode = RwSignal::new(mode_name(existing.mode).to_string());
    let expected_version = current
        .as_ref()
        .map(|mirror| mirror.resource_version.clone());
    let has_current = expected_version.is_some();
    let supports_manual_sync = current
        .as_ref()
        .is_some_and(|mirror| mirror_supports_manual_sync(mirror.mode));

    let set_pending = RwSignal::new(None::<PendingPlan>);
    let remove_pending = RwSignal::new(None::<PendingPlan>);
    let sync_pending = RwSignal::new(None::<PendingPlan>);
    let sync_operation = RwSignal::new(None::<aos_hub_api::OperationRef>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = source_url.get();
            let _ = refspec.get();
            let _ = auth_secret_ref.get();
            let _ = interval_seconds.get();
            let _ = signature_policy.get();
            let _ = mode.get();
        },
        set_pending,
        error,
    );

    let plan_client = client.clone();
    let plan_registry = registry_id.clone();
    let plan_version = expected_version.clone();
    let on_plan_set = move |event: SubmitEvent| {
        event.prevent_default();

        let source = match validate_source_url(&source_url.get_untracked()) {
            Ok(source) => source,
            Err(detail) => {
                error.set(Some(detail));
                return;
            }
        };
        let selected_mode = mode.get_untracked();
        let interval =
            match effective_mirror_interval(&selected_mode, &interval_seconds.get_untracked()) {
                Ok(interval) => interval,
                Err(detail) => {
                    error.set(Some(detail));
                    return;
                }
            };
        let policy = match validate_mirror_signature_policy(&signature_policy.get_untracked()) {
            Ok(policy) => policy.to_string(),
            Err(detail) => {
                error.set(Some(detail));
                return;
            }
        };

        let key = idempotency_key("registry-mirror-set");
        let request = aos_hub_api::PlanRegistryMirrorMutationRequest {
            registry_id: plan_registry.clone(),
            desired: Some(aos_hub_api::RegistryMirrorSpec {
                source_url: source,
                refspec: refspec.get_untracked().trim().to_string(),
                auth_secret_ref: auth_secret_ref.get_untracked().trim().to_string(),
                interval_seconds: interval,
                signature_policy: policy,
                mode: mode_value(&selected_mode),
            }),
            expected_resource_version: plan_version.clone(),
            update_mask: vec!["desired".to_string()],
            idempotency_key: key.clone(),
        };
        remove_pending.set(None);
        sync_pending.set(None);
        PlanState::from_signals(set_pending, error, busy).begin(
            plan_client.clone(),
            aos_hub_api::REGISTRY_MIRROR_SERVICE_PLAN_SET_REGISTRY_MIRROR_PATH,
            request,
            key,
            Some(draft_epoch),
        );
    };

    let remove_client = client.clone();
    let remove_registry = registry_id.clone();
    let remove_version = expected_version.clone();
    let on_plan_remove = move |_| {
        let Some(version) = remove_version.clone() else {
            return;
        };
        let key = idempotency_key("registry-mirror-remove");
        let request = aos_hub_api::PlanDeleteTopologyResourceRequest {
            stable_id: remove_registry.clone(),
            expected_resource_version: Some(version),
            idempotency_key: key.clone(),
        };
        set_pending.set(None);
        sync_pending.set(None);
        PlanState::from_signals(remove_pending, error, busy).begin(
            remove_client.clone(),
            aos_hub_api::REGISTRY_MIRROR_SERVICE_PLAN_DELETE_REGISTRY_MIRROR_PATH,
            request,
            key,
            None,
        );
    };

    let sync_client = client.clone();
    let sync_registry = registry_id.clone();
    let sync_version = expected_version.clone();
    let on_plan_sync = move |_| {
        let Some(version) = sync_version.clone() else {
            return;
        };
        let key = idempotency_key("registry-mirror-sync");
        let request = aos_hub_api::PlanSyncRegistryMirrorRequest {
            registry_id: sync_registry.clone(),
            expected_resource_version: version,
            idempotency_key: key.clone(),
        };
        set_pending.set(None);
        remove_pending.set(None);
        PlanState::from_signals(sync_pending, error, busy).begin(
            sync_client.clone(),
            aos_hub_api::REGISTRY_MIRROR_SERVICE_PLAN_SYNC_REGISTRY_MIRROR_PATH,
            request,
            key,
            None,
        );
    };

    let apply_set = PlanState::from_signals(set_pending, error, busy)
        .apply_topology::<aos_hub_api::RegistryMirrorResponse>(
        client.clone(),
        aos_hub_api::REGISTRY_MIRROR_SERVICE_SET_REGISTRY_MIRROR_PATH,
    );
    let apply_remove = PlanState::from_signals(remove_pending, error, busy)
        .apply_with::<_, aos_hub_api::DeleteTopologyResourceResponse>(
        client.clone(),
        aos_hub_api::REGISTRY_MIRROR_SERVICE_DELETE_REGISTRY_MIRROR_PATH,
        PendingPlan::delete_apply,
    );
    let apply_sync = PlanState::from_signals(sync_pending, error, busy)
        .apply_with_outcome::<_, aos_hub_api::OperationResponse>(
        client,
        aos_hub_api::REGISTRY_MIRROR_SERVICE_SYNC_REGISTRY_MIRROR_PATH,
        PendingPlan::topology_apply,
        move |response| {
            sync_pending.set(None);
            sync_operation.set(response.operation);
        },
    );

    view! {
        {current.map(|mirror| view! { <MirrorStatus mirror=mirror/> })}
        {(!has_current).then(|| view! { <p class="muted">"No upstream mirror is configured. Add one to synchronize content from another registry."</p> })}
        {can_manage.then(|| view! {
        <details class="advanced-controls"><summary>{if has_current { "Edit upstream mirror" } else { "Configure upstream mirror" }}</summary>
        <form class="editor-form" on:submit=on_plan_set>
            <label>
                <span>"HTTPS source URL"</span>
                <input
                    required
                    type="url"
                    prop:value=move || source_url.get()
                    on:input=move |event| source_url.set(event_target_value(&event))
                />
            </label>
            <label>
                <span>"Git refspec (optional)"</span>
                <input
                    prop:value=move || refspec.get()
                    on:input=move |event| refspec.set(event_target_value(&event))
                />
            </label>
            <label>
                <span>"Authentication secret"</span>
                <input
                    prop:value=move || auth_secret_ref.get()
                    on:input=move |event| auth_secret_ref.set(event_target_value(&event))
                />
                <small>"Optional immutable secret version reference for a private upstream. Do not enter a password or token here."</small>
            </label>
            <label>
                <span>"Mirror mode"</span>
                <select
                    prop:value=move || mode.get()
                    on:change=move |event| {
                        let next_mode = event_target_value(&event);
                        if next_mode == "pull-through" {
                            interval_seconds.set("0".to_string());
                        }
                        mode.set(next_mode);
                    }
                >
                    <option value="full">"Full synchronization"</option>
                    <option value="pull-through">"Pull through"</option>
                </select>
            </label>
            {move || (mode.get() != "pull-through").then(|| view! {
                <label>
                    <span>"Synchronization interval (seconds)"</span>
                    <input
                        required
                        type="number"
                        min="0"
                        prop:value=move || interval_seconds.get()
                        on:input=move |event| interval_seconds.set(event_target_value(&event))
                    />
                </label>
            })}
            {move || (mode.get() == "pull-through").then(|| view! {
                <p class="field-note full-field">"Pull-through mirrors fetch verified objects on demand; scheduled synchronization interval is fixed at 0."</p>
            })}
            <label>
                <span>"Signature policy"</span>
                <select
                    prop:value=move || signature_policy.get()
                    on:change=move |event| signature_policy.set(event_target_value(&event))
                >
                    {MIRROR_SIGNATURE_POLICIES.iter().map(|(value, label)| view! {
                        <option value=*value>{*label}</option>
                    }).collect_view()}
                </select>
            </label>
            <button class="secondary-button" type="submit" disabled=move || busy.get()>
                "Review mirror configuration"
            </button>
        </form>
        <PlanReview pending=set_pending busy=busy on_apply=apply_set/>
        </details>
        {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
        {move || sync_operation.get().map(|operation| view! {
            <div class="notice" role="status">
                <div class="compact-list-row">
                    <strong>"Mirror synchronization queued"</strong>
                    <StatusBadge state=operation.state.clone() positive=operation.state == "succeeded"/>
                </div>
                <div class="copy-row">
                    <span>"Operation ID"</span>
                    <code>{operation.operation_id.clone()}</code>
                    <CopyButton value=operation.operation_id label="Copy ID" aria_label="Copy sync operation ID"/>
                </div>
            </div>
        })}
        {has_current.then(|| view! {
        <div class="form-actions">
            {supports_manual_sync.then(|| view! {
                <button
                    class="secondary-button"
                    type="button"
                    disabled=move || busy.get() || !has_current
                    on:click=on_plan_sync
                >
                    "Review synchronization"
                </button>
            })}
            <button
                class="danger-button"
                type="button"
                disabled=move || busy.get() || !has_current
                on:click=on_plan_remove
            >
                "Review mirror removal"
            </button>
        </div>
        {(!supports_manual_sync).then(|| view! {
            <p class="muted">"Pull-through mirrors fetch verified objects on demand and do not use manual synchronization."</p>
        })}
        <PlanReview pending=sync_pending busy=busy on_apply=apply_sync/>
        <PlanReview pending=remove_pending busy=busy on_apply=apply_remove/>
        })}
        })}
    }
}

#[component]
fn MirrorStatus(mirror: aos_hub_api::RegistryMirror) -> impl IntoView {
    view! {
        <div class="resource-identity">
            <div><span>"Upstream"</span><code>{mirror.source_url}</code></div>
            <div><span>"Mode"</span><strong>{if mode_name(mirror.mode) == "full" { "Full synchronization" } else { "Pull through" }}</strong></div>
            <div>
                <span>"State"</span>
                <StatusBadge state=mirror.state.clone() positive=mirror.state == "ready"/>
            </div>
            <div>
                <span>"Observed commit"</span>
                {if mirror.observed_commit.is_empty() { view! { <span>"not synchronized"</span> }.into_any() } else { view! { <HashValue value=mirror.observed_commit/> }.into_any() }}
            </div>
            <div>
                <span>"Last synchronization"</span>
                <strong>{format_timestamp(mirror.last_sync_at, "Never")}</strong>
            </div>
            <div>
                <span>"Version"</span>
                <code>{mirror.resource_version}</code>
            </div>
        </div>
        {(!mirror.error.is_empty()).then(|| view! { <InlineError detail=mirror.error/> })}
    }
}

fn validate_source_url(value: &str) -> Result<String, String> {
    let parsed = leptos::web_sys::Url::new(value.trim())
        .map_err(|_| "Mirror source URL is malformed".to_string())?;
    if parsed.protocol() != "https:"
        || parsed.host().is_empty()
        || !parsed.username().is_empty()
        || !parsed.password().is_empty()
        || !parsed.hash().is_empty()
    {
        return Err(
            "Mirror source must be an absolute HTTPS URL without credentials or a fragment"
                .to_string(),
        );
    }
    Ok(parsed.href())
}

fn mode_value(value: &str) -> i32 {
    match value {
        "pull-through" => aos_hub_api::RegistryMirrorMode::PullThrough as i32,
        _ => aos_hub_api::RegistryMirrorMode::Full as i32,
    }
}

fn mode_name(value: i32) -> &'static str {
    if value == aos_hub_api::RegistryMirrorMode::PullThrough as i32 {
        "pull-through"
    } else {
        "full"
    }
}
