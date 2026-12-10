//! Durable operation inventory and lifecycle controls.
//!
//! Every page resolves its mutable URL locator to an immutable authorization
//! scope before listing work. Instance and organization pages include the
//! complete descendant scope closure; registry and cache pages use the same
//! model so controller work on their subordinate topology remains visible.
//! Cancellation and retry are direct operation state transitions, fenced by
//! the exact resource version displayed during confirmation.

use std::collections::{BTreeMap, BTreeSet};

use crate::mutation::spawn_workflow_task as spawn_local;
use leptos::prelude::*;

use crate::components::{InlineError, StatusBadge};
use crate::mutation::idempotency_key;
use crate::transport::ApiClient;

/// One console surface whose operation scope must be resolved.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum OperationSurface {
    /// Deployment-wide operations.
    Instance,
    /// Operations owned by an organization or any descendant resource.
    Organization(String),
    /// Operations owned by a registry's immutable scope.
    Registry(String),
    /// Operations owned by a cache's immutable scope.
    Cache(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct OperationContext {
    scope: String,
    label: String,
}

/// Renders the complete durable-operation workflow for one console surface.
#[component]
pub(super) fn OperationsWorkflow(client: ApiClient, surface: OperationSurface) -> impl IntoView {
    let context_client = client.clone();
    let context = LocalResource::new(move || {
        let client = context_client.clone();
        let surface = surface.clone();
        async move { resolve_context(&client, surface).await }
    });
    let view_client = client;

    view! {
        <Suspense fallback=move || view! { <p class="loading-row">"Resolving operation scope…"</p> }>
            {move || {
                let client = view_client.clone();
                Suspend::new(async move {
                    match context.await.as_ref() {
                        Ok(context) => view! {
                            <OperationInventory client=client context=context.clone()/>
                        }
                        .into_any(),
                        Err(detail) => view! { <InlineError detail=detail.clone()/> }.into_any(),
                    }
                })
            }}
        </Suspense>
    }
}

async fn resolve_context(
    client: &ApiClient,
    surface: OperationSurface,
) -> Result<OperationContext, String> {
    let context = match surface {
        OperationSurface::Instance => OperationContext {
            scope: "instance".to_string(),
            label: "AOS Hub instance".to_string(),
        },
        OperationSurface::Organization(slug) => {
            let response = client
                .call::<_, aos_hub_api::OrganizationResponse>(
                    aos_hub_api::ORGANIZATION_SERVICE_GET_ORGANIZATION_PATH,
                    &aos_hub_api::GetOrganizationRequest { slug },
                )
                .await
                .map_err(|failure| failure.to_string())?;
            let organization = response
                .organization
                .ok_or_else(|| "the Hub omitted the organization".to_string())?;
            OperationContext {
                scope: organization.authorization_scope_key,
                label: organization.display_name,
            }
        }
        OperationSurface::Registry(slug) => {
            let response = client
                .call::<_, aos_hub_api::GetRegistryResponse>(
                    aos_hub_api::REGISTRY_SERVICE_GET_REGISTRY_PATH,
                    &aos_hub_api::GetRegistryRequest { slug },
                )
                .await
                .map_err(|failure| failure.to_string())?;
            let registry = response
                .registry
                .ok_or_else(|| "the Hub omitted the registry".to_string())?;
            OperationContext {
                scope: registry.authorization_scope_key,
                label: registry.slug,
            }
        }
        OperationSurface::Cache(cache_id) => {
            let response = client
                .call::<_, aos_hub_api::BinaryCacheResponse>(
                    aos_hub_api::BINARY_CACHE_SERVICE_GET_BINARY_CACHE_PATH,
                    &aos_hub_api::GetBinaryCacheRequest { cache_id },
                )
                .await
                .map_err(|failure| failure.to_string())?;
            let cache = response
                .cache
                .ok_or_else(|| "the Hub omitted the binary cache".to_string())?;
            OperationContext {
                scope: cache.authorization_scope_key,
                label: cache.slug,
            }
        }
    };
    if context.scope.is_empty() {
        return Err("the Hub omitted the immutable authorization scope".to_string());
    }
    Ok(context)
}

#[component]
fn OperationInventory(client: ApiClient, context: OperationContext) -> impl IntoView {
    let state = RwSignal::new(String::new());
    let entries = RwSignal::new(Vec::<(String, RwSignal<aos_hub_api::OperationDetail>)>::new());
    let next_page_token = RwSignal::new(String::new());
    let loading = RwSignal::new(true);
    let error = RwSignal::new(None::<String>);
    let has_active = RwSignal::new(false);
    let confirming_ops = RwSignal::new(BTreeSet::<String>::new());

    let fetch_page = {
        let client = client.clone();
        let scope = context.scope.clone();
        move |token: String, append: bool, silent: bool| {
            let client = client.clone();
            let scope = scope.clone();
            let state_filter = state.get_untracked();
            if !silent {
                loading.set(true);
                error.set(None);
            }
            spawn_local(async move {
                let request = aos_hub_api::ListOperationsRequest {
                    target: None,
                    state: state_filter,
                    page_size: 50,
                    page_token: token,
                    authorization_scope_key: scope,
                };
                match client
                    .call::<_, aos_hub_api::ListOperationsResponse>(
                        aos_hub_api::OPERATION_SERVICE_LIST_OPERATIONS_PATH,
                        &request,
                    )
                    .await
                {
                    Ok(response) => {
                        reconcile_operation_entries(entries, response.operations, append);
                        next_page_token.set(response.next_page_token);
                        let active = entries.get_untracked().iter().any(|(_, sig)| {
                            sig.get_untracked().operation.as_ref().is_some_and(|op| {
                                matches!(op.state.as_str(), "pending" | "running")
                            })
                        });
                        has_active.set(active);
                        error.set(None);
                    }
                    Err(failure) => error.set(Some(failure.to_string())),
                }
                if !silent {
                    loading.set(false);
                }
            });
        }
    };

    let filter_fetch = fetch_page.clone();
    Effect::new(move |_| {
        let _ = state.get();
        filter_fetch(String::new(), false, false);
    });

    let poll_fetch = fetch_page.clone();
    if let Ok(handle) = leptos::leptos_dom::helpers::set_interval_with_handle(
        move || {
            if has_active.get_untracked() && confirming_ops.get_untracked().is_empty() {
                poll_fetch(String::new(), false, true);
            }
        },
        std::time::Duration::from_secs(3),
    ) {
        on_cleanup(move || handle.clear());
    }

    let manual_refresh = fetch_page.clone();
    let load_more = fetch_page;
    let view_client = client;

    view! {
        <section class="panel resource-panel">
            <div class="section-heading">
                <div>
                    <p class="section-kicker">"Durable controller work"</p>
                    <h2>"Operations"</h2>
                    <p>{format!("Inspect work owned by {} and its topology descendants.", context.label)}</p>
                </div>
                <div class="form-actions">
                    <label>
                        <span>"State"</span>
                        <select
                            prop:value=move || state.get()
                            on:change=move |event| state.set(event_target_value(&event))
                        >
                            <option value="">"All states"</option>
                            <option value="pending">"Pending"</option>
                            <option value="running">"Running"</option>
                            <option value="succeeded">"Succeeded"</option>
                            <option value="failed">"Failed"</option>
                            <option value="cancelled">"Cancelled"</option>
                        </select>
                    </label>
                    <button
                        class="secondary-button"
                        type="button"
                        disabled=move || loading.get()
                        on:click=move |_| manual_refresh(String::new(), false, false)
                    >
                        "Refresh"
                    </button>
                </div>
            </div>
            {move || has_active.get().then(|| {
                if confirming_ops.get().is_empty() {
                    view! {
                        <p class="muted">"Active operations detected — refreshing automatically every 3 seconds."</p>
                    }
                    .into_any()
                } else {
                    view! {
                        <p class="muted">"Auto-refresh paused while confirming an operation action."</p>
                    }
                    .into_any()
                }
            })}
            <div class="resource-identity">
                <div><span>"Authorization scope"</span><code>{context.scope}</code></div>
            </div>
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || {
                let empty = entries.get().is_empty();
                if loading.get() && empty {
                    view! { <p class="loading-row">"Loading operations…"</p> }.into_any()
                } else if empty {
                    view! { <p class="muted">"No operations match this state filter."</p> }.into_any()
                } else {
                    ().into_any()
                }
            }}
            <div class="binding-list">
                <For
                    each=move || entries.get()
                    key=|(id, _)| id.clone()
                    children=move |(_, operation)| {
                        view! {
                            <OperationCard
                                client=view_client.clone()
                                operation=operation
                                confirming_ops=confirming_ops
                            />
                        }
                    }
                />
            </div>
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
                                on:click=move |_| load_more(token.clone(), true, false)
                            >
                                "Load more operations"
                            </button>
                        </div>
                    }
                })
            }}
        </section>
    }
}

fn operation_entry_key(operation: &aos_hub_api::OperationDetail, fallback_index: usize) -> String {
    operation
        .operation
        .as_ref()
        .map(|reference| reference.operation_id.clone())
        .filter(|id| !id.is_empty())
        .unwrap_or_else(|| format!("op-{fallback_index}"))
}

fn reconcile_operation_entries(
    entries: RwSignal<Vec<(String, RwSignal<aos_hub_api::OperationDetail>)>>,
    incoming: Vec<aos_hub_api::OperationDetail>,
    append: bool,
) {
    let existing = entries.get_untracked();
    let mut existing_map: BTreeMap<String, RwSignal<aos_hub_api::OperationDetail>> =
        existing.iter().cloned().collect();

    if append {
        let mut next = existing;
        for (idx, op) in incoming.into_iter().enumerate() {
            let key = operation_entry_key(&op, next.len() + idx);
            if let Some(sig) = existing_map.get(&key) {
                sig.set(op);
            } else {
                let sig = RwSignal::new(op);
                existing_map.insert(key.clone(), sig);
                next.push((key, sig));
            }
        }
        entries.set(next);
        return;
    }

    let mut updated = Vec::with_capacity(incoming.len());
    let mut order_changed = incoming.len() != existing.len();
    for (idx, op) in incoming.into_iter().enumerate() {
        let key = operation_entry_key(&op, idx);
        if !order_changed
            && existing
                .get(idx)
                .is_none_or(|(existing_key, _)| existing_key != &key)
        {
            order_changed = true;
        }
        if let Some(sig) = existing_map.remove(&key) {
            sig.set(op);
            updated.push((key, sig));
        } else {
            order_changed = true;
            updated.push((key, RwSignal::new(op)));
        }
    }
    if order_changed {
        entries.set(updated);
    }
}

fn can_manage_operation(client: &ApiClient, operation: &aos_hub_api::OperationDetail) -> bool {
    if client.allows("iam.admin") {
        return true;
    }
    let kind = operation
        .operation
        .as_ref()
        .map(|reference| reference.kind.as_str())
        .unwrap_or_default();
    match kind {
        "registry_mirror_sync" => client.allows("registry.configure"),
        "retention_refresh" | "retention_refresh_all" => client.allows("cache.retention.manage"),
        "cache_gc" | "placement_eviction" => client.allows("cache.gc.execute"),
        "drain_placement" | "scan_placement" | "replicate_placement" | "repair_placement" => {
            client.allows("storage.manage")
                || client.allows("placement.manage")
                || client.allows("topology.reconcile")
        }
        _ => [
            "registry.configure",
            "storage.manage",
            "binding.manage",
            "domain.manage",
            "network_policy.manage",
            "endpoint.manage",
            "gateway.manage",
            "placement.manage",
            "placement_policy.manage",
            "route.manage",
            "topology.reconcile",
            "cache.retention.manage",
            "cache.gc.execute",
        ]
        .iter()
        .any(|permission| client.allows(permission)),
    }
}

#[component]
fn OperationCard(
    client: ApiClient,
    operation: RwSignal<aos_hub_api::OperationDetail>,
    confirming_ops: RwSignal<BTreeSet<String>>,
) -> impl IntoView {
    let initial = operation.get_untracked();
    let initial_ref = initial.operation.clone().unwrap_or_default();
    let op_id = initial_ref.operation_id.clone();
    let op_kind = initial_ref.kind.clone();
    let op_created = initial_ref.created_at;
    let can_mutate = can_manage_operation(&client, &initial);
    let cancel_client = client.clone();
    let retry_client = client;

    view! {
        <details class="binding-card">
            <summary>
                <div>
                    <span class="resource-kind">"Operation"</span>
                    <h3>{humanize_kind(&op_kind)}</h3>
                    <span>{format!("Created {}", timestamp(op_created))}</span>
                </div>
                <div class="binding-summary-state">
                    {move || {
                        let current = operation.get();
                        let state = current
                            .operation
                            .map(|reference| reference.state)
                            .unwrap_or_default();
                        let positive = state == "succeeded";
                        view! { <StatusBadge state=state positive=positive/> }
                    }}
                </div>
            </summary>
            <div class="binding-details">
                {move || {
                    let current = operation.get();
                    let progress = current
                        .total_units
                        .map(|total| format!("{} / {total}", current.completed_units))
                        .unwrap_or_else(|| current.completed_units.to_string());
                    view! {
                        <div class="resource-identity">
                            <div><span>"Operation ID"</span><code>{op_id.clone()}</code></div>
                            <div><span>"Kind"</span><strong>{op_kind.clone()}</strong></div>
                            <div><span>"Progress"</span><strong>{progress}</strong></div>
                            <div><span>"Updated"</span><strong>{timestamp(current.updated_at)}</strong></div>
                            <div><span>"Finished"</span><strong>{current.finished_at.map(timestamp).unwrap_or_else(|| "Not finished".to_string())}</strong></div>
                            <div><span>"Resource version"</span><code>{current.resource_version.clone()}</code></div>
                        </div>
                        <section class="subworkflow">
                            <h4>"Target snapshots"</h4>
                            <div class="binding-list">
                                {current.targets.into_iter().map(|target| view! {
                                    <div class="compact-list-row">
                                        <div>
                                            <strong>{target.role.clone()}</strong>
                                            <code>{target_label(&target)}</code>
                                        </div>
                                        <span>{generation_label(&target)}</span>
                                    </div>
                                }).collect_view()}
                            </div>
                        </section>
                        {(!current.error.is_empty()).then(|| view! {
                            <div class="operation-failure"><strong>"Operation failed"</strong><p>{current.error}</p></div>
                        })}
                    }
                }}
                {can_mutate.then(|| {
                    let cancel_available = Signal::derive(move || {
                        operation
                            .get()
                            .operation
                            .as_ref()
                            .is_some_and(|reference| {
                                matches!(reference.state.as_str(), "pending" | "running")
                            })
                    });
                    let retry_available = Signal::derive(move || {
                        operation
                            .get()
                            .operation
                            .as_ref()
                            .is_some_and(|reference| {
                                matches!(reference.state.as_str(), "failed" | "cancelled")
                            })
                    });
                    view! {
                        <div class="form-actions">
                            {move || cancel_available.get().then(|| view! {
                                <OperationAction
                                    client=cancel_client.clone()
                                    operation=operation
                                    action=OperationActionKind::Cancel
                                    confirming_ops=confirming_ops
                                />
                            })}
                            {move || retry_available.get().then(|| view! {
                                <OperationAction
                                    client=retry_client.clone()
                                    operation=operation
                                    action=OperationActionKind::Retry
                                    confirming_ops=confirming_ops
                                />
                            })}
                        </div>
                    }
                })}
            </div>
        </details>
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OperationActionKind {
    Cancel,
    Retry,
}

impl OperationActionKind {
    fn label(self) -> &'static str {
        match self {
            Self::Cancel => "Cancel operation",
            Self::Retry => "Retry operation",
        }
    }

    fn path(self) -> &'static str {
        match self {
            Self::Cancel => aos_hub_api::OPERATION_SERVICE_CANCEL_OPERATION_PATH,
            Self::Retry => aos_hub_api::OPERATION_SERVICE_RETRY_OPERATION_PATH,
        }
    }
}

#[component]
fn OperationAction(
    client: ApiClient,
    operation: RwSignal<aos_hub_api::OperationDetail>,
    action: OperationActionKind,
    confirming_ops: RwSignal<BTreeSet<String>>,
) -> impl IntoView {
    let confirming = RwSignal::new(false);
    let pinned_version = RwSignal::new(String::new());
    let busy = RwSignal::new(false);
    let error = RwSignal::new(None::<String>);
    let op_id = operation
        .get_untracked()
        .operation
        .map(|reference| reference.operation_id)
        .unwrap_or_default();
    let lock_key = format!("{op_id}:{action:?}");
    let cleanup_key = lock_key.clone();
    on_cleanup(move || {
        confirming_ops.update(|set| {
            set.remove(&cleanup_key);
        });
    });

    let open_key = lock_key.clone();
    let on_open_confirm = move |_| {
        let version = operation.get_untracked().resource_version;
        pinned_version.set(version);
        confirming.set(true);
        confirming_ops.update(|set| {
            set.insert(open_key.clone());
        });
    };

    let close_key = lock_key.clone();
    let on_close_confirm = move |_| {
        confirming.set(false);
        confirming_ops.update(|set| {
            set.remove(&close_key);
        });
    };

    let exact_operation_id = op_id.clone();
    let apply_key = lock_key;
    let on_apply = Callback::new(move |()| {
        let client = client.clone();
        let operation_id = exact_operation_id.clone();
        let expected_resource_version = pinned_version.get_untracked();
        let apply_key = apply_key.clone();
        error.set(None);
        busy.set(true);
        spawn_local(async move {
            let request = aos_hub_api::MutateOperationRequest {
                operation_id,
                expected_resource_version,
                idempotency_key: idempotency_key(match action {
                    OperationActionKind::Cancel => "operation-cancel",
                    OperationActionKind::Retry => "operation-retry",
                }),
            };
            match client
                .call::<_, aos_hub_api::OperationDetailResponse>(action.path(), &request)
                .await
            {
                Ok(response) => {
                    confirming.set(false);
                    confirming_ops.update(|set| {
                        set.remove(&apply_key);
                    });
                    if let Some(updated) = response.operation {
                        operation.set(updated);
                    } else {
                        crate::app::refresh();
                    }
                }
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    });

    view! {
        <div class="subworkflow">
            <button
                class=if matches!(action, OperationActionKind::Cancel) { "danger-button" } else { "table-action" }
                type="button"
                disabled=move || busy.get()
                on:click=on_open_confirm
            >
                {action.label()}
            </button>
            {move || confirming.get().then(|| {
                let on_close_confirm = on_close_confirm.clone();
                view! {
                    <div class="review-card">
                        <p><strong>{format!("Confirm {}", action.label().to_lowercase())}</strong></p>
                        <p>"This transition is fenced to the exact operation version shown below. A concurrent update will reject it."</p>
                        <div class="resource-identity">
                            <div><span>"Operation"</span><code>{op_id.clone()}</code></div>
                            <div><span>"Expected version"</span><code>{move || pinned_version.get()}</code></div>
                        </div>
                        <div class="review-actions">
                            <button class="secondary-button" type="button" disabled=move || busy.get() on:click=on_close_confirm>"Back"</button>
                            <button class=if matches!(action, OperationActionKind::Cancel) { "danger-button" } else { "button" } type="button" disabled=move || busy.get() on:click=move |_| on_apply.run(())>
                                {if busy.get() { "Applying…" } else { "Confirm" }}
                            </button>
                        </div>
                    </div>
                }
            })}
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
        </div>
    }
}

fn prefixed_target(prefix: &str, id: &str) -> String {
    if id.contains(':') {
        id.to_string()
    } else {
        format!("{prefix}:{id}")
    }
}

fn target_label(target: &aos_hub_api::OperationTarget) -> String {
    use aos_hub_api::operation_target::Target;

    match target.target.as_ref() {
        Some(Target::RegistryId(id)) => prefixed_target("registry", id),
        Some(Target::BinaryCacheId(id)) => prefixed_target("cache", id),
        Some(Target::PlacementId(id)) => prefixed_target("placement", id),
        Some(Target::DomainId(id)) => prefixed_target("domain", id),
        Some(Target::NetworkPolicyId(id)) => prefixed_target("boundary", id),
        Some(Target::EndpointId(id)) => prefixed_target("endpoint", id),
        Some(Target::GatewayId(id)) => prefixed_target("gateway", id),
        Some(Target::RouteId(id)) => prefixed_target("route", id),
        Some(Target::PlacementPolicyId(id)) => prefixed_target("policy", id),
        Some(Target::RetentionSubscriptionId(id)) => prefixed_target("retention", id),
        Some(Target::PopulationTargetId(id)) => prefixed_target("population", id),
        Some(Target::CacheGcGenerationId(id)) => prefixed_target("gc-generation", id),
        Some(Target::BindingId(id)) => prefixed_target("storage-binding", id),
        None => "unknown target".to_string(),
    }
}

fn generation_label(target: &aos_hub_api::OperationTarget) -> String {
    match (target.generation_key, target.configuration_digest.as_str()) {
        (0, "") => "current identity".to_string(),
        (generation, "") => format!("generation {generation}"),
        (generation, digest) => format!("generation {generation} · {}", short_digest(digest)),
    }
}

fn humanize_kind(kind: &str) -> String {
    kind.replace('_', " ")
}

fn short_digest(digest: &str) -> &str {
    digest.get(..12).unwrap_or(digest)
}

fn timestamp(value: i64) -> String {
    crate::components::format_timestamp(value, "Not recorded")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_labels_cover_the_closed_target_set() {
        let target = aos_hub_api::OperationTarget {
            role: "primary".to_string(),
            target: Some(aos_hub_api::operation_target::Target::BinaryCacheId(
                "cache:abc".to_string(),
            )),
            generation_key: 4,
            configuration_digest: "0123456789abcdef".to_string(),
        };
        assert_eq!(target_label(&target), "cache:abc");
        let bare_target = aos_hub_api::OperationTarget {
            role: "primary".to_string(),
            target: Some(aos_hub_api::operation_target::Target::BinaryCacheId(
                "abc".to_string(),
            )),
            generation_key: 4,
            configuration_digest: "0123456789abcdef".to_string(),
        };
        assert_eq!(target_label(&bare_target), "cache:abc");
        assert_eq!(generation_label(&target), "generation 4 · 0123456789ab");
    }
}
