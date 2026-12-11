//! Operator-created cache retention roots and lease inventory.
//!
//! Manual roots protect one store object independently from registry-derived
//! subscriptions. An optional lease gives that exception an explicit expiry.

use crate::mutation::spawn_workflow_task as spawn_local;
use leptos::ev::SubmitEvent;
use leptos::prelude::*;

use crate::cache_models::{
    describe_manual_root, optional_lease_timestamp, required_lease_timestamp,
};
use crate::components::{HashValue, HelpTooltip, InlineError, ReviewedPlanCard, StatusBadge};
use crate::formatting::format_utc_timestamp;
use crate::mutation::{PendingPlan, idempotency_key, watch_draft};
use crate::transport::ApiClient;

/// Renders manual retention roots and their reviewed creation editor.
#[component]
pub(super) fn ManualRetentionRoots(client: ApiClient, cache_id: String) -> impl IntoView {
    let can_manage = client.allows("cache.retention.manage");
    let read_client = client.clone();
    let read_cache = cache_id.clone();
    let roots = LocalResource::new(move || {
        let client = read_client.clone();
        let cache_id = read_cache.clone();
        async move {
            client
                .collect_pages::<_, aos_hub_api::ListRetentionRootsResponse, _, _, _>(
                    aos_hub_api::BINARY_CACHE_SERVICE_LIST_RETENTION_ROOTS_PATH,
                    move |page_token| aos_hub_api::ListRetentionRootsRequest {
                        cache_id: cache_id.clone(),
                        page_size: 100,
                        page_token,
                    },
                    |response| (response.roots, response.next_page_token),
                )
                .await
        }
    });
    let view_client = client.clone();
    let view_cache = cache_id.clone();

    view! {
        <section class="panel resource-panel">
            <div class="section-heading">
                <div>
                    <p class="section-kicker">"Operator exceptions"</p>
                    <h2>"Manual roots and leases"<HelpTooltip term="Manual roots and leases" summary="Protect an exact store object permanently or until a chosen UTC date and time. These are local exceptions: registry-derived subscription roots continue to apply alongside them, and GC records the operator reason with the root."/></h2>
                </div>
            </div>
            <Suspense fallback=move || view! { <p class="loading-row">"Loading manual roots…"</p> }>
                {move || {
                    let client = view_client.clone();
                    let cache_id = view_cache.clone();
                    Suspend::new(async move {
                        match roots.await.as_ref() {
                            Ok(roots) if roots.is_empty() => view! {
                                <div class="empty-state"><h3>"No manual retention roots"</h3><p>"Registry subscriptions still protect their selected releases. Add a manual root only for a local recovery or incident exception."</p></div>
                            }
                            .into_any(),
                            Ok(roots) => view! {
                                <div class="binding-list">
                                    {roots.iter().cloned().map(|root| view! {
                                        <ManualRootSummary
                                            client=client.clone()
                                            cache_id=cache_id.clone()
                                            root=root
                                            can_manage=can_manage
                                        />
                                    }).collect_view()}
                                </div>
                            }
                            .into_any(),
                            Err(failure) => view! { <InlineError detail=failure.to_string()/> }.into_any(),
                        }
                    })
                }}
            </Suspense>
            {if can_manage {
                view! { <ManualRootCreate client=client cache_id=cache_id/> }.into_any()
            } else {
                view! {
                    <p class="muted">"Read only: cache retention management permission (cache.retention.manage) is required to create, renew, revoke, or delete manual roots."</p>
                }.into_any()
            }}
        </section>
    }
}

#[component]
fn ManualRootSummary(
    client: ApiClient,
    cache_id: String,
    root: aos_hub_api::ManualRetentionRoot,
    can_manage: bool,
) -> impl IntoView {
    let presentation = describe_manual_root(&root);
    let lease = root.current_lease.clone();
    let root_id = root.root_id.clone();
    let version = root.resource_version.clone();
    let show_renew = can_manage && presentation.can_renew;
    let show_revoke = can_manage && presentation.can_revoke;
    let show_delete = can_manage && presentation.can_delete;
    let lease_id_for_revoke = lease.as_ref().map(|item| item.lease_id.clone());

    view! {
        <article class="revision-card">
            <div class="compact-list-row">
                <div><HashValue value=root.store_hash/><code>{root.root_id}</code></div>
                <StatusBadge
                    state=presentation.badge_state
                    positive=presentation.badge_positive
                />
            </div>
            <p>{root.reason}</p>
            <div class="resource-identity">
                <div><span>"Created by"</span><strong>{presentation.created_by_display}</strong></div>
                <div><span>"Created"</span><strong>{format_utc_timestamp(root.created_at, "unknown")}</strong></div>
                {root.deleted_at.map(|deleted_at| view! {
                    <div><span>"Deleted"</span><strong>{format_utc_timestamp(deleted_at, "unknown")}</strong></div>
                })}
                <div><span>"Resource version"</span><code>{root.resource_version}</code></div>
                {lease.map(|lease| view! {
                    <div><span>"Lease expires"</span><strong>{format_utc_timestamp(lease.expires_at, "no expiry")}</strong></div>
                    <div><span>"Lease ID"</span><code>{lease.lease_id}</code></div>
                })}
            </div>
            {(show_renew || show_revoke || show_delete).then(|| view! {
                <div class="form-actions">
                    {show_renew.then(|| view! {
                        <RootAction
                            client=client.clone()
                            cache_id=cache_id.clone()
                            root_id=root_id.clone()
                            lease_id=String::new()
                            version=version.clone()
                            action=RootActionKind::Renew
                        />
                    })}
                    {show_revoke.then(|| lease_id_for_revoke.map(|lease_id| view! {
                        <RootAction
                            client=client.clone()
                            cache_id=cache_id.clone()
                            root_id=root_id.clone()
                            lease_id=lease_id
                            version=version.clone()
                            action=RootActionKind::Revoke
                        />
                    }))}
                    {show_delete.then(|| view! {
                        <RootAction
                            client=client
                            cache_id=cache_id
                            root_id=root_id
                            lease_id=String::new()
                            version=version
                            action=RootActionKind::Delete
                        />
                    })}
                </div>
            })}
        </article>
    }
}

#[derive(Clone, Copy)]
enum RootActionKind {
    Renew,
    Revoke,
    Delete,
}

impl RootActionKind {
    fn label(self) -> &'static str {
        match self {
            Self::Renew => "Review lease renewal",
            Self::Revoke => "Review lease revocation",
            Self::Delete => "Review root deletion",
        }
    }

    fn class(self) -> &'static str {
        match self {
            Self::Renew => "table-action",
            Self::Revoke | Self::Delete => "danger-button",
        }
    }
}

#[component]
fn RootAction(
    client: ApiClient,
    cache_id: String,
    root_id: String,
    lease_id: String,
    version: String,
    action: RootActionKind,
) -> impl IntoView {
    let expires_at = RwSignal::new(String::new());
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = expires_at.get();
        },
        pending,
        error,
    );
    let plan_client = client.clone();
    let on_plan =
        move |_| {
            let expires = if matches!(action, RootActionKind::Renew) {
                match required_lease_timestamp(&expires_at.get_untracked()) {
                    Ok(value) => Some(value),
                    Err(detail) => {
                        error.set(Some(detail));
                        return;
                    }
                }
            } else {
                None
            };
            let planned_epoch = draft_epoch.get_untracked();
            let key = idempotency_key(match action {
                RootActionKind::Renew => "retention-lease-renew",
                RootActionKind::Revoke => "retention-lease-revoke",
                RootActionKind::Delete => "manual-root-delete",
            });
            let client = plan_client.clone();
            let cache_id = cache_id.clone();
            let root_id = root_id.clone();
            let lease_id = lease_id.clone();
            let version = version.clone();
            error.set(None);
            pending.set(None);
            busy.set(true);
            spawn_local(async move {
                let response = match action {
                RootActionKind::Renew => client
                    .call::<_, aos_hub_api::TopologyPlanResponse>(
                        aos_hub_api::BINARY_CACHE_SERVICE_PLAN_RENEW_RETENTION_LEASE_PATH,
                        &aos_hub_api::PlanRetentionLeaseRequest {
                            cache_id,
                            root_id,
                            lease_id: String::new(),
                            expires_at: expires,
                            expected_resource_version: version,
                            idempotency_key: key.clone(),
                        },
                    )
                    .await,
                RootActionKind::Revoke => client
                    .call::<_, aos_hub_api::TopologyPlanResponse>(
                        aos_hub_api::BINARY_CACHE_SERVICE_PLAN_REVOKE_RETENTION_LEASE_PATH,
                        &aos_hub_api::PlanRevokeRetentionLeaseRequest {
                            cache_id,
                            lease_id,
                            expected_resource_version: version,
                            idempotency_key: key.clone(),
                        },
                    )
                    .await,
                RootActionKind::Delete => client
                    .call::<_, aos_hub_api::TopologyPlanResponse>(
                        aos_hub_api::BINARY_CACHE_SERVICE_PLAN_DELETE_MANUAL_RETENTION_ROOT_PATH,
                        &aos_hub_api::PlanDeleteManualRetentionRootRequest {
                            cache_id,
                            root_id,
                            expected_resource_version: version,
                            idempotency_key: key.clone(),
                        },
                    )
                    .await,
            };
                let result = response
                    .map_err(|failure| failure.to_string())
                    .and_then(|response| PendingPlan::from_response(response, key));
                match result {
                    Ok(reviewed) if draft_epoch.get_untracked() == planned_epoch => {
                        pending.set(Some(reviewed));
                    }
                    Ok(_) => {}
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
            let result = match action {
                RootActionKind::Renew => client
                    .call::<_, aos_hub_api::RetentionLeaseResponse>(
                        aos_hub_api::BINARY_CACHE_SERVICE_RENEW_RETENTION_LEASE_PATH,
                        &reviewed.cache_plan_apply(),
                    )
                    .await
                    .map(|_| ()),
                RootActionKind::Revoke => client
                    .call::<_, aos_hub_api::RetentionLeaseResponse>(
                        aos_hub_api::BINARY_CACHE_SERVICE_REVOKE_RETENTION_LEASE_PATH,
                        &reviewed.cache_plan_apply(),
                    )
                    .await
                    .map(|_| ()),
                RootActionKind::Delete => client
                    .call::<_, aos_hub_api::DeleteTopologyResourceResponse>(
                        aos_hub_api::BINARY_CACHE_SERVICE_DELETE_MANUAL_RETENTION_ROOT_PATH,
                        &reviewed.cache_plan_apply(),
                    )
                    .await
                    .map(|_| ()),
            };
            match result {
                Ok(()) => crate::app::refresh(),
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    });

    view! {
        <div class="subworkflow">
            {matches!(action, RootActionKind::Renew).then(|| view! {
                <label>
                    <span>"New lease expiry (UTC)"</span>
                    <input type="datetime-local" required prop:value=move || expires_at.get() on:input=move |event| expires_at.set(event_target_value(&event))/>
                </label>
            })}
            <button class=action.class() type="button" disabled=move || busy.get() on:click=on_plan>
                {action.label()}
            </button>
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || pending.get().map(|reviewed| view! {
                <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/>
            })}
        </div>
    }
}

#[component]
fn ManualRootCreate(client: ApiClient, cache_id: String) -> impl IntoView {
    let store_hash = RwSignal::new(String::new());
    let reason = RwSignal::new(String::new());
    let lease_until = RwSignal::new(String::new());
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = store_hash.get();
            let _ = reason.get();
            let _ = lease_until.get();
        },
        pending,
        error,
    );
    let plan_client = client.clone();

    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();
        let store_hash_value = store_hash.get_untracked().trim().to_string();
        let reason_value = reason.get_untracked().trim().to_string();
        if store_hash_value.is_empty() || reason_value.is_empty() {
            error.set(Some(
                "Store hash and operator reason are required".to_string(),
            ));
            return;
        }
        let lease = match optional_lease_timestamp(&lease_until.get_untracked()) {
            Ok(lease) => lease,
            Err(detail) => {
                error.set(Some(detail));
                return;
            }
        };
        let planned_epoch = draft_epoch.get_untracked();
        let key = idempotency_key("manual-root-create");
        let request = aos_hub_api::PlanManualRetentionRootRequest {
            cache_id: cache_id.clone(),
            store_hash: store_hash_value,
            reason: reason_value,
            lease_until: lease,
            idempotency_key: key.clone(),
            expected_resource_version: String::new(),
        };
        let client = plan_client.clone();
        error.set(None);
        pending.set(None);
        busy.set(true);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::BINARY_CACHE_SERVICE_PLAN_CREATE_MANUAL_RETENTION_ROOT_PATH,
                    &request,
                )
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|response| PendingPlan::from_response(response, key));
            match result {
                Ok(reviewed) if draft_epoch.get_untracked() == planned_epoch => {
                    pending.set(Some(reviewed));
                }
                Ok(_) => {}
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
                .call::<_, aos_hub_api::RetentionRootResponse>(
                    aos_hub_api::BINARY_CACHE_SERVICE_CREATE_MANUAL_RETENTION_ROOT_PATH,
                    &reviewed.cache_plan_apply(),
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
            <h4>"Create manual root"</h4>
            <form class="editor-form" on:submit=on_plan>
                <label>
                    <span>"Store hash"</span>
                    <input required prop:value=move || store_hash.get() on:input=move |event| store_hash.set(event_target_value(&event))/>
                </label>
                <label>
                    <span>"Operator reason"</span>
                    <input required prop:value=move || reason.get() on:input=move |event| reason.set(event_target_value(&event))/>
                </label>
                <label>
                    <span>"Lease expiry (UTC, optional)"</span>
                    <input type="datetime-local" prop:value=move || lease_until.get() on:input=move |event| lease_until.set(event_target_value(&event))/>
                    <small class="field-note">"Leave blank for a permanent manual root."</small>
                </label>
                <div class="form-actions"><button class="secondary-button" type="submit" disabled=move || busy.get()>"Review manual root"</button></div>
            </form>
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || pending.get().map(|reviewed| view! {
                <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/>
            })}
        </section>
    }
}
