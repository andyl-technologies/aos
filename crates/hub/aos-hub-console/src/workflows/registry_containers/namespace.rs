//! Registry OCI namespace exposure configuration.
//!
//! Enables or disables the registry's OCI Distribution namespace through the
//! reviewed plan/apply boundary. Disabling the namespace is required before a
//! registry with an enabled OCI namespace can be deleted.

use leptos::prelude::*;

use crate::components::{InlineError, ReviewedPlanCard, StatusBadge};
use crate::formatting::{display_or, format_utc_timestamp};
use crate::mutation::{
    PendingPlan, idempotency_key, spawn_workflow_task as spawn_local, watch_draft,
};
use crate::transport::{ApiClient, TransportError};

/// Renders OCI namespace exposure status and reviewed enable/disable controls.
#[component]
pub(super) fn ContainerNamespacePanel(client: ApiClient, registry: String) -> impl IntoView {
    let refresh_tick = RwSignal::new(0_u64);
    let read_client = client.clone();
    let read_registry = registry.clone();
    let namespace = LocalResource::new(move || {
        let _tick = refresh_tick.get();
        let client = read_client.clone();
        let registry = read_registry.clone();
        async move {
            match client
                .call::<_, aos_hub_api::ContainerNamespaceResponse>(
                    aos_hub_api::CONTAINER_SERVICE_GET_CONTAINER_NAMESPACE_PATH,
                    &aos_hub_api::GetContainerNamespaceRequest { registry },
                )
                .await
            {
                Ok(response) => Ok(response.namespace),
                Err(TransportError::Http { status: 404, .. }) => Ok(None),
                Err(failure) => Err(failure.to_string()),
            }
        }
    });

    view! {
        <section class="panel editor-panel">
            <div class="section-heading">
                <div>
                    <p class="section-kicker">"OCI Distribution exposure"</p>
                    <h2>"Container namespace"</h2>
                    <p>"Control whether this registry exposes an OCI Distribution namespace. Disable the namespace before deleting a registry."</p>
                </div>
            </div>
            <Suspense fallback=move || view! { <p class="loading-row">"Loading OCI namespace…"</p> }>
                {move || {
                    let client = client.clone();
                    let registry = registry.clone();
                    Suspend::new(async move {
                        match namespace.await.as_ref() {
                            Ok(current) => view! {
                                <NamespaceEditor
                                    client=client
                                    registry=registry
                                    current=current.clone()
                                    on_saved=Callback::new(move |()| {
                                        refresh_tick.update(|tick| *tick = tick.wrapping_add(1));
                                    })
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
fn NamespaceEditor(
    client: ApiClient,
    registry: String,
    current: Option<aos_hub_api::ContainerNamespace>,
    on_saved: Callback<()>,
) -> impl IntoView {
    let can_manage = client.allows("registry.configure");
    let current_enabled = current.as_ref().is_some_and(|ns| ns.enabled);
    let current_version = current
        .as_ref()
        .map(|ns| ns.resource_version.clone())
        .filter(|version| !version.is_empty())
        .unwrap_or_else(|| "0".to_string());
    let updated_at = current.as_ref().map(|ns| ns.updated_at).unwrap_or(0);

    let desired_enabled = RwSignal::new(current_enabled);
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = desired_enabled.get();
        },
        pending,
        error,
    );

    let plan_client = client.clone();
    let plan_registry = registry.clone();
    let plan_version = current_version.clone();
    let on_plan = move |_| {
        let planned_epoch = draft_epoch.get_untracked();
        let client = plan_client.clone();
        let key = idempotency_key("container-namespace-set");
        let request = aos_hub_api::PlanSetContainerNamespaceRequest {
            registry: plan_registry.clone(),
            enabled: desired_enabled.get_untracked(),
            expected_resource_version: plan_version.clone(),
            idempotency_key: key.clone(),
        };
        pending.set(None);
        error.set(None);
        busy.set(true);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::CONTAINER_SERVICE_PLAN_SET_CONTAINER_NAMESPACE_PATH,
                    &request,
                )
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|response| PendingPlan::from_response(response, key));
            if draft_epoch.get_untracked() == planned_epoch {
                match result {
                    Ok(reviewed) => pending.set(Some(reviewed)),
                    Err(detail) => error.set(Some(detail)),
                }
            }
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
        error.set(None);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::ContainerNamespaceResponse>(
                    aos_hub_api::CONTAINER_SERVICE_SET_CONTAINER_NAMESPACE_PATH,
                    &reviewed.topology_apply(),
                )
                .await
            {
                Ok(_) => {
                    pending.set(None);
                    on_saved.run(());
                }
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    });

    view! {
        <div class="resource-identity">
            <div>
                <span>"Namespace state"</span>
                <StatusBadge
                    state=if current_enabled { "enabled".to_string() } else { "disabled".to_string() }
                    positive=current_enabled
                />
            </div>
            <div>
                <span>"Version"</span>
                <code>{display_or(&current_version, "0")}</code>
            </div>
            <div>
                <span>"Last updated"</span>
                <strong>{format_utc_timestamp(updated_at, "Not configured")}</strong>
            </div>
        </div>
        {can_manage.then(|| view! {
            <div class="editor-form">
                <label class="checkbox-field">
                    <input
                        type="checkbox"
                        prop:checked=move || desired_enabled.get()
                        on:change=move |event| desired_enabled.set(event_target_checked(&event))
                    />
                    <span>"Enable OCI container namespace for this registry"</span>
                </label>
                <div class="form-actions">
                    <button
                        class="button"
                        type="button"
                        disabled=move || busy.get() || desired_enabled.get() == current_enabled
                        on:click=on_plan
                    >
                        {move || if desired_enabled.get() { "Review enabling namespace" } else { "Review disabling namespace" }}
                    </button>
                </div>
            </div>
        })}
        {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
        {move || pending.get().map(|reviewed| view! {
            <ReviewedPlanCard
                plan=reviewed.plan
                applying=busy.get()
                on_apply=on_apply
                on_cancel=Callback::new(move |()| pending.set(None))
                action_label="Update OCI namespace"
            />
        })}
    }
}
