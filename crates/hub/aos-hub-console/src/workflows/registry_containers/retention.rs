//! Registry-scoped OCI reachability policy.

use crate::mutation::spawn_workflow_task as spawn_local;
use leptos::ev::SubmitEvent;
use leptos::prelude::*;

use crate::components::{InlineError, ReviewedPlanCard};
use crate::formatting::format_utc_timestamp;
use crate::mutation::{PendingPlan, idempotency_key, watch_draft};
use crate::transport::ApiClient;

use super::display_or;

/// Renders and reviews the registry's container retention policy.
#[component]
pub(super) fn ContainerRetention(client: ApiClient, registry: String) -> impl IntoView {
    let refresh_tick = RwSignal::new(0_u64);
    let read_client = client.clone();
    let read_registry = registry.clone();
    let policy = LocalResource::new(move || {
        let _tick = refresh_tick.get();
        let client = read_client.clone();
        let registry = read_registry.clone();
        async move {
            client
                .call::<_, aos_hub_api::ContainerRetentionPolicyResponse>(
                    aos_hub_api::CONTAINER_SERVICE_GET_CONTAINER_RETENTION_POLICY_PATH,
                    &aos_hub_api::GetContainerRetentionPolicyRequest { registry },
                )
                .await
        }
    });
    view! {
        <Suspense fallback=move || view! { <section class="panel"><p class="loading-row">"Loading container retention policy…"</p></section> }>
            {move || {
                let client = client.clone();
                let registry = registry.clone();
                Suspend::new(async move {
                    match policy.await.as_ref() {
                        Ok(response) => match response.policy.clone() {
                            Some(value) => view! {
                                <RetentionEditor
                                    client=client
                                    registry=registry
                                    policy=value
                                    on_saved=Callback::new(move |()| {
                                        refresh_tick.update(|tick| *tick = tick.wrapping_add(1));
                                    })
                                />
                            }.into_any(),
                            None => view! { <InlineError detail="The Hub omitted the container retention policy.".to_string()/> }.into_any(),
                        },
                        Err(failure) => view! { <InlineError detail=failure.to_string()/> }.into_any(),
                    }
                })
            }}
        </Suspense>
    }
}

#[component]
fn RetentionEditor(
    client: ApiClient,
    registry: String,
    policy: aos_hub_api::ContainerRetentionPolicy,
    on_saved: Callback<()>,
) -> impl IntoView {
    let untagged = RwSignal::new(policy.untagged_grace_period_secs.to_string());
    let history = RwSignal::new(policy.deleted_tag_history_period_secs.to_string());
    let revisions = RwSignal::new(policy.recent_manual_tag_revisions.to_string());
    let referrers = RwSignal::new(policy.retain_referrers);
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = untagged.get();
            let _ = history.get();
            let _ = revisions.get();
            let _ = referrers.get();
        },
        pending,
        error,
    );
    let version = policy.resource_version.clone();
    let can_manage = client.allows("registry.configure");
    let plan_client = client.clone();
    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();
        pending.set(None);
        let untagged_value = match parse_u64(&untagged.get_untracked(), "Untagged grace period") {
            Ok(value) => value,
            Err(detail) => {
                error.set(Some(detail));
                return;
            }
        };
        let history_value = match parse_u64(&history.get_untracked(), "Deleted-tag history period")
        {
            Ok(value) => value,
            Err(detail) => {
                error.set(Some(detail));
                return;
            }
        };
        let revision_value = match revisions.get_untracked().trim().parse::<u32>() {
            Ok(value) => value,
            Err(_) => {
                error.set(Some(
                    "Recent manual revisions must be a non-negative integer.".to_string(),
                ));
                return;
            }
        };
        let planned_epoch = draft_epoch.get_untracked();
        let client = plan_client.clone();
        let key = idempotency_key("container-retention");
        let request = aos_hub_api::PlanSetContainerRetentionPolicyRequest {
            registry: registry.clone(),
            policy: Some(aos_hub_api::ContainerRetentionPolicy {
                registry: registry.clone(),
                untagged_grace_period_secs: untagged_value,
                deleted_tag_history_period_secs: history_value,
                recent_manual_tag_revisions: revision_value,
                retain_referrers: referrers.get_untracked(),
                resource_version: version.clone(),
                updated_at: 0,
            }),
            expected_resource_version: version.clone(),
            idempotency_key: key.clone(),
        };
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::CONTAINER_SERVICE_PLAN_SET_CONTAINER_RETENTION_POLICY_PATH,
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
                .call::<_, aos_hub_api::ContainerRetentionPolicyResponse>(
                    aos_hub_api::CONTAINER_SERVICE_SET_CONTAINER_RETENTION_POLICY_PATH,
                    &reviewed.container_apply(),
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
        <section class="panel editor-panel"><div class="section-heading"><div><p class="section-kicker">"Registry-scoped reachability"</p><h2>"Container retention"</h2><p>"Tagged images, signed releases, active uploads, and retained referrer artifacts are protected from collection."</p></div></div><div class="resource-identity"><div><span>"Policy version"</span><code>{display_or(&policy.resource_version, "Default policy")}</code></div><div><span>"Last updated"</span><strong>{format_utc_timestamp(policy.updated_at, "Not configured")}</strong></div></div>{can_manage.then(|| view! { <form class="editor-form" on:submit=on_plan><label><span>"Untagged grace (seconds)"</span><input type="number" min="0" required prop:value=move || untagged.get() on:input=move |event| untagged.set(event_target_value(&event))/></label><label><span>"Deleted-tag history (seconds)"</span><input type="number" min="0" required prop:value=move || history.get() on:input=move |event| history.set(event_target_value(&event))/></label><label><span>"Recent manual revisions"</span><input type="number" min="0" required prop:value=move || revisions.get() on:input=move |event| revisions.set(event_target_value(&event))/></label><label class="checkbox-field"><input type="checkbox" prop:checked=move || referrers.get() on:change=move |event| referrers.set(event_target_checked(&event))/><span>"Retain referrer artifacts"</span></label><div class="form-actions"><button class="button" type="submit" disabled=move || busy.get()>"Review retention policy"</button></div></form> })}{move || error.get().map(|detail| view! { <InlineError detail=detail/> })}{move || pending.get().map(|reviewed| view! { <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/> })}</section>
    }
}

fn parse_u64(value: &str, label: &str) -> Result<u64, String> {
    value
        .trim()
        .parse::<u64>()
        .map_err(|_| format!("{label} must be a non-negative integer."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retention_numbers_reject_negative_or_non_numeric_values() {
        assert_eq!(parse_u64("42", "Grace"), Ok(42));
        assert!(parse_u64("-1", "Grace").is_err());
        assert!(parse_u64("forever", "Grace").is_err());
    }
}
