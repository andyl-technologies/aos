//! Organization, project, registry, and binary-cache resource workflows.
//!
//! These pages establish the common inventory/editor grammar: canonical
//! resource identity is always visible, mutable policy is edited separately,
//! and every durable change crosses the immutable plan review boundary.

use aos_hub_ui::{ConsoleRoute, ConsoleScope};
use leptos::ev::SubmitEvent;
use leptos::prelude::*;

use crate::app::navigate;
use crate::components::{CopyButton, InlineError, ReviewedPlanCard};
use crate::mutation::{
    PendingPlan, idempotency_key, spawn_workflow_task as spawn_local, watch_draft,
};
use crate::transport::ApiClient;
use crate::workflows::infrastructure::InfrastructureWorkflow;

use super::registry_assessments::RegistryAssessments;
use super::setup_wizard::SetupWizard;

mod cache;
mod global_cache;
mod organization;
mod project;
mod registry;

use cache::{CacheDanger, CacheOverview, OrganizationCacheInventory};
use global_cache::GlobalCacheInventory;
use organization::{
    OrganizationCreate, OrganizationDanger, OrganizationInventory, OrganizationOverview,
};
use project::ProjectInventory;
use registry::{RegistryDanger, RegistryInventory, RegistryOverview};

/// Renders the typed resource adapter owned by the current canonical page.
#[component]
pub(crate) fn ResourceWorkflow(route: ConsoleRoute, client: ApiClient) -> impl IntoView {
    crate::mutation::install_workflow_task_scope();

    match (&route.scope, route.page.key) {
        (ConsoleScope::Caches, "overview") => {
            view! { <GlobalCacheInventory client=client/> }.into_any()
        }
        (ConsoleScope::Organizations, "overview") => {
            view! { <OrganizationInventory client=client/> }.into_any()
        }
        (ConsoleScope::Organizations, "new") => {
            view! { <OrganizationCreate client=client/> }.into_any()
        }
        (ConsoleScope::Organization { slug }, "overview") => {
            view! { <OrganizationOverview client=client slug=slug.clone()/> }.into_any()
        }
        (ConsoleScope::Organization { slug }, "projects") => {
            view! { <ProjectInventory client=client organization=slug.clone() creation_only=false/> }.into_any()
        }
        (ConsoleScope::Organization { slug }, "projects-new") => {
            view! { <ProjectInventory client=client organization=slug.clone() creation_only=true/> }.into_any()
        }
        (ConsoleScope::Organization { slug }, "registries") => {
            view! { <RegistryInventory client=client organization=slug.clone() creation_only=false/> }.into_any()
        }
        (ConsoleScope::Organization { slug }, "registries-new") => {
            view! { <RegistryInventory client=client organization=slug.clone() creation_only=true/> }.into_any()
        }
        (ConsoleScope::Organization { slug }, "caches") => {
            view! { <OrganizationCacheInventory client=client organization=slug.clone() creation_only=false/> }
                .into_any()
        }
        (ConsoleScope::Organization { slug }, "caches-new") => {
            view! { <OrganizationCacheInventory client=client organization=slug.clone() creation_only=true/> }
                .into_any()
        }
        (ConsoleScope::Organization { slug }, "setup") => {
            view! { <SetupWizard client=client organization=slug.clone()/> }.into_any()
        }
        (ConsoleScope::Organization { slug }, "danger") => {
            view! { <OrganizationDanger client=client slug=slug.clone()/> }.into_any()
        }
        (ConsoleScope::Registry { path }, "overview") => {
            view! { <RegistryOverview client=client slug=path.clone()/> }.into_any()
        }
        (ConsoleScope::Registry { path }, "assessments") => {
            view! { <RegistryAssessments client=client slug=path.clone()/> }.into_any()
        }
        (ConsoleScope::Registry { path }, "danger") => {
            view! { <RegistryDanger client=client slug=path.clone()/> }.into_any()
        }
        (ConsoleScope::Cache { path }, "overview") => view! {
            <CacheOverview client=client stable_id=path.clone()/>
        }
        .into_any(),
        (ConsoleScope::Cache { path }, "danger") => view! {
            <CacheDanger client=client stable_id=path.clone()/>
        }
        .into_any(),
        _ => view! { <InfrastructureWorkflow route=route client=client/> }.into_any(),
    }
}

#[component]
pub(super) fn VisibilityOptions(value: RwSignal<String>) -> impl IntoView {
    view! {
        <option value="private" selected=move || value.get() == "private">"Private"</option>
        <option value="internal" selected=move || value.get() == "internal">"Internal"</option>
        <option value="public" selected=move || value.get() == "public">"Public"</option>
    }
}

#[component]
pub(super) fn EffectiveDelivery(
    routes: Vec<aos_hub_api::Route>,
    advertisements: Vec<aos_hub_api::RouteAdvertisement>,
) -> impl IntoView {
    let enabled = routes
        .into_iter()
        .filter(|route| route.spec.as_ref().is_some_and(|spec| spec.enabled))
        .collect::<Vec<_>>();

    view! {
        <section class="effective-delivery">
            <h3>"Effective client URLs"</h3>
            {if enabled.is_empty() {
                view! { <p class="muted">"No delivery route is enabled."</p> }.into_any()
            } else {
                view! { <div class="compact-list">{enabled.into_iter().map(|route| {
                    let audiences = advertisements
                        .iter()
                        .filter(|advertisement| advertisement.route_id == route.stable_id)
                        .map(|advertisement| advertisement.audience.as_str())
                        .collect::<Vec<_>>()
                        .join(", ");
                    view! { <div class="compact-list-row"><div><code>{route.canonical_rendered_url}</code><span>{if audiences.is_empty() { "Alternate route".to_string() } else { format!("Canonical for {audiences}") }}</span></div></div> }
                }).collect_view()}</div> }.into_any()
            }}
        </section>
    }
}

#[component]
pub(super) fn TopologyDelete(
    client: ApiClient,
    kind: &'static str,
    stable_id: String,
    #[prop(default = None)] slug: Option<String>,
    resource_version: String,
    plan_path: &'static str,
    apply_path: &'static str,
    return_path: String,
) -> impl IntoView {
    let confirmation = RwSignal::new(String::new());
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = confirmation.get();
        },
        pending,
        error,
    );
    let required_id = stable_id.clone();
    let required_slug = slug.clone();
    let display_target = slug.clone().unwrap_or_else(|| stable_id.clone());
    let check_id = stable_id.clone();
    let check_slug = slug.clone();
    let matches_target = move |typed: &str| {
        let trimmed = typed.trim();
        trimmed == check_id || check_slug.as_deref().is_some_and(|s| trimmed == s)
    };
    let request_id = stable_id.clone();
    let plan_client = client.clone();
    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();
        pending.set(None);
        let typed = confirmation.get_untracked();
        let trimmed = typed.trim();
        if trimmed != required_id && required_slug.as_deref() != Some(trimmed) {
            error.set(Some(format!(
                "Type the exact {kind} slug or stable ID to continue"
            )));
            return;
        }
        let planned_epoch = draft_epoch.get_untracked();
        let client = plan_client.clone();
        let idempotency_key = idempotency_key("topology-delete");
        let request = aos_hub_api::PlanDeleteTopologyResourceRequest {
            stable_id: request_id.clone(),
            expected_resource_version: Some(resource_version.clone()),
            idempotency_key: idempotency_key.clone(),
        };
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(plan_path, &request)
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|response| PendingPlan::from_response(response, idempotency_key));
            match result {
                Ok(reviewed) if draft_epoch.get_untracked() == planned_epoch => {
                    pending.set(Some(reviewed));
                }
                Ok(_) => {}
                Err(detail) => error.set(Some(detail)),
            };
            busy.set(false);
        });
    };
    let apply_client = client;
    let on_apply = Callback::new(move |()| {
        let Some(reviewed) = pending.get_untracked() else {
            return;
        };
        let client = apply_client.clone();
        let return_path = return_path.clone();
        busy.set(true);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::DeleteTopologyResourceResponse>(
                    apply_path,
                    &reviewed.delete_apply(),
                )
                .await
            {
                Ok(_) => navigate(&return_path),
                Err(failure) => error.set(Some(failure.to_string())),
            };
            busy.set(false);
        });
    });
    let stable_id_copy = stable_id.clone();
    view! {
        <section class="panel danger-panel">
            <p class="section-kicker">"Destructive operation"</p>
            <h2>{format!("Delete {kind}")}</h2>
            <p>"The server plan enumerates dependent placements, routes, grants, integrations, and retention roots. No dependent resource is silently removed."</p>
            <div class="resource-identity">
                <div><span>"Stable ID"</span><code>{stable_id}</code><CopyButton value=stable_id_copy label="Copy ID"/></div>
            </div>
            <form class="editor-form" on:submit=on_plan>
                <label class="full-field">
                    <span>"Type "<code>{display_target}</code>" to continue"</span>
                    <input autocomplete="off" prop:value=move || confirmation.get() on:input=move |event| confirmation.set(event_target_value(&event))/>
                </label>
                <div class="form-actions">
                    <button class="danger-button" type="submit" disabled=move || busy.get() || !matches_target(&confirmation.get())>"Review deletion"</button>
                </div>
            </form>
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || pending.get().map(|reviewed| view! {
                <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/>
            })}
        </section>
    }
}

pub(super) fn cache_path(slug: &str) -> String {
    match slug.split_once('/') {
        Some((organization, cache)) => format!("/-/org/{organization}/caches/{cache}"),
        None => format!("/-/caches/{slug}"),
    }
}

pub(super) fn cache_inventory_path(slug: &str) -> String {
    match slug.split_once('/') {
        Some((organization, _)) => format!("/-/org/{organization}/caches"),
        None => "/-/caches".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::registry::{LlmsMode, llms_override};
    use super::{cache_inventory_path, cache_path};

    #[test]
    fn cache_routes_preserve_ownership_scope() {
        assert_eq!(cache_path("acme/main"), "/-/org/acme/caches/main");
        assert_eq!(cache_inventory_path("acme/main"), "/-/org/acme/caches");
        assert_eq!(cache_path("nix"), "/-/caches/nix");
        assert_eq!(cache_inventory_path("nix"), "/-/caches");
    }

    #[test]
    fn llms_mode_projects_automatic_and_custom_updates() {
        assert_eq!(llms_override(LlmsMode::Automatic, "ignored").unwrap(), "");
        assert_eq!(
            llms_override(LlmsMode::Custom, "# Registry\n").unwrap(),
            "# Registry\n"
        );
        assert!(llms_override(LlmsMode::Custom, "  \n").is_err());
    }
}
