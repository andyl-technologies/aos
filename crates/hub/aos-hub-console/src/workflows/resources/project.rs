//! Organization project inventory, creation, and deletion workflows.

use leptos::ev::SubmitEvent;
use leptos::prelude::*;

use crate::app::navigate;
use crate::components::{HelpTooltip, InlineError, ReviewedPlanCard};
use crate::mutation::{
    PendingPlan, idempotency_key, spawn_workflow_task as spawn_local, watch_draft,
};
use crate::transport::ApiClient;

#[component]
pub(super) fn ProjectInventory(
    client: ApiClient,
    organization: String,
    creation_only: bool,
) -> impl IntoView {
    let cancel_path = format!("/-/org/{organization}/projects");
    let can_create = client.allows("registry.configure");
    let inventory_org = organization.clone();
    let inventory_client = client.clone();
    let inventory = LocalResource::new(move || {
        let client = inventory_client.clone();
        let org_slug = inventory_org.clone();
        async move {
            client
                .collect_pages::<_, aos_hub_api::ListProjectsResponse, _, _, _>(
                    aos_hub_api::PROJECT_SERVICE_LIST_PROJECTS_PATH,
                    move |page_token| aos_hub_api::ListProjectsRequest {
                        org_slug: org_slug.clone(),
                        page_size: 100,
                        page_token,
                    },
                    |response| (response.projects, response.next_page_token),
                )
                .await
        }
    });
    let path = RwSignal::new(String::new());
    let name = RwSignal::new(String::new());
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = path.get();
            let _ = name.get();
        },
        pending,
        error,
    );

    let plan_client = client.clone();
    let plan_org = organization.clone();
    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();
        pending.set(None);
        let planned_epoch = draft_epoch.get_untracked();
        let client = plan_client.clone();
        let idempotency_key = idempotency_key("project-create");
        let request = aos_hub_api::PlanCreateProjectRequest {
            org_slug: plan_org.clone(),
            path: path.get_untracked().trim().to_string(),
            name: name.get_untracked().trim().to_string(),
            idempotency_key: idempotency_key.clone(),
            expected_resource_version: String::new(),
        };
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::PROJECT_SERVICE_PLAN_CREATE_PROJECT_PATH,
                    &request,
                )
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|response| PendingPlan::from_response(response, idempotency_key));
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

    let apply_client = client.clone();
    let destination = format!("/-/org/{organization}/projects");
    let on_apply = Callback::new(move |()| {
        let Some(reviewed) = pending.get_untracked() else {
            return;
        };
        let client = apply_client.clone();
        let destination = destination.clone();
        busy.set(true);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::ProjectResponse>(
                    aos_hub_api::PROJECT_SERVICE_CREATE_PROJECT_PATH,
                    &reviewed.project_apply(),
                )
                .await
            {
                Ok(_) => navigate(&destination),
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    });

    view! {
        <div class="workflow-stack">
            {(!creation_only).then(|| view! { <section class="panel resource-panel">
                <div class="section-heading"><div><p class="section-kicker">"Resource hierarchy"</p><div class="section-title"><h2>"Projects"</h2><HelpTooltip term="Projects" summary="Projects create nested ownership paths without conflating storage or delivery."/></div></div>{can_create.then(|| view! { <a class="button" href=format!("/-/org/{organization}/projects/new")>"Create project"</a> })}</div>
                <Suspense fallback=move || view! { <p class="loading-row">"Loading projects…"</p> }>
                    {move || {
                        let client = client.clone();
                        let organization = organization.clone();
                        Suspend::new(async move {
                            match inventory.await.as_ref() {
                                Ok(projects) if projects.is_empty() => view! { <p class="muted">"No projects yet. Registries may still live at the organization root."</p> }.into_any(),
                                Ok(projects) => view! { <table class="resource-table"><thead><tr><th>"Path"</th><th>"Name"</th><th>"Stable ID"</th><th><span class="visually-hidden">"Actions"</span></th></tr></thead><tbody>
                                    {projects.iter().cloned().map(|project| view! { <ProjectRow client=client.clone() project=project return_path=format!("/-/org/{organization}/projects")/> }).collect_view()}
                                </tbody></table> }.into_any(),
                                Err(failure) => view! { <InlineError detail=failure.to_string()/> }.into_any(),
                            }
                        })
                    }}
                </Suspense>
            </section> })}
            {creation_only.then(|| view! { <section class="panel editor-panel">
                <h2>"Create project"</h2>
                <form class="editor-form compact-form" on:submit=on_plan>
                    <label><span>"Project path"</span><input required placeholder="platform/runtime" prop:value=move || path.get() on:input=move |event| path.set(event_target_value(&event))/></label>
                    <label><span>"Display name"</span><input required prop:value=move || name.get() on:input=move |event| name.set(event_target_value(&event))/></label>
                    <div class="form-actions"><a class="secondary-button" href=cancel_path>"Cancel"</a><button class="button" type="submit" disabled=move || busy.get()>"Review creation"</button></div>
                </form>
                {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
                {move || pending.get().map(|reviewed| view! { <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/> })}
            </section> })}
        </div>
    }
}

#[component]
fn ProjectRow(
    client: ApiClient,
    project: aos_hub_api::Project,
    return_path: String,
) -> impl IntoView {
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let plan_client = client.clone();
    let org_slug = project.org_slug.clone();
    let path = project.path.clone();
    let resource_version = project.resource_version.clone();

    let on_plan = move |_| {
        let client = plan_client.clone();
        let idempotency_key = idempotency_key("project-delete");
        let request = aos_hub_api::PlanDeleteProjectRequest {
            org_slug: org_slug.clone(),
            path: path.clone(),
            expected_resource_version: resource_version.clone(),
            idempotency_key: idempotency_key.clone(),
        };
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::PROJECT_SERVICE_PLAN_DELETE_PROJECT_PATH,
                    &request,
                )
                .await
                .map_err(|failure| failure.to_string())
                .and_then(|response| PendingPlan::from_response(response, idempotency_key));
            match result {
                Ok(reviewed) => pending.set(Some(reviewed)),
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
        let return_path = return_path.clone();
        busy.set(true);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::DeleteTopologyResourceResponse>(
                    aos_hub_api::PROJECT_SERVICE_DELETE_PROJECT_PATH,
                    &reviewed.project_apply(),
                )
                .await
            {
                Ok(_) => navigate(&return_path),
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    });

    view! {
        <tr>
            <td><code>{project.path}</code></td>
            <td>{project.name}</td>
            <td><code>{project.stable_id}</code></td>
            <td><button class="table-action" type="button" disabled=move || busy.get() on:click=on_plan>"Review delete"</button></td>
        </tr>
        {move || error.get().map(|detail| view! { <tr><td colspan="4"><InlineError detail=detail/></td></tr> })}
        {move || pending.get().map(|reviewed| view! {
            <tr><td colspan="4"><ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/></td></tr>
        })}
    }
}
