//! Organization inventory, creation, overview, editor, and deletion workflows.

use leptos::ev::SubmitEvent;
use leptos::prelude::*;

use crate::app::{navigate, refresh};
use crate::components::{EmptyState, HelpTooltip, InlineError, ReviewedPlanCard};
use crate::mutation::{
    PendingPlan, idempotency_key, spawn_workflow_task as spawn_local, watch_draft,
};
use crate::transport::ApiClient;

#[component]
pub(super) fn OrganizationInventory(client: ApiClient) -> impl IntoView {
    let can_create = client.allows("read");
    let inventory = LocalResource::new(move || {
        let client = client.clone();
        async move {
            client
                .collect_pages::<_, aos_hub_api::ListOrganizationsResponse, _, _, _>(
                    aos_hub_api::ORGANIZATION_SERVICE_LIST_ORGANIZATIONS_PATH,
                    |page_token| aos_hub_api::ListOrganizationsRequest {
                        page_size: 100,
                        page_token,
                    },
                    |response| (response.organizations, response.next_page_token),
                )
                .await
        }
    });

    view! {
        <section class="panel resource-panel">
            <div class="section-heading">
                <div>
                    <p class="section-kicker">"Tenant directory"</p>
                    <div class="section-title">
                        <h2>"Organizations"</h2>
                        <HelpTooltip term="Organizations" summary="Organizations own projects, registries, caches, and scoped infrastructure grants."/>
                    </div>
                </div>
                {can_create.then(|| view! { <a class="button" href="/-/orgs/new">"Create organization"</a> })}
            </div>
            <Suspense fallback=move || view! { <p class="loading-row">"Loading organizations…"</p> }>
                {move || Suspend::new(async move {
                    match inventory.await.as_ref() {
                        Ok(organizations) if organizations.is_empty() => view! {
                            <EmptyState
                                title="No organizations yet".to_string()
                                detail="Create the first tenant boundary for managed resources.".to_string()
                                action_label=None
                                action=None
                            />
                        }.into_any(),
                        Ok(organizations) => view! {
                            <div class="resource-grid">
                                {organizations.iter().cloned().map(|organization| {
                                    let href = format!("/-/org/{}", organization.slug);
                                    view! {
                                        <a class="resource-card" href=href>
                                            <div>
                                                <span class="resource-kind">"Organization"</span>
                                                <h3>{organization.display_name}</h3>
                                                <code>{organization.slug}</code>
                                            </div>
                                            <span class="card-arrow" aria-hidden="true">"→"</span>
                                        </a>
                                    }
                                }).collect_view()}
                            </div>
                        }.into_any(),
                        Err(error) => view! { <InlineError detail=error.to_string()/> }.into_any(),
                    }
                })}
            </Suspense>
        </section>
    }
}

#[component]
pub(super) fn OrganizationCreate(client: ApiClient) -> impl IntoView {
    let slug = RwSignal::new(String::new());
    let display_name = RwSignal::new(String::new());
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = slug.get();
            let _ = display_name.get();
        },
        pending,
        error,
    );

    let plan_client = client.clone();
    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();
        pending.set(None);
        let planned_epoch = draft_epoch.get_untracked();
        let client = plan_client.clone();
        let idempotency_key = idempotency_key("organization-create");
        let request = aos_hub_api::PlanCreateOrganizationRequest {
            slug: slug.get_untracked().trim().to_string(),
            display_name: display_name.get_untracked().trim().to_string(),
            idempotency_key: idempotency_key.clone(),
            expected_resource_version: String::new(),
        };
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::ORGANIZATION_SERVICE_PLAN_CREATE_ORGANIZATION_PATH,
                    &request,
                )
                .await
                .map_err(|error| error.to_string())
                .and_then(|response| PendingPlan::from_response(response, idempotency_key));
            match result {
                Ok(plan) if draft_epoch.get_untracked() == planned_epoch => {
                    pending.set(Some(plan));
                }
                Ok(_) => {}
                Err(detail) => error.set(Some(detail)),
            }
            busy.set(false);
        });
    };

    let apply_client = client.clone();
    let on_apply = Callback::new(move |()| {
        let Some(reviewed) = pending.get_untracked() else {
            return;
        };
        let client = apply_client.clone();
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::OrganizationResponse>(
                    aos_hub_api::ORGANIZATION_SERVICE_CREATE_ORGANIZATION_PATH,
                    &reviewed.organization_apply(),
                )
                .await
            {
                Ok(response) => match response.organization {
                    Some(organization) => navigate(&format!("/-/org/{}", organization.slug)),
                    None => error.set(Some(
                        "The Hub omitted the created organization.".to_string(),
                    )),
                },
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    });

    view! {
        <section class="panel editor-panel">
            <div class="section-heading">
                <div>
                    <p class="section-kicker">"New tenant"</p>
                    <div class="section-title">
                        <h2>"Create an organization"</h2>
                        <HelpTooltip term="Organization identity" summary="The slug becomes durable topology identity; the display name remains editable."/>
                    </div>
                </div>
            </div>
            <form class="editor-form" on:submit=on_plan>
                <label>
                    <span>"Organization slug"<HelpTooltip term="Organization slug" summary="Use a lowercase URL-safe identity, for example platform. The slug cannot change after creation."/></span>
                    <input required maxlength="63" autocomplete="off" prop:value=move || slug.get()
                        on:input=move |event| slug.set(event_target_value(&event)) />
                </label>
                <label>
                    <span>"Display name"</span>
                    <input required maxlength="120" prop:value=move || display_name.get()
                        on:input=move |event| display_name.set(event_target_value(&event)) />
                </label>
                <div class="form-actions">
                    <a class="secondary-button" href="/-/orgs">"Cancel"</a>
                    <button class="button" type="submit" disabled=move || busy.get()>"Review creation"</button>
                </div>
            </form>
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || pending.get().map(|reviewed| {
                let on_cancel = Callback::new(move |()| pending.set(None));
                view! {
                    <ReviewedPlanCard
                        plan=reviewed.plan
                        applying=busy.get()
                        on_apply=on_apply
                        on_cancel=on_cancel
                    />
                }
            })}
        </section>
    }
}

#[component]
pub(super) fn OrganizationOverview(client: ApiClient, slug: String) -> impl IntoView {
    let request_slug = slug.clone();
    let resource_client = client.clone();
    let snapshot = LocalResource::new(move || {
        let client = resource_client.clone();
        let slug = request_slug.clone();
        async move { load_organization_snapshot(&client, &slug).await }
    });

    view! {
        <Suspense fallback=move || view! { <p class="loading-row">"Loading organization…"</p> }>
            {move || {
                let client = client.clone();
                Suspend::new(async move {
                    let can_setup = client.allows("registry.configure");
                    let can_read_bindings = client.allows("binding.read");
                    match snapshot.await.as_ref() {
                        Ok(snapshot) => view! {
                            <OrganizationSnapshotView
                                snapshot=snapshot.clone()
                                can_setup=can_setup
                                can_read_bindings=can_read_bindings
                            />
                            <OrganizationEditor client=client organization=snapshot.organization.clone()/>
                        }.into_any(),
                        Err(detail) => view! { <InlineError detail=detail.clone()/> }.into_any(),
                    }
                })
            }}
        </Suspense>
    }
}

#[derive(Clone)]
struct OrganizationSnapshot {
    organization: aos_hub_api::Organization,
    projects: Vec<aos_hub_api::Project>,
    registries: Vec<aos_hub_api::Registry>,
    caches: Vec<aos_hub_api::BinaryCache>,
    bindings: Option<Vec<aos_hub_api::Binding>>,
}

async fn load_organization_snapshot(
    client: &ApiClient,
    slug: &str,
) -> Result<OrganizationSnapshot, String> {
    let response = client
        .call::<_, aos_hub_api::OrganizationResponse>(
            aos_hub_api::ORGANIZATION_SERVICE_GET_ORGANIZATION_PATH,
            &aos_hub_api::GetOrganizationRequest {
                slug: slug.to_string(),
            },
        )
        .await
        .map_err(|failure| failure.to_string())?;
    let organization = response
        .organization
        .ok_or_else(|| "The Hub omitted the organization.".to_string())?;

    let project_slug = slug.to_string();
    let projects = client.collect_pages::<_, aos_hub_api::ListProjectsResponse, _, _, _>(
        aos_hub_api::PROJECT_SERVICE_LIST_PROJECTS_PATH,
        move |page_token| aos_hub_api::ListProjectsRequest {
            org_slug: project_slug.clone(),
            page_size: 100,
            page_token,
        },
        |response| (response.projects, response.next_page_token),
    );
    let registries = client.collect_pages::<_, aos_hub_api::ListRegistriesResponse, _, _, _>(
        aos_hub_api::REGISTRY_SERVICE_LIST_REGISTRIES_PATH,
        |page_token| aos_hub_api::ListRegistriesRequest {
            page_size: 250,
            page_token,
        },
        |response| (response.registries, response.next_page_token),
    );
    let cache_scope = organization.owner_scope_key.clone();
    let caches = client.collect_pages::<_, aos_hub_api::ListBinaryCachesResponse, _, _, _>(
        aos_hub_api::BINARY_CACHE_SERVICE_LIST_BINARY_CACHES_PATH,
        move |page_token| aos_hub_api::ListBinaryCachesRequest {
            owner_scope_key: cache_scope.clone(),
            page_size: 100,
            page_token,
        },
        |response| (response.caches, response.next_page_token),
    );
    let binding_scope = organization.owner_scope_key.clone();
    let bindings = async {
        if !client.allows("binding.read") {
            return Ok(None);
        }
        client
            .collect_pages::<_, aos_hub_api::ListBindingsResponse, _, _, _>(
                aos_hub_api::BINDING_SERVICE_LIST_BINDINGS_PATH,
                move |page_token| aos_hub_api::ListBindingsRequest {
                    owner_scope_key: binding_scope.clone(),
                    page_size: 100,
                    page_token,
                    include_granted: false,
                },
                |response| (response.bindings, response.next_page_token),
            )
            .await
            .map(Some)
    };
    let (projects, registries, caches, bindings) =
        futures::join!(projects, registries, caches, bindings);
    let prefix = format!("{slug}/");

    Ok(OrganizationSnapshot {
        organization,
        projects: projects.map_err(|failure| failure.to_string())?,
        registries: registries
            .map_err(|failure| failure.to_string())?
            .into_iter()
            .filter(|registry| registry.slug.starts_with(&prefix))
            .collect(),
        caches: caches.map_err(|failure| failure.to_string())?,
        bindings: bindings.map_err(|failure| failure.to_string())?,
    })
}

#[component]
fn OrganizationSnapshotView(
    snapshot: OrganizationSnapshot,
    can_setup: bool,
    can_read_bindings: bool,
) -> impl IntoView {
    let slug = snapshot.organization.slug.clone();
    let healthy_bindings = snapshot.bindings.as_ref().map(|bindings| {
        bindings
            .iter()
            .filter(|binding| {
                binding
                    .health
                    .as_ref()
                    .is_some_and(|health| health.state == "healthy")
            })
            .count()
    });
    let binding_count = snapshot.bindings.as_ref().map(Vec::len);

    view! {
        <section class="panel resource-panel">
            <div class="section-heading">
                <div>
                    <p class="section-kicker">"Organization scope"</p>
                    <h2>{snapshot.organization.display_name}</h2>
                    <p>"Resources and infrastructure owned by this organization."</p>
                </div>
                {can_setup.then(|| view! {
                    <a class="button" href=format!("/-/org/{slug}/setup")>
                        "New Registry & Frontend Wizard"
                    </a>
                })}
            </div>
            <div class="resource-identity">
                <div><span>"Projects"</span><strong>{snapshot.projects.len()}</strong></div>
                <div><span>"Registries"</span><strong>{snapshot.registries.len()}</strong></div>
                <div><span>"Binary caches"</span><strong>{snapshot.caches.len()}</strong></div>
                <div><span>"Healthy storage bindings"</span><strong>{match (healthy_bindings, binding_count) { (Some(healthy), Some(total)) => format!("{healthy} of {total}"), _ => "No access".to_string() }}</strong></div>
            </div>
            <div class="resource-grid">
                <a class="resource-card" href=format!("/-/org/{slug}/projects")><div><span class="resource-kind">"Logical resources"</span><h3>"Projects"</h3><p>"Organize registry paths and ownership."</p></div><span class="card-arrow">"→"</span></a>
                <a class="resource-card" href=format!("/-/org/{slug}/registries")><div><span class="resource-kind">"Content"</span><h3>"Registries"</h3><p>"Package, documentation, and container surfaces."</p></div><span class="card-arrow">"→"</span></a>
                <a class="resource-card" href=format!("/-/org/{slug}/caches")><div><span class="resource-kind">"Shared cache"</span><h3>"Binary caches"</h3><p>"Independent cache resources used by registry stacks."</p></div><span class="card-arrow">"→"</span></a>
                {can_read_bindings.then(|| view! {
                    <a class="resource-card" href=format!("/-/org/{slug}/bindings")><div><span class="resource-kind">"Infrastructure"</span><h3>"Storage and delivery"</h3><p>"Bindings, domains, network policies, endpoints, and gateways."</p></div><span class="card-arrow">"→"</span></a>
                })}
            </div>
        </section>
    }
}

#[component]
fn OrganizationEditor(client: ApiClient, organization: aos_hub_api::Organization) -> impl IntoView {
    let can_manage = client.allows("members.manage");
    let display_name = RwSignal::new(organization.display_name.clone());
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let slug = organization.slug.clone();
    let resource_version = organization.resource_version.clone();
    let draft_epoch = watch_draft(
        move || {
            let _ = display_name.get();
        },
        pending,
        error,
    );

    let plan_client = client.clone();
    let plan_slug = slug.clone();
    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();
        pending.set(None);
        let client = plan_client.clone();
        let idempotency_key = idempotency_key("organization-update");
        let request = aos_hub_api::PlanUpdateOrganizationRequest {
            slug: plan_slug.clone(),
            display_name: display_name.get_untracked().trim().to_string(),
            expected_resource_version: resource_version.clone(),
            idempotency_key: idempotency_key.clone(),
        };
        let planned_epoch = draft_epoch.get_untracked();
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::ORGANIZATION_SERVICE_PLAN_UPDATE_ORGANIZATION_PATH,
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

    let apply_client = client;
    let on_apply = Callback::new(move |()| {
        let Some(reviewed) = pending.get_untracked() else {
            return;
        };
        let client = apply_client.clone();
        busy.set(true);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::OrganizationResponse>(
                    aos_hub_api::ORGANIZATION_SERVICE_UPDATE_ORGANIZATION_PATH,
                    &reviewed.organization_apply(),
                )
                .await
            {
                Ok(_) => refresh(),
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    });

    view! {
        <details class="panel editor-panel">
            <summary>"Advanced organization profile"</summary>
            <div class="resource-identity">
                <div><span>"Stable ID"</span><code>{organization.stable_id}</code></div>
                <div><span>"Scope"</span><code>{organization.owner_scope_key}</code></div>
                <div><span>"Version"</span><code>{organization.resource_version}</code></div>
            </div>
            {can_manage.then(|| view! { <form class="editor-form" on:submit=on_plan>
                <label>
                    <span>"Organization slug"<HelpTooltip term="Organization slug" summary="This canonical identity cannot change after creation."/></span>
                    <input disabled value=organization.slug />
                </label>
                <label>
                    <span>"Display name"</span>
                    <input required maxlength="120" prop:value=move || display_name.get()
                        on:input=move |event| display_name.set(event_target_value(&event)) />
                </label>
                <div class="form-actions">
                    <button class="button" type="submit" disabled=move || busy.get()>"Review update"</button>
                </div>
            </form> })}
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || pending.get().map(|reviewed| view! {
                <ReviewedPlanCard
                    plan=reviewed.plan
                    applying=busy.get()
                    on_apply=on_apply
                    on_cancel=Callback::new(move |()| pending.set(None))
                />
            })}
        </details>
    }
}

#[component]
pub(super) fn OrganizationDanger(client: ApiClient, slug: String) -> impl IntoView {
    let get_client = client.clone();
    let request_slug = slug.clone();
    let resource = LocalResource::new(move || {
        let client = get_client.clone();
        let slug = request_slug.clone();
        async move {
            client
                .call::<_, aos_hub_api::OrganizationResponse>(
                    aos_hub_api::ORGANIZATION_SERVICE_GET_ORGANIZATION_PATH,
                    &aos_hub_api::GetOrganizationRequest { slug },
                )
                .await
        }
    });
    view! { <Suspense fallback=move || view! { <p class="loading-row">"Loading deletion preconditions…"</p> }>{move || { let client = client.clone(); Suspend::new(async move { match resource.await.as_ref() { Ok(response) => match response.organization.clone() { Some(organization) => view! { <OrganizationDelete client=client organization=organization/> }.into_any(), None => view! { <InlineError detail="The Hub omitted the organization.".to_string()/> }.into_any() }, Err(failure) => view! { <InlineError detail=failure.to_string()/> }.into_any() } }) }}</Suspense> }
}

#[component]
fn OrganizationDelete(client: ApiClient, organization: aos_hub_api::Organization) -> impl IntoView {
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
    let slug = organization.slug.clone();
    let version = organization.resource_version.clone();
    let plan_client = client.clone();
    let plan_slug = slug.clone();
    let required = slug.clone();
    let confirmation_target = slug.clone();
    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();
        pending.set(None);
        if confirmation.get_untracked().trim() != required {
            error.set(Some("Type the exact organization slug to continue".into()));
            return;
        }
        let planned_epoch = draft_epoch.get_untracked();
        let client = plan_client.clone();
        let idempotency_key = idempotency_key("organization-delete");
        let request = aos_hub_api::PlanDeleteOrganizationRequest {
            slug: plan_slug.clone(),
            expected_resource_version: version.clone(),
            idempotency_key: idempotency_key.clone(),
        };
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::ORGANIZATION_SERVICE_PLAN_DELETE_ORGANIZATION_PATH,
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
        busy.set(true);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::DeleteTopologyResourceResponse>(
                    aos_hub_api::ORGANIZATION_SERVICE_DELETE_ORGANIZATION_PATH,
                    &reviewed.organization_apply(),
                )
                .await
            {
                Ok(_) => navigate("/-/orgs"),
                Err(failure) => error.set(Some(failure.to_string())),
            };
            busy.set(false);
        });
    });
    view! { <section class="panel danger-panel"><p class="section-kicker">"Destructive operation"</p><h2>"Delete organization"</h2><p>"The plan will fail closed while owned projects, registries, caches, grants, or other resources remain."</p><form class="editor-form" on:submit=on_plan><label class="full-field"><span>"Type "<code>{slug}</code>" to continue"</span><input autocomplete="off" prop:value=move || confirmation.get() on:input=move |event| confirmation.set(event_target_value(&event))/></label><div class="form-actions"><button class="danger-button" type="submit" disabled=move || busy.get() || confirmation.get().trim() != confirmation_target>"Review deletion"</button></div></form>{move || error.get().map(|detail| view! { <InlineError detail=detail/> })}{move || pending.get().map(|reviewed| view! { <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/> })}</section> }
}
