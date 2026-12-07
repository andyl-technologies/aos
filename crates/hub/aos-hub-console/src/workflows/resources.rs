//! Organization, project, registry, and binary-cache resource workflows.
//!
//! These pages establish the common inventory/editor grammar: canonical
//! resource identity is always visible, mutable policy is edited separately,
//! and every durable change crosses the immutable plan review boundary.

use crate::mutation::spawn_workflow_task as spawn_local;
use leptos::ev::SubmitEvent;
use leptos::prelude::*;

use crate::app::navigate;
use crate::components::{
    CopyButton, EmptyState, HelpTooltip, InlineError, ReviewedPlanCard, StatusBadge,
};
use crate::mutation::{idempotency_key, watch_draft, PendingPlan};
use crate::route::{ConsoleRoute, ConsoleScope};
use crate::transport::ApiClient;
use crate::workflows::infrastructure::InfrastructureWorkflow;

use super::organization_scope::organization_authorization_scope;
use super::registry_assessments::RegistryAssessments;
use super::registry_delete::RegistryDelete;
use super::registry_metadata::RegistryMetadata;
use super::setup_wizard::SetupWizard;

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
fn GlobalCacheInventory(client: ApiClient) -> impl IntoView {
    let inventory = LocalResource::new(move || {
        let client = client.clone();
        async move {
            let caches = client
                .collect_pages::<_, aos_hub_api::ListBinaryCachesResponse, _, _, _>(
                    aos_hub_api::BINARY_CACHE_SERVICE_LIST_BINARY_CACHES_PATH,
                    |page_token| aos_hub_api::ListBinaryCachesRequest {
                        owner_scope_key: String::new(),
                        page_size: 100,
                        page_token,
                    },
                    |response| (response.caches, response.next_page_token),
                )
                .await?;
            let registries = client
                .collect_pages::<_, aos_hub_api::ListRegistriesResponse, _, _, _>(
                    aos_hub_api::REGISTRY_SERVICE_LIST_REGISTRIES_PATH,
                    |page_token| aos_hub_api::ListRegistriesRequest {
                        page_size: 250,
                        page_token,
                    },
                    |response| (response.registries, response.next_page_token),
                )
                .await?;
            let registry_stacks = registries
                .into_iter()
                .filter(|registry| !registry.consumer_cache_stack.is_empty())
                .collect::<Vec<_>>();

            Ok::<_, crate::transport::TransportError>((caches, registry_stacks))
        }
    });

    view! {
        <section class="panel resource-panel">
            <div class="section-heading">
                <div>
                    <p class="section-kicker">"Reusable object stores"</p>
                    <div class="section-title">
                        <h2>"Caches"</h2>
                        <HelpTooltip term="Caches" summary="Binary caches visible across your organizations and public Hub resources."/>
                    </div>
                    <p>"Manage reusable binary caches here. Each registry chooses which caches its clients use."</p>
                </div>
                <a class="secondary-button" href="/-/orgs">"Choose an organization to create a cache"</a>
            </div>
            <Suspense fallback=move || view! { <p class="loading-row">"Loading caches…"</p> }>
                {move || Suspend::new(async move {
                    match inventory.await.as_ref() {
                        Ok((caches, registry_stacks)) if caches.is_empty() && registry_stacks.is_empty() => view! {
                            <p class="muted">"No standalone binary caches or registry cache stacks are visible."</p>
                        }.into_any(),
                        Ok((caches, registry_stacks)) => view! {
                            <div class="workflow-stack">
                                {(!caches.is_empty()).then(|| view! {
                                    <div><h3>"Binary caches"</h3><div class="resource-grid">
                                {caches.iter().cloned().map(|cache| {
                                    let href = cache_path(&cache.slug);
                                    view! {
                                        <a class="resource-card" href=href>
                                            <div>
                                                <span class="resource-kind">{cache.visibility}</span>
                                                <h3>{cache.name}</h3>
                                                <code>{cache.slug}</code>
                                                <p class="resource-metric">{format!("{} objects · {} placements", cache.object_count, cache.placement_count)}</p>
                                            </div>
                                            <span class="card-arrow">"→"</span>
                                        </a>
                                    }
                                }).collect_view()}</div></div>
                                })}
                                {(!registry_stacks.is_empty()).then(|| view! {
                                    <div><h3>"Registry cache stacks"</h3><p class="muted">"Signed consumer cache configuration committed by each registry."</p><div class="resource-grid">
                                    {registry_stacks.iter().cloned().map(|registry| {
                                        let href = format!("/{}/-/settings/caches", registry.slug);
                                        let endpoint_count = registry.consumer_cache_stack.len();
                                        view! { <a class="resource-card" href=href><div><span class="resource-kind">"registry cache stack"</span><h3>{registry.name}</h3><code>{registry.slug}</code><p class="resource-metric">{format!("{endpoint_count} configured cache entries")}</p></div><span class="card-arrow">"→"</span></a> }
                                    }).collect_view()}</div></div>
                                })}
                            </div>
                        }.into_any(),
                        Err(failure) => view! { <InlineError detail=failure.to_string()/> }.into_any(),
                    }
                })}
            </Suspense>
        </section>
    }
}

#[component]
fn VisibilityOptions(value: RwSignal<String>) -> impl IntoView {
    view! {
        <option value="private" selected=move || value.get() == "private">"Private"</option>
        <option value="internal" selected=move || value.get() == "internal">"Internal"</option>
        <option value="public" selected=move || value.get() == "public">"Public"</option>
    }
}

#[component]
fn OrganizationInventory(client: ApiClient) -> impl IntoView {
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
fn OrganizationCreate(client: ApiClient) -> impl IntoView {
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
fn OrganizationOverview(client: ApiClient, slug: String) -> impl IntoView {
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
                    match snapshot.await.as_ref() {
                        Ok(snapshot) => view! {
                            <OrganizationSnapshotView snapshot=snapshot.clone() can_setup=can_setup/>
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
fn OrganizationSnapshotView(snapshot: OrganizationSnapshot, can_setup: bool) -> impl IntoView {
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
                <a class="resource-card" href=format!("/-/org/{slug}/bindings")><div><span class="resource-kind">"Infrastructure"</span><h3>"Storage and delivery"</h3><p>"Bindings, domains, network policies, endpoints, and gateways."</p></div><span class="card-arrow">"→"</span></a>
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
    let destination = format!("/-/org/{slug}");
    let on_apply = Callback::new(move |()| {
        let Some(reviewed) = pending.get_untracked() else {
            return;
        };
        let client = apply_client.clone();
        let destination = destination.clone();
        busy.set(true);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::OrganizationResponse>(
                    aos_hub_api::ORGANIZATION_SERVICE_UPDATE_ORGANIZATION_PATH,
                    &reviewed.organization_apply(),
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
fn ProjectInventory(client: ApiClient, organization: String, creation_only: bool) -> impl IntoView {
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

#[component]
fn RegistryInventory(
    client: ApiClient,
    organization: String,
    creation_only: bool,
) -> impl IntoView {
    let cancel_path = format!("/-/org/{organization}/registries");
    let can_create = client.allows("registry.configure");
    let inventory_client = client.clone();
    let prefix = format!("{organization}/");
    let inventory = LocalResource::new(move || {
        let client = inventory_client.clone();
        async move {
            client
                .collect_pages::<_, aos_hub_api::ListRegistriesResponse, _, _, _>(
                    aos_hub_api::REGISTRY_SERVICE_LIST_REGISTRIES_PATH,
                    |page_token| aos_hub_api::ListRegistriesRequest {
                        page_size: 250,
                        page_token,
                    },
                    |response| (response.registries, response.next_page_token),
                )
                .await
        }
    });
    let projects_client = client.clone();
    let projects_org = organization.clone();
    let projects = LocalResource::new(move || {
        let client = projects_client.clone();
        let org_slug = projects_org.clone();
        async move {
            if !creation_only {
                return Ok(Vec::new());
            }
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
    let project_path = RwSignal::new(String::new());
    let name = RwSignal::new(String::new());
    let visibility = RwSignal::new("private".to_string());
    let trust_keys = RwSignal::new(String::new());
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);

    let draft_epoch = watch_draft(
        move || {
            let _ = project_path.get();
            let _ = name.get();
            let _ = visibility.get();
            let _ = trust_keys.get();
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
        let idempotency_key = idempotency_key("registry-create");
        let request = aos_hub_api::PlanCreateRegistryRequest {
            org_slug: plan_org.clone(),
            project_path: project_path.get_untracked().trim().to_string(),
            name: name.get_untracked().trim().to_string(),
            visibility: visibility.get_untracked(),
            trust_keys: trust_keys
                .get_untracked()
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(str::to_string)
                .collect(),
            idempotency_key: idempotency_key.clone(),
            expected_resource_version: String::new(),
        };
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::REGISTRY_SERVICE_PLAN_CREATE_REGISTRY_PATH,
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
    let destination = format!("/-/org/{organization}/registries");
    let on_apply = Callback::new(move |()| {
        let Some(reviewed) = pending.get_untracked() else {
            return;
        };
        let client = apply_client.clone();
        let destination = destination.clone();
        busy.set(true);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::RegistryResponse>(
                    aos_hub_api::REGISTRY_SERVICE_CREATE_REGISTRY_PATH,
                    &reviewed.registry_apply(),
                )
                .await
            {
                Ok(_) => navigate(&destination),
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    });

    let wizard_href = format!("/-/org/{organization}/setup");
    view! {
        <div class="workflow-stack">
            {(!creation_only).then(|| view! { <section class="panel resource-panel">
                <div class="section-heading"><div><p class="section-kicker">"Signed package surfaces"</p><div class="section-title"><h2>"Registries"</h2><HelpTooltip term="Registries" summary="A registry owns signed releases and consumer configuration; placements and cache stacks are configured separately."/></div></div>{can_create.then(|| view! { <div class="form-actions"><a class="button" href=wizard_href.clone()>"New Registry & Frontend Wizard"</a><a class="secondary-button" href=format!("/-/org/{organization}/registries/new")>"Create registry"</a></div> })}</div>
                <Suspense fallback=move || view! { <p class="loading-row">"Loading registries…"</p> }>{move || {
                    let prefix = prefix.clone();
                    Suspend::new(async move { match inventory.await.as_ref() {
                        Ok(all_registries) => { let registries = all_registries.iter().filter(|registry| registry.slug.starts_with(&prefix)).cloned().collect::<Vec<_>>(); if registries.is_empty() { view! { <p class="muted">"No registries in this organization."</p> }.into_any() } else { view! { <div class="resource-grid">{registries.into_iter().map(|registry| { let href = format!("/{}/-/settings", registry.slug); view! { <a class="resource-card" href=href><div><span class="resource-kind">{registry.visibility}</span><h3>{registry.name}</h3><code>{registry.slug}</code><StatusBadge state=registry.index_state.clone() positive=registry.index_state == "fresh"/></div><span class="card-arrow">"→"</span></a> } }).collect_view()}</div> }.into_any() } },
                        Err(failure) => view! { <InlineError detail=failure.to_string()/> }.into_any(),
                    } })
                }}</Suspense>
            </section> })}
            {creation_only.then(|| view! { <section class="panel editor-panel"><h2>"Create registry"</h2><form class="editor-form compact-form" on:submit=on_plan>
                <label><span>"Project"</span>
                    <Suspense fallback=move || view! { <select disabled><option>"Loading projects…"</option></select> }>
                        {move || Suspend::new(async move {
                            match projects.await.as_ref() {
                                Ok(list) => view! {
                                    <select prop:value=move || project_path.get() on:change=move |event| project_path.set(event_target_value(&event))>
                                        <option value="">"Organization root (no project)"</option>
                                        {list.iter().cloned().map(|project| {
                                            let label = if project.name.is_empty() {
                                                project.path.clone()
                                            } else {
                                                format!("{} ({})", project.path, project.name)
                                            };
                                            view! { <option value=project.path>{label}</option> }
                                        }).collect_view()}
                                    </select>
                                }.into_any(),
                                Err(_) => view! {
                                    <input placeholder="Optional; for example platform/runtime" prop:value=move || project_path.get() on:input=move |event| project_path.set(event_target_value(&event))/>
                                }.into_any(),
                            }
                        })}
                    </Suspense>
                </label>
                <label><span>"Registry name"</span><input required prop:value=move || name.get() on:input=move |event| name.set(event_target_value(&event))/></label>
                <label><span>"Visibility"</span><select prop:value=move || visibility.get() on:change=move |event| visibility.set(event_target_value(&event))><VisibilityOptions value=visibility/></select></label>
                <label class="full-field"><span>"Pinned trust anchors (optional)"</span>
                    <textarea rows="3" spellcheck="false" placeholder="key-name:Ed25519:base64-public-key"
                        prop:value=move || trust_keys.get() on:input=move |event| trust_keys.set(event_target_value(&event))/>
                    <small class="field-note">"One public key per line in name:Ed25519:base64 format."</small>
                </label>
                <div class="form-actions"><a class="secondary-button" href=cancel_path>"Cancel"</a><button class="button" type="submit" disabled=move || busy.get()>"Review creation"</button></div>
            </form>{move || error.get().map(|detail| view! { <InlineError detail=detail/> })}{move || pending.get().map(|reviewed| view! { <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/> })}</section> })}
        </div>
    }
}

#[component]
fn OrganizationCacheInventory(
    client: ApiClient,
    organization: String,
    creation_only: bool,
) -> impl IntoView {
    let resolve_client = client.clone();
    let resolve_slug = organization.clone();
    let scope = LocalResource::new(move || {
        let client = resolve_client.clone();
        let slug = resolve_slug.clone();
        async move { organization_authorization_scope(&client, slug).await }
    });

    view! {
        <Suspense fallback=move || view! { <p class="loading-row">"Resolving organization scope…"</p> }>
            {move || {
                let client = client.clone();
                let organization = organization.clone();
                Suspend::new(async move {
                    match scope.await.as_ref() {
                        Ok(owner_scope_key) => view! {
                            <CacheInventory client=client organization=organization owner_scope_key=owner_scope_key.clone() creation_only=creation_only/>
                        }
                        .into_any(),
                        Err(detail) => view! { <InlineError detail=detail.clone()/> }.into_any(),
                    }
                })
            }}
        </Suspense>
    }
}

#[component]
fn CacheInventory(
    client: ApiClient,
    organization: String,
    owner_scope_key: String,
    creation_only: bool,
) -> impl IntoView {
    let cancel_path = format!("/-/org/{organization}/caches");
    let can_create = client.allows("registry.configure");
    let inventory_client = client.clone();
    let list_scope = owner_scope_key.clone();
    let inventory = LocalResource::new(move || {
        let client = inventory_client.clone();
        let owner_scope_key = list_scope.clone();
        async move {
            client
                .collect_pages::<_, aos_hub_api::ListBinaryCachesResponse, _, _, _>(
                    aos_hub_api::BINARY_CACHE_SERVICE_LIST_BINARY_CACHES_PATH,
                    move |page_token| aos_hub_api::ListBinaryCachesRequest {
                        owner_scope_key: owner_scope_key.clone(),
                        page_size: 100,
                        page_token,
                    },
                    |response| (response.caches, response.next_page_token),
                )
                .await
        }
    });
    let cache_name = RwSignal::new(String::new());
    let display_name = RwSignal::new(String::new());
    let visibility = RwSignal::new("private".to_string());
    let compression = RwSignal::new("zstd".to_string());
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = cache_name.get();
            let _ = display_name.get();
            let _ = visibility.get();
            let _ = compression.get();
        },
        pending,
        error,
    );
    let plan_client = client.clone();
    let plan_org = organization.clone();
    let plan_scope = owner_scope_key;
    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();
        pending.set(None);
        let planned_epoch = draft_epoch.get_untracked();
        let client = plan_client.clone();
        let idempotency_key = idempotency_key("cache-create");
        let stable_id = format!("{}/{}", plan_org, cache_name.get_untracked().trim());
        let request = aos_hub_api::PlanBinaryCacheMutationRequest {
            stable_id: stable_id.clone(),
            desired: Some(aos_hub_api::BinaryCacheSpec {
                slug: stable_id,
                name: display_name.get_untracked().trim().to_string(),
                owner_scope_key: plan_scope.clone(),
                visibility: visibility.get_untracked(),
                nix_priority: 40,
                compression: compression.get_untracked(),
                want_mass_query: false,
            }),
            update_mask: vec![
                "slug".into(),
                "name".into(),
                "owner_scope_key".into(),
                "visibility".into(),
                "nix_priority".into(),
                "compression".into(),
                "want_mass_query".into(),
            ],
            expected_resource_version: String::new(),
            idempotency_key: idempotency_key.clone(),
        };
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::BINARY_CACHE_SERVICE_PLAN_CREATE_BINARY_CACHE_PATH,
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
    let destination = format!("/-/org/{organization}/caches");
    let on_apply = Callback::new(move |()| {
        let Some(reviewed) = pending.get_untracked() else {
            return;
        };
        let client = apply_client.clone();
        let destination = destination.clone();
        busy.set(true);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::BinaryCacheResponse>(
                    aos_hub_api::BINARY_CACHE_SERVICE_CREATE_BINARY_CACHE_PATH,
                    &reviewed.cache_apply(),
                )
                .await
            {
                Ok(_) => navigate(&destination),
                Err(failure) => error.set(Some(failure.to_string())),
            };
            busy.set(false);
        });
    });
    view! { <div class="workflow-stack">{(!creation_only).then(|| view! { <section class="panel resource-panel"><div class="section-heading"><div><p class="section-kicker">"Reusable object stores"</p><div class="section-title"><h2>"Binary caches"</h2><HelpTooltip term="Binary caches" summary="Caches may stand alone or be shared by several registry consumer stacks and retention subscriptions."/></div></div>{can_create.then(|| view! { <a class="button" href=format!("/-/org/{organization}/caches/new")>"Create binary cache"</a> })}</div><Suspense fallback=move || view! { <p class="loading-row">"Loading caches…"</p> }>{move || { let organization = organization.clone(); Suspend::new(async move { match inventory.await.as_ref() { Ok(caches) if caches.is_empty() => view! { <p class="muted">"No binary caches in this organization."</p> }.into_any(), Ok(caches) => view! { <div class="resource-grid">{caches.iter().cloned().map(|cache| { let href = format!("/-/org/{}/caches/{}", organization, cache.slug.rsplit('/').next().unwrap_or(&cache.slug)); view! { <a class="resource-card" href=href><div><span class="resource-kind">{cache.visibility}</span><h3>{cache.name}</h3><code>{cache.slug}</code><p class="resource-metric">{format!("{} objects · {} placements", cache.object_count, cache.placement_count)}</p></div><span class="card-arrow">"→"</span></a> } }).collect_view()}</div> }.into_any(), Err(failure) => view! { <InlineError detail=failure.to_string()/> }.into_any() } }) }}</Suspense></section> })}
    {creation_only.then(|| view! { <section class="panel editor-panel"><h2>"Create binary cache"</h2><form class="editor-form compact-form" on:submit=on_plan><label><span>"Cache slug"</span><input required placeholder="build" prop:value=move || cache_name.get() on:input=move |event| cache_name.set(event_target_value(&event))/></label><label><span>"Display name"</span><input required prop:value=move || display_name.get() on:input=move |event| display_name.set(event_target_value(&event))/></label><label><span>"Visibility"</span><select prop:value=move || visibility.get() on:change=move |event| visibility.set(event_target_value(&event))><VisibilityOptions value=visibility/></select></label><label><span>"Compression"</span><select prop:value=move || compression.get() on:change=move |event| compression.set(event_target_value(&event))><option value="zstd">"Zstandard"</option><option value="xz">"XZ"</option><option value="none">"None"</option></select></label><div class="form-actions"><a class="secondary-button" href=cancel_path>"Cancel"</a><button class="button" type="submit" disabled=move || busy.get()>"Review creation"</button></div></form>{move || error.get().map(|detail| view! { <InlineError detail=detail/> })}{move || pending.get().map(|reviewed| view! { <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/> })}</section> })}</div> }
}

#[component]
fn RegistryOverview(client: ApiClient, slug: String) -> impl IntoView {
    let request_slug = slug.clone();
    let resource_client = client.clone();
    let resource = LocalResource::new(move || {
        let client = resource_client.clone();
        let slug = request_slug.clone();
        async move {
            let registry_request = aos_hub_api::GetRegistryRequest { slug: slug.clone() };
            let topology_request = aos_hub_api::GetSurfaceTopologyRequest {
                surface: Some(aos_hub_api::SurfaceRef {
                    target: Some(aos_hub_api::surface_ref::Target::RegistrySlug(slug)),
                }),
            };
            let registry = client.call::<_, aos_hub_api::GetRegistryResponse>(
                aos_hub_api::REGISTRY_SERVICE_GET_REGISTRY_PATH,
                &registry_request,
            );
            let topology = client.call::<_, aos_hub_api::GetSurfaceTopologyResponse>(
                aos_hub_api::TOPOLOGY_SERVICE_GET_SURFACE_TOPOLOGY_PATH,
                &topology_request,
            );
            let (registry, topology) = futures::join!(registry, topology);
            Ok::<_, crate::transport::TransportError>((registry?, topology?))
        }
    });
    view! { <Suspense fallback=move || view! { <p class="loading-row">"Loading registry…"</p> }>{move || { let client = client.clone(); Suspend::new(async move { match resource.await.as_ref() { Ok((response, topology)) => match response.registry.clone() { Some(registry) => view! { <RegistryEditor client=client registry=registry topology=topology.clone()/> }.into_any(), None => view! { <InlineError detail="The Hub omitted the registry.".to_string()/> }.into_any() }, Err(failure) => view! { <InlineError detail=failure.to_string()/> }.into_any() } }) }}</Suspense> }
}

#[component]
fn RegistryEditor(
    client: ApiClient,
    registry: aos_hub_api::Registry,
    topology: aos_hub_api::GetSurfaceTopologyResponse,
) -> impl IntoView {
    let can_manage = client.allows("registry.configure");
    let has_indexed_publication = !registry.last_indexed_commit.is_empty();

    let visibility = RwSignal::new(registry.visibility.clone());
    let trust_keys = RwSignal::new(registry.trust_keys.join("\n"));
    let crawl_policy = RwSignal::new(registry.crawl_policy.clone());
    let llms = RwSignal::new(registry.llms_txt_body.clone());
    let llms_mode = RwSignal::new(if registry.llms_txt_body.trim().is_empty() {
        LlmsMode::Automatic
    } else {
        LlmsMode::Custom
    });
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = visibility.get();
            let _ = trust_keys.get();
            let _ = crawl_policy.get();
            let _ = llms.get();
            let _ = llms_mode.get();
        },
        pending,
        error,
    );
    let slug = registry.slug.clone();
    let version = registry.resource_version.clone();
    let original_trust_keys = registry.trust_keys.clone();
    let plan_client = client.clone();
    let plan_slug = slug.clone();
    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();
        pending.set(None);
        let llms_txt_body = match llms_override(llms_mode.get_untracked(), &llms.get_untracked()) {
            Ok(body) => body,
            Err(detail) => {
                error.set(Some(detail));
                return;
            }
        };
        let client = plan_client.clone();
        let planned_epoch = draft_epoch.get_untracked();
        let idempotency_key = idempotency_key("registry-update");
        let desired_trust_keys = trust_keys
            .get_untracked()
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_string)
            .collect::<Vec<_>>();
        let mut update_mask = vec![
            "visibility".into(),
            "crawl_policy".into(),
            "llms_txt_body".into(),
        ];
        if desired_trust_keys != original_trust_keys {
            update_mask.push("trust_keys".into());
        }

        let request = aos_hub_api::PlanUpdateRegistryRequest {
            slug: plan_slug.clone(),
            visibility: visibility.get_untracked(),
            crawl_policy: crawl_policy.get_untracked(),
            llms_txt_body,
            trust_keys: desired_trust_keys,
            update_mask,
            expected_resource_version: version.clone(),
            idempotency_key: idempotency_key.clone(),
        };
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::REGISTRY_SERVICE_PLAN_UPDATE_REGISTRY_PATH,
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
    let llms_url = format!("/{slug}/llms.txt");
    let containers_href = format!("/{slug}/-/settings/containers");
    let can_publish = client.allows("publish");
    let can_view_containers = ConsoleRoute::resolve(&containers_href)
        .is_some_and(|route| client.allows(route.page.navigation_permission()));
    let metadata_client = client.clone();
    let metadata_slug = slug.clone();
    let apply_client = client;
    let destination = format!("/{slug}/-/settings");
    let on_apply = Callback::new(move |()| {
        let Some(reviewed) = pending.get_untracked() else {
            return;
        };
        let client = apply_client.clone();
        let destination = destination.clone();
        busy.set(true);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::RegistryResponse>(
                    aos_hub_api::REGISTRY_SERVICE_UPDATE_REGISTRY_PATH,
                    &reviewed.registry_apply(),
                )
                .await
            {
                Ok(_) => navigate(&destination),
                Err(failure) => error.set(Some(failure.to_string())),
            };
            busy.set(false);
        });
    });
    view! { <div class="workflow-stack"><section class="panel effective-overview"><div class="section-heading"><div><p class="section-kicker">"Effective registry"</p><h2>{if registry.name.is_empty() { registry.slug.clone() } else { registry.name.clone() }}</h2><p>{if registry.description.is_empty() { "Registry publication and delivery status".to_string() } else { registry.description.clone() }}</p></div><StatusBadge state=registry.index_state.clone() positive=registry.index_state == "fresh"/></div><div class="resource-identity"><div><span>"Registry"</span><code>{slug.clone()}</code></div><div><span>"Visibility"</span><strong>{registry.visibility.clone()}</strong></div><div><span>"Infrastructure owner"</span><code>{registry.owner_scope_key.clone()}</code></div><div><span>"Consumer caches"</span><strong>{registry.consumer_cache_stack.len()}</strong></div><div><span>"Trust keys"</span><strong>{registry.trust_keys.len()}</strong></div><div><span>"Version"</span><code>{registry.resource_version.clone()}</code></div></div><EffectiveDelivery routes=topology.routes advertisements=topology.route_advertisements/>{(!registry.index_error.is_empty()).then(|| view! { <InlineError detail=registry.index_error.clone()/> })}<div class="overview-actions"><a class="secondary-button" href=format!("/{slug}/-/packages")>"Browse packages"</a><a class="secondary-button" href=format!("/{slug}/-/docs")>"Browse documentation"</a><a class="secondary-button" href=format!("/{slug}/-/images")>"Browse images"</a><a class="secondary-button" href=format!("/{slug}/-/channels")>"Browse channels"</a></div><div class="overview-actions">{can_publish.then(|| view! { <a class="button" href=format!("/{slug}/-/settings/staged-releases")>"Staged releases"</a> })}<a class="button" href=format!("/{slug}/-/settings/delivery")>"View delivery"</a><a class="secondary-button" href=format!("/{slug}/-/settings/placements")>"View storage & replicas"</a><a class="secondary-button" href=format!("/{slug}/-/settings/caches")>"View binary caches"</a>{can_view_containers.then(|| view! { <a class="secondary-button" href=containers_href>"View containers"</a> })}</div></section><RegistryMetadata client=metadata_client slug=metadata_slug has_indexed_publication=has_indexed_publication/><details class="panel advanced-controls"><summary>"Edit registry policy"</summary>{if can_manage { view! { <form class="editor-form" on:submit=on_plan><label><span>"Visibility"</span><select prop:value=move || visibility.get() on:change=move |event| visibility.set(event_target_value(&event))><VisibilityOptions value=visibility/></select></label><label><span>"Crawler policy"</span><select prop:value=move || crawl_policy.get() on:change=move |event| crawl_policy.set(event_target_value(&event))><option value="allow_all">"Allow all"</option><option value="allow_no_ai">"Allow search; deny AI crawlers"</option><option value="deny_all">"Deny all"</option></select></label><fieldset class="full-field choice-field"><legend>"llms.txt"</legend><label class="choice-row"><input type="radio" name="llms-mode" value="automatic" prop:checked=move || llms_mode.get() == LlmsMode::Automatic on:change=move |_| llms_mode.set(LlmsMode::Automatic)/><span><strong>"Automatic"</strong>" — generated from the signed package and channel index."</span></label><label class="choice-row"><input type="radio" name="llms-mode" value="custom" prop:checked=move || llms_mode.get() == LlmsMode::Custom on:change=move |_| llms_mode.set(LlmsMode::Custom)/><span><strong>"Custom override"</strong>" — serve operator-authored Markdown verbatim."</span></label>{move || (llms_mode.get() == LlmsMode::Custom).then(|| view! { <label class="llms-custom"><span>"Custom Markdown"</span><textarea rows="8" required prop:value=move || llms.get() on:input=move |event| llms.set(event_target_value(&event))></textarea></label> })}{move || (visibility.get() == "public").then(|| view! { <p class="field-note">"Public document: "<a href=llms_url.clone() target="_blank">{llms_url.clone()}</a></p> })}</fieldset><label class="full-field"><span>"Pinned trust anchors"</span>
        <textarea rows="4" spellcheck="false" placeholder="key-name:Ed25519:base64-public-key"
            prop:value=move || trust_keys.get()
            on:input=move |event| trust_keys.set(event_target_value(&event))/>
        <small class="field-note">"One public key per line in name:Ed25519:base64 format. Removing a key changes which registry signatures are trusted."</small>
    </label><div class="form-actions"><button class="button" type="submit" disabled=move || busy.get()>"Review update"</button></div></form> }.into_any() } else { view! { <p class="muted">"You have read-only access to this registry."</p> }.into_any() }}{move || error.get().map(|detail| view! { <InlineError detail=detail/> })}{move || pending.get().map(|reviewed| view! { <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/> })}</details></div> }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LlmsMode {
    Automatic,
    Custom,
}

#[component]
fn EffectiveDelivery(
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

fn llms_override(mode: LlmsMode, body: &str) -> Result<String, String> {
    match mode {
        LlmsMode::Automatic => Ok(String::new()),
        LlmsMode::Custom if body.trim().is_empty() => {
            Err("Enter a custom llms.txt body or select automatic generation".to_string())
        }
        LlmsMode::Custom => Ok(body.to_string()),
    }
}

#[component]
fn CacheOverview(client: ApiClient, stable_id: String) -> impl IntoView {
    let request_id = stable_id.clone();
    let resource_client = client.clone();
    let resource = LocalResource::new(move || {
        let client = resource_client.clone();
        let cache_id = request_id.clone();
        async move {
            let cache_request = aos_hub_api::GetBinaryCacheRequest {
                cache_id: cache_id.clone(),
            };
            let topology_request = aos_hub_api::GetSurfaceTopologyRequest {
                surface: Some(aos_hub_api::SurfaceRef {
                    target: Some(aos_hub_api::surface_ref::Target::CacheSlug(cache_id)),
                }),
            };
            let cache = client.call::<_, aos_hub_api::BinaryCacheResponse>(
                aos_hub_api::BINARY_CACHE_SERVICE_GET_BINARY_CACHE_PATH,
                &cache_request,
            );
            let topology = client.call::<_, aos_hub_api::GetSurfaceTopologyResponse>(
                aos_hub_api::TOPOLOGY_SERVICE_GET_SURFACE_TOPOLOGY_PATH,
                &topology_request,
            );
            let (cache, topology) = futures::join!(cache, topology);
            Ok::<_, crate::transport::TransportError>((cache?, topology?))
        }
    });
    view! { <Suspense fallback=move || view! { <p class="loading-row">"Loading cache…"</p> }>{move || { let client = client.clone(); Suspend::new(async move { match resource.await.as_ref() { Ok((response, topology)) => match response.cache.clone() { Some(cache) => view! { <CacheEditor client=client cache=cache topology=topology.clone()/> }.into_any(), None => view! { <InlineError detail="The Hub omitted the binary cache.".to_string()/> }.into_any() }, Err(failure) => view! { <InlineError detail=failure.to_string()/> }.into_any() } }) }}</Suspense> }
}

#[component]
fn CacheEditor(
    client: ApiClient,
    cache: aos_hub_api::BinaryCache,
    topology: aos_hub_api::GetSurfaceTopologyResponse,
) -> impl IntoView {
    let can_manage = client.allows("registry.configure");
    let name = RwSignal::new(cache.name.clone());
    let visibility = RwSignal::new(cache.visibility.clone());
    let priority = RwSignal::new(cache.nix_priority.to_string());
    let compression = RwSignal::new(cache.compression.clone());
    let mass_query = RwSignal::new(cache.want_mass_query);
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = name.get();
            let _ = visibility.get();
            let _ = priority.get();
            let _ = compression.get();
            let _ = mass_query.get();
        },
        pending,
        error,
    );
    let stable_id = cache.stable_id.clone();
    let slug = cache.slug.clone();
    let version = cache.resource_version.clone();
    let plan_client = client.clone();
    let plan_id = stable_id.clone();
    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();
        pending.set(None);
        let parsed_priority = match priority.get_untracked().parse::<u32>() {
            Ok(value) => value,
            Err(_) => {
                error.set(Some("Nix priority must be an unsigned integer".into()));
                return;
            }
        };
        let client = plan_client.clone();
        let planned_epoch = draft_epoch.get_untracked();
        let idempotency_key = idempotency_key("cache-update");
        let request = aos_hub_api::PlanBinaryCacheMutationRequest {
            stable_id: plan_id.clone(),
            desired: Some(aos_hub_api::BinaryCacheSpec {
                slug: String::new(),
                name: name.get_untracked().trim().to_string(),
                owner_scope_key: String::new(),
                visibility: visibility.get_untracked(),
                nix_priority: parsed_priority,
                compression: compression.get_untracked(),
                want_mass_query: mass_query.get_untracked(),
            }),
            update_mask: vec![
                "name".into(),
                "visibility".into(),
                "nix_priority".into(),
                "compression".into(),
                "want_mass_query".into(),
            ],
            expected_resource_version: version.clone(),
            idempotency_key: idempotency_key.clone(),
        };
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::BINARY_CACHE_SERVICE_PLAN_UPDATE_BINARY_CACHE_PATH,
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
    let destination = cache_path(&slug);
    let apply_destination = destination.clone();
    let on_apply = Callback::new(move |()| {
        let Some(reviewed) = pending.get_untracked() else {
            return;
        };
        let client = apply_client.clone();
        let destination = apply_destination.clone();
        busy.set(true);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::BinaryCacheResponse>(
                    aos_hub_api::BINARY_CACHE_SERVICE_UPDATE_BINARY_CACHE_PATH,
                    &reviewed.cache_apply(),
                )
                .await
            {
                Ok(_) => navigate(&destination),
                Err(failure) => error.set(Some(failure.to_string())),
            };
            busy.set(false);
        });
    });
    view! { <div class="workflow-stack"><section class="panel effective-overview"><div class="section-heading"><div><p class="section-kicker">"Effective binary cache"</p><h2>{cache.name.clone()}</h2><p>"Client, storage, signing, and retention status for this cache."</p></div><StatusBadge state=if cache.signed { "signed".to_string() } else { "unsigned".to_string() } positive=cache.signed/></div><div class="resource-identity"><div><span>"Cache"</span><code>{cache.slug.clone()}</code></div><div><span>"Visibility"</span><strong>{cache.visibility.clone()}</strong></div><div><span>"Infrastructure owner"</span><code>{cache.owner_scope_key.clone()}</code></div><div><span>"Usage"</span><strong>{format_bytes(cache.used_bytes)}</strong></div><div><span>"Objects"</span><strong>{cache.object_count}</strong></div><div><span>"Placements"</span><strong>{cache.placement_count}</strong></div><div><span>"Retention roots"</span><strong>{cache.retention_root_count}</strong></div><div><span>"Compression"</span><strong>{cache.compression.clone()}</strong></div></div><EffectiveDelivery routes=topology.routes advertisements=topology.route_advertisements/><div class="overview-actions"><a class="button" href=format!("{destination}/delivery")>"View delivery"</a><a class="secondary-button" href=format!("{destination}/placements")>"View storage & replicas"</a><a class="secondary-button" href=format!("{destination}/signing-keys")>"View signing keys"</a><a class="secondary-button" href=format!("{destination}/retention")>"Retention policy"</a><a class="secondary-button" href=format!("{destination}/integrations")>"Registry integrations"</a><a class="secondary-button" href=format!("{destination}/objects")>"Inspect objects"</a><a class="secondary-button" href=format!("{destination}/garbage-collection")>"Garbage collection"</a></div></section><details class="panel advanced-controls"><summary>"Cache configuration"</summary>{if can_manage { view! { <form class="editor-form" on:submit=on_plan><label><span>"Display name"</span><input required prop:value=move || name.get() on:input=move |event| name.set(event_target_value(&event))/></label><label><span>"Visibility"</span><select prop:value=move || visibility.get() on:change=move |event| visibility.set(event_target_value(&event))><VisibilityOptions value=visibility/></select></label><label><span>"Client priority"</span><input type="number" min="0" prop:value=move || priority.get() on:input=move |event| priority.set(event_target_value(&event))/><small>"Lower numbers are preferred by Nix when several caches can serve an object."</small></label><label><span>"Compression"</span><select prop:value=move || compression.get() on:change=move |event| compression.set(event_target_value(&event))><option value="zstd">"Zstandard"</option><option value="xz">"XZ"</option><option value="none">"None"</option></select></label><label class="checkbox-field"><input type="checkbox" prop:checked=move || mass_query.get() on:change=move |event| mass_query.set(event_target_checked(&event))/><span>"Allow clients to query the complete cache index (WantMassQuery)"</span></label><div class="form-actions"><button class="button" type="submit" disabled=move || busy.get()>"Review update"</button></div></form> }.into_any() } else { view! { <p class="muted">"You have read-only access to this cache."</p> }.into_any() }}{move || error.get().map(|detail| view! { <InlineError detail=detail/> })}{move || pending.get().map(|reviewed| view! { <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/> })}</details></div> }
}

#[component]
fn OrganizationDanger(client: ApiClient, slug: String) -> impl IntoView {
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
        if confirmation.get_untracked() != required {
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
    view! { <section class="panel danger-panel"><p class="section-kicker">"Destructive operation"</p><h2>"Delete organization"</h2><p>"The plan will fail closed while owned projects, registries, caches, grants, or other resources remain."</p><form class="editor-form" on:submit=on_plan><label class="full-field"><span>"Type "<code>{slug}</code>" to continue"</span><input autocomplete="off" prop:value=move || confirmation.get() on:input=move |event| confirmation.set(event_target_value(&event))/></label><div class="form-actions"><button class="danger-button" type="submit" disabled=move || busy.get() || confirmation.get() != confirmation_target>"Review deletion"</button></div></form>{move || error.get().map(|detail| view! { <InlineError detail=detail/> })}{move || pending.get().map(|reviewed| view! { <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/> })}</section> }
}

#[component]
fn RegistryDanger(client: ApiClient, slug: String) -> impl IntoView {
    let get_client = client.clone();
    let request_slug = slug.clone();
    let resource = LocalResource::new(move || {
        let client = get_client.clone();
        let slug = request_slug.clone();
        async move {
            client
                .call::<_, aos_hub_api::GetRegistryResponse>(
                    aos_hub_api::REGISTRY_SERVICE_GET_REGISTRY_PATH,
                    &aos_hub_api::GetRegistryRequest { slug },
                )
                .await
        }
    });
    view! { <Suspense fallback=move || view! { <p class="loading-row">"Loading deletion preconditions…"</p> }>{move || { let client = client.clone(); Suspend::new(async move { match resource.await.as_ref() { Ok(response) => match response.registry.clone() { Some(registry) => view! { <RegistryDelete client=client stable_id=registry.stable_id slug=registry.slug.clone() resource_version=registry.resource_version return_path=format!("/-/org/{}/registries", registry.slug.split('/').next().unwrap_or_default())/> }.into_any(), None => view! { <InlineError detail="The Hub omitted the registry.".to_string()/> }.into_any() }, Err(failure) => view! { <InlineError detail=failure.to_string()/> }.into_any() } }) }}</Suspense> }
}

#[component]
fn CacheDanger(client: ApiClient, stable_id: String) -> impl IntoView {
    let get_client = client.clone();
    let request_id = stable_id.clone();
    let resource = LocalResource::new(move || {
        let client = get_client.clone();
        let cache_id = request_id.clone();
        async move {
            client
                .call::<_, aos_hub_api::BinaryCacheResponse>(
                    aos_hub_api::BINARY_CACHE_SERVICE_GET_BINARY_CACHE_PATH,
                    &aos_hub_api::GetBinaryCacheRequest { cache_id },
                )
                .await
        }
    });
    view! { <Suspense fallback=move || view! { <p class="loading-row">"Loading deletion preconditions…"</p> }>{move || { let client = client.clone(); Suspend::new(async move { match resource.await.as_ref() { Ok(response) => match response.cache.clone() { Some(cache) => { let return_path = cache_inventory_path(&cache.slug); view! { <TopologyDelete client=client kind="binary cache" stable_id=cache.stable_id slug=Some(cache.slug.clone()) resource_version=cache.resource_version plan_path=aos_hub_api::BINARY_CACHE_SERVICE_PLAN_DELETE_BINARY_CACHE_PATH apply_path=aos_hub_api::BINARY_CACHE_SERVICE_DELETE_BINARY_CACHE_PATH return_path=return_path/> }.into_any() }, None => view! { <InlineError detail="The Hub omitted the binary cache.".to_string()/> }.into_any() }, Err(failure) => view! { <InlineError detail=failure.to_string()/> }.into_any() } }) }}</Suspense> }
}

#[component]
fn TopologyDelete(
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

fn cache_path(slug: &str) -> String {
    match slug.split_once('/') {
        Some((organization, cache)) => format!("/-/org/{organization}/caches/{cache}"),
        None => format!("/-/caches/{slug}"),
    }
}

fn cache_inventory_path(slug: &str) -> String {
    match slug.split_once('/') {
        Some((organization, _)) => format!("/-/org/{organization}/caches"),
        None => "/-/caches".to_string(),
    }
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::{cache_inventory_path, cache_path, llms_override, LlmsMode};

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
