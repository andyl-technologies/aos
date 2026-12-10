//! OCI repository administration and signed-image inspection.
//!
//! The workflow keeps registry metadata, mutable manual tags, immutable OCI
//! graphs, verified publication provenance, and retention policy visibly
//! separate. Every request crosses the authenticated Connect transport; the
//! browser never receives a server-rendered private repository model.

mod gc;
mod inspection;
mod namespace;
mod publications;
mod retention;
mod tags;

use leptos::ev::SubmitEvent;
use leptos::prelude::*;

use crate::components::{CopyableCommand, EmptyState, InlineError, ReviewedPlanCard, StatusBadge};
pub(super) use crate::formatting::{display_or, format_bytes};
use crate::mutation::{PendingPlan, idempotency_key, scoped_workflow_tasks, watch_draft};
use crate::transport::ApiClient;

use self::gc::ContainerGc;
use self::inspection::ContainerGraphInspector;
use self::namespace::ContainerNamespacePanel;
use self::publications::ContainerPublications;
use self::retention::ContainerRetention;
use self::tags::ContainerTags;

/// Renders repository inventory, selected-repository detail, and retention.
#[component]
pub(super) fn RegistryContainers(client: ApiClient, registry_id: String) -> impl IntoView {
    let prefix = RwSignal::new(String::new());
    let lifecycle = RwSignal::new(String::new());
    let selected = RwSignal::new(None::<String>);
    let list_refresh = RwSignal::new(0_u64);
    let on_list_refresh = Callback::new(move |()| {
        list_refresh.update(|tick| *tick = tick.wrapping_add(1));
    });
    let list_client = client.clone();
    let list_registry = registry_id.clone();
    let repositories = LocalResource::new(move || {
        let _tick = list_refresh.get();
        let client = list_client.clone();
        let registry = list_registry.clone();
        let repository_prefix = prefix.get().trim().to_string();
        let lifecycle_state = lifecycle.get();
        async move {
            client
                .collect_pages::<_, aos_hub_api::ListContainerRepositoriesResponse, _, _, _>(
                    aos_hub_api::CONTAINER_SERVICE_LIST_CONTAINER_REPOSITORIES_PATH,
                    move |page_token| aos_hub_api::ListContainerRepositoriesRequest {
                        registry: registry.clone(),
                        repository_prefix: repository_prefix.clone(),
                        lifecycle_state: lifecycle_state.clone(),
                        page_size: 100,
                        page_token,
                    },
                    |response| (response.repositories, response.next_page_token),
                )
                .await
        }
    });
    let workspace_client = client.clone();
    let workspace_registry = registry_id.clone();
    let can_manage = client.allows("registry.configure");
    let gc_requested = RwSignal::new(false);
    let gc_enabled = crate::app::shell_feature("aos-container-gc-enabled");

    view! {
        <div class="workflow-stack">
            <section class="panel resource-panel">
                <div class="section-heading">
                    <div>
                        <p class="section-kicker">"OCI Distribution repositories"</p>
                        <h2>"Containers"</h2>
                        <p>"Inspect signed AOS images, exact manifests, shared layers, evidence, and mutable manual tags."</p>
                    </div>
                </div>
                <form class="compact-form" on:submit=move |event: SubmitEvent| event.prevent_default()>
                    <label><span>"Repository prefix"</span><input placeholder="base" prop:value=move || prefix.get() on:input=move |event| prefix.set(event_target_value(&event))/></label>
                    <label><span>"Lifecycle"</span><select prop:value=move || lifecycle.get() on:change=move |event| lifecycle.set(event_target_value(&event))><option value="">"Any state"</option><option value="active">"Active"</option><option value="deleting">"Deleting"</option></select></label>
                </form>
                <Suspense fallback=move || view! { <p class="loading-row">"Loading container repositories…"</p> }>
                    {move || Suspend::new(async move {
                        match repositories.await.as_ref() {
                            Ok(values) if values.is_empty() => view! {
                                <EmptyState title="No container repositories".to_string() detail="Push an OCI image or create a repository below.".to_string() action_label=None action=None/>
                            }.into_any(),
                            Ok(values) => view! {
                                <div class="resource-grid">
                                    {values.iter().cloned().map(|repository| {
                                        let name = repository.repository.clone();
                                        view! {
                                            <button class="resource-card container-repository-card" type="button" on:click=move |_| selected.set(Some(name.clone()))>
                                                <div><span class="resource-kind">{repository.visibility}</span><h3>{repository.repository}</h3><p>{display_or(&repository.description, "No description")}</p><p class="resource-metric">{format!("{} tags · {} manifests · {}", repository.tag_count, repository.manifest_count, format_bytes(repository.unique_byte_size))}</p></div>
                                                <StatusBadge state=repository.lifecycle_state.clone() positive=repository.lifecycle_state == "active"/>
                                            </button>
                                        }
                                    }).collect_view()}
                                </div>
                            }.into_any(),
                            Err(failure) => view! { <InlineError detail=failure.to_string()/> }.into_any(),
                        }
                    })}
                </Suspense>
                {can_manage.then(|| view! {
                    <details class="advanced-controls">
                        <summary>"Create container repository"</summary>
                        <CreateContainerRepositoryForm
                            client=client.clone()
                            registry=registry_id.clone()
                            on_created=on_list_refresh
                        />
                    </details>
                })}
            </section>
            <For
                each=move || selected.get().into_iter()
                key=|repository| repository.clone()
                children=move |repository| view! {
                    <RepositoryWorkspace
                        client=workspace_client.clone()
                        registry=workspace_registry.clone()
                        repository=repository
                        on_list_refresh=on_list_refresh
                        on_deleted=Callback::new(move |()| {
                            selected.set(None);
                            on_list_refresh.run(());
                        })
                    />
                }
            />
            <ContainerNamespacePanel client=client.clone() registry=registry_id.clone()/>
            <ContainerRetention client=client.clone() registry=registry_id.clone()/>
            {(can_manage && gc_enabled).then(|| view! {
                <details class="panel advanced-controls" on:toggle=move |_| gc_requested.set(true)>
                    <summary>"Garbage collection & provider reconciliation"</summary>
                    {move || gc_requested.get().then(|| view! {
                        <ContainerGc client=client.clone() registry=registry_id.clone()/>
                    })}
                </details>
            })}
            {(can_manage && !gc_enabled).then(|| view! {
                <section class="panel resource-panel">
                    <div class="section-heading"><div><p class="section-kicker">"Maintenance availability"</p><h2>"Garbage collection & provider reconciliation"</h2><p>"Container garbage collection is not enabled on this Hub. You can still inspect repositories and configure retention."</p></div></div>
                </section>
            })}
        </div>
    }
}

#[component]
fn RepositoryWorkspace(
    client: ApiClient,
    registry: String,
    repository: String,
    on_list_refresh: Callback<()>,
    on_deleted: Callback<()>,
) -> impl IntoView {
    let repo_refresh = RwSignal::new(0_u64);
    let inspect_digest = RwSignal::new(String::new());
    let inspect_release = RwSignal::new(String::new());
    let can_publish = client.allows("publish");
    let on_repo_refresh = Callback::new(move |()| {
        repo_refresh.update(|tick| *tick = tick.wrapping_add(1));
        on_list_refresh.run(());
    });
    let read_client = client.clone();
    let read_registry = registry.clone();
    let read_repository = repository.clone();
    let detail = LocalResource::new(move || {
        let _tick = repo_refresh.get();
        let client = read_client.clone();
        let registry = read_registry.clone();
        let repository = read_repository.clone();
        async move {
            client
                .call::<_, aos_hub_api::ContainerRepositoryResponse>(
                    aos_hub_api::CONTAINER_SERVICE_GET_CONTAINER_REPOSITORY_PATH,
                    &aos_hub_api::GetContainerRepositoryRequest {
                        registry,
                        repository,
                    },
                )
                .await
        }
    });

    view! {
        <Suspense fallback=move || view! { <section class="panel"><p class="loading-row">"Loading repository detail…"</p></section> }>
            {move || {
                let client = client.clone();
                let registry = registry.clone();
                let repository = repository.clone();
                Suspend::new(async move {
                    match detail.await.as_ref() {
                        Ok(response) => match response.repository.clone() {
                            Some(value) => {
                                let distribution_reference = value.distribution_reference.clone();
                                view! {
                                    <div class="workflow-stack container-workspace">
                                        <RepositoryDetail
                                            client=client.clone()
                                            repository=value
                                            on_updated=on_repo_refresh
                                            on_deleted=on_deleted
                                        />
                                        <ContainerTags
                                            client=client.clone()
                                            registry=registry.clone()
                                            repository=repository.clone()
                                            distribution_reference=distribution_reference
                                            inspect_digest=inspect_digest
                                            inspect_release=inspect_release
                                            on_refresh=on_repo_refresh
                                        />
                                        <ContainerGraphInspector
                                            client=client.clone()
                                            registry=registry.clone()
                                            repository=repository.clone()
                                            digest=inspect_digest
                                            release=inspect_release
                                        />
                                        {can_publish.then(|| view! {
                                            <ContainerPublications
                                                client=client.clone()
                                                registry=registry.clone()
                                                repository=repository.clone()
                                            />
                                        })}
                                    </div>
                                }.into_any()
                            }
                            None => view! { <InlineError detail="The Hub omitted the repository detail.".to_string()/> }.into_any(),
                        },
                        Err(failure) => view! { <InlineError detail=failure.to_string()/> }.into_any(),
                    }
                })
            }}
        </Suspense>
    }
}

#[component]
fn CreateContainerRepositoryForm(
    client: ApiClient,
    registry: String,
    on_created: Callback<()>,
) -> impl IntoView {
    let task_scope = scoped_workflow_tasks();
    let repository = RwSignal::new(String::new());
    let description = RwSignal::new(String::new());
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = repository.get();
            let _ = description.get();
        },
        pending,
        error,
    );
    let plan_client = client.clone();
    let plan_registry = registry.clone();
    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();
        pending.set(None);
        let name = repository.get_untracked().trim().to_string();
        if name.is_empty() {
            error.set(Some("Repository name is required.".to_string()));
            return;
        }
        let planned_epoch = draft_epoch.get_untracked();
        let client = plan_client.clone();
        let key = idempotency_key("container-repository-create");
        let request = aos_hub_api::PlanCreateContainerRepositoryRequest {
            registry: plan_registry.clone(),
            repository: name,
            description: description.get_untracked().trim().to_string(),
            expected_resource_version: String::new(),
            idempotency_key: key.clone(),
        };
        busy.set(true);
        error.set(None);
        task_scope.spawn(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::CONTAINER_SERVICE_PLAN_CREATE_CONTAINER_REPOSITORY_PATH,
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
        error.set(None);
        task_scope.spawn(async move {
            match client
                .call::<_, aos_hub_api::ContainerRepositoryResponse>(
                    aos_hub_api::CONTAINER_SERVICE_CREATE_CONTAINER_REPOSITORY_PATH,
                    &reviewed.container_apply(),
                )
                .await
            {
                Ok(_) => {
                    pending.set(None);
                    repository.set(String::new());
                    description.set(String::new());
                    on_created.run(());
                }
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    });

    view! {
        <form class="editor-form compact-form" on:submit=on_plan>
            <label>
                <span>"Repository name"</span>
                <input required placeholder="base/runtime" prop:value=move || repository.get() on:input=move |event| repository.set(event_target_value(&event))/>
            </label>
            <label>
                <span>"Description (optional)"</span>
                <input maxlength="512" prop:value=move || description.get() on:input=move |event| description.set(event_target_value(&event))/>
            </label>
            <div class="form-actions">
                <button class="button" type="submit" disabled=move || busy.get()>"Review repository creation"</button>
            </div>
        </form>
        {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
        {move || pending.get().map(|reviewed| view! {
            <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/>
        })}
    }
}

#[component]
fn RepositoryDetail(
    client: ApiClient,
    repository: aos_hub_api::ContainerRepository,
    on_updated: Callback<()>,
    on_deleted: Callback<()>,
) -> impl IntoView {
    let task_scope = scoped_workflow_tasks();
    let description = RwSignal::new(repository.description.clone());
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = description.get();
        },
        pending,
        error,
    );
    let registry = repository.registry.clone();
    let name = repository.repository.clone();
    let version = repository.resource_version.clone();
    let can_manage = client.allows("registry.configure");
    let plan_client = client.clone();
    let plan_registry = registry.clone();
    let plan_name = name.clone();
    let plan_version = version.clone();
    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();
        pending.set(None);
        let planned_epoch = draft_epoch.get_untracked();
        let client = plan_client.clone();
        let key = idempotency_key("container-repository-description");
        let request = aos_hub_api::PlanUpdateContainerRepositoryRequest {
            registry: plan_registry.clone(),
            repository: plan_name.clone(),
            description: description.get_untracked().trim().to_string(),
            update_mask: vec!["description".to_string()],
            expected_resource_version: plan_version.clone(),
            idempotency_key: key.clone(),
        };
        busy.set(true);
        error.set(None);
        task_scope.spawn(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::CONTAINER_SERVICE_PLAN_UPDATE_CONTAINER_REPOSITORY_PATH,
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
    let delete_client = client.clone();
    let apply_client = client;
    let on_apply = Callback::new(move |()| {
        let Some(reviewed) = pending.get_untracked() else {
            return;
        };
        let client = apply_client.clone();
        busy.set(true);
        error.set(None);
        task_scope.spawn(async move {
            match client
                .call::<_, aos_hub_api::ContainerRepositoryResponse>(
                    aos_hub_api::CONTAINER_SERVICE_UPDATE_CONTAINER_REPOSITORY_PATH,
                    &reviewed.container_apply(),
                )
                .await
            {
                Ok(_) => {
                    pending.set(None);
                    on_updated.run(());
                }
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    });

    view! {
        <section class="panel editor-panel">
            <div class="section-heading"><div><p class="section-kicker">"Selected repository"</p><h2>{repository.repository}</h2></div><StatusBadge state=repository.lifecycle_state.clone() positive=repository.lifecycle_state == "active"/></div>
            <div class="resource-identity"><div><span>"Registry"</span><code>{repository.registry}</code></div><div><span>"Visibility"</span><strong>{repository.visibility}</strong></div><div><span>"Tags"</span><strong>{repository.tag_count}</strong></div><div><span>"Manifests"</span><strong>{repository.manifest_count}</strong></div><div><span>"Compressed"</span><strong>{format_bytes(repository.compressed_byte_size)}</strong></div><div><span>"Unique bytes"</span><strong>{format_bytes(repository.unique_byte_size)}</strong></div><div><span>"Version"</span><code>{repository.resource_version}</code></div></div>
            <RepositoryPullCommands distribution_reference=repository.distribution_reference/>
            {can_manage.then(|| view! {
                <form class="editor-form" on:submit=on_plan><label><span>"Description"</span><textarea maxlength="512" rows="3" prop:value=move || description.get() on:input=move |event| description.set(event_target_value(&event))></textarea></label><div class="form-actions"><button class="button" type="submit" disabled=move || busy.get()>"Review description"</button></div></form>
            })}
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || pending.get().map(|reviewed| view! { <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/> })}
            {can_manage.then(|| view! {
                <details class="advanced-controls danger-subworkflow">
                    <summary>"Delete repository"</summary>
                    <DeleteContainerRepositoryForm
                        client=delete_client
                        registry=registry
                        repository=name
                        version=version
                        on_deleted=on_deleted
                    />
                </details>
            })}
        </section>
    }
}

#[component]
fn DeleteContainerRepositoryForm(
    client: ApiClient,
    registry: String,
    repository: String,
    version: String,
    on_deleted: Callback<()>,
) -> impl IntoView {
    let task_scope = scoped_workflow_tasks();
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
    let required = repository.clone();
    let display_name = repository.clone();
    let button_target = repository.clone();
    let plan_client = client.clone();
    let on_plan = move |event: SubmitEvent| {
        event.prevent_default();
        pending.set(None);
        if confirmation.get_untracked().trim() != required {
            error.set(Some(
                "Type the exact repository name to continue.".to_string(),
            ));
            return;
        }
        let planned_epoch = draft_epoch.get_untracked();
        let client = plan_client.clone();
        let key = idempotency_key("container-repository-delete");
        let request = aos_hub_api::PlanDeleteContainerRepositoryRequest {
            registry: registry.clone(),
            repository: repository.clone(),
            expected_resource_version: version.clone(),
            idempotency_key: key.clone(),
        };
        busy.set(true);
        error.set(None);
        task_scope.spawn(async move {
            let result = client
                .call::<_, aos_hub_api::TopologyPlanResponse>(
                    aos_hub_api::CONTAINER_SERVICE_PLAN_DELETE_CONTAINER_REPOSITORY_PATH,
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
        error.set(None);
        task_scope.spawn(async move {
            match client
                .call::<_, aos_hub_api::ContainerDeletionResponse>(
                    aos_hub_api::CONTAINER_SERVICE_DELETE_CONTAINER_REPOSITORY_PATH,
                    &reviewed.container_apply(),
                )
                .await
            {
                Ok(_) => {
                    pending.set(None);
                    on_deleted.run(());
                }
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    });
    view! {
        <form class="editor-form compact-form" on:submit=on_plan>
            <label class="full-field">
                <span>"Type "<code>{display_name}</code>" to review repository deletion"</span>
                <input autocomplete="off" prop:value=move || confirmation.get() on:input=move |event| confirmation.set(event_target_value(&event))/>
            </label>
            <div class="form-actions">
                <button class="danger-button" type="submit" disabled=move || busy.get() || confirmation.get().trim() != button_target>"Review deletion"</button>
            </div>
        </form>
        {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
        {move || pending.get().map(|reviewed| view! {
            <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/>
        })}
    }
}

#[component]
fn RepositoryPullCommands(distribution_reference: String) -> impl IntoView {
    let commands = aos_hub_ui::container_pull_commands(&distribution_reference);
    (!commands.is_empty()).then(|| {
        view! {
            <div class="subworkflow container-pull-commands">
                <h3>"Pull this repository"</h3>
                <p class="muted">"The Hub exposes these commands only while its exact OCI Distribution route is ready."</p>
                {commands
                    .into_iter()
                    .map(|command| view! {
                        <CopyableCommand client=command.client command=command.command/>
                    })
                    .collect_view()}
            </div>
        }
    })
}
