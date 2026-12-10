//! Mutable tag pointers and append-only tag history.

use leptos::ev::SubmitEvent;
use leptos::prelude::*;

use crate::components::{CopyableCommand, HashValue, InlineError, ReviewedPlanCard, StatusBadge};
use crate::formatting::format_utc_timestamp;
use crate::mutation::{
    PendingPlan, container_tag_controls_visible, container_tag_is_manually_mutable,
    idempotency_key, spawn_workflow_task as spawn_local, watch_draft,
};
use crate::registry_models::{
    container_selected_platform_label, container_tag_pull_commands, validate_manual_tag_mutation,
};
use crate::transport::ApiClient;

use super::display_or;

/// Renders tag inventory, history, resolution, and reviewed manual mutation.
#[component]
pub(super) fn ContainerTags(
    client: ApiClient,
    registry: String,
    repository: String,
    distribution_reference: String,
    inspect_digest: RwSignal<String>,
    inspect_release: RwSignal<String>,
    on_refresh: Callback<()>,
) -> impl IntoView {
    let can_publish = container_tag_controls_visible(|permission| client.allows(permission));
    let tag_prefix = RwSignal::new(String::new());
    let ownership_kind = RwSignal::new(String::new());
    let history_tag = RwSignal::new(String::new());
    let editor_tag = RwSignal::new(String::new());
    let editor_expected_version = RwSignal::new(String::new());
    let editor_expected_digest = RwSignal::new(String::new());

    let list_client = client.clone();
    let list_registry = registry.clone();
    let list_repository = repository.clone();
    let tags = LocalResource::new(move || {
        let client = list_client.clone();
        let registry = list_registry.clone();
        let repository = list_repository.clone();
        let prefix = tag_prefix.get().trim().to_string();
        let ownership = ownership_kind.get();
        async move {
            client
                .collect_pages::<_, aos_hub_api::ListContainerTagsResponse, _, _, _>(
                    aos_hub_api::CONTAINER_SERVICE_LIST_CONTAINER_TAGS_PATH,
                    move |page_token| aos_hub_api::ListContainerTagsRequest {
                        registry: registry.clone(),
                        repository: repository.clone(),
                        tag_prefix: prefix.clone(),
                        ownership_kind: ownership.clone(),
                        page_size: 100,
                        page_token,
                    },
                    |response| (response.tags, response.next_page_token),
                )
                .await
        }
    });

    view! {
        <section class="panel resource-panel">
            <div class="section-heading">
                <div>
                    <p class="section-kicker">"Mutable pointers"</p>
                    <h2>"Tags & history"</h2>
                    <p>"Signed release and channel tags are immutable here; only manual pointers accept reviewed CAS mutations."</p>
                </div>
            </div>
            <form class="compact-form" on:submit=move |event: SubmitEvent| event.prevent_default()>
                <label>
                    <span>"Tag prefix"</span>
                    <input
                        placeholder="v1."
                        prop:value=move || tag_prefix.get()
                        on:input=move |event| tag_prefix.set(event_target_value(&event))
                    />
                </label>
                <label>
                    <span>"Ownership"</span>
                    <select
                        prop:value=move || ownership_kind.get()
                        on:change=move |event| ownership_kind.set(event_target_value(&event))
                    >
                        <option value="">"Any ownership"</option>
                        <option value="manual">"Manual"</option>
                        <option value="release">"Release"</option>
                        <option value="channel">"Channel"</option>
                    </select>
                </label>
            </form>
            <Suspense fallback=move || view! { <p class="loading-row">"Loading tags…"</p> }>
                {move || {
                    let distribution_reference = distribution_reference.clone();
                    Suspend::new(async move {
                        match tags.await.as_ref() {
                            Ok(values) if values.is_empty() => view! {
                                <p class="muted">"No tags match the current filter in this repository."</p>
                            }.into_any(),
                            Ok(values) => view! {
                                <div class="binding-list">
                                    {values.iter().cloned().map(|tag| view! {
                                        <TagRow
                                            tag=tag
                                            distribution_reference=distribution_reference.clone()
                                            can_publish=can_publish
                                            inspect_digest=inspect_digest
                                            inspect_release=inspect_release
                                            history_tag=history_tag
                                            editor_tag=editor_tag
                                            editor_expected_version=editor_expected_version
                                            editor_expected_digest=editor_expected_digest
                                        />
                                    }).collect_view()}
                                </div>
                            }.into_any(),
                            Err(failure) => view! { <InlineError detail=failure.to_string()/> }.into_any(),
                        }
                    })
                }}
            </Suspense>
            <div class="subworkflow-grid">
                <TagHistory
                    client=client.clone()
                    registry=registry.clone()
                    repository=repository.clone()
                    tag=history_tag
                />
                <TagResolver client=client.clone() registry=registry.clone() repository=repository.clone()/>
            </div>
            {can_publish.then(|| view! {
                <ManualTagEditor
                    client=client
                    registry=registry
                    repository=repository
                    tag=editor_tag
                    expected_version=editor_expected_version
                    expected_digest=editor_expected_digest
                    on_refresh=on_refresh
                />
            })}
        </section>
    }
}

#[component]
fn TagRow(
    tag: aos_hub_api::ContainerTag,
    distribution_reference: String,
    can_publish: bool,
    inspect_digest: RwSignal<String>,
    inspect_release: RwSignal<String>,
    history_tag: RwSignal<String>,
    editor_tag: RwSignal<String>,
    editor_expected_version: RwSignal<String>,
    editor_expected_digest: RwSignal<String>,
) -> impl IntoView {
    let mutable = container_tag_is_manually_mutable(&tag.ownership_kind);
    let pull_commands = container_tag_pull_commands(&distribution_reference, &tag.tag);

    let graph_digest = tag.digest.clone();
    let graph_release = tag.release.clone();
    let hist_name = tag.tag.clone();
    let edit_name = tag.tag.clone();
    let edit_version = tag.resource_version.clone();
    let edit_digest = tag.digest.clone();

    view! {
        <article class="revision-card">
            <div class="compact-list-row">
                <div>
                    <strong>{tag.tag}</strong>
                    <span>{format!("{} · {}", tag.ownership_kind, display_or(&tag.media_type, "unknown media type"))}</span>
                    <small>{format!("version {} · {}", display_or(&tag.resource_version, "0"), if mutable { "manual CAS eligible" } else { "signed read only" })}</small>
                </div>
                <HashValue value=tag.digest/>
                <StatusBadge state=tag.ownership_kind.clone() positive=!mutable/>
            </div>
            <div class="form-actions">
                <button
                    class="secondary-button"
                    type="button"
                    on:click=move |_| {
                        inspect_digest.set(graph_digest.clone());
                        inspect_release.set(graph_release.clone());
                    }
                >"Inspect graph"</button>
                <button
                    class="secondary-button"
                    type="button"
                    on:click=move |_| history_tag.set(hist_name.clone())
                >"View history"</button>
                {(can_publish && mutable).then(|| view! {
                    <button
                        class="secondary-button"
                        type="button"
                        on:click=move |_| {
                            editor_tag.set(edit_name.clone());
                            editor_expected_version.set(edit_version.clone());
                            editor_expected_digest.set(edit_digest.clone());
                        }
                    >"Edit manual tag"</button>
                })}
            </div>
            {(!pull_commands.is_empty()).then(|| view! {
                <div class="container-pull-commands">
                    {pull_commands.into_iter().map(|(client_name, command)| view! {
                        <CopyableCommand client=client_name command=command/>
                    }).collect_view()}
                </div>
            })}
        </article>
    }
}

#[component]
fn TagHistory(
    client: ApiClient,
    registry: String,
    repository: String,
    tag: RwSignal<String>,
) -> impl IntoView {
    let entries = RwSignal::new(None::<Vec<aos_hub_api::ContainerTagHistoryEntry>>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let on_submit = move |event: SubmitEvent| {
        event.prevent_default();
        let selected = tag.get_untracked().trim().to_string();
        let client = client.clone();
        let registry = registry.clone();
        let repository = repository.clone();
        busy.set(true);
        error.set(None);
        entries.set(None);
        spawn_local(async move {
            match client
                .collect_pages::<_, aos_hub_api::ListContainerTagHistoryResponse, _, _, _>(
                    aos_hub_api::CONTAINER_SERVICE_LIST_CONTAINER_TAG_HISTORY_PATH,
                    move |page_token| aos_hub_api::ListContainerTagHistoryRequest {
                        registry: registry.clone(),
                        repository: repository.clone(),
                        tag: selected.clone(),
                        page_size: 100,
                        page_token,
                    },
                    |response| (response.entries, response.next_page_token),
                )
                .await
            {
                Ok(values) => entries.set(Some(values)),
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    };
    view! {
        <div class="subworkflow">
            <h3>"Tag history"</h3>
            <form class="compact-form" on:submit=on_submit>
                <label>
                    <span>"Tag (leave blank for repository-wide history)"</span>
                    <input
                        placeholder="All tags"
                        prop:value=move || tag.get()
                        on:input=move |event| tag.set(event_target_value(&event))
                    />
                </label>
                <button class="secondary-button" type="submit" disabled=move || busy.get()>"Load history"</button>
            </form>
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || entries.get().map(|values| view! { <TagHistoryEntries entries=values/> })}
        </div>
    }
}

#[component]
fn TagHistoryEntries(entries: Vec<aos_hub_api::ContainerTagHistoryEntry>) -> impl IntoView {
    if entries.is_empty() {
        view! { <p class="muted">"No recorded revisions."</p> }.into_any()
    } else {
        view! {
            <div class="compact-list">
                {entries.into_iter().map(|entry| view! {
                    <div class="compact-list-row">
                        <div>
                            <strong>{format!("{} · {}", entry.tag, entry.operation)}</strong>
                            <span>{format!("{} · {}", display_or(&entry.actor, "system"), format_utc_timestamp(entry.created_at, "Unknown"))}</span>
                        </div>
                        <HashValue value=entry.digest/>
                    </div>
                }).collect_view()}
            </div>
        }.into_any()
    }
}

#[component]
fn TagResolver(client: ApiClient, registry: String, repository: String) -> impl IntoView {
    let tag = RwSignal::new(String::new());
    let os = RwSignal::new(String::new());
    let architecture = RwSignal::new(String::new());
    let variant = RwSignal::new(String::new());
    let os_version = RwSignal::new(String::new());
    let os_features = RwSignal::new(String::new());
    let resolved = RwSignal::new(None::<aos_hub_api::ContainerTagResolutionResponse>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let on_submit = move |event: SubmitEvent| {
        event.prevent_default();
        let client = client.clone();
        let request = aos_hub_api::ResolveContainerTagRequest {
            registry: registry.clone(),
            repository: repository.clone(),
            tag: tag.get_untracked().trim().to_string(),
            operating_system: os.get_untracked().trim().to_string(),
            architecture: architecture.get_untracked().trim().to_string(),
            variant: variant.get_untracked().trim().to_string(),
            os_version: os_version.get_untracked().trim().to_string(),
            os_features: ordered_os_features(&os_features.get_untracked()),
        };
        busy.set(true);
        error.set(None);
        resolved.set(None);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::ContainerTagResolutionResponse>(
                    aos_hub_api::CONTAINER_SERVICE_RESOLVE_CONTAINER_TAG_PATH,
                    &request,
                )
                .await
            {
                Ok(value) => resolved.set(Some(value)),
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    };
    view! {
        <div class="subworkflow">
            <h3>"Resolve tag"</h3>
            <form class="compact-form" on:submit=on_submit>
                <label><span>"Tag"</span><input required prop:value=move || tag.get() on:input=move |event| tag.set(event_target_value(&event))/></label>
                <label><span>"OS"</span><input placeholder="linux" prop:value=move || os.get() on:input=move |event| os.set(event_target_value(&event))/></label>
                <label><span>"Architecture"</span><input placeholder="amd64" prop:value=move || architecture.get() on:input=move |event| architecture.set(event_target_value(&event))/></label>
                <label><span>"Variant"</span><input prop:value=move || variant.get() on:input=move |event| variant.set(event_target_value(&event))/></label>
                <label><span>"OS version"</span><input prop:value=move || os_version.get() on:input=move |event| os_version.set(event_target_value(&event))/></label>
                <label><span>"Required OS features (ordered, one per line)"</span><textarea rows="3" prop:value=move || os_features.get() on:input=move |event| os_features.set(event_target_value(&event))></textarea></label>
                <button class="secondary-button" type="submit" disabled=move || busy.get()>"Resolve"</button>
            </form>
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || resolved.get().map(|value| {
                let tag = value.tag.unwrap_or_default();
                let manifest = value.manifest.unwrap_or_default();
                let platform_label = container_selected_platform_label(value.selected_platform.as_ref());
                let os_version_value = value
                    .selected_platform
                    .as_ref()
                    .map(|p| display_or(&p.os_version, "unspecified"))
                    .unwrap_or_else(|| "unspecified".to_string());
                let features = value
                    .selected_platform
                    .as_ref()
                    .map(|p| p.os_features.join(", "))
                    .unwrap_or_default();
                view! {
                    <div class="resource-identity">
                        <div><span>"Tag digest"</span><HashValue value=tag.digest/></div>
                        <div><span>"Manifest"</span><HashValue value=manifest.digest/></div>
                        <div><span>"Platform"</span><strong>{platform_label}</strong></div>
                        <div><span>"OS version"</span><strong>{os_version_value}</strong></div>
                        <div><span>"OS features"</span><strong>{display_or(&features, "none")}</strong></div>
                    </div>
                }
            })}
        </div>
    }
}

fn ordered_os_features(value: &str) -> Vec<String> {
    value
        .lines()
        .map(str::trim)
        .filter(|feature| !feature.is_empty())
        .map(str::to_string)
        .collect()
}

#[component]
fn ManualTagEditor(
    client: ApiClient,
    registry: String,
    repository: String,
    tag: RwSignal<String>,
    expected_version: RwSignal<String>,
    expected_digest: RwSignal<String>,
    on_refresh: Callback<()>,
) -> impl IntoView {
    let digest = RwSignal::new(String::new());
    let unset = RwSignal::new(false);
    let pending = RwSignal::new(None::<(PendingPlan, bool)>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = tag.get();
            let _ = digest.get();
            let _ = expected_version.get();
            let _ = expected_digest.get();
            let _ = unset.get();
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
        let is_unset = unset.get_untracked();
        let tag_name = tag.get_untracked().trim().to_string();
        let target = digest.get_untracked().trim().to_string();
        let version = expected_version.get_untracked().trim().to_string();
        let old_digest = expected_digest.get_untracked().trim().to_string();
        if let Err(detail) =
            validate_manual_tag_mutation(is_unset, &tag_name, &target, &version, &old_digest)
        {
            error.set(Some(detail));
            return;
        }
        let key = idempotency_key(if is_unset {
            "container-tag-unset"
        } else {
            "container-tag-set"
        });
        let registry = registry.clone();
        let repository = repository.clone();
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let response = if is_unset {
                client
                    .call::<_, aos_hub_api::TopologyPlanResponse>(
                        aos_hub_api::CONTAINER_SERVICE_PLAN_UNSET_CONTAINER_TAG_PATH,
                        &aos_hub_api::PlanUnsetContainerTagRequest {
                            registry,
                            repository,
                            tag: tag_name,
                            expected_resource_version: version,
                            expected_digest: old_digest,
                            idempotency_key: key.clone(),
                        },
                    )
                    .await
            } else {
                client
                    .call::<_, aos_hub_api::TopologyPlanResponse>(
                        aos_hub_api::CONTAINER_SERVICE_PLAN_SET_CONTAINER_TAG_PATH,
                        &aos_hub_api::PlanSetContainerTagRequest {
                            registry,
                            repository,
                            tag: tag_name,
                            target_digest: target,
                            expected_resource_version: (!version.is_empty()).then_some(version),
                            expected_digest: (!old_digest.is_empty()).then_some(old_digest),
                            idempotency_key: key.clone(),
                        },
                    )
                    .await
            };
            match response
                .map_err(|failure| failure.to_string())
                .and_then(|response| PendingPlan::from_response(response, key))
            {
                Ok(reviewed) if draft_epoch.get_untracked() == planned_epoch => {
                    pending.set(Some((reviewed, is_unset)));
                }
                Ok(_) => {}
                Err(detail) => error.set(Some(detail)),
            }
            busy.set(false);
        });
    };
    let apply_client = client;
    let on_apply = Callback::new(move |()| {
        let Some((reviewed, is_unset)) = pending.get_untracked() else {
            return;
        };
        let client = apply_client.clone();
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let result = if is_unset {
                client
                    .call::<_, aos_hub_api::ContainerDeletionResponse>(
                        aos_hub_api::CONTAINER_SERVICE_UNSET_CONTAINER_TAG_PATH,
                        &reviewed.container_apply(),
                    )
                    .await
                    .map(|_| ())
            } else {
                client
                    .call::<_, aos_hub_api::ContainerTagResponse>(
                        aos_hub_api::CONTAINER_SERVICE_SET_CONTAINER_TAG_PATH,
                        &reviewed.container_apply(),
                    )
                    .await
                    .map(|_| ())
            };
            match result {
                Ok(()) => {
                    pending.set(None);
                    on_refresh.run(());
                }
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    });
    view! {
        <div class="subworkflow">
            <h3>"Manual tag mutation"</h3>
            <p>"Use both expected fields to update or unset an existing pointer. Leave them empty when creating a new tag."</p>
            <form class="editor-form" on:submit=on_plan>
                <label>
                    <span>"Tag"</span>
                    <input required prop:value=move || tag.get() on:input=move |event| tag.set(event_target_value(&event))/>
                </label>
                <label>
                    <span>"Target digest"</span>
                    <input required=move || !unset.get() disabled=move || unset.get() placeholder="sha256:…" prop:value=move || digest.get() on:input=move |event| digest.set(event_target_value(&event))/>
                </label>
                <label>
                    <span>"Expected version"</span>
                    <input required=move || unset.get() prop:value=move || expected_version.get() on:input=move |event| expected_version.set(event_target_value(&event))/>
                </label>
                <label>
                    <span>"Expected digest"</span>
                    <input required=move || unset.get() placeholder="sha256:…" prop:value=move || expected_digest.get() on:input=move |event| expected_digest.set(event_target_value(&event))/>
                </label>
                <label class="checkbox-field">
                    <input type="checkbox" prop:checked=move || unset.get() on:change=move |event| unset.set(event_target_checked(&event))/>
                    <span>"Unset this manual tag"</span>
                </label>
                <div class="form-actions">
                    <button class=move || if unset.get() { "danger-button" } else { "button" } type="submit" disabled=move || busy.get()>"Review tag change"</button>
                </div>
            </form>
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || pending.get().map(|(reviewed, _)| view! {
                <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/>
            })}
        </div>
    }
}
