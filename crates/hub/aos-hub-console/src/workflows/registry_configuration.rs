//! Registry configuration history, semantic changesets, and draft requests.
//!
//! Committed Git history and SQL-backed retained-control changesets are
//! read-only audit views. Draft Git change requests remain separate because
//! promotion is performed by the signed `apr change merge` workflow.

use crate::formatting::display_or;
use crate::mutation::spawn_workflow_task as spawn_local;
use leptos::ev::SubmitEvent;
use leptos::prelude::*;

use crate::components::{CopyButton, HashValue, HelpTooltip, InlineError, StatusBadge};
use crate::transport::ApiClient;

/// Renders committed configuration history or draft change requests.
#[component]
pub(super) fn RegistryConfiguration(
    client: ApiClient,
    registry_id: String,
    page: &'static str,
) -> impl IntoView {
    match page {
        "configuration" => view! {
            <ConfigurationHistory client=client registry_id=registry_id/>
        }
        .into_any(),
        "changes" => view! {
            <ChangeRequests client=client registry_id=registry_id/>
        }
        .into_any(),
        _ => view! { <InlineError detail="Unknown configuration page".to_string()/> }.into_any(),
    }
}

#[component]
fn ConfigurationHistory(client: ApiClient, registry_id: String) -> impl IntoView {
    let can_audit = client.allows("audit.read");
    let can_configure = client.allows("registry.configure");
    view! {
        <div class="workflow-stack">
            <GitHistory client=client.clone() registry_id=registry_id.clone()/>
            <details class="panel advanced-controls"><summary>"Compare two commits"</summary>
                <GitDiffInspector client=client.clone() registry_id=registry_id.clone()/>
            </details>
            {can_audit.then(|| view! { <Changesets client=client.clone() registry_id=registry_id.clone()/> })}
            {(can_configure || can_audit).then(|| view! {
                <super::registry_ability_reporters::AbilityDeploymentSection
                    client=client
                    registry_id=registry_id
                />
            })}
        </div>
    }
}

#[component]
fn GitHistory(client: ApiClient, registry_id: String) -> impl IntoView {
    let commits = LocalResource::new(move || {
        let client = client.clone();
        let registry = registry_id.clone();
        async move {
            client
                .collect_pages::<_, aos_hub_api::GitLogResponse, _, _, _>(
                    aos_hub_api::GIT_SERVICE_GIT_LOG_PATH,
                    move |page_token| aos_hub_api::GitLogRequest {
                        slug: registry.clone(),
                        page_size: 100,
                        page_token,
                    },
                    |response| (response.commits, response.next_page_token),
                )
                .await
        }
    });

    view! {
        <section class="panel resource-panel">
            <div class="section-heading">
                <div>
                    <p class="section-kicker">"Committed source of truth"</p>
                    <h2>"Configuration history"</h2>
                </div>
            </div>
            <Suspense fallback=move || view! { <p class="loading-row">"Loading commits…"</p> }>
                {move || Suspend::new(async move {
                    match commits.await.as_ref() {
                        Ok(commits) if commits.is_empty() => view! {
                            <p class="muted">"No committed configuration history."</p>
                        }
                        .into_any(),
                        Ok(commits) => view! {
                            <div class="binding-list">
                                {commits
                                    .iter()
                                    .cloned()
                                    .map(|commit| view! { <CommitCard commit=commit/> })
                                    .collect_view()}
                            </div>
                        }
                        .into_any(),
                        Err(failure) => view! {
                            <InlineError detail=failure.to_string()/>
                        }
                        .into_any(),
                    }
                })}
            </Suspense>
        </section>
    }
}

#[component]
fn CommitCard(commit: aos_hub_api::GitCommit) -> impl IntoView {
    let summary = commit
        .message
        .lines()
        .next()
        .unwrap_or_default()
        .to_string();
    let source = if commit.change_id.is_empty() {
        "direct"
    } else {
        "change request"
    };

    view! {
        <article class="revision-card">
            <div class="compact-list-row">
                <div>
                    <strong>{summary}</strong>
                    <HashValue value=commit.oid/>
                </div>
                <StatusBadge state=source.to_string() positive=!commit.change_id.is_empty()/>
            </div>
            <div class="resource-identity">
                <div>
                    <span>"Author"</span>
                    <strong>{commit.author}</strong>
                </div>
                <div>
                    <span>"Committed"</span>
                    <strong>{commit.when}</strong>
                </div>
                <div>
                    <span>"Parents"</span>
                    <strong>{commit.parents.len()}</strong>
                </div>
                <div>
                    <span>"Change ID"</span>
                    <code>{display_or(&commit.change_id, "none")}</code>
                </div>
            </div>
            <details>
                <summary>"Commit message"</summary>
                <pre>{commit.message}</pre>
            </details>
        </article>
    }
}

#[component]
fn GitDiffInspector(client: ApiClient, registry_id: String) -> impl IntoView {
    let from = RwSignal::new(String::new());
    let to = RwSignal::new(String::new());
    let diff = RwSignal::new(None::<String>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let on_submit = move |event: SubmitEvent| {
        event.prevent_default();
        let client = client.clone();
        let request = aos_hub_api::GitDiffRequest {
            slug: registry_id.clone(),
            from_oid: from.get_untracked().trim().to_string(),
            to_oid: to.get_untracked().trim().to_string(),
        };
        error.set(None);
        diff.set(None);
        busy.set(true);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::GitDiffResponse>(
                    aos_hub_api::GIT_SERVICE_GIT_DIFF_PATH,
                    &request,
                )
                .await
            {
                Ok(response) => diff.set(Some(response.diff)),
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    };

    view! {
        <section class="panel resource-panel">
            <div class="section-heading">
                <div>
                    <p class="section-kicker">"Committed files"</p>
                    <h2>"Configuration diff"</h2>
                </div>
            </div>
            <form class="editor-form" on:submit=on_submit>
                <label>
                    <span>"From commit (empty for whole tree)"</span>
                    <input
                        prop:value=move || from.get()
                        on:input=move |event| from.set(event_target_value(&event))
                    />
                </label>
                <label>
                    <span>"To commit (empty for HEAD)"</span>
                    <input
                        prop:value=move || to.get()
                        on:input=move |event| to.set(event_target_value(&event))
                    />
                </label>
                <button class="secondary-button" type="submit" disabled=move || busy.get()>
                    "Load diff"
                </button>
            </form>
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || diff.get().map(|value| {
                if value.trim().is_empty() {
                    view! { <p class="muted">"No differences."</p> }.into_any()
                } else {
                    view! { <pre class="diff-view">{value}</pre> }.into_any()
                }
            })}
        </section>
    }
}

#[component]
fn Changesets(client: ApiClient, registry_id: String) -> impl IntoView {
    let inspect_change_id = RwSignal::new(String::new());
    let inspect_result = RwSignal::new(None::<aos_hub_api::GetChangesetResponse>);
    let inspect_error = RwSignal::new(None::<String>);
    let inspect_busy = RwSignal::new(false);
    let inspect_client = client.clone();
    let on_inspect = Callback::new(move |id: String| {
        let id = id.trim().to_string();
        inspect_change_id.set(id.clone());
        if id.is_empty() {
            inspect_error.set(Some("Change ID is required".to_string()));
            return;
        }
        let client = inspect_client.clone();
        inspect_error.set(None);
        inspect_result.set(None);
        inspect_busy.set(true);
        spawn_local(async move {
            let request = aos_hub_api::GetChangesetRequest { change_id: id };
            match client
                .call::<_, aos_hub_api::GetChangesetResponse>(
                    aos_hub_api::REGISTRY_CONFIGURATION_SERVICE_GET_CHANGESET_PATH,
                    &request,
                )
                .await
            {
                Ok(response) => inspect_result.set(Some(response)),
                Err(failure) => inspect_error.set(Some(failure.to_string())),
            }
            inspect_busy.set(false);
        });
    });

    let list_client = client.clone();
    let changesets = LocalResource::new(move || {
        let client = list_client.clone();
        let slug = registry_id.clone();
        async move {
            let registry = client
                .call::<_, aos_hub_api::GetRegistryResponse>(
                    aos_hub_api::REGISTRY_SERVICE_GET_REGISTRY_PATH,
                    &aos_hub_api::GetRegistryRequest { slug },
                )
                .await?
                .registry
                .ok_or_else(|| {
                    crate::transport::TransportError::Response(
                        "the Hub omitted the registry".to_string(),
                    )
                })?;
            if registry.authorization_scope_key.is_empty() {
                return Err(crate::transport::TransportError::Response(
                    "the Hub omitted the registry authorization scope".to_string(),
                ));
            }
            let scope = registry.authorization_scope_key;
            client
                .collect_pages::<_, aos_hub_api::ListChangesetsResponse, _, _, _>(
                    aos_hub_api::REGISTRY_CONFIGURATION_SERVICE_LIST_CHANGESETS_PATH,
                    move |page_token| aos_hub_api::ListChangesetsRequest {
                        scope: scope.clone(),
                        page_size: 100,
                        page_token,
                    },
                    |response| (response.changesets, response.next_page_token),
                )
                .await
        }
    });

    view! {
        <section class="panel resource-panel">
            <div class="section-heading">
                <div>
                    <p class="section-kicker">"Settings audit"</p>
                    <h2>"Configuration changes"<HelpTooltip term="Configuration changes" summary="Reviewed settings changes recorded by the Hub, alongside the registry's Git history above."/></h2>
                </div>
            </div>
            <Suspense fallback=move || view! { <p class="loading-row">"Loading changesets…"</p> }>
                {move || Suspend::new(async move {
                    match changesets.await.as_ref() {
                        Ok(changesets) if changesets.is_empty() => view! {
                            <p class="muted">"No settings changes have been recorded for this registry."</p>
                        }
                        .into_any(),
                        Ok(changesets) => view! {
                            <div class="binding-list">
                                {changesets
                                    .iter()
                                    .cloned()
                                    .map(|changeset| view! {
                                        <ChangesetSummary changeset=changeset on_inspect=on_inspect/>
                                    })
                                    .collect_view()}
                            </div>
                        }
                        .into_any(),
                        Err(failure) => view! {
                            <InlineError detail=failure.to_string()/>
                        }
                        .into_any(),
                    }
                })}
            </Suspense>
            <ChangesetInspector
                change_id=inspect_change_id
                result=inspect_result
                error=inspect_error
                busy=inspect_busy
                on_inspect=on_inspect
            />
        </section>
    }
}

#[component]
fn ChangesetSummary(
    changeset: aos_hub_api::Changeset,
    on_inspect: Callback<String>,
) -> impl IntoView {
    let inspect_id = changeset.change_id.clone();
    view! {
        <article class="revision-card">
            <div class="compact-list-row">
                <div>
                    <strong>{changeset.summary}</strong>
                    <code>{changeset.change_id}</code>
                </div>
                <StatusBadge
                    state=changeset.status.clone()
                    positive=changeset.status == "applied"
                />
            </div>
            <div class="resource-identity">
                <div>
                    <span>"Actor"</span>
                    <strong>{changeset.actor_label}</strong>
                </div>
                <div>
                    <span>"Scope"</span>
                    <code>{changeset.scope}</code>
                </div>
                <div>
                    <span>"Created"</span>
                    <strong>{changeset.created_at}</strong>
                </div>
                <div>
                    <span>"Applied"</span>
                    <strong>{changeset.applied_at}</strong>
                </div>
            </div>
            <div class="form-actions">
                <button
                    class="secondary-button"
                    type="button"
                    on:click=move |_| on_inspect.run(inspect_id.clone())
                >"Inspect changeset"</button>
            </div>
        </article>
    }
}

#[component]
fn ChangesetInspector(
    change_id: RwSignal<String>,
    result: RwSignal<Option<aos_hub_api::GetChangesetResponse>>,
    error: RwSignal<Option<String>>,
    busy: RwSignal<bool>,
    on_inspect: Callback<String>,
) -> impl IntoView {
    let on_submit = move |event: SubmitEvent| {
        event.prevent_default();
        on_inspect.run(change_id.get_untracked());
    };

    view! {
        <div class="subworkflow">
            <h3>"Inspect changeset"</h3>
            <form class="editor-form" on:submit=on_submit>
                <label>
                    <span>"Change ID"</span>
                    <input
                        required
                        prop:value=move || change_id.get()
                        on:input=move |event| change_id.set(event_target_value(&event))
                    />
                </label>
                <button class="secondary-button" type="submit" disabled=move || busy.get()>
                    "Load changeset"
                </button>
            </form>
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || result.get().map(|result| view! { <ChangesetDetail result=result/> })}
        </div>
    }
}

#[component]
fn ChangesetDetail(result: aos_hub_api::GetChangesetResponse) -> impl IntoView {
    view! {
        <div class="binding-list">
            {result
                .revisions
                .into_iter()
                .map(|revision| view! { <RevisionCard revision=revision/> })
                .collect_view()}
        </div>
    }
}

#[component]
fn RevisionCard(revision: aos_hub_api::Revision) -> impl IntoView {
    let operation = revision.op.clone();

    view! {
        <article class="revision-card">
            <div class="compact-list-row">
                <div>
                    <strong>{revision.object_type}</strong>
                    <code>{revision.object_id}</code>
                </div>
                <StatusBadge state=operation.clone() positive=operation != "delete"/>
            </div>
            <div class="compact-list">
                {revision
                    .diffs
                    .into_iter()
                    .map(|diff| view! {
                        <div class="compact-list-row">
                            <strong>{diff.field}</strong>
                            <code>{diff.old}</code>
                            <span>"→"</span>
                            <code>{diff.new}</code>
                        </div>
                    })
                    .collect_view()}
            </div>
        </article>
    }
}

#[component]
fn ChangeRequests(client: ApiClient, registry_id: String) -> impl IntoView {
    let requests = LocalResource::new(move || {
        let client = client.clone();
        let registry = registry_id.clone();
        async move {
            client
                .collect_pages::<_, aos_hub_api::ListChangeRequestsResponse, _, _, _>(
                    aos_hub_api::GIT_SERVICE_LIST_CHANGE_REQUESTS_PATH,
                    move |page_token| aos_hub_api::ListChangeRequestsRequest {
                        slug: registry.clone(),
                        page_size: 100,
                        page_token,
                    },
                    |response| (response.change_requests, response.next_page_token),
                )
                .await
        }
    });

    view! {
        <section class="panel resource-panel">
            <div class="section-heading">
                <div>
                    <p class="section-kicker">"Proposed registry changes"</p>
                    <h2>"Change requests"</h2>
                    <p>
                        "Review proposed file changes here. To publish an approved change, use the signed "
                        <code>"apr change merge"</code>" command shown on its request."
                    </p>
                </div>
            </div>
            <Suspense fallback=move || view! { <p class="loading-row">"Loading change requests…"</p> }>
                {move || Suspend::new(async move {
                    match requests.await.as_ref() {
                        Ok(requests) if requests.is_empty() => view! {
                            <p class="muted">"No draft change requests."</p>
                        }
                        .into_any(),
                        Ok(requests) => view! {
                            <div class="binding-list">
                                {requests
                                    .iter()
                                    .cloned()
                                    .map(|request| view! {
                                        <ChangeRequestCard request=request/>
                                    })
                                    .collect_view()}
                            </div>
                        }
                        .into_any(),
                        Err(failure) => view! {
                            <InlineError detail=failure.to_string()/>
                        }
                        .into_any(),
                    }
                })}
            </Suspense>
        </section>
    }
}

#[component]
fn ChangeRequestCard(request: aos_hub_api::ChangeRequest) -> impl IntoView {
    view! {
        <article class="revision-card">
            <div class="compact-list-row">
                <div>
                    <strong>{request.summary}</strong>
                    <code>{request.change_id}</code>
                </div>
                <StatusBadge
                    state=request.status.clone()
                    positive=request.status == "applied"
                />
            </div>
            <div class="resource-identity">
                <div>
                    <span>"Actor"</span>
                    <strong>{request.actor_label}</strong>
                </div>
                <div>
                    <span>"Draft ref"</span>
                    <code>{request.git_ref}</code>
                </div>
                <div>
                    <span>"Draft commit"</span>
                    <HashValue value=request.git_commit/>
                </div>
                <div>
                    <span>"Created"</span>
                    <strong>{request.created_at}</strong>
                </div>
            </div>
            <div class="compact-list-row copy-row">
                <span>"Promotion command"</span>
                <code>{request.merge_command.clone()}</code>
                <CopyButton value=request.merge_command label="Copy command" aria_label="Copy promotion merge command"/>
            </div>
            {request
                .file_diffs
                .into_iter()
                .map(|file| view! {
                    <details>
                        <summary>{file.path}</summary>
                        <pre class="diff-view">{file.diff}</pre>
                    </details>
                })
                .collect_view()}
        </article>
    }
}
