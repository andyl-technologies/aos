//! Placement-aware registry publication workflows.
//!
//! Producers begin from one exact manifest, upload immutable bytes before
//! mutable pointers, and commit only after every required placement verifies
//! every declared object. Failed sessions can be inspected and aborted without
//! exposing a slug-based storage bypass.

use crate::formatting::{display_or, format_bytes, format_utc_timestamp};
use crate::mutation::spawn_workflow_task as spawn_local;
use crate::registry_models::{
    publication_can_abort, publication_can_commit, publication_object_upload_available,
};
use leptos::ev::{Event, SubmitEvent};
use leptos::prelude::*;

use crate::components::{HashValue, HelpTooltip, InlineError, StatusBadge};
use crate::transport::ApiClient;

pub(super) mod direct;

/// Renders registry publication begin, resume, upload, commit, and abort flows.
#[component]
pub(super) fn RegistryPublicationWorkflow(client: ApiClient, registry_id: String) -> impl IntoView {
    let publication = RwSignal::new(None::<aos_hub_api::RegistryPublication>);
    let can_publish = client.allows("publish");
    view! {
        <div class="workflow-stack">
            <PublicationHistory
                client=client.clone()
                registry_id=registry_id.clone()
                publication=publication
            />
            {can_publish.then(|| view! {
                <details class="panel advanced-controls">
                    <summary>"Advanced: begin a publication from a manifest"</summary>
                    <p class="muted">"Publish signed releases with apr. Use this form to inspect or recover a prepared publication manifest."</p>
                    <PublicationBegin client=client.clone() registry_id=registry_id publication=publication/>
                </details>
            })}
            {move || publication.get().map(|value| view! {
                <PublicationSession client=client.clone() publication=publication value=value/>
            })}
        </div>
    }
}

#[component]
fn PublicationBegin(
    client: ApiClient,
    registry_id: String,
    publication: RwSignal<Option<aos_hub_api::RegistryPublication>>,
) -> impl IntoView {
    let manifest = RwSignal::new(String::new());
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let on_submit = move |event: SubmitEvent| {
        event.prevent_default();
        let mut request = match serde_json::from_str::<aos_hub_api::BeginRegistryPublicationRequest>(
            &manifest.get_untracked(),
        ) {
            Ok(request) => request,
            Err(failure) => {
                error.set(Some(format!(
                    "Invalid publication manifest JSON: {failure}"
                )));
                return;
            }
        };
        if !request.registry.is_empty() && request.registry != registry_id {
            error.set(Some(
                "Manifest registry does not match this registry".to_string(),
            ));
            return;
        }
        request.registry = registry_id.clone();
        let client = client.clone();
        error.set(None);
        busy.set(true);
        spawn_local(async move {
            match direct::begin(&client, request).await {
                Ok(response) => publication.set(Some(response)),
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    };

    view! {
        <section class="panel resource-panel">
            <div class="section-heading">
                <div>
                    <p class="section-kicker">"Frozen producer manifest"</p>
                    <h2>"Begin publication"<HelpTooltip term="Begin publication" summary="Use the prepared signed publication manifest for this registry. The registry cannot be changed by the pasted manifest."/></h2>
                </div>
            </div>
            <form class="editor-form" on:submit=on_submit>
                <label class="full-field">
                    <span>"Publication manifest JSON"</span>
                    <textarea required rows="14" prop:value=move || manifest.get() on:input=move |event| manifest.set(event_target_value(&event))></textarea>
                </label>
                <button class="secondary-button" type="submit" disabled=move || busy.get()>
                    {move || if busy.get() { "Beginning…" } else { "Begin or resume publication" }}
                </button>
            </form>
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
        </section>
    }
}

#[component]
fn PublicationHistory(
    client: ApiClient,
    registry_id: String,
    publication: RwSignal<Option<aos_hub_api::RegistryPublication>>,
) -> impl IntoView {
    let inspect_error = RwSignal::new(None::<String>);
    let inspecting_id = RwSignal::new(None::<String>);
    let list_client = client.clone();
    let history = LocalResource::new(move || {
        let client = list_client.clone();
        let registry = registry_id.clone();
        async move {
            client
                .collect_pages::<_, aos_hub_api::ListRegistryPublicationsResponse, _, _, _>(
                    aos_hub_api::PUBLISH_SERVICE_LIST_REGISTRY_PUBLICATIONS_PATH,
                    move |page_token| aos_hub_api::ListRegistryPublicationsRequest {
                        registry: registry.clone(),
                        state: String::new(),
                        page_size: 100,
                        page_token,
                    },
                    |response| (response.publications, response.next_page_token),
                )
                .await
                .map_err(|failure| failure.to_string())
        }
    });
    view! {
        <section class="panel resource-panel">
            <div class="section-heading">
                <div>
                    <p class="section-kicker">"Registry publishing"</p>
                    <h2>"Publish history"<HelpTooltip term="Publish history" summary="Track publication progress, inspect failures, and resume interrupted uploads."/></h2>
                </div>
            </div>
            {move || inspect_error.get().map(|detail| view! { <InlineError detail=detail/> })}
            <Suspense fallback=move || view! { <p class="loading-row">"Loading publication history…"</p> }>
                {move || {
                    let inspect_client = client.clone();
                    Suspend::new(async move {
                        match history.await.as_ref() {
                            Ok(records) if records.is_empty() => view! {
                                <p class="muted">"No publication sessions have been created."</p>
                            }.into_any(),
                            Ok(records) => view! {
                                <div class="binding-list">
                                    {records.iter().cloned().map(|record| {
                                        let pub_id = record.publication_id.clone();
                                        let btn_pub_id = record.publication_id.clone();
                                        let label_pub_id = record.publication_id.clone();
                                        let row_client = inspect_client.clone();
                                        let objects_label = if record.objects.is_empty() {
                                            "Inspect to view".to_string()
                                        } else {
                                            record.objects.len().to_string()
                                        };
                                        let on_inspect = move |_| {
                                            let client = row_client.clone();
                                            let publication_id = pub_id.clone();
                                            inspect_error.set(None);
                                            inspecting_id.set(Some(publication_id.clone()));
                                            spawn_local(async move {
                                                match client
                                                    .call::<_, aos_hub_api::RegistryPublication>(
                                                        aos_hub_api::PUBLISH_SERVICE_GET_REGISTRY_PUBLICATION_PATH,
                                                        &aos_hub_api::GetRegistryPublicationRequest {
                                                            publication_id,
                                                        },
                                                    )
                                                    .await
                                                {
                                                    Ok(full) => publication.set(Some(full)),
                                                    Err(failure) => {
                                                        inspect_error.set(Some(failure.to_string()));
                                                    }
                                                }
                                                inspecting_id.set(None);
                                            });
                                        };
                                        view! {
                                            <article class="revision-card">
                                                <div class="compact-list-row">
                                                    <div>
                                                        <strong>{record.generation}</strong>
                                                        <code>{record.publication_id}</code>
                                                    </div>
                                                    <StatusBadge state=record.state.clone() positive=record.state == "ready"/>
                                                </div>
                                                <div class="resource-identity">
                                                    <div><span>"Ordinal"</span><strong>{record.ordinal}</strong></div>
                                                    <div><span>"Created"</span><strong>{format_utc_timestamp(record.created_at, "Unknown")}</strong></div>
                                                    <div><span>"Objects"</span><strong>{objects_label}</strong></div>
                                                    <div><span>"Placements"</span><strong>{record.placements.len()}</strong></div>
                                                </div>
                                                <button
                                                    class="secondary-button"
                                                    type="button"
                                                    disabled=move || inspecting_id.get().as_deref() == Some(btn_pub_id.as_str())
                                                    on:click=on_inspect
                                                >
                                                    {move || if inspecting_id.get().as_deref() == Some(label_pub_id.as_str()) {
                                                        "Loading…"
                                                    } else {
                                                        "Inspect publication"
                                                    }}
                                                </button>
                                            </article>
                                        }
                                    }).collect_view()}
                                </div>
                            }.into_any(),
                            Err(detail) => view! { <InlineError detail=detail.clone()/> }.into_any(),
                        }
                    })
                }}
            </Suspense>
        </section>
    }
}

#[component]
fn PublicationSession(
    client: ApiClient,
    publication: RwSignal<Option<aos_hub_api::RegistryPublication>>,
    value: aos_hub_api::RegistryPublication,
) -> impl IntoView {
    view! {
        <section class="panel resource-panel">
            <div class="section-heading">
                <div><p class="section-kicker">"Placement-aware transaction"</p><h2>{value.generation.clone()}</h2><code>{value.publication_id.clone()}</code></div>
                <StatusBadge state=value.state.clone() positive=value.state == "ready"/>
            </div>
            <div class="resource-identity">
                <div><span>"Manifest digest"</span><HashValue value=value.manifest_digest.clone()/></div>
                <div><span>"Refs digest"</span><HashValue value=value.refs_digest.clone()/></div>
                <div><span>"Default commit"</span>{if value.default_commit.is_empty() { view! { <span>"none"</span> }.into_any() } else { view! { <HashValue value=value.default_commit.clone()/> }.into_any() }}</div>
                <div><span>"Parent publication"</span><code>{display_or(&value.parent_publication_id, "none")}</code></div>
            </div>
            <h3>"Required placements"</h3>
            <div class="compact-list">
                {value.placements.iter().cloned().map(|placement| view! {
                    <div class="compact-list-row"><strong>{placement.name}</strong><StatusBadge state=placement.state.clone() positive=!placement.required || placement.state == "ready"/></div>
                }).collect_view()}
            </div>
            <h3>"Declared objects"</h3>
            <p>"Choose the exact file for each path. The Hub verifies declared size and SHA-256 on every required placement. Mutable pointers remain blocked until immutable objects complete."</p>
            <div class="binding-list">
                {value.objects.iter().cloned().map(|object| view! {
                    <PublicationObjectUpload client=client.clone() publication=publication owner=value.clone() object=object/>
                }).collect_view()}
            </div>
            <PublicationLifecycle client=client publication=publication value=value/>
        </section>
    }
}

#[component]
fn PublicationObjectUpload(
    client: ApiClient,
    publication: RwSignal<Option<aos_hub_api::RegistryPublication>>,
    owner: aos_hub_api::RegistryPublication,
    object: aos_hub_api::RegistryPublicationObject,
) -> impl IntoView {
    let status = RwSignal::new(None::<String>);
    let progress = RwSignal::new(None::<crate::workflows::cache_objects::direct::UploadProgress>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let expected_size = object.byte_size;
    let upload_available = publication_object_upload_available(&owner, &object);
    let selected_object = object.clone();
    let on_file = move |event: Event| {
        let input = event_target::<leptos::web_sys::HtmlInputElement>(&event);
        let file = input.files().and_then(|files| files.get(0));
        // Clear the native input so re-selecting the same file to resume fires change.
        input.set_value("");
        let Some(file) = file else {
            return;
        };
        if file.size() != expected_size as f64 {
            error.set(Some(format!(
                "Selected file has {} bytes; the manifest requires {expected_size}",
                file.size()
            )));
            return;
        }
        let client = client.clone();
        let object = selected_object.clone();
        let owner = owner.clone();
        error.set(None);
        status.set(None);
        progress.set(None);
        busy.set(true);
        spawn_local(async move {
            match direct::upload(&client, &owner, &object, file, Some(progress)).await {
                Ok(value) => {
                    publication.set(Some(value));
                    status.set(Some("Verified on every required placement".to_string()));
                }
                Err(failure) => error.set(Some(failure.to_string())),
            }
            progress.set(None);
            busy.set(false);
        });
    };

    view! {
        <article class="revision-card">
            <div class="compact-list-row">
                <div><strong>{object.path}</strong><HashValue value=object.sha256/></div>
                <StatusBadge state=object.kind.clone() positive=object.kind == "immutable"/>
            </div>
            <div class="resource-identity">
                <div><span>"Size"</span><strong>{format_bytes(object.byte_size.max(0) as u64)}</strong></div>
                <div><span>"Media type"</span><code>{object.media_type}</code></div>
                <div><span>"Object ID"</span><strong>{object.object_id}</strong></div>
                <div><span>"Verification"</span><StatusBadge state=if object.verified { "verified".to_string() } else { "pending".to_string() } positive=object.verified/></div>
            </div>
            <input type="file" disabled=move || !upload_available || busy.get() on:change=on_file/>
            {(object.kind == "mutable_pointer").then(|| view! { <p class="muted">"Upload mutable pointers after every immutable object is verified. Uploading the first pointer advances the publication to writing_pointers."</p> })}
            {move || progress.get().map(|current| {
                let percent = current.percent();
                view! {
                    <div class="upload-progress" role="status" aria-live="polite">
                        <p class="field-note">
                            {format!(
                                "{}: {} / {} parts · {} / {} ({}%)",
                                current.phase,
                                current.parts_completed,
                                current.parts_total,
                                format_bytes(current.bytes_uploaded),
                                format_bytes(current.bytes_total),
                                percent,
                            )}
                        </p>
                        <progress value=percent.to_string() max="100"></progress>
                    </div>
                }
            })}
            {move || status.get().map(|value| view! { <StatusBadge state=value positive=true/> })}
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
        </article>
    }
}

#[component]
fn PublicationLifecycle(
    client: ApiClient,
    publication: RwSignal<Option<aos_hub_api::RegistryPublication>>,
    value: aos_hub_api::RegistryPublication,
) -> impl IntoView {
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let confirming_abort = RwSignal::new(false);
    let can_commit = publication_can_commit(&value);
    let can_abort = publication_can_abort(&value.state);
    let is_writing_pointers = value.state == "writing_pointers";
    let commit_client = client.clone();
    let commit_id = value.publication_id.clone();
    let on_commit = move |_| {
        let client = commit_client.clone();
        let publication_id = commit_id.clone();
        error.set(None);
        confirming_abort.set(false);
        busy.set(true);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::RegistryPublication>(
                    aos_hub_api::PUBLISH_SERVICE_COMMIT_REGISTRY_PUBLICATION_PATH,
                    &aos_hub_api::CommitRegistryPublicationRequest { publication_id },
                )
                .await
            {
                Ok(response) => publication.set(Some(response)),
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    };
    let abort_id = value.publication_id;
    let on_abort = move |_| {
        let client = client.clone();
        let publication_id = abort_id.clone();
        error.set(None);
        confirming_abort.set(false);
        busy.set(true);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::RegistryPublication>(
                    aos_hub_api::PUBLISH_SERVICE_ABORT_REGISTRY_PUBLICATION_PATH,
                    &aos_hub_api::AbortRegistryPublicationRequest { publication_id },
                )
                .await
            {
                Ok(response) => publication.set(Some(response)),
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    };
    view! {
        <div class="form-actions">
            <button class="button" type="button" disabled=move || busy.get() || !can_commit on:click=on_commit>"Commit verified publication"</button>
            {move || if confirming_abort.get() {
                view! {
                    <button class="danger-button" type="button" disabled=move || busy.get() on:click=on_abort.clone()>"Confirm abort"</button>
                    <button class="secondary-button" type="button" disabled=move || busy.get() on:click=move |_| confirming_abort.set(false)>"Keep publication"</button>
                }.into_any()
            } else {
                view! {
                    <button class="danger-button" type="button" disabled=move || busy.get() || !can_abort on:click=move |_| confirming_abort.set(true)>"Abort publication"</button>
                }.into_any()
            }}
        </div>
        {move || confirming_abort.get().then(|| view! {
            <p class="warning-list" role="alert">
                {if is_writing_pointers {
                    "This publication is already writing mutable pointers. Aborting discards the transaction and requires starting or resuming publication recovery."
                } else {
                    "Confirm aborting this publication session. Incomplete work will be marked failed."
                }}
            </p>
        })}
        {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
    }
}
