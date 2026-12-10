//! Cache object search, exact metadata, and closure inspection.
//!
//! Logical object metadata is distinct from physical placement inventory. This
//! workflow shows NAR identity and recursively resolved closure presence without
//! implying that one successful placement represents every route.

use std::{cell::RefCell, rc::Rc};

use crate::cache_models::object_signature_badge;
use crate::formatting::{display_or, format_bytes, format_utc_timestamp};
use crate::mutation::spawn_workflow_task as spawn_local;
use futures::{channel::oneshot, future::AbortHandle};
use leptos::ev::{Event, MouseEvent, SubmitEvent};
use leptos::prelude::*;

use crate::cache_upload_lifecycle_model::run_owned;
use crate::components::{HashValue, HelpTooltip, InlineError, StatusBadge};
use crate::transport::ApiClient;

pub(crate) mod direct;

const SEARCH_PAGE_SIZE: u32 = 50;

/// Renders cache search and exact object/closure inspection.
#[component]
pub(super) fn CacheObjects(client: ApiClient, cache_id: String) -> impl IntoView {
    let can_upload = client.allows("registry.configure");
    let selected_hash = RwSignal::new(None::<String>);
    let on_inspect = Callback::new(move |hash: String| {
        selected_hash.set(Some(hash));
    });
    view! {
        <div class="workflow-stack">
            <ObjectSearch client=client.clone() cache_id=cache_id.clone() on_inspect=on_inspect/>
            <ObjectInspector client=client.clone() cache_id=cache_id.clone() selected_hash=selected_hash/>
            {can_upload.then(|| view! {
                <details class="panel editor-panel">
                    <summary>"Upload a cache object"</summary>
                    <p class="section-kicker">"Advanced producer operation"</p>
                    <p>
                        "Use this only when producing an exact cache path. Search and inspect objects above before writing new content."
                    </p>
                    <ObjectUpload client=client.clone() cache_id=cache_id.clone()/>
                </details>
            })}
        </div>
    }
}

struct OwnedTransfer {
    cache_id: String,
    path: String,
    cancellation: AbortHandle,
    stopped: oneshot::Receiver<()>,
}

#[derive(Default)]
struct LocalTransfers {
    running: Option<OwnedTransfer>,
    stop_unknown: bool,
}

#[derive(Clone, Copy)]
enum UploadAction {
    Pause,
    Inspect,
    Abort,
    NewRun,
}

// The acknowledgement follows owned future drop; it says nothing about other
// tabs or an already dispatched remote request.
async fn pause_owned(
    transfer: &Rc<RefCell<LocalTransfers>>,
    cache_id: &str,
    path: &str,
) -> Result<(), String> {
    if transfer.borrow().stop_unknown {
        return Err(
            "Local stop is unconfirmed. Reload this page before checking the saved original".into(),
        );
    }
    let owned = transfer.borrow_mut().running.take();
    if let Some(owned) = owned {
        if owned.cache_id != cache_id || owned.path != path {
            transfer.borrow_mut().running = Some(owned);
            return Err("Another selected upload is still running".into());
        }
        transfer.borrow_mut().stop_unknown = true;
        owned.cancellation.abort();
        owned.stopped.await.map_err(|_| {
            "Local stop could not be confirmed. Original progress remains saved".to_string()
        })?;
        transfer.borrow_mut().stop_unknown = false;
    }
    Ok(())
}

#[component]
fn ObjectUpload(client: ApiClient, cache_id: String) -> impl IntoView {
    let path = RwSignal::new(String::new());
    let status = RwSignal::new(None::<String>);
    let status_positive = RwSignal::new(false);
    let original_source = RwSignal::new(None::<(String, u64)>);
    let progress = RwSignal::new(None::<direct::UploadProgress>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let action_busy = RwSignal::new(false);
    let can_start_new = RwSignal::new(false);
    let checkpoints_tick = RwSignal::new(0_u64);
    let checkpoints_cache = cache_id.clone();
    let saved_checkpoints = LocalResource::new(move || {
        let _ = checkpoints_tick.get();
        let cache_id = checkpoints_cache.clone();
        async move { load_saved_checkpoints(&cache_id).await }
    });
    let transfer = Rc::new(RefCell::new(LocalTransfers::default()));
    let upload_client = client.clone();
    let upload_cache = cache_id.clone();
    let upload_transfer = transfer.clone();

    let on_file = move |event: Event| {
        let input = event_target::<leptos::web_sys::HtmlInputElement>(&event);
        let file = input.files().and_then(|files| files.get(0));
        // Always clear the native input so choosing the exact same file again
        // to resume an interrupted upload fires the change event.
        input.set_value("");
        if busy.get_untracked() || action_busy.get_untracked() {
            return;
        }
        if upload_transfer.borrow().stop_unknown {
            error.set(Some(
                "Local stop is unconfirmed. Reload this page before checking the saved original"
                    .into(),
            ));
            return;
        }
        let Some(file) = file else {
            return;
        };
        let object_path = path.get_untracked().trim().to_string();
        if object_path.is_empty() {
            error.set(Some("Cache-relative object path is required".to_string()));
            return;
        }

        let client = upload_client.clone();
        let cache_id = upload_cache.clone();
        let transfer = upload_transfer.clone();
        let (cancellation, registration) = AbortHandle::new_pair();
        let (stopped, acknowledged) = oneshot::channel();
        transfer.borrow_mut().running = Some(OwnedTransfer {
            cache_id: cache_id.clone(),
            path: object_path.clone(),
            cancellation,
            stopped: acknowledged,
        });

        status.set(None);
        original_source.set(None);
        status_positive.set(false);
        progress.set(None);
        error.set(None);
        can_start_new.set(false);
        busy.set(true);
        spawn_local(async move {
            let result = run_owned(
                upload_cache_file(client, cache_id, object_path, file, progress),
                registration,
                stopped,
            )
            .await;
            transfer.borrow_mut().running.take();
            progress.set(None);
            match result {
                Ok(Ok(detail)) => {
                    status_positive.set(true);
                    status.set(Some(detail));
                }
                Ok(Err(detail)) => error.set(Some(detail)),
                Err(_) => status.set(Some(
                    "This window's transfer paused. Check the saved original before continuing"
                        .into(),
                )),
            }
            checkpoints_tick.update(|tick| *tick = tick.wrapping_add(1));
            busy.set(false);
        });
    };

    let action = move |action: UploadAction| {
        let client = client.clone();
        let cache_id = cache_id.clone();
        let transfer = transfer.clone();
        move |_: MouseEvent| {
            if action_busy.get_untracked()
                || (matches!(action, UploadAction::Inspect) && busy.get_untracked())
            {
                return;
            }

            let object_path = path.get_untracked().trim().to_string();
            if object_path.is_empty() {
                error.set(Some("Cache-relative object path is required".into()));
                return;
            }

            let client = client.clone();
            let cache_id = cache_id.clone();
            let transfer = transfer.clone();
            action_busy.set(true);
            status_positive.set(false);
            error.set(None);
            can_start_new.set(false);

            spawn_local(async move {
                let result: Result<direct::lifecycle::Observation, String> = async {
                    match action {
                        UploadAction::Pause => {
                            pause_owned(&transfer, &cache_id, &object_path).await?;
                            Ok(direct::lifecycle::Observation {
                                message: "This window's transfer stopped. Check the original upload before continuing".into(),
                                can_start_new: false,
                                source: None,
                            })
                        }
                        UploadAction::Inspect => {
                            direct::lifecycle::inspect(client, cache_id, object_path).await
                        }
                        UploadAction::Abort => {
                            pause_owned(&transfer, &cache_id, &object_path).await?;
                            direct::lifecycle::abort(client, cache_id, object_path).await
                        }
                        UploadAction::NewRun => {
                            pause_owned(&transfer, &cache_id, &object_path).await?;
                            direct::lifecycle::start_new(client, cache_id, object_path).await?;
                            Ok(direct::lifecycle::Observation {
                                message: "Old history was kept. Choose a file to start a new upload".into(),
                                can_start_new: false,
                                source: None,
                            })
                        }
                    }
                }
                .await;

                match result {
                    Ok(observation) => {
                        original_source.set(observation.source);
                        status.set(Some(observation.message));
                        can_start_new.set(observation.can_start_new);
                        status_positive.set(observation.can_start_new);
                    }
                    Err(detail) => error.set(Some(detail)),
                }
                checkpoints_tick.update(|tick| *tick = tick.wrapping_add(1));
                action_busy.set(false);
            });
        }
    };

    let on_pause = action(UploadAction::Pause);
    let on_inspect = action(UploadAction::Inspect);
    let on_abort = action(UploadAction::Abort);
    let on_new = action(UploadAction::NewRun);

    view! {
        <div class="editor-form">
            <label>
                <span>"Cache-relative path"</span>
                <input
                    required
                    placeholder="nar/<hash>.nar.zst or <store-hash>.narinfo"
                    disabled=move || busy.get() || action_busy.get()
                    prop:value=move || path.get()
                    on:input=move |event| {
                        path.set(event_target_value(&event));
                        can_start_new.set(false);
                        original_source.set(None);
                        status.set(None);
                        error.set(None);
                        status_positive.set(false);
                    }
                />
            </label>
            <label>
                <span>"Exact object bytes"</span>
                <input
                    type="file"
                    disabled=move || busy.get() || action_busy.get()
                    on:change=on_file
                />
            </label>
        </div>
        <p class="field-note">
            "Choose the same original file to resume saved progress. Pause affects this window only; stopping the original upload requires the Hub's confirmation."
        </p>
        <div class="form-actions">
            <button
                class="secondary-button"
                type="button"
                disabled=move || !busy.get() || action_busy.get()
                on:click=on_pause
            >
                "Pause transfer"
            </button>
            <button
                class="secondary-button"
                type="button"
                disabled=move || busy.get() || action_busy.get()
                on:click=on_inspect
            >
                "Check saved upload"
            </button>
            <button
                class="danger-button"
                type="button"
                disabled=move || action_busy.get()
                on:click=on_abort
            >
                "Stop original upload"
            </button>
            <button
                class="secondary-button"
                type="button"
                disabled=move || busy.get() || action_busy.get() || !can_start_new.get()
                on:click=on_new
            >
                "Start a new upload"
            </button>
        </div>
        {move || progress.get().map(|current| {
            let percent = current.percent();
            view! {
                <div class="upload-progress" role="status" aria-live="polite">
                    <p class="field-note">
                        {format!(
                            "{}: {} / {} parts · {} / {} bytes ({}%)",
                            current.phase,
                            current.parts_completed,
                            current.parts_total,
                            current.bytes_uploaded,
                            current.bytes_total,
                            percent,
                        )}
                    </p>
                    <progress value=percent.to_string() max="100"></progress>
                </div>
            }
        })}
        {move || original_source.get().map(|(sha256, byte_size)| view! {
            <p class="field-note">
                "Saved original: "<HashValue value=sha256/>" · "{byte_size}" bytes"
            </p>
        })}
        {move || status.get().map(|value| view! {
            <StatusBadge state=value positive=status_positive.get()/>
        })}
        {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
        <Suspense fallback=|| ()>
            {move || Suspend::new(async move {
                match saved_checkpoints.await.as_ref() {
                    Ok(items) if !items.is_empty() => view! {
                        <div class="subworkflow">
                            <div class="section-heading">
                                <h4>"Saved uploads in this browser"</h4>
                                <button
                                    class="table-action"
                                    type="button"
                                    disabled=move || busy.get() || action_busy.get()
                                    on:click=move |_| checkpoints_tick.update(|tick| *tick = tick.wrapping_add(1))
                                >
                                    "Refresh"
                                </button>
                            </div>
                            <p class="field-note">
                                "Select a saved checkpoint to populate its cache-relative path, then check, resume with the original file, or stop it."
                            </p>
                            <div class="compact-list">
                                {items.iter().cloned().map(|item| {
                                    let select_path = item.path.clone();
                                    let positive = item.state == "committed";
                                    view! {
                                        <div class="compact-list-row">
                                            <div>
                                                <code>{item.path}</code>
                                                <HashValue value=item.sha256/>
                                                <span>{format!("{} bytes", item.byte_size)}</span>
                                            </div>
                                            <div class="form-actions">
                                                <StatusBadge state=item.state positive=positive/>
                                                <button
                                                    class="table-action"
                                                    type="button"
                                                    disabled=move || busy.get() || action_busy.get()
                                                    on:click=move |_| {
                                                        path.set(select_path.clone());
                                                        can_start_new.set(false);
                                                        original_source.set(None);
                                                        status.set(None);
                                                        error.set(None);
                                                        status_positive.set(false);
                                                    }
                                                >
                                                    "Use path"
                                                </button>
                                            </div>
                                        </div>
                                    }
                                }).collect_view()}
                            </div>
                        </div>
                    }.into_any(),
                    _ => ().into_any(),
                }
            })}
        </Suspense>
    }
}

#[derive(Clone)]
struct SavedCacheCheckpoint {
    path: String,
    sha256: String,
    byte_size: u64,
    state: String,
}

async fn load_saved_checkpoints(cache_id: &str) -> Result<Vec<SavedCacheCheckpoint>, String> {
    let checkpoint = direct::checkpoint::Checkpoint::open().await?;
    let heads = checkpoint.list_active_cache_heads(cache_id).await?;
    Ok(heads
        .into_iter()
        .filter_map(|head| {
            let aos_hub_api::direct_upload::DirectUploadTarget::CacheObject { path, .. } =
                head.intent.target
            else {
                return None;
            };
            let state = head
                .session
                .as_ref()
                .map(|session| format!("{:?}", session.state).to_lowercase())
                .unwrap_or_else(|| "pending".to_string());
            Some(SavedCacheCheckpoint {
                path,
                sha256: head.intent.expected_sha256,
                byte_size: head.intent.byte_size.get(),
                state,
            })
        })
        .collect())
}

async fn upload_cache_file(
    client: ApiClient,
    cache_id: String,
    path: String,
    file: leptos::web_sys::File,
    progress: RwSignal<Option<direct::UploadProgress>>,
) -> Result<String, String> {
    let target = aos_hub_api::direct_upload::DirectCapabilitiesTarget::Cache {
        cache_id: cache_id.clone(),
    };
    let capabilities = client.discover_upload(&target).await.map_err(|_| {
        "Authenticated upload discovery failed; no file bytes were sent".to_string()
    })?;
    if let Some(capabilities) = capabilities {
        return direct::upload(client, capabilities, path, file, Some(progress)).await;
    }
    // Positive legacy policy is rechecked for each actual captured upload token;
    // shared session refresh cannot switch this body path to a required actor.
    let client = client.for_legacy_upload();
    let raw_size = file.size();
    if !raw_size.is_finite() || raw_size < 0.0 {
        return Err("the selected file reported an invalid byte length".to_string());
    }
    let byte_size = raw_size as u64;
    let admission = client
        .call::<_, aos_hub_api::CreateCacheObjectUploadsResponse>(
            aos_hub_api::BINARY_CACHE_SERVICE_CREATE_CACHE_OBJECT_UPLOADS_PATH,
            &aos_hub_api::CreateCacheObjectUploadsRequest {
                cache_id: cache_id.clone(),
                path: path.clone(),
                paths: Vec::new(),
                size: byte_size,
                sizes: Vec::new(),
                delivery_url: String::new(),
            },
        )
        .await
        .map_err(|failure| failure.to_string())?;
    if !admission.upload_url.is_empty() {
        progress.set(Some(direct::UploadProgress {
            phase: "Uploading object".to_string(),
            parts_completed: 0,
            parts_total: 1,
            bytes_uploaded: 0,
            bytes_total: byte_size,
        }));
        let body = file
            .slice()
            .map_err(|_| "the browser could not read the selected file".to_string())?;
        client
            .put_cache_object(&admission.upload_url, &body)
            .await
            .map_err(|failure| failure.to_string())?;
        progress.set(Some(direct::UploadProgress {
            phase: "Uploaded object".to_string(),
            parts_completed: 1,
            parts_total: 1,
            bytes_uploaded: byte_size,
            bytes_total: byte_size,
        }));
        return Ok(format!("Uploaded {}", format_bytes(byte_size)));
    }

    if byte_size == 0 {
        return Err(
            "Zero-byte files cannot use legacy multipart upload; select a non-empty file or enable direct upload."
                .to_string(),
        );
    }

    upload_cache_file_multipart(client, cache_id, path, file, byte_size, progress).await
}

async fn upload_cache_file_multipart(
    client: ApiClient,
    cache_id: String,
    path: String,
    file: leptos::web_sys::File,
    byte_size: u64,
    progress: RwSignal<Option<direct::UploadProgress>>,
) -> Result<String, String> {
    let upload = client
        .call::<_, aos_hub_api::BeginCacheMultipartUploadResponse>(
            aos_hub_api::BINARY_CACHE_SERVICE_BEGIN_CACHE_MULTIPART_UPLOAD_PATH,
            &aos_hub_api::BeginCacheMultipartUploadRequest {
                cache_id,
                delivery_url: String::new(),
                path,
                byte_size,
                sha256: String::new(),
            },
        )
        .await
        .map_err(|failure| failure.to_string())?;
    if upload.upload_id.is_empty() || upload.part_size == 0 || upload.part_upload_url.is_empty() {
        return Err("the Hub returned an incomplete multipart upload".to_string());
    }

    let result = upload_cache_parts(&client, &file, byte_size, &upload, progress).await;
    let parts = match result {
        Ok(parts) => parts,
        Err(detail) => {
            let _ = client
                .call::<_, aos_hub_api::CacheMultipartUploadResponse>(
                    aos_hub_api::BINARY_CACHE_SERVICE_ABORT_CACHE_MULTIPART_UPLOAD_PATH,
                    &aos_hub_api::AbortCacheMultipartUploadRequest {
                        upload_id: upload.upload_id.clone(),
                    },
                )
                .await;
            return Err(detail);
        }
    };
    client
        .call::<_, aos_hub_api::CacheMultipartUploadResponse>(
            aos_hub_api::BINARY_CACHE_SERVICE_COMPLETE_CACHE_MULTIPART_UPLOAD_PATH,
            &aos_hub_api::CompleteCacheMultipartUploadRequest {
                upload_id: upload.upload_id,
                parts,
            },
        )
        .await
        .map_err(|failure| failure.to_string())?;
    Ok(format!("Uploaded {byte_size} bytes in verified parts"))
}

async fn upload_cache_parts(
    client: &ApiClient,
    file: &leptos::web_sys::File,
    byte_size: u64,
    upload: &aos_hub_api::BeginCacheMultipartUploadResponse,
    progress: RwSignal<Option<direct::UploadProgress>>,
) -> Result<Vec<aos_hub_api::CacheMultipartPart>, String> {
    let total_parts = byte_size.div_ceil(upload.part_size).max(1) as u32;
    progress.set(Some(direct::UploadProgress {
        phase: "Uploading parts".to_string(),
        parts_completed: 0,
        parts_total: total_parts,
        bytes_uploaded: 0,
        bytes_total: byte_size,
    }));
    let mut parts = Vec::new();
    let mut start = 0_u64;
    let mut part_number = 1_u32;
    while start < byte_size {
        let end = start.saturating_add(upload.part_size).min(byte_size);
        let body = file
            .slice_with_f64_and_f64(start as f64, end as f64)
            .map_err(|_| "the browser could not read a multipart file slice".to_string())?;
        let url = format!(
            "{}/{part_number}",
            upload.part_upload_url.trim_end_matches('/')
        );
        let part = client
            .put_cache_object(&url, &body)
            .await
            .map_err(|failure| failure.to_string())?
            .ok_or_else(|| "the Hub omitted the uploaded part receipt".to_string())?;
        if part.part_number != part_number || part.etag.is_empty() {
            return Err("the Hub returned an invalid uploaded part receipt".to_string());
        }
        parts.push(part);
        progress.set(Some(direct::UploadProgress {
            phase: "Uploading parts".to_string(),
            parts_completed: part_number,
            parts_total: total_parts,
            bytes_uploaded: end,
            bytes_total: byte_size,
        }));
        start = end;
        part_number = part_number
            .checked_add(1)
            .ok_or_else(|| "the selected file requires too many upload parts".to_string())?;
    }
    Ok(parts)
}

#[component]
fn ObjectSearch(
    client: ApiClient,
    cache_id: String,
    on_inspect: Callback<String>,
) -> impl IntoView {
    let query = RwSignal::new(String::new());
    let active_query = RwSignal::new(String::new());
    let objects = RwSignal::new(None::<Vec<aos_hub_api::CacheObject>>);
    let next_page_token = RwSignal::new(String::new());
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);

    let submit_client = client.clone();
    let submit_cache = cache_id.clone();
    let on_submit = move |event: SubmitEvent| {
        event.prevent_default();
        let client = submit_client.clone();
        let cache_id = submit_cache.clone();
        let search_query = query.get_untracked().trim().to_string();
        active_query.set(search_query.clone());
        error.set(None);
        objects.set(None);
        next_page_token.set(String::new());
        busy.set(true);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::SearchCacheResponse>(
                    aos_hub_api::BINARY_CACHE_SERVICE_SEARCH_CACHE_PATH,
                    &aos_hub_api::SearchCacheRequest {
                        cache_id,
                        query: search_query,
                        page_size: SEARCH_PAGE_SIZE,
                        page_token: String::new(),
                    },
                )
                .await
            {
                Ok(response) => {
                    next_page_token.set(response.next_page_token);
                    objects.set(Some(response.objects));
                }
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    };

    let on_load_more = Callback::new(move |()| {
        let token = next_page_token.get_untracked();
        if token.is_empty() || busy.get_untracked() {
            return;
        }
        let client = client.clone();
        let cache_id = cache_id.clone();
        let search_query = active_query.get_untracked();
        error.set(None);
        busy.set(true);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::SearchCacheResponse>(
                    aos_hub_api::BINARY_CACHE_SERVICE_SEARCH_CACHE_PATH,
                    &aos_hub_api::SearchCacheRequest {
                        cache_id,
                        query: search_query,
                        page_size: SEARCH_PAGE_SIZE,
                        page_token: token.clone(),
                    },
                )
                .await
            {
                Ok(response) => {
                    if response.next_page_token == token {
                        next_page_token.set(String::new());
                        error.set(Some(
                            "The Hub repeated a pagination cursor; stopped loading further pages."
                                .to_string(),
                        ));
                    } else {
                        next_page_token.set(response.next_page_token);
                        objects.update(|existing| {
                            existing
                                .get_or_insert_with(Vec::new)
                                .extend(response.objects);
                        });
                    }
                }
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    });

    view! {
        <section class="panel resource-panel">
            <div class="section-heading">
                <div>
                    <p class="section-kicker">"Logical Nix content"</p>
                    <h2>"Search objects"<HelpTooltip term="Search objects" summary="Search store hashes and names across the cache inventory one page at a time."/></h2>
                </div>
            </div>
            <p class="muted">"Cache objects are immutable and cannot be deleted individually. Manage retention rules and run Garbage Collection to reclaim unreferenced objects."</p>
            <form class="editor-form" on:submit=on_submit>
                <label>
                    <span>"Hash or store-name query"</span>
                    <input prop:value=move || query.get() on:input=move |event| query.set(event_target_value(&event))/>
                </label>
                <button class="secondary-button" type="submit" disabled=move || busy.get()>
                    {move || if busy.get() { "Searching…" } else { "Search cache" }}
                </button>
            </form>
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || objects.get().map(|objects| {
                let has_more = !next_page_token.get().is_empty();
                if objects.is_empty() {
                    view! { <p class="muted">"No matching cache objects."</p> }.into_any()
                } else {
                    view! {
                        <div class="binding-list">
                            {objects.into_iter().map(|object| view! {
                                <CacheObjectCard object=object on_inspect=on_inspect/>
                            }).collect_view()}
                        </div>
                        {has_more.then(|| view! {
                            <div class="form-actions">
                                <button
                                    class="secondary-button"
                                    type="button"
                                    disabled=move || busy.get()
                                    on:click=move |_| on_load_more.run(())
                                >
                                    {move || if busy.get() { "Loading…" } else { "Load more objects" }}
                                </button>
                            </div>
                        })}
                    }
                    .into_any()
                }
            })}
        </section>
    }
}

#[component]
fn CacheObjectCard(
    object: aos_hub_api::CacheObject,
    #[prop(optional)] on_inspect: Option<Callback<String>>,
) -> impl IntoView {
    let (sig_label, sig_positive) = object_signature_badge(&object.signature);
    let inspect_hash = object.store_hash.clone();
    let compression = display_or(&object.compression, "none");
    view! {
        <article class="revision-card">
            <div class="compact-list-row">
                <div>
                    <strong>{object.store_name}</strong>
                    <HashValue value=object.store_hash/>
                    <code>{compression}</code>
                </div>
                <div class="form-actions">
                    <StatusBadge state=sig_label.to_string() positive=sig_positive/>
                    {on_inspect.map(|callback| {
                        let hash = inspect_hash.clone();
                        view! {
                            <button
                                class="table-action"
                                type="button"
                                on:click=move |_| callback.run(hash.clone())
                            >
                                "Inspect closure"
                            </button>
                        }
                    })}
                </div>
            </div>
            <div class="resource-identity">
                <div><span>"NAR hash"</span><HashValue value=object.nar_hash/></div>
                <div><span>"NAR size"</span><strong>{format_bytes(object.nar_size)}</strong></div>
                <div><span>"File hash"</span><HashValue value=object.file_hash/></div>
                <div><span>"File size"</span><strong>{format_bytes(object.file_size)}</strong></div>
                <div><span>"References"</span><strong>{object.refs.len()}</strong></div>
                <div><span>"Uploaded"</span><strong>{format_utc_timestamp(object.uploaded_at, "unknown")}</strong></div>
            </div>
            <details>
                <summary>"Integrity and derivation metadata"</summary>
                <div class="compact-list">
                    <div class="compact-list-row"><span>"NAR URL"</span><code>{object.nar_url}</code></div>
                    <div class="compact-list-row"><span>"Deriver"</span><code>{display_or(&object.deriver, "none")}</code></div>
                    <div class="compact-list-row"><span>"Content address"</span><code>{display_or(&object.content_address, "none")}</code></div>
                    <div class="compact-list-row"><span>"Signature"</span><code>{display_or(&object.signature, "unsigned")}</code></div>
                    {object.refs.into_iter().map(|reference| view! { <code>{reference}</code> }).collect_view()}
                </div>
            </details>
        </article>
    }
}

#[component]
fn ObjectInspector(
    client: ApiClient,
    cache_id: String,
    selected_hash: RwSignal<Option<String>>,
) -> impl IntoView {
    let store_hash = RwSignal::new(String::new());
    let object = RwSignal::new(None::<aos_hub_api::CacheObject>);
    let not_found = RwSignal::new(None::<String>);
    let closure = RwSignal::new(None::<aos_hub_api::CacheClosureResponse>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);

    let load_object = Callback::new(move |raw_hash: String| {
        let hash = raw_hash.trim().to_string();
        if hash.is_empty() {
            error.set(Some("Store hash is required".to_string()));
            return;
        }
        let client = client.clone();
        let cache_id = cache_id.clone();
        error.set(None);
        not_found.set(None);
        object.set(None);
        closure.set(None);
        busy.set(true);
        spawn_local(async move {
            let exact = client
                .call::<_, aos_hub_api::GetCacheObjectResponse>(
                    aos_hub_api::BINARY_CACHE_SERVICE_GET_CACHE_OBJECT_PATH,
                    &aos_hub_api::GetCacheObjectRequest {
                        cache_id: cache_id.clone(),
                        store_hash: hash.clone(),
                    },
                )
                .await;
            match exact {
                Ok(response) => match response.object {
                    Some(found) => object.set(Some(found)),
                    None => {
                        not_found.set(Some(hash));
                        busy.set(false);
                        return;
                    }
                },
                Err(failure) => {
                    error.set(Some(failure.to_string()));
                    busy.set(false);
                    return;
                }
            }
            match client
                .call::<_, aos_hub_api::CacheClosureResponse>(
                    aos_hub_api::BINARY_CACHE_SERVICE_CACHE_CLOSURE_PATH,
                    &aos_hub_api::CacheClosureRequest {
                        cache_id,
                        store_hash: hash,
                    },
                )
                .await
            {
                Ok(response) => closure.set(Some(response)),
                Err(failure) => error.set(Some(failure.to_string())),
            }
            busy.set(false);
        });
    });

    Effect::new(move || {
        if let Some(hash) = selected_hash.get() {
            store_hash.set(hash.clone());
            load_object.run(hash);
        }
    });

    let on_submit = move |event: SubmitEvent| {
        event.prevent_default();
        load_object.run(store_hash.get_untracked());
    };

    view! {
        <section class="panel resource-panel">
            <div class="section-heading"><div><p class="section-kicker">"Exact recursive view"</p><h2>"Inspect object and closure"</h2></div></div>
            <form class="editor-form" on:submit=on_submit>
                <label><span>"Store hash"</span><input required prop:value=move || store_hash.get() on:input=move |event| store_hash.set(event_target_value(&event))/></label>
                <button class="secondary-button" type="submit" disabled=move || busy.get()>"Load object and closure"</button>
            </form>
            {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}
            {move || not_found.get().map(|missing_hash| view! {
                <div class="empty-state" role="status">
                    <h3>"Object not found"</h3>
                    <p>"No cache object with store hash "<code>{missing_hash}</code>" exists in this cache."</p>
                </div>
            })}
            {move || object.get().map(|object| view! { <CacheObjectCard object=object/> })}
            {move || closure.get().map(|closure| view! { <ClosureDetail closure=closure/> })}
        </section>
    }
}

#[component]
fn ClosureDetail(closure: aos_hub_api::CacheClosureResponse) -> impl IntoView {
    let missing = closure.nodes.iter().filter(|node| !node.present).count();
    view! {
        <article class="revision-card">
            <div class="compact-list-row">
                <strong>{format!("{} closure nodes · {}", closure.nodes.len(), format_bytes(closure.total_size))}</strong>
                <StatusBadge state=if missing == 0 { "complete" } else { "incomplete" }.to_string() positive=missing == 0/>
            </div>
            <div class="compact-list">
                {closure.nodes.into_iter().map(|node| view! {
                    <div class="compact-list-row">
                        <div><strong>{node.store_name}</strong><HashValue value=node.store_hash/></div>
                        <span>{format!("{} · {} refs", format_bytes(node.file_size), node.refs.len())}</span>
                        <StatusBadge state=if node.present { "present" } else { "missing" }.to_string() positive=node.present/>
                    </div>
                }).collect_view()}
            </div>
        </article>
    }
}
