//! Verified container-publication history, live inspection, and abort recovery.

use leptos::prelude::*;

use crate::components::{HashValue, InlineError, StatusBadge};
use crate::formatting::format_utc_timestamp;
use crate::mutation::{idempotency_key, scoped_workflow_tasks};
use crate::registry_models::{
    build_abort_container_publication_request, build_get_container_publication_request,
    container_publication_can_abort, container_publication_is_positive,
};
use crate::transport::ApiClient;

use super::display_or;

/// Renders complete publication transaction records for one repository, with
/// live inspection and confirmed abort recovery for incomplete transactions.
#[component]
pub(super) fn ContainerPublications(
    client: ApiClient,
    registry: String,
    repository: String,
) -> impl IntoView {
    let list_refresh = RwSignal::new(0_u64);
    let on_refresh = Callback::new(move |()| {
        list_refresh.update(|tick| *tick = tick.wrapping_add(1));
    });

    let list_client = client.clone();
    let list_registry = registry.clone();
    let publications = LocalResource::new(move || {
        let _tick = list_refresh.get();
        let client = list_client.clone();
        let registry = list_registry.clone();
        let repository = repository.clone();
        async move {
            client
                .collect_pages::<_, aos_hub_api::ListContainerPublicationsResponse, _, _, _>(
                    aos_hub_api::CONTAINER_SERVICE_LIST_CONTAINER_PUBLICATIONS_PATH,
                    move |page_token| aos_hub_api::ListContainerPublicationsRequest {
                        registry: registry.clone(),
                        repository: repository.clone(),
                        state: String::new(),
                        page_size: 100,
                        page_token,
                    },
                    |response| (response.publications, response.next_page_token),
                )
                .await
        }
    });

    view! {
        <section class="panel resource-panel">
            <div class="section-heading">
                <div>
                    <p class="section-kicker">"Verified admission transactions"</p>
                    <h2>"Publication history"</h2>
                </div>
            </div>
            <Suspense fallback=move || view! { <p class="loading-row">"Loading container publications…"</p> }>
                {move || {
                    let card_client = client.clone();
                    let card_registry = registry.clone();
                    Suspend::new(async move {
                        match publications.await.as_ref() {
                            Ok(values) if values.is_empty() => view! {
                                <p class="muted">"No container publications have been recorded."</p>
                            }
                            .into_any(),
                            Ok(values) => view! {
                                <div class="binding-list">
                                    {values
                                        .iter()
                                        .cloned()
                                        .map(|publication| view! {
                                            <PublicationCard
                                                client=card_client.clone()
                                                registry=card_registry.clone()
                                                publication=publication
                                                on_refresh=on_refresh
                                            />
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
                    })
                }}
            </Suspense>
        </section>
    }
}

#[component]
fn PublicationCard(
    client: ApiClient,
    registry: String,
    publication: aos_hub_api::ContainerPublication,
    on_refresh: Callback<()>,
) -> impl IntoView {
    let task_scope = scoped_workflow_tasks();
    let live = RwSignal::new(None::<aos_hub_api::ContainerPublication>);
    let inspect_busy = RwSignal::new(false);
    let abort_busy = RwSignal::new(false);
    let confirming_abort = RwSignal::new(false);
    let error = RwSignal::new(None::<String>);
    let status = RwSignal::new(None::<String>);
    let can_publish = client.allows("publish");

    let initial_pub = StoredValue::new(publication.clone());
    let inspect_client = client.clone();
    let inspect_registry = registry;
    let inspect_id = publication.publication_id.clone();
    let load_live = Callback::new(move |()| {
        let request = match build_get_container_publication_request(&inspect_registry, &inspect_id)
        {
            Ok(request) => request,
            Err(detail) => {
                error.set(Some(detail));
                return;
            }
        };
        let client = inspect_client.clone();
        error.set(None);
        status.set(None);
        inspect_busy.set(true);
        task_scope.spawn(async move {
            match client
                .call::<_, aos_hub_api::ContainerPublication>(
                    aos_hub_api::CONTAINER_SERVICE_GET_CONTAINER_PUBLICATION_PATH,
                    &request,
                )
                .await
            {
                Ok(record) => {
                    if !container_publication_can_abort(&record.state) {
                        confirming_abort.set(false);
                    }
                    live.set(Some(record));
                }
                Err(failure) => error.set(Some(failure.to_string())),
            }
            inspect_busy.set(false);
        });
    });

    let abort_client = client;
    let on_confirm_abort = Callback::new(move |()| {
        let current = live
            .get_untracked()
            .unwrap_or_else(|| initial_pub.get_value());
        let key = idempotency_key("container-pub-abort");
        let request = match build_abort_container_publication_request(&current, &key) {
            Ok(request) => request,
            Err(detail) => {
                confirming_abort.set(false);
                error.set(Some(detail));
                return;
            }
        };
        let client = abort_client.clone();
        error.set(None);
        status.set(None);
        confirming_abort.set(false);
        abort_busy.set(true);
        task_scope.spawn(async move {
            match client
                .call::<_, aos_hub_api::ContainerPublication>(
                    aos_hub_api::CONTAINER_SERVICE_ABORT_CONTAINER_PUBLICATION_PATH,
                    &request,
                )
                .await
            {
                Ok(aborted) => {
                    live.set(Some(aborted));
                    status.set(Some(
                        "Publication aborted and reserved quota released.".to_string(),
                    ));
                    on_refresh.run(());
                }
                Err(failure) => error.set(Some(failure.to_string())),
            }
            abort_busy.set(false);
        });
    });

    let positive = container_publication_is_positive(&publication.state);

    view! {
        <details class="binding-card">
            <summary>
                <div>
                    <span class="resource-kind">{display_or(&publication.source_kind, "container")}</span>
                    <h3>{display_or(&publication.target_tag, "digest publication")}</h3>
                    <code>{publication.publication_id.clone()}</code>
                </div>
                <StatusBadge state=publication.state.clone() positive=positive/>
            </summary>
            <div class="binding-details">
                <div class="resource-identity">
                    <div><span>"Root digest"</span><HashValue value=publication.root_digest/></div>
                    <div><span>"Catalog"</span><HashValue value=publication.catalog_digest/></div>
                    <div><span>"Verified release root"</span><HashValue value=publication.verified_release_root/></div>
                    <div><span>"Topology"</span><HashValue value=publication.topology_digest/></div>
                    <div><span>"Placements"</span><strong>{publication.required_placement_count}</strong></div>
                    <div><span>"Version"</span><code>{publication.resource_version}</code></div>
                    <div><span>"Created"</span><strong>{format_utc_timestamp(publication.created_at, "unknown")}</strong></div>
                    <div><span>"Committed"</span><strong>{format_utc_timestamp(publication.committed_at, "not committed")}</strong></div>
                </div>

                <div class="form-actions">
                    <button
                        class="secondary-button"
                        type="button"
                        disabled=move || inspect_busy.get() || abort_busy.get()
                        on:click=move |_| load_live.run(())
                    >
                        {move || if inspect_busy.get() {
                            "Inspecting…"
                        } else if live.get().is_some() {
                            "Reload live record"
                        } else {
                            "Inspect publication"
                        }}
                    </button>
                    {move || {
                        let current_state = live
                            .get()
                            .map(|record| record.state)
                            .unwrap_or_else(|| initial_pub.get_value().state);
                        let abortable = can_publish && container_publication_can_abort(&current_state);
                        if !abortable {
                            return None;
                        }
                        if confirming_abort.get() {
                            Some(
                                view! {
                                    <button
                                        class="danger-button"
                                        type="button"
                                        disabled=move || abort_busy.get() || inspect_busy.get()
                                        on:click=move |_| on_confirm_abort.run(())
                                    >
                                        {move || if abort_busy.get() { "Aborting…" } else { "Confirm abort" }}
                                    </button>
                                    <button
                                        class="secondary-button"
                                        type="button"
                                        disabled=move || abort_busy.get()
                                        on:click=move |_| confirming_abort.set(false)
                                    >
                                        "Keep publication"
                                    </button>
                                }
                                .into_any(),
                            )
                        } else {
                            Some(
                                view! {
                                    <button
                                        class="danger-button"
                                        type="button"
                                        disabled=move || abort_busy.get() || inspect_busy.get()
                                        on:click=move |_| confirming_abort.set(true)
                                    >
                                        "Abort publication"
                                    </button>
                                }
                                .into_any(),
                            )
                        }
                    }}
                </div>

                {move || confirming_abort.get().then(|| view! {
                    <p class="warning-list" role="alert">
                        "Confirm aborting this preparing container publication. Active upload sessions will be cancelled and reserved quota will be released."
                    </p>
                })}
                {move || status.get().map(|detail| view! { <StatusBadge state=detail positive=true/> })}
                {move || error.get().map(|detail| view! { <InlineError detail=detail/> })}

                {move || live.get().map(|record| {
                    let live_positive = container_publication_is_positive(&record.state);
                    view! {
                        <div class="subworkflow">
                            <div class="compact-list-row">
                                <div>
                                    <strong>"Live publication record"</strong>
                                    <code>{record.publication_id.clone()}</code>
                                </div>
                                <StatusBadge state=record.state.clone() positive=live_positive/>
                            </div>
                            <div class="resource-identity">
                                <div><span>"Registry"</span><code>{record.registry}</code></div>
                                <div><span>"Repository"</span><code>{record.repository}</code></div>
                                <div><span>"Target tag"</span><strong>{display_or(&record.target_tag, "digest publication")}</strong></div>
                                <div><span>"Source kind"</span><strong>{display_or(&record.source_kind, "container")}</strong></div>
                                <div><span>"Root digest"</span><HashValue value=record.root_digest/></div>
                                <div><span>"Catalog digest"</span><HashValue value=record.catalog_digest/></div>
                                <div>
                                    <span>"Verified release root"</span>
                                    {if record.verified_release_root.is_empty() {
                                        view! { <strong>"none"</strong> }.into_any()
                                    } else {
                                        view! { <HashValue value=record.verified_release_root/> }.into_any()
                                    }}
                                </div>
                                <div><span>"Topology digest"</span><HashValue value=record.topology_digest/></div>
                                <div>
                                    <span>"Confirmation hash"</span>
                                    {if record.confirmation_hash.is_empty() {
                                        view! { <strong>"none"</strong> }.into_any()
                                    } else {
                                        view! { <HashValue value=record.confirmation_hash/> }.into_any()
                                    }}
                                </div>
                                <div><span>"Required placements"</span><strong>{record.required_placement_count}</strong></div>
                                <div><span>"Resource version"</span><code>{record.resource_version}</code></div>
                                <div><span>"Created"</span><strong>{format_utc_timestamp(record.created_at, "unknown")}</strong></div>
                                <div><span>"Expires"</span><strong>{format_utc_timestamp(record.expires_at, "none")}</strong></div>
                                <div><span>"Committed"</span><strong>{format_utc_timestamp(record.committed_at, "not committed")}</strong></div>
                            </div>
                            <div class="form-actions">
                                <button
                                    class="secondary-button"
                                    type="button"
                                    disabled=move || inspect_busy.get()
                                    on:click=move |_| live.set(None)
                                >
                                    "Close live record"
                                </button>
                            </div>
                        </div>
                    }
                })}
            </div>
        </details>
    }
}
