//! Binary-cache inventory, overview, editor, and danger workflows.

use leptos::ev::SubmitEvent;
use leptos::prelude::*;

use crate::app::{navigate, refresh};
use crate::components::{HelpTooltip, InlineError, ReviewedPlanCard, StatusBadge};
use crate::formatting::format_bytes;
use crate::mutation::{
    PendingPlan, idempotency_key, spawn_workflow_task as spawn_local, watch_draft,
};
use crate::transport::ApiClient;

use super::super::organization_scope::organization_authorization_scope;
use super::{
    EffectiveDelivery, TopologyDelete, VisibilityOptions, cache_inventory_path, cache_path,
};

#[component]
pub(super) fn OrganizationCacheInventory(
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
    let priority = RwSignal::new("40".to_string());
    let compression = RwSignal::new("zstd".to_string());
    let mass_query = RwSignal::new(false);
    let pending = RwSignal::new(None::<PendingPlan>);
    let error = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let draft_epoch = watch_draft(
        move || {
            let _ = cache_name.get();
            let _ = display_name.get();
            let _ = visibility.get();
            let _ = priority.get();
            let _ = compression.get();
            let _ = mass_query.get();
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
        let parsed_priority = match priority.get_untracked().trim().parse::<u32>() {
            Ok(value) => value,
            Err(_) => {
                error.set(Some("Nix priority must be an unsigned integer".into()));
                return;
            }
        };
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
                nix_priority: parsed_priority,
                compression: compression.get_untracked(),
                want_mass_query: mass_query.get_untracked(),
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
    view! { <div class="workflow-stack">{(!creation_only).then(|| view! { <section class="panel resource-panel"><div class="section-heading"><div><p class="section-kicker">"Reusable object stores"</p><div class="section-title"><h2>"Binary caches"</h2><HelpTooltip term="Binary caches" summary="Caches may stand alone or be shared by several registry consumer stacks and retention subscriptions."/></div></div>{can_create.then(|| view! { <a class="button" href=format!("/-/org/{organization}/caches/new")>"Create binary cache"</a> })}</div><Suspense fallback=move || view! { <p class="loading-row">"Loading caches…"</p> }>{move || { Suspend::new(async move { match inventory.await.as_ref() { Ok(caches) if caches.is_empty() => view! { <p class="muted">"No binary caches in this organization."</p> }.into_any(), Ok(caches) => view! { <div class="resource-grid">{caches.iter().cloned().map(|cache| { let href = cache_path(&cache.slug); let metric = if cache.object_count > 0 { format!("{} objects · {} placements", cache.object_count, cache.placement_count) } else { format!("{} placements", cache.placement_count) }; view! { <a class="resource-card" href=href><div><span class="resource-kind">{cache.visibility}</span><h3>{cache.name}</h3><code>{cache.slug}</code><p class="resource-metric">{metric}</p></div><span class="card-arrow">"→"</span></a> } }).collect_view()}</div> }.into_any(), Err(failure) => view! { <InlineError detail=failure.to_string()/> }.into_any() } }) }}</Suspense></section> })}
    {creation_only.then(|| view! { <section class="panel editor-panel"><h2>"Create binary cache"</h2><form class="editor-form compact-form" on:submit=on_plan><label><span>"Cache slug"</span><input required placeholder="build" prop:value=move || cache_name.get() on:input=move |event| cache_name.set(event_target_value(&event))/></label><label><span>"Display name"</span><input required prop:value=move || display_name.get() on:input=move |event| display_name.set(event_target_value(&event))/></label><label><span>"Visibility"</span><select prop:value=move || visibility.get() on:change=move |event| visibility.set(event_target_value(&event))><VisibilityOptions value=visibility/></select></label><label><span>"Client priority (optional)"</span><input type="number" min="0" prop:value=move || priority.get() on:input=move |event| priority.set(event_target_value(&event))/><small>"Lower numbers are preferred by Nix when several caches can serve an object (default 40)."</small></label><label><span>"Compression"</span><select prop:value=move || compression.get() on:change=move |event| compression.set(event_target_value(&event))><option value="zstd">"Zstandard"</option><option value="xz">"XZ"</option><option value="none">"None"</option></select></label><label class="checkbox-field"><input type="checkbox" prop:checked=move || mass_query.get() on:change=move |event| mass_query.set(event_target_checked(&event))/><span>"Allow clients to query the complete cache index (WantMassQuery)"</span></label><div class="form-actions"><a class="secondary-button" href=cancel_path>"Cancel"</a><button class="button" type="submit" disabled=move || busy.get()>"Review creation"</button></div></form>{move || error.get().map(|detail| view! { <InlineError detail=detail/> })}{move || pending.get().map(|reviewed| view! { <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/> })}</section> })}</div> }
}

#[component]
pub(super) fn CacheOverview(client: ApiClient, stable_id: String) -> impl IntoView {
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
    let can_read_delivery = client.allows("route.read");
    let can_read_placements = client.allows("placement.read");
    let can_manage_keys = client.allows("keys.manage");
    let apply_client = client;
    let destination = cache_path(&slug);
    let on_apply = Callback::new(move |()| {
        let Some(reviewed) = pending.get_untracked() else {
            return;
        };
        let client = apply_client.clone();
        busy.set(true);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::BinaryCacheResponse>(
                    aos_hub_api::BINARY_CACHE_SERVICE_UPDATE_BINARY_CACHE_PATH,
                    &reviewed.cache_apply(),
                )
                .await
            {
                Ok(_) => refresh(),
                Err(failure) => error.set(Some(failure.to_string())),
            };
            busy.set(false);
        });
    });
    view! { <div class="workflow-stack"><section class="panel effective-overview"><div class="section-heading"><div><p class="section-kicker">"Effective binary cache"</p><h2>{cache.name.clone()}</h2><p>"Client, storage, signing, and retention status for this cache."</p></div><StatusBadge state=if cache.signed { "signed".to_string() } else { "unsigned".to_string() } positive=cache.signed/></div><div class="resource-identity"><div><span>"Cache"</span><code>{cache.slug.clone()}</code></div><div><span>"Visibility"</span><strong>{cache.visibility.clone()}</strong></div><div><span>"Infrastructure owner"</span><code>{cache.owner_scope_key.clone()}</code></div><div><span>"Usage"</span><strong>{format_bytes(cache.used_bytes)}</strong></div><div><span>"Objects"</span><strong>{cache.object_count}</strong></div><div><span>"Placements"</span><strong>{cache.placement_count}</strong></div><div><span>"Retention roots"</span><strong>{cache.retention_root_count}</strong></div><div><span>"Compression"</span><strong>{cache.compression.clone()}</strong></div></div><EffectiveDelivery routes=topology.routes advertisements=topology.route_advertisements/><div class="overview-actions">{can_read_delivery.then(|| view! { <a class="button" href=format!("{destination}/delivery")>"View delivery"</a> })}{can_read_placements.then(|| view! { <a class="secondary-button" href=format!("{destination}/placements")>"View storage & replicas"</a> })}{can_manage_keys.then(|| view! { <a class="secondary-button" href=format!("{destination}/signing-keys")>"View signing keys"</a> })}<a class="secondary-button" href=format!("{destination}/retention")>"Retention policy"</a><a class="secondary-button" href=format!("{destination}/integrations")>"Registry integrations"</a><a class="secondary-button" href=format!("{destination}/objects")>"Inspect objects"</a><a class="secondary-button" href=format!("{destination}/garbage-collection")>"Garbage collection"</a></div></section><details class="panel advanced-controls"><summary>"Cache configuration"</summary>{if can_manage { view! { <form class="editor-form" on:submit=on_plan><label><span>"Display name"</span><input required prop:value=move || name.get() on:input=move |event| name.set(event_target_value(&event))/></label><label><span>"Visibility"</span><select prop:value=move || visibility.get() on:change=move |event| visibility.set(event_target_value(&event))><VisibilityOptions value=visibility/></select></label><label><span>"Client priority"</span><input type="number" min="0" prop:value=move || priority.get() on:input=move |event| priority.set(event_target_value(&event))/><small>"Lower numbers are preferred by Nix when several caches can serve an object."</small></label><label><span>"Compression"</span><select prop:value=move || compression.get() on:change=move |event| compression.set(event_target_value(&event))><option value="zstd">"Zstandard"</option><option value="xz">"XZ"</option><option value="none">"None"</option></select></label><label class="checkbox-field"><input type="checkbox" prop:checked=move || mass_query.get() on:change=move |event| mass_query.set(event_target_checked(&event))/><span>"Allow clients to query the complete cache index (WantMassQuery)"</span></label><div class="form-actions"><button class="button" type="submit" disabled=move || busy.get()>"Review update"</button></div></form> }.into_any() } else { view! { <p class="muted">"You have read-only access to this cache."</p> }.into_any() }}{move || error.get().map(|detail| view! { <InlineError detail=detail/> })}{move || pending.get().map(|reviewed| view! { <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/> })}</details></div> }
}

#[component]
pub(super) fn CacheDanger(client: ApiClient, stable_id: String) -> impl IntoView {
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
