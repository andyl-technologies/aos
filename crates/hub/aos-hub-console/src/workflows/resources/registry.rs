//! Registry inventory, overview, metadata/policy editor, and danger workflows.

use aos_hub_ui::ConsoleRoute;
use leptos::ev::SubmitEvent;
use leptos::prelude::*;

use crate::app::{navigate, refresh};
use crate::components::{HelpTooltip, InlineError, ReviewedPlanCard, StatusBadge};
use crate::mutation::{
    PendingPlan, idempotency_key, spawn_workflow_task as spawn_local, watch_draft,
};
use crate::transport::ApiClient;

use super::super::registry_delete::RegistryDelete;
use super::super::registry_metadata::RegistryMetadata;
use super::{EffectiveDelivery, VisibilityOptions};

#[component]
pub(super) fn RegistryInventory(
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
pub(super) fn RegistryOverview(client: ApiClient, slug: String) -> impl IntoView {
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
    let can_read_delivery = client.allows("route.read");
    let can_read_placements = client.allows("placement.read");
    let can_view_containers = ConsoleRoute::resolve(&containers_href)
        .is_some_and(|route| client.allows(route.page.navigation_permission()));
    let metadata_client = client.clone();
    let metadata_slug = slug.clone();
    let apply_client = client;
    let on_apply = Callback::new(move |()| {
        let Some(reviewed) = pending.get_untracked() else {
            return;
        };
        let client = apply_client.clone();
        busy.set(true);
        spawn_local(async move {
            match client
                .call::<_, aos_hub_api::RegistryResponse>(
                    aos_hub_api::REGISTRY_SERVICE_UPDATE_REGISTRY_PATH,
                    &reviewed.registry_apply(),
                )
                .await
            {
                Ok(_) => refresh(),
                Err(failure) => error.set(Some(failure.to_string())),
            };
            busy.set(false);
        });
    });
    view! { <div class="workflow-stack"><section class="panel effective-overview"><div class="section-heading"><div><p class="section-kicker">"Effective registry"</p><h2>{if registry.name.is_empty() { registry.slug.clone() } else { registry.name.clone() }}</h2><p>{if registry.description.is_empty() { "Registry publication and delivery status".to_string() } else { registry.description.clone() }}</p></div><StatusBadge state=registry.index_state.clone() positive=registry.index_state == "fresh"/></div><div class="resource-identity"><div><span>"Registry"</span><code>{slug.clone()}</code></div><div><span>"Visibility"</span><strong>{registry.visibility.clone()}</strong></div><div><span>"Infrastructure owner"</span><code>{registry.owner_scope_key.clone()}</code></div><div><span>"Consumer caches"</span><strong>{registry.consumer_cache_stack.len()}</strong></div><div><span>"Trust keys"</span><strong>{registry.trust_keys.len()}</strong></div><div><span>"Version"</span><code>{registry.resource_version.clone()}</code></div></div><EffectiveDelivery routes=topology.routes advertisements=topology.route_advertisements/>{(!registry.index_error.is_empty()).then(|| view! { <InlineError detail=registry.index_error.clone()/> })}<div class="overview-actions"><a class="secondary-button" href=format!("/{slug}/-/packages")>"Browse packages"</a><a class="secondary-button" href=format!("/{slug}/-/docs")>"Browse documentation"</a><a class="secondary-button" href=format!("/{slug}/-/images")>"Browse images"</a><a class="secondary-button" href=format!("/{slug}/-/channels")>"Browse channels"</a></div><div class="overview-actions">{can_publish.then(|| view! { <a class="button" href=format!("/{slug}/-/settings/staged-releases")>"Staged releases"</a> })}{can_read_delivery.then(|| view! { <a class="button" href=format!("/{slug}/-/settings/delivery")>"View delivery"</a> })}{can_read_placements.then(|| view! { <a class="secondary-button" href=format!("/{slug}/-/settings/placements")>"View storage & replicas"</a> })}<a class="secondary-button" href=format!("/{slug}/-/settings/caches")>"View binary caches"</a>{can_view_containers.then(|| view! { <a class="secondary-button" href=containers_href>"View containers"</a> })}</div></section><RegistryMetadata client=metadata_client slug=metadata_slug has_indexed_publication=has_indexed_publication/><details class="panel advanced-controls"><summary>"Edit registry policy"</summary>{if can_manage { view! { <form class="editor-form" on:submit=on_plan><label><span>"Visibility"</span><select prop:value=move || visibility.get() on:change=move |event| visibility.set(event_target_value(&event))><VisibilityOptions value=visibility/></select></label><label><span>"Crawler policy"</span><select prop:value=move || crawl_policy.get() on:change=move |event| crawl_policy.set(event_target_value(&event))><option value="allow_all">"Allow all"</option><option value="allow_no_ai">"Allow search; deny AI crawlers"</option><option value="deny_all">"Deny all"</option></select></label><fieldset class="full-field choice-field"><legend>"llms.txt"</legend><label class="choice-row"><input type="radio" name="llms-mode" value="automatic" prop:checked=move || llms_mode.get() == LlmsMode::Automatic on:change=move |_| llms_mode.set(LlmsMode::Automatic)/><span><strong>"Automatic"</strong>" — generated from the signed package and channel index."</span></label><label class="choice-row"><input type="radio" name="llms-mode" value="custom" prop:checked=move || llms_mode.get() == LlmsMode::Custom on:change=move |_| llms_mode.set(LlmsMode::Custom)/><span><strong>"Custom override"</strong>" — serve operator-authored Markdown verbatim."</span></label>{move || (llms_mode.get() == LlmsMode::Custom).then(|| view! { <label class="llms-custom"><span>"Custom Markdown"</span><textarea rows="8" required prop:value=move || llms.get() on:input=move |event| llms.set(event_target_value(&event))></textarea></label> })}{move || (visibility.get() == "public").then(|| view! { <p class="field-note">"Public document: "<a href=llms_url.clone() target="_blank">{llms_url.clone()}</a></p> })}</fieldset><label class="full-field"><span>"Pinned trust anchors"</span>
        <textarea rows="4" spellcheck="false" placeholder="key-name:Ed25519:base64-public-key"
            prop:value=move || trust_keys.get()
            on:input=move |event| trust_keys.set(event_target_value(&event))/>
        <small class="field-note">"One public key per line in name:Ed25519:base64 format. Removing a key changes which registry signatures are trusted."</small>
    </label><div class="form-actions"><button class="button" type="submit" disabled=move || busy.get()>"Review update"</button></div></form> }.into_any() } else { view! { <p class="muted">"You have read-only access to this registry."</p> }.into_any() }}{move || error.get().map(|detail| view! { <InlineError detail=detail/> })}{move || pending.get().map(|reviewed| view! { <ReviewedPlanCard plan=reviewed.plan applying=busy.get() on_apply=on_apply on_cancel=Callback::new(move |()| pending.set(None))/> })}</details></div> }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum LlmsMode {
    Automatic,
    Custom,
}

pub(super) fn llms_override(mode: LlmsMode, body: &str) -> Result<String, String> {
    match mode {
        LlmsMode::Automatic => Ok(String::new()),
        LlmsMode::Custom if body.trim().is_empty() => {
            Err("Enter a custom llms.txt body or select automatic generation".to_string())
        }
        LlmsMode::Custom => Ok(body.to_string()),
    }
}

#[component]
pub(super) fn RegistryDanger(client: ApiClient, slug: String) -> impl IntoView {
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
    view! { <Suspense fallback=move || view! { <p class="loading-row">"Loading deletion preconditions…"</p> }>{move || { let client = client.clone(); Suspend::new(async move { match resource.await.as_ref() { Ok(response) => match response.registry.clone() { Some(registry) => { let return_path = match registry.slug.split_once('/') { Some((org, _)) => format!("/-/org/{org}/registries"), None => "/".to_string() }; view! { <RegistryDelete client=client stable_id=registry.stable_id slug=registry.slug.clone() resource_version=registry.resource_version return_path=return_path/> }.into_any() }, None => view! { <InlineError detail="The Hub omitted the registry.".to_string()/> }.into_any() }, Err(failure) => view! { <InlineError detail=failure.to_string()/> }.into_any() } }) }}</Suspense> }
}
