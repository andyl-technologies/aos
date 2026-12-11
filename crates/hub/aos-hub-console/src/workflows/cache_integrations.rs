//! Cache-side registry integration discovery workflows.
//!
//! A cache remains independently owned even when it serves several registries.
//! This page shows those reverse relationships. Registry-owned ordering and
//! signing are edited by the consumer-cache stack workflow.

use leptos::prelude::*;

use crate::cache_models::{
    cache_cli_push_command, cache_settings_href, nix_substituter_hint, primary_cache_delivery_url,
    registry_settings_href, summarize_population_target, summarize_retention_subscription,
};
use crate::components::{CopyableCommand, HelpTooltip, InlineError, StatusBadge};
use crate::transport::ApiClient;
use aos_hub_ui::{ConsoleRoute, ConsoleScope};

use super::access_tokens::{AccessTokenSurface, AccessTokenWorkflow};
use super::cache_gc::CacheGcWorkflow;
use super::cache_integration_preview::CacheIntegrationPreview;
use super::cache_objects::CacheObjects;
use super::cache_population::CachePopulation;
use super::cache_retention::CacheRetentionWorkflow;
use super::cache_stack::RegistryCacheStack;
use super::operations::{OperationSurface, OperationsWorkflow};
use super::organization_activity::OrganizationActivity;
use super::registry_configuration::RegistryConfiguration;
use super::registry_containers::RegistryContainers;
use super::registry_mirror::RegistryMirrorWorkflow;
use super::registry_publication::RegistryPublicationWorkflow;
use super::registry_staging::RegistryStaging;
use super::resource_access::{ResourceAccessSurface, ResourceAccessWorkflow};
use super::signing_keys::{SigningKeyTarget, SigningKeyWorkflow};

/// Renders registry/cache integration pages and delegates unrelated routes.
#[component]
pub(super) fn CacheIntegrationWorkflow(route: ConsoleRoute, client: ApiClient) -> impl IntoView {
    match (&route.scope, route.page.key) {
        (ConsoleScope::Instance, "tokens") => view! {
            <AccessTokenWorkflow client=client surface=AccessTokenSurface::Instance/>
        }
        .into_any(),
        (ConsoleScope::Organization { slug }, "tokens") => view! {
            <AccessTokenWorkflow
                client=client
                surface=AccessTokenSurface::Organization(slug.clone())
            />
        }
        .into_any(),
        (ConsoleScope::Instance, "operations") => view! {
            <OperationsWorkflow client=client surface=OperationSurface::Instance/>
        }
        .into_any(),
        (ConsoleScope::Organization { slug }, "operations") => view! {
            <OperationsWorkflow
                client=client
                surface=OperationSurface::Organization(slug.clone())
            />
        }
        .into_any(),
        (ConsoleScope::Registry { path }, "operations") => view! {
            <OperationsWorkflow
                client=client
                surface=OperationSurface::Registry(path.clone())
            />
        }
        .into_any(),
        (ConsoleScope::Cache { path }, "operations") => view! {
            <OperationsWorkflow
                client=client
                surface=OperationSurface::Cache(path.clone())
            />
        }
        .into_any(),
        (ConsoleScope::Registry { path }, "caches") => view! {
            <RegistryCacheStack client=client registry_id=path.clone()/>
        }
        .into_any(),
        (ConsoleScope::Registry { path }, "access") => view! {
            <ResourceAccessWorkflow
                client=client
                surface=ResourceAccessSurface::Registry(path.clone())
            />
        }
        .into_any(),
        (ConsoleScope::Cache { path }, "access") => view! {
            <ResourceAccessWorkflow
                client=client
                surface=ResourceAccessSurface::Cache(path.clone())
            />
        }
        .into_any(),
        (ConsoleScope::Registry { path }, "publish-history") => view! {
            <RegistryPublicationWorkflow client=client registry_id=path.clone()/>
        }
        .into_any(),
        (ConsoleScope::Registry { path }, "staged-releases") => view! {
            <RegistryStaging client=client registry=path.clone()/>
        }
        .into_any(),
        (ConsoleScope::Registry { path }, "containers") => view! {
            <RegistryContainers client=client registry_id=path.clone()/>
        }
        .into_any(),
        (ConsoleScope::Registry { path }, page @ ("configuration" | "changes")) => view! {
            <RegistryConfiguration client=client registry_id=path.clone() page=page/>
        }
        .into_any(),
        (ConsoleScope::Registry { path }, "mirror") => view! {
            <RegistryMirrorWorkflow client=client registry_id=path.clone()/>
        }
        .into_any(),
        (ConsoleScope::Registry { path }, "tokens") => view! {
            <AccessTokenWorkflow
                client=client
                surface=AccessTokenSurface::Registry(path.clone())
            />
        }
        .into_any(),
        (ConsoleScope::Cache { path }, "tokens") => view! {
            <AccessTokenWorkflow
                client=client
                surface=AccessTokenSurface::Cache(path.clone())
            />
        }
        .into_any(),
        (ConsoleScope::Organization { slug }, "signing") => view! {
            <SigningKeyWorkflow
                client=client
                target=SigningKeyTarget::Organization(slug.clone())
            />
        }
        .into_any(),
        (ConsoleScope::Organization { slug }, page @ ("webhooks" | "audit")) => view! {
            <OrganizationActivity
                client=client
                organization=slug.clone()
                page=page
            />
        }
        .into_any(),
        (ConsoleScope::Registry { path }, "signing") => view! {
            <SigningKeyWorkflow
                client=client
                target=SigningKeyTarget::Registry(path.clone())
            />
        }
        .into_any(),
        (ConsoleScope::Cache { path }, "signing") => view! {
            <SigningKeyWorkflow
                client=client
                target=SigningKeyTarget::Cache(path.clone())
            />
        }
        .into_any(),
        (ConsoleScope::Cache { path }, "integrations") => view! {
            <CacheIntegrations client=client cache_id=path.clone()/>
        }
        .into_any(),
        (ConsoleScope::Cache { path }, "objects") => view! {
            <CacheObjects client=client cache_id=path.clone()/>
        }
        .into_any(),
        (ConsoleScope::Cache { path }, "retention") => view! {
            <CacheRetentionWorkflow client=client cache_id=path.clone()/>
        }
        .into_any(),
        (ConsoleScope::Cache { path }, "gc") => view! {
            <CacheGcWorkflow client=client cache_id=path.clone()/>
        }
        .into_any(),
        _ => unreachable!(
            "closed console route has no workflow adapter: {}",
            route.page.workflow
        ),
    }
}

#[component]
fn CacheIntegrations(client: ApiClient, cache_id: String) -> impl IntoView {
    let task = RwSignal::new("overview".to_string());
    let reload_tick = RwSignal::new(0_u64);
    let read_client = client.clone();
    let read_cache_id = cache_id.clone();
    let integrations = LocalResource::new(move || {
        let _ = reload_tick.get();
        let client = read_client.clone();
        let cache_id = read_cache_id.clone();
        async move {
            client
                .collect_pages::<_, aos_hub_api::ListCacheIntegrationsResponse, _, _, _>(
                    aos_hub_api::CACHE_INTEGRATION_SERVICE_LIST_CACHE_REGISTRY_INTEGRATIONS_PATH,
                    move |page_token| aos_hub_api::ListCacheRegistryIntegrationsRequest {
                        cache_id: cache_id.clone(),
                        page_size: 100,
                        page_token,
                    },
                    |response| (response.integrations, response.next_page_token),
                )
                .await
        }
    });
    let topology_client = client.clone();
    let topology_cache_id = cache_id.clone();
    let delivery_url = LocalResource::new(move || {
        let client = topology_client.clone();
        let cache_id = topology_cache_id.clone();
        async move {
            client
                .call::<_, aos_hub_api::GetSurfaceTopologyResponse>(
                    aos_hub_api::TOPOLOGY_SERVICE_GET_SURFACE_TOPOLOGY_PATH,
                    &aos_hub_api::GetSurfaceTopologyRequest {
                        surface: Some(aos_hub_api::SurfaceRef {
                            target: Some(aos_hub_api::surface_ref::Target::CacheSlug(cache_id)),
                        }),
                    },
                )
                .await
                .map(|topology| {
                    primary_cache_delivery_url(&topology.routes, &topology.route_advertisements)
                })
        }
    });
    let on_applied = Callback::new(move |()| {
        reload_tick.update(|tick| *tick = tick.wrapping_add(1));
    });
    let task_client = client.clone();
    let task_cache_id = cache_id.clone();
    let retention_href = cache_settings_href(&cache_id, "retention");
    let delivery_href = cache_settings_href(&cache_id, "delivery");

    view! {
        <div class="workflow-stack">
        <section class="panel resource-panel">
            <div class="section-heading"><div><p class="section-kicker">"Choose an outcome"</p><h2>"Connect this cache"<HelpTooltip term="Connect this cache" summary="Client use, proactive population, and retention are separate settings. This page only shows relationships owned by this cache; registry cache ordering and signing stay with the registry."/></h2></div></div>
            <div class="resource-grid">
                <button class="resource-card" type="button" on:click=move |_| task.set("preview".to_string())><div><span class="resource-kind">"Guided integration"</span><h3>"Connect a registry"</h3><p>"Preview and apply consumer stack publication, retention roots, and population step by step."</p></div><span class="card-arrow">"→"</span></button>
                <button class="resource-card" type="button" on:click=move |_| task.set("populate".to_string())><div><span class="resource-kind">"Availability"</span><h3>"Populate this cache"</h3><p>"Copy and verify a registry's objects here without changing client configuration or retention."</p></div><span class="card-arrow">"→"</span></button>
                <a class="resource-card" href=retention_href><div><span class="resource-kind">"Garbage collection"</span><h3>"Keep registry objects"</h3><p>"Create retention roots from signed catalogs, channels, or releases."</p></div><span class="card-arrow">"→"</span></a>
            </div>
            <div class="compact-form">
                <label><span>"Task"</span><select prop:value=move || task.get() on:change=move |event| task.set(event_target_value(&event))><option value="overview">"View current relationships"</option><option value="preview">"Plan & apply cross-resource integration"</option><option value="populate">"Configure population and coverage"</option></select></label>
            </div>
        </section>
        {move || {
            let client = task_client.clone();
            let cache_id = task_cache_id.clone();
            match task.get().as_str() {
                "populate" => view! { <CachePopulation client=client cache_id=cache_id/> }.into_any(),
                "preview" => view! { <CacheIntegrationPreview client=client cache_id=cache_id on_applied=on_applied/> }.into_any(),
                _ => ().into_any(),
            }
        }}
        <section class="panel resource-panel">
            <div class="section-heading">
                <div>
                    <p class="section-kicker">"CLI and Nix clients"</p>
                    <h2>"Use this cache directly"</h2>
                </div>
            </div>
            <Suspense fallback=move || view! { <p class="loading-row">"Loading delivery URL…"</p> }>
                {move || {
                    let delivery_href = delivery_href.clone();
                    Suspend::new(async move {
                        match delivery_url.await.as_ref() {
                            Ok(Some(url)) => view! {
                                <div class="compact-list">
                                    <CopyableCommand
                                        client="aos CLI"
                                        command=cache_cli_push_command(url)
                                        action="cache push command"
                                    />
                                    <CopyableCommand
                                        client="nix.conf"
                                        command=nix_substituter_hint(url)
                                        action="Nix substituter setting"
                                    />
                                </div>
                            }
                            .into_any(),
                            Ok(None) => view! {
                                <p class="muted">
                                    "Enable a canonical delivery route on "
                                    <a href=delivery_href>"Delivery"</a>
                                    " to obtain a URL for "<code>"aos cache push --to <url>"</code>" and "<code>"nix.conf"</code>" "<code>"extra-substituters"</code>"."
                                </p>
                            }
                            .into_any(),
                            Err(_) => view! {
                                <p class="muted">
                                    "Configure a delivery route to push with "<code>"aos cache push --to <url>"</code>" or read via "<code>"extra-substituters"</code>"."
                                </p>
                            }
                            .into_any(),
                        }
                    })
                }}
            </Suspense>
        </section>
        <section class="panel resource-panel">
            <div class="section-heading">
                <div>
                    <p class="section-kicker">"Reverse topology"</p>
                    <h2>"Registry integrations"<HelpTooltip term="Registry integrations" summary="One cache may serve many registries. Publication, retention, and population are independent relationships."/></h2>
                </div>
            </div>
            <Suspense fallback=move || view! { <p class="loading-row">"Loading integrations…"</p> }>
                {move || Suspend::new(async move {
                    match integrations.await.as_ref() {
                        Ok(integrations) if integrations.is_empty() => view! {
                            <div class="empty-state"><h3>"No registry relationships"</h3><p>"Connect a registry only when it needs client publication, population, or retention roots from this cache."</p></div>
                        }
                        .into_any(),
                        Ok(integrations) => view! {
                            <div class="binding-list">
                                {integrations
                                    .iter()
                                    .cloned()
                                    .map(|integration| view! {
                                        <IntegrationCard integration=integration/>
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
        </div>
    }
}

#[component]
fn IntegrationCard(integration: aos_hub_api::CacheIntegration) -> impl IntoView {
    let published = !integration.publications.is_empty();
    let retention_summary = summarize_retention_subscription(integration.retention.as_ref());
    let population_summary = summarize_population_target(integration.population.as_ref());
    let registry_href = registry_settings_href(&integration.registry_id, "caches");
    let registry_label = integration.registry_id;

    view! {
        <article class="revision-card">
            <div class="compact-list-row">
                <div>
                    {match registry_href {
                        Some(href) => view! { <a href=href><strong>{registry_label}</strong></a> }.into_any(),
                        None => view! { <strong>{registry_label}</strong> }.into_any(),
                    }}
                </div>
                <StatusBadge
                    state=if published { "published" } else { "not published" }.to_string()
                    positive=published
                />
            </div>
            <div class="resource-identity">
                <div>
                    <span>"Client stack entries"</span>
                    <strong>{integration.publications.len()}</strong>
                </div>
                <div>
                    <span>"Retention roots"</span>
                    <strong>{retention_summary}</strong>
                </div>
                <div>
                    <span>"Population"</span>
                    <strong>{population_summary}</strong>
                </div>
            </div>
        </article>
    }
}
