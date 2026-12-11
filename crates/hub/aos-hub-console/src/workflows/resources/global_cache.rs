//! Deployment-wide binary-cache inventory workflow.

use leptos::prelude::*;

use crate::components::{HelpTooltip, InlineError};
use crate::transport::ApiClient;

use super::cache_path;

#[component]
pub(super) fn GlobalCacheInventory(client: ApiClient) -> impl IntoView {
    let inventory = LocalResource::new(move || {
        let client = client.clone();
        async move {
            let caches_fut = client
                .collect_pages::<_, aos_hub_api::ListBinaryCachesResponse, _, _, _>(
                    aos_hub_api::BINARY_CACHE_SERVICE_LIST_BINARY_CACHES_PATH,
                    |page_token| aos_hub_api::ListBinaryCachesRequest {
                        owner_scope_key: String::new(),
                        page_size: 100,
                        page_token,
                    },
                    |response| (response.caches, response.next_page_token),
                );
            let registries_fut = client
                .collect_pages::<_, aos_hub_api::ListRegistriesResponse, _, _, _>(
                    aos_hub_api::REGISTRY_SERVICE_LIST_REGISTRIES_PATH,
                    |page_token| aos_hub_api::ListRegistriesRequest {
                        page_size: 250,
                        page_token,
                    },
                    |response| (response.registries, response.next_page_token),
                );
            let (caches, registries) = futures::join!(caches_fut, registries_fut);
            let caches = caches?;
            let registry_stacks = registries?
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
                                    let metric = if cache.object_count > 0 {
                                        format!("{} objects · {} placements", cache.object_count, cache.placement_count)
                                    } else {
                                        format!("{} placements", cache.placement_count)
                                    };
                                    view! {
                                        <a class="resource-card" href=href>
                                            <div>
                                                <span class="resource-kind">{cache.visibility}</span>
                                                <h3>{cache.name}</h3>
                                                <code>{cache.slug}</code>
                                                <p class="resource-metric">{metric}</p>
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
