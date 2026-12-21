//! The hub home and each registry's overview, abilities, channels, and health.

use axum::http::HeaderMap;

use aos_hub_db::db::{IndexStatus, RegistryRecord, SurfaceTarget};
use aos_hub_model::clock::Instant;

use super::access::{
    Viewer, accepts_html, auth_header, browse_rate_limited, load_visible, manage_link,
    session_indicator,
};
use super::{BrowseQuery, Rendered, VISIBILITY_FANOUT, resolved_cache_urls};
use crate::service::RpcService;
use crate::web::ability_graph_page;
use crate::web::browse_pages as pages;
use crate::web::host_delivery::{self, HostRoutes};
use crate::web::release_browse::ReleaseContext;

/// The hub home page: every registry visible to the caller, with `?q=` search.
///
/// Anonymous and expensive (it scans and visibility-filters every registry), so
/// it is rate-limited per IP. Renders the rich, branded, session-aware instance
/// home. A read failure is reported as such, never as an empty list.
///
/// `host_routes` is the route dispatcher's view of the request host. When it
/// is present, registries that host does not deliver are marked in the list.
pub async fn home(
    svc: &RpcService,
    headers: &HeaderMap,
    query: &BrowseQuery,
    host_routes: Option<&HostRoutes>,
) -> Rendered {
    if let Some(limited) = browse_rate_limited(svc, headers).await {
        return limited;
    }
    let started = Instant::now();
    let session = session_indicator(svc, headers).await;
    // Anonymous fast path: serve the public listing from the KV directory
    // projection (one KV read, no per-registry database fan-out — the home N+1)
    // when it has been built. Authenticated requests fall through to the live
    // path, which also resolves private/internal registries the caller may see;
    // a cold projection falls through too.
    if session.email.is_none()
        && let Some(kv) = &svc.kv
    {
        let entries = match crate::directory::read(kv.as_ref()).await {
            Ok(Some(entries)) => Some(entries),
            // Bootstrap and data replacement can leave the eventually
            // consistent projection absent. Repair it on the first
            // anonymous request instead of making every request take the
            // relational fallback until the next maintenance tick.
            Ok(None) => crate::directory::rebuild(&svc.db, kv.as_ref()).await.ok(),
            Err(_) => None,
        };
        if let Some(entries) = entries {
            let rows: Vec<(RegistryRecord, Option<IndexStatus>)> = entries
                .iter()
                .map(crate::directory::DirectoryEntry::to_row)
                .collect();
            return Rendered::Html(pages::instance_home(
                &rows,
                query.query(),
                query.page_number(),
                started,
                &session,
                host_routes,
            ));
        }
    }
    let Ok(rows) = visible_registries(svc, headers).await else {
        return Rendered::ServiceUnavailable;
    };
    Rendered::Html(pages::instance_home(
        &rows,
        query.query(),
        query.page_number(),
        started,
        &session,
        host_routes,
    ))
}

/// Lists every registry the caller may open, with its indexed identity.
///
/// The listing, the index states, and the caller's grants are each read once.
/// Only registries that are not public need a further read, of their own scope.
///
/// # Errors
///
/// Returns an error when the registries or their index states cannot be read.
/// The caller must not mistake that for an instance without registries.
async fn visible_registries(
    svc: &RpcService,
    headers: &HeaderMap,
) -> anyhow::Result<Vec<(RegistryRecord, Option<IndexStatus>)>> {
    use futures_util::stream::StreamExt as _;

    let (registries, statuses, viewer) = futures_util::future::join3(
        svc.db.list_registries(),
        svc.db.registry_listing_statuses(),
        Viewer::load(svc, headers),
    )
    .await;
    let mut statuses = statuses?;
    let viewer = &viewer;

    // `buffered` bounds the statements in flight and keeps the listing's order.
    let visible: Vec<Option<RegistryRecord>> =
        futures_util::stream::iter(registries?.into_iter().map(|registry| async move {
            viewer
                .reads_active_registry(svc, &registry)
                .await
                .then_some(registry)
        }))
        .buffered(VISIBILITY_FANOUT)
        .collect()
        .await;

    Ok(visible
        .into_iter()
        .flatten()
        .map(|registry| {
            let status = statuses.remove(&registry.id);
            (registry, status)
        })
        .collect())
}

/// The registry home page (HTML), session-aware and content-negotiated.
///
/// A client that does not accept HTML gets the machine surface's `index.html`
/// (the on-CDN web-surface pointer) via the shared facade, or a `404` when none
/// is shipped. Otherwise renders the rich registry home with trust anchors,
/// channels, cache health, the package count, and the setup snippets.
///
/// `host_routes` is the route dispatcher's view of the request host, present
/// when the control-plane router serves the page. A registry with no enabled
/// route on that host renders with an explanatory delivery notice for
/// browsers and stays a `404` for machine clients.
pub async fn registry_home(
    svc: &RpcService,
    headers: &HeaderMap,
    slug: &str,
    host_routes: Option<&HostRoutes>,
) -> Rendered {
    // Content negotiation: non-HTML clients get the machine surface index.html.
    // A registry that is absent or not visible to this caller is a 404; a
    // visible registry that ships no `index.html` is a 406 (the request cannot
    // be satisfied in a non-HTML representation), matching the native hub.
    if !accepts_html(headers) {
        if load_visible(svc, headers, slug).await.is_none() {
            return Rendered::NotFound;
        }
        // A host that has no enabled route for this registry does not serve
        // its machine surface, so a machine client must not learn it exists.
        let unrouted =
            host_routes.is_some_and(|routes| routes.delivery(slug).lacks_enabled_route());
        if unrouted {
            return Rendered::NotFound;
        }
        let auth = auth_header(headers);
        return match svc.surface_fetch(auth.as_deref(), slug, "index.html").await {
            Ok(Some(object)) => {
                Rendered::ProducerHtml(String::from_utf8_lossy(&object.bytes).into_owned())
            }
            _ => Rendered::NotAcceptable,
        };
    }
    let started = Instant::now();
    let Some((registry, status)) = load_visible(svc, headers, slug).await else {
        return Rendered::NotFound;
    };
    let ((channels, caches, roster), (session, can_manage, context)) = futures_util::future::join(
        futures_util::future::join3(
            svc.db.list_channels(registry.id),
            svc.db.registry_cache_stack_entries(registry.id),
            svc.list_roster_cached(registry.id),
        ),
        futures_util::future::join3(
            session_indicator(svc, headers),
            manage_link(svc, &registry, headers),
            ReleaseContext::load(&svc.db, registry.id, None, false),
        ),
    )
    .await;
    let (Ok(channels), Ok(caches), Ok(roster), Ok(context)) = (channels, caches, roster, context)
    else {
        return Rendered::ServiceUnavailable;
    };
    let delivery = match host_routes {
        Some(routes) => host_delivery::registry_delivery(&svc.db, routes, &registry).await,
        None => None,
    };
    let caches = resolved_cache_urls(caches);
    let external = svc.registry_setup_url(&registry).await.ok();
    let setup = pages::RegistrySetup::new(&registry, status.as_ref(), external.as_deref(), &caches)
        .with_nix_cache_public_keys(
            svc.registry_cache_public_keys
                .get(slug)
                .cloned()
                .unwrap_or_default(),
        );
    Rendered::Html(pages::registry_home(
        &registry,
        status.as_ref(),
        &channels,
        &roster,
        &setup,
        &context,
        can_manage,
        started,
        &session,
        delivery,
    ))
}

/// Browses authenticated native operation declarations and their module owners.
pub async fn abilities(
    svc: &RpcService,
    headers: &HeaderMap,
    slug: &str,
    query: &BrowseQuery,
) -> Rendered {
    if let Some(limited) = browse_rate_limited(svc, headers).await {
        return limited;
    }
    let started = Instant::now();
    let Some((registry, status)) = load_visible(svc, headers, slug).await else {
        return Rendered::NotFound;
    };
    let context =
        match ReleaseContext::load(&svc.db, registry.id, query.release.as_deref(), false).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    if let Some(redirect) = query.pin_release(&format!("/{slug}/-/abilities"), &context) {
        return redirect;
    }
    let session = session_indicator(svc, headers).await;
    let Some(release) = context.selected() else {
        return Rendered::Html(ability_graph_page::empty_page(
            &registry,
            status.as_ref(),
            &context,
            None,
            started,
            &session,
        ));
    };
    let requested_platform = query
        .platform
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let graph = match svc
        .native_release_graph_for_registry(registry.id, release, requested_platform.unwrap_or(""))
        .await
    {
        Ok(graph) => graph,
        Err(crate::service::RpcError::NotFound(_)) if requested_platform.is_none() => {
            return Rendered::Html(ability_graph_page::empty_page(
                &registry,
                status.as_ref(),
                &context,
                Some(release),
                started,
                &session,
            ));
        }
        Err(crate::service::RpcError::NotFound(_)) => return Rendered::NotFound,
        Err(_) => return Rendered::ServiceUnavailable,
    };
    let platforms = match svc
        .db
        .native_documentation_at_release(registry.id, release)
        .await
    {
        Ok(documents) => documents
            .into_iter()
            .map(|document| document.platform)
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>(),
        Err(_) => return Rendered::ServiceUnavailable,
    };
    let digest = match graph.canonical_bytes() {
        Ok(bytes) => aos_core::Sha256Digest::of_bytes(bytes).to_string(),
        Err(_) => return Rendered::ServiceUnavailable,
    };
    match ability_graph_page::page(
        &registry,
        status.as_ref(),
        &context,
        &graph,
        &platforms,
        &digest,
        started,
        &session,
    ) {
        Ok(body) => Rendered::Html(body),
        Err(_) => Rendered::ServiceUnavailable,
    }
}

/// The channels index page (HTML).
pub async fn channels(
    svc: &RpcService,
    headers: &HeaderMap,
    slug: &str,
    query: &BrowseQuery,
) -> Rendered {
    let started = Instant::now();
    let Some((registry, status)) = load_visible(svc, headers, slug).await else {
        return Rendered::NotFound;
    };
    let Ok(channels) = svc.db.list_channels(registry.id).await else {
        return Rendered::ServiceUnavailable;
    };
    let session = session_indicator(svc, headers).await;
    Rendered::Html(pages::channels_index(
        &registry,
        status.as_ref(),
        &channels,
        query.page_number(),
        started,
        &session,
    ))
}

/// One channel's 256-partition grid page (HTML), with the `?bucket=` calculator.
pub async fn channel(
    svc: &RpcService,
    headers: &HeaderMap,
    slug: &str,
    name: &str,
    query: &BrowseQuery,
) -> Rendered {
    let started = Instant::now();
    let Some((registry, status)) = load_visible(svc, headers, slug).await else {
        return Rendered::NotFound;
    };
    let Ok(channels) = svc.db.list_channels(registry.id).await else {
        return Rendered::ServiceUnavailable;
    };
    let Some(channel) = channels.into_iter().find(|c| c.name == name) else {
        return Rendered::NotFound;
    };
    let floor = svc.db.channel_floor(registry.id, name).await.ok().flatten();
    let session = session_indicator(svc, headers).await;
    Rendered::Html(pages::channel_page(
        &registry,
        status.as_ref(),
        &channel,
        floor.as_deref(),
        query.bucket(),
        started,
        &session,
    ))
}

/// The per-registry health page (HTML): index, cache policy, and route status.
pub async fn health(svc: &RpcService, headers: &HeaderMap, slug: &str) -> Rendered {
    let started = Instant::now();
    let Some((registry, status)) = load_visible(svc, headers, slug).await else {
        return Rendered::NotFound;
    };
    let surface = SurfaceTarget::Registry(registry.id);
    let (stack, routes, specs) = futures_util::future::join3(
        svc.db.registry_cache_stack(registry.id),
        svc.db.list_routes(surface),
        svc.db.surface_route_specs(surface),
    )
    .await;
    let (Ok(stack), Ok(routes), Ok(specs)) = (stack, routes, specs) else {
        return Rendered::ServiceUnavailable;
    };
    let routes = routes
        .into_iter()
        .filter_map(|route| {
            let spec = specs.get(&route.id)?;
            let capabilities = [
                (spec.serves_git, "git"),
                (spec.serves_cache, "cache"),
                (spec.serves_web, "web"),
                (spec.serves_oci, "oci"),
            ]
            .into_iter()
            .filter(|(served, _)| *served)
            .map(|(_, capability)| capability.to_string())
            .collect();
            Some(pages::RouteHealthRow {
                id: route.id,
                endpoint_id: route.endpoint_id,
                base_path: route.base_path,
                mode: route.mode,
                enabled: route.enabled,
                capabilities,
            })
        })
        .collect::<Vec<_>>();
    let session = session_indicator(svc, headers).await;
    Rendered::Html(pages::health_page(
        &registry,
        status.as_ref(),
        stack.as_ref(),
        &routes,
        started,
        &session,
    ))
}
