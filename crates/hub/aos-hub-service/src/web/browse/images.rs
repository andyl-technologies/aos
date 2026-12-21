//! The system image catalog.

use axum::http::HeaderMap;

use aos_hub_model::clock::Instant;

use super::access::{browse_rate_limited, load_visible, session_indicator};
use super::{BrowseQuery, Rendered};
use crate::service::RpcService;
use crate::web::browse_pages as pages;
use crate::web::release_browse::ReleaseContext;

/// The signed system-image catalog and direct-download page.
pub async fn images(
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
        match ReleaseContext::load(&svc.db, registry.id, query.release.as_deref(), true).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    if let Some(redirect) = query.pin_release(&format!("/{slug}/-/images"), &context) {
        return redirect;
    }
    let (images, channels, session) = futures_util::future::join3(
        svc.db.list_system_images(registry.id),
        svc.db.list_channels(registry.id),
        session_indicator(svc, headers),
    )
    .await;
    let (Ok(images), Ok(channels)) = (images, channels) else {
        return Rendered::ServiceUnavailable;
    };
    let download_base = svc.registry_setup_url(&registry).await.ok();
    Rendered::Html(pages::images_page(
        &registry,
        status.as_ref(),
        &images,
        &channels,
        download_base.as_deref(),
        &svc.external_url,
        &pages::ImageBrowse {
            page_number: query.page_number(),
            query: query.q.as_deref(),
            release: context.selected(),
            channel: query.channel.as_deref(),
            architecture: query.architecture.as_deref(),
            format: query.format.as_deref(),
            target: query.target.as_deref(),
        },
        &context,
        started,
        &session,
    ))
}
