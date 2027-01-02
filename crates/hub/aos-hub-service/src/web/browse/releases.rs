//! The release directory and individual releases.

use axum::http::HeaderMap;

use aos_hub_db::db::{IndexStatus, RegistryRecord};
use aos_hub_model::clock::Instant;

use super::access::{browse_rate_limited, load_visible, session_indicator};
use super::{BrowseQuery, Rendered};
use crate::service::RpcService;
use crate::web::release_browse::{ReleaseContext, release_href};
use crate::web::release_pages;

/// The releases page (HTML).
///
/// With both `?from=` and `?to=` it instead compares those two releases.
pub async fn releases(
    svc: &RpcService,
    headers: &HeaderMap,
    slug: &str,
    query: &BrowseQuery,
) -> Rendered {
    let started = Instant::now();
    let Some((registry, status)) = load_visible(svc, headers, slug).await else {
        return Rendered::NotFound;
    };
    let context =
        match ReleaseContext::load(&svc.db, registry.id, query.release.as_deref(), false).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    if query.release.is_some()
        && let Some(release) = context.selected()
    {
        return Rendered::TemporaryRedirect(release_href(slug, release));
    }
    let compared = |name: &Option<String>| {
        let name = name.as_deref().map(str::trim);
        name.filter(|name| !name.is_empty()).map(str::to_string)
    };
    if let (Some(from), Some(to)) = (compared(&query.from), compared(&query.to)) {
        return compare(
            svc,
            headers,
            &registry,
            status.as_ref(),
            &context,
            &from,
            &to,
            started,
        )
        .await;
    }

    let (contents, channels, session) = futures_util::future::join3(
        release_pages::content_counts(&svc.db, registry.id),
        svc.db.list_channels(registry.id),
        session_indicator(svc, headers),
    )
    .await;
    let (Ok(contents), Ok(channels)) = (contents, channels) else {
        return Rendered::ServiceUnavailable;
    };
    Rendered::Html(release_pages::releases_page(
        &registry,
        status.as_ref(),
        &context,
        &contents,
        &channels,
        query,
        started,
        &session,
    ))
}

/// Renders the package differences between two releases.
///
/// Either side may be a version, a commit, or a channel name. Both catalogs are
/// read in full, so this is rate-limited like the package index.
#[allow(clippy::too_many_arguments)]
async fn compare(
    svc: &RpcService,
    headers: &HeaderMap,
    registry: &RegistryRecord,
    status: Option<&IndexStatus>,
    context: &ReleaseContext,
    from: &str,
    to: &str,
    started: Instant,
) -> Rendered {
    if let Some(limited) = browse_rate_limited(svc, headers).await {
        return limited;
    }
    let (Some(from), Some(to)) = (context.resolve(from), context.resolve(to)) else {
        return Rendered::NotFound;
    };
    let (before, after, before_docs, after_docs, session) = futures_util::future::join5(
        svc.db.release_browse_packages(registry.id, from),
        svc.db.release_browse_packages(registry.id, to),
        svc.native_documentation_at_release_cached(registry.id, from),
        svc.native_documentation_at_release_cached(registry.id, to),
        session_indicator(svc, headers),
    )
    .await;
    let (Ok(before), Ok(after)) = (before, after) else {
        return Rendered::ServiceUnavailable;
    };
    let changes = before
        .zip(after)
        .map(|(before, after)| release_pages::PackageChanges::between(&before, &after));
    let surface_chips = match (&changes, before_docs, after_docs) {
        (Some(changes), Ok(before_docs), Ok(after_docs)) => {
            let comparable = changes.comparable_packages();
            release_pages::ContractSurfaceChip::map_between(
                &before_docs,
                &after_docs,
                Some(&comparable),
            )
        }
        _ => std::collections::BTreeMap::new(),
    };
    Rendered::Html(release_pages::compare_page(
        registry,
        status,
        context,
        from,
        to,
        changes.as_ref(),
        &surface_chips,
        started,
        &session,
    ))
}

/// Renders one exact release's publication, contents, and current rollouts.
pub async fn release(svc: &RpcService, headers: &HeaderMap, slug: &str, version: &str) -> Rendered {
    let started = Instant::now();
    let Some((registry, status)) = load_visible(svc, headers, slug).await else {
        return Rendered::NotFound;
    };
    let context = match ReleaseContext::load(&svc.db, registry.id, Some(version), false).await {
        Ok(context) => context,
        Err(response) => return response,
    };
    let Some(resolved) = context.selected() else {
        return Rendered::NotFound;
    };
    let (contents, notes, channels, session, record) = futures_util::future::join5(
        release_pages::content_counts(&svc.db, registry.id),
        svc.db.release_browse_notes(registry.id, resolved),
        svc.db.list_channels(registry.id),
        session_indicator(svc, headers),
        svc.db.release_record(registry.id, resolved),
    )
    .await;
    let (Ok(contents), Ok(notes), Ok(channels), Ok(record)) = (contents, notes, channels, record)
    else {
        return Rendered::ServiceUnavailable;
    };
    let record = match record {
        Some(json) => verified_release_record(svc, &json).await,
        None => None,
    };
    Rendered::Html(release_pages::release_page(
        &registry,
        status.as_ref(),
        &context,
        &contents.get(resolved).cloned().unwrap_or_default(),
        notes.as_deref(),
        &channels,
        record.as_ref(),
        started,
        &session,
    ))
}

/// Returns the stored release record only when its signed qualification
/// envelope verifies against this deployment's trusted qualification keys.
///
/// The record was fetched from the served registry as-is; the Hub is a
/// convenience over that surface and must not present qualification claims
/// it cannot verify. A deployment without an evidence authority renders none.
async fn verified_release_record(
    svc: &RpcService,
    json: &str,
) -> Option<aos_release_format::record::ReleaseRecordV1> {
    let record: aos_release_format::record::ReleaseRecordV1 =
        aos_release_format::canonical::from_slice(json.as_bytes(), "release record").ok()?;
    let receipt = record.validate().ok()?;
    let authority = svc.release_evidence.as_ref()?;
    authority
        .verify_qualification(&receipt, &record.signed_qualification)
        .await
        .ok()?;
    Some(record)
}
