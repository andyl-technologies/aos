//! Binary cache pages.

use axum::http::HeaderMap;

use aos_hub_model::clock::Instant;

use super::access::{accepts_html, auth_header, load_visible_cache, session_indicator};
use super::{BrowseQuery, Rendered};
use crate::service::RpcService;
use crate::web::browse_pages as pages;

/// `GET /{slug}/` for a managed cache: the cache home (HTML; non-HTML clients
/// get the machine `nix-cache-info`).
pub async fn cache_home(svc: &RpcService, headers: &HeaderMap, slug: &str) -> Rendered {
    if !accepts_html(headers) {
        if load_visible_cache(svc, headers, slug).await.is_none() {
            return Rendered::NotFound;
        }
        let auth = auth_header(headers);
        return match svc
            .surface_fetch(auth.as_deref(), slug, "nix-cache-info")
            .await
        {
            Ok(Some(o)) => Rendered::Text(String::from_utf8_lossy(&o.bytes).into_owned()),
            _ => Rendered::NotAcceptable,
        };
    }
    let started = Instant::now();
    let Some(cache) = load_visible_cache(svc, headers, slug).await else {
        return Rendered::NotFound;
    };
    let (usage, policy, subscriptions, roots) = futures_util::future::join4(
        svc.db.cache_usage(cache.id),
        svc.db.cache_gc_policy_topology(cache.id),
        svc.db.list_cache_retention_subscriptions_topology(cache.id),
        svc.db.list_manual_retention_roots_topology(cache.id),
    )
    .await;
    // Zeros would describe a full cache as empty, so a failed read says so.
    let (Ok(usage), Ok(policy), Ok(subscriptions), Ok(roots)) =
        (usage, policy, subscriptions, roots)
    else {
        return Rendered::ServiceUnavailable;
    };
    let root_count = roots
        .into_iter()
        .filter(|root| root.deleted_at.is_none())
        .count();

    let cache_url = svc
        .cache_consumer_url(&cache)
        .await
        .unwrap_or_else(|_| format!("{}/{}", svc.external_url.trim_end_matches('/'), cache.slug));
    let pubkey = svc
        .db
        .active_signing_key_for_usage(&cache.stable_id, "narinfo")
        .await
        .ok()
        .flatten()
        .and_then(|key| {
            aos_hub_model::nix_sign::nix_public_key_from_raw(&key.name, &key.public_key).ok()
        });
    let session = session_indicator(svc, headers).await;
    Rendered::Html(pages::cache_home(
        &cache,
        &usage,
        policy.as_ref(),
        subscriptions.len(),
        root_count,
        &cache_url,
        pubkey.as_deref(),
        started,
        &session,
    ))
}

/// `GET /{slug}/-/objects` for a cache: the object list (HTML; `?q=` search).
pub async fn cache_objects(
    svc: &RpcService,
    headers: &HeaderMap,
    slug: &str,
    query: &BrowseQuery,
) -> Rendered {
    let started = Instant::now();
    let Some(cache) = load_visible_cache(svc, headers, slug).await else {
        return Rendered::NotFound;
    };
    let objects = match query.q.as_deref().filter(|q| !q.is_empty()) {
        Some(q) => {
            svc.db
                .search_normalized_cache_objects(cache.id, q, 200)
                .await
        }
        None => svc.db.list_normalized_cache_objects(cache.id, 200).await,
    };
    let Ok(objects) = objects else {
        return Rendered::ServiceUnavailable;
    };
    let session = session_indicator(svc, headers).await;
    Rendered::Html(pages::cache_objects(
        &cache,
        &objects,
        query.q.as_deref(),
        started,
        &session,
    ))
}

/// `GET /{slug}/-/objects/{hash}` for a cache: one object's narinfo + refs.
pub async fn cache_object(
    svc: &RpcService,
    headers: &HeaderMap,
    slug: &str,
    hash: &str,
) -> Rendered {
    let started = Instant::now();
    let Some(cache) = load_visible_cache(svc, headers, slug).await else {
        return Rendered::NotFound;
    };
    let object = match svc.db.normalized_cache_object(cache.id, hash).await {
        Ok(Some(object)) => object,
        Ok(None) => return Rendered::NotFound,
        Err(_) => return Rendered::ServiceUnavailable,
    };
    let session = session_indicator(svc, headers).await;
    Rendered::Html(pages::cache_object(&cache, &object, started, &session))
}

/// `GET /{slug}/-/closure/{hash}` for a cache: a store path's transitive
/// closure as a no-JS table (the dependency graph in flat form).
pub async fn cache_closure(
    svc: &RpcService,
    headers: &HeaderMap,
    slug: &str,
    hash: &str,
) -> Rendered {
    let started = Instant::now();
    let Some(cache) = load_visible_cache(svc, headers, slug).await else {
        return Rendered::NotFound;
    };
    let Ok(resp) = svc.cache_closure_for_cache(cache.id, hash).await else {
        return Rendered::NotFound;
    };
    let session = session_indicator(svc, headers).await;
    Rendered::Html(pages::cache_closure(
        &cache,
        hash,
        &resp.nodes,
        i64::try_from(resp.total_size).unwrap_or(i64::MAX),
        started,
        &session,
    ))
}
