//! Public cache policy and bounded admission ahead of signed Native proxying.
//!
//! Limits are per Worker isolate; they do not claim a global origin budget.
//! Cached control responses either carry Native's explicit public immutable
//! policy (up to 60 seconds) or are anonymous public HTML browse pages cached
//! for 10 seconds with trusted KV revision keys. Object byte caches still
//! require fresh Native authorization on every request and accept only
//! explicitly immutable responses. Each isolate admits 64 active origin calls
//! (configurable via `HUB_ORIGIN_SHIELD_MAX_ACTIVE`) and retains at most 4096
//! counters. Client budgets are 120 page reads or 2400 batched controls per
//! minute. Immutable byte-cache entries are capped at 256 KiB; anonymous
//! browse HTML entries are capped at 1 MiB.

mod policy;
mod shield;

#[cfg(any(target_arch = "wasm32", test))]
pub(crate) use policy::{
    BrowseCacheRevision, DIRECT_UPLOAD_READINESS_HEADER, DIRECT_UPLOAD_REGISTRY_ID_HEADER,
    FrontCachePolicy, PUBLICATION_REVISION_HEADER, VISIBILITY_REVISION_HEADER,
    browse_cache_key_url, browse_query_cacheable, browse_response_cacheable, cache_store_key,
    canonical_browse_url, delivery_key, direct_upload_readiness_headers, front_response_policy,
    instance_browse_purge_key, is_internal_revision_header, needs_explicit_zero_content_length,
    origin_class, registry_browse_purge_keys, request_key, response_age,
};
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) use shield::ShieldLimits;
pub(crate) use shield::{OriginClass, OriginShield, Refusal};

#[cfg(all(
    target_arch = "wasm32",
    any(not(feature = "worker-only"), feature = "do-e2e")
))]
mod runtime;
#[cfg(all(
    target_arch = "wasm32",
    any(not(feature = "worker-only"), feature = "do-e2e")
))]
pub(crate) use runtime::{cached_response, header_map, proxy, store_response};

/// Provides the same cache/admission ordering for Worker and HTTP fixtures.
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
pub(crate) trait FrontTransport {
    type Response;
    type Error;

    async fn cached(&mut self, key: &str) -> Result<Option<Self::Response>, Self::Error>;
    async fn origin(&mut self) -> Result<Self::Response, Self::Error>;
    async fn store(&mut self, key: &str, response: &mut Self::Response) -> Result<(), Self::Error>;
    fn refused(&self, refusal: Refusal) -> Result<Self::Response, Self::Error>;
}

/// Looks up eligible entries before spending an origin admission.
pub(crate) async fn dispatch<T: FrontTransport>(
    transport: &mut T,
    shield: &OriginShield,
    class: OriginClass,
    client: &str,
    cache_key: Option<&str>,
    now: i64,
) -> Result<T::Response, T::Error> {
    if let Some(key) = cache_key {
        // Derivative-cache failure affects latency, never origin availability.
        if let Ok(Some(response)) = transport.cached(key).await {
            return Ok(response);
        }
    }
    let permit = match shield.enter(class, client, now) {
        Ok(permit) => permit,
        Err(refusal) => return transport.refused(refusal),
    };
    let mut response = transport.origin().await?;
    drop(permit);
    if let Some(key) = cache_key {
        let _ = transport.store(key, &mut response).await;
    }
    Ok(response)
}

#[cfg(test)]
mod tests;
