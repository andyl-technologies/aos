//! Cloudflare Cache API and signed-origin transport for the hybrid front door.

use std::cell::RefCell;

use http::{HeaderMap, HeaderName, HeaderValue, Method};
use sha2::{Digest as _, Sha256};
use worker::{Cache, Env, Request, Response, ResponseBody, Result};

use super::policy::{
    BROWSE_HTML_CACHE_AGE_SECS, MAX_BROWSE_HTML_CACHE_BODY_BYTES, MAX_CACHE_AGE_SECS,
    MAX_CACHE_BODY_BYTES,
};
use super::{FrontCachePolicy, FrontTransport, OriginShield, Refusal, ShieldLimits};

const CACHE_EXPIRY_HEADER: &str = "x-aos-front-cache-expires";
const BROWSE_CACHE_HEADER: &str = "x-aos-browse-cache";
const BROWSE_CACHE_STORED: &str = "stored";
const KV_SESSIONS: &str = "SESSIONS";
const BROWSE_INSTANCE_REVISION_KEY: &str = "__aos_browse_rev:instance";

fn browse_registry_revision_key(slug: &str) -> String {
    format!("__aos_browse_rev:registry:{slug}")
}

async fn read_kv_revision(env: &Env, key: &str) -> Option<String> {
    let kv = env.kv(KV_SESSIONS).ok()?;
    kv.get(key)
        .text()
        .await
        .ok()
        .flatten()
        .filter(|value| !value.is_empty())
}

thread_local! {
    static ORIGIN_SHIELD: RefCell<Option<(usize, OriginShield)>> = const { RefCell::new(None) };
}

fn origin_shield(env: &Env) -> OriginShield {
    let configured_active = env
        .var("HUB_ORIGIN_SHIELD_MAX_ACTIVE")
        .ok()
        .and_then(|value| value.to_string().trim().parse::<usize>().ok());
    let limits = ShieldLimits::from_max_active(configured_active);
    ORIGIN_SHIELD.with(|slot| {
        let mut slot = slot.borrow_mut();
        match slot.as_ref() {
            Some((active, shield)) if *active == limits.active => shield.clone(),
            _ => {
                let shield = OriginShield::new(limits);
                *slot = Some((limits.active, shield.clone()));
                shield
            }
        }
    })
}

pub(crate) async fn proxy(
    request: Request,
    env: &Env,
    context: Option<&worker::Context>,
    phase: Option<&str>,
) -> Result<Response> {
    let url = request.url()?;
    let method = Method::from_bytes(request.method().as_ref().as_bytes())
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let headers = header_map(request.headers())?;
    let deployment = env.var("HUB_DEPLOYMENT_ID")?.to_string();
    // Never read revision headers from untrusted client requests; always
    // derive browse cache revisions exclusively from trusted server-side KV
    // state (if bound).
    let (trusted_pub, trusted_vis) = if phase.is_none() && request.inner().body().is_none() {
        read_trusted_browse_revision(env, &method, &url, &headers).await
    } else {
        (None, None)
    };
    let trusted_revision = super::BrowseCacheRevision {
        publication: trusted_pub.as_deref(),
        visibility: trusted_vis.as_deref(),
    };
    let key = if phase.is_none() && request.inner().body().is_none() {
        super::request_key(
            &deployment,
            aos_hub_service::web::assets::asset_version(),
            trusted_revision,
            &method,
            &url,
            &headers,
        )
    } else {
        None
    };
    let invalidates_browse =
        crate::requestshard::invalidates_browse_directory(method.as_str(), url.path());
    let class = super::origin_class(&method, &url, &headers);
    // The platform supplies this header. Local emulators without it share one
    // conservative bucket; caller-supplied forwarding headers are never used.
    let client_ip = request
        .headers()
        .get("cf-connecting-ip")?
        .unwrap_or_else(|| "0.0.0.0".to_owned());
    let client = hex::encode(Sha256::digest(client_ip.as_bytes()));
    let shield = origin_shield(env);
    let mut transport = WorkerFront {
        request: Some(request),
        env,
        context,
        phase,
    };
    let mut response = super::dispatch(
        &mut transport,
        &shield,
        class,
        &client,
        key.as_deref(),
        aos_hub_model::clock::now_unix_secs(),
    )
    .await?;
    // Strip internal origin revision headers from the public client response.
    let cleaned_headers = response.headers().clone();
    cleaned_headers.delete(super::PUBLICATION_REVISION_HEADER)?;
    cleaned_headers.delete(super::VISIBILITY_REVISION_HEADER)?;
    response = response.with_headers(cleaned_headers);
    if invalidates_browse
        && (200..300).contains(&response.status_code())
        && let Ok(kv_binding) = env.kv(KV_SESSIONS)
    {
        let next_rev = uuid::Uuid::new_v4().simple().to_string();
        match kv_binding.put(BROWSE_INSTANCE_REVISION_KEY, next_rev) {
            Ok(builder) => {
                if let Err(error) = builder.execute().await {
                    worker::console_error!("hybrid_front_browse_revision_bump_failed: {error}");
                }
            }
            Err(error) => {
                worker::console_error!("hybrid_front_browse_revision_bump_failed: {error}");
            }
        }
    }
    Ok(response)
}

async fn read_trusted_browse_revision(
    env: &Env,
    method: &Method,
    url: &url::Url,
    headers: &HeaderMap,
) -> (Option<String>, Option<String>) {
    let Some(route) = crate::requestshard::anonymous_browse_route(
        method.as_str(),
        url.path(),
        headers.get("accept").and_then(|value| value.to_str().ok()),
        false,
        false,
    ) else {
        return (None, None);
    };
    let visibility = read_kv_revision(env, BROWSE_INSTANCE_REVISION_KEY).await;
    let publication = match route {
        crate::requestshard::AnonymousBrowseRoute::Instance => None,
        crate::requestshard::AnonymousBrowseRoute::Registry(slug) => {
            read_kv_revision(env, &browse_registry_revision_key(slug)).await
        }
    };
    (publication, visibility)
}

struct WorkerFront<'a> {
    request: Option<Request>,
    env: &'a Env,
    context: Option<&'a worker::Context>,
    phase: Option<&'a str>,
}

#[async_trait::async_trait(?Send)]
impl FrontTransport for WorkerFront<'_> {
    type Response = Response;
    type Error = worker::Error;

    async fn cached(&mut self, key: &str) -> Result<Option<Response>> {
        cached_front_response(key).await
    }

    async fn origin(&mut self) -> Result<Response> {
        let request = self.request.take().ok_or_else(|| {
            worker::Error::RustError("hybrid origin request was already dispatched".into())
        })?;
        crate::hybrid::proxy_origin(request, self.env, self.context, self.phase).await
    }

    async fn store(&mut self, key: &str, response: &mut Response) -> Result<()> {
        store_front_response(key, response, self.context).await
    }

    fn refused(&self, refusal: Refusal) -> Result<Response> {
        let (message, status, retry) = match refusal {
            Refusal::RateLimited => ("hybrid origin rate limit exceeded", 429, "60"),
            Refusal::Busy => ("hybrid origin capacity exhausted", 503, "1"),
            Refusal::Unavailable => ("hybrid origin admission unavailable", 503, "1"),
        };
        let mut response = Response::error(message, status)?;
        response
            .headers_mut()
            .set("cache-control", "private, no-store")?;
        response.headers_mut().set("retry-after", retry)?;
        Ok(response)
    }
}

/// Reads a strictly immutable byte-delivery cache entry for `deliver_storage`.
pub(crate) async fn cached_response(key: &str) -> Result<Option<Response>> {
    match read_byte_cache(key).await {
        Ok(response) => Ok(response),
        Err(error) => {
            worker::console_error!("hybrid_public_cache_read_failed: {error}");
            Ok(None)
        }
    }
}

async fn cached_front_response(key: &str) -> Result<Option<Response>> {
    match read_front_cache(key).await {
        Ok(response) => Ok(response),
        Err(error) => {
            worker::console_error!("hybrid_public_cache_read_failed: {error}");
            Ok(None)
        }
    }
}

async fn read_byte_cache(key: &str) -> Result<Option<Response>> {
    let response = match Cache::default().get(key, false).await {
        Ok(Some(response)) => response,
        Ok(None) => return Ok(None),
        Err(error) => {
            worker::console_error!("hybrid_public_cache_read_failed: {error}");
            return Ok(None);
        }
    };
    let now = aos_hub_model::clock::now_unix_secs();
    let headers = response.headers().clone();
    // Byte-delivery reads never accept mutable browse-HTML entries.
    if headers.get(BROWSE_CACHE_HEADER)?.is_some() {
        return Ok(None);
    }
    let expiry = headers
        .get(CACHE_EXPIRY_HEADER)?
        .and_then(|value| value.parse::<i64>().ok());
    if expiry.is_none_or(|expiry| expiry <= now || expiry > now.saturating_add(MAX_CACHE_AGE_SECS))
    {
        return Ok(None);
    }
    let status = response.status_code();
    // Validate the cached representation's size from Content-Length so hits
    // stream straight from the Cache API without buffering into Wasm memory.
    let Some(content_length) = headers
        .get("content-length")?
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|length| *length <= MAX_CACHE_BODY_BYTES)
    else {
        return Ok(None);
    };
    if super::response_age(status, &header_map(&headers)?, content_length).is_none() {
        return Ok(None);
    }
    headers.delete(CACHE_EXPIRY_HEADER)?;
    headers.set("x-aos-front-cache", "hit")?;
    Ok(Some(response.with_headers(headers)))
}

async fn read_front_cache(key: &str) -> Result<Option<Response>> {
    let response = match Cache::default().get(key, false).await {
        Ok(Some(response)) => response,
        Ok(None) => return Ok(None),
        Err(error) => {
            worker::console_error!("hybrid_public_cache_read_failed: {error}");
            return Ok(None);
        }
    };
    let now = aos_hub_model::clock::now_unix_secs();
    let headers = response.headers().clone();
    let is_browse_entry = headers.get(BROWSE_CACHE_HEADER)?.as_deref() == Some(BROWSE_CACHE_STORED);
    let max_horizon = if is_browse_entry {
        BROWSE_HTML_CACHE_AGE_SECS
    } else {
        MAX_CACHE_AGE_SECS
    };
    let expiry = headers
        .get(CACHE_EXPIRY_HEADER)?
        .and_then(|value| value.parse::<i64>().ok());
    if expiry.is_none_or(|expiry| expiry <= now || expiry > now.saturating_add(max_horizon)) {
        return Ok(None);
    }
    let max_body_bytes = if is_browse_entry {
        MAX_BROWSE_HTML_CACHE_BODY_BYTES
    } else {
        MAX_CACHE_BODY_BYTES
    };
    let status = response.status_code();
    // Validate the cached representation's size from Content-Length so hits
    // stream straight from the Cache API without buffering into Wasm memory.
    let Some(content_length) = headers
        .get("content-length")?
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|length| *length <= max_body_bytes)
    else {
        return Ok(None);
    };
    let parsed_headers = header_map(&headers)?;
    if is_browse_entry {
        if !matches!(
            super::front_response_policy(status, &parsed_headers, content_length),
            Some(FrontCachePolicy::BrowseHtml { .. })
        ) {
            return Ok(None);
        }
        headers.delete(CACHE_EXPIRY_HEADER)?;
        headers.set("cache-control", "private, no-store")?;
        headers.set(BROWSE_CACHE_HEADER, "hit")?;
        headers.set("x-aos-front-cache", "hit")?;
        headers.set("server-timing", "hubedgecache;dur=0;desc=\"hit\"")?;
        return Ok(Some(response.with_headers(headers)));
    }
    if super::response_age(status, &parsed_headers, content_length).is_none() {
        return Ok(None);
    }
    headers.delete(CACHE_EXPIRY_HEADER)?;
    headers.set("x-aos-front-cache", "hit")?;
    Ok(Some(response.with_headers(headers)))
}

/// Stores a strictly immutable byte-delivery response for `deliver_storage`.
pub(crate) async fn store_response(
    key: &str,
    response: &mut Response,
    context: Option<&worker::Context>,
) -> Result<()> {
    if let Err(error) = write_byte_cache(key, response, context).await {
        worker::console_error!("hybrid_public_cache_write_failed: {error}");
    }
    Ok(())
}

async fn store_front_response(
    key: &str,
    response: &mut Response,
    context: Option<&worker::Context>,
) -> Result<()> {
    if let Err(error) = write_front_cache(key, response, context).await {
        worker::console_error!("hybrid_public_cache_write_failed: {error}");
    }
    Ok(())
}

async fn write_byte_cache(
    key: &str,
    response: &mut Response,
    context: Option<&worker::Context>,
) -> Result<()> {
    let body_size = match response.body() {
        ResponseBody::Empty => 0,
        ResponseBody::Body(bytes) => bytes.len(),
        // Streamed storage delivery has its own post-authorization cache.
        ResponseBody::Stream(_) => return Ok(()),
    };
    let response_headers = header_map(response.headers())?;
    let Some(age) = super::response_age(response.status_code(), &response_headers, body_size)
    else {
        return Ok(());
    };
    write_cache_entry(
        key,
        response,
        &response_headers,
        body_size,
        FrontCachePolicy::Immutable { age_secs: age },
        context,
    )
    .await
}

async fn write_front_cache(
    key: &str,
    response: &mut Response,
    context: Option<&worker::Context>,
) -> Result<()> {
    let body_size = match response.body() {
        ResponseBody::Empty => 0,
        ResponseBody::Body(bytes) => bytes.len(),
        // Streamed storage delivery has its own post-authorization cache.
        ResponseBody::Stream(_) => return Ok(()),
    };
    let response_headers = header_map(response.headers())?;
    let Some(policy) =
        super::front_response_policy(response.status_code(), &response_headers, body_size)
    else {
        return Ok(());
    };
    write_cache_entry(key, response, &response_headers, body_size, policy, context).await
}

async fn write_cache_entry(
    key: &str,
    response: &mut Response,
    response_headers: &HeaderMap,
    body_size: usize,
    policy: FrontCachePolicy,
    context: Option<&worker::Context>,
) -> Result<()> {
    // Validate origin-emitted revision headers and store under the exact same
    // lookup key used by cache reads so hits work across revisions.
    let Some(store_key) = super::cache_store_key(key, response_headers) else {
        return Ok(());
    };
    let store_key = store_key.to_owned();
    let cached = response.cloned()?;
    let headers = cached.headers().clone();
    headers.delete(super::PUBLICATION_REVISION_HEADER)?;
    headers.delete(super::VISIBILITY_REVISION_HEADER)?;
    if headers.get("content-length")?.is_none() {
        headers.set("content-length", &body_size.to_string())?;
    }
    headers.set(
        CACHE_EXPIRY_HEADER,
        &aos_hub_model::clock::now_unix_secs()
            .saturating_add(policy.age_secs())
            .to_string(),
    )?;
    if let FrontCachePolicy::BrowseHtml { age_secs } = policy {
        headers.set("cache-control", &format!("public, max-age={age_secs}"))?;
        headers.set(BROWSE_CACHE_HEADER, BROWSE_CACHE_STORED)?;

        let client_headers = response.headers().clone();
        client_headers.set("cache-control", "private, no-store")?;
        client_headers.set(BROWSE_CACHE_HEADER, "miss")?;
        let owned = std::mem::replace(response, Response::empty()?);
        *response = owned.with_headers(client_headers);
    }
    let cached = cached.with_headers(headers);
    let put_future = async move {
        if let Err(error) = Cache::default().put(&store_key, cached).await {
            worker::console_error!("hybrid_public_cache_write_failed: {error}");
        }
    };
    if let Some(context) = context {
        // Schedule Cache API writes off the response critical path.
        context.wait_until(put_future);
    } else {
        put_future.await;
    }
    Ok(())
}

pub(crate) fn header_map(headers: &worker::Headers) -> Result<HeaderMap> {
    let mut output = HeaderMap::new();
    for (name, value) in headers.entries() {
        let name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|error| worker::Error::RustError(error.to_string()))?;
        let value = HeaderValue::from_str(&value)
            .map_err(|error| worker::Error::RustError(error.to_string()))?;
        output.append(name, value);
    }
    Ok(output)
}
