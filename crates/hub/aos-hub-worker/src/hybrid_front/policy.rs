//! Strict cache admission for explicitly public immutable origin responses.

use std::collections::BTreeMap;

use http::{HeaderMap, Method};
use sha2::{Digest as _, Sha256};

pub(crate) const MAX_CACHE_BODY_BYTES: usize = 256 * 1024;
/// Upper bound on edge-cached anonymous public HTML browse pages (1 MiB).
///
/// Paginated public browse pages (`/-/abilities`, `/-/docs`, `/-/packages`,
/// `/-/images`, `/-/releases`, `/-/channels`) stay well below 256 KiB, while
/// single-package full documentation references can occasionally exceed 256 KiB
/// while remaining comfortably within Worker memory budgets.
pub(crate) const MAX_BROWSE_HTML_CACHE_BODY_BYTES: usize = 1024 * 1024;
/// Maximum raw query-string byte length accepted for edge-cached browse URLs.
const MAX_CACHEABLE_BROWSE_QUERY_BYTES: usize = 512;
/// Maximum 1-based page number admitted to the anonymous browse edge cache.
const MAX_CACHEABLE_BROWSE_PAGE: u32 = 100_000;
pub(crate) const MAX_CACHE_AGE_SECS: i64 = 60;
/// Bounded edge TTL in seconds for anonymous public HTML browse pages,
/// matching `worker-only` mode's `public, max-age=10` cache policy.
pub(crate) const BROWSE_HTML_CACHE_AGE_SECS: i64 = 10;
/// Optional header carrying the surface's publication generation / revision.
pub(crate) const PUBLICATION_REVISION_HEADER: &str = "x-aos-publication-revision";
/// Optional header carrying the surface's visibility revision.
pub(crate) const VISIBILITY_REVISION_HEADER: &str = "x-aos-visibility-revision";
/// Header advertising OCI direct-upload readiness on Distribution `HEAD` probes.
pub(crate) const DIRECT_UPLOAD_READINESS_HEADER: &str = "aos-direct-upload";
/// Header carrying the owning registry's stable ID for OCI direct-upload discovery.
pub(crate) const DIRECT_UPLOAD_REGISTRY_ID_HEADER: &str = "aos-registry-id";

/// Admission decision for one front-door public response cache entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FrontCachePolicy {
    /// Explicitly `public, immutable` response admitted up to [`MAX_CACHE_AGE_SECS`].
    Immutable { age_secs: i64 },
    /// Anonymous public HTML browse page admitted for [`BROWSE_HTML_CACHE_AGE_SECS`].
    BrowseHtml { age_secs: i64 },
}

impl FrontCachePolicy {
    /// Returns the bounded TTL in seconds for this admitted cache entry.
    #[must_use]
    pub(crate) fn age_secs(self) -> i64 {
        match self {
            Self::Immutable { age_secs } | Self::BrowseHtml { age_secs } => age_secs,
        }
    }
}

/// Returns whether `name` is an internal browse-revision header that must be
/// stripped from untrusted client requests before forwarding to origin and
/// stripped from final public responses.
#[must_use]
pub(crate) fn is_internal_revision_header(name: &str) -> bool {
    name.eq_ignore_ascii_case(PUBLICATION_REVISION_HEADER)
        || name.eq_ignore_ascii_case(VISIBILITY_REVISION_HEADER)
}

/// Extracts exact single-valued OCI direct-upload readiness headers from an
/// origin response so storage-backed `HEAD` delivery preserves them verbatim.
#[must_use]
pub(crate) fn direct_upload_readiness_headers(headers: &HeaderMap) -> Vec<(&'static str, String)> {
    let single = |name: &str| {
        let mut values = headers.get_all(name).iter();
        let value = values.next()?.to_str().ok()?;
        if values.next().is_some() {
            return None;
        }
        Some(value.to_owned())
    };
    let Some(readiness) = single(DIRECT_UPLOAD_READINESS_HEADER) else {
        return Vec::new();
    };
    let Some(registry_id) = single(DIRECT_UPLOAD_REGISTRY_ID_HEADER) else {
        return Vec::new();
    };
    vec![
        (DIRECT_UPLOAD_READINESS_HEADER, readiness),
        (DIRECT_UPLOAD_REGISTRY_ID_HEADER, registry_id),
    ]
}

/// Returns whether an origin-proxied request must carry an explicit
/// `Content-Length: 0` (and empty body) so RFC 9110 reverse proxies do not
/// reject empty-body write requests with `411 Length Required`.
#[must_use]
pub(crate) fn needs_explicit_zero_content_length(method: &str, body_len: usize) -> bool {
    body_len == 0
        && (method.eq_ignore_ascii_case("POST")
            || method.eq_ignore_ascii_case("PUT")
            || method.eq_ignore_ascii_case("PATCH"))
}

/// Returns the cache storage key for a cacheable origin response, reusing the
/// exact `lookup_key` computed from trusted server-side revision state.
///
/// Refuses to store any response whose origin-emitted visibility revision
/// indicates a non-public surface, and never mutates `lookup_key` into a
/// divergent suffix that `read_cache` could never hit.
#[must_use]
pub(crate) fn cache_store_key<'a>(
    lookup_key: &'a str,
    response_headers: &HeaderMap,
) -> Option<&'a str> {
    let response_revision = BrowseCacheRevision::from_headers(response_headers);
    if let Some(visibility) = response_revision.visibility
        && visibility.eq_ignore_ascii_case("private")
    {
        return None;
    }
    Some(lookup_key)
}

/// Builds the exact root-page browse cache key to purge for an instance
/// visibility revision.
#[must_use]
pub(crate) fn instance_browse_purge_key(
    origin: &url::Url,
    deployment: &str,
    prior_visibility: Option<&str>,
) -> String {
    let mut url = origin.clone();
    url.set_path("/");
    url.set_query(None);
    browse_cache_key_url(
        url,
        deployment,
        BrowseCacheRevision {
            publication: None,
            visibility: prior_visibility,
        },
    )
}

/// Builds the exact browse cache URL keys to purge for a registry (and the
/// instance root) using the active server-side `prior_revision` before a KV
/// revision bump overwrites it.
#[must_use]
pub(crate) fn registry_browse_purge_keys(
    origin: &url::Url,
    deployment: &str,
    slug: &str,
    prior_revision: BrowseCacheRevision<'_>,
) -> Vec<String> {
    let mut keys = Vec::with_capacity(10);
    keys.push(instance_browse_purge_key(
        origin,
        deployment,
        prior_revision.visibility,
    ));
    let mut url = origin.clone();
    for path in [
        format!("/{slug}/"),
        format!("/{slug}/-/packages"),
        format!("/{slug}/-/abilities"),
        format!("/{slug}/-/docs"),
        format!("/{slug}/-/images"),
        format!("/{slug}/-/containers"),
        // Query-bearing container detail pages are deliberately not
        // cached; purging the canonical index prevents stale discovery.
        format!("/{slug}/-/channels"),
        format!("/{slug}/-/releases"),
        format!("/{slug}/-/health"),
    ] {
        url.set_path(&path);
        url.set_query(None);
        keys.push(browse_cache_key_url(
            url.clone(),
            deployment,
            prior_revision,
        ));
    }
    keys
}

/// Publication generation and visibility revision context bound into browse
/// cache keys so making a surface private or advancing publication invalidates
/// cached responses immediately.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct BrowseCacheRevision<'a> {
    /// Current publication generation or index epoch, when known.
    pub(crate) publication: Option<&'a str>,
    /// Current visibility / access-policy revision, when known.
    pub(crate) visibility: Option<&'a str>,
}

impl<'a> BrowseCacheRevision<'a> {
    /// Extracts publication and visibility revisions from HTTP headers when
    /// present and non-empty.
    #[must_use]
    pub(crate) fn from_headers(headers: &'a HeaderMap) -> Self {
        let non_empty = |name: &str| {
            headers
                .get(name)
                .and_then(|value| value.to_str().ok())
                .map(str::trim)
                .filter(|value| !value.is_empty())
        };
        Self {
            publication: non_empty(PUBLICATION_REVISION_HEADER),
            visibility: non_empty(VISIBILITY_REVISION_HEADER),
        }
    }
}

/// Builds a deployment- and revision-scoped browse cache URL key.
///
/// Including `publication` and `visibility` revisions ensures advancing a
/// publication or switching a surface from public to private immediately
/// selects a fresh cache namespace rather than serving stale HTML.
#[must_use]
pub(crate) fn browse_cache_key_url(
    mut url: url::Url,
    deployment: &str,
    revision: BrowseCacheRevision<'_>,
) -> String {
    {
        let mut pairs = url.query_pairs_mut();
        pairs.append_pair("__aos_browse_deployment", deployment);
        if let Some(publication) = revision.publication.filter(|value| !value.is_empty()) {
            pairs.append_pair("__aos_browse_pub", publication);
        }
        if let Some(visibility) = revision.visibility.filter(|value| !value.is_empty()) {
            pairs.append_pair("__aos_browse_vis", visibility);
        }
    }
    url.to_string()
}

/// Returns whether a Worker-only anonymous browse HTML response is eligible
/// for edge caching.
///
/// Refuses non-200 responses, non-HTML bodies, `Set-Cookie` responses, and any
/// response explicitly marked `private` or `no-store`.
#[must_use]
pub(crate) fn browse_response_cacheable(
    status: u16,
    content_type: Option<&str>,
    cache_control: Option<&str>,
    has_set_cookie: bool,
) -> bool {
    if status != 200 || has_set_cookie {
        return false;
    }
    if !content_type.is_some_and(|value| value.starts_with("text/html")) {
        return false;
    }
    if let Some(cc) = cache_control {
        let forbidden = cc.split(',').map(str::trim).any(|directive| {
            let lower = directive.to_ascii_lowercase();
            lower == "private" || lower.starts_with("private=") || lower == "no-store"
        });
        if forbidden {
            return false;
        }
    }
    true
}

/// Separates expensive browse pages from machine delivery and batched controls.
pub(crate) fn origin_class(
    method: &Method,
    url: &url::Url,
    headers: &HeaderMap,
) -> super::OriginClass {
    let page = matches!(*method, Method::GET | Method::HEAD)
        && (url.path().starts_with("/-/")
            || crate::requestshard::anonymous_browse_route(
                method.as_str(),
                url.path(),
                headers.get("accept").and_then(|value| value.to_str().ok()),
                false,
                false,
            )
            .is_some());
    if page && has_session_cookie(headers) {
        super::OriginClass::SignedIn
    } else if page {
        super::OriginClass::Browse
    } else {
        super::OriginClass::Control
    }
}

/// Returns whether a request carries a browser session, without verifying it.
fn has_session_cookie(headers: &HeaderMap) -> bool {
    headers
        .get_all("cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .any(|pair| pair.trim_start().starts_with("__Host-aos_session="))
}

/// Addresses small immutable bytes only after an exact fresh delivery grant.
pub(crate) fn delivery_key(
    deployment: &str,
    url: &url::Url,
    method: &Method,
    headers: &HeaderMap,
    target: &aos_hub_db::hybrid_ingress::HybridDeliveryTarget,
) -> Option<String> {
    if *method != Method::GET
        || url.scheme() != "https"
        || url.query().is_some()
        || headers.contains_key("authorization")
        || headers.contains_key("cookie")
        || headers.contains_key("range")
        || target.object_size > MAX_CACHE_BODY_BYTES as u64
        || target
            .planned_response
            .as_ref()
            .is_some_and(|plan| plan.status != 200)
    {
        return None;
    }
    let mut response_headers = HeaderMap::new();
    response_headers.insert("cache-control", target.cache_control.parse().ok()?);
    if let Some(plan) = &target.planned_response {
        for (name, value) in &plan.headers {
            response_headers.insert(
                http::HeaderName::from_bytes(name.as_bytes()).ok()?,
                value.parse().ok()?,
            );
        }
    }
    response_age(
        200,
        &response_headers,
        usize::try_from(target.object_size).ok()?,
    )?;
    let mut digest = Sha256::new();
    let commitment = serde_json::to_vec(target).ok()?;
    for bytes in [
        b"aos-hybrid-delivery-cache-v1".as_slice(),
        deployment.as_bytes(),
        url.as_str().as_bytes(),
        commitment.as_slice(),
    ] {
        digest.update((bytes.len() as u64).to_be_bytes());
        digest.update(bytes);
    }
    for name in ["accept", "accept-encoding", "accept-language"] {
        for value in headers.get_all(name) {
            digest.update((value.as_bytes().len() as u64).to_be_bytes());
            digest.update(value.as_bytes());
        }
        digest.update(0_u64.to_be_bytes());
    }
    Some(format!(
        "{}/_internal/hybrid-byte-cache/{}",
        url.origin().ascii_serialization(),
        hex::encode(digest.finalize())
    ))
}

/// Validates a bounded release, platform, or selector token in a browse query.
fn is_safe_browse_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'+'))
}

/// Validates a bounded option owner token (package name or `@`-prefixed
/// environment owner such as `@base` or `@inherited`).
fn is_safe_owner_token(value: &str) -> bool {
    let rest = value.strip_prefix('@').unwrap_or(value);
    is_safe_browse_token(rest)
}

/// Validates a bounded dotted option namespace prefix token.
fn is_safe_prefix_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'+'))
}

/// Validates a bounded non-negative decimal train number (`major` / `minor`).
fn is_safe_train_number(value: &str) -> bool {
    !value.is_empty() && value.len() <= 6 && value.bytes().all(|byte| byte.is_ascii_digit())
}

/// Validates a canonical `sha256:<64 lowercase hex>` content digest token.
fn is_canonical_sha256_token(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// Returns whether `rest` is exactly `count` non-empty, non-dot path segments.
fn has_exact_path_segments(rest: &str, count: usize) -> bool {
    let mut seen = 0usize;
    for segment in rest.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return false;
        }
        seen += 1;
    }
    seen == count
}

/// Validates a canonical positive decimal page number in `1..=100_000`
/// without leading zeros, signs, or whitespace.
fn is_canonical_page_number(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes[0] == b'0' || !bytes.iter().all(u8::is_ascii_digit) {
        return false;
    }
    value
        .parse::<u32>()
        .is_ok_and(|page| (1..=MAX_CACHEABLE_BROWSE_PAGE).contains(&page))
}

/// Validates whether a browse URL's query string is eligible for anonymous
/// edge caching and returns a canonicalized URL with sorted query parameters.
///
/// Queryless browse URLs pass through unchanged. Query-bearing URLs are
/// admitted only for bounded, deterministic release-pinned, paginated, or
/// immutable-digest browse routes so arbitrary free-text search, filter, or
/// container-detail queries can never fragment or flood the edge cache.
///
/// Empty values submitted by HTML GET facet forms (for example `?q=&ability=&handler=`)
/// are stripped for allowlisted optional parameters so form submissions share
/// canonical cache keys with clean links. Non-empty free-text queries (`q`,
/// `filter`), duplicate keys, and unknown parameters remain strictly uncached.
///
/// - `/?page=<N>`
/// - `/{slug}/-/abilities?release=<R>[&platform=<P>][&view=<operations|packages>][&ability=<A>][&subsystem=<...>][&role=<declares|handles|consumes>][&handler=<selected|unselected|multi>][&page=<N>]`
/// - `/{slug}/-/docs?release=<R>[&kind=<package|option|operation>][&platform=<P>][&show=<configurable|all>][&page=<N>]`
/// - `/{slug}/-/docs/{pkg}/compare?from=<A>&to=<B>[&platform=<P>]`
/// - `/{slug}/-/docs/{pkg}/{ver}/{plat}?release=<R>&digest=sha256:<hex>[&section=...][&scope=...][&visibility=...][&owner=...][&prefix=...][&extensible=true][&writable=true][&page=<N>]` (or either pin)
/// - `/{slug}/-/packages?release=<R>[&sort=...][&dir=<asc|desc>][&page=<N>]`, `/{slug}/-/packages/{name}?release=<R>`
/// - `/{slug}/-/images?release=<R>[&target=...][&channel=...][&architecture=...][&format=...][&page=<N>]`
/// - `/{slug}/-/containers?release=<R>[&channel=...][&architecture=...][&page=<N>]`
/// - `/{slug}/-/releases[?major=<M>][&minor=<N>][&status=...][&page=<N>]`, `/{slug}/-/releases[|/compare]?from=<A>&to=<B>`
/// - `/{slug}/-/channels[?page=<N>]`
#[must_use]
pub(crate) fn canonical_browse_url(url: &url::Url) -> Option<url::Url> {
    let Some(raw_query) = url.query() else {
        return Some(url.clone());
    };
    if raw_query.is_empty() || raw_query.len() > MAX_CACHEABLE_BROWSE_QUERY_BYTES {
        return None;
    }
    let mut params = BTreeMap::<String, String>::new();
    for (key, value) in url.query_pairs() {
        if key.is_empty() {
            return None;
        }
        // Reject duplicate query keys (even when one is empty) so edge cache
        // keys never disagree with origin parameter parsing.
        if params
            .insert(key.into_owned(), value.into_owned())
            .is_some()
        {
            return None;
        }
    }
    if params.is_empty() {
        return None;
    }

    let non_empty = |key: &str| params.get(key).is_some_and(|value| !value.is_empty());
    let optional = |value: &str, check: fn(&str) -> bool| value.is_empty() || check(value);

    let mut is_abilities = false;
    let mut is_docs_index = false;
    let mut is_docs_detail = false;
    let allowed = if url.path() == "/" {
        params.iter().all(|(key, value)| match key.as_str() {
            "page" => is_canonical_page_number(value),
            "q" => value.is_empty(),
            _ => false,
        })
    } else if let Some((_, tail)) = url.path().split_once("/-/") {
        if tail == "abilities" {
            is_abilities = true;
            non_empty("release")
                && params.iter().all(|(key, value)| match key.as_str() {
                    "release" => is_safe_browse_token(value),
                    "platform" | "ability" => optional(value, is_safe_browse_token),
                    "subsystem" => {
                        value.is_empty()
                            || matches!(
                                value.as_str(),
                                "boot"
                                    | "services"
                                    | "networking"
                                    | "storage"
                                    | "identity"
                                    | "orchestration"
                                    | "kernel"
                                    | "other"
                            )
                    }
                    "view" => {
                        value.is_empty() || matches!(value.as_str(), "operations" | "packages")
                    }
                    "role" => {
                        value.is_empty()
                            || matches!(value.as_str(), "declares" | "handles" | "consumes")
                    }
                    "handler" => {
                        value.is_empty()
                            || matches!(value.as_str(), "selected" | "unselected" | "multi")
                    }
                    "q" => value.is_empty(),
                    "page" => is_canonical_page_number(value),
                    _ => false,
                })
        } else if tail == "docs" {
            is_docs_index = true;
            non_empty("release")
                && params.iter().all(|(key, value)| match key.as_str() {
                    "release" => is_safe_browse_token(value),
                    "platform" => optional(value, is_safe_browse_token),
                    "kind" => {
                        value.is_empty()
                            || matches!(value.as_str(), "package" | "option" | "operation")
                    }
                    "show" => value.is_empty() || matches!(value.as_str(), "configurable" | "all"),
                    "q" => value.is_empty(),
                    "page" => is_canonical_page_number(value),
                    _ => false,
                })
        } else if let Some(doc_coords) = tail.strip_prefix("docs/") {
            if let Some(pkg) = doc_coords.strip_suffix("/compare") {
                has_exact_path_segments(pkg, 1)
                    && non_empty("from")
                    && non_empty("to")
                    && params.iter().all(|(key, value)| match key.as_str() {
                        "from" | "to" => is_safe_browse_token(value),
                        "platform" => optional(value, is_safe_browse_token),
                        _ => false,
                    })
            } else {
                // Note: 1-segment `docs/{pkg}` is a release-resolving redirect
                // endpoint and is intentionally excluded from edge caching.
                is_docs_detail = true;
                has_exact_path_segments(doc_coords, 3)
                    && (non_empty("release") || non_empty("digest"))
                    && params.iter().all(|(key, value)| match key.as_str() {
                        "release" => optional(value, is_safe_browse_token),
                        "digest" => optional(value, is_canonical_sha256_token),
                        "section" => {
                            value.is_empty()
                                || matches!(
                                    value.as_str(),
                                    "overview" | "abilities" | "options" | "packages"
                                )
                        }
                        "scope" => {
                            value.is_empty() || matches!(value.as_str(), "own" | "deps" | "all")
                        }
                        "visibility" => {
                            value.is_empty()
                                || matches!(value.as_str(), "public" | "internal" | "all")
                        }
                        "owner" => optional(value, is_safe_owner_token),
                        "prefix" => optional(value, is_safe_prefix_token),
                        "extensible" | "writable" => value.is_empty() || value == "true",
                        "q" => value.is_empty(),
                        "page" => is_canonical_page_number(value),
                        _ => false,
                    })
            }
        } else if tail == "packages" {
            non_empty("release")
                && params.iter().all(|(key, value)| match key.as_str() {
                    "release" => is_safe_browse_token(value),
                    "sort" => {
                        value.is_empty()
                            || matches!(
                                value.as_str(),
                                "name"
                                    | "version"
                                    | "license"
                                    | "closure"
                                    | "size"
                                    | "platforms"
                                    | "platform"
                            )
                    }
                    "dir" => value.is_empty() || matches!(value.as_str(), "asc" | "desc"),
                    "filter" => value.is_empty(),
                    "page" => is_canonical_page_number(value),
                    _ => false,
                })
        } else if tail == "images" {
            non_empty("release")
                && params.iter().all(|(key, value)| match key.as_str() {
                    "release" => is_safe_browse_token(value),
                    "target" => {
                        value.is_empty()
                            || matches!(
                                value.as_str(),
                                "bare-metal" | "qemu-kvm" | "openstack" | "vmware" | "hyper-v"
                            )
                    }
                    "channel" | "architecture" | "format" => optional(value, is_safe_browse_token),
                    "q" => value.is_empty(),
                    "page" => is_canonical_page_number(value),
                    _ => false,
                })
        } else if tail == "containers" {
            non_empty("release")
                && params.iter().all(|(key, value)| match key.as_str() {
                    "release" => is_safe_browse_token(value),
                    "channel" | "architecture" => optional(value, is_safe_browse_token),
                    "q" => value.is_empty(),
                    "page" => is_canonical_page_number(value),
                    _ => false,
                })
        } else if tail
            .strip_prefix("packages/")
            .is_some_and(|rest| has_exact_path_segments(rest, 1))
        {
            params.len() == 1
                && params
                    .get("release")
                    .is_some_and(|value| is_safe_browse_token(value))
        } else if tail == "releases/compare" {
            non_empty("from")
                && non_empty("to")
                && params.iter().all(|(key, value)| match key.as_str() {
                    "from" | "to" => is_safe_browse_token(value),
                    _ => false,
                })
        } else if tail == "releases" {
            if params.contains_key("from") || params.contains_key("to") {
                non_empty("from")
                    && non_empty("to")
                    && params.iter().all(|(key, value)| match key.as_str() {
                        "from" | "to" => is_safe_browse_token(value),
                        _ => false,
                    })
            } else {
                params.iter().all(|(key, value)| match key.as_str() {
                    "major" | "minor" => optional(value, is_safe_train_number),
                    "status" => {
                        value.is_empty()
                            || matches!(
                                value.as_str(),
                                "stable" | "candidate" | "edge" | "prerelease" | "lts"
                            )
                    }
                    "page" => is_canonical_page_number(value),
                    _ => false,
                })
            }
        } else if tail == "channels" {
            params.len() == 1
                && params
                    .get("page")
                    .is_some_and(|value| is_canonical_page_number(value))
        } else {
            false
        }
    } else {
        false
    };

    if !allowed {
        return None;
    }

    // Strip empty values for allowlisted optional query parameters submitted
    // by HTML GET facet forms so they hit the same canonical cache key as
    // clean links.
    params.retain(|_, value| !value.is_empty());

    // Normalize default first-page links (`page=1`) to the unpaged URL so
    // page 1 shares a single edge-cache entry with its base route.
    if params.get("page").is_some_and(|value| value == "1") {
        params.remove("page");
    }

    // Normalize default `view=operations` on `/-/abilities` so explicit and
    // implicit operations views share one edge-cache entry.
    if is_abilities
        && params
            .get("view")
            .is_some_and(|value| value == "operations")
    {
        params.remove("view");
    }

    // Normalize default `show=configurable` on `/-/docs` and `scope=own` /
    // `visibility=all` on `/-/docs/<pkg>/<ver>/<plat>`.
    if is_docs_index
        && params
            .get("show")
            .is_some_and(|value| value == "configurable")
    {
        params.remove("show");
    }
    if is_docs_detail {
        if params.get("scope").is_some_and(|value| value == "own") {
            params.remove("scope");
        }
        if params.get("visibility").is_some_and(|value| value == "all") {
            params.remove("visibility");
        }
    }

    let mut canonical = url.clone();
    canonical.set_query(None);
    if !params.is_empty() {
        let mut pairs = canonical.query_pairs_mut();
        for (key, value) in &params {
            pairs.append_pair(key, value);
        }
    }
    Some(canonical)
}

/// Returns whether a browse URL's query string is eligible for anonymous edge
/// caching.
#[must_use]
pub(crate) fn browse_query_cacheable(url: &url::Url) -> bool {
    canonical_browse_url(url).is_some()
}

/// Binds anonymous request variants to one deployment, asset build, and
/// publication/visibility revision context.
pub(crate) fn request_key(
    deployment: &str,
    asset_version: &str,
    revision: BrowseCacheRevision<'_>,
    method: &Method,
    url: &url::Url,
    headers: &HeaderMap,
) -> Option<String> {
    if *method != Method::GET
        || url.scheme() != "https"
        || url.fragment().is_some()
        || headers.contains_key("authorization")
        || headers.contains_key("cookie")
        || headers.contains_key("range")
        || headers.contains_key("transfer-encoding")
        || headers
            .get("content-length")
            .is_some_and(|value| value.as_bytes() != b"0")
        || headers.keys().any(|name| name.as_str().starts_with("if-"))
        || crate::requestshard::anonymous_browse_route(
            method.as_str(),
            url.path(),
            headers.get("accept").and_then(|value| value.to_str().ok()),
            false,
            false,
        )
        .is_none()
    {
        return None;
    }
    let canonical_url = canonical_browse_url(url)?;

    let mut digest = Sha256::new();
    for value in [
        "aos-hybrid-public-cache-v2",
        deployment,
        asset_version,
        canonical_url.as_str(),
    ] {
        digest.update((value.len() as u64).to_be_bytes());
        digest.update(value.as_bytes());
    }
    for optional in [revision.publication, revision.visibility] {
        match optional {
            Some(value) => {
                digest.update([1u8]);
                digest.update((value.len() as u64).to_be_bytes());
                digest.update(value.as_bytes());
            }
            None => {
                digest.update([0u8]);
            }
        }
    }
    for name in ["accept", "accept-encoding", "accept-language"] {
        for value in headers.get_all(name) {
            digest.update((value.as_bytes().len() as u64).to_be_bytes());
            digest.update(value.as_bytes());
        }
        digest.update(0_u64.to_be_bytes());
    }
    Some(format!(
        "{}/_internal/hybrid-public-cache/{}",
        url.origin().ascii_serialization(),
        hex::encode(digest.finalize())
    ))
}

/// Returns the bounded freshness that Native explicitly permits.
///
/// Mutable HTML without an invalidation contract stays at Native. Neither a
/// familiar route nor a successful status upgrades private or unmarked content.
pub(crate) fn response_age(status: u16, headers: &HeaderMap, body_bytes: usize) -> Option<i64> {
    if status != 200 || body_bytes > MAX_CACHE_BODY_BYTES || headers.contains_key("set-cookie") {
        return None;
    }
    let mut public = false;
    let mut immutable = false;
    let mut max_age = None;
    let mut shared_age = None;
    for value in headers.get_all("cache-control") {
        for directive in value.to_str().ok()?.split(',').map(str::trim) {
            let directive = directive.to_ascii_lowercase();
            match directive.as_str() {
                "private" | "no-store" | "no-cache" | "must-revalidate" | "proxy-revalidate" => {
                    return None;
                }
                "public" => public = true,
                "immutable" => immutable = true,
                _ => {
                    if directive.starts_with("private=") || directive.starts_with("no-cache=") {
                        return None;
                    }
                    if let Some(value) = directive.strip_prefix("max-age=") {
                        if max_age.is_some() {
                            return None;
                        }
                        max_age = Some(value.parse::<i64>().ok()?);
                    }
                    if let Some(value) = directive.strip_prefix("s-maxage=") {
                        if shared_age.is_some() {
                            return None;
                        }
                        shared_age = Some(value.parse::<i64>().ok()?);
                    }
                }
            }
        }
    }
    if !public || !immutable || max_age.is_none_or(|age| age <= 0) {
        return None;
    }
    for value in headers.get_all("vary") {
        if value.to_str().ok()?.split(',').any(|name| {
            !matches!(
                name.trim().to_ascii_lowercase().as_str(),
                "accept" | "accept-encoding" | "accept-language"
            )
        }) {
            return None;
        }
    }
    let mut age_headers = headers.get_all("age").iter();
    let age = age_headers
        .next()
        .map(|value| value.to_str().ok()?.parse::<i64>().ok())
        .unwrap_or(Some(0))?;
    if age < 0 || age_headers.next().is_some() {
        return None;
    }
    let fresh = max_age?
        .min(shared_age.unwrap_or(i64::MAX))
        .checked_sub(age)?;
    (fresh > 0).then_some(fresh.min(MAX_CACHE_AGE_SECS))
}

/// Admits either an explicitly `public, immutable` response (up to 60s) or an
/// anonymous public HTML browse page (10s) for front-door [`request_key`]
/// caching.
///
/// Storage byte-delivery caching ([`delivery_key`]) continues to use
/// [`response_age`] directly and never admits mutable HTML.
#[must_use]
pub(crate) fn front_response_policy(
    status: u16,
    headers: &HeaderMap,
    body_bytes: usize,
) -> Option<FrontCachePolicy> {
    if let Some(age_secs) = response_age(status, headers, body_bytes) {
        return Some(FrontCachePolicy::Immutable { age_secs });
    }
    if body_bytes > MAX_BROWSE_HTML_CACHE_BODY_BYTES {
        return None;
    }
    let content_type = headers
        .get("content-type")
        .and_then(|value| value.to_str().ok());
    let mut cache_controls = Vec::new();
    for value in headers.get_all("cache-control") {
        cache_controls.push(value.to_str().ok()?);
    }
    let joined_cache_control = if cache_controls.is_empty() {
        None
    } else {
        Some(cache_controls.join(", "))
    };
    let has_set_cookie = headers.contains_key("set-cookie");
    if !browse_response_cacheable(
        status,
        content_type,
        joined_cache_control.as_deref(),
        has_set_cookie,
    ) {
        return None;
    }
    for value in headers.get_all("vary") {
        if value.to_str().ok()?.split(',').any(|name| {
            !matches!(
                name.trim().to_ascii_lowercase().as_str(),
                "accept" | "accept-encoding" | "accept-language"
            )
        }) {
            return None;
        }
    }
    Some(FrontCachePolicy::BrowseHtml {
        age_secs: BROWSE_HTML_CACHE_AGE_SECS,
    })
}
