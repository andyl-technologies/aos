//! The shared, session-aware no-JS browse handlers and JSON read API.
//!
//! The human browse surface is served from one code path on both deployment
//! targets, **identically branded, searchable, session-aware, and
//! private-visibility-aware**. These functions sit one level below the
//! transport: each takes the shared [`RpcService`] and the request's
//! headers/query, resolves the caller's session (so a member sees their org's
//! internal and any granted-private registries while an anonymous visitor sees
//! public only), reads the rich [`db`](aos_hub_db::db) record types, and
//! returns a [`Rendered`] outcome the transport layer ([`crate::connect`])
//! turns into an HTTP response. They are free of `axum` extractors (only
//! `axum::http` *types*) so the same functions drive the native hub and the
//! Cloudflare Worker (whose handler futures are `?Send`).
//!
//! # URL grammar
//!
//! Human pages and the JSON read API live under the reserved `/-/` segment so
//! they can never shadow the machine surface that owns the registry root:
//!
//! ```text
//! /                                hub home — registries (?q= search)
//! /-/search                        search everything visible (see `web::search`)
//! /{slug}/-/                       registry home (HTML)
//! /{slug}/-/packages               package index (HTML; ?filter/?sort/?page)
//! /{slug}/-/packages/{name}        package detail (HTML)
//! /{slug}/-/abilities              release ability graph (HTML; ?release/?platform)
//! /{slug}/-/images                 signed system-image downloads (HTML)
//! /{slug}/-/containers             public OCI repository index (HTML)
//! /{slug}/-/containers/repository  repository and tags (?repository=)
//! /{slug}/-/containers/tag         tag, digest, and platforms (?repository=&tag=)
//! /{slug}/-/containers/manifest    immutable manifest (?repository=&digest=)
//! /{slug}/-/channels               channel index (HTML)
//! /{slug}/-/channels/{name}        channel 256-partition grid (HTML; ?bucket)
//! /{slug}/-/releases               releases (HTML)
//! /{slug}/-/health                 redirects to registry settings
//! /{slug}/-/api/registry           registry meta + index (JSON)
//! /{slug}/-/api/packages           package list (JSON)
//! /{slug}/-/api/packages/{name}    package detail (JSON)
//! /{slug}/-/api/v1/abilities       canonical release ability graph (JSON)
//! /{slug}/-/api/channels           channel list (JSON)
//! /{slug}/-/api/releases           releases (JSON)
//! ```
//!
//! # Visibility
//!
//! The HTML pages enforce the hub's access matrix end to end (see [`Viewer`]): a registry under a
//! soft-deleted org `404`s; `public` (and any unowned registry) is readable by
//! anyone; `internal` requires a session member of the owning org; `private`
//! (and any unknown visibility, fail-closed) requires `Read` at the registry
//! scope from a session *or* a bearer JWT. A hidden registry renders as `404`,
//! never `403`, so its existence is not disclosed. The JSON `/-/api/…` reads are
//! **public-only**: they pass no auth to [`RpcService`] (neither session cookie
//! nor bearer), so only `public` registries resolve and everything else is a
//! `404` — the same shape the Worker served before.
//!
//! # Delivery status
//!
//! The exact control authority renders every visible registry, including ones
//! its host does not deliver. When the route dispatcher admits a request to
//! the control-plane router it attaches the host's enabled routes as a
//! [`HostRoutes`]; the hub home then badges registries without a ready route
//! on this host, and the registry home explains why (see
//! [`host_delivery`]). Content negotiation keeps a
//! registry with no enabled route on this host a `404` for machine clients.

mod access;
mod api;
mod caches;
mod containers;
mod images;
mod packages;
mod query;
mod registry;
mod releases;

pub(crate) use access::{
    Viewer, browse_rate_limited, can_read_cache, can_read_registry, load_visible, session_indicator,
};
pub use api::*;
pub use caches::{cache_closure, cache_home, cache_object, cache_objects};
pub use containers::{
    container_manifest, container_repositories, container_repository, container_tag, containers,
};
pub use images::images;
pub use packages::{
    documentation, documentation_compare, documentation_package, documentation_search, package,
    packages,
};
pub use query::BrowseQuery;
pub use registry::{abilities, channel, channels, home, registry_home};
pub use releases::{release, releases};

/// Visibility checks a list resolves at the same time.
///
/// Bounds the statements in flight, so a large instance issues a steady stream
/// instead of one burst.
pub(crate) const VISIBILITY_FANOUT: usize = 16;

/// The outcome of a browse handler: an HTML page, a JSON document, a redirect,
/// a rate-limit refusal, or a miss.
///
/// The transport layer ([`crate::connect`]) maps these to responses:
/// [`Rendered::Html`] to a `200` `text/html` with the strict `default-src
/// 'self'` CSP, [`Rendered::PrivateHtml`] to the same document response with
/// private no-store cache controls, [`Rendered::Json`] to a `200` `application/json`,
/// [`Rendered::Redirect`] to a `308 Permanent Redirect`,
/// [`Rendered::TooManyRequests`] to a `429` with a `Retry-After`, and
/// [`Rendered::NotFound`] to a bare `404` (which the visibility matrix returns
/// for a hidden or absent registry alike, never disclosing the difference).
#[derive(Debug, Clone)]
pub enum Rendered {
    /// A complete HTML document.
    Html(String),
    /// Session- or bearer-visible HTML, never stored in a shared HTTP cache.
    PrivateHtml(String),
    /// A producer-supplied HTML document served under a `sandbox` CSP.
    ProducerHtml(String),
    /// A plain-text document (`text/plain; charset=utf-8`), such as `nix-cache-info`.
    Text(String),
    /// A serialized JSON document.
    Json(String),
    /// Session-visible browser data, never stored in a shared HTTP cache.
    PrivateJson(String),
    /// A mutable selected JSON resource with a strong current entity tag.
    RevalidatedJson { body: String, etag: String },
    /// An immutable serialized JSON object and its strong SHA-256 entity tag.
    ImmutableJson { body: String, etag: String },
    /// A permanent redirect to the carried location (`/{slug}` → `/{slug}/`).
    Redirect(String),
    /// A resolved mutable preference or selection, never cached as a permanent route.
    TemporaryRedirect(String),
    /// The per-IP browse budget is exhausted; carries the `Retry-After` seconds.
    TooManyRequests(i64),
    /// A malformed browse query with a safe explanation.
    BadRequest(&'static str),
    /// The resource does not exist or is not visible to this caller.
    NotFound,
    /// The registry exists and is visible, but a non-HTML client requested it
    /// and the surface ships no machine `index.html` to satisfy the `Accept`
    /// (content negotiation: `406 Not Acceptable`).
    NotAcceptable,
    /// Required topology configuration is absent or temporarily unreadable.
    ServiceUnavailable,
    /// A browser capability is disabled; carries a safe explanation for its page.
    PageUnavailable(&'static str),
}

/// Pairs each committed cache address with its client priority.
fn resolved_cache_urls(
    entries: Vec<aos_hub_db::db::RegistryCacheStackEntryRecord>,
) -> Vec<(String, u32)> {
    entries
        .into_iter()
        .filter_map(|entry| {
            u32::try_from(entry.resolved_priority)
                .ok()
                .map(|priority| (entry.committed_url, priority))
        })
        .collect()
}
