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
//! /{slug}/-/health                 per-registry health (HTML)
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
//! The HTML pages enforce the hub's access matrix end to end (the same
//! matrix the producer console's
//! [`authorize_registry_read`](crate::web::console::handlers) applies, reused
//! here over [`RpcService`]'s database and JWT keys): a registry under a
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

use aos_hub_model::clock::Instant;

use axum::http::{HeaderMap, header};

use aos_hub_api as pb;

use crate::ratelimit::RateClass;
use crate::ratelimit::RateDecision;
use crate::service::RpcService;
use crate::web::browse_pages as pages;
use crate::web::console::handlers::resolved_client_ip;
use crate::web::console_render::SessionIndicator;
use crate::web::host_delivery;
use crate::web::host_delivery::HostRoutes;
use crate::web::session;
use aos_hub_db::db::IndexStatus;
use aos_hub_db::db::RegistryRecord;
use aos_hub_model::domain::Permission;
use aos_hub_model::domain::Principal;
use aos_hub_model::domain::Scope;
use aos_hub_model::domain::iam;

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

/// Maximum packages loaded for one browse page view.
///
/// The browse UI filters, sorts, and paginates in Rust over the whole package
/// `Vec` (the filter is a rich expression that does not push cleanly into SQL),
/// so a registry indexed with an arbitrarily large package set would otherwise
/// let an attacker dictate the per-request memory and CPU cost. The set is
/// capped here with a DB-side `LIMIT`; the page renders a "first N of many"
/// notice when the cap bites. Combined with the per-IP browse rate limit
/// ([`RateClass::BrowseSearch`]) this bounds the work one browse request can
/// force. Sized far above any realistic registry so normal browsing is never
/// truncated.
const MAX_BROWSE_PACKAGES: usize = 10_000;

/// Display cap for the package detail's "required by" reverse-dependency list.
const REVERSE_DEP_CAP: usize = 100;

/// Maximum distinct values embedded per field for the filter autocomplete.
const VALUE_CAP: usize = 500;

/// Current Unix time in seconds.
fn now_secs() -> i64 {
    aos_hub_model::clock::now_unix_secs()
}

/// Map any read error to a browse miss, and `None` to a miss.
fn or_not_found<T>(result: Result<T, crate::service::RpcError>) -> Option<T> {
    result.ok()
}

/// Pull the raw `Authorization` header value, if present and ASCII.
fn auth_header(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

/// Whether the request's `Accept` header admits an HTML response.
///
/// An absent header is treated as a browser (HTML); a present header must list
/// `text/html`, `text/*`, or `*/*` somewhere.
fn accepts_html(headers: &HeaderMap) -> bool {
    let Some(accept) = headers.get(header::ACCEPT).and_then(|v| v.to_str().ok()) else {
        return true;
    };
    accept.split(',').any(|part| {
        let mt = part.split(';').next().unwrap_or("").trim();
        mt.eq_ignore_ascii_case("text/html") || mt.eq_ignore_ascii_case("text/*") || mt == "*/*"
    })
}

/// Resolve the masthead [`SessionIndicator`] for the request.
///
/// Reads the `__Host-aos_session` cookie and resolves the signed-in email, so
/// the page chrome reflects the login state. An anonymous or invalid cookie (or
/// any database error) yields the anonymous indicator.
pub(super) async fn session_indicator(svc: &RpcService, headers: &HeaderMap) -> SessionIndicator {
    // Resolve through the KV read-through cache when one is attached (off the
    // relational read path), else straight from the database.
    let resolved = match session::session_secret_from_headers(headers) {
        Some(secret) => svc.resolve_session_cached(&secret).await,
        None => Ok(None),
    };
    match resolved {
        Ok(Some(resolved)) => SessionIndicator::signed_in(resolved.email),
        _ => SessionIndicator::default(),
    }
}

/// Rate-limit a browse/search request, keyed on the deployment-resolved client
/// IP, returning `Some(Rendered::TooManyRequests)` when the budget is spent.
///
/// Reads the ingress-stamped client IP via [`resolved_client_ip`] (see
/// [`CLIENT_IP_HEADER`](crate::web::console::CLIENT_IP_HEADER)) and meters it
/// under [`RateClass::BrowseSearch`]. The expensive anonymous page kinds (the
/// hub home scan and the package index re-load + filter + sort) call this so no
/// entrypoint is an unthrottled hole.
pub(super) async fn browse_rate_limited(svc: &RpcService, headers: &HeaderMap) -> Option<Rendered> {
    let ip = resolved_client_ip(headers);
    match svc
        .ratelimit
        .check(RateClass::BrowseSearch, &ip, now_secs())
        .await
    {
        RateDecision::Limited { retry_after } => Some(Rendered::TooManyRequests(retry_after)),
        RateDecision::Allowed => None,
    }
}

/// Returns whether `auth` satisfies any SSO enforcement policy covering the
/// session's user. Fails closed on database errors.
async fn session_satisfies_auth_policy(
    svc: &RpcService,
    auth: &aos_hub_db::db::SessionAuth,
) -> bool {
    let Ok(Some(email)) = svc.db.user_email(auth.user_id).await else {
        return false;
    };
    let Ok(providers) = svc
        .db
        .enforced_sso_providers(&email, Some(auth.user_id))
        .await
    else {
        return false;
    };
    if providers.is_empty() {
        return true;
    }
    let Ok(instance_owner) = svc.db.user_is_instance_owner(auth.user_id).await else {
        return false;
    };
    if instance_owner
        && matches!(
            auth.authentication,
            aos_hub_db::db::SessionAuthentication::Password
        )
    {
        return true;
    }
    if matches!(
        auth.authentication,
        aos_hub_db::db::SessionAuthentication::MagicLink
    ) {
        let org_ids: Vec<i64> = providers.iter().map(|provider| provider.org_id).collect();
        if svc
            .db
            .user_owns_all_orgs(auth.user_id, &org_ids)
            .await
            .unwrap_or(false)
        {
            return true;
        }
    }
    let first = &providers[0];
    let one_issuer = providers
        .iter()
        .all(|provider| provider.issuer == first.issuer);
    matches!(
        &auth.authentication,
        aos_hub_db::db::SessionAuthentication::Oidc(issuer)
            if one_issuer && issuer == &first.issuer
    )
}

/// Whether the request's session user holds `permission` at `scope` under
/// current memberships and SSO authentication policy.
async fn session_allows(
    svc: &RpcService,
    headers: &HeaderMap,
    scope: &Scope,
    permission: Permission,
) -> bool {
    let Some(secret) = session::session_secret_from_headers(headers) else {
        return false;
    };
    let Ok(Some(auth)) = svc.db.validate_session(&secret).await else {
        return false;
    };
    if !session_satisfies_auth_policy(svc, &auth).await {
        return false;
    }
    let Ok(grants) = svc.db.effective_scopes(Principal::user(auth.user_id)).await else {
        return false;
    };
    let Ok(Some(context)) = svc.db.authorization_context(scope.as_str()).await else {
        return false;
    };
    let allowed = iam::allow(&grants, permission, &context);
    aos_hub_db::hybrid_ingress::observation::record_existing_outcome(
        if permission == Permission::Read {
            "browse_session_read"
        } else {
            "browse_session_permission"
        },
        allowed,
        &(
            auth.user_id,
            &auth.owner_incarnation,
            &auth.session_id_hash,
            scope.as_str(),
            aos_hub_db::hybrid_ingress::observation::grant_projection(&grants),
        ),
    );
    allowed
}

async fn session_allows_read(svc: &RpcService, headers: &HeaderMap, scope: &Scope) -> bool {
    session_allows(svc, headers, scope, Permission::Read).await
}

/// Whether the request's session user holds any membership covering `org_id`.
async fn session_is_org_member(svc: &RpcService, headers: &HeaderMap, org_id: i64) -> bool {
    let Some(org) = svc.db.org_by_id(org_id).await.ok().flatten() else {
        return false;
    };
    session_allows_read(svc, headers, &Scope::parse(&org.stable_id)).await
}

/// Whether a bearer JWT in `headers` grants `permission` at `scope`.
async fn bearer_allows(
    svc: &RpcService,
    headers: &HeaderMap,
    scope: &Scope,
    permission: Permission,
) -> bool {
    let Some(value) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let Some(token) = aos_core::net::extract_bearer_token(value) else {
        return false;
    };
    match svc.jwt_keys.verify(token) {
        Ok(claims) => svc
            .require_permission(&claims, permission, scope)
            .await
            .is_ok(),
        Err(_) => false,
    }
}

async fn bearer_allows_read(svc: &RpcService, headers: &HeaderMap, scope: &Scope) -> bool {
    bearer_allows(svc, headers, scope, Permission::Read).await
}

/// Whether the caller in `headers` may see `registry` at all (the session-aware
/// visibility filter; see the module-level "Visibility" docs for the matrix).
///
/// Reused from the native hub's `can_read_registry`/the producer console's
/// `authorize_registry_read`: a registry under a soft-deleted org is hidden;
/// `public` (and any unowned registry) is visible to anyone; `internal` is
/// visible to a session member of the owning org; `private` (and any unknown
/// visibility, fail-closed) is visible only when a session or bearer token
/// grants `Read` at the registry scope.
pub(crate) async fn can_read_registry(
    svc: &RpcService,
    registry: &RegistryRecord,
    headers: &HeaderMap,
) -> bool {
    if let Some(org_id) = registry.org_id
        && !matches!(svc.db.org_is_active(org_id).await, Ok(true))
    {
        observe_registry_read_policy(registry, false);
        return false;
    }
    let allowed = match registry.visibility.as_str() {
        "public" => true,
        "internal" => match registry.org_id {
            None => true,
            Some(org_id) => session_is_org_member(svc, headers, org_id).await,
        },
        _ => {
            let Ok(scope_key) = svc.db.registry_authorization_scope(registry.id).await else {
                observe_registry_read_policy(registry, false);
                return false;
            };
            let scope = Scope::parse(&scope_key);
            session_allows_read(svc, headers, &scope).await
                || bearer_allows_read(svc, headers, &scope).await
        }
    };
    observe_registry_read_policy(registry, allowed);
    allowed
}

fn observe_registry_read_policy(registry: &RegistryRecord, allowed: bool) {
    aos_hub_db::hybrid_ingress::observation::record_existing_outcome(
        "browse_registry_read_policy",
        allowed,
        &(
            registry.id,
            &registry.stable_id,
            &registry.scope_key,
            registry.org_id,
            &registry.visibility,
        ),
    );
}

/// Load a registry by slug, enforcing visibility, plus its index status.
///
/// Returns `None` (rendered as `404`) when the registry does not exist *or* is
/// not visible to this caller — the two are deliberately indistinguishable.
pub(super) async fn load_visible(
    svc: &RpcService,
    headers: &HeaderMap,
    slug: &str,
) -> Option<(RegistryRecord, Option<IndexStatus>)> {
    let registry = svc.db.registry_by_slug(slug).await.ok().flatten()?;
    if !can_read_registry(svc, &registry, headers).await {
        return None;
    }
    let status = svc.db.index_status(registry.id).await.ok().flatten();
    if auth_header(headers).is_none()
        && session::session_secret_from_headers(headers).is_none()
        && let Some(kv) = &svc.kv
        && matches!(crate::directory::read(kv.as_ref()).await, Ok(None))
    {
        let _ = crate::directory::rebuild(&svc.db, kv.as_ref()).await;
    }
    Some((registry, status))
}

/// Whether the session user may configure or publish in `registry`, allowing
/// the registry home to render its management link. False for anonymous users
/// and on any authorization lookup error.
async fn manage_link(svc: &RpcService, registry: &RegistryRecord, headers: &HeaderMap) -> bool {
    let Some(secret) = session::session_secret_from_headers(headers) else {
        return false;
    };
    let Ok(Some(auth)) = svc.db.validate_session(&secret).await else {
        return false;
    };
    if !session_satisfies_auth_policy(svc, &auth).await {
        return false;
    }
    let Ok(grants) = svc.db.effective_scopes(Principal::user(auth.user_id)).await else {
        return false;
    };
    let Ok(scope_key) = svc.db.registry_authorization_scope(registry.id).await else {
        return false;
    };
    let Ok(Some(context)) = svc.db.authorization_context(&scope_key).await else {
        return false;
    };
    iam::allow(&grants, Permission::RegistryConfigure, &context)
        || iam::allow(&grants, Permission::Publish, &context)
}

/// Collect strings into a sorted, de-duplicated, length-capped vector, dropping
/// empties — the shape every filter-autocomplete value list takes.
fn distinct_capped(values: impl Iterator<Item = String>) -> Vec<String> {
    let mut out: Vec<String> = values.filter(|v| !v.is_empty()).collect();
    out.sort_unstable();
    out.dedup();
    out.truncate(VALUE_CAP);
    out
}

/// Parsed browse query parameters (`?q`/`?filter`/`?sort`/`?dir`/`?page`).
///
/// `q` is the hub-home substring search; the package index uses `filter` (a
/// [`crate::filter`] expression) with `sort`/`dir` column ordering; `page`
/// paginates every list. Built from the raw URL query string by
/// [`BrowseQuery::parse`] (the transport has no typed extractor in the
/// runtime-neutral handlers).
#[derive(Debug, Default, Clone, serde::Serialize)]
pub struct BrowseQuery {
    /// Hub-home registries substring search.
    pub q: Option<String>,
    /// Legacy document-local anchor key.
    pub doc_key: Option<String>,
    /// Stable configuration subtree identity.
    pub root: Option<String>,
    /// Documentation folder listing: `all` flattens every option beneath the root.
    pub view: Option<String>,
    /// Release directory filter: first version field (the calendar year).
    pub major: Option<String>,
    /// Release directory filter: second version field (the monthly train).
    pub minor: Option<String>,
    /// Release directory filter: `stable`, `candidate`, `edge`, or `prerelease`.
    pub status: Option<String>,
    /// Exact documented option or guide variant.
    pub entry: Option<String>,
    /// Exact package guide entry anchoring document-scoped navigation.
    pub package_entry: Option<String>,
    /// Search scope: release (default) or subtree.
    pub scope: Option<String>,
    /// Opaque cursor for additional variants at the selected node.
    pub variant_cursor: Option<String>,
    /// Documentation result-kind filter.
    pub kind: Option<String>,
    /// Package-index filter expression.
    pub filter: Option<String>,
    /// Package-index sort column token.
    pub sort: Option<String>,
    /// Package-index sort direction token.
    pub dir: Option<String>,
    /// Requested 1-based page.
    pub page: Option<usize>,
    /// Requested public JSON API page size.
    pub page_size: Option<u32>,
    /// Opaque public JSON API page token.
    pub page_token: Option<String>,
    /// Channel-calculator bucket (`?bucket=`).
    pub bucket: Option<String>,
    /// Exact system-image release filter.
    pub release: Option<String>,
    /// Exact system-image channel filter.
    pub channel: Option<String>,
    /// Exact image or OCI container architecture filter.
    pub architecture: Option<String>,
    /// Exact system-image format filter.
    pub format: Option<String>,
    /// Exact system-image target filter.
    pub target: Option<String>,
    /// Documentation option-path prefix filter.
    pub prefix: Option<String>,
    /// Documentation option owner package or root filter.
    pub owner: Option<String>,
    /// Documentation option type-signature filter.
    #[serde(rename = "type")]
    pub option_type: Option<String>,
    /// Filters options that other packages may extend.
    pub extensible: Option<bool>,
    /// Source package version for a documentation comparison.
    pub from: Option<String>,
    /// Destination package version for a documentation comparison.
    pub to: Option<String>,
    /// Exact package platform selection.
    pub platform: Option<String>,
    /// Exact package version selection.
    pub version: Option<String>,
    /// Exact OCI repository selected on a public container detail page.
    pub repository: Option<String>,
    /// Exact OCI tag selected on a public container tag page.
    pub tag: Option<String>,
    /// Exact OCI manifest or package-documentation digest selected on a detail page.
    pub digest: Option<String>,
    /// Opaque OCI administration cursor for the next public result page.
    pub cursor: Option<String>,
}

impl BrowseQuery {
    /// Pins an initial preference or commit alias while retaining page filters.
    pub(super) fn pin_release(
        &self,
        path: &str,
        context: &super::release_browse::ReleaseContext,
    ) -> Option<Rendered> {
        let release = context.query_value()?;
        if self.release.as_deref() == Some(release) {
            return None;
        }
        let mut selected = self.clone();
        selected.release = Some(release.to_string());
        let Ok(serde_json::Value::Object(fields)) = serde_json::to_value(selected) else {
            return Some(Rendered::ServiceUnavailable);
        };
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        for (key, value) in fields {
            match value {
                serde_json::Value::Null => {}
                serde_json::Value::String(value) => {
                    query.append_pair(&key, &value);
                }
                value => {
                    query.append_pair(&key, &value.to_string());
                }
            }
        }
        Some(Rendered::TemporaryRedirect(format!(
            "{path}?{}",
            query.finish()
        )))
    }

    /// Parse the recognized keys from a raw URL query string (`None` when there
    /// is no query); unknown keys are ignored.
    #[must_use]
    pub fn parse(query: Option<&str>) -> Self {
        let mut out = BrowseQuery::default();
        let Some(query) = query else {
            return out;
        };
        for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
            match key.as_ref() {
                "doc_key" => out.doc_key = Some(value.into_owned()),
                "root" => out.root = Some(value.into_owned()),
                "view" => out.view = Some(value.into_owned()),
                "major" => out.major = Some(value.into_owned()),
                "minor" => out.minor = Some(value.into_owned()),
                "status" => out.status = Some(value.into_owned()),
                "entry" => out.entry = Some(value.into_owned()),
                "package_entry" => out.package_entry = Some(value.into_owned()),
                "scope" => out.scope = Some(value.into_owned()),
                "variant_cursor" => out.variant_cursor = Some(value.into_owned()),
                "q" => out.q = Some(value.into_owned()),
                "kind" => out.kind = Some(value.into_owned()),
                "filter" => out.filter = Some(value.into_owned()),
                "sort" => out.sort = Some(value.into_owned()),
                "dir" => out.dir = Some(value.into_owned()),
                "bucket" => out.bucket = Some(value.into_owned()),
                "release" => out.release = Some(value.into_owned()),
                "channel" => out.channel = Some(value.into_owned()),
                "architecture" => out.architecture = Some(value.into_owned()),
                "format" => out.format = Some(value.into_owned()),
                "target" => out.target = Some(value.into_owned()),
                "prefix" => out.prefix = Some(value.into_owned()),
                "owner" => out.owner = Some(value.into_owned()),
                "type" => out.option_type = Some(value.into_owned()),
                "extensible" => out.extensible = value.parse().ok(),
                "from" => out.from = Some(value.into_owned()),
                "to" => out.to = Some(value.into_owned()),
                "platform" => out.platform = Some(value.into_owned()),
                "version" => out.version = Some(value.into_owned()),
                "repository" => out.repository = Some(value.into_owned()),
                "tag" => out.tag = Some(value.into_owned()),
                "digest" => out.digest = Some(value.into_owned()),
                "cursor" => out.cursor = Some(value.into_owned()),
                "page" => out.page = value.parse().ok(),
                "page_size" => out.page_size = value.parse().ok(),
                "page_token" => out.page_token = Some(value.into_owned()),
                _ => {}
            }
        }
        out
    }

    /// The trimmed, non-empty hub-home query, if any.
    fn query(&self) -> Option<&str> {
        self.q.as_deref().map(str::trim).filter(|q| !q.is_empty())
    }

    /// The trimmed, non-empty filter expression, if any.
    fn filter(&self) -> Option<&str> {
        self.filter
            .as_deref()
            .map(str::trim)
            .filter(|f| !f.is_empty())
    }

    /// The trimmed, non-empty bucket text, if any.
    fn bucket(&self) -> Option<&str> {
        self.bucket
            .as_deref()
            .map(str::trim)
            .filter(|b| !b.is_empty())
    }

    /// The requested 1-based page, clamped to at least 1.
    pub(super) fn page_number(&self) -> usize {
        self.page.unwrap_or(1).max(1)
    }
}

/// Maximum number of registries whose visibility + index status the instance
/// home resolves concurrently.
///
/// Bounds the in-flight relational fan-out so a large instance issues a steady wave of
/// statements rather than one giant burst, while still collapsing the page's
/// per-registry N+1 from a serial chain into a handful of round-trip waves.
const HOME_RESOLVE_FANOUT: usize = 16;

/// The hub home page: every registry visible to the caller, with `?q=` search.
///
/// Anonymous and expensive (it scans and visibility-filters every registry), so
/// it is rate-limited per IP. Renders the rich, branded, session-aware instance
/// home; a read failure renders the empty list rather than erroring.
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
    let mut rows: Vec<(RegistryRecord, Option<IndexStatus>)> = Vec::new();
    if let Ok(registries) = svc.db.list_registries().await {
        use futures_util::stream::StreamExt as _;
        // Resolve each registry's visibility and index status concurrently
        // rather than as a serial per-registry chain of database round-trips — the
        // classic N+1 that made the instance home scale its latency with the
        // registry count. `buffered` caps the in-flight fan-out (so a large
        // instance does not issue hundreds of simultaneous statements) and
        // preserves the listing order the page paginates on.
        let resolved: Vec<Option<(RegistryRecord, Option<IndexStatus>)>> =
            futures_util::stream::iter(registries.into_iter().map(|registry| async move {
                // Non-disclosure: only list registries this caller could open.
                if !can_read_registry(svc, &registry, headers).await {
                    return None;
                }
                let status = svc.db.index_status(registry.id).await.ok().flatten();
                Some((registry, status))
            }))
            .buffered(HOME_RESOLVE_FANOUT)
            .collect()
            .await;
        rows.extend(resolved.into_iter().flatten());
    }
    Rendered::Html(pages::instance_home(
        &rows,
        query.query(),
        query.page_number(),
        started,
        &session,
        host_routes,
    ))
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
            super::release_browse::ReleaseContext::load(&svc.db, registry.id, None, false),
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

/// The package index page (HTML): apply `?filter`, `?sort`/`?dir`, `?page`.
///
/// Anonymous and expensive (full reload + filter + sort), so it is rate-limited
/// per IP. A malformed filter expression is surfaced inline and the unfiltered
/// list is shown.
pub async fn packages(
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
    let session = session_indicator(svc, headers).await;
    package_index_html(
        &svc.db,
        &registry,
        status.as_ref(),
        query,
        started,
        &session,
    )
    .await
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
    let context = match super::release_browse::ReleaseContext::load(
        &svc.db,
        registry.id,
        query.release.as_deref(),
        false,
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    if let Some(redirect) = query.pin_release(&format!("/{slug}/-/abilities"), &context) {
        return redirect;
    }
    let Some(release) = context.selected() else {
        return Rendered::NotFound;
    };
    let graph = match svc
        .native_release_graph_for_registry(
            registry.id,
            release,
            query.platform.as_deref().unwrap_or_default(),
        )
        .await
    {
        Ok(graph) => graph,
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
    let session = session_indicator(svc, headers).await;
    match super::ability_graph_page::page(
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
    let context = match super::release_browse::ReleaseContext::load(
        &svc.db,
        registry.id,
        query.release.as_deref(),
        true,
    )
    .await
    {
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

/// Lists the immutable container roots belonging to the selected release.
pub async fn containers(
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
    if !svc.container_rollout.pull {
        return Rendered::PageUnavailable("Container browsing is not enabled for this Hub.");
    }
    let context = match super::release_browse::ReleaseContext::load(
        &svc.db,
        registry.id,
        query.release.as_deref(),
        true,
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    if let Some(redirect) = query.pin_release(&format!("/{slug}/-/containers"), &context) {
        return redirect;
    }
    let (containers, authority, session) = futures_util::future::join3(
        svc.db.list_release_browse_containers(registry.id),
        svc.container_distribution_authority(registry.id),
        session_indicator(svc, headers),
    )
    .await;
    let Ok(containers) = containers else {
        return Rendered::ServiceUnavailable;
    };
    Rendered::Html(super::container_browse_pages::release_index(
        &registry,
        status.as_ref(),
        &context,
        &containers,
        authority.ok().flatten().as_deref(),
        query,
        started,
        &session,
    ))
}

/// Lists OCI repositories visible through one registry.
///
/// Anonymous callers can open this page only for public registries. Internal
/// and private registries retain the same session-aware non-disclosure policy
/// as every other browse page.
pub async fn container_repositories(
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
    if !svc.container_rollout.pull {
        return Rendered::PageUnavailable("Container browsing is not enabled for this Hub.");
    }
    let filter = aos_hub_db::db::OciRepositoryListFilter {
        repository_prefix: query.query().map(str::to_string),
        lifecycle_state: Some("active".to_string()),
    };
    let Ok(page) = svc
        .db
        .list_oci_admin_repositories(
            registry.id,
            &filter,
            aos_hub_db::db::OCI_ADMIN_MAX_PAGE_SIZE,
            query.cursor.as_deref(),
        )
        .await
    else {
        return Rendered::NotFound;
    };
    let authority = svc
        .container_distribution_authority(registry.id)
        .await
        .ok()
        .flatten();
    let session = session_indicator(svc, headers).await;
    Rendered::Html(crate::web::container_browse_pages::repository_index(
        &registry,
        status.as_ref(),
        &page.items,
        authority.as_deref(),
        query.query(),
        page.next_cursor.as_deref(),
        started,
        &session,
    ))
}

/// Shows one OCI repository and its current public tag pointers.
pub async fn container_repository(
    svc: &RpcService,
    headers: &HeaderMap,
    slug: &str,
    query: &BrowseQuery,
) -> Rendered {
    if let Some(limited) = browse_rate_limited(svc, headers).await {
        return limited;
    }
    let Some(repository_name) = query.repository.as_deref() else {
        return Rendered::NotFound;
    };
    let Ok(repository_name) = aos_oci_types::RepositoryName::parse(repository_name) else {
        return Rendered::NotFound;
    };
    let started = Instant::now();
    let Some((registry, status)) = load_visible(svc, headers, slug).await else {
        return Rendered::NotFound;
    };
    if !svc.container_rollout.pull {
        return Rendered::PageUnavailable("Container browsing is not enabled for this Hub.");
    }
    let Ok(Some(repository)) = svc
        .db
        .oci_admin_repository(registry.id, &repository_name)
        .await
    else {
        return Rendered::NotFound;
    };
    if let Some(release) = query.release.as_deref() {
        let context = match super::release_browse::ReleaseContext::load(
            &svc.db,
            registry.id,
            Some(release),
            false,
        )
        .await
        {
            Ok(context) => context,
            Err(response) => return response,
        };
        let Ok(containers) = svc.db.list_release_browse_containers(registry.id).await else {
            return Rendered::ServiceUnavailable;
        };
        let containers = containers
            .into_iter()
            .filter(|container| {
                container.repository == repository_name
                    && Some(container.release.as_str()) == context.selected()
            })
            .collect::<Vec<_>>();
        if containers.len() == 1 {
            let container = &containers[0];
            return Rendered::TemporaryRedirect(format!(
                "/{slug}/-/containers/manifest?repository={}&digest={}&release={}",
                super::console_render::urlencode(repository_name.as_str()),
                super::console_render::urlencode(&container.digest.to_string()),
                super::console_render::urlencode(&container.release)
            ));
        }
        let authority = svc
            .container_distribution_authority(registry.id)
            .await
            .ok()
            .flatten();
        return Rendered::Html(super::container_browse_pages::release_index(
            &registry,
            status.as_ref(),
            &context,
            &containers,
            authority.as_deref(),
            query,
            started,
            &session_indicator(svc, headers).await,
        ));
    }
    let Ok(page) = svc
        .db
        .list_oci_admin_tags(
            registry.id,
            &repository_name,
            &aos_hub_db::db::OciTagListFilter::default(),
            aos_hub_db::db::OCI_ADMIN_MAX_PAGE_SIZE,
            query.cursor.as_deref(),
        )
        .await
    else {
        return Rendered::NotFound;
    };
    let authority = svc
        .container_distribution_authority(registry.id)
        .await
        .ok()
        .flatten();
    let session = session_indicator(svc, headers).await;
    Rendered::Html(crate::web::container_browse_pages::repository(
        &registry,
        status.as_ref(),
        &repository,
        &page.items,
        authority.as_deref(),
        page.next_cursor.as_deref(),
        started,
        &session,
    ))
}

/// Shows one current OCI tag, its immutable target, and runnable platforms.
pub async fn container_tag(
    svc: &RpcService,
    headers: &HeaderMap,
    slug: &str,
    query: &BrowseQuery,
) -> Rendered {
    if let Some(limited) = browse_rate_limited(svc, headers).await {
        return limited;
    }
    let (Some(repository), Some(tag)) = (query.repository.as_deref(), query.tag.as_deref()) else {
        return Rendered::NotFound;
    };
    let (Ok(repository), Ok(tag)) = (
        aos_oci_types::RepositoryName::parse(repository),
        aos_oci_types::Tag::parse(tag),
    ) else {
        return Rendered::NotFound;
    };
    let started = Instant::now();
    let Some((registry, status)) = load_visible(svc, headers, slug).await else {
        return Rendered::NotFound;
    };
    if !svc.container_rollout.pull {
        return Rendered::PageUnavailable("Container browsing is not enabled for this Hub.");
    }
    let Ok(Some(tag_record)) = svc
        .db
        .resolve_oci_admin_tag(registry.id, &repository, &tag)
        .await
    else {
        return Rendered::NotFound;
    };
    let reference = aos_oci_types::ManifestReference::Digest(tag_record.digest);
    let Ok(Some(manifest)) = svc
        .db
        .oci_admin_manifest(registry.id, &repository, &reference)
        .await
    else {
        return Rendered::NotFound;
    };
    let Ok(page) = svc
        .db
        .list_oci_admin_platforms(
            registry.id,
            &repository,
            tag_record.digest,
            aos_hub_db::db::OCI_ADMIN_MAX_PAGE_SIZE,
            query.cursor.as_deref(),
        )
        .await
    else {
        return Rendered::NotFound;
    };
    let authority = svc
        .container_distribution_authority(registry.id)
        .await
        .ok()
        .flatten();
    let session = session_indicator(svc, headers).await;
    Rendered::Html(crate::web::container_browse_pages::tag(
        &registry,
        status.as_ref(),
        &repository,
        &tag_record,
        &manifest,
        &page.items,
        authority.as_deref(),
        page.next_cursor.as_deref(),
        started,
        &session,
    ))
}

/// Shows one immutable OCI manifest and its runnable platform projections.
pub async fn container_manifest(
    svc: &RpcService,
    headers: &HeaderMap,
    slug: &str,
    query: &BrowseQuery,
) -> Rendered {
    if let Some(limited) = browse_rate_limited(svc, headers).await {
        return limited;
    }
    let (Some(repository), Some(digest)) = (query.repository.as_deref(), query.digest.as_deref())
    else {
        return Rendered::NotFound;
    };
    let (Ok(repository), Ok(digest)) = (
        aos_oci_types::RepositoryName::parse(repository),
        aos_oci_types::Sha256Digest::parse(digest),
    ) else {
        return Rendered::NotFound;
    };
    let reference = aos_oci_types::ManifestReference::Digest(digest);
    let started = Instant::now();
    let Some((registry, status)) = load_visible(svc, headers, slug).await else {
        return Rendered::NotFound;
    };
    if !svc.container_rollout.pull {
        return Rendered::PageUnavailable("Container browsing is not enabled for this Hub.");
    }
    let context = if let Some(release) = query.release.as_deref() {
        let context = match super::release_browse::ReleaseContext::load(
            &svc.db,
            registry.id,
            Some(release),
            false,
        )
        .await
        {
            Ok(context) => context,
            Err(response) => return response,
        };
        let Ok(roots) = svc.db.list_release_browse_containers(registry.id).await else {
            return Rendered::ServiceUnavailable;
        };
        if !roots.iter().any(|root| {
            root.repository == repository
                && root.digest == digest
                && Some(root.release.as_str()) == context.selected()
        }) {
            return Rendered::NotFound;
        }
        Some(context)
    } else {
        None
    };
    let Ok(Some(manifest)) = svc
        .db
        .oci_admin_manifest(registry.id, &repository, &reference)
        .await
    else {
        return Rendered::NotFound;
    };
    let Ok(page) = svc
        .db
        .list_oci_admin_platforms(
            registry.id,
            &repository,
            manifest.digest,
            aos_hub_db::db::OCI_ADMIN_MAX_PAGE_SIZE,
            query.cursor.as_deref(),
        )
        .await
    else {
        return Rendered::NotFound;
    };
    let authority = svc
        .container_distribution_authority(registry.id)
        .await
        .ok()
        .flatten();
    let session = session_indicator(svc, headers).await;
    Rendered::Html(crate::web::container_browse_pages::manifest(
        &registry,
        status.as_ref(),
        &repository,
        &manifest,
        &page.items,
        authority.as_deref(),
        page.next_cursor.as_deref(),
        context.as_ref(),
        started,
        &session,
    ))
}

/// Render the package index for one registry from the parsed query.
async fn package_index_html(
    db: &aos_hub_db::db::Database,
    registry: &RegistryRecord,
    status: Option<&IndexStatus>,
    query: &BrowseQuery,
    started: Instant,
    session: &SessionIndicator,
) -> Rendered {
    use crate::filter::Filter;
    use crate::filter::version_key;
    use aos_hub_db::db::PackageRow;

    let context = match super::release_browse::ReleaseContext::load(
        db,
        registry.id,
        query.release.as_deref(),
        false,
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    if let Some(redirect) = query.pin_release(&format!("/{}/-/packages", registry.slug), &context) {
        return redirect;
    }
    let mut all = if let Some(release) = context.selected() {
        match db.release_browse_packages(registry.id, release).await {
            Ok(Some(packages)) => super::release_browse::package_rows(&packages),
            Ok(None) => {
                return Rendered::Html(super::release_browse::unavailable_page(
                    registry,
                    status,
                    &context,
                    "packages",
                    "The package catalog for this release is still indexing.",
                    started,
                    session,
                ));
            }
            Err(_) => return Rendered::ServiceUnavailable,
        }
    } else {
        Vec::new()
    };
    let truncated = all.len() > MAX_BROWSE_PACKAGES;
    all.truncate(MAX_BROWSE_PACKAGES);
    let total_all = all.len();
    let filter_text = query.filter();

    let names = distinct_capped(all.iter().map(|p| p.name.clone()));
    let versions = distinct_capped(all.iter().filter_map(|p| p.latest_version.clone()));
    let licenses = distinct_capped(all.iter().map(|p| p.license.clone()));
    let platforms = distinct_capped(all.iter().flat_map(|p| p.platforms.iter().cloned()));

    let (filter, filter_error) = match Filter::parse(filter_text.unwrap_or("")) {
        Ok(filter) => (filter, None),
        Err(err) => (None, Some(err.to_string())),
    };

    let mut filtered: Vec<PackageRow> = all
        .into_iter()
        .filter(|p| filter.as_ref().is_none_or(|f| f.matches(p)))
        .collect();

    let sort = query
        .sort
        .as_deref()
        .and_then(pages::SortColumn::parse)
        .map(|col| (col, pages::SortDir::parse(query.dir.as_deref())));
    if let Some((col, dir)) = sort {
        filtered.sort_by(|a, b| {
            let ordering = match col {
                pages::SortColumn::Name => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
                pages::SortColumn::Version => version_key(a.latest_version.as_deref())
                    .cmp(&version_key(b.latest_version.as_deref())),
                pages::SortColumn::License => {
                    a.license.to_lowercase().cmp(&b.license.to_lowercase())
                }
                pages::SortColumn::Closure => a
                    .closure_size
                    .unwrap_or(0)
                    .cmp(&b.closure_size.unwrap_or(0)),
                pages::SortColumn::Platforms => a.platforms.join(",").cmp(&b.platforms.join(",")),
            }
            .then_with(|| a.name.cmp(&b.name));
            match dir {
                pages::SortDir::Asc => ordering,
                pages::SortDir::Desc => ordering.reverse(),
            }
        });
    }

    let total_matches = filtered.len();
    let page_number = query.page_number();
    let start = (page_number - 1)
        .saturating_mul(pages::PACKAGES_PER_PAGE)
        .min(total_matches);
    let end = start
        .saturating_add(pages::PACKAGES_PER_PAGE)
        .min(total_matches);
    let browse = pages::PackageBrowse {
        context: &context,
        filter: filter_text,
        filter_error: filter_error.as_deref(),
        sort,
        page_number,
        total_matches,
        total_all,
        truncated,
        names: &names,
        versions: &versions,
        licenses: &licenses,
        platforms: &platforms,
    };
    Rendered::Html(pages::package_index(
        registry,
        status,
        &filtered[start..end],
        &browse,
        started,
        session,
    ))
}

/// One package's detail page (HTML), with its resolved forward/reverse closure.
pub async fn package(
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
    let context = match super::release_browse::ReleaseContext::load(
        &svc.db,
        registry.id,
        query.release.as_deref(),
        false,
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    if let Some(redirect) = query.pin_release(
        &format!(
            "/{slug}/-/packages/{}",
            super::console_render::urlencode(name)
        ),
        &context,
    ) {
        return redirect;
    }
    let Some(release) = context.selected() else {
        return Rendered::NotFound;
    };
    let catalog = match svc.db.release_browse_packages(registry.id, release).await {
        Ok(Some(catalog)) => catalog,
        Ok(None) => {
            return Rendered::Html(super::release_browse::unavailable_page(
                &registry,
                status.as_ref(),
                &context,
                "packages",
                "The package catalog for this release is still indexing.",
                started,
                &session_indicator(svc, headers).await,
            ));
        }
        Err(_) => return Rendered::ServiceUnavailable,
    };
    let Some(package) = catalog.iter().find(|package| package.package.name == name) else {
        return Rendered::Html(super::release_browse::unavailable_page(
            &registry,
            status.as_ref(),
            &context,
            "packages",
            "This package was not published in the selected release.",
            started,
            &session_indicator(svc, headers).await,
        ));
    };
    let detail = super::release_browse::package_detail(package);
    let closures = super::release_browse::package_closures(&catalog, &detail, REVERSE_DEP_CAP);
    let (session, caches, external, native_reference) = futures_util::future::join4(
        session_indicator(svc, headers),
        svc.db.registry_cache_stack_entries(registry.id),
        svc.registry_setup_url(&registry),
        native_package_reference_projection(svc, registry.id, &detail, release),
    )
    .await;
    let caches = resolved_cache_urls(caches.unwrap_or_default());
    let setup = pages::RegistrySetup::new(
        &registry,
        status.as_ref(),
        external.ok().as_deref(),
        &caches,
    )
    .with_nix_cache_public_keys(
        svc.registry_cache_public_keys
            .get(slug)
            .cloned()
            .unwrap_or_default(),
    );
    let unavailable = native_reference.is_err();
    let native_reference = native_reference.ok().flatten();
    let body = pages::package_page(
        &registry,
        status.as_ref(),
        &detail,
        &closures,
        &setup,
        &context,
        native_reference.as_ref().map(|(locator, _)| locator),
        unavailable,
        native_reference.as_ref().map(|(_, document)| document),
        unavailable,
        started,
        &session,
    );
    Rendered::Html(body)
}

/// Loads the exact native package reference selected by the completed release.
async fn native_package_reference_projection(
    svc: &RpcService,
    registry_id: i64,
    detail: &aos_hub_db::db::PackageDetail,
    release: &str,
) -> anyhow::Result<
    Option<(
        pages::PackageDocumentationReference,
        aos_module_docs::runtime::RuntimeDocument,
    )>,
> {
    let Some(version) = detail.versions.first() else {
        return Ok(None);
    };
    let Some(platform) = version.platforms.first() else {
        return Ok(None);
    };
    let Some(locator) = svc
        .db
        .native_documentation_locator(
            registry_id,
            &detail.name,
            &version.version,
            &platform.platform,
            Some(release),
        )
        .await?
    else {
        return Ok(None);
    };
    let fetch = crate::placement_read::TopologySurfaceFetch::new(
        std::sync::Arc::clone(&svc.db),
        std::sync::Arc::clone(&svc.surface),
        aos_hub_db::db::SurfaceTarget::Registry(registry_id),
    );
    let document = crate::indexer::native_documentation::fetch_native_documentation(
        &fetch,
        &locator.package,
        &locator.version,
        &locator.platform,
        &locator.artifact,
    )
    .await?;
    Ok(Some((
        pages::PackageDocumentationReference {
            package: locator.package,
            version: locator.version,
            platform: locator.platform,
            store_path: locator.artifact.store_path,
            document_sha256: locator.artifact.document_sha256,
            nar_hash: locator.artifact.nar_hash,
        },
        document,
    )))
}

/// The searchable structured package-documentation index (HTML).
pub async fn documentation_search(
    svc: &RpcService,
    headers: &HeaderMap,
    slug: &str,
    query: &BrowseQuery,
) -> Rendered {
    super::documentation_browser::browse(svc, headers, slug, query, false).await
}

/// One exact package/version/platform structured documentation page (HTML).
pub async fn documentation(
    svc: &RpcService,
    headers: &HeaderMap,
    slug: &str,
    package: &str,
    version: &str,
    platform: &str,
    query: &BrowseQuery,
) -> Rendered {
    super::documentation_browser::package_reference(
        svc, headers, slug, package, version, platform, query,
    )
    .await
}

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
    let channels = svc.db.list_channels(registry.id).await.unwrap_or_default();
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
    let channels = svc.db.list_channels(registry.id).await.unwrap_or_default();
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

/// The releases page (HTML).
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
    let context = match super::release_browse::ReleaseContext::load(
        &svc.db,
        registry.id,
        query.release.as_deref(),
        false,
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    if query.release.is_some()
        && let Some(release) = context.selected()
    {
        return Rendered::TemporaryRedirect(super::release_browse::release_href(slug, release));
    }
    let (contents, channels, session) = futures_util::future::join3(
        super::release_pages::content_counts(&svc.db, registry.id),
        svc.db.list_channels(registry.id),
        session_indicator(svc, headers),
    )
    .await;
    let (Ok(contents), Ok(channels)) = (contents, channels) else {
        return Rendered::ServiceUnavailable;
    };
    Rendered::Html(super::release_pages::releases_page(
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

/// Renders one exact release's publication, contents, and current rollouts.
pub async fn release(svc: &RpcService, headers: &HeaderMap, slug: &str, version: &str) -> Rendered {
    let started = Instant::now();
    let Some((registry, status)) = load_visible(svc, headers, slug).await else {
        return Rendered::NotFound;
    };
    let context = match super::release_browse::ReleaseContext::load(
        &svc.db,
        registry.id,
        Some(version),
        false,
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    let Some(resolved) = context.selected() else {
        return Rendered::NotFound;
    };
    let (contents, notes, channels, session, record) = futures_util::future::join5(
        super::release_pages::content_counts(&svc.db, registry.id),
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
    Rendered::Html(super::release_pages::release_page(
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

/// The per-registry health page (HTML): index, cache policy, and route status.
pub async fn health(svc: &RpcService, headers: &HeaderMap, slug: &str) -> Rendered {
    let started = Instant::now();
    let Some((registry, status)) = load_visible(svc, headers, slug).await else {
        return Rendered::NotFound;
    };
    let stack = svc
        .db
        .registry_cache_stack(registry.id)
        .await
        .ok()
        .flatten();
    let route_records = svc
        .db
        .list_routes(aos_hub_db::db::SurfaceTarget::Registry(registry.id))
        .await
        .unwrap_or_default();
    let mut routes = Vec::new();
    for route in route_records {
        let Some(snapshot) = svc.db.route_snapshot(&route.id).await.ok().flatten() else {
            continue;
        };
        let mut capabilities = Vec::new();
        if snapshot.spec.serves_git {
            capabilities.push("git".to_string());
        }
        if snapshot.spec.serves_cache {
            capabilities.push("cache".to_string());
        }
        if snapshot.spec.serves_web {
            capabilities.push("web".to_string());
        }
        if snapshot.spec.serves_oci {
            capabilities.push("oci".to_string());
        }
        routes.push(pages::RouteHealthRow {
            id: route.id,
            endpoint_id: route.endpoint_id,
            base_path: route.base_path,
            mode: route.mode,
            enabled: route.enabled,
            capabilities,
        });
    }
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

// -- JSON read API ------------------------------------------------------------
//
// -- Managed cache browse -----------------------------------------------------

/// Whether `cache` is readable by this caller — visibility-gated like a
/// registry ([`can_read_registry`]), checking direct cache-scoped grants
/// (`cache.scope_key`, which inherits org/instance ancestry) and org fallback.
pub(crate) async fn can_read_cache(
    svc: &RpcService,
    cache: &aos_hub_db::db::BinaryCache,
    headers: &HeaderMap,
) -> bool {
    if cache.deleted_at.is_some() {
        return false;
    }
    if let Some(org_id) = cache.org_id
        && !matches!(svc.db.org_is_active(org_id).await, Ok(true))
    {
        return false;
    }
    let cache_scope = Scope::parse(&cache.scope_key);
    match cache.visibility.as_str() {
        "public" => true,
        "internal" => match cache.org_id {
            None => true,
            Some(org_id) => {
                session_is_org_member(svc, headers, org_id).await
                    || bearer_allows_read(svc, headers, &cache_scope).await
            }
        },
        _ => {
            if session_allows_read(svc, headers, &cache_scope).await
                || bearer_allows_read(svc, headers, &cache_scope).await
            {
                return true;
            }
            let owner_scope = match cache.org_id {
                Some(org_id) => match svc.db.org_by_id(org_id).await.ok().flatten() {
                    Some(org) => Scope::parse(&org.stable_id),
                    None => return false,
                },
                None => Scope::root(),
            };
            session_allows_read(svc, headers, &owner_scope).await
                || bearer_allows_read(svc, headers, &owner_scope).await
        }
    }
}

/// Load a managed cache by slug iff it is visible to this caller.
async fn load_visible_cache(
    svc: &RpcService,
    headers: &HeaderMap,
    slug: &str,
) -> Option<aos_hub_db::db::BinaryCache> {
    let cache = svc.db.binary_cache_by_slug(slug).await.ok().flatten()?;
    if !can_read_cache(svc, &cache, headers).await {
        return None;
    }
    Some(cache)
}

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
    let usage = svc.db.cache_usage(cache.id).await.unwrap_or_default();
    let policy = svc
        .db
        .cache_gc_policy_topology(cache.id)
        .await
        .ok()
        .flatten();
    let subscription_count = svc
        .db
        .list_cache_retention_subscriptions_topology(cache.id)
        .await
        .map(|v| v.len())
        .unwrap_or(0);
    let root_count = svc
        .db
        .list_manual_retention_roots_topology(cache.id)
        .await
        .map(|v| v.into_iter().filter(|r| r.deleted_at.is_none()).count())
        .unwrap_or(0);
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
        subscription_count,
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
    }
    .unwrap_or_default();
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
    let Some(object) = svc
        .db
        .normalized_cache_object(cache.id, hash)
        .await
        .ok()
        .flatten()
    else {
        return Rendered::NotFound;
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

/// `GET /{slug}/-/api/objects` for a public cache: the object list (JSON).
pub async fn api_cache_objects(svc: &RpcService, slug: &str, query: &BrowseQuery) -> Rendered {
    // Public-only, like the registry `/-/api/…` reads.
    let Some(cache) = svc.db.binary_cache_by_slug(slug).await.ok().flatten() else {
        return Rendered::NotFound;
    };
    if cache.visibility != "public" || cache.deleted_at.is_some() {
        return Rendered::NotFound;
    }
    // A suspended (soft-deleted) org hides even its public caches, matching the
    // HTML pages' `can_read_cache` gate.
    if let Some(org_id) = cache.org_id
        && !matches!(svc.db.org_is_active(org_id).await, Ok(true))
    {
        return Rendered::NotFound;
    }
    let objects = match query.q.as_deref().filter(|q| !q.is_empty()) {
        Some(q) => {
            svc.db
                .search_normalized_cache_objects(cache.id, q, 500)
                .await
        }
        None => svc.db.list_normalized_cache_objects(cache.id, 500).await,
    }
    .unwrap_or_default();
    let objects: Vec<_> = objects
        .iter()
        .map(|o| {
            serde_json::json!({
                "storeHash": o.store_hash,
                "storeName": o.store_name,
                "narUrl": o.nar_url,
                "narSize": o.nar_size,
                "fileSize": o.file_size,
                "compression": o.compression,
                "references": o.references,
            })
        })
        .collect();
    json(&serde_json::json!({ "objects": objects }))
}

// The machine `/-/api/…` reads are public-only: each passes `None` auth to the
// service read methods (no session cookie and no bearer is forwarded), so only
// `public` registries resolve — the same shape the Worker served before.

/// Fetch one registry by slug for the JSON API, or a browse miss.
async fn registry(svc: &RpcService, slug: &str) -> Option<pb::Registry> {
    registry_with_auth(svc, None, slug).await
}

/// Applies the existing registry read policy to bearer-only documentation APIs.
async fn registry_with_auth(
    svc: &RpcService,
    auth: Option<&str>,
    slug: &str,
) -> Option<pb::Registry> {
    or_not_found(
        svc.get_registry(
            auth,
            pb::GetRegistryRequest {
                slug: slug.to_string(),
            },
        )
        .await,
    )
    .and_then(|r| r.registry)
}

/// Serialize a serde value as a JSON [`Rendered`], or a miss on failure.
fn json<T: serde::Serialize>(value: &T) -> Rendered {
    match serde_json::to_string(value) {
        Ok(body) => Rendered::Json(body),
        Err(_) => Rendered::NotFound,
    }
}

/// `GET /{slug}/-/api/registry` — registry metadata + index freshness (JSON).
pub async fn api_registry(svc: &RpcService, slug: &str) -> Rendered {
    match registry(svc, slug).await {
        Some(registry) => json(&serde_json::json!({
            "slug": registry.slug,
            "index_state": registry.index_state,
            "registry": registry,
        })),
        None => Rendered::NotFound,
    }
}

/// `GET /{slug}/-/api/packages` — the package list (JSON).
pub async fn api_packages(svc: &RpcService, slug: &str) -> Rendered {
    if registry(svc, slug).await.is_none() {
        return Rendered::NotFound;
    }
    match or_not_found(
        svc.list_packages(
            None,
            pb::ListPackagesRequest {
                slug: slug.to_string(),
                ..Default::default()
            },
        )
        .await,
    ) {
        Some(resp) => json(&resp.packages),
        None => Rendered::NotFound,
    }
}

/// `GET /{slug}/-/api/packages/{name}` — one package's detail (JSON).
pub async fn api_package(svc: &RpcService, slug: &str, name: &str) -> Rendered {
    if registry(svc, slug).await.is_none() {
        return Rendered::NotFound;
    }
    match or_not_found(
        svc.get_package(
            None,
            pb::GetPackageRequest {
                slug: slug.to_string(),
                name: name.to_string(),
            },
        )
        .await,
    )
    .and_then(|r| r.package)
    {
        Some(package) => json(&package),
        None => Rendered::NotFound,
    }
}

/// `GET /{slug}/-/api/docs/search` — ranked documentation results (JSON).
pub async fn api_documentation_search(
    svc: &RpcService,
    auth: Option<&str>,
    slug: &str,
    query: &BrowseQuery,
) -> Rendered {
    if registry_with_auth(svc, auth, slug).await.is_none() {
        return Rendered::NotFound;
    }
    match svc
        .search_package_documentation(
            auth,
            pb::SearchPackageDocumentationRequest {
                registry: slug.to_string(),
                query: query.query().unwrap_or_default().to_string(),
                kind: query.kind.clone().unwrap_or_default(),
                page_size: query.page_size.unwrap_or_default(),
                page_token: query.page_token.clone().unwrap_or_default(),
            },
        )
        .await
    {
        Ok(response) => json(&response),
        Err(_) => Rendered::NotFound,
    }
}

/// `GET /{slug}/-/api/docs/{package}/{version}/{platform}` — canonical JSON.
pub async fn api_documentation(
    svc: &RpcService,
    auth: Option<&str>,
    slug: &str,
    package: &str,
    version: &str,
    platform: &str,
) -> Rendered {
    if registry_with_auth(svc, auth, slug).await.is_none() {
        return Rendered::NotFound;
    }
    let Some(response) = or_not_found(
        svc.get_package_documentation(
            auth,
            pb::GetPackageDocumentationRequest {
                registry: slug.to_string(),
                package: package.to_string(),
                version: version.to_string(),
                platform: platform.to_string(),
                release: String::new(),
            },
        )
        .await,
    ) else {
        return Rendered::NotFound;
    };
    match String::from_utf8(response.canonical_json) {
        Ok(canonical_json) => Rendered::Json(canonical_json),
        Err(_) => Rendered::NotFound,
    }
}

/// `GET /{slug}/-/api/v1/packages/{package}/documentation` — selected JSON.
pub async fn api_package_documentation(
    svc: &RpcService,
    auth: Option<&str>,
    slug: &str,
    package: &str,
    query: &BrowseQuery,
) -> Rendered {
    let Some(response) = or_not_found(
        svc.get_package_documentation(
            auth,
            pb::GetPackageDocumentationRequest {
                registry: slug.to_string(),
                package: package.to_string(),
                version: query.version.clone().unwrap_or_default(),
                platform: query.platform.clone().unwrap_or_default(),
                release: query.release.clone().unwrap_or_default(),
            },
        )
        .await,
    ) else {
        return Rendered::NotFound;
    };
    match String::from_utf8(response.canonical_json) {
        Ok(body) => Rendered::RevalidatedJson {
            body,
            etag: response.etag,
        },
        Err(_) => Rendered::NotFound,
    }
}

/// `GET /{slug}/-/api/v1/packages/{package}/abilities` — signed reference JSON.
pub async fn api_package_ability_reference(
    svc: &RpcService,
    auth: Option<&str>,
    slug: &str,
    package: &str,
    query: &BrowseQuery,
) -> Rendered {
    let Some(response) = or_not_found(
        svc.get_package_ability_reference(
            auth,
            pb::GetPackageAbilityReferenceRequest {
                registry: slug.to_string(),
                package: package.to_string(),
                version: query.version.clone().unwrap_or_default(),
                platform: query.platform.clone().unwrap_or_default(),
                release: query.release.clone().unwrap_or_default(),
            },
        )
        .await,
    ) else {
        return Rendered::NotFound;
    };
    match String::from_utf8(response.canonical_json) {
        Ok(body) => Rendered::RevalidatedJson {
            body,
            etag: response.etag,
        },
        Err(_) => Rendered::NotFound,
    }
}

/// `GET /{slug}/-/api/v1/abilities` — canonical release ability graph JSON.
pub async fn api_release_ability_graph(
    svc: &RpcService,
    auth: Option<&str>,
    slug: &str,
    query: &BrowseQuery,
) -> Rendered {
    let Some(response) = or_not_found(
        svc.get_release_ability_graph(
            auth,
            pb::GetReleaseAbilityGraphRequest {
                registry: slug.to_string(),
                release: query.release.clone().unwrap_or_default(),
                platform: query.platform.clone().unwrap_or_default(),
            },
        )
        .await,
    ) else {
        return Rendered::NotFound;
    };
    match String::from_utf8(response.canonical_json) {
        Ok(body) => Rendered::RevalidatedJson {
            body,
            etag: response.etag,
        },
        Err(_) => Rendered::NotFound,
    }
}

/// `GET /{slug}/-/api/v1/packages/{package}/options` — structured options.
pub async fn api_package_options(
    svc: &RpcService,
    auth: Option<&str>,
    slug: &str,
    package: &str,
    query: &BrowseQuery,
) -> Rendered {
    let response = svc
        .list_package_options_at_release(
            auth,
            pb::ListPackageOptionsRequest {
                registry: slug.to_string(),
                package: package.to_string(),
                version: query.version.clone().unwrap_or_default(),
                platform: query.platform.clone().unwrap_or_default(),
                prefix: query.prefix.clone().unwrap_or_default(),
                owner: query.owner.clone().unwrap_or_default(),
                r#type: query.option_type.clone().unwrap_or_default(),
                extensible: query.extensible,
                page_size: query.page_size.unwrap_or(1_000),
                page_token: query.page_token.clone().unwrap_or_default(),
            },
            query.release.as_deref(),
        )
        .await;
    match or_not_found(response) {
        Some(response) => json(&response),
        None => Rendered::NotFound,
    }
}

/// `GET /{slug}/-/api/v1/packages/{package}/options/{path}` — one option.
pub async fn api_package_option(
    svc: &RpcService,
    auth: Option<&str>,
    slug: &str,
    package: &str,
    display_path: &str,
    query: &BrowseQuery,
) -> Rendered {
    if registry_with_auth(svc, auth, slug).await.is_none() {
        return Rendered::NotFound;
    }
    let Some(registry) = svc.db.registry_by_slug(slug).await.ok().flatten() else {
        return Rendered::NotFound;
    };
    let Ok((_locator, document)) = svc
        .load_native_documentation_for_registry(
            registry.id,
            package,
            query.version.as_deref().unwrap_or(""),
            query.platform.as_deref().unwrap_or(""),
            query.release.as_deref(),
        )
        .await
    else {
        return Rendered::NotFound;
    };
    let mut options = document
        .options()
        .iter()
        .filter(|option| option.path.join(".") == display_path);
    let Some(option) = options.next() else {
        return Rendered::NotFound;
    };
    if options.next().is_some() {
        return Rendered::NotFound;
    }
    json(&option)
}

/// `GET /{slug}/-/api/v1/packages/{package}/compare` — semantic comparison.
pub async fn api_documentation_compare(
    svc: &RpcService,
    auth: Option<&str>,
    slug: &str,
    package: &str,
    query: &BrowseQuery,
) -> Rendered {
    let (Some(from), Some(to), Some(platform)) = (
        query.from.as_deref(),
        query.to.as_deref(),
        query.platform.as_deref(),
    ) else {
        return Rendered::NotFound;
    };
    match or_not_found(
        svc.compare_package_documentation(
            auth,
            pb::ComparePackageDocumentationRequest {
                registry: slug.to_string(),
                package: package.to_string(),
                from_version: from.to_string(),
                to_version: to.to_string(),
                platform: platform.to_string(),
            },
        )
        .await,
    ) {
        Some(response) => match String::from_utf8(response.canonical_comparison_json) {
            Ok(body) => Rendered::Json(body),
            Err(_) => Rendered::NotFound,
        },
        None => Rendered::NotFound,
    }
}

/// `GET /{slug}/-/api/v1/documentation/{sha256}` — immutable canonical object.
pub async fn api_documentation_artifact(
    svc: &RpcService,
    auth: Option<&str>,
    slug: &str,
    digest: &str,
) -> Rendered {
    match or_not_found(
        svc.get_documentation_artifact(
            auth,
            pb::GetDocumentationArtifactRequest {
                registry: slug.to_string(),
                document_sha256: digest.to_string(),
            },
        )
        .await,
    ) {
        Some(response) => match String::from_utf8(response.canonical_json) {
            Ok(body) => Rendered::ImmutableJson {
                body,
                etag: response.etag,
            },
            Err(_) => Rendered::NotFound,
        },
        None => Rendered::NotFound,
    }
}

/// `GET /{slug}/-/api/docs/schema` — the native recursive declaration JSON Schema.
pub async fn api_documentation_schema(
    svc: &RpcService,
    auth: Option<&str>,
    slug: &str,
) -> Rendered {
    if registry_with_auth(svc, auth, slug).await.is_none() {
        return Rendered::NotFound;
    }
    let Ok(schema) = aos_module_docs::runtime::module_documentation_json_schema() else {
        return Rendered::ServiceUnavailable;
    };
    match String::from_utf8(schema) {
        Ok(schema) => Rendered::Json(schema),
        Err(_) => Rendered::ServiceUnavailable,
    }
}

/// `GET /{slug}/-/api/channels` — the channel list (JSON).
pub async fn api_channels(svc: &RpcService, slug: &str) -> Rendered {
    if registry(svc, slug).await.is_none() {
        return Rendered::NotFound;
    }
    match or_not_found(
        svc.list_channels(
            None,
            pb::ListChannelsRequest {
                slug: slug.to_string(),
                ..Default::default()
            },
        )
        .await,
    ) {
        Some(resp) => json(&resp.channels),
        None => Rendered::NotFound,
    }
}

/// `GET /{slug}/-/api/releases` — the release list (JSON).
pub async fn api_releases(svc: &RpcService, slug: &str) -> Rendered {
    if registry(svc, slug).await.is_none() {
        return Rendered::NotFound;
    }
    match or_not_found(
        svc.list_releases(
            None,
            pb::ListReleasesRequest {
                slug: slug.to_string(),
                ..Default::default()
            },
        )
        .await,
    ) {
        Some(resp) => json(&resp.releases),
        None => Rendered::NotFound,
    }
}

#[cfg(test)]
mod package_index_tests {
    use super::*;

    #[tokio::test]
    async fn unknown_snapshot_and_database_failure_are_not_empty_catalogs() {
        let db = aos_hub_db::db::Database::open_in_memory().await.unwrap();
        db.register_registry("catalog", &[], false).await.unwrap();
        let registry = db.registry_by_slug("catalog").await.unwrap().unwrap();
        let session = SessionIndicator::default();
        let query = BrowseQuery::default();
        let Rendered::Html(empty) =
            package_index_html(&db, &registry, None, &query, Instant::now(), &session).await
        else {
            panic!("empty catalog must render");
        };
        assert!(empty.contains("No packages have been published"));
        let query = BrowseQuery {
            release: Some("unknown".into()),
            ..query
        };
        assert!(matches!(
            package_index_html(&db, &registry, None, &query, Instant::now(), &session).await,
            Rendered::NotFound
        ));
        db.fixture_backend()
            .execute("DROP TABLE releases", &[])
            .await
            .unwrap();
        assert!(matches!(
            package_index_html(&db, &registry, None, &query, Instant::now(), &session).await,
            Rendered::ServiceUnavailable
        ));
    }
}
