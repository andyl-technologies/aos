//! Who may see what on the public pages.
//!
//! Every page and search result passes through the checks here, so visibility is
//! decided in one place. A resource the caller may not see is reported exactly
//! like one that does not exist.

use axum::http::{HeaderMap, header};

use aos_hub_db::db::{BinaryCache, IndexStatus, OrgRecord, RegistryRecord};
use aos_hub_model::auth::jwt::Claims;
use aos_hub_model::domain::{Permission, Principal, Role, Scope, iam};

use super::Rendered;
use crate::ratelimit::{RateClass, RateDecision};
use crate::service::RpcService;
use crate::web::console::handlers::resolved_client_ip;
use crate::web::console_render::SessionIndicator;
use crate::web::session;

/// Pull the raw `Authorization` header value, if present and ASCII.
pub(super) fn auth_header(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

/// Whether the request's `Accept` header admits an HTML response.
///
/// An absent header is treated as a browser (HTML); a present header must list
/// `text/html`, `text/*`, or `*/*` somewhere.
pub(super) fn accepts_html(headers: &HeaderMap) -> bool {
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
pub(crate) async fn session_indicator(svc: &RpcService, headers: &HeaderMap) -> SessionIndicator {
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
pub(crate) async fn browse_rate_limited(svc: &RpcService, headers: &HeaderMap) -> Option<Rendered> {
    let ip = resolved_client_ip(headers);
    match svc
        .ratelimit
        .check(
            RateClass::BrowseSearch,
            &ip,
            aos_hub_model::clock::now_unix_secs(),
        )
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

/// The credentials one request presents, resolved once.
///
/// Lists check many resources for the same caller. Resolving the session, its
/// sign-in policy, and its grants up front leaves only the resource's own scope
/// to read per check, instead of revalidating the session for every row.
pub(crate) struct Viewer {
    /// Grants of a valid session that satisfies its sign-in policy.
    session: Option<Vec<(Scope, Role)>>,
    /// Claims of a verified bearer token.
    bearer: Option<Claims>,
}

impl Viewer {
    /// Resolves the request's session cookie and bearer token.
    ///
    /// Invalid credentials and lookup failures resolve to no access.
    pub(crate) async fn load(svc: &RpcService, headers: &HeaderMap) -> Self {
        let bearer = headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(aos_core::net::extract_bearer_token)
            .and_then(|token| svc.jwt_keys.verify(token).ok());
        Self {
            session: session_grants(svc, headers).await,
            bearer,
        }
    }

    /// Whether the caller presented a usable session or token.
    pub(crate) fn is_known(&self) -> bool {
        self.session.is_some() || self.bearer.is_some()
    }

    /// Whether the caller's session may read `scope`.
    async fn session_reads(&self, svc: &RpcService, scope: &Scope) -> bool {
        // An account without grants cannot be authorized by any scope.
        let Some(grants) = self.session.as_ref().filter(|grants| !grants.is_empty()) else {
            return false;
        };
        let Ok(Some(context)) = svc.db.authorization_context(scope.as_str()).await else {
            return false;
        };
        iam::allow(grants, Permission::Read, &context)
    }

    /// Whether the caller's bearer token may read `scope`.
    async fn bearer_reads(&self, svc: &RpcService, scope: &Scope) -> bool {
        match &self.bearer {
            Some(claims) => svc
                .require_permission(claims, Permission::Read, scope)
                .await
                .is_ok(),
            None => false,
        }
    }

    /// Whether the caller may see `registry`, whose organization is known active.
    ///
    /// `public` and unowned `internal` registries are visible to anyone;
    /// `internal` needs a session member of the owning organization; `private`
    /// (and any unknown visibility, fail-closed) needs `Read` at the registry
    /// from a session or a bearer token. Listings may call this directly because
    /// [`list_registries`](aos_hub_db::db::Database::list_registries) already
    /// omits registries of deleted organizations.
    pub(crate) async fn reads_active_registry(
        &self,
        svc: &RpcService,
        registry: &RegistryRecord,
    ) -> bool {
        match registry.visibility.as_str() {
            "public" => true,
            "internal" => match registry.org_id {
                None => true,
                Some(org_id) => self.is_org_member(svc, org_id).await,
            },
            _ if !self.is_known() => false,
            _ => {
                let Ok(scope_key) = svc.db.registry_authorization_scope(registry.id).await else {
                    return false;
                };
                let scope = Scope::parse(&scope_key);
                self.session_reads(svc, &scope).await || self.bearer_reads(svc, &scope).await
            }
        }
    }

    /// Whether the caller may see `cache`, whose organization is known active.
    ///
    /// Follows the registry rules, but also accepts grants inherited by the
    /// cache's own scope and falls back to the owning organization.
    pub(crate) async fn reads_active_cache(&self, svc: &RpcService, cache: &BinaryCache) -> bool {
        let scope = Scope::parse(&cache.scope_key);
        match cache.visibility.as_str() {
            "public" => true,
            "internal" => match cache.org_id {
                None => true,
                Some(org_id) => {
                    self.is_org_member(svc, org_id).await || self.bearer_reads(svc, &scope).await
                }
            },
            _ if !self.is_known() => false,
            _ => {
                if self.session_reads(svc, &scope).await || self.bearer_reads(svc, &scope).await {
                    return true;
                }
                let owner_scope = match cache.org_id {
                    Some(org_id) => match svc.db.org_by_id(org_id).await.ok().flatten() {
                        Some(org) => Scope::parse(&org.stable_id),
                        None => return false,
                    },
                    None => Scope::root(),
                };
                self.session_reads(svc, &owner_scope).await
                    || self.bearer_reads(svc, &owner_scope).await
            }
        }
    }

    /// Whether the caller may see the organization's name in lists.
    ///
    /// Organizations have no public directory, so this always needs `Read`.
    pub(crate) async fn reads_org(&self, svc: &RpcService, org: &OrgRecord) -> bool {
        let scope = Scope::parse(&org.stable_id);
        self.session_reads(svc, &scope).await || self.bearer_reads(svc, &scope).await
    }

    /// Whether the session holds any membership covering `org_id`.
    async fn is_org_member(&self, svc: &RpcService, org_id: i64) -> bool {
        if self.session.is_none() {
            return false;
        }
        let Some(org) = svc.db.org_by_id(org_id).await.ok().flatten() else {
            return false;
        };
        self.session_reads(svc, &Scope::parse(&org.stable_id)).await
    }
}

/// Loads the grants of the request's session, when it is valid and satisfies
/// every sign-in policy that covers its user.
async fn session_grants(svc: &RpcService, headers: &HeaderMap) -> Option<Vec<(Scope, Role)>> {
    let secret = session::session_secret_from_headers(headers)?;
    let auth = svc.db.validate_session(&secret).await.ok().flatten()?;
    if !session_satisfies_auth_policy(svc, &auth).await {
        return None;
    }
    svc.db
        .effective_scopes(Principal::user(auth.user_id))
        .await
        .ok()
}

/// Whether the caller in `headers` may see `registry` at all.
///
/// A registry under a soft-deleted organization is hidden from everyone; see
/// [`Viewer::reads_active_registry`] for the rest of the matrix.
pub(crate) async fn can_read_registry(
    svc: &RpcService,
    registry: &RegistryRecord,
    headers: &HeaderMap,
) -> bool {
    if let Some(org_id) = registry.org_id
        && !matches!(svc.db.org_is_active(org_id).await, Ok(true))
    {
        return false;
    }
    if registry.visibility == "public" {
        return true;
    }
    Viewer::load(svc, headers)
        .await
        .reads_active_registry(svc, registry)
        .await
}

/// Load a registry by slug, enforcing visibility, plus its index status.
///
/// Returns `None` (rendered as `404`) when the registry does not exist *or* is
/// not visible to this caller — the two are deliberately indistinguishable.
pub(crate) async fn load_visible(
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
pub(super) async fn manage_link(
    svc: &RpcService,
    registry: &RegistryRecord,
    headers: &HeaderMap,
) -> bool {
    let Some(grants) = session_grants(svc, headers).await else {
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

/// Whether the caller in `headers` may see `cache`.
///
/// Deleted caches and caches of deleted organizations are hidden from everyone;
/// see [`Viewer::reads_active_cache`] for the rest of the matrix.
pub(crate) async fn can_read_cache(
    svc: &RpcService,
    cache: &BinaryCache,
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
    if cache.visibility == "public" {
        return true;
    }
    Viewer::load(svc, headers)
        .await
        .reads_active_cache(svc, cache)
        .await
}

/// Load a managed cache by slug iff it is visible to this caller.
pub(super) async fn load_visible_cache(
    svc: &RpcService,
    headers: &HeaderMap,
    slug: &str,
) -> Option<BinaryCache> {
    let cache = svc.db.binary_cache_by_slug(slug).await.ok().flatten()?;
    if !can_read_cache(svc, &cache, headers).await {
        return None;
    }
    Some(cache)
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;
    use crate::service::cache_upload_tests::delivery_test_service;

    async fn signed_in(svc: &RpcService, email: &str, org_scope: Option<&str>) -> HeaderMap {
        let user = svc.db.create_user(email, None).await.unwrap();
        if let Some(scope) = org_scope {
            svc.db
                .grant_membership("user", user, scope, Role::Viewer.as_str())
                .await
                .unwrap();
        }
        let secret = svc.db.create_session(user, 3600, 1).await.unwrap();
        let mut headers = HeaderMap::new();
        let cookie = format!("__Host-aos_session={secret}");
        headers.insert(header::COOKIE, HeaderValue::from_str(&cookie).unwrap());
        headers
    }

    async fn with_token(svc: &RpcService, email: &str, scope: &str) -> HeaderMap {
        let user = svc.db.create_user(email, None).await.unwrap();
        svc.db
            .grant_membership("user", user, scope, Role::Viewer.as_str())
            .await
            .unwrap();
        let (_, secret) = svc
            .db
            .create_token(
                Principal::user(user),
                scope,
                &[Permission::Read],
                Some("RPC fixture"),
                None,
            )
            .await
            .unwrap();
        let claims = svc.db.validate_token(&secret).await.unwrap().unwrap();
        let token = svc.jwt_keys.mint(&claims, 3600).unwrap();
        let mut headers = HeaderMap::new();
        let bearer = format!("Bearer {token}");
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&bearer).unwrap(),
        );
        headers
    }

    /// Pins who sees what, in the order anonymous, outsider, member, member's
    /// token, outsider's token.
    #[tokio::test]
    async fn the_visibility_matrix_holds_for_registries_and_caches() {
        let (svc, db) = delivery_test_service().await;
        let acme = db.create_org("acme", "Acme").await.unwrap();
        let other = db.create_org("other", "Other").await.unwrap();
        let acme_scope = db.org_by_id(acme).await.unwrap().unwrap().stable_id;
        let other_scope = db.org_by_id(other).await.unwrap().unwrap().stable_id;
        let callers = [
            HeaderMap::new(),
            signed_in(&svc, "outsider@example.test", Some(&other_scope)).await,
            signed_in(&svc, "member@example.test", Some(&acme_scope)).await,
            with_token(&svc, "bot@example.test", &acme_scope).await,
            with_token(&svc, "stranger@example.test", &other_scope).await,
        ];

        for (visibility, registry_readers, cache_readers) in [
            ("public", [true; 5], [true; 5]),
            // Internal registries are for people; a token does not open them.
            (
                "internal",
                [false, false, true, false, false],
                [false, false, true, true, false],
            ),
            (
                "private",
                [false, false, true, true, false],
                [false, false, true, true, false],
            ),
        ] {
            let id = db
                .create_managed_registry(acme, "", visibility, visibility, &[], false)
                .await
                .unwrap();
            let registry = db.registry_by_id(id).await.unwrap().unwrap();
            let cache_slug = format!("acme/{visibility}-cache");
            db.create_binary_cache(
                Some(acme),
                &cache_slug,
                "Cache",
                visibility,
                40,
                "zstd",
                true,
            )
            .await
            .unwrap();

            for (index, headers) in callers.iter().enumerate() {
                assert_eq!(
                    can_read_registry(&svc, &registry, headers).await,
                    registry_readers[index],
                    "{visibility} registry, caller {index}"
                );
                assert_eq!(
                    load_visible_cache(&svc, headers, &cache_slug)
                        .await
                        .is_some(),
                    cache_readers[index],
                    "{visibility} cache, caller {index}"
                );
            }
        }
    }
}
