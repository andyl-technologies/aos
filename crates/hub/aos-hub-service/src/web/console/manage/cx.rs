//! Per-request context shared by management pages and guided actions.

use std::sync::{Arc, Mutex};

use aos_hub_api as pb;
use aos_hub_model::clock::Instant;
use aos_hub_ui::{ConsoleRoute, ConsoleScope};

use crate::service::{RpcError, RpcService};
use crate::web::console::ports::ConsoleDeps;

use super::problem::PageError;
use super::values::Values;

/// Page size for server-paginated management lists.
pub(crate) const PAGE_SIZE: u32 = 50;

/// Largest inventory followed to exhaustion for a picker or summary.
///
/// Reaching it is an error rather than a silent truncation, because a picker
/// that omits choices is indistinguishable from one where they do not exist.
const COLLECT_LIMIT: usize = 20_000;

/// Everything a management page or action may consult about its request.
pub(crate) struct Cx {
    /// Canonical service; pages must read and change state only through it.
    pub(crate) svc: Arc<RpcService>,
    /// Runtime capabilities for the few checks that are not RPCs.
    pub(crate) deps: ConsoleDeps,
    /// Resolved scope and page.
    pub(crate) route: ConsoleRoute,
    /// Query parameters.
    pub(crate) query: Values,
    /// Signed-in email address.
    pub(crate) email: String,
    /// Synchronizer token embedded in every form.
    pub(crate) csrf: String,
    /// Handler start, for the footer's render time.
    pub(crate) started: Instant,
    pub(super) bearer: String,
    pub(super) permissions: Vec<String>,
    // Per-request memoization avoids redundant DB/DO RPC hops when a handler
    // and its helpers (e.g. `scope_key`, `page`, `form`) load the same scope.
    cached_organization: Mutex<Option<pb::Organization>>,
    cached_registry: Mutex<Option<pb::Registry>>,
    cached_cache: Mutex<Option<pb::BinaryCache>>,
}

impl Cx {
    /// Creates a request context with empty per-request scope caches.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        svc: Arc<RpcService>,
        deps: ConsoleDeps,
        route: ConsoleRoute,
        query: Values,
        email: String,
        csrf: String,
        started: Instant,
        bearer: String,
        permissions: Vec<String>,
    ) -> Self {
        Self {
            svc,
            deps,
            route,
            query,
            email,
            csrf,
            started,
            bearer,
            permissions,
            cached_organization: Mutex::new(None),
            cached_registry: Mutex::new(None),
            cached_cache: Mutex::new(None),
        }
    }
    /// Returns the bearer to pass as the `auth` argument of service methods.
    pub(crate) fn auth(&self) -> Option<&str> {
        Some(&self.bearer)
    }

    /// Returns whether the viewer currently holds `permission` in this scope.
    ///
    /// Use it to decide what to offer. The service repeats the real check.
    pub(crate) fn allows(&self, permission: &str) -> bool {
        self.permissions.iter().any(|held| held == permission)
    }

    /// Returns every permission the viewer holds in this scope.
    pub(crate) fn permissions(&self) -> &[String] {
        &self.permissions
    }

    /// Returns the link to a sibling page, by its registered key.
    pub(crate) fn page_href(&self, key: &str) -> String {
        self.route
            .navigation()
            .iter()
            .find(|page| page.key == key)
            .map_or_else(
                || self.route.base_path.clone(),
                |page| self.route.href(page),
            )
    }

    /// Returns the link to one guided change in this scope.
    pub(crate) fn action_href(&self, key: &str) -> String {
        self.route.action_href(key)
    }

    /// Returns the link to a guided change with prefilled values.
    pub(crate) fn action_href_with(&self, key: &str, values: &[(&str, &str)]) -> String {
        with_query(&self.route.action_href(key), values)
    }

    /// Returns the current page's link with its query replaced.
    pub(crate) fn here_with(&self, values: &[(&str, &str)]) -> String {
        with_query(&self.route.href(self.route.page), values)
    }

    /// Returns the organization slug for an organization scope.
    ///
    /// # Errors
    ///
    /// Returns not-found when the page is not inside an organization.
    pub(crate) fn org_slug(&self) -> Result<&str, PageError> {
        match &self.route.scope {
            ConsoleScope::Organization { slug } => Ok(slug),
            ConsoleScope::Cache { path } | ConsoleScope::Registry { path } => path
                .split_once('/')
                .map(|(organization, _)| organization)
                .ok_or(PageError::NotFound),
            _ => Err(PageError::NotFound),
        }
    }

    /// Returns the registry path for a registry scope.
    ///
    /// # Errors
    ///
    /// Returns not-found outside a registry.
    pub(crate) fn registry_slug(&self) -> Result<&str, PageError> {
        match &self.route.scope {
            ConsoleScope::Registry { path } => Ok(path),
            _ => Err(PageError::NotFound),
        }
    }

    /// Returns the cache path for a cache scope.
    ///
    /// # Errors
    ///
    /// Returns not-found outside a cache.
    pub(crate) fn cache_slug(&self) -> Result<&str, PageError> {
        match &self.route.scope {
            ConsoleScope::Cache { path } => Ok(path),
            _ => Err(PageError::NotFound),
        }
    }

    /// Loads the organization that contains this scope, cached for this request.
    ///
    /// # Errors
    ///
    /// Returns the service failure, including not-found for hidden resources.
    pub(crate) async fn organization(&self) -> Result<pb::Organization, PageError> {
        if let Ok(guard) = self.cached_organization.lock()
            && let Some(cached) = guard.as_ref()
        {
            return Ok(cached.clone());
        }
        let slug = self.org_slug()?.to_string();
        let organization = self
            .svc
            .get_organization(self.auth(), pb::GetOrganizationRequest { slug })
            .await?
            .organization
            .ok_or(PageError::NotFound)?;
        if let Ok(mut guard) = self.cached_organization.lock() {
            *guard = Some(organization.clone());
        }
        Ok(organization)
    }

    /// Loads this scope's registry, cached for this request.
    ///
    /// # Errors
    ///
    /// Returns the service failure, including not-found for hidden resources.
    pub(crate) async fn registry(&self) -> Result<pb::Registry, PageError> {
        if let Ok(guard) = self.cached_registry.lock()
            && let Some(cached) = guard.as_ref()
        {
            return Ok(cached.clone());
        }
        let slug = self.registry_slug()?.to_string();
        let registry = self
            .svc
            .get_registry(self.auth(), pb::GetRegistryRequest { slug })
            .await?
            .registry
            .ok_or(PageError::NotFound)?;
        if let Ok(mut guard) = self.cached_registry.lock() {
            *guard = Some(registry.clone());
        }
        Ok(registry)
    }

    /// Loads this scope's binary cache, cached for this request.
    ///
    /// # Errors
    ///
    /// Returns the service failure, including not-found for hidden resources.
    pub(crate) async fn cache(&self) -> Result<pb::BinaryCache, PageError> {
        if let Ok(guard) = self.cached_cache.lock()
            && let Some(cached) = guard.as_ref()
        {
            return Ok(cached.clone());
        }
        let slug = self.cache_slug()?.to_string();
        let cache = self
            .svc
            .get_binary_cache(self.auth(), pb::GetBinaryCacheRequest { cache_id: slug })
            .await?
            .cache
            .ok_or(PageError::NotFound)?;
        if let Ok(mut guard) = self.cached_cache.lock() {
            *guard = Some(cache.clone());
        }
        Ok(cache)
    }

    /// Resolves the immutable authorization scope key for this scope.
    ///
    /// Slugs are only locators; service requests that take a scope must use the
    /// key returned here instead of assembling one from a slug.
    ///
    /// # Errors
    ///
    /// Returns the failure to load the owning resource.
    pub(crate) async fn scope_key(&self) -> Result<String, PageError> {
        Ok(match &self.route.scope {
            ConsoleScope::Instance | ConsoleScope::Organizations | ConsoleScope::Caches => {
                "instance".to_string()
            }
            ConsoleScope::Organization { .. } => self.organization().await?.authorization_scope_key,
            ConsoleScope::Registry { .. } => self.registry().await?.authorization_scope_key,
            ConsoleScope::Cache { .. } => self.cache().await?.authorization_scope_key,
        })
    }
}

/// Appends URL-encoded parameters to a path.
pub(crate) fn with_query(path: &str, values: &[(&str, &str)]) -> String {
    if values.is_empty() {
        return path.to_string();
    }
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(values)
        .finish();
    format!("{path}?{query}")
}

/// Follows a paginated service method to its end.
///
/// `fetch` receives each page token and returns that page plus the next token.
///
/// # Errors
///
/// Returns the service failure, or an unavailable error when the server repeats
/// a token or the inventory exceeds the collection limit.
pub(crate) async fn collect<T, F, Fut>(mut fetch: F) -> Result<Vec<T>, RpcError>
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = Result<(Vec<T>, String), RpcError>>,
{
    let mut items = Vec::new();
    let mut token = String::new();
    loop {
        let (page, next) = fetch(token.clone()).await?;
        items.extend(page);
        if next.is_empty() {
            return Ok(items);
        }
        if next == token || items.len() > COLLECT_LIMIT {
            return Err(RpcError::Unavailable(
                "the inventory could not be listed completely".into(),
            ));
        }
        token = next;
    }
}
