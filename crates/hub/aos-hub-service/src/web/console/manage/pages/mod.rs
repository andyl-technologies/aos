//! Management pages, grouped by what they manage.
//!
//! Every group exposes the same two items, which this module combines:
//!
//! - `page(&Cx)` renders the page selected by `cx.route.page.key`.
//! - `ACTIONS` lists the group's guided changes.
//!
//! Groups that apply to several scopes, such as access tokens, read the scope
//! from the context instead of being duplicated per scope.

mod access;
mod activity;
mod cache;
mod cache_cleanup;
mod containers;
mod delivery;
mod infrastructure;
mod instance;
mod organization;
mod organizations;
mod people;
mod placements;
mod publishing;
mod registry;
mod uploads;

use aos_hub_ui::ConsoleScope;
use maud::Html;

use super::action::Action;
use super::cx::Cx;
use super::problem::PageError;

/// One rendered management page, before the shell is added.
pub(crate) struct Page {
    /// Heading and browser tab title.
    pub(crate) title: String,
    /// What identifies the object shown, such as its own description.
    pub(crate) lead: String,
    /// Buttons beside the heading.
    pub(crate) actions: Vec<Html>,
    /// Content.
    pub(crate) body: Html,
    /// Whether the heading takes focus, for steps of a guided change.
    pub(crate) focused: bool,
    /// Link of the page a guided change belongs to, which stays selected in
    /// the navigation. Empty for ordinary pages.
    pub(crate) section: String,
    /// Extra origins scripts may connect to, for direct uploads only.
    pub(crate) connect_origins: Vec<String>,
    /// Whether the page runs WebAssembly.
    pub(crate) wasm: bool,
}

impl Page {
    /// Builds a page with a heading and content.
    pub(crate) fn new(title: impl Into<String>, body: Html) -> Self {
        Self {
            title: title.into(),
            lead: String::new(),
            actions: Vec::new(),
            body,
            focused: false,
            section: String::new(),
            connect_origins: Vec::new(),
            wasm: false,
        }
    }

    /// Shows data that identifies the object, never an explanation of the page.
    pub(crate) fn lead(mut self, lead: impl Into<String>) -> Self {
        self.lead = lead.into();
        self
    }

    /// Adds a button beside the heading.
    pub(crate) fn action(mut self, action: Html) -> Self {
        self.actions.push(action);
        self
    }

    /// Adds a button when the viewer may use it.
    pub(crate) fn action_if(self, allowed: bool, action: Html) -> Self {
        if allowed { self.action(action) } else { self }
    }
}

/// Renders the page selected by the route.
///
/// # Errors
///
/// Returns not-found, permission, or service failures for the caller to
/// explain.
pub(crate) async fn page(cx: &Cx) -> Result<Page, PageError> {
    use ConsoleScope as Scope;

    let key = cx.route.page.key;
    match (&cx.route.scope, key) {
        (_, "tokens" | "signing" | "access") => access::page(cx).await,
        (_, "operations" | "audit") => activity::page(cx).await,
        (_, "placements") => placements::page(cx).await,
        (_, "delivery") => delivery::page(cx).await,
        (
            Scope::Instance | Scope::Organization { .. },
            "storage" | "storage-new" | "domains" | "domains-new" | "boundaries" | "boundaries-new"
            | "endpoints" | "endpoints-new" | "gateways" | "gateways-new" | "defaults",
        ) => infrastructure::page(cx).await,
        (Scope::Organization { .. }, "identity" | "members" | "sso" | "webhooks") => {
            people::page(cx).await
        }
        (Scope::Instance, _) => instance::page(cx).await,
        (Scope::Organizations | Scope::Caches, _) => organizations::page(cx).await,
        (Scope::Organization { .. }, _) => organization::page(cx).await,
        (Scope::Registry { .. }, "containers") => containers::page(cx).await,
        (
            Scope::Registry { .. },
            "staged-releases" | "publish-history" | "assessments" | "changes" | "configuration",
        ) => publishing::page(cx).await,
        (Scope::Registry { .. }, _) => registry::page(cx).await,
        (Scope::Cache { .. }, "retention" | "gc") => cache_cleanup::page(cx).await,
        (Scope::Cache { .. }, _) => cache::page(cx).await,
    }
}

/// Finds a guided change by its key within the current scope.
pub(crate) fn action(cx: &Cx, key: &str) -> Option<&'static dyn Action> {
    groups(&cx.route.scope)
        .iter()
        .flat_map(|group| group.iter())
        .copied()
        .find(|action| action.meta().key == key)
}

fn groups(scope: &ConsoleScope) -> Vec<&'static [&'static dyn Action]> {
    match scope {
        ConsoleScope::Instance => vec![
            instance::ACTIONS,
            infrastructure::ACTIONS,
            access::ACTIONS,
            activity::ACTIONS,
        ],
        ConsoleScope::Organizations | ConsoleScope::Caches => vec![organizations::ACTIONS],
        ConsoleScope::Organization { .. } => vec![
            organization::ACTIONS,
            people::ACTIONS,
            infrastructure::ACTIONS,
            access::ACTIONS,
            activity::ACTIONS,
        ],
        ConsoleScope::Registry { .. } => vec![
            registry::ACTIONS,
            publishing::ACTIONS,
            containers::ACTIONS,
            placements::ACTIONS,
            delivery::ACTIONS,
            access::ACTIONS,
            activity::ACTIONS,
        ],
        ConsoleScope::Cache { .. } => vec![
            cache::ACTIONS,
            cache_cleanup::ACTIONS,
            placements::ACTIONS,
            delivery::ACTIONS,
            access::ACTIONS,
            activity::ACTIONS,
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn action_keys_are_unique_and_url_safe_within_each_scope() {
        for path in [
            "/-/instance",
            "/-/orgs",
            "/-/caches",
            "/-/org/acme",
            "/acme/tools/-/settings",
            "/-/org/acme/caches/build",
        ] {
            let route = aos_hub_ui::ConsoleRoute::resolve(path).expect(path);
            let mut seen = std::collections::BTreeSet::new();
            for action in groups(&route.scope).into_iter().flatten() {
                let key = action.meta().key;
                assert!(seen.insert(key), "duplicate action {key} at {path}");
                let href = route.action_href(key);
                assert!(
                    aos_hub_ui::ConsoleRoute::resolve_action(&href).is_some(),
                    "unusable action URL {href}"
                );
            }
        }
    }
}
