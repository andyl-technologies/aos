//! Instance-wide settings: who may join, how people sign in, what the Hub
//! looks like, and how container clients reach every registry.
//!
//! - [`overview`] - what needs attention, computed from live state.
//! - [`identity`] - sign-up, sign-in, and the instance's administrators.
//! - [`defaults`] - limits and starting choices for registries and caches.
//! - [`branding`] - name, announcement, and footer links, with a preview.
//! - [`routes`] and [`route_actions`] - container routes serving all registries.
//! - [`maintenance`] - running a scheduled maintenance job now.
//! - [`settings`] - the versioned settings bundle the editors share.

mod branding;
mod defaults;
mod identity;
mod maintenance;
mod overview;
mod route_actions;
mod routes;
mod settings;

use super::Page;
use crate::web::console::manage::action::Action;
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::problem::PageError;

/// Guided changes in this group.
pub(crate) static ACTIONS: &[&dyn Action] = &[
    &identity::ChangeSignUp,
    &identity::ChangeSignIn,
    &defaults::ChangeDefaults,
    &branding::ChangeIdentity,
    &branding::ChangeAnnouncement,
    &branding::ChangeFooter,
    &maintenance::RunMaintenance,
    &route_actions::CreateRoute,
    &route_actions::EditRoute,
    &route_actions::SwitchRoute,
    &route_actions::DeleteRoute,
    &route_actions::ConvertRoute,
];

/// Renders the selected page.
///
/// # Errors
///
/// Returns not-found, permission, or service failures.
pub(crate) async fn page(cx: &Cx) -> Result<Page, PageError> {
    match cx.route.page.key {
        "overview" => overview::page(cx).await,
        "identity" => identity::page(cx).await,
        "resource-defaults" => defaults::page(cx).await,
        "branding" => branding::page(cx).await,
        "container-routes" => routes::page(cx).await,
        _ => Err(PageError::NotFound),
    }
}
