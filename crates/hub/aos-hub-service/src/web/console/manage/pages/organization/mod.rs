//! Organization overview, setup, projects, registries, caches, and deletion.
//!
//! Each page lives beside the changes it offers. [`shared`] holds what the
//! organization, people, and inventory pages have in common: inventories,
//! naming rules, and the wording of visibility.

pub(super) mod caches;
mod danger;
pub(super) mod overview;
pub(super) mod places;
mod projects;
mod registries;
mod setup;
pub(super) mod shared;
mod storage;

use super::Page;
use crate::web::console::manage::action::Action;
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::problem::PageError;

/// Guided changes in this group.
pub(crate) static ACTIONS: &[&dyn Action] = &[
    &overview::RenameOrganization,
    &projects::CreateProject,
    &projects::DeleteProject,
    &registries::CreateRegistry,
    &caches::CreateCache,
    &danger::DeleteOrganization,
];

/// Renders the selected page.
///
/// # Errors
///
/// Returns not-found, permission, or service failures.
pub(crate) async fn page(cx: &Cx) -> Result<Page, PageError> {
    match cx.route.page.key {
        "overview" => overview::page(cx).await,
        "projects" => projects::page(cx).await,
        "projects-new" => Ok(projects::start(cx)),
        "registries" => registries::page(cx).await,
        "registries-new" => Ok(registries::start(cx)),
        "caches" => caches::page(cx).await,
        "caches-new" => Ok(caches::start(cx)),
        "setup" => setup::page(cx).await,
        "danger" => danger::page(cx).await,
        _ => Err(PageError::NotFound),
    }
}
