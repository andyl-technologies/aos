//! Binary cache overview, objects, integrations, and deletion.
//!
//! - [`overview`] shows health, usage, and how to use the cache from Nix.
//! - [`settings`] changes how the cache behaves; [`danger`] deletes it.
//! - [`objects`] browses what is stored and why it is kept.
//! - [`integrations`] shows each connected registry; [`connect`] is the guided
//!   connection, and [`population`] manages copying ahead of time.
//! - [`shared`] holds wording and lookups the cleanup pages use as well.

mod connect;
mod danger;
mod integrations;
mod objects;
mod overview;
mod population;
mod settings;
pub(super) mod shared;

use super::Page;
use crate::web::console::manage::action::Action;
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::problem::PageError;

/// Guided changes in this group.
pub(crate) static ACTIONS: &[&dyn Action] = &[
    &settings::EditDetails,
    &settings::ChangeVisibility,
    &settings::ChangeClientBehavior,
    &danger::DeleteCache,
    &connect::ConnectRegistry,
    &population::EditCopying,
    &population::StopCopying,
    &population::CopyNow,
    &population::CheckCopies,
    &population::RepairCopies,
];

/// Renders the selected page.
///
/// # Errors
///
/// Returns not-found, permission, or service failures.
pub(crate) async fn page(cx: &Cx) -> Result<Page, PageError> {
    match cx.route.page.key {
        "overview" => overview::page(cx).await,
        "objects" => objects::page(cx).await,
        "integrations" => integrations::page(cx).await,
        "danger" => danger::page(cx).await,
        _ => Err(PageError::NotFound),
    }
}
