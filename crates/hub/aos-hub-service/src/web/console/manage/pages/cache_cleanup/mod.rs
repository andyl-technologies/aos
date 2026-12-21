//! What caches keep, and garbage collection.
//!
//! - [`retention`] shows and changes the keep rule of each registry; [`rules`]
//!   reads, describes, and previews one.
//! - [`pins`] keeps single objects by hand.
//! - [`gc`] shows cleanup state and reviews a cleanup before it runs.
//! - [`gc_policy`] decides when an unused object may go.
//! - [`gc_jobs`] follows and repairs the deletions of one cleanup.

mod gc;
mod gc_jobs;
mod gc_policy;
mod pins;
pub(super) mod retention;
pub(super) mod rules;

use super::Page;
use crate::web::console::manage::action::Action;
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::problem::PageError;

/// Guided changes in this group.
pub(crate) static ACTIONS: &[&dyn Action] = &[
    &retention::EditRule,
    &retention::RemoveRule,
    &retention::RefreshRule,
    &retention::RefreshAll,
    &pins::AddPin,
    &pins::ExtendPin,
    &pins::ExpirePin,
    &pins::RemovePin,
    &gc::CleanUp,
    &gc::AllowDeletion,
    &gc_policy::EditPolicy,
    &gc_jobs::RetryDeletion,
    &gc_jobs::AbandonDeletion,
];

/// Renders the selected page.
///
/// # Errors
///
/// Returns not-found, permission, or service failures.
pub(crate) async fn page(cx: &Cx) -> Result<Page, PageError> {
    match cx.route.page.key {
        "retention" => retention::page(cx).await,
        "gc" => gc::page(cx).await,
        _ => Err(PageError::NotFound),
    }
}
