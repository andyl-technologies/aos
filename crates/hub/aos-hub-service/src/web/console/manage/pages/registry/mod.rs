//! Registry overview, settings, cache stack, mirror, and deletion.

mod caches;
mod danger;
mod details;
mod draft;
mod mirror;
mod overview;
mod readiness;

use maud::html;

use super::Page;
use crate::web::console::manage::action::Action;
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::problem::PageError;

/// Guided changes in this group.
pub(crate) static ACTIONS: &[&dyn Action] = &[
    &overview::ChangeVisibility,
    &overview::ChangeCrawling,
    &overview::ChangeTrust,
    &details::EditDetails,
    &caches::AddCache,
    &caches::MoveCache,
    &caches::RemoveCache,
    &mirror::SetMirror,
    &mirror::SyncMirror,
    &mirror::RemoveMirror,
    &danger::DeleteRegistry,
];

/// Renders the selected page.
///
/// # Errors
///
/// Returns not-found, permission, or service failures.
pub(crate) async fn page(cx: &Cx) -> Result<Page, PageError> {
    match cx.route.page.key {
        "overview" => overview::page(cx).await,
        "caches" => caches::page(cx).await,
        "mirror" => mirror::page(cx).await,
        "danger" => danger::page(cx).await,
        _ => Ok(Page::new(cx.route.page.label, html! {})),
    }
}
