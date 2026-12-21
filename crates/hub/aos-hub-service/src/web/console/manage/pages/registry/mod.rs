//! Registry overview, settings, cache stack, mirror, and deletion.

mod overview;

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
];

/// Renders the selected page.
///
/// # Errors
///
/// Returns not-found, permission, or service failures.
pub(crate) async fn page(cx: &Cx) -> Result<Page, PageError> {
    match cx.route.page.key {
        "overview" => overview::page(cx).await,
        _ => Ok(Page::new(cx.route.page.label, html! {})),
    }
}
