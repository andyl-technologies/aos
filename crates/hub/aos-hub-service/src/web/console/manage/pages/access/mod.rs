//! Who and what can act on a resource: tokens, signing keys, and grants.

mod tokens;

use maud::html;

use super::Page;
use crate::web::console::manage::action::Action;
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::problem::PageError;

/// Guided changes in this group.
pub(crate) static ACTIONS: &[&dyn Action] = &[&tokens::CreateToken, &tokens::RevokeToken];

/// Renders the selected page.
///
/// # Errors
///
/// Returns not-found, permission, or service failures.
pub(crate) async fn page(cx: &Cx) -> Result<Page, PageError> {
    match cx.route.page.key {
        "tokens" => tokens::page(cx).await,
        _ => Ok(Page::new(cx.route.page.label, html! {})),
    }
}
