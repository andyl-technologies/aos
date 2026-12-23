//! Replicas and storage topology for a registry or binary cache.
//!
//! - [`surface`] loads the shared storage and delivery snapshot.
//! - [`describe`] formats replica status, roles, and topology diagrams.
//! - [`overview`] and [`detail`] render replica views.
//! - [`setup`], [`lifecycle`], [`contents`], [`rules`], and [`matching`] hold
//!   the guided actions.

mod contents;
pub(super) mod describe;
mod detail;
mod lifecycle;
mod matching;
mod overview;
mod rules;
mod rules_form;
mod setup;
pub(super) mod surface;

use super::Page;
use crate::web::console::manage::action::Action;
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::problem::PageError;

/// Guided changes in this group.
pub(crate) static ACTIONS: &[&dyn Action] = &[
    &setup::Add,
    &setup::Edit,
    &lifecycle::Promote,
    &lifecycle::CancelPromotion,
    &lifecycle::StopUploads,
    &lifecycle::Retire,
    &lifecycle::KeepUsing,
    &lifecycle::Remove,
    &lifecycle::DeleteFiles,
    &contents::Scan,
    &contents::Replicate,
    &contents::Repair,
    &rules_form::CREATE,
    &rules_form::REVISE,
    &matching::Confirm,
    &matching::Forget,
];

/// Renders the storage overview, or one copy or set of rules selected by the
/// `copy` or `rules` query parameter.
///
/// # Errors
///
/// Returns not-found, permission, or service failures.
pub(crate) async fn page(cx: &Cx) -> Result<Page, PageError> {
    if let Some(name) = cx.query.optional("copy") {
        detail::page(cx, &name).await
    } else if let Some(id) = cx.query.optional("rules") {
        rules::page(cx, &id).await
    } else {
        overview::page(cx).await
    }
}
