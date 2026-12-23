//! Delivery routes and pending provider setups for a registry or binary cache.
//!
//! - [`overview`] and [`detail`] render routes; [`setups`] renders pending setups.
//! - [`wizard`], [`options`], and [`wizard_plan`] implement guided route setup.
//! - [`form`] and [`form_plan`] handle manual route creation, editing, and replacement.
//! - [`lifecycle`] handles enabling, disabling, deleting, and publishing routes.
//! - [`infra`], [`access`], [`address`], and [`describe`] are shared helpers.

mod access;
mod address;
mod describe;
mod detail;
mod form;
mod form_plan;
mod infra;
mod lifecycle;
mod options;
mod overview;
mod setups;
mod wizard;
mod wizard_plan;

use super::Page;
use super::placements::surface::Topology;
use crate::web::console::manage::action::Action;
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::problem::PageError;

/// Guided changes in this group.
pub(crate) static ACTIONS: &[&dyn Action] = &[
    &wizard::SetUp,
    &setups::Continue,
    &setups::Activate,
    &form::ADD,
    &form::EDIT,
    &form::REPLACE,
    &lifecycle::TURN_ON,
    &lifecycle::TURN_OFF,
    &lifecycle::REMOVE,
    &lifecycle::Publish,
];

/// Renders the delivery overview, or the address or setup selected by the
/// `address` or `setup` query parameter.
///
/// # Errors
///
/// Returns not-found, permission, or service failures.
pub(crate) async fn page(cx: &Cx) -> Result<Page, PageError> {
    if let Some(id) = cx.query.optional("address") {
        detail::page(cx, &id).await
    } else if let Some(id) = cx.query.optional("setup") {
        setups::page(cx, &id).await
    } else {
        overview::page(cx).await
    }
}

/// Returns an ID for a new address.
///
/// People never see or choose it: an address is known by its URL.
fn new_address_id() -> String {
    format!("route:{}", uuid::Uuid::new_v4().simple())
}

/// Returns the address that clients are told to use for an audience.
fn published_address<'a>(topology: &'a Topology, audience: &str) -> Option<&'a str> {
    topology
        .advertisements
        .iter()
        .find(|advertisement| advertisement.audience == audience)
        .and_then(|advertisement| topology.route(&advertisement.route_id))
        .map(|route| route.canonical_rendered_url.as_str())
}
