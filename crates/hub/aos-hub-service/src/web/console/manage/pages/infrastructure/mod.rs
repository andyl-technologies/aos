//! Storage, domains, network policies, endpoints, gateways, and defaults.
//!
//! These resources describe how a download travels: a *domain* names an
//! *endpoint*, the address that clients connect to. A *network policy* limits
//! who can reach it. A *gateway* connects a path on the endpoint straight to a
//! *storage binding*, which holds the files. *Defaults* choose among them for
//! new registries and caches.
//!
//! The Hub's operators and each organization own their resources separately,
//! and both use the same pages. [`estate`] loads what a scope can use,
//! [`grants`] shares it with others, [`pins`] resolves live traffic that
//! depends on it, and [`delete`] removes it.

mod boundaries;
mod common;
mod defaults;
mod delete;
mod domains;
mod endpoints;
mod estate;
mod gateways;
mod grants;
mod pins;
mod storage;

use maud::html;

use self::delete::Delete;
use self::estate::Kind;
use self::grants::{Share, Unshare};
use super::Page;
use crate::web::console::manage::action::Action;
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::problem::PageError;
use crate::web::console::manage::ui;

/// Guided changes in this group.
pub(crate) static ACTIONS: &[&dyn Action] = &[
    &storage::create::AddStorage,
    &storage::credentials::ConnectCredential,
    &storage::credentials::CheckCredential,
    &Share(Kind::Storage),
    &Unshare(Kind::Storage),
    &Delete(Kind::Storage),
    &domains::configure::AddDomain,
    &domains::configure::ConfigureDns,
    &domains::configure::ConfigureCertificate,
    &domains::configure::CheckDomain,
    &Delete(Kind::Domain),
    &boundaries::edit::AddPolicy,
    &boundaries::edit::RevisePolicy,
    &boundaries::lifecycle::ActivatePolicy,
    &boundaries::lifecycle::RetirePolicy,
    &Share(Kind::Policy),
    &Unshare(Kind::Policy),
    &Delete(Kind::Policy),
    &endpoints::create::AddEndpoint,
    &endpoints::versions::StageEndpoint,
    &endpoints::versions::ActivateEndpoint,
    &Share(Kind::Endpoint),
    &Unshare(Kind::Endpoint),
    &Delete(Kind::Endpoint),
    &gateways::edit::AddGateway,
    &gateways::edit::EditGateway,
    &gateways::lifecycle::SwitchGateway(true),
    &gateways::lifecycle::SwitchGateway(false),
    &Share(Kind::Gateway),
    &Unshare(Kind::Gateway),
    &Delete(Kind::Gateway),
    &defaults::EditDefaults,
];

/// Renders the selected page.
///
/// # Errors
///
/// Returns not-found, permission, or service failures.
pub(crate) async fn page(cx: &Cx) -> Result<Page, PageError> {
    match cx.route.page.key {
        "storage" => storage::page(cx).await,
        "domains" => domains::page(cx).await,
        "boundaries" => boundaries::page(cx).await,
        "endpoints" => endpoints::page(cx).await,
        "gateways" => gateways::page(cx).await,
        "defaults" => defaults::page(cx).await,
        key => entry(cx, key),
    }
}

/// Leads an existing "new" address into the matching guided change.
fn entry(cx: &Cx, key: &str) -> Result<Page, PageError> {
    let (title, about, needs, action, permission): (_, _, &[&str], _, _) = match key {
        "storage-new" if cx.org_slug().is_err() => (
            "Add storage",
            "The Hub keeps one storage of its own, for organizations that don't bring theirs.",
            &["A folder on the Hub's server, or the bucket it was deployed with"],
            "binding-create",
            "binding.manage",
        ),
        "storage-new" => (
            "Add storage",
            "Storage is where registries and caches keep their files.",
            &[
                "An empty bucket at Amazon S3, Cloudflare R2, or another S3-compatible service",
                "An access key that can read and write to it",
            ],
            "binding-create",
            "binding.manage",
        ),
        "domains-new" => (
            "Add a domain",
            "A domain lets you serve downloads from your own hostname.",
            &["A hostname you control", "Access to its DNS settings"],
            "domain-add",
            "domain.manage",
        ),
        "boundaries-new" => (
            "Add a network policy",
            "A network policy limits which networks can reach an endpoint.",
            &["The network's IP addresses, or its ID at your provider"],
            "policy-create",
            "network_policy.manage",
        ),
        "endpoints-new" => (
            "Add an endpoint",
            "An endpoint is an address that clients connect to.",
            &[
                "A domain, or the IP address of a server",
                "A signing key, which the form shows you how to make",
            ],
            "endpoint-create",
            "endpoint.manage",
        ),
        "gateways-new" => (
            "Add a gateway",
            "A gateway sends downloads from an endpoint straight to storage.",
            &[
                "An endpoint that a CDN, storage service, or proxy answers",
                "Storage that holds the files",
            ],
            "gateway-create",
            "gateway.manage",
        ),
        _ => return Err(PageError::NotFound),
    };
    let body = html! {
        (ui::section("What you need", "", html! { ul { @for need in needs { li { (need) } } } }))
        (common::request_path(None, None, None, None))
        @if cx.allows(permission) { p { (ui::button("Start", &cx.action_href(action))) } }
        @else { p { "You don't have permission to add one here. Ask an owner for access." } }
    };
    Ok(Page::new(title, body).lead(about))
}
