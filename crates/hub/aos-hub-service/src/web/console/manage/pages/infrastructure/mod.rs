//! Storage, domains, network policies, endpoints, gateways, and defaults.
//!
//! Each scope (instance or organization) owns its own infrastructure and shares
//! the same pages and actions.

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

/// Renders the selected infrastructure page.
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

/// Entry redirect pages for legacy `*-new` routes.
fn entry(cx: &Cx, key: &str) -> Result<Page, PageError> {
    let (title, needs, action, permission): (_, &[&str], _, _) = match key {
        "storage-new" if cx.org_slug().is_err() => (
            "Add storage",
            &["Host directory path or deployment R2 bucket"],
            "binding-create",
            "binding.manage",
        ),
        "storage-new" => (
            "Add storage",
            &[
                "Existing S3, R2, or S3-compatible bucket",
                "Secret store reference for read/write credentials",
            ],
            "binding-create",
            "binding.manage",
        ),
        "domains-new" => (
            "Add domain",
            &["Hostname under a domain you control", "DNS record access"],
            "domain-add",
            "domain.manage",
        ),
        "boundaries-new" => (
            "Add network policy",
            &["CIDR ranges or provider network/tunnel/proxy identifier"],
            "policy-create",
            "network_policy.manage",
        ),
        "endpoints-new" => (
            "Add endpoint",
            &[
                "Managed domain or IP address",
                "Ed25519 probe signing keypair (OpenSSL 1.1.1+)",
            ],
            "endpoint-create",
            "endpoint.manage",
        ),
        "gateways-new" => (
            "Add gateway",
            &[
                "Non-Hub endpoint (CDN, proxy, or external)",
                "Storage binding",
            ],
            "gateway-create",
            "gateway.manage",
        ),
        _ => return Err(PageError::NotFound),
    };
    let body = html! {
        (ui::section("Prerequisites", html! { ul { @for need in needs { li { (need) } } } }))
        @if cx.allows(permission) { p { (ui::button("Continue", &cx.action_href(action))) } }
        @else { p.dim { "Missing permission: " code { (permission) } "." } }
    };
    Ok(Page::new(title, body))
}
