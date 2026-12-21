//! People and automation: members, invitations, service accounts, sign-in,
//! and webhooks.

mod email_domains;
mod identity;
mod invitations;
mod members;
mod roles;
mod scopes;
mod sso;
mod sso_form;
mod webhook_events;
mod webhooks;

use super::Page;
use crate::web::console::manage::action::Action;
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::problem::PageError;

/// Guided changes in this group.
pub(crate) static ACTIONS: &[&dyn Action] = &[
    &members::AddMember,
    &members::ChangeRole,
    &members::RemoveMember,
    &invitations::CreateInvitation,
    &invitations::CancelInvitation,
    &identity::CreateServiceAccount,
    &identity::RenameServiceAccount,
    &identity::DeleteServiceAccount,
    &sso_form::ConfigureSso,
    &sso::RemoveSso,
    &email_domains::ClaimDomain,
    &email_domains::RotateChallenge,
    &email_domains::VerifyDomain,
    &email_domains::ReleaseDomain,
    &webhooks::CreateWebhook,
    &webhooks::DeleteWebhook,
];

/// Renders the selected page.
///
/// # Errors
///
/// Returns not-found, permission, or service failures.
pub(crate) async fn page(cx: &Cx) -> Result<Page, PageError> {
    match cx.route.page.key {
        "identity" => identity::page(cx).await,
        "members" => members::page(cx).await,
        "sso" => sso::page(cx).await,
        "webhooks" => webhooks::page(cx).await,
        _ => Err(PageError::NotFound),
    }
}
