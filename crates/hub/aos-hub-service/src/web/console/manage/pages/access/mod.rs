//! Who and what can act on a resource: tokens, signing keys, and grants.
//!
//! - [`tokens`] - access tokens for tools and CI.
//! - [`grants`], [`grant_actions`], and [`roles`] - who holds which role, and why.
//! - [`signing`], [`signing_actions`], and [`public_key`] - public signing keys
//!   and what each one verifies.

mod grant_actions;
mod grants;
mod public_key;
mod roles;
mod signing;
mod signing_actions;
mod tokens;

pub(super) use grants::{administrators, human_owners, members_at};

use super::Page;
use crate::service::{RpcError, RpcErrorCode, RpcErrorReason};
use crate::web::console::manage::action::Action;
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::problem::PageError;

/// Guided changes in this group.
pub(crate) static ACTIONS: &[&dyn Action] = &[
    &tokens::CreateToken,
    &tokens::RevokeToken,
    &grant_actions::GiveAccess,
    &grant_actions::ChangeAccess,
    &grant_actions::RemoveAccess,
    &signing_actions::EnrollKey,
    &signing_actions::ReplaceKey,
    &signing_actions::RetireKey,
    &signing_actions::AssignKey,
    &signing_actions::StopChecking,
];

/// Renders the selected page.
///
/// # Errors
///
/// Returns not-found, permission, or service failures.
pub(crate) async fn page(cx: &Cx) -> Result<Page, PageError> {
    match cx.route.page.key {
        "tokens" => tokens::page(cx).await,
        "signing" => signing::page(cx).await,
        "access" => grants::page(cx).await,
        _ => Err(PageError::NotFound),
    }
}

/// Marks a plan that no longer fits the current state as stale, so the person
/// is offered a new review of the same draft instead of a dead end.
///
/// The service reports these as ordinary failed preconditions, and its wording
/// is the only thing that sets them apart.
pub(super) fn outdated(error: RpcError) -> RpcError {
    match error {
        RpcError::FailedPrecondition(message) if message.contains("changed after planning") => {
            RpcError::detailed(
                RpcErrorCode::FailedPrecondition,
                message,
                Some(RpcErrorReason::StaleResourceVersion),
                None,
            )
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_outdated_plans_are_offered_another_review() {
        let stale = outdated(RpcError::FailedPrecondition(
            "instance settings changed after planning".into(),
        ));
        let RpcError::Detailed(detail) = stale else {
            panic!("an outdated plan should carry its reason");
        };
        assert!(matches!(
            detail.reason,
            Some(RpcErrorReason::StaleResourceVersion)
        ));

        let blocked = outdated(RpcError::FailedPrecondition("still in use".into()));
        assert!(matches!(blocked, RpcError::FailedPrecondition(_)));
    }
}
