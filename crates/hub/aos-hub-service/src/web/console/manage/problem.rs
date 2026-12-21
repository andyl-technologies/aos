//! Failures, translated from protocol codes into something a person can act on.
//!
//! Service errors carry a code, an optional machine-readable reason, and a
//! public message. [`Problem`] adds what the raw error lacks: what happened to
//! the person's work, and what they should do next.

use maud::{Html, html};

use crate::service::{RpcError, RpcErrorReason};

/// A failure to produce a management page.
#[derive(Debug)]
pub(crate) enum PageError {
    /// The page, or the resource it describes, is missing or hidden.
    NotFound,
    /// The viewer lacks the named permission.
    Denied(&'static str),
    /// A service call failed.
    Rpc(RpcError),
}

impl From<RpcError> for PageError {
    fn from(error: RpcError) -> Self {
        match error {
            RpcError::NotFound(_) => Self::NotFound,
            other => Self::Rpc(other),
        }
    }
}

/// A failure while planning a change.
#[derive(Debug)]
pub(crate) enum ActionError {
    /// One field needs correcting.
    Field(&'static str, String),
    /// The page or service failed.
    Page(PageError),
}

impl ActionError {
    /// Builds a correction for one field.
    pub(crate) fn field(name: &'static str, message: impl Into<String>) -> Self {
        Self::Field(name, message.into())
    }
}

impl From<RpcError> for ActionError {
    fn from(error: RpcError) -> Self {
        // Keep the service's own message for a missing dependency: while
        // planning, not-found usually names a selected resource, not the page.
        Self::Page(PageError::Rpc(error))
    }
}

impl From<PageError> for ActionError {
    fn from(error: PageError) -> Self {
        Self::Page(error)
    }
}

/// The recovery that suits a failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Recovery {
    /// Correct the draft.
    Edit,
    /// Request a new review of the same draft.
    ReviewAgain,
    /// Repeat the identical request, which is safe because it is idempotent.
    TryAgain,
    /// Nothing the viewer can do here will help.
    Leave,
}

/// A failure ready to show.
#[derive(Clone, Debug)]
pub(crate) struct Problem {
    /// HTTP status of the page that shows the problem.
    pub(crate) status: u16,
    /// Short statement of what happened.
    pub(crate) title: String,
    /// What it means and what to do.
    pub(crate) advice: String,
    /// The service's own message, when it adds something.
    pub(crate) detail: Option<String>,
    /// Suggested recovery.
    pub(crate) recovery: Recovery,
}

impl Problem {
    /// Explains a service failure.
    pub(crate) fn from_rpc(error: &RpcError) -> Self {
        let detail = Some(sentence(error.message()))
            .filter(|text| !text.is_empty() && !is_database_statement(text));
        if let Some(problem) = Self::from_reason(error, detail.clone()) {
            return problem;
        }

        let (title, advice, recovery) = match error.code() {
            "invalid_argument" => (
                "Something needs correcting",
                "Nothing was changed. Fix the problem below and continue.",
                Recovery::Edit,
            ),
            "not_found" => (
                "Something this depends on is missing",
                "It may have been removed since you opened this page, or you may not have access to it.",
                Recovery::Edit,
            ),
            "already_exists" => (
                "That name is already taken",
                "Nothing was changed. Choose a different name and continue.",
                Recovery::Edit,
            ),
            "permission_denied" => (
                "You don't have permission to do this",
                "Nothing was changed. Ask an administrator of this organization for access.",
                Recovery::Leave,
            ),
            "unauthenticated" => (
                "Your session has ended",
                "Sign in again to continue. Your draft stays in this browser tab.",
                Recovery::Leave,
            ),
            "failed_precondition" => (
                "This can't be done yet",
                "Nothing was changed. Something else has to be true first.",
                Recovery::Edit,
            ),
            "resource_exhausted" => (
                "You've reached a limit",
                "Nothing was changed. Wait a moment, or free up capacity, then try again.",
                Recovery::TryAgain,
            ),
            "unavailable" => (
                "The Hub couldn't finish this just now",
                "It's safe to try again: repeating this exact request never applies it twice.",
                Recovery::TryAgain,
            ),
            "unimplemented" => (
                "This Hub doesn't support that",
                "The feature is turned off or unavailable in this deployment.",
                Recovery::Leave,
            ),
            _ => (
                "Something went wrong on our side",
                "The failure has been logged. It's safe to try again: repeating this exact request never applies it twice.",
                Recovery::TryAgain,
            ),
        };
        Self {
            status: status_of(error),
            title: title.to_string(),
            advice: advice.to_string(),
            // "Internal error" tells the reader nothing the title does not.
            detail: detail.filter(|_| !matches!(error, RpcError::Internal)),
            recovery,
        }
    }

    fn from_reason(error: &RpcError, detail: Option<String>) -> Option<Self> {
        let RpcError::Detailed(metadata) = error else {
            return None;
        };
        let (title, advice, recovery) = match metadata.reason? {
            RpcErrorReason::PlanExpired => (
                "This review has expired",
                "Nothing was changed. Reviews are only valid for a short time, so check the changes once more.",
                Recovery::ReviewAgain,
            ),
            RpcErrorReason::StaleResourceVersion => (
                "Someone changed this while you were working",
                "Nothing was changed. Your draft is safe; review it again against the current state.",
                Recovery::ReviewAgain,
            ),
            RpcErrorReason::ConfirmationHashMismatch | RpcErrorReason::IdempotencyConflict => (
                "This confirmation no longer matches the review",
                "Nothing was changed. Review the changes again before applying them.",
                Recovery::ReviewAgain,
            ),
            RpcErrorReason::Blocked => (
                "Something is blocking this change",
                "Nothing was changed. Resolve what's listed below, then review again.",
                Recovery::ReviewAgain,
            ),
            RpcErrorReason::RateLimited => (
                "Too many requests",
                "Nothing was changed. Wait a moment, then try again.",
                Recovery::TryAgain,
            ),
        };
        Some(Self {
            status: status_of(error),
            title: title.to_string(),
            advice: advice.to_string(),
            detail,
            recovery,
        })
    }

    /// Explains why a page could not be shown.
    pub(crate) fn from_page(error: &PageError) -> Self {
        match error {
            PageError::NotFound => Self {
                status: 404,
                title: "We couldn't find that".into(),
                advice: "It may have been renamed or removed, or you may not have access to it."
                    .into(),
                detail: None,
                recovery: Recovery::Leave,
            },
            PageError::Denied(permission) => Self {
                status: 403,
                title: "You need more access to see this".into(),
                advice: format!(
                    "This page needs the “{}” permission. An administrator can grant it.",
                    super::permissions::label(permission)
                ),
                detail: None,
                recovery: Recovery::Leave,
            },
            PageError::Rpc(error) => Self::from_rpc(error),
        }
    }

    /// Renders the problem as an alert that takes focus when it appears.
    pub(crate) fn alert(&self) -> Html {
        html! {
            div.notice.notice-bad role="alert" tabindex="-1" data-focus {
                strong.notice-title { (self.title) }
                p { (self.advice) }
                @if let Some(detail) = &self.detail { p.notice-detail { (detail) } }
            }
        }
    }
}

fn status_of(error: &RpcError) -> u16 {
    match error.code() {
        "invalid_argument" | "failed_precondition" => 422,
        "not_found" => 404,
        "already_exists" => 409,
        "permission_denied" => 403,
        "unauthenticated" => 401,
        "resource_exhausted" => 429,
        "unavailable" => 503,
        "unimplemented" => 501,
        _ => 500,
    }
}

/// Whether a service message quotes a database statement.
///
/// Some services report a failed precondition with the guarded statement
/// itself. It helps nobody on this page and exposes the schema.
fn is_database_statement(message: &str) -> bool {
    message
        .to_ascii_lowercase()
        .contains("checked batch expected")
}

/// Capitalizes a service message and ends it with a period.
pub(crate) fn sentence(message: &str) -> String {
    let message = message.trim();
    let mut characters = message.chars();
    let Some(first) = characters.next() else {
        return String::new();
    };
    let mut text: String = first.to_uppercase().chain(characters).collect();
    if !text.ends_with(['.', '!', '?', ':']) {
        text.push('.');
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::RpcErrorCode;

    #[test]
    fn an_expired_review_keeps_the_draft_and_asks_for_another() {
        let error = RpcError::detailed(
            RpcErrorCode::FailedPrecondition,
            "plan expired",
            Some(RpcErrorReason::PlanExpired),
            None,
        );
        let problem = Problem::from_rpc(&error);
        assert_eq!(problem.recovery, Recovery::ReviewAgain);
        assert_eq!(problem.detail.as_deref(), Some("Plan expired."));
    }

    #[test]
    fn database_statements_are_never_shown() {
        let problem = Problem::from_rpc(&RpcError::FailedPrecondition(
            "checked batch expected 1 affected rows, got 0 for UPDATE registries".into(),
        ));
        assert_eq!(problem.status, 422);
        assert!(problem.detail.is_none());
    }

    #[test]
    fn internal_failures_never_repeat_an_empty_message() {
        let problem = Problem::from_rpc(&RpcError::Internal);
        assert_eq!(problem.status, 500);
        assert!(problem.detail.is_none());
    }
}
