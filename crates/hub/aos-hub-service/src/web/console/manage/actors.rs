//! Names of the people behind recorded actions.
//!
//! Actions taken in the browser are recorded under an internal session name.
//! Pages resolve it to the account's email address before showing it.

use std::collections::BTreeMap;

use super::cx::Cx;
use super::problem::PageError;
use crate::service::RpcError;

/// Email addresses for the browser sessions in a set of labels.
pub(crate) struct Actors(BTreeMap<String, String>);

impl Actors {
    /// Looks up every browser session among `labels`.
    ///
    /// Pass only labels the reader may already see: this reveals the email
    /// address behind each of them.
    ///
    /// # Errors
    ///
    /// Returns an error when the database fails.
    pub(crate) async fn load(cx: &Cx, labels: Vec<&str>) -> Result<Self, PageError> {
        let mut names = BTreeMap::new();
        for label in labels {
            let Some(user) = session_user(label).filter(|_| !names.contains_key(label)) else {
                continue;
            };
            let email = cx
                .deps
                .db
                .user_email(user)
                .await
                .map_err(RpcError::internal)?;
            names.insert(
                label.to_string(),
                email.unwrap_or_else(|| "A deleted account".to_string()),
            );
        }
        Ok(Self(names))
    }

    /// Names an actor, falling back to the recorded label.
    pub(crate) fn name<'a>(&'a self, label: &'a str) -> &'a str {
        self.0.get(label).map_or(label, String::as_str)
    }
}

fn session_user(label: &str) -> Option<i64> {
    label.strip_prefix("browser-session-")?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_browser_sessions_are_resolved_to_accounts() {
        assert_eq!(session_user("browser-session-42"), Some(42));
        assert_eq!(session_user("browser-session-x"), None);
        assert_eq!(session_user("acme/deploy-bot"), None);
    }
}
