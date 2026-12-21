//! Passkey management, and the button that signs in with a passkey.
//!
//! Browsers only offer passkeys to scripts. `/_assets/passkey.js` finds the
//! elements marked `data-passkey` and reads what it needs from their `data-`
//! attributes, so pages need no inline script and keep the strict content
//! policy. Without JavaScript the button stays hidden and the page says why.

use aos_hub_db::db::WebauthnCredentialRecord;
use aos_hub_model::clock::Instant;
use maud::{Html, html};

use super::{Width, alert, csrf_field, document, hidden};
use crate::web::chrome::SessionIndicator;
use crate::web::console::manage::ui;

/// Longest passkey name, in characters.
pub(crate) const MAX_LABEL_CHARS: usize = 64;

/// Everything the passkey page shows.
#[derive(Clone, Debug)]
pub(crate) struct PasskeyPage<'a> {
    /// The signed-in account.
    pub(crate) email: &'a str,
    /// Session-bound form token.
    pub(crate) csrf: &'a str,
    /// The account's passkeys.
    pub(crate) credentials: &'a [WebauthnCredentialRecord],
    /// Whether the account's organizations allow signing in with a passkey.
    pub(crate) allowed: bool,
    /// Outcome of the change that led here.
    pub(crate) notice: Option<&'a str>,
    /// Why the last change was not made.
    pub(crate) error: Option<&'a str>,
}

/// Renders a button that signs in, or confirms an identity, with a passkey.
pub(crate) fn sign_in_button(label: &str, next: Option<&str>) -> Html {
    html! {
        div.passkey data-passkey="sign-in" data-next=(next.unwrap_or("/")) {
            button.secondary type="button" data-passkey-run hidden { (label) }
            (status_and_script())
        }
    }
}

fn status_and_script() -> Html {
    html! {
        p.passkey-status role="alert" data-passkey-status {}
        noscript { p.hint { "Passkeys need JavaScript, which is turned off in this browser." } }
        script src=(format!("/_assets/passkey.js?v={}", crate::web::assets::asset_version())) defer {}
    }
}

/// Returns the name shown for a passkey.
fn name(credential: &WebauthnCredentialRecord) -> &str {
    credential
        .label
        .as_deref()
        .filter(|label| !label.trim().is_empty())
        .unwrap_or("Unnamed passkey")
}

/// Renders the passkey management page.
pub(crate) fn page(options: &PasskeyPage<'_>, started: Instant) -> String {
    let rows: Vec<Vec<Html>> = options
        .credentials
        .iter()
        .map(|credential| {
            vec![
                html! { (name(credential)) },
                ui::time(credential.created_at),
                ui::time(credential.last_used_at.unwrap_or(0)),
                row_actions(credential, options.csrf),
            ]
        })
        .collect();

    let body = html! {
        p.back { a href="/-/account" { "← Your account" } }
        h1 { "Passkeys" }
        p.lead {
            "A passkey signs you in with your fingerprint, face, or device PIN. "
            "Unlike a password, it can't be guessed, reused, or typed into a fake site."
        }
        @if let Some(notice) = options.notice { (ui::note(ui::Tone::Good, notice, html! {})) }
        @if let Some(error) = options.error { (alert(error)) }

        (ui::table(
            "Your passkeys",
            &["Name", "Added", "Last used", "Actions"],
            &rows,
            ui::empty(
                "No passkeys yet",
                "Add one for each device you use. You can keep signing in the way you do now.",
                None,
            ),
        ))
        (add_section(options))
    };
    document(
        "Passkeys",
        Width::Full,
        &SessionIndicator::signed_in(options.email),
        started,
        body,
    )
}

fn row_actions(credential: &WebauthnCredentialRecord, csrf: &str) -> Html {
    let id = credential.id.to_string();
    let name = name(credential);
    html! {
        div.row-actions {
            details.disclosure {
                summary aria-label=(format!("Rename {name}")) { "Rename" }
                form method="post" action="/-/account/passkeys/rename" {
                    (csrf_field(csrf))
                    (hidden("id", &id))
                    label.field-row {
                        span.label { "Name" }
                        input type="text" name="label" required maxlength=(MAX_LABEL_CHARS)
                            value=[credential.label.as_deref()];
                    }
                    button.secondary type="submit" { "Save" }
                }
            }
            details.disclosure {
                summary aria-label=(format!("Remove {name}")) { "Remove" }
                form method="post" action="/-/account/passkeys/remove" {
                    (csrf_field(csrf))
                    (hidden("id", &id))
                    p.hint {
                        "This passkey stops working here at once and can't be restored. "
                        "Your device may still list it until you delete it there too."
                    }
                    button.danger type="submit" { "Remove " (name) }
                }
            }
        }
    }
}

fn add_section(options: &PasskeyPage<'_>) -> Html {
    if !options.allowed {
        return ui::section(
            "Add a passkey",
            "",
            html! {
                p { "Your organization requires its own sign-in, so passkeys can't be used with this account." }
            },
        );
    }
    ui::section(
        "Add a passkey",
        "Your browser or phone will ask you to approve it. This takes a few seconds.",
        html! {
            div.passkey data-passkey="register" data-csrf=(options.csrf) {
                label.field-row {
                    span.label { "Name " span.optional { "Optional" } }
                    input type="text" maxlength=(MAX_LABEL_CHARS) placeholder="Work laptop"
                        autocomplete="off" data-passkey-label aria-describedby="passkey-name-hint";
                }
                p.hint id="passkey-name-hint" { "Helps you tell your passkeys apart later." }
                button.primary type="button" data-passkey-run hidden { "Add a passkey" }
                (status_and_script())
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn credential(label: Option<&str>) -> WebauthnCredentialRecord {
        WebauthnCredentialRecord {
            id: 7,
            user_id: 1,
            credential_id: "AQID".into(),
            public_key: "BAUG".into(),
            sign_count: 0,
            transports: None,
            label: label.map(str::to_string),
            created_at: 1_700_000_000,
            last_used_at: None,
            owner_incarnation: "00000000-0000-4000-8000-000000000001".into(),
        }
    }

    fn render(allowed: bool) -> String {
        page(
            &PasskeyPage {
                email: "dev@example.test",
                csrf: "csrf-token",
                credentials: &[credential(Some("laptop")), credential(None)],
                allowed,
                notice: None,
                error: None,
            },
            Instant::now(),
        )
    }

    #[test]
    fn every_passkey_can_be_renamed_and_removed_without_a_script() {
        let html = render(true);

        assert_eq!(
            html.matches("action=\"/-/account/passkeys/rename\"")
                .count(),
            2
        );
        assert_eq!(
            html.matches("action=\"/-/account/passkeys/remove\"")
                .count(),
            2
        );
        assert!(html.contains("Unnamed passkey"));
        assert!(!html.contains("style="), "{html}");
        assert!(!html.contains("nonce"), "{html}");
    }

    #[test]
    fn accounts_that_must_use_single_sign_on_cannot_start_adding_one() {
        assert!(render(true).contains("data-passkey=\"register\""));
        assert!(!render(false).contains("data-passkey=\"register\""));
    }
}
