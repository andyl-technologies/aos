//! The account page: security overview, password, sessions, and tokens.

use aos_hub_db::db::SessionAuthentication;
use aos_hub_model::clock::Instant;
use maud::{Html, html};

use super::invitation::role_summary;
use super::{Width, alert, csrf_field, document, with_query};
use crate::web::chrome::SessionIndicator;
use crate::web::console::manage::permissions::label;
use crate::web::console::manage::ui::{self, Tone};

/// Shortest password accepted, in characters.
pub(crate) const MIN_PASSWORD_CHARS: usize = 12;

/// Longest password accepted, in bytes. Hashing cost grows with length.
pub(crate) const MAX_PASSWORD_BYTES: usize = 1024;

/// A token is worth reviewing after going this long without use.
const UNUSED_SECS: i64 = 90 * 86_400;

/// Comment the Hub records on tokens created by approving a device code.
const DEVICE_TOKEN_COMMENT: &str = "OAuth device authorization";

/// A token the account owns.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct Token {
    /// Stable identifier.
    pub(crate) id: String,
    /// Purpose recorded when it was created.
    pub(crate) comment: Option<String>,
    /// Display path of the scope, or its raw key once retired.
    pub(crate) scope: String,
    /// Token page of the scope, when it still exists.
    pub(crate) manage_href: Option<String>,
    /// Wire names of the granted permissions.
    pub(crate) permissions: Vec<String>,
    /// When it was created.
    pub(crate) created_at: i64,
    /// When it stops working, if ever.
    pub(crate) expires_at: Option<i64>,
    /// When it was last used, if ever.
    pub(crate) last_used_at: Option<i64>,
}

impl Token {
    /// Returns the name people know the token by.
    fn name(&self) -> &str {
        match self.comment.as_deref().map(str::trim) {
            Some(DEVICE_TOKEN_COMMENT) => "Command-line sign-in",
            Some("") | None => "Unnamed token",
            Some(comment) => comment,
        }
    }

    fn is_expired(&self, now: i64) -> bool {
        self.expires_at.is_some_and(|at| at <= now)
    }

    fn is_unused(&self, now: i64) -> bool {
        let last_activity = self.last_used_at.unwrap_or(self.created_at);
        !self.is_expired(now) && now.saturating_sub(last_activity) > UNUSED_SECS
    }

    /// Returns the guided change that revokes this token.
    fn revoke_href(&self) -> Option<String> {
        let scope = self.manage_href.as_deref()?.strip_suffix("/tokens")?;
        Some(with_query(
            &format!("{scope}/actions/token-revoke"),
            &[("id", Some(&self.id)), ("name", Some(self.name()))],
        ))
    }
}

/// A place the account has a role in.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Access {
    /// Display path, or `None` for the whole Hub.
    pub(crate) scope: Option<String>,
    /// Wire name of the role.
    pub(crate) role: String,
}

/// The sign-in this browser is using.
#[derive(Clone, Debug)]
pub(crate) struct CurrentSession<'a> {
    /// How the person proved who they are.
    pub(crate) method: &'a SessionAuthentication,
    /// When they last did.
    pub(crate) confirmed_at: i64,
    /// When the session ends.
    pub(crate) ends_at: i64,
}

/// Everything the account page shows.
#[derive(Clone, Debug)]
pub(crate) struct Overview<'a> {
    /// The signed-in account.
    pub(crate) email: &'a str,
    /// Session-bound form token.
    pub(crate) csrf: &'a str,
    /// This browser's session.
    pub(crate) session: CurrentSession<'a>,
    /// Where the account has access.
    pub(crate) access: &'a [Access],
    /// Whether the account has a password.
    pub(crate) password_set: bool,
    /// Why a password cannot be used, when it cannot.
    pub(crate) password_unavailable: Option<&'a str>,
    /// Number of passkeys.
    pub(crate) passkeys: usize,
    /// Whether an organization requires its own sign-in for this account.
    pub(crate) sso_required: bool,
    /// The account's tokens.
    pub(crate) tokens: &'a [Token],
    /// Outcome of the change that led here.
    pub(crate) notice: Option<&'a str>,
    /// Why the password was not changed.
    pub(crate) password_error: Option<&'a str>,
}

fn count(amount: usize, one: &str, many: &str) -> String {
    format!("{amount} {}", if amount == 1 { one } else { many })
}

/// Renders the account page.
pub(crate) fn page(options: &Overview<'_>, started: Instant) -> String {
    let now = aos_hub_model::clock::now_unix_secs();
    let body = html! {
        h1 { "Account" }
        p.lead { strong { (options.email) } }
        @if let Some(notice) = options.notice { (ui::note(Tone::Good, notice, html! {})) }
        @if options.password_error.is_some() {
            (alert("Password not changed"))
        }
        div id="sign-in" { (sign_in_section(options)) }
        div id="tokens" { (tokens(options, now)) }
        div id="sessions" { (sessions(options)) }
        (access(options.access))
    };
    document(
        "Account",
        Width::Full,
        &SessionIndicator::signed_in(options.email),
        started,
        body,
    )
}

fn sign_in_section(options: &Overview<'_>) -> Html {
    let passkeys_detail = match options.passkeys {
        0 => html! { (ui::badge(Tone::Warn, "None added")) },
        amount => html! { (count(amount, "passkey", "passkeys")) },
    };
    let passkeys_action = if options.passkeys == 0 {
        html! { a.button href="/-/account/passkeys" { "Add passkey" } }
    } else {
        html! { a.button.secondary href="/-/account/passkeys" { "Manage" } }
    };
    let password_detail = match (options.password_unavailable, options.password_set) {
        (Some(reason), _) => reason,
        (None, true) => "Set",
        (None, false) => "Not set",
    };

    ui::section(
        "Sign-in",
        html! {
            ul.checklist {
                @if options.sso_required {
                    (way(true, "Organization SSO", html! { "Required." }, html! {}))
                } @else {
                    (way(options.passkeys > 0, "Passkeys", passkeys_detail, passkeys_action))
                    (way(
                        true,
                        "Email link",
                        html! { "Always enabled. Anyone with inbox access can sign in." },
                        html! {},
                    ))
                }
                (way(
                    options.password_set && options.password_unavailable.is_none(),
                    "Password",
                    html! { (password_detail) },
                    html! {},
                ))
            }
            @if options.password_unavailable.is_none() {
                div id="password" { (password_form(options)) }
            }
        },
    )
}

fn way(available: bool, name: &str, detail: Html, action: Html) -> Html {
    html! {
        li.done[available] {
            span.mark aria-hidden="true" { @if available { "✓" } @else { "–" } }
            div { strong { (name) } p { (detail) } }
            (action)
        }
    }
}

fn password_form(options: &Overview<'_>) -> Html {
    let label = if options.password_set {
        "Change password"
    } else {
        "Set password"
    };
    html! {
        details.disclosure open[options.password_error.is_some()] {
            summary { (label) }
            form.narrow method="post" action="/-/account/password" {
                (csrf_field(options.csrf))
                input.visually-hidden type="email" value=(options.email) autocomplete="username"
                    readonly tabindex="-1" aria-hidden="true";
                p.hint { "Signs out all other browser sessions." }
                label.field-row {
                    span.label { "New password" }
                    input type="password" name="password" required minlength=(MIN_PASSWORD_CHARS)
                        maxlength=(MAX_PASSWORD_BYTES) autocomplete="new-password"
                        aria-describedby="password-rules password-error"
                        aria-invalid=[options.password_error.map(|_| "true")];
                }
                p.hint id="password-rules" { "Minimum " (MIN_PASSWORD_CHARS) " characters." }
                label.field-row {
                    span.label { "Confirm password" }
                    input type="password" name="confirm" required
                        maxlength=(MAX_PASSWORD_BYTES) autocomplete="new-password";
                }
                p.field-error id="password-error" { @if let Some(error) = options.password_error { (error) } }
                div.actions { button.primary type="submit" { (label) } }
            }
        }
    }
}

/// Describes how someone proved who they are.
fn method(authentication: &SessionAuthentication) -> &'static str {
    match authentication {
        SessionAuthentication::Password => "Password",
        SessionAuthentication::MagicLink => "Email link",
        SessionAuthentication::Passkey => "Passkey",
        SessionAuthentication::Oidc(_) => "Organization SSO",
        SessionAuthentication::LegacyLocal => "Unrecorded",
    }
}

fn sessions(options: &Overview<'_>) -> Html {
    ui::section(
        "Sessions",
        html! {
            (ui::facts(&[
                ("Sign-in method", html! { (method(options.session.method)) }),
                ("Last verified", ui::time(options.session.confirmed_at)),
                ("Expires", ui::time(options.session.ends_at)),
            ]))
            form method="post" action="/-/account/sessions/revoke-all" data-swap-form {
                (csrf_field(options.csrf))
                div.actions { button.danger type="submit" { "Sign out everywhere" } }
            }
            p.hint {
                "Ends all browser sessions, including this one. Tokens stay active; revoke them below."
            }
        },
    )
}

fn tokens(options: &Overview<'_>, now: i64) -> Html {
    let rows: Vec<Vec<Html>> = options
        .tokens
        .iter()
        .map(|token| {
            let unused = token.is_unused(now);
            vec![
                html! { (token.name()) small { "Created " (ui::time(token.created_at)) } },
                token_access(token),
                html! {
                    (ui::time(token.last_used_at.unwrap_or(0)))
                    @if unused { " " (ui::badge(Tone::Warn, "Unused 90d+")) }
                },
                token_expiry(token, now),
                html! {
                    @if let Some(href) = token.revoke_href() {
                        a href=(href) aria-label=(format!("Revoke {}", token.name())) { "Revoke" }
                    }
                },
            ]
        })
        .collect();

    ui::section(
        "Tokens",
        ui::table(
            "Tokens",
            &["Name", "Scope", "Last used", "Expires", "Actions"],
            &rows,
            ui::empty("No tokens", None),
        ),
    )
}

fn token_access(token: &Token) -> Html {
    html! {
        @if let Some(href) = &token.manage_href { a href=(href) { (token.scope) } } @else { (token.scope) }
        details.disclosure {
            summary { (count(token.permissions.len(), "permission", "permissions")) }
            ul { @for verb in &token.permissions { li { (label(verb)) } } }
        }
    }
}

fn token_expiry(token: &Token, now: i64) -> Html {
    match token.expires_at {
        None => ui::badge(Tone::Warn, "Never"),
        Some(at) if at <= now => ui::badge(Tone::Quiet, "Expired"),
        Some(at) => ui::time(at),
    }
}

fn access(access: &[Access]) -> Html {
    let rows: Vec<Vec<Html>> = access
        .iter()
        .map(|entry| {
            let (role, _) = role_summary(&entry.role);
            vec![
                html! { (entry.scope.as_deref().unwrap_or("Instance")) },
                html! { (role) },
            ]
        })
        .collect();
    ui::section(
        "Access",
        ui::table(
            "Access",
            &["Scope", "Role"],
            &rows,
            ui::empty("No roles", None),
        ),
    )
}

/// Maps a token's scope to the page that manages its tokens.
///
/// `display_path` is the scope's current name. Returns `None` when the scope
/// is retired or has no token page. Projects have none of their own, so their
/// tokens are managed by the organization.
pub(crate) fn token_manage_href(scope_key: &str, display_path: Option<&str>) -> Option<String> {
    if scope_key == "instance" {
        return Some("/-/instance/tokens".to_string());
    }
    let display = display_path
        .map(str::trim)
        .filter(|path| !path.is_empty())?;
    let (kind, _) = scope_key.split_once(':')?;

    match kind {
        "org" => Some(format!("/-/org/{display}/tokens")),
        "reg" => Some(format!("/{display}/-/settings/tokens")),
        "cache" => Some(match display.split_once('/') {
            Some((org, cache)) => format!("/-/org/{org}/caches/{cache}/tokens"),
            None => format!("/-/caches/{display}/tokens"),
        }),
        "prj" => display
            .split_once('/')
            .map(|(org, _)| format!("/-/org/{org}/tokens")),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;

    fn token(comment: Option<&str>) -> Token {
        Token {
            id: "0123456789abcdef".to_string(),
            comment: comment.map(str::to_string),
            scope: "acme/main".to_string(),
            manage_href: Some("/acme/main/-/settings/tokens".to_string()),
            permissions: vec!["read".to_string(), "publish".to_string()],
            created_at: NOW - 10,
            expires_at: Some(NOW + 86_400),
            last_used_at: None,
        }
    }

    fn overview(tokens: &[Token]) -> Overview<'_> {
        Overview {
            email: "user@example.test",
            csrf: "csrf",
            session: CurrentSession {
                method: &SessionAuthentication::Password,
                confirmed_at: NOW,
                ends_at: NOW + 86_400,
            },
            access: &[],
            password_set: true,
            password_unavailable: None,
            passkeys: 1,
            sso_required: false,
            tokens,
            notice: None,
            password_error: None,
        }
    }

    #[test]
    fn tokens_are_named_explained_and_revocable() {
        let tokens = [token(Some(DEVICE_TOKEN_COMMENT)), token(None)];
        let html = page(&overview(&tokens), Instant::now());

        assert!(html.contains("Command-line sign-in"));
        assert!(html.contains("Unnamed token"));
        assert!(html.contains("Publish releases and cache objects"));
        assert!(html.contains(
            "/acme/main/-/settings/actions/token-revoke?id=0123456789abcdef&amp;name=Command-line+sign-in"
        ));
        assert!(!html.contains(DEVICE_TOKEN_COMMENT));
    }

    #[test]
    fn inline_warnings_appear_on_sign_in_and_tokens() {
        let clean = page(&overview(&[]), Instant::now());
        assert!(!clean.contains("None added"));

        let without_passkey = Overview {
            passkeys: 0,
            ..overview(&[])
        };
        let html = page(&without_passkey, Instant::now());
        assert!(html.contains("None added"));
        assert!(html.contains("Add passkey"));

        let sso = Overview {
            sso_required: true,
            ..without_passkey
        };
        assert!(!page(&sso, Instant::now()).contains("None added"));

        let now = aos_hub_model::clock::now_unix_secs();
        let stale = [Token {
            created_at: now - UNUSED_SECS - 1,
            expires_at: None,
            ..token(None)
        }];
        let html = page(&overview(&stale), Instant::now());
        assert!(html.contains("Unused 90d+"));
        assert!(html.contains("Never"));
    }

    #[test]
    fn password_rules_are_shown_before_submitting() {
        let html = page(&overview(&[]), Instant::now());

        assert!(html.contains("Minimum 12 characters."));
        assert!(html.contains("minlength=\"12\""));
    }

    #[test]
    fn token_pages_follow_the_kind_of_scope() {
        let href = |scope: &str, path| token_manage_href(scope, path);

        assert_eq!(
            href("instance", None).as_deref(),
            Some("/-/instance/tokens")
        );
        assert_eq!(
            href("org:1", Some("acme")).as_deref(),
            Some("/-/org/acme/tokens")
        );
        assert_eq!(
            href("reg:2", Some("acme/main")).as_deref(),
            Some("/acme/main/-/settings/tokens")
        );
        assert_eq!(
            href("cache:3", Some("acme/build")).as_deref(),
            Some("/-/org/acme/caches/build/tokens")
        );
        assert_eq!(
            href("cache:4", Some("shared")).as_deref(),
            Some("/-/caches/shared/tokens")
        );
        assert_eq!(
            href("prj:5", Some("acme/core")).as_deref(),
            Some("/-/org/acme/tokens")
        );
        assert_eq!(href("reg:6", None), None);
    }
}
