//! The audit log: who changed what, and when.

use std::collections::{BTreeMap, BTreeSet};

use aos_hub_api as pb;
use aos_hub_ui::ConsoleScope;
use maud::{Html, html};

use super::super::Page;
use super::super::organization::places::Places;
use crate::service::RpcError;
use crate::web::console::manage::cx::{Cx, PAGE_SIZE};
use crate::web::console::manage::problem::PageError;
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

const DAY: i64 = 86_400;

/// Starts the recorded name of someone who was signed in with a browser.
const SESSION_PREFIX: &str = "browser-session-";

/// Kinds of changes to filter by: text the action contains, and its label.
const SUBJECTS: &[(&str, &str)] = &[
    ("membership", "Members and roles"),
    ("invitation", "Invitations"),
    ("idp", "Single sign-on"),
    ("domain", "Domains"),
    ("organization", "Organization"),
    ("project", "Projects"),
    ("registry", "Registries"),
    ("release.published", "Releases"),
    ("channel", "Channels"),
    ("index", "Catalog updates"),
    ("repository", "Container repositories"),
    ("webhook", "Webhooks"),
    ("topology", "Storage and delivery"),
    ("assessment", "Security checks"),
];

/// Actions whose names don't explain themselves once separators are removed.
const ACTIONS: &[(&str, &str)] = &[
    ("membership.grant", "Granted role"),
    ("membership.revoke", "Revoked role"),
    ("invitation.create", "Invited member"),
    ("invitation.accept", "Accepted invitation"),
    ("invitation.cancel", "Cancelled invitation"),
    ("idp.set", "Configured SSO"),
    ("idp.remove", "Disabled SSO"),
    ("domain.claim", "Added email domain"),
    ("domain.verify", "Verified email domain"),
    ("domain.release", "Removed email domain"),
    ("project.created", "Created project"),
    ("project.deleted", "Deleted project"),
    (
        "registry.configuration.updated",
        "Updated registry settings",
    ),
    ("registry.deleted", "Deleted registry"),
    ("release.published", "Published release"),
    ("index.completed", "Updated catalog"),
    ("index.external_commit", "Indexed external commit"),
    ("webhook.created", "Added webhook"),
    ("webhook.deleted", "Deleted webhook"),
    ("topology.organization.create", "Created organization"),
    ("topology.organization.delete", "Deleted organization"),
    ("topology.placement.promote", "Promoted primary replica"),
    ("topology.write_authority.remove", "Disabled uploads"),
    (
        "topology.write_authority.reconcile",
        "Reconciled write authority",
    ),
    (
        "topology.storage_credential.validated",
        "Validated storage credentials",
    ),
    (
        "topology.storage_credential.rejected",
        "Rejected storage credentials",
    ),
    ("assessment.scan.request", "Started security scan"),
    ("assessment.scan.retry", "Retried security scan"),
    ("assessment.scan.cancel", "Cancelled security scan"),
    ("assessment.schedule.upsert", "Updated scan schedule"),
    ("assessment.schedule.delete", "Deleted scan schedule"),
    ("assessment.alert.acknowledge", "Acknowledged alert"),
    ("assessment.disposition.create", "Recorded disposition"),
    ("assessment.disposition.revoke", "Revoked disposition"),
    ("instance.settings", "Updated instance settings"),
    ("container.namespace", "Updated container route"),
    (
        "oidc.role_mapping.skipped_last_owner",
        "Preserved last owner during SSO role sync",
    ),
];

/// Describes an action, falling back to its own words.
fn describe(action: &str) -> String {
    ACTIONS
        .iter()
        .find(|(name, _)| *name == action)
        .map_or_else(
            || {
                let words = action.strip_prefix("topology.").unwrap_or(action);
                ui::humanize(&words.replace('.', " "))
            },
            |(_, label)| (*label).to_string(),
        )
}

/// The filter as the reader entered it.
struct Filter {
    person: String,
    subject: String,
    from: String,
    to: String,
}

impl Filter {
    fn read(query: &Values) -> Self {
        Self {
            person: query.get("person").to_string(),
            subject: query.get("subject").to_string(),
            from: query.get("from").to_string(),
            to: query.get("to").to_string(),
        }
    }

    /// Returns the parameters that repeat this filter.
    fn parameters(&self) -> Vec<(&str, &str)> {
        [
            ("person", self.person.as_str()),
            ("subject", &self.subject),
            ("from", &self.from),
            ("to", &self.to),
        ]
        .into_iter()
        .filter(|(_, value)| !value.is_empty())
        .collect()
    }

    /// Returns the start of the first day and the end of the last day.
    ///
    /// # Errors
    ///
    /// Returns what to correct when a date cannot be used.
    fn range(&self) -> Result<(i64, i64), &'static str> {
        const FORMAT: &str = "Use YYYY-MM-DD dates (e.g. 2026-03-31).";
        let parse = |text: &str| match text {
            "" => Ok(None),
            text => parse_date(text).map(Some).ok_or(FORMAT),
        };
        let (from, to) = (parse(&self.from)?, parse(&self.to)?);
        if let (Some(from), Some(to)) = (from, to)
            && from > to
        {
            return Err("Start date is after end date.");
        }
        Ok((from.unwrap_or(0), to.map_or(0, |day| day + DAY)))
    }

    fn render(&self, cx: &Cx) -> Html {
        let known =
            self.subject.is_empty() || SUBJECTS.iter().any(|(value, _)| *value == self.subject);
        html! {
            form.toolbar method="get" action=(cx.here_with(&[])) {
                label { "Actor"
                    input.input type="search" name="person" value=(self.person) placeholder="Email address" maxlength="200";
                }
                label { "Category"
                    select.input name="subject" {
                        option value="" selected[self.subject.is_empty()] { "All" }
                        @for (value, label) in SUBJECTS {
                            option value=(value) selected[*value == self.subject] { (label) }
                        }
                        // A link may name any action; keep it instead of
                        // silently widening the search.
                        @if !known { option value=(self.subject) selected { (describe(&self.subject)) } }
                    }
                }
                label { "From (UTC)" input.input type="date" name="from" value=(self.from); }
                label { "To (UTC)" input.input type="date" name="to" value=(self.to); }
                button.button.secondary type="submit" { "Filter" }
                @if !self.parameters().is_empty() { a.button.quiet href=(cx.here_with(&[])) { "Clear" } }
            }
        }
    }
}

/// Converts `YYYY-MM-DD` to the Unix time its day starts in UTC.
fn parse_date(text: &str) -> Option<i64> {
    let mut parts = text.split('-');
    let year: i64 = parts.next()?.parse().ok()?;
    let month: i64 = parts.next()?.parse().ok()?;
    let day: i64 = parts.next()?.parse().ok()?;
    if parts.next().is_some()
        || !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
    {
        return None;
    }

    // Counting from March puts the leap day at the end of the counted year.
    let shifted_year = if month <= 2 { year - 1 } else { year };
    let shifted_month = (month + 9) % 12;
    let day_of_year = (153 * shifted_month + 2) / 5 + day - 1;
    let days = 365 * shifted_year + shifted_year / 4 - shifted_year / 100
        + shifted_year / 400
        + day_of_year
        - 719_468;
    let start = days * DAY;
    // Converting back catches days that do not exist, such as February 30.
    ui::utc(start).starts_with(text).then_some(start)
}

/// Renders the log, newest first.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let filter = Filter::read(&cx.query);
    let page = |body: Html| {
        Page::new("Audit log", body)
            .lead("Immutable log. Does not yet log tokens, signing keys, or storage credentials.")
    };
    let (since, before) = match filter.range() {
        Ok(range) => range,
        Err(problem) => {
            return Ok(page(html! {
                (filter.render(cx))
                (ui::note(Tone::Bad, "Invalid date range", html! { p { (problem) } }))
            }));
        }
    };

    // Changes made on these pages are recorded under a session name, so an
    // address has to be translated before the service can search for it.
    let account = match filter.person.contains('@') {
        true => cx
            .deps
            .db
            .user_by_email(&filter.person.to_lowercase())
            .await
            .map_err(RpcError::internal)?,
        false => None,
    };
    let person = account.map_or_else(
        || filter.person.clone(),
        |account| format!("{SESSION_PREFIX}{account}"),
    );
    let mut response = cx
        .svc
        .list_audit(
            cx.auth(),
            pb::ListAuditRequest {
                scope: cx.scope_key().await?,
                page_size: PAGE_SIZE,
                page_token: cx.query.get("page").to_string(),
                actor_contains: person.clone(),
                action_contains: filter.subject.clone(),
                created_since: since,
                created_before: before,
            },
        )
        .await?;
    if account.is_some() {
        // The service matches part of a name; one number can start another.
        response.entries.retain(|entry| entry.actor_label == person);
    }
    let emails = session_emails(cx, &response.entries).await?;
    let places = match &cx.route.scope {
        ConsoleScope::Organization { .. } => Some(Places::load(cx).await?),
        _ => None,
    };

    let rows: Vec<_> = response
        .entries
        .iter()
        .map(|entry| row(cx, places.as_ref(), &emails, entry))
        .collect();
    let empty = if filter.parameters().is_empty() {
        ui::empty("No audit entries", None)
    } else {
        ui::empty(
            "No matching entries",
            Some(ui::button_secondary("Clear filters", &cx.here_with(&[]))),
        )
    };
    let parameters = filter.parameters();
    let next = (!response.next_page_token.is_empty()).then(|| {
        let mut parameters = parameters.clone();
        parameters.push(("page", &response.next_page_token));
        cx.here_with(&parameters)
    });
    let first = cx.query.contains("page").then(|| cx.here_with(&parameters));

    Ok(page(html! {
        (filter.render(cx))
        (ui::table("Audit log", &["Action", "Actor", "Scope", "Time"], &rows, empty))
        (ui::pager(first.as_deref(), next.as_deref()))
    }))
}

/// Looks up who the sessions on this page belong to.
async fn session_emails(
    cx: &Cx,
    entries: &[pb::AuditEntry],
) -> Result<BTreeMap<i64, String>, PageError> {
    let accounts: BTreeSet<i64> = entries
        .iter()
        .filter_map(|entry| match Actor::parse(&entry.actor_label) {
            Actor::Session(account) => Some(account),
            _ => None,
        })
        .collect();

    let mut emails = BTreeMap::new();
    for account in accounts {
        let email = cx.deps.db.user_email(account).await;
        if let Some(email) = email.map_err(RpcError::internal)? {
            emails.insert(account, email);
        }
    }
    Ok(emails)
}

fn row(
    cx: &Cx,
    places: Option<&Places>,
    emails: &BTreeMap<i64, String>,
    entry: &pb::AuditEntry,
) -> Vec<Html> {
    let person = |name: &str| {
        html! { a href=(cx.here_with(&[("person", name)])) title="Filter by actor" { (name) } }
    };
    let actor = Actor::parse(&entry.actor_label);
    vec![
        html! {
            (describe(&entry.action))
            @if let Some(subject) = membership_subject(entry) { small { (subject) } }
            (details(entry))
        },
        html! {
            @match actor {
                Actor::Hub => { "Hub" }
                Actor::Key(name) => { (name) small { "Signing key" } }
                Actor::Session(account) => {
                    @if let Some(email) = emails.get(&account) { (person(email)) }
                    @else { span.dim { "Deleted account" } }
                }
                Actor::Account(name) => (person(name)),
            }
        },
        html! {
            @match places.map(|places| (places, places.find(&entry.scope))) {
                Some((places, Some(place))) if place.key == places.organization_key() => { "Organization" }
                Some((_, Some(place))) => { (place.name) small { (place.kind) } }
                // Its name is gone with it, but the details still identify it.
                Some((_, None)) => { span.dim { "Removed" } }
                None => { span.dim { "Current" } }
            }
        },
        html! { (ui::time(entry.created_at)) small { (ui::utc(entry.created_at)) } },
    ]
}

/// Reads whose role changed from a detail like `user:a@example.com role=viewer`.
fn membership_subject(entry: &pb::AuditEntry) -> Option<String> {
    if !entry.action.starts_with("membership.") {
        return None;
    }
    let (_, subject) = entry.detail.split_once(':')?;
    Some(match subject.split_once(" role=") {
        Some((who, role)) => format!("{who}: {}", ui::humanize(role)),
        None => subject.to_string(),
    })
}

/// Who made a change, read from labels such as `sa:acme/ci`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Actor<'a> {
    /// A background job of the Hub.
    Hub,
    /// Someone known only by the key that signed the change.
    Key(&'a str),
    /// A person signed in with a browser, by account number.
    Session(i64),
    /// A person, service account, or access token.
    Account(&'a str),
}

impl<'a> Actor<'a> {
    fn parse(label: &'a str) -> Self {
        if let Some(Ok(account)) = label.strip_prefix(SESSION_PREFIX).map(str::parse) {
            return Self::Session(account);
        }
        match label.split_once(':') {
            Some(("user" | "sa" | "service_account", name)) => Self::Account(name),
            Some(("roster", name)) => Self::Key(name),
            None if matches!(label, "" | "system" | "oidc")
                || label.ends_with("-controller")
                || label.ends_with("-producer") =>
            {
                Self::Hub
            }
            _ => Self::Account(label),
        }
    }
}

/// Folds away the recorded facts, which matter mostly to investigators.
fn details(entry: &pb::AuditEntry) -> Html {
    // Omit detail fields that duplicate `entry.scope` (e.g. `Registry id` == `Scope`).
    let fields: Vec<_> = recorded(&entry.detail)
        .into_iter()
        .filter(|(_, value)| value != &entry.scope)
        .collect();
    html! {
        details.technical {
            summary { "Details" }
            dl.facts {
                div { dt { "Action" } dd { code { (entry.action) } } }
                @for (name, value) in &fields {
                    div { dt { (name) } dd { (value) } }
                }
                @if !entry.change_id.is_empty() {
                    div { dt { "Change ID" } dd { code { (entry.change_id) } } }
                }
                @if !entry.result_commit.is_empty() {
                    div { dt { "Commit" } dd { (ui::hash(&entry.result_commit)) } }
                }
                @if !entry.result_tag.is_empty() {
                    div { dt { "Tag" } dd { (ui::hash(&entry.result_tag)) } }
                }
                div { dt { "Scope" } dd { code { (entry.scope) } } }
            }
        }
    }
}

/// Splits a recorded detail into named values.
///
/// Details are JSON objects for most changes and prose for the rest.
fn recorded(detail: &str) -> Vec<(String, String)> {
    if detail.is_empty() {
        return Vec::new();
    }
    let Ok(serde_json::Value::Object(fields)) = serde_json::from_str(detail) else {
        return vec![("Note".to_string(), detail.to_string())];
    };
    fields
        .into_iter()
        // These repeat the change ID, the action, and the time of the entry.
        .filter(|(name, value)| {
            !matches!(name.as_str(), "changeId" | "type" | "at") && !value.is_null()
        })
        .map(|(name, value)| {
            let value = match value {
                serde_json::Value::String(text) => text,
                other => other.to_string(),
            };
            (spaced(&name), value)
        })
        .collect()
}

/// Turns `resourceVersion` into "Resource version".
fn spaced(name: &str) -> String {
    let mut words = String::new();
    for character in name.chars() {
        if character.is_ascii_uppercase() {
            words.push(' ');
        }
        words.push(character.to_ascii_lowercase());
    }
    ui::humanize(words.trim())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filter(from: &str, to: &str) -> Filter {
        Filter {
            person: String::new(),
            subject: String::new(),
            from: from.into(),
            to: to.into(),
        }
    }

    #[test]
    fn dates_cover_whole_days_in_utc() {
        assert_eq!(parse_date("1970-01-01"), Some(0));
        assert_eq!(parse_date("2000-02-29"), Some(951_782_400));
        assert_eq!(
            filter("1970-01-02", "1970-01-02").range(),
            Ok((DAY, 2 * DAY))
        );
        assert_eq!(filter("", "").range(), Ok((0, 0)));
    }

    #[test]
    fn impossible_dates_are_refused() {
        for text in [
            "2026-02-30",
            "2025-02-29",
            "yesterday",
            "2026-1-1",
            "2026-13-01",
        ] {
            assert_eq!(parse_date(text), None, "{text}");
        }
        assert!(filter("2026-02-02", "2026-02-01").range().is_err());
    }

    #[test]
    fn unknown_actions_still_read_as_words() {
        assert_eq!(describe("membership.grant"), "Granted role");
        assert_eq!(describe("topology.route.reconciled"), "Route reconciled");
    }

    #[test]
    fn details_deduplicate_scope_matching_fields() {
        let entry = pb::AuditEntry {
            action: "registry.configuration.updated".into(),
            scope: "registry:abc123".into(),
            detail: r#"{"registryId":"registry:abc123","visibility":"public"}"#.into(),
            ..Default::default()
        };
        let html = details(&entry).into_string();
        assert!(!html.contains("Registry id"), "{html}");
        assert!(html.contains("Visibility"), "{html}");
        assert_eq!(html.matches("registry:abc123").count(), 1, "{html}");
    }

    #[test]
    fn details_become_named_values() {
        assert_eq!(
            recorded(r#"{"changeId":"x","projectId":"p","resourceVersion":1}"#),
            [
                ("Project id".to_string(), "p".to_string()),
                ("Resource version".to_string(), "1".to_string())
            ]
        );
        assert_eq!(recorded("made by hand")[0].0, "Note");
    }

    #[test]
    fn a_role_change_names_the_person() {
        let entry = |detail: &str| pb::AuditEntry {
            action: "membership.grant".into(),
            detail: detail.into(),
            ..Default::default()
        };
        assert_eq!(
            membership_subject(&entry("user:a@example.com role=viewer")).as_deref(),
            Some("a@example.com: Viewer")
        );
        assert_eq!(
            membership_subject(&entry("user:a@example.com")).as_deref(),
            Some("a@example.com")
        );
    }

    #[test]
    fn people_are_named_without_a_prefix() {
        for (label, expected) in [
            ("a@example.com", Actor::Account("a@example.com")),
            ("sa:acme/ci", Actor::Account("acme/ci")),
            ("roster:maintainer", Actor::Key("maintainer")),
            ("browser-session-42", Actor::Session(42)),
            ("system", Actor::Hub),
            ("delivery-route-controller", Actor::Hub),
        ] {
            assert_eq!(Actor::parse(label), expected, "{label}");
        }
    }
}
