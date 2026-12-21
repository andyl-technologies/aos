//! Components shared by management pages.
//!
//! Pages compose these instead of writing their own markup, so status colors,
//! empty states, tables, and copy buttons behave the same everywhere.

use maud::{Html, html};

/// Meaning of a status, which selects its color and icon.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Tone {
    /// Working as intended.
    Good,
    /// In progress; no action needed.
    Busy,
    /// Needs attention soon.
    Warn,
    /// Broken or blocked.
    Bad,
    /// Neither good nor bad.
    Quiet,
}

impl Tone {
    /// Classifies the state names the service uses across resources.
    pub(crate) fn of(state: &str) -> Self {
        match state {
            "active" | "ready" | "fresh" | "succeeded" | "success" | "healthy" | "verified"
            | "enabled" | "committed" | "completed" | "available" | "current" | "valid"
            | "accepted" | "published" | "converged" => Self::Good,
            "pending"
            | "running"
            | "indexing"
            | "queued"
            | "preparing"
            | "verifying"
            | "provisioning"
            | "reconciling"
            | "awaiting_verification"
            | "staged"
            | "uploading"
            | "draining"
            | "promoting"
            | "planned"
            | "in_progress"
            | "probing" => Self::Busy,
            "stale" | "degraded" | "expiring" | "unverified" | "blocked" | "warning"
            | "partial" | "expired" => Self::Warn,
            "failed" | "error" | "invalid" | "rejected" | "unhealthy" | "missing" | "revoked" => {
                Self::Bad
            }
            _ => Self::Quiet,
        }
    }

    fn class(self) -> &'static str {
        match self {
            Self::Good => "tone-good",
            Self::Busy => "tone-busy",
            Self::Warn => "tone-warn",
            Self::Bad => "tone-bad",
            Self::Quiet => "tone-quiet",
        }
    }

    // Shape repeats what color says, for people who can't rely on color.
    fn icon(self) -> &'static str {
        match self {
            Self::Good => "✓",
            Self::Busy => "◐",
            Self::Warn => "!",
            Self::Bad => "✕",
            Self::Quiet => "–",
        }
    }
}

/// Renders a service state as a labelled badge.
pub(crate) fn status(state: &str) -> Html {
    badge(Tone::of(state), &humanize(state))
}

/// Renders a badge with an explicit tone and label.
pub(crate) fn badge(tone: Tone, label: &str) -> Html {
    html! {
        span.badge.(tone.class()) { span aria-hidden="true" { (tone.icon()) } " " (label) }
    }
}

/// Turns `awaiting_verification` into "Awaiting verification".
pub(crate) fn humanize(state: &str) -> String {
    let words = state.replace(['_', '-'], " ");
    let mut characters = words.chars();
    characters.next().map_or_else(
        || "Unknown".to_string(),
        |first| first.to_uppercase().chain(characters).collect(),
    )
}

/// Renders a Unix time relative to now, with the exact UTC time on hover.
///
/// Zero and negative times mean the event has not happened.
pub(crate) fn time(unix: i64) -> Html {
    if unix <= 0 {
        return html! { span.dim { "Never" } };
    }
    let exact = utc(unix);
    html! {
        time datetime=(exact) title=(format!("{} UTC", exact.replace('T', " ").trim_end_matches('Z'))) {
            (relative(unix, aos_hub_model::clock::now_unix_secs()))
        }
    }
}

/// Describes how far `unix` is from `now` in one unit.
pub(crate) fn relative(unix: i64, now: i64) -> String {
    let distance = now.saturating_sub(unix);
    let seconds = distance.unsigned_abs();
    if seconds < 45 {
        return "just now".to_string();
    }
    let (amount, unit) = match seconds {
        0..3_600 => (seconds.div_ceil(60), "minute"),
        3_600..86_400 => (seconds / 3_600, "hour"),
        86_400..2_592_000 => (seconds / 86_400, "day"),
        2_592_000..31_536_000 => (seconds / 2_592_000, "month"),
        _ => (seconds / 31_536_000, "year"),
    };
    let plural = if amount == 1 { "" } else { "s" };
    if distance >= 0 {
        format!("{amount} {unit}{plural} ago")
    } else {
        format!("in {amount} {unit}{plural}")
    }
}

/// Describes a length of time, such as "90 days".
pub(crate) fn duration(seconds: i64) -> String {
    if seconds <= 0 {
        return "No limit".to_string();
    }
    for (unit, name) in [(86_400, "day"), (3_600, "hour"), (60, "minute")] {
        if seconds % unit == 0 {
            let amount = seconds / unit;
            return format!("{amount} {name}{}", if amount == 1 { "" } else { "s" });
        }
    }
    format!("{seconds} second{}", if seconds == 1 { "" } else { "s" })
}

/// Formats Unix seconds as an ISO 8601 UTC timestamp.
pub(crate) fn utc(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    let seconds = unix.rem_euclid(86_400);

    // Civil-from-days conversion over 400-year eras, counted from 0000-03-01.
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);

    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        seconds / 3_600,
        seconds % 3_600 / 60,
        seconds % 60
    )
}

/// Renders a titled section of a page.
pub(crate) fn section(title: &str, about: &str, body: Html) -> Html {
    html! {
        section.panel {
            div.panel-head { div { h2 { (title) } @if !about.is_empty() { p.panel-about { (about) } } } }
            (body)
        }
    }
}

/// Renders a titled section with actions beside its heading.
pub(crate) fn section_with(title: &str, about: &str, actions: Html, body: Html) -> Html {
    html! {
        section.panel {
            div.panel-head {
                div { h2 { (title) } @if !about.is_empty() { p.panel-about { (about) } } }
                div.panel-actions { (actions) }
            }
            (body)
        }
    }
}

/// Renders label and value pairs.
pub(crate) fn facts(rows: &[(&str, Html)]) -> Html {
    html! {
        dl.facts { @for (label, value) in rows { div { dt { (label) } dd { (value) } } } }
    }
}

/// Renders a table, or `empty` when there are no rows.
///
/// The first column identifies the row. `caption` names the table for screen
/// readers. The wrapper scrolls horizontally on narrow screens.
pub(crate) fn table(caption: &str, headers: &[&str], rows: &[Vec<Html>], empty: Html) -> Html {
    if rows.is_empty() {
        return empty;
    }
    html! {
        div.table-wrap role="region" aria-label=(caption) tabindex="0" {
            table.data {
                caption.sr-only { (caption) }
                thead { tr { @for header in headers { th scope="col" { (header) } } } }
                tbody {
                    @for row in rows {
                        tr { @for (index, cell) in row.iter().enumerate() {
                            @if index == 0 { th scope="row" { (cell) } } @else { td { (cell) } }
                        } }
                    }
                }
            }
        }
    }
}

/// Adds instant filtering to a list that is already complete on the page.
pub(crate) fn filterable(noun: &str, count: usize, list: Html) -> Html {
    html! {
        div data-filter {
            // Below this size, scanning is faster than typing.
            @if count > 8 {
                label.filter {
                    span.sr-only { "Filter " (noun) }
                    input.input type="search" placeholder=(format!("Filter {count} {noun}")) data-filter-input;
                }
                p.dim data-filter-status aria-live="polite" {}
            }
            (list)
        }
    }
}

/// Renders an empty state that says what belongs here and how to add it.
pub(crate) fn empty(title: &str, about: &str, action: Option<Html>) -> Html {
    html! {
        div.empty { h3 { (title) } p { (about) } @if let Some(action) = action { (action) } }
    }
}

/// Renders the page's primary link-styled button.
pub(crate) fn button(label: &str, href: &str) -> Html {
    html! { a.button href=(href) { (label) } }
}

/// Renders a secondary link-styled button.
pub(crate) fn button_secondary(label: &str, href: &str) -> Html {
    html! { a.button.secondary href=(href) { (label) } }
}

/// Renders a link-styled button for something destructive.
pub(crate) fn button_danger(label: &str, href: &str) -> Html {
    html! { a.button.danger href=(href) { (label) } }
}

/// Renders a command or value with a copy button.
pub(crate) fn copyable(value: &str) -> Html {
    html! {
        div.copyable {
            code tabindex="0" { (value) }
            button.copy type="button" data-copy=(value) { "Copy" }
        }
    }
}

/// Renders a shortened hash whose copy button yields the full value.
pub(crate) fn hash(value: &str) -> Html {
    if value.is_empty() {
        return html! { span.dim { "None" } };
    }
    let short = aos_hub_ui::HashPresentation::new(value).compact;
    html! {
        span.hash { code title=(value) { (short) }
            button.copy type="button" data-copy=(value) aria-label="Copy full value" { "Copy" } }
    }
}

/// Renders an informational notice.
pub(crate) fn note(tone: Tone, title: &str, body: Html) -> Html {
    let class = match tone {
        Tone::Bad => "notice-bad",
        Tone::Warn => "notice-warn",
        Tone::Good => "notice-good",
        Tone::Busy | Tone::Quiet => "notice-info",
    };
    html! {
        div.notice.(class) { strong.notice-title { (title) } (body) }
    }
}

/// Renders forward and back links for a server-paginated list.
///
/// `next` is empty on the last page. Service tokens only move forward, so the
/// way back is to the first page.
pub(crate) fn pager(first: Option<&str>, next: Option<&str>) -> Html {
    html! {
        @if first.is_some() || next.is_some() {
            nav.pager aria-label="Pages" {
                @if let Some(first) = first { a.button.secondary href=(first) { "First page" } }
                @if let Some(next) = next { a.button.secondary rel="next" href=(next) { "Next page" } }
            }
        }
    }
}

/// Wraps content that refreshes itself every few seconds while `active`.
///
/// `id` must be unique and stable, because the refresh replaces that element.
pub(crate) fn live(id: &str, active: bool, body: Html) -> Html {
    html! {
        div id=(id) data-live[active] { (body) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_convert_across_leap_years_and_eras() {
        assert_eq!(utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(utc(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(utc(1_798_761_599), "2026-12-31T23:59:59Z");
    }

    #[test]
    fn relative_times_read_naturally_in_both_directions() {
        assert_eq!(relative(1_000, 1_010), "just now");
        assert_eq!(relative(0, 90), "2 minutes ago");
        assert_eq!(relative(86_400 * 3, 0), "in 3 days");
        assert_eq!(relative(0, 3_600), "1 hour ago");
    }

    #[test]
    fn durations_use_the_largest_exact_unit() {
        assert_eq!(duration(7_776_000), "90 days");
        assert_eq!(duration(5_400), "90 minutes");
        assert_eq!(duration(61), "61 seconds");
        assert_eq!(duration(0), "No limit");
    }
}
