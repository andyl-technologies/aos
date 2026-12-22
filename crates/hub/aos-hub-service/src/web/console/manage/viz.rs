//! Compact technical indicators for topology paths, storage splits, and setup steps.
//!
//! All elements render as semantic HTML or fixed-height SVG tracks with text
//! alternatives. Colors come from CSS classes so indicators follow light/dark
//! themes and contain no inline styles, satisfying the strict CSP.

use maud::{Html, html};

use super::ui::Tone;

/// One hop on a [`path`].
#[derive(Clone, Debug)]
pub(crate) struct Stop {
    /// Component role, such as "Endpoint" or "Storage".
    pub(crate) role: String,
    /// Configured resource name; empty when not set up.
    pub(crate) name: String,
    /// Health classification.
    pub(crate) tone: Tone,
}

impl Stop {
    /// Describes a configured hop.
    pub(crate) fn new(role: impl Into<String>, name: impl Into<String>, tone: Tone) -> Self {
        Self {
            role: role.into(),
            name: name.into(),
            tone,
        }
    }

    /// Describes a hop that is not configured yet.
    pub(crate) fn missing(role: impl Into<String>) -> Self {
        Self::new(role, "", Tone::Quiet)
    }
}

/// Renders an ordered request or pipeline trace across components.
///
/// Rendered as selectable, fixed-size HTML hops rather than a viewport-scaled
/// SVG so typography never distorts with stop count or screen width.
pub(crate) fn path(description: &str, stops: &[Stop]) -> Html {
    html! {
        ol.viz-path role="group" aria-label=(describe(description, stops)) {
            @for stop in stops {
                li.viz-hop.(node_class(stop)) {
                    span.viz-hop-role {
                        span.viz-hop-glyph aria-hidden="true" { (node_glyph(stop)) }
                        (stop.role)
                    }
                    @if stop.name.is_empty() {
                        span.viz-hop-name.dim { "unset" }
                    } @else {
                        code.viz-hop-name title=(stop.name) { (shorten(&stop.name, 26)) }
                    }
                }
            }
        }
    }
}

fn describe(description: &str, stops: &[Stop]) -> String {
    let stops = stops
        .iter()
        .map(|stop| {
            if stop.name.is_empty() {
                format!("{} (not set up)", stop.role)
            } else {
                format!("{} {}", stop.role, stop.name)
            }
        })
        .collect::<Vec<_>>()
        .join(", then ");
    format!("{description}: {stops}")
}

fn node_class(stop: &Stop) -> &'static str {
    if stop.name.is_empty() {
        return "missing";
    }
    match stop.tone {
        Tone::Good => "good",
        Tone::Busy => "busy",
        Tone::Warn => "warn",
        Tone::Bad => "bad",
        Tone::Quiet => "quiet",
    }
}

fn node_glyph(stop: &Stop) -> &'static str {
    if stop.name.is_empty() {
        return "-";
    }
    match stop.tone {
        Tone::Good => "+",
        Tone::Busy => "~",
        Tone::Warn => "!",
        Tone::Bad => "x",
        Tone::Quiet => ".",
    }
}

fn shorten(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        return text.to_string();
    }
    let kept: String = text.chars().take(limit.saturating_sub(1)).collect();
    format!("{kept}…")
}

/// Meaning of one part of a [`proportion`] meter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Share {
    /// Retained or used by this resource.
    Keep,
    /// Retained temporarily or used by sibling resources.
    Hold,
    /// Reclaimable or missing.
    Delete,
    /// Unused headroom under a limit.
    Free,
}

impl Share {
    fn class(self) -> &'static str {
        match self {
            Self::Keep => "viz-keep",
            Self::Hold => "viz-hold",
            Self::Delete => "viz-delete",
            Self::Free => "viz-free",
        }
    }
}

/// Renders a fixed-height segmented meter with a tabular breakdown.
///
/// Each part is `(share, label, amount, formatted amount)`.
pub(crate) fn proportion(description: &str, parts: &[(Share, &str, u64, String)]) -> Html {
    const WIDTH: u64 = 600;
    let total: u128 = parts
        .iter()
        .map(|(_, _, amount, _)| u128::from(*amount))
        .sum();
    let mut left = 0_u64;
    let bars: Vec<(Share, u64, u64)> = parts
        .iter()
        .filter(|(_, _, amount, _)| *amount > 0)
        .map(|(share, _, amount, _)| {
            // Keep tiny non-zero shares visible on the track.
            let exact = u128::from(*amount) * u128::from(WIDTH) / total.max(1);
            let width = u64::try_from(exact).unwrap_or(WIDTH).max(2);
            let bar = (*share, left, width.min(WIDTH.saturating_sub(left)));
            left += width;
            bar
        })
        .collect();
    let text = parts
        .iter()
        .map(|(_, label, _, amount)| format!("{label} {amount}"))
        .collect::<Vec<_>>()
        .join(", ");

    html! {
        div.viz-meter {
            svg.viz-bar viewBox=(format!("0 0 {WIDTH} 6")) preserveAspectRatio="none" role="img" aria-label=(format!("{description}: {text}")) {
                @for (share, left, width) in &bars {
                    rect.(share.class()) x=(left) y="0" width=(width) height="6" {}
                }
            }
            ul.viz-key {
                @for (share, label, amount, formatted) in parts {
                    li {
                        span.viz-swatch.(share.class()) aria-hidden="true" {}
                        span.viz-key-label { (label) }
                        code.viz-key-val { (formatted) }
                        @if total > 0 {
                            span.viz-key-pct { (format_pct(*amount, total)) }
                        }
                    }
                }
            }
        }
    }
}

fn format_pct(amount: u64, total: u128) -> String {
    if total == 0 {
        return "0%".to_string();
    }
    let tenths = u128::from(amount).saturating_mul(1_000) / total;
    if tenths == 0 && amount > 0 {
        "<0.1%".to_string()
    } else if tenths % 10 == 0 {
        format!("{}%", tenths / 10)
    } else {
        format!("{}.{}%", tenths / 10, tenths % 10)
    }
}

/// One item on a setup checklist.
#[derive(Clone, Debug)]
pub(crate) struct Task {
    /// What to do.
    pub(crate) title: String,
    /// Short operational detail.
    pub(crate) about: String,
    /// Whether the server already sees it done.
    pub(crate) done: bool,
    /// Link label and address for doing it.
    pub(crate) action: Option<(String, String)>,
}

/// Renders setup progress. State comes from the server, so it is never stale.
pub(crate) fn checklist(tasks: &[Task]) -> Html {
    html! {
        ol.checklist {
            @for (index, task) in tasks.iter().enumerate() {
                li.done[task.done] {
                    span.mark {
                        @if task.done {
                            span aria-hidden="true" { "ok" }
                            span.sr-only { "Done: " }
                        } @else {
                            (index + 1)
                        }
                    }
                    div.checklist-text {
                        strong { (task.title) }
                        @if !task.about.is_empty() {
                            span.checklist-about { (task.about) }
                        }
                    }
                    @if let Some((label, href)) = &task.action {
                        a.button.secondary[task.done] href=(href) { (label) }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagrams_have_a_complete_text_alternative_and_no_inline_style() {
        let drawing = path(
            "Delivery",
            &[
                Stop::new("Endpoint", "cdn.example.com", Tone::Good),
                Stop::missing("Gateway"),
            ],
        )
        .into_string();
        assert!(drawing.contains("Delivery: Endpoint cdn.example.com, then Gateway (not set up)"));
        assert!(!drawing.contains("style="));
    }

    #[test]
    fn proportions_survive_empty_and_huge_totals() {
        let empty = proportion("Cleanup", &[(Share::Keep, "Keep", 0, "0 B".into())]);
        assert!(empty.into_string().contains("Keep"));
        let huge = proportion(
            "Cleanup",
            &[
                (Share::Keep, "Keep", u64::MAX, "all".into()),
                (Share::Delete, "Delete", u64::MAX, "all".into()),
            ],
        );
        assert!(huge.into_string().contains("width=\"300\""));
    }
}
