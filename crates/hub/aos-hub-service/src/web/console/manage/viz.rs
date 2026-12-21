//! Diagrams for structures that are hard to follow as text.
//!
//! Each diagram is server-rendered SVG with a text alternative. Colors come
//! from CSS classes, so diagrams follow the theme, and nothing uses inline
//! styles, which the content policy forbids. Labels always accompany color.

use maud::{Html, html};

use super::ui::Tone;

/// One stop on a [`path`].
#[derive(Clone, Debug)]
pub(crate) struct Stop {
    /// What the stop is, such as "Endpoint".
    pub(crate) role: String,
    /// Its name; empty when it is not configured yet.
    pub(crate) name: String,
    /// Its health.
    pub(crate) tone: Tone,
}

impl Stop {
    /// Describes a configured stop.
    pub(crate) fn new(role: impl Into<String>, name: impl Into<String>, tone: Tone) -> Self {
        Self {
            role: role.into(),
            name: name.into(),
            tone,
        }
    }

    /// Describes a stop that still has to be set up.
    pub(crate) fn missing(role: impl Into<String>) -> Self {
        Self::new(role, "", Tone::Quiet)
    }
}

/// Draws how a request travels through an ordered list of components.
///
/// Used for delivery: client, endpoint, gateway, placement, and binding.
pub(crate) fn path(description: &str, stops: &[Stop]) -> Html {
    const WIDTH: usize = 150;
    const GAP: usize = 34;
    const HEIGHT: usize = 56;

    let total = stops.len() * WIDTH + stops.len().saturating_sub(1) * GAP;
    html! {
        svg.viz viewBox=(format!("-1 -1 {} {}", total + 2, HEIGHT + 2)) role="img" aria-label=(describe(description, stops)) {
            @for (index, stop) in stops.iter().enumerate() {
                @let left = index * (WIDTH + GAP);
                @let middle = left + WIDTH / 2;
                rect.viz-node.(node_class(stop)) x=(left) y="0" width=(WIDTH) height=(HEIGHT) rx="6" {}
                text.viz-dim x=(middle) y="21" text-anchor="middle" { (stop.role) }
                text x=(middle) y="41" text-anchor="middle" {
                    @if stop.name.is_empty() { "Not set up" } @else { (shorten(&stop.name, 19)) }
                    title { (stop.name) }
                }
                @if index + 1 < stops.len() {
                    @let start = left + WIDTH;
                    @let end = start + GAP;
                    line.viz-line x1=(start + 4) y1=(HEIGHT / 2) x2=(end - 9) y2=(HEIGHT / 2) {}
                    path.viz-arrow d=(format!("M{} {} l-7 -4 v8 z", end - 4, HEIGHT / 2)) {}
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

fn shorten(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        return text.to_string();
    }
    let kept: String = text.chars().take(limit.saturating_sub(1)).collect();
    format!("{kept}…")
}

/// Meaning of one part of a [`proportion`] bar.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Share {
    /// Stays.
    Keep,
    /// Stays for now, during a grace period.
    Hold,
    /// Goes away.
    Delete,
    /// Unused room under a limit.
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

/// Draws how a total divides, such as what a cleanup keeps and deletes.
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
            // Keep tiny shares visible: "almost nothing" is not "nothing".
            let exact = u128::from(*amount) * u128::from(WIDTH) / total.max(1);
            let width = u64::try_from(exact).unwrap_or(WIDTH).max(3);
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
        svg.viz viewBox=(format!("0 0 {WIDTH} 18")) role="img" aria-label=(format!("{description}: {text}")) {
            @for (share, left, width) in &bars {
                rect.(share.class()) x=(left) y="0" width=(width) height="18" {}
            }
        }
        ul.viz-key {
            @for (share, label, _, amount) in parts {
                li { svg.viz-swatch viewBox="0 0 10 10" aria-hidden="true" { rect.(share.class()) width="10" height="10" {} }
                    (label) " " strong { (amount) } }
            }
        }
    }
}

/// One item on a setup checklist.
#[derive(Clone, Debug)]
pub(crate) struct Task {
    /// What to do.
    pub(crate) title: String,
    /// Why it matters.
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
                        @if task.done { span aria-hidden="true" { "✓" } span.sr-only { "Done: " } } @else { (index + 1) }
                    }
                    div { strong { (task.title) } p { (task.about) } }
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
