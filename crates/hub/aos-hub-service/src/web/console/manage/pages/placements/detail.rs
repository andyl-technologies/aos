//! One stored copy: its state, the addresses that depend on it, and what can
//! be done with it.

use aos_hub_api as pb;
use maud::{Html, html};

use super::super::Page;
use super::describe::{
    has_other_complete_copy, health, health_badge, is_last_reader, location, role,
};
use super::surface::{Topology, desired_state, kind, read_order, serves_downloads};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::problem::PageError;
use crate::web::console::manage::ui::{self, Tone};

/// Renders one copy.
///
/// # Errors
///
/// Returns not-found for an unknown copy, or the service failure.
pub(super) async fn page(cx: &Cx, name: &str) -> Result<Page, PageError> {
    let topology = Topology::load(cx).await?;
    let copy = topology.placement(name).ok_or(PageError::NotFound)?;
    let addresses = topology.addresses_using(cx, name).await?;
    let state = health(copy);
    let busy = state.tone == Tone::Busy;

    let body = html! {
        p { a href=(cx.here_with(&[])) { "All storage" } }
        (ui::live("copy-state", busy, html! {
            (ui::note(state.tone, state.label, html! { p { (state.meaning) } }))
            (facts(&topology, copy))
        }))
        (dependents(cx, &topology, name, &addresses))
        (offers_section(cx, &topology, copy, !addresses.is_empty()))
        (technical(copy))
    };
    Ok(Page::new(name, body)
        .lead(format!(
            "{} of {} in {}.",
            role(&topology, copy),
            topology.surface.slug,
            copy.binding_name
        ))
        .action_if(
            cx.allows("placement.manage") && desired_state(copy) != "draining",
            ui::button_secondary(
                "Change settings",
                &cx.action_href_with("placement-edit", &[("copy", name)]),
            ),
        ))
}

fn facts(topology: &Topology, copy: &pb::Placement) -> Html {
    let writer = topology.writer() == Some(copy.name.as_str());
    let switching_on = copy
        .status
        .as_ref()
        .is_some_and(|status| status.promotion_pending);
    let holds = match kind(copy) {
        "shard" => "Part of the content",
        "archive" => "Everything, for safekeeping only",
        _ => "Everything",
    };
    let checked = copy
        .observation
        .as_ref()
        .map_or(0, |observation| observation.observed_at);
    let requested_reads = copy
        .spec
        .as_ref()
        .is_some_and(|spec| spec.desired_read_enabled);

    ui::facts(&[
        ("Stored in", html! { (location(copy)) }),
        ("Health", health_badge(copy)),
        ("Last checked", ui::time(checked)),
        (
            "Holds",
            html! {
                (holds)
                @if let Some(range) = copy.spec.as_ref().and_then(|spec| spec.hash_range.as_ref()) {
                    " (" (share_of(range)) ")"
                }
            },
        ),
        (
            "Uploads",
            html! {
                @if switching_on { "Taking over as the main copy" }
                @else if writer { "Accepts all uploads" }
                @else { "None. Another copy takes them, if any does." }
            },
        ),
        (
            "Downloads",
            html! {
                @if serves_downloads(copy) { "Yes, with priority " (read_order(copy)) " (lower goes first)" }
                @else if requested_reads { "Turned on, but waiting until the copy is ready" }
                @else { "Turned off" }
            },
        ),
        ("Added", ui::time(copy.created_at)),
    ])
}

/// Describes a hash range as a share, since the numbers mean little alone.
pub(super) fn share_of(range: &pb::HashRangeV1) -> String {
    let width = range.end.saturating_sub(range.start);
    let percent = f64::from(width) * 100.0 / 65_536.0;
    if percent > 0.0 && percent < 1.0 {
        format!("less than 1% of it, slots {} to {}", range.start, range.end)
    } else {
        format!(
            "about {percent:.0}% of it, slots {} to {}",
            range.start, range.end
        )
    }
}

fn dependents(cx: &Cx, topology: &Topology, name: &str, addresses: &[String]) -> Html {
    if !topology.sees_routes {
        return html! {};
    }
    ui::section(
        "Addresses that use this copy",
        "If this copy stops working, downloads from these addresses are affected.",
        html! {
            @if addresses.is_empty() {
                p.dim { "None. No download address depends on this copy." }
            } @else {
                @if is_last_reader(topology, name) {
                    (ui::note(Tone::Warn, "This is the only copy that serves downloads", html! {
                        p { "Add another copy so downloads keep working if this storage has problems." }
                    }))
                }
                ul { @for address in addresses { li { code { (address) } } } }
                p { a href=(cx.page_href("delivery")) { "Open delivery" } }
            }
        },
    )
}

/// One change that applies to a copy, or why it doesn't apply yet.
struct Offer {
    label: &'static str,
    about: &'static str,
    key: &'static str,
    unavailable: Option<&'static str>,
}

impl Offer {
    fn new(label: &'static str, key: &'static str, about: &'static str) -> Self {
        Self {
            label,
            about,
            key,
            unavailable: None,
        }
    }

    fn unless(mut self, blocked: bool, reason: &'static str) -> Self {
        if blocked && self.unavailable.is_none() {
            self.unavailable = Some(reason);
        }
        self
    }
}

/// Lists the changes that make sense for a copy in its current state.
fn offers(cx: &Cx, topology: &Topology, copy: &pb::Placement, used: bool) -> Vec<Offer> {
    let state = desired_state(copy);
    let draining = state == "draining";
    let writer = topology.owns_writes(&copy.name);
    let copyable = has_other_complete_copy(topology, &copy.name);
    let mut offers = Vec::new();

    if cx.allows("placement.manage") {
        offers.push(Offer::new(
            "Check its contents",
            "placement-scan",
            "Lists what's stored and compares it with what should be there. Nothing is changed.",
        ));
        if !writer && !draining {
            let no_source =
                "No other copy is complete and working, so there's nothing to copy from.";
            offers.push(
                Offer::new(
                    "Copy content to it",
                    "placement-copy",
                    "Brings this copy up to date from another one.",
                )
                .unless(!copyable, no_source)
                .unless(state == "offline", "Turn the copy on first."),
            );
            offers.push(
                Offer::new(
                    "Repair it",
                    "placement-repair",
                    "Replaces missing or damaged files using a healthy copy.",
                )
                .unless(!copyable, no_source)
                .unless(state == "offline", "Turn the copy on first."),
            );
            offers.push(
                Offer::new(
                    "Make it the main copy",
                    "placement-promote",
                    "Sends all new uploads here.",
                )
                .unless(
                    kind(copy) != "complete",
                    "Only a full copy can take uploads.",
                )
                .unless(
                    !super::surface::is_complete_and_ready(copy),
                    "It must be up to date first. Copy content to it, or check its contents.",
                ),
            );
            offers.push(
                Offer::new(
                    "Retire it",
                    "placement-retire",
                    "Stops using it for downloads, as the first step to removing it.",
                )
                .unless(
                    state == "offline",
                    "It's already turned off, so you can remove it.",
                )
                .unless(
                    used,
                    "A download address still uses it. Change that address first.",
                ),
            );
        }
        if draining {
            offers.push(Offer::new(
                "Keep using it",
                "placement-unretire",
                "Undoes retiring and returns it to service.",
            ));
        }
        offers.push(
            Offer::new(
                "Remove it",
                "placement-remove",
                "The Hub forgets this copy. The files stay in your storage.",
            )
            .unless(
                writer,
                "It's the main copy. Make another copy the main one first.",
            )
            .unless(state == "active", "Retire it or turn it off first."),
        );
    }
    if topology.surface.is_cache && cx.allows("cache.gc.execute") {
        offers.push(
            Offer::new(
                "Delete its files",
                "placement-delete-files",
                "Permanently deletes this copy's files from storage.",
            )
            .unless(
                writer,
                "It's the main copy. Make another copy the main one first.",
            ),
        );
    }
    offers
}

fn offers_section(cx: &Cx, topology: &Topology, copy: &pb::Placement, used: bool) -> Html {
    let rows: Vec<_> = offers(cx, topology, copy, used)
        .into_iter()
        .map(|offer| {
            vec![
                html! {
                    @if offer.unavailable.is_some() { span.dim { (offer.label) } }
                    @else { a href=(cx.action_href_with(offer.key, &[("copy", &copy.name)])) { (offer.label) } }
                },
                html! {
                    (offer.about)
                    @if let Some(reason) = offer.unavailable { small { "Not available yet. " (reason) } }
                },
            ]
        })
        .collect();
    if rows.is_empty() {
        return html! {};
    }
    ui::section(
        "What you can do",
        "",
        ui::table(
            "Changes for this copy",
            &["Change", "What it does"],
            &rows,
            html! {},
        ),
    )
}

fn technical(copy: &pb::Placement) -> Html {
    let observation = copy.observation.clone().unwrap_or_default();
    let spec = copy.spec.clone().unwrap_or_default();
    let or_none = |value: &str| {
        html! { @if value.is_empty() { span.dim { "None" } } @else { code { (value) } } }
    };
    html! {
        details.technical {
            summary { "Technical details" }
            (ui::facts(&[
                ("Kind", html! { (ui::humanize(&spec.kind)) }),
                ("Requested state", html! { (ui::humanize(&spec.desired_state)) }),
                ("Observed state", html! { (ui::humanize(&observation.state)) ", " (observation.completeness) }),
                ("Needs safe overwrite checks", html! { @if spec.requires_conditional_writes { "Yes" } @else { "No" } }),
                ("Upload settings version", html! { (spec.write_spec_version) }),
                ("Observation version", html! { (observation.observation_version) }),
                ("Published release data", or_none(&observation.mutable_publication_id)),
                ("Release data on its way", or_none(&observation.pending_publication_id)),
                ("Version", html! { (copy.resource_version) }),
                ("Last changed", ui::time(copy.updated_at)),
            ]))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_read_as_a_share_of_the_content() {
        let half = pb::HashRangeV1 {
            start: 0,
            end: 32_768,
        };
        assert_eq!(share_of(&half), "about 50% of it, slots 0 to 32768");
        let sliver = pb::HashRangeV1 { start: 5, end: 6 };
        assert!(share_of(&sliver).starts_with("less than 1%"));
    }
}
