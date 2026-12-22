//! Detail page for one replica.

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

/// Renders one replica.
///
/// # Errors
///
/// Returns not-found for an unknown replica, or the service failure.
pub(super) async fn page(cx: &Cx, name: &str) -> Result<Page, PageError> {
    let topology = Topology::load(cx).await?;
    let copy = topology.placement(name).ok_or(PageError::NotFound)?;
    let addresses = topology.addresses_using(cx, name).await?;
    let state = health(copy);
    let busy = state.tone == Tone::Busy;

    let body = html! {
        p { a href=(cx.here_with(&[])) { "Replicas" } }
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
            "{} · {} · {}",
            role(&topology, copy),
            topology.surface.slug,
            location(copy)
        ))
        .action_if(
            cx.allows("placement.manage") && desired_state(copy) != "draining",
            ui::button_secondary(
                "Edit replica",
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
        "shard" => "Shard",
        "archive" => "Archive",
        _ => "Complete",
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
        ("Storage", html! { (location(copy)) }),
        ("Health", health_badge(copy)),
        ("Last checked", ui::time(checked)),
        (
            "Type",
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
                @if switching_on { "Promoting to primary" }
                @else if writer { "Primary (accepting uploads)" }
                @else { span.dim { "Disabled" } }
            },
        ),
        (
            "Downloads",
            html! {
                @if serves_downloads(copy) { "Active (priority " (read_order(copy)) ")" }
                @else if requested_reads { "Enabled (waiting for Ready)" }
                @else { span.dim { "Disabled" } }
            },
        ),
        ("Created", ui::time(copy.created_at)),
    ])
}

/// Formats a hash range as percentage and slot bounds.
pub(super) fn share_of(range: &pb::HashRangeV1) -> String {
    let width = range.end.saturating_sub(range.start);
    let percent = f64::from(width) * 100.0 / 65_536.0;
    if percent > 0.0 && percent < 1.0 {
        format!("<1%, slots {}–{}", range.start, range.end)
    } else {
        format!("{percent:.0}%, slots {}–{}", range.start, range.end)
    }
}

fn dependents(cx: &Cx, topology: &Topology, name: &str, addresses: &[String]) -> Html {
    if !topology.sees_routes {
        return html! {};
    }
    ui::section(
        "Routes",
        html! {
            @if addresses.is_empty() {
                p.dim { "No routes reference this replica." }
            } @else {
                @if is_last_reader(topology, name) {
                    (ui::note(Tone::Warn, "Single serving replica", html! {
                        p { "No failover replica exists if this storage fails." }
                    }))
                }
                ul { @for address in addresses { li { code { (address) } } } }
                p { a href=(cx.page_href("delivery")) { "Open delivery" } }
            }
        },
    )
}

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

fn offers(cx: &Cx, topology: &Topology, copy: &pb::Placement, used: bool) -> Vec<Offer> {
    let state = desired_state(copy);
    let draining = state == "draining";
    let writer = topology.owns_writes(&copy.name);
    let copyable = has_other_complete_copy(topology, &copy.name);
    let mut offers = Vec::new();

    if cx.allows("placement.manage") {
        offers.push(Offer::new(
            "Scan contents",
            "placement-scan",
            "Reconcile stored objects against inventory.",
        ));
        if !writer && !draining {
            let no_source = "Blocked: no other complete, ready replica.";
            offers.push(
                Offer::new(
                    "Replicate",
                    "placement-copy",
                    "Copy missing objects from a complete replica.",
                )
                .unless(!copyable, no_source)
                .unless(state == "offline", "Blocked: replica is offline."),
            );
            offers.push(
                Offer::new(
                    "Repair",
                    "placement-repair",
                    "Replace missing or corrupt objects from a healthy replica.",
                )
                .unless(!copyable, no_source)
                .unless(state == "offline", "Blocked: replica is offline."),
            );
            offers.push(
                Offer::new(
                    "Set primary",
                    "placement-promote",
                    "Make this replica the primary write target.",
                )
                .unless(
                    kind(copy) != "complete",
                    "Blocked: must be a complete replica.",
                )
                .unless(
                    !super::surface::is_complete_and_ready(copy),
                    "Blocked: replica must be Ready and complete.",
                ),
            );
            offers.push(
                Offer::new(
                    "Retire",
                    "placement-retire",
                    "Drain downloads prior to removal.",
                )
                .unless(state == "offline", "Already offline; remove directly.")
                .unless(used, "Blocked: referenced by an active route."),
            );
        }
        if draining {
            offers.push(Offer::new(
                "Restore",
                "placement-unretire",
                "Cancel drain and return replica to active service.",
            ));
        }
        offers.push(
            Offer::new(
                "Remove",
                "placement-remove",
                "Unregister replica from Hub; leaves bucket files intact.",
            )
            .unless(
                writer,
                "Blocked: active primary. Promote another replica first.",
            )
            .unless(state == "active", "Blocked: retire or disable first."),
        );
    }
    if topology.surface.is_cache && cx.allows("cache.gc.execute") {
        offers.push(
            Offer::new(
                "Delete files",
                "placement-delete-files",
                "Permanently delete all objects in this replica from storage.",
            )
            .unless(
                writer,
                "Blocked: active primary. Promote another replica first.",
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
                    @if let Some(reason) = offer.unavailable { small { (reason) } }
                },
            ]
        })
        .collect();
    if rows.is_empty() {
        return html! {};
    }
    ui::section(
        "Actions",
        ui::table("Replica actions", &["Action", "Effect"], &rows, html! {}),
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
                ("Desired state", html! { (ui::humanize(&spec.desired_state)) }),
                ("Observed", html! { (ui::humanize(&observation.state)) " · " (observation.completeness) }),
                ("Conditional writes", html! { @if spec.requires_conditional_writes { "Required" } @else { "No" } }),
                ("Write spec version", html! { (spec.write_spec_version) }),
                ("Observation version", html! { (observation.observation_version) }),
                ("Published snapshot", or_none(&observation.mutable_publication_id)),
                ("Pending snapshot", or_none(&observation.pending_publication_id)),
                ("Version", html! { (copy.resource_version) }),
                ("Updated", ui::time(copy.updated_at)),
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
        assert_eq!(share_of(&half), "50%, slots 0–32768");
        let sliver = pb::HashRangeV1 { start: 5, end: 6 };
        assert!(share_of(&sliver).starts_with("<1%"));
    }
}
