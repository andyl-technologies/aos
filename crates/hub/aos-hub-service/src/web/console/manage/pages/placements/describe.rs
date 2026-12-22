//! Concise status labels, roles, diagrams, and error messages for replicas.

use aos_hub_api as pb;
use maud::{Html, html};

use super::surface::{
    Topology, desired_state, infrastructure_href, is_complete_and_ready, kind, serves_downloads,
};
use crate::service::RpcError;
use crate::web::console::manage::action::Review;
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::Choice;
use crate::web::console::manage::problem::ActionError;
use crate::web::console::manage::ui::{self, Tone};

/// Observed health summary for one replica.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Health {
    /// Badge tone.
    pub(super) tone: Tone,
    /// Canonical status label.
    pub(super) label: &'static str,
    /// Short operational detail or recovery action.
    pub(super) meaning: &'static str,
}

/// Summarizes desired and observed replica state.
pub(super) fn health(placement: &pb::Placement) -> Health {
    let described = |tone, label, meaning| Health {
        tone,
        label,
        meaning,
    };
    match desired_state(placement) {
        "draining" => {
            return described(
                Tone::Busy,
                "Draining",
                "Downloads stopped; safe to remove once unused.",
            );
        }
        "offline" => {
            return described(Tone::Quiet, "Offline", "Disabled for reads and writes.");
        }
        _ => {}
    }

    let Some(observation) = &placement.observation else {
        return described(Tone::Quiet, "Unchecked", "Run a scan to verify contents.");
    };
    match (
        observation.state.as_str(),
        observation.completeness.as_str(),
    ) {
        ("ready", "complete") => described(Tone::Good, "Ready", "Complete and healthy."),
        ("ready", "partial") => described(
            Tone::Warn,
            "Incomplete",
            "Missing objects. Replicate or repair from a complete replica.",
        ),
        ("ready", _) => described(
            Tone::Quiet,
            "Unverified",
            "Reachable, but inventory has not been scanned.",
        ),
        ("syncing", _) => described(Tone::Busy, "Syncing", "Replication in progress."),
        ("provisioning", _) => described(
            Tone::Busy,
            "Provisioning",
            "Not ready yet. Replicate or scan contents.",
        ),
        ("degraded", _) => described(
            Tone::Warn,
            "Degraded",
            "Storage errors observed. Verify storage credentials, then repair.",
        ),
        ("offline", _) => described(Tone::Bad, "Unreachable", "Hub cannot reach storage."),
        _ => described(Tone::Quiet, "Unknown", "Run a scan to inspect contents."),
    }
}

/// Renders a replica's health badge.
pub(super) fn health_badge(placement: &pb::Placement) -> Html {
    let health = health(placement);
    ui::badge(health.tone, health.label)
}

/// Returns the canonical role of a replica.
pub(super) fn role(topology: &Topology, placement: &pb::Placement) -> &'static str {
    let derived = placement
        .status
        .as_ref()
        .map_or("", |status| status.derived_role.as_str());
    match (derived, kind(placement)) {
        _ if topology.writer() == Some(placement.name.as_str()) => "Primary",
        _ if topology.owns_writes(&placement.name) => "Promoting",
        ("shard", _) | (_, "shard") => "Shard",
        ("archive", _) | (_, "archive") => "Archive",
        _ => "Replica",
    }
}

/// Formats a replica's storage location, such as `eu-bucket / acme/tools`.
pub(super) fn location(placement: &pb::Placement) -> String {
    let prefix = placement.prefix.trim_matches('/');
    if prefix.is_empty() {
        placement.binding_name.clone()
    } else {
        format!("{} / {prefix}", placement.binding_name)
    }
}

/// Builds picker choices for replicas.
pub(crate) fn copy_choices<'a>(
    topology: &Topology,
    placements: impl IntoIterator<Item = &'a pb::Placement>,
) -> Vec<Choice> {
    placements
        .into_iter()
        .map(|placement| {
            Choice::new(&placement.name, &placement.name).about(format!(
                "{} · {} · {}",
                role(topology, placement),
                placement.binding_name,
                health(placement).label
            ))
        })
        .collect()
}

/// Describes the storage provider behind a binding.
pub(super) fn provider(binding: &pb::Binding) -> String {
    use pb::binding_spec::Provider;

    match binding
        .spec
        .as_ref()
        .and_then(|spec| spec.provider.as_ref())
    {
        Some(Provider::LocalFilesystem(_)) => "Local filesystem".to_string(),
        Some(Provider::S3(storage)) => format!("S3: {}", storage.bucket),
        Some(Provider::R2(storage)) => format!("R2: {}", storage.bucket),
        Some(Provider::DeploymentR2(_)) => "Built-in R2".to_string(),
        None => "Storage".to_string(),
    }
}

const DRAWN: usize = 8;

/// Draws the upload and download topology across replicas.
pub(super) fn flow(topology: &Topology) -> Html {
    const NODE: usize = 150;
    const COPY: usize = 220;
    const GAP: usize = 70;
    const ROW: usize = 56;
    const PITCH: usize = 68;

    let drawn = &topology.placements[..topology.placements.len().min(DRAWN)];
    if drawn.is_empty() {
        return html! {};
    }
    let height = drawn.len() * PITCH - (PITCH - ROW);
    let side = height / 2 - ROW / 2;
    let copies = NODE + GAP;
    let downloads = copies + COPY + GAP;
    let writer = topology.writer();

    html! {
        svg.viz viewBox=(format!("-1 -1 {} {}", downloads + NODE + 2, height + 2)) role="img" aria-label=(caption(topology)) {
            (node(0, side, NODE, "Uploads", if writer.is_some() { "Active" } else { "Disabled" }, if writer.is_some() { "quiet" } else { "missing" }))
            (node(downloads, side, NODE, "Downloads", "", "quiet"))
            @for (index, placement) in drawn.iter().enumerate() {
                @let top = index * PITCH;
                @let class = tone_class(health(placement).tone);
                (node(copies, top, COPY, &format!("{}: {}", role(topology, placement), health(placement).label), &placement.name, class))
                @if writer == Some(placement.name.as_str()) {
                    (arrow((NODE, side + ROW / 2), (copies, top + ROW / 2)))
                }
                @if serves_downloads(placement) {
                    (arrow((copies + COPY, top + ROW / 2), (downloads, side + ROW / 2)))
                }
            }
        }
        @if topology.placements.len() > DRAWN {
            p.dim { "Showing first " (DRAWN) " replicas." }
        }
    }
}

fn node(left: usize, top: usize, width: usize, small: &str, large: &str, class: &str) -> Html {
    let middle = left + width / 2;
    let shortened: String = if large.chars().count() > 28 {
        large.chars().take(27).chain(['…']).collect()
    } else {
        large.to_string()
    };
    html! {
        rect.viz-node.(class) x=(left) y=(top) width=(width) height="56" rx="6" {}
        @if large.is_empty() {
            text x=(middle) y=(top + 33) text-anchor="middle" { (small) }
        } @else {
            text.viz-dim x=(middle) y=(top + 21) text-anchor="middle" { (small) }
            text x=(middle) y=(top + 41) text-anchor="middle" { (shortened) title { (large) } }
        }
    }
}

fn arrow(from: (usize, usize), to: (usize, usize)) -> Html {
    let (tip, line_end) = (to.0 - 4, to.0 - 9);
    html! {
        line.viz-line x1=(from.0 + 4) y1=(from.1) x2=(line_end) y2=(to.1) {}
        path.viz-arrow d=(format!("M{tip} {} l-7 -4 v8 z", to.1)) {}
    }
}

fn tone_class(tone: Tone) -> &'static str {
    match tone {
        Tone::Good => "good",
        Tone::Busy => "busy",
        Tone::Warn => "warn",
        Tone::Bad => "bad",
        Tone::Quiet => "quiet",
    }
}

/// Accessible text summary for [`flow`].
fn caption(topology: &Topology) -> String {
    let uploads = topology.writer().map_or_else(
        || "Uploads disabled.".to_string(),
        |writer| format!("Primary: {writer}."),
    );
    let readers: Vec<_> = topology
        .placements
        .iter()
        .filter(|placement| serves_downloads(placement))
        .map(|placement| placement.name.as_str())
        .collect();
    let downloads = match readers.as_slice() {
        [] => "No replica serves downloads.".to_string(),
        [only] => format!("Downloads: {only}."),
        [first, rest @ ..] => format!("Downloads: {first}, then {}.", rest.join(", ")),
    };
    format!("{uploads} {downloads}")
}

/// Returns whether removing reads from `name` leaves no serving replica.
pub(super) fn is_last_reader(topology: &Topology, name: &str) -> bool {
    let mut others = topology
        .placements
        .iter()
        .filter(|placement| placement.name != name)
        .filter(|placement| serves_downloads(placement));
    topology.placement(name).is_some_and(serves_downloads) && others.next().is_none()
}

/// Returns whether another complete, ready replica exists.
pub(super) fn has_other_complete_copy(topology: &Topology, name: &str) -> bool {
    topology
        .placements
        .iter()
        .any(|placement| placement.name != name && is_complete_and_ready(placement))
}

/// Converts a topology plan response into a [`Review`], mapping failed
/// preconditions to review blockers.
///
/// # Errors
///
/// Returns service failures other than `FailedPrecondition`.
pub(crate) fn planned_or_blocked(
    result: Result<pb::TopologyPlanResponse, RpcError>,
    summary: impl Into<String>,
) -> Result<Review, ActionError> {
    match result {
        Ok(response) => Review::planned(response, summary),
        Err(RpcError::FailedPrecondition(message)) => {
            Ok(Review::direct(summary).blocker(plain(&message)))
        }
        Err(error) => Err(error.into()),
    }
}

/// Translates common topology precondition errors into directive instructions.
pub(crate) fn plain(message: &str) -> String {
    const PLAIN: &[(&str, &str)] = &[
        (
            "placement target version is stale",
            "Replica changed since review. Review again",
        ),
        ("Only a draining placement", "Replica is not draining"),
        ("only a draining placement", "Replica is not draining"),
        (
            "write authority is not fully reconciled",
            "Primary switch in progress. Wait for completion and retry",
        ),
        (
            "an authority-owned placement",
            "Active primary replica. Promote another replica first",
        ),
        (
            "referenced by a direct route",
            "Referenced by a route. Reassign or delete that route first",
        ),
        (
            "pinned by a direct route",
            "Pinned by a route. Reassign or delete that route first",
        ),
        (
            "pinned by a delivery-route placement policy",
            "Pinned by a route's routing policy. Switch the route to another revision first",
        ),
        (
            "referenced by a placement policy",
            "Referenced by a routing policy. Publish a new policy revision without it first",
        ),
        (
            "object-presence inventory",
            "Replica still has indexed objects. Delete its files before removing it",
        ),
        (
            "active registry-publication state",
            "Publication in progress on this replica. Wait for completion",
        ),
        (
            "active direct upload sessions",
            "Active upload session on this replica. Wait for completion",
        ),
        (
            "object-deletion jobs",
            "File deletion in progress on this replica. Wait for completion",
        ),
        (
            "has topology operations",
            "Pending operation on this replica. Check Operations and retry",
        ),
        (
            "current write revision",
            "Storage write capability unverified. Validate write credentials under Storage",
        ),
        (
            "write credential is not valid",
            "Storage write credential invalid. Update credentials under Storage",
        ),
        (
            "enabled public route requires a public surface",
            "Public routes require public visibility. Change visibility or route access policy",
        ),
        (
            "move canonical audiences",
            "Route is published for an audience. Publish another route first",
        ),
    ];

    PLAIN
        .iter()
        .find(|(fragment, _)| message.contains(fragment))
        .map_or_else(|| message.to_string(), |(_, plain)| (*plain).to_string())
}

/// Blocker notice when no storage bindings are available.
pub(super) fn no_storage(cx: &Cx) -> Html {
    ui::note(
        Tone::Warn,
        "No storage bindings",
        html! {
            p { "Add or share a storage binding before creating a replica." }
            p { (ui::button("Open storage", &infrastructure_href(cx, "bindings"))) }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::super::surface::fixtures::{copy, topology};
    use super::*;

    #[test]
    fn health_puts_a_persons_decision_before_what_was_observed() {
        let mut retired = copy("old", 0, "ready", "complete");
        assert_eq!(health(&retired).label, "Ready");
        if let Some(spec) = &mut retired.spec {
            spec.desired_state = "draining".into();
        }
        assert_eq!(health(&retired).label, "Draining");
        assert_eq!(
            health(&copy("x", 0, "ready", "partial")).label,
            "Incomplete"
        );
    }

    #[test]
    fn the_diagram_says_the_same_in_words() {
        let state = topology(
            vec![
                copy("main", 0, "ready", "complete"),
                copy("eu", 1, "syncing", "partial"),
            ],
            "main",
        );
        let drawing = flow(&state).into_string();
        assert!(drawing.contains("Primary: main. Downloads: main, then eu."));
        assert!(!drawing.contains("style="));
        assert!(flow(&topology(Vec::new(), "")).into_string().is_empty());
    }

    #[test]
    fn the_last_reader_is_recognized() {
        let copies = vec![
            copy("main", 0, "ready", "complete"),
            copy("eu", 1, "ready", "complete"),
        ];
        assert!(!is_last_reader(&topology(copies.clone(), "main"), "main"));
        assert!(is_last_reader(
            &topology(copies[..1].to_vec(), "main"),
            "main"
        ));
    }

    #[test]
    fn unmet_requirements_become_blockers() {
        let review = planned_or_blocked(
            Err(RpcError::FailedPrecondition(
                "placement is referenced by a direct route".into(),
            )),
            "remove it",
        );
        assert!(review.is_ok_and(|review| review.blockers[0].starts_with("Referenced by a route")));
        assert_eq!(plain("something new"), "something new");
    }
}
