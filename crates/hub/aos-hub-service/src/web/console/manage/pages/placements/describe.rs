//! Plain words and pictures for stored copies.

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

/// How a copy is doing, in a few words and one sentence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Health {
    /// Color and icon.
    pub(super) tone: Tone,
    /// Short label.
    pub(super) label: &'static str,
    /// What it means, or what to do about it.
    pub(super) meaning: &'static str,
}

/// Summarizes what the Hub wants from a copy and what it last saw there.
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
                "Being retired",
                "It no longer receives downloads and can be removed.",
            );
        }
        "offline" => {
            return described(
                Tone::Quiet,
                "Turned off",
                "It's kept but not used until you turn it on.",
            );
        }
        _ => {}
    }

    let Some(observation) = &placement.observation else {
        return described(
            Tone::Quiet,
            "Not checked yet",
            "Check its contents to find out what it holds.",
        );
    };
    match (
        observation.state.as_str(),
        observation.completeness.as_str(),
    ) {
        ("ready", "complete") => {
            described(Tone::Good, "Up to date", "It holds everything it should.")
        }
        ("ready", "partial") => described(
            Tone::Warn,
            "Missing content",
            "It works, but some content isn't there. Copy or repair it to catch up.",
        ),
        ("ready", _) => described(
            Tone::Quiet,
            "Contents not checked",
            "It works, but the Hub doesn't know yet whether everything is there.",
        ),
        ("syncing", _) => described(Tone::Busy, "Copying", "Content is on its way."),
        ("provisioning", _) => described(
            Tone::Busy,
            "Getting ready",
            "It isn't ready yet. Copy content to it, or check its contents.",
        ),
        ("degraded", _) => described(
            Tone::Warn,
            "Having problems",
            "Some requests to this storage fail. Check the storage, then repair the copy.",
        ),
        ("offline", _) => described(
            Tone::Bad,
            "Can't be reached",
            "The Hub can't reach this storage.",
        ),
        _ => described(
            Tone::Quiet,
            "Unknown",
            "Check its contents to find out more.",
        ),
    }
}

/// Renders a copy's health as a badge.
pub(super) fn health_badge(placement: &pb::Placement) -> Html {
    let health = health(placement);
    ui::badge(health.tone, health.label)
}

/// Names the job a copy does.
pub(super) fn role(topology: &Topology, placement: &pb::Placement) -> &'static str {
    let derived = placement
        .status
        .as_ref()
        .map_or("", |status| status.derived_role.as_str());
    match (derived, kind(placement)) {
        _ if topology.writer() == Some(placement.name.as_str()) => "Main copy",
        _ if topology.owns_writes(&placement.name) => "Becoming the main copy",
        ("shard", _) | (_, "shard") => "Partial copy",
        ("archive", _) | (_, "archive") => "Archive",
        _ => "Replica",
    }
}

/// Describes where a copy lives, such as `eu-bucket / acme/tools`.
pub(super) fn location(placement: &pb::Placement) -> String {
    let prefix = placement.prefix.trim_matches('/');
    if prefix.is_empty() {
        placement.binding_name.clone()
    } else {
        format!("{} / {prefix}", placement.binding_name)
    }
}

/// Offers copies in a picker, with enough context to tell them apart.
pub(crate) fn copy_choices<'a>(
    topology: &Topology,
    placements: impl IntoIterator<Item = &'a pb::Placement>,
) -> Vec<Choice> {
    placements
        .into_iter()
        .map(|placement| {
            Choice::new(&placement.name, &placement.name).about(format!(
                "{} in {}, {}",
                role(topology, placement),
                placement.binding_name,
                health(placement).label.to_lowercase()
            ))
        })
        .collect()
}

/// Describes the storage service behind a connection.
pub(super) fn provider(binding: &pb::Binding) -> String {
    use pb::binding_spec::Provider;

    match binding
        .spec
        .as_ref()
        .and_then(|spec| spec.provider.as_ref())
    {
        Some(Provider::LocalFilesystem(_)) => "folder on the Hub's server".to_string(),
        Some(Provider::S3(storage)) => format!("S3 bucket {}", storage.bucket),
        Some(Provider::R2(storage)) => format!("R2 bucket {}", storage.bucket),
        Some(Provider::DeploymentR2(_)) => "this Hub's built-in R2 bucket".to_string(),
        None => "storage".to_string(),
    }
}

/// Most copies drawn before the diagram defers to the table.
const DRAWN: usize = 8;

/// Draws where uploads go and which copies serve downloads.
///
/// A caption states the same in words, for people who can't use the drawing.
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
            (node(0, side, NODE, "Uploads", if writer.is_some() { "Accepted" } else { "Not accepted" }, if writer.is_some() { "quiet" } else { "missing" }))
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
        p.dim {
            (caption(topology))
            @if topology.placements.len() > DRAWN { " The diagram shows the first " (DRAWN) " copies." }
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

/// Says in words what [`flow`] draws.
fn caption(topology: &Topology) -> String {
    let uploads = topology.writer().map_or_else(
        || "Uploads aren't accepted.".to_string(),
        |writer| format!("Uploads go to {writer}."),
    );
    let readers: Vec<_> = topology
        .placements
        .iter()
        .filter(|placement| serves_downloads(placement))
        .map(|placement| placement.name.as_str())
        .collect();
    let downloads = match readers.as_slice() {
        [] => "No copy serves downloads right now.".to_string(),
        [only] => format!("Downloads come from {only}."),
        [first, rest @ ..] => format!("Downloads try {first} first, then {}.", rest.join(", ")),
    };
    format!("{uploads} {downloads}")
}

/// Returns whether downloads would have nowhere to go without one copy.
pub(super) fn is_last_reader(topology: &Topology, name: &str) -> bool {
    let mut others = topology
        .placements
        .iter()
        .filter(|placement| placement.name != name)
        .filter(|placement| serves_downloads(placement));
    topology.placement(name).is_some_and(serves_downloads) && others.next().is_none()
}

/// Returns whether another copy could take over from this one.
pub(super) fn has_other_complete_copy(topology: &Topology, name: &str) -> bool {
    topology
        .placements
        .iter()
        .any(|placement| placement.name != name && is_complete_and_ready(placement))
}

/// Turns a service plan into a review, or an unmet requirement into a review
/// that explains what has to happen first.
///
/// Showing the requirement on the review page keeps the draft and offers
/// "Check again", which a plain error page can't.
///
/// # Errors
///
/// Returns every failure other than an unmet requirement.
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

/// Rewrites the service's most common requirements in everyday words.
///
/// Unknown messages pass through: an unfamiliar reason is better than none.
pub(crate) fn plain(message: &str) -> String {
    const PLAIN: &[(&str, &str)] = &[
        (
            "placement target version is stale",
            "The copy changed while you reviewed this, or the Hub can't retire it. If trying again doesn't help, change the copy's settings to stop using it instead. After that you can remove it",
        ),
        (
            "Only a draining placement",
            "This copy isn't being retired, so there's nothing to undo",
        ),
        (
            "only a draining placement",
            "This copy isn't being retired, so there's nothing to undo",
        ),
        (
            "write authority is not fully reconciled",
            "The Hub is still switching where uploads go. Wait for that to finish, then try again",
        ),
        (
            "an authority-owned placement",
            "This is the main copy. Make another copy the main one first",
        ),
        (
            "referenced by a direct route",
            "A download address still points straight at this copy. Change or remove that address first",
        ),
        (
            "pinned by a direct route",
            "A download address still points straight at this copy. Change or remove that address first",
        ),
        (
            "pinned by a delivery-route placement policy",
            "A download address uses rules that include this copy. Point that address at other rules first",
        ),
        (
            "referenced by a placement policy",
            "Download rules still include this copy. Save a new version of the rules without it first",
        ),
        (
            "object-presence inventory",
            "The Hub still lists files in this copy. Delete its files first, then remove it",
        ),
        (
            "active registry-publication state",
            "A release is being published to this copy. Wait for it to finish",
        ),
        (
            "active direct upload sessions",
            "Someone is uploading to this copy right now. Wait for the upload to finish",
        ),
        (
            "object-deletion jobs",
            "Files are still being deleted from this copy. Wait for that to finish",
        ),
        (
            "has topology operations",
            "Work on this copy hasn't finished. Check Operations, then try again",
        ),
        (
            "current write revision",
            "The Hub hasn't confirmed that it can write to this storage. Check the storage's credentials first",
        ),
        (
            "write credential is not valid",
            "The Hub's credentials for this storage no longer work. Update them under Storage first",
        ),
        (
            "enabled public route requires a public surface",
            "This address is open to everyone, but the content is private. Make the content public, or limit who can use the address",
        ),
        (
            "move canonical audiences",
            "Clients are still told to use this address. Choose a different published address first",
        ),
    ];

    PLAIN
        .iter()
        .find(|(fragment, _)| message.contains(fragment))
        .map_or_else(|| message.to_string(), |(_, plain)| (*plain).to_string())
}

/// Suggests setting up storage when there is none to choose from.
pub(super) fn no_storage(cx: &Cx) -> Html {
    ui::note(
        Tone::Warn,
        "There's no storage to choose from",
        html! {
            p { "Connect a bucket or folder first, or ask its owner to share it. "
                a href=(infrastructure_href(cx, "bindings")) { "Open storage" } }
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
        assert_eq!(health(&retired).label, "Up to date");
        if let Some(spec) = &mut retired.spec {
            spec.desired_state = "draining".into();
        }
        assert_eq!(health(&retired).label, "Being retired");
        assert_eq!(
            health(&copy("x", 0, "ready", "partial")).label,
            "Missing content"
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
        assert!(drawing.contains("Uploads go to main. Downloads try main first, then eu."));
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
        assert!(review.is_ok_and(|review| review.blockers[0].starts_with("A download address")));
        assert_eq!(plain("something new"), "something new");
    }
}
