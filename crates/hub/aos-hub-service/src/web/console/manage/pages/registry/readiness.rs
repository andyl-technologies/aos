//! What still stands between a registry and its deletion.
//!
//! Deletion refuses to start while anything depends on the registry. This
//! module turns the service's counts into tasks that link to the page where
//! each one is resolved, and lists what the deletion takes care of itself.

use aos_hub_api as pb;
use maud::{Html, html};

use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::ui;
use crate::web::console::manage::viz::{self, Task};

/// Something only a person can resolve.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Blocker {
    title: &'static str,
    advice: &'static str,
    /// Button label and registry page key, when a page can resolve it.
    resolve: Option<(&'static str, &'static str)>,
    count: u64,
}

/// Returns the conditions that stop deletion, in the order to resolve them.
fn blockers(readiness: &pb::RegistryDeletionReadiness) -> Vec<Blocker> {
    let counts = readiness.blockers.unwrap_or_default();
    // A current inventory that still lists objects blocks deletion. Counts
    // from an outdated inventory are checked again by the deletion itself.
    let holds_objects = readiness
        .placements
        .iter()
        .any(|placement| placement.inventory_state == "has_objects");
    let stored = if holds_objects {
        counts
            .tracked_provider_objects
            .saturating_add(counts.untracked_provider_objects)
            .max(1)
    } else {
        0
    };
    let containers = Some(("Open containers", "containers"));
    let publications = Some(("Open publish history", "publish-history"));
    let placements = Some(("Open storage locations", "placements"));

    let blocker = |title, advice, resolve, count| Blocker {
        title,
        advice,
        resolve,
        count,
    };
    [
        blocker(
            "Finish or cancel publications",
            "A release is being published or files are being uploaded.",
            publications,
            counts.active_publications,
        ),
        blocker(
            "Turn off container downloads",
            "Container images are still served from this registry's address.",
            containers,
            counts.enabled_oci_namespaces,
        ),
        blocker(
            "Choose another default for the Hub's container address",
            "The Hub serves this registry when someone doesn't name one. An instance administrator can change that.",
            None,
            counts.instance_oci_route_defaults,
        ),
        blocker(
            "Wait for container uploads to finish",
            "Uploads and publications of container images are still open. Unfinished ones expire by themselves.",
            containers,
            counts.active_sessions,
        ),
        blocker(
            "Discard staged releases that hold container images",
            "Images of releases that were never published still take up space.",
            Some(("Open staged releases", "staged-releases")),
            counts.staged_container_objects,
        ),
        blocker(
            "Delete container repositories",
            "Empty the container catalog with a cleanup that retires it.",
            containers,
            counts.repositories,
        ),
        blocker(
            "Finish cleaning up container images",
            "Some image data is still recorded. Run a retiring cleanup and wait for it to finish.",
            containers,
            counts.catalog_objects,
        ),
        blocker(
            "Wait for the running container cleanup",
            "A cleanup is deleting files right now.",
            containers,
            counts.applying_gc_runs,
        ),
        blocker(
            "Finish pending container deletions",
            "Some files couldn't be deleted yet. Retry the failed ones.",
            containers,
            counts.pending_gc_actions,
        ),
        blocker(
            "Wait for stray container files to be removed",
            "Removal was requested and hasn't finished.",
            containers,
            counts.active_untracked_repairs,
        ),
        blocker(
            "Disconnect binary caches",
            "Caches still keep builds because releases here need them. Remove this registry from each cache.",
            Some(("Open binary caches", "caches")),
            counts.retained_cache_roots,
        ),
        blocker(
            "Wait for image snapshots",
            "Snapshots still refer to this registry. They expire by themselves.",
            None,
            counts.snapshot_references,
        ),
        blocker(
            "Repair storage the Hub can't check",
            "The Hub must prove every storage location is empty, and it can't reach at least one.",
            placements,
            counts.unavailable_placements,
        ),
        blocker(
            "Empty the registry's storage",
            "Files remain in at least one storage location. The Hub never deletes them for you, so nothing is lost by accident.",
            placements,
            stored,
        ),
    ]
    .into_iter()
    .filter(|blocker| blocker.count > 0)
    .collect()
}

/// Names the conditions that stop deletion, for the review page.
pub(super) fn blocking_titles(readiness: &pb::RegistryDeletionReadiness) -> Vec<String> {
    let titles: Vec<_> = blockers(readiness)
        .iter()
        .map(|blocker| format!("{}. {}", blocker.title, blocker.advice))
        .collect();
    // Never offer deletion because of a condition this page doesn't know yet.
    if titles.is_empty() && readiness.verdict == "blocked" {
        return readiness.blocking_reasons.clone();
    }
    titles
}

/// Renders the tasks that remain, each linked to where it's done.
pub(super) fn tasks(cx: &Cx, readiness: &pb::RegistryDeletionReadiness) -> Html {
    let tasks: Vec<_> = blockers(readiness)
        .into_iter()
        .map(|blocker| Task {
            title: blocker.title.to_string(),
            about: if blocker.count > 1 {
                format!("{} ({} remaining)", blocker.advice, blocker.count)
            } else {
                blocker.advice.to_string()
            },
            done: false,
            action: blocker
                .resolve
                .map(|(label, page)| (label.to_string(), cx.page_href(page))),
        })
        .collect();
    html! {
        @if !tasks.is_empty() { (viz::checklist(&tasks)) }
        @else { ul { @for reason in &readiness.blocking_reasons { li { (reason) } } } }
    }
}

/// Lists each storage location and whether it is proven empty.
pub(super) fn storage(readiness: &pb::RegistryDeletionReadiness) -> Html {
    let rows: Vec<_> = readiness
        .placements
        .iter()
        .map(|placement| {
            let (tone, label) = storage_state(&placement.inventory_state);
            let files = placement
                .tracked_provider_objects
                .saturating_add(placement.untracked_provider_objects);
            vec![
                html! { (placement.placement_name) },
                html! { (ui::badge(tone, label)) },
                html! { (files) },
                html! { (ui::time(placement.inventory_observed_at)) },
            ]
        })
        .collect();
    ui::table(
        "Storage locations",
        &["Storage location", "Status", "Files last seen", "Checked"],
        &rows,
        html! { p.dim { "This registry has no storage." } },
    )
}

fn storage_state(state: &str) -> (ui::Tone, &'static str) {
    match state {
        "ready" => (ui::Tone::Good, "Empty"),
        "needs_inventory" => (ui::Tone::Quiet, "Checked during deletion"),
        "collecting" => (ui::Tone::Busy, "Being checked"),
        "needs_scan" => (ui::Tone::Quiet, "Scanned during deletion"),
        "has_objects" => (ui::Tone::Bad, "Still has files"),
        "unavailable" => (ui::Tone::Bad, "Can't be checked"),
        _ => (ui::Tone::Warn, "Unknown"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn readiness(
        blockers: pb::RegistryDeletionBlockers,
        inventory_state: &str,
    ) -> pb::RegistryDeletionReadiness {
        pb::RegistryDeletionReadiness {
            verdict: "blocked".into(),
            blockers: Some(blockers),
            placements: vec![pb::RegistryDeletionPlacement {
                placement_name: "primary".into(),
                inventory_state: inventory_state.into(),
                ..Default::default()
            }],
            blocking_reasons: vec!["raw reason".into()],
            ..Default::default()
        }
    }

    #[test]
    fn stored_files_block_only_when_a_current_inventory_lists_them() {
        let counts = pb::RegistryDeletionBlockers {
            tracked_provider_objects: 4,
            ..Default::default()
        };

        let outdated = blockers(&readiness(counts, "needs_inventory"));
        let current = blockers(&readiness(counts, "has_objects"));

        assert!(outdated.is_empty());
        assert_eq!(current.len(), 1);
        assert_eq!(current[0].count, 4);
    }

    #[test]
    fn an_unrecognized_blocker_still_blocks() {
        let unknown = readiness(pb::RegistryDeletionBlockers::default(), "ready");
        assert_eq!(blocking_titles(&unknown), ["raw reason"]);
    }
}
