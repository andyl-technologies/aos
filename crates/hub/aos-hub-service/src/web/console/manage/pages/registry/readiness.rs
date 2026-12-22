//! What still stands between a registry and its deletion.
//!
//! Deletion refuses to start while anything depends on the registry. This
//! module turns the service's counts into tasks that link to the page where
//! each one is resolved, and lists what the deletion takes care of itself.

use aos_hub_api as pb;
use maud::{Html, html};

use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::ui;

/// Something only a person can resolve.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Blocker {
    title: &'static str,
    advice: &'static str,
    /// Button label and registry page key, when a page can resolve it.
    resolve: Option<(&'static str, &'static str)>,
    count: u64,
    is_storage: bool,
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
    let containers = Some(("Containers", "containers"));
    let publications = Some(("Publications", "publish-history"));
    let placements = Some(("Storage", "placements"));

    let blocker = |title, advice, resolve, count, is_storage| Blocker {
        title,
        advice,
        resolve,
        count,
        is_storage,
    };
    [
        blocker(
            "Active publications",
            "Finish or cancel open publications.",
            publications,
            counts.active_publications,
            false,
        ),
        blocker(
            "Container access enabled",
            "Disable OCI downloads for this registry.",
            containers,
            counts.enabled_oci_namespaces,
            false,
        ),
        blocker(
            "Default container route",
            "Instance admin must change the default OCI registry.",
            None,
            counts.instance_oci_route_defaults,
            false,
        ),
        blocker(
            "Open container uploads",
            "Wait for active uploads to finish or expire.",
            containers,
            counts.active_sessions,
            false,
        ),
        blocker(
            "Staged container images",
            "Discard staged releases holding container images.",
            Some(("Staged releases", "staged-releases")),
            counts.staged_container_objects,
            false,
        ),
        blocker(
            "Container repositories",
            "Run retiring cleanup to remove all repositories.",
            containers,
            counts.repositories,
            false,
        ),
        blocker(
            "Container catalog objects",
            "Run retiring cleanup and wait for completion.",
            containers,
            counts.catalog_objects,
            false,
        ),
        blocker(
            "Running container cleanup",
            "Wait for active cleanup to finish.",
            containers,
            counts.applying_gc_runs,
            false,
        ),
        blocker(
            "Pending container deletions",
            "Retry failed deletions or wait for completion.",
            containers,
            counts.pending_gc_actions,
            false,
        ),
        blocker(
            "Active stray removals",
            "Wait for untracked file removals to finish.",
            containers,
            counts.active_untracked_repairs,
            false,
        ),
        blocker(
            "Connected binary caches",
            "Remove retention rules referencing this registry.",
            Some(("Binary caches", "caches")),
            counts.retained_cache_roots,
            false,
        ),
        blocker(
            "Active image snapshots",
            "Wait for snapshots referencing this registry to expire.",
            None,
            counts.snapshot_references,
            false,
        ),
        blocker(
            "Unreachable storage",
            "Repair unreachable storage replicas before deletion.",
            placements,
            counts.unavailable_placements,
            true,
        ),
        blocker(
            "Non-empty storage",
            "Remove remaining files from storage replicas.",
            placements,
            stored,
            true,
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

/// Renders one unified table of unresolved prerequisite and storage blockers.
pub(super) fn blockers_table(cx: &Cx, readiness: &pb::RegistryDeletionReadiness) -> Html {
    let mut rows: Vec<Vec<Html>> = Vec::new();
    let mut has_storage_rows = false;

    for blocker in blockers(readiness) {
        if blocker.is_storage {
            continue;
        }
        rows.push(vec![
            html! { (blocker.title) },
            html! {
                (blocker.advice)
                @if blocker.count > 1 { " (" (blocker.count) ")" }
            },
            html! {
                @if let Some((label, page)) = blocker.resolve {
                    (ui::button_secondary(label, &cx.page_href(page)))
                }
            },
        ]);
    }

    for placement in &readiness.placements {
        if !matches!(
            placement.inventory_state.as_str(),
            "has_objects" | "unavailable" | "collecting"
        ) {
            continue;
        }
        has_storage_rows = true;
        let (tone, label) = storage_state(&placement.inventory_state);
        let files = placement
            .tracked_provider_objects
            .saturating_add(placement.untracked_provider_objects);
        rows.push(vec![
            html! { "Storage: " (placement.placement_name) },
            html! {
                (ui::badge(tone, label))
                @if files > 0 { " " (files) " files" }
                @if placement.inventory_observed_at > 0 {
                    small { "Checked " (ui::time(placement.inventory_observed_at)) }
                }
            },
            ui::button_secondary("Storage", &cx.page_href("placements")),
        ]);
    }

    if !has_storage_rows {
        for blocker in blockers(readiness).into_iter().filter(|it| it.is_storage) {
            rows.push(vec![
                html! { (blocker.title) },
                html! {
                    (blocker.advice)
                    @if blocker.count > 1 { " (" (blocker.count) ")" }
                },
                html! {
                    @if let Some((label, page)) = blocker.resolve {
                        (ui::button_secondary(label, &cx.page_href(page)))
                    }
                },
            ]);
        }
    }

    if rows.is_empty() && readiness.verdict == "blocked" {
        for reason in &readiness.blocking_reasons {
            rows.push(vec![html! { "Blocked" }, html! { (reason) }, html! {}]);
        }
    }

    ui::table(
        "Deletion blockers",
        &["Blocker", "Status", "Action"],
        &rows,
        html! { p.dim { "No blockers." } },
    )
}

fn storage_state(state: &str) -> (ui::Tone, &'static str) {
    match state {
        "ready" => (ui::Tone::Good, "Empty"),
        "needs_inventory" => (ui::Tone::Quiet, "Checked on delete"),
        "collecting" => (ui::Tone::Busy, "Checking"),
        "needs_scan" => (ui::Tone::Quiet, "Scanned on delete"),
        "has_objects" => (ui::Tone::Bad, "Not empty"),
        "unavailable" => (ui::Tone::Bad, "Unreachable"),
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
