//! Routing policies: versioned replica selection and failover rules.

use aos_hub_api as pb;
use maud::{Html, html};

use super::super::Page;
use super::overview::lookup_problem;
use super::surface::{Topology, policy_revisions, target};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::problem::PageError;
use crate::web::console::manage::ui::{self, Tone};

use pb::PolicyRetryCondition as Retry;
use pb::placement_policy_revision_spec::Selector;
use pb::route_target::Target;

/// Retry conditions: form value, wire enum, label, default-on.
pub(super) const RETRIES: &[(&str, Retry, &str, bool)] = &[
    ("connect", Retry::ConnectFailure, "Connection failure", true),
    (
        "timeout",
        Retry::TimeoutBeforeHeaders,
        "Header timeout",
        true,
    ),
    ("busy", Retry::Origin429, "HTTP 429 (rate limited)", false),
    ("bad-gateway", Retry::Origin502, "HTTP 502", true),
    ("unavailable", Retry::Origin503, "HTTP 503", true),
    ("gateway-timeout", Retry::Origin504, "HTTP 504", true),
    ("missing", Retry::PresenceMismatch, "Missing object", false),
    (
        "damaged",
        Retry::VerifiedCorruption,
        "Corrupt object",
        false,
    ),
];

/// Returns the canonical name of a routing policy strategy.
pub(super) fn kind_label(kind: &str) -> &'static str {
    match kind {
        "ordered_failover" => "Ordered failover",
        "local_then_remote" => "Local then remote",
        "hash_partition" => "Hash partition",
        _ => "Custom",
    }
}

/// Renders the routing policies table on the replicas overview.
pub(super) fn section(cx: &Cx, topology: &Topology) -> Html {
    let manages = cx.allows("placement_policy.manage");
    let rows: Vec<_> = topology
        .policies
        .iter()
        .map(|policy| {
            let href = cx.here_with(&[("rules", &policy.stable_id)]);
            let uses = users_of(topology, policy).len();
            vec![
                html! { a href=(href) { (policy.name) } },
                html! { (kind_label(&policy.kind)) },
                html! { "v" (policy.current_revision) },
                html! {
                    @if !topology.sees_routes { span.dim { "Hidden" } }
                    @else if uses == 0 { span.dim { "None" } }
                    @else { (uses) @if uses == 1 { " route" } @else { " routes" } }
                },
                ui::time(policy.updated_at),
            ]
        })
        .collect();
    let create = cx.action_href("rules-create");
    ui::section_with(
        "Routing policies",
        html! { @if manages && !rows.is_empty() { (ui::button_secondary("Add policy", &create)) } },
        ui::table(
            "Routing policies",
            &["Name", "Strategy", "Revision", "Routes", "Updated"],
            &rows,
            ui::empty(
                "No routing policies",
                manages.then(|| ui::button_secondary("Add policy", &create)),
            ),
        ),
    )
}

/// Returns `(route_url, pinned_revision)` for routes targeting `policy`.
pub(super) fn users_of(topology: &Topology, policy: &pb::PlacementPolicy) -> Vec<(String, i64)> {
    topology
        .routes
        .iter()
        .filter_map(|route| match target(route) {
            Some(Target::HubPolicyRevision(target)) if target.policy_name == policy.name => {
                Some((route.canonical_rendered_url.clone(), target.revision))
            }
            _ => None,
        })
        .collect()
}

/// Renders one routing policy, its revisions, and a collapsed test lookup.
///
/// # Errors
///
/// Returns not-found for an unknown policy, or the service failure.
pub(super) async fn page(cx: &Cx, id: &str) -> Result<Page, PageError> {
    let topology = Topology::load(cx).await?;
    let policy = topology
        .policies
        .iter()
        .find(|policy| policy.stable_id == id)
        .ok_or(PageError::NotFound)?;
    let revisions = policy_revisions(cx, &topology.surface, id).await?;
    let current = revisions
        .iter()
        .find(|revision| revision.revision == policy.current_revision);
    let users = users_of(&topology, policy);
    let outdated: Vec<_> = users
        .iter()
        .filter(|(_, version)| *version != policy.current_revision)
        .collect();

    let body = html! {
        p { a href=(cx.here_with(&[])) { "Replicas" } }
        @if !outdated.is_empty() {
            (ui::note(Tone::Warn, "Routes pinned to older revisions", html! {
                p { "Update each route under " a href=(cx.page_href("delivery")) { "Delivery" } " to use v" (policy.current_revision) "." }
                ul { @for (address, version) in &outdated { li { code { (address) } " (v" (version) ")" } } }
            }))
        }
        @if let Some(spec) = current.and_then(|revision| revision.spec.as_ref()) {
            (ui::section(&format!("Revision v{}", policy.current_revision), describe(spec)))
        }
        (ui::section("Routes", html! {
            @if users.is_empty() { p.dim { "No routes use this policy." } }
            @else { ul { @for (address, version) in &users { li { code { (address) } " (v" (version) ")" } } } }
        }))
        (trial(cx, &topology, policy, &revisions).await)
        (history(&revisions))
    };
    Ok(Page::new(policy.name.clone(), body)
        .lead(format!(
            "{} · {}",
            topology.surface.slug,
            kind_label(&policy.kind)
        ))
        .action_if(
            cx.allows("placement_policy.manage"),
            ui::button(
                "Edit policy",
                &cx.action_href_with("rules-change", &[("rules", id)]),
            ),
        ))
}

/// Summarizes a revision's replica selection steps and retry conditions.
pub(super) fn describe(spec: &pb::PlacementPolicyRevisionSpec) -> Html {
    let steps: Vec<String> = match &spec.selector {
        Some(Selector::OrderedFailover(policy)) => policy
            .replica_groups
            .iter()
            .enumerate()
            .map(|(index, group)| {
                let names = group.placement_names.join(" / ");
                if index == 0 {
                    format!("1. {names}")
                } else {
                    format!("{}. Fallback: {names}", index + 1)
                }
            })
            .collect(),
        Some(Selector::LocalThenRemote(policy)) => {
            let members = |class: pb::AccessClass| {
                policy
                    .replica_groups
                    .iter()
                    .filter(|group| group.access_class == class as i32)
                    .flat_map(|group| group.placement_names.clone())
                    .collect::<Vec<_>>()
                    .join(" → ")
            };
            let fallback = if policy.allow_remote_fallback {
                "Local fallback to remote: enabled."
            } else {
                "Local fallback to remote: disabled."
            };
            vec![
                format!("Local: {}", members(pb::AccessClass::Local)),
                format!(
                    "Remote: {}",
                    match members(pb::AccessClass::Remote) {
                        names if names.is_empty() => "none".to_string(),
                        names => names,
                    }
                ),
                fallback.to_string(),
            ]
        }
        Some(Selector::HashPartition(policy)) => {
            let mut steps: Vec<_> = policy
                .ranges
                .iter()
                .map(|group| {
                    let part = group
                        .hash_range
                        .as_ref()
                        .map(super::detail::share_of)
                        .unwrap_or_default();
                    format!("{} ({part})", group.placement_names.join(" → "))
                })
                .collect();
            if !policy.complete_fallback_placements.is_empty() {
                steps.push(format!(
                    "Fallback: {}",
                    policy.complete_fallback_placements.join(" → ")
                ));
            }
            steps
        }
        None => Vec::new(),
    };
    html! {
        ol { @for step in &steps { li { (step) } } }
        p { "Retry on: " (retry_labels(spec)) "." }
    }
}

/// Formats enabled retry conditions.
pub(super) fn retry_labels(spec: &pb::PlacementPolicyRevisionSpec) -> String {
    let conditions = spec
        .failure_contract
        .as_ref()
        .map(|contract| contract.retry_on.as_slice())
        .unwrap_or_default();
    let labels: Vec<_> = RETRIES
        .iter()
        .filter(|(_, wire, _, _)| conditions.contains(&(*wire as i32)))
        .map(|(_, _, label, _)| *label)
        .collect();
    if labels.is_empty() {
        "none (fail fast)".to_string()
    } else {
        labels.join(", ")
    }
}

/// Collapsed diagnostic test for policy evaluation.
async fn trial(
    cx: &Cx,
    topology: &Topology,
    policy: &pb::PlacementPolicy,
    revisions: &[pb::PlacementPolicyRevision],
) -> Html {
    let file = cx.query.get("file");
    let near = cx.query.get("from") == "nearby";
    let version = cx
        .query
        .integer("version")
        .unwrap_or(policy.current_revision);
    let nearby_matters = policy.kind == "local_then_remote";
    html! {
        details.panel open[!file.is_empty()] {
            summary { "Test policy" }
            form.action-form method="get" {
                input type="hidden" name="rules" value=(policy.stable_id);
                div.field {
                    label.field-label for="trial-file" { "Object path" }
                    input.input id="trial-file" name="file" value=(file) required autocomplete="off" spellcheck="false" autocapitalize="none";
                }
                div.field {
                    label.field-label for="trial-version" { "Revision" }
                    select.input id="trial-version" name="version" {
                        @for revision in revisions {
                            option value=(revision.revision) selected[revision.revision == version] {
                                "v" (revision.revision)
                                @if revision.revision == policy.current_revision { " (latest)" }
                            }
                        }
                    }
                }
                @if nearby_matters {
                    div.field {
                        label.field-label for="trial-from" { "Client location" }
                        select.input id="trial-from" name="from" {
                            option value="nearby" selected[near] { "Local network" }
                            option value="elsewhere" selected[!near] { "Remote" }
                        }
                    }
                }
                button.button.secondary type="submit" { "Evaluate" }
            }
            @if !file.is_empty() {
                (trial_result(cx, topology, policy, version, file, near).await)
            }
        }
    }
}

async fn trial_result(
    cx: &Cx,
    topology: &Topology,
    policy: &pb::PlacementPolicy,
    version: i64,
    file: &str,
    near: bool,
) -> Html {
    let access_class = match (policy.kind.as_str(), near) {
        ("local_then_remote", true) => pb::AccessClass::Local,
        ("local_then_remote", false) => pb::AccessClass::Remote,
        _ => pb::AccessClass::Unspecified,
    };
    let result = cx
        .svc
        .test_placement_policy_revision(
            cx.auth(),
            pb::TestPlacementPolicyRevisionRequest {
                surface: Some(topology.surface.reference()),
                policy_id: policy.stable_id.clone(),
                revision: version,
                object_ref: file.to_string(),
                access_class: access_class as i32,
            },
        )
        .await;
    match result {
        Err(error) => lookup_problem(&error),
        Ok(answer) if answer.selected_placements.is_empty() => ui::note(
            Tone::Bad,
            "No matching replica",
            html! { p { "Slot " (answer.bucket) " is uncovered by this revision." } },
        ),
        Ok(answer) => ui::note(
            Tone::Good,
            &format!("Selected: {}", answer.selected_placements[0]),
            html! {
                @if answer.selected_placements.len() > 1 {
                    p { "Fallback: " (answer.selected_placements[1..].join(" → ")) }
                }
                details.technical { summary { "Technical details" }
                    ul { li { "Slot " (answer.bucket) } @for decision in &answer.decisions { li { (decision) } } }
                }
            },
        ),
    }
}

fn history(revisions: &[pb::PlacementPolicyRevision]) -> Html {
    let rows: Vec<_> = revisions
        .iter()
        .map(|revision| {
            vec![
                html! { "v" (revision.revision) },
                html! { @if let Some(spec) = &revision.spec { (describe(spec)) } },
                html! { (revision.created_by) },
                ui::time(revision.created_at),
                ui::hash(&revision.content_digest),
            ]
        })
        .collect();
    ui::section(
        "Revisions",
        ui::table(
            "Policy revisions",
            &["Revision", "Rules", "Author", "Saved", "Digest"],
            &rows,
            ui::empty("No revisions", None),
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_read_as_instructions() {
        let group = |name: &str| pb::PlacementPolicyReplicaGroup {
            placement_names: vec![name.into()],
            ..Default::default()
        };
        let spec = pb::PlacementPolicyRevisionSpec {
            selector: Some(Selector::OrderedFailover(
                pb::OrderedFailoverPlacementPolicy {
                    replica_groups: vec![group("main"), group("eu")],
                },
            )),
            failure_contract: None,
        };
        let text = describe(&spec).into_string();
        assert!(text.contains("1. main"));
        assert!(text.contains("2. Fallback: eu"));
        assert!(text.contains("fail fast"));
    }

    #[test]
    fn every_retry_condition_has_its_own_choice() {
        let mut wire: Vec<_> = RETRIES.iter().map(|retry| retry.1 as i32).collect();
        wire.sort_unstable();
        wire.dedup();
        assert_eq!(wire.len(), RETRIES.len());
    }
}
