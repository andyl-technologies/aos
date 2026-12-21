//! Download rules: which copy answers a request, and what happens when it
//! can't.
//!
//! The service calls these placement policies. Every change publishes a new
//! immutable version, and addresses keep the version they were given.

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

/// Failures after which the next copy may be tried: form value, wire value,
/// label, and whether it's on by default.
pub(super) const RETRIES: &[(&str, Retry, &str, bool)] = &[
    (
        "connect",
        Retry::ConnectFailure,
        "The storage can't be reached",
        true,
    ),
    (
        "timeout",
        Retry::TimeoutBeforeHeaders,
        "The storage takes too long to answer",
        true,
    ),
    (
        "busy",
        Retry::Origin429,
        "The storage says it's too busy (429)",
        false,
    ),
    (
        "bad-gateway",
        Retry::Origin502,
        "The storage reports a bad gateway (502)",
        true,
    ),
    (
        "unavailable",
        Retry::Origin503,
        "The storage is unavailable (503)",
        true,
    ),
    (
        "gateway-timeout",
        Retry::Origin504,
        "The storage reports a gateway timeout (504)",
        true,
    ),
    (
        "missing",
        Retry::PresenceMismatch,
        "A file that should be there is missing",
        false,
    ),
    (
        "damaged",
        Retry::VerifiedCorruption,
        "A file turns out to be damaged",
        false,
    ),
];

/// Names a kind of rules.
pub(super) fn kind_label(kind: &str) -> &'static str {
    match kind {
        "ordered_failover" => "One after another",
        "local_then_remote" => "Nearby first",
        "hash_partition" => "Split over partial copies",
        _ => "Custom",
    }
}

/// Lists the rules on the storage overview.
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
                html! { (policy.current_revision) },
                html! {
                    @if !topology.sees_routes { span.dim { "Hidden from you" } }
                    @else if uses == 0 { span.dim { "Not used yet" } }
                    @else { (uses) @if uses == 1 { " address" } @else { " addresses" } }
                },
                ui::time(policy.updated_at),
            ]
        })
        .collect();
    let create = cx.action_href("rules-create");
    ui::section_with(
        "Download rules",
        "Optional. By default an address serves from one copy. Rules let it use several, and switch when one fails.",
        html! { @if manages && !rows.is_empty() { (ui::button_secondary("Create rules", &create)) } },
        ui::table(
            "Download rules",
            &["Name", "How it chooses", "Version", "Used by", "Changed"],
            &rows,
            ui::empty(
                "No download rules",
                "With two or more copies, rules keep downloads working when one of them has problems.",
                manages.then(|| ui::button_secondary("Create rules", &create)),
            ),
        ),
    )
}

/// Returns `(address, version)` for each address that uses the rules.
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

/// Renders one set of rules with its versions and a way to try it out.
///
/// # Errors
///
/// Returns not-found for unknown rules, or the service failure.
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
        p { a href=(cx.here_with(&[])) { "All storage" } }
        @if !outdated.is_empty() {
            (ui::note(Tone::Warn, "Some addresses still use an older version", html! {
                p { "New versions don't take effect on their own. Open each address under "
                    a href=(cx.page_href("delivery")) { "Delivery" } " and choose version " (policy.current_revision) "." }
                ul { @for (address, version) in &outdated { li { code { (address) } " uses version " (version) } } }
            }))
        }
        @if let Some(spec) = current.and_then(|revision| revision.spec.as_ref()) {
            (ui::section(&format!("Version {}, the current one", policy.current_revision), "", describe(spec)))
        }
        (ui::section("Used by", "", html! {
            @if users.is_empty() { p.dim { "No address uses these rules yet. Choose them when you add or change an address under Delivery." } }
            @else { ul { @for (address, version) in &users { li { code { (address) } " uses version " (version) } } } }
        }))
        (trial(cx, &topology, policy, &revisions).await)
        (history(&revisions))
    };
    Ok(Page::new(policy.name.clone(), body)
        .lead(format!(
            "Download rules for {}. {}.",
            topology.surface.slug,
            kind_label(&policy.kind)
        ))
        .action_if(
            cx.allows("placement_policy.manage"),
            ui::button(
                "Change rules",
                &cx.action_href_with("rules-change", &[("rules", id)]),
            ),
        ))
}

/// Says in order what a version does.
pub(super) fn describe(spec: &pb::PlacementPolicyRevisionSpec) -> Html {
    let steps: Vec<String> = match &spec.selector {
        Some(Selector::OrderedFailover(policy)) => policy
            .replica_groups
            .iter()
            .enumerate()
            .map(|(index, group)| {
                let names = group.placement_names.join(" or ");
                if index == 0 {
                    format!("Try {names} first.")
                } else {
                    format!("If that fails, try {names}.")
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
                    .join(", then ")
            };
            let fallback = if policy.allow_remote_fallback {
                "If no nearby copy works, people on the nearby network use the other copies too."
            } else {
                "If no nearby copy works, downloads from the nearby network fail."
            };
            vec![
                format!(
                    "People on the nearby network use {}.",
                    members(pb::AccessClass::Local)
                ),
                format!(
                    "Everyone else uses {}.",
                    match members(pb::AccessClass::Remote) {
                        names if names.is_empty() => "no copy at all".to_string(),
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
                    format!("{} serves {part}.", group.placement_names.join(", then "))
                })
                .collect();
            if !policy.complete_fallback_placements.is_empty() {
                steps.push(format!(
                    "For anything else, or if that fails, use {}.",
                    policy.complete_fallback_placements.join(", then ")
                ));
            }
            steps
        }
        None => Vec::new(),
    };
    html! {
        ol { @for step in &steps { li { (step) } } }
        p { "The next copy is tried when: " (retry_labels(spec)) "." }
    }
}

/// Lists the failures that lead to another copy.
pub(super) fn retry_labels(spec: &pb::PlacementPolicyRevisionSpec) -> String {
    let conditions = spec
        .failure_contract
        .as_ref()
        .map(|contract| contract.retry_on.as_slice())
        .unwrap_or_default();
    let labels: Vec<_> = RETRIES
        .iter()
        .filter(|(_, wire, _, _)| conditions.contains(&(*wire as i32)))
        .map(|(_, _, label, _)| label.to_lowercase())
        .collect();
    if labels.is_empty() {
        "never. A failure is reported right away".to_string()
    } else {
        labels.join("; ")
    }
}

/// Shows which copies would answer a request, without making one.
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
    ui::section(
        "Try it out",
        "See which copies these rules would pick for a file. Nothing is downloaded.",
        html! {
            form.action-form method="get" {
                input type="hidden" name="rules" value=(policy.stable_id);
                div.field {
                    label.field-label for="trial-file" { "Path of a file" }
                    input.input id="trial-file" name="file" value=(file) required autocomplete="off" spellcheck="false" autocapitalize="none";
                }
                div.field {
                    label.field-label for="trial-version" { "Version" }
                    select.input id="trial-version" name="version" {
                        @for revision in revisions {
                            option value=(revision.revision) selected[revision.revision == version] {
                                "Version " (revision.revision)
                                @if revision.revision == policy.current_revision { " (current)" }
                            }
                        }
                    }
                }
                @if nearby_matters {
                    div.field {
                        label.field-label for="trial-from" { "Where is the person?" }
                        select.input id="trial-from" name="from" {
                            option value="nearby" selected[near] { "On the nearby network" }
                            option value="elsewhere" selected[!near] { "Anywhere else" }
                        }
                    }
                }
                button.button.secondary type="submit" { "Show copies" }
            }
            @if !file.is_empty() {
                (trial_result(cx, topology, policy, version, file, near).await)
            }
        },
    )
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
            "No copy would answer",
            html! { p { "These rules don't cover this file, so the download would fail. Its slot is " (answer.bucket) "." } },
        ),
        Ok(answer) => ui::note(
            Tone::Good,
            &format!("{} answers", answer.selected_placements[0]),
            html! {
                @if answer.selected_placements.len() > 1 {
                    p { "If it can't: " (answer.selected_placements[1..].join(", then ")) "." }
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
                html! { "Version " (revision.revision) },
                html! { @if let Some(spec) = &revision.spec { (describe(spec)) } },
                html! { (revision.created_by) },
                ui::time(revision.created_at),
                ui::hash(&revision.content_digest),
            ]
        })
        .collect();
    ui::section(
        "Versions",
        "Saved versions never change, so an address always behaves as it did when you chose one.",
        ui::table(
            "Versions of these rules",
            &[
                "Version",
                "What it does",
                "Saved by",
                "Saved",
                "Fingerprint",
            ],
            &rows,
            ui::empty("No versions", "", None),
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
        assert!(text.contains("Try main first."));
        assert!(text.contains("If that fails, try eu."));
        assert!(text.contains("reported right away"));
    }

    #[test]
    fn every_retry_condition_has_its_own_choice() {
        let mut wire: Vec<_> = RETRIES.iter().map(|retry| retry.1 as i32).collect();
        wire.sort_unstable();
        wire.dedup();
        assert_eq!(wire.len(), RETRIES.len());
    }
}
