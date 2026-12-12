//! Human-readable and JSON presentation helpers for `aos maintain release explain`.

use std::time::{Duration, SystemTime};

use aos_release_format::plan::PlannedDestination;

use crate::workflow::fitness::{self, KindStatus, format_age};
use crate::workflow::planner::{
    DestinationFacts, SurfaceMetadataFacts, TIMESTAMP_RENEWAL_MARGIN, format_time,
};

use super::{Explanation, Mark};

/// Encodes one explanation as stable JSON for `--json`.
pub(super) fn explanation_json(release_id: &str, explanation: &Explanation) -> serde_json::Value {
    serde_json::json!({
        "schema_version": "aos.release.porcelain-explain/v1",
        "release_id": release_id,
        "destination": explanation.destination,
        "profile": explanation.profile.0,
        "profile_digest": explanation.profile.1,
        "obligations": explanation.obligations,
        "change_scope": explanation.change_scope,
        "override_in_force": explanation.override_in_force,
        "manifest_available": explanation.manifest_available,
        "gates": explanation.gates.iter().map(|(mark, phase, policy, blocking)| serde_json::json!({
            "status": mark,
            "phase": phase,
            "policy_id": policy,
            "blocking": blocking,
        })).collect::<Vec<_>>(),
        "cases": explanation.cases,
        "reviews": explanation.reviews.iter().map(|(mark, phase, present, required)| serde_json::json!({
            "status": mark,
            "phase": phase,
            "present": present,
            "required": required,
        })).collect::<Vec<_>>(),
        "fitness": explanation.fitness.iter().map(|(mark, detail)| serde_json::json!({
            "status": mark,
            "detail": detail,
        })).collect::<Vec<_>>(),
        "surface_metadata": explanation.surface_metadata.iter().map(|(mark, detail)| serde_json::json!({
            "status": mark,
            "detail": detail,
        })).collect::<Vec<_>>(),
        "rings": explanation.rings.iter().map(|(mark, detail)| serde_json::json!({
            "status": mark,
            "detail": detail,
        })).collect::<Vec<_>>(),
        "completion": explanation.completion.map(|(mark, present, required)| serde_json::json!({
            "status": mark,
            "present": present,
            "required": required,
        })),
        "next": explanation.next,
    })
}

/// Renders the explanation lines.
pub(super) fn render(explanation: &Explanation) -> Vec<String> {
    let mut lines = vec![
        format!(
            "{}: profile {} ({})",
            explanation.destination, explanation.profile.0, explanation.profile.1
        ),
        explanation.obligations.clone(),
        format!("change scope: {}", explanation.change_scope),
        format!(
            "override: {}",
            explanation.override_in_force.as_deref().unwrap_or("none")
        ),
        "gates:".to_owned(),
    ];
    for (mark, phase, policy, blocking) in &explanation.gates {
        lines.push(format!(
            "  {} {phase} {policy} ({})",
            mark.glyph(),
            if *blocking { "blocking" } else { "advisory" }
        ));
    }
    lines.push("cases:".to_owned());
    if !explanation.manifest_available {
        lines.push(
            "  manifest not finalized yet; cases expand once the bundle is finalized".to_owned(),
        );
    } else if explanation.cases.is_empty() {
        lines.push("  none selected".to_owned());
    } else {
        for case in &explanation.cases {
            let platform = case
                .platform
                .as_deref()
                .map_or(String::new(), |platform| format!(" [{platform}]"));
            lines.push(format!(
                "  {} {} {}{platform} ({}): {}",
                case.mark.glyph(),
                case.phase,
                case.case_id,
                case.requirement_id,
                case.status
            ));
        }
    }
    lines.push("reviews:".to_owned());
    if explanation.reviews.is_empty() {
        lines.push("  none required".to_owned());
    }
    for (mark, phase, present, required) in &explanation.reviews {
        lines.push(format!(
            "  {} {phase}: {present} of {required}",
            mark.glyph()
        ));
    }
    lines.push("fitness:".to_owned());
    if explanation.fitness.is_empty() {
        lines.push("  none required".to_owned());
    }
    for (mark, detail) in &explanation.fitness {
        lines.push(format!("  {} {detail}", mark.glyph()));
    }
    lines.push("surface metadata:".to_owned());
    if explanation.surface_metadata.is_empty() {
        lines
            .push("  none: the surface's first destination for this release carries it".to_owned());
    }
    for (mark, detail) in &explanation.surface_metadata {
        lines.push(format!("  {} {detail}", mark.glyph()));
    }
    lines.push("rings:".to_owned());
    for (mark, detail) in &explanation.rings {
        lines.push(format!("  {} {detail}", mark.glyph()));
    }
    if let Some((mark, present, required)) = explanation.completion {
        lines.push("completion approvals:".to_owned());
        lines.push(format!("  {} {present} of {required}", mark.glyph()));
    }
    lines.push(explanation.next.clone());
    lines
}

/// Returns the surface-metadata obligations of a destination that publishes first.
pub(super) fn surface_metadata_lines(
    metadata: &SurfaceMetadataFacts,
    now: SystemTime,
) -> Vec<(Mark, String)> {
    let done = |satisfied: bool| {
        if satisfied {
            Mark::Satisfied
        } else {
            Mark::Missing
        }
    };
    let mut lines = Vec::new();
    if let Some(key) = &metadata.missing_config {
        lines.push((Mark::Missing, format!("configuration: {key} is missing")));
    }
    if metadata.record_required {
        lines.push((done(metadata.record), "release record".to_owned()));
    }
    lines.push((done(metadata.tuf), "TUF metadata".to_owned()));
    lines.push(match metadata.timestamp_expires {
        None => (Mark::Missing, "timestamp".to_owned()),
        Some(_) if metadata.timestamp_published => (Mark::Satisfied, "timestamp".to_owned()),
        Some(expires) => {
            let renew = now
                .checked_add(TIMESTAMP_RENEWAL_MARGIN)
                .is_none_or(|limit| expires <= limit);
            (
                if renew {
                    Mark::Expired
                } else {
                    Mark::Satisfied
                },
                format!(
                    "timestamp: expires {}{}",
                    format_time(expires),
                    if renew { ", will be signed again" } else { "" }
                ),
            )
        }
    });
    lines.push((done(metadata.composed), "composed surface".to_owned()));
    lines.push((
        done(metadata.timestamp_published),
        "timestamp published".to_owned(),
    ));
    lines
}

/// Renders one fitness kind for one profile.
pub(super) fn fitness_line(status: &KindStatus, profile: &str) -> (Mark, String) {
    let max = status
        .demands
        .iter()
        .find(|(name, _, _)| name == profile)
        .map_or(0, |(_, max, _)| *max);
    let Some((_, age)) = &status.newest else {
        return (
            Mark::Missing,
            format!("{}: no attestation, max {}", status.kind, format_age(max)),
        );
    };
    let mismatched: Vec<&str> = status
        .bindings
        .iter()
        .filter(|(_, matches)| !*matches)
        .map(|(binding, _)| binding.as_str())
        .collect();
    let bindings = if mismatched.is_empty() {
        "bindings match".to_owned()
    } else {
        format!("{} differ", mismatched.join(", "))
    };
    let mark = if fitness::is_fresh(*age, max) && mismatched.is_empty() {
        Mark::Satisfied
    } else {
        Mark::Expired
    };
    (
        mark,
        format!(
            "{}: {} old, max {}; {bindings}",
            status.kind,
            format_age(*age),
            format_age(max)
        ),
    )
}

/// Renders each planned ring's partitions, window, and progress.
pub(super) fn ring_lines(
    destination: &PlannedDestination,
    facts: &DestinationFacts,
    now: SystemTime,
) -> Vec<(Mark, String)> {
    destination
        .rings
        .iter()
        .enumerate()
        .map(|(index, ring)| {
            let number = index + 1;
            let head = format!(
                "ring {number}: {} partitions, observe {}s",
                ring.partitions, ring.observe_seconds
            );
            let advanced = facts
                .advanced
                .iter()
                .find(|done| usize::from(done.ring) == number);
            match advanced {
                None => (Mark::Missing, format!("{head}: pending")),
                Some(done) => {
                    let ready = done
                        .committed_at
                        .checked_add(Duration::from_secs(ring.observe_seconds));
                    let observation = match ready {
                        Some(ready) if ready > now => {
                            format!("observed until {}", format_time(ready))
                        }
                        _ => "observation elapsed".to_owned(),
                    };
                    (
                        Mark::Satisfied,
                        format!(
                            "{head}: advanced {}, {observation}",
                            format_time(done.committed_at)
                        ),
                    )
                }
            }
        })
        .collect()
}
