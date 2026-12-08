//! `aos maintain release explain --to <destination>`: every obligation and its status.
//!
//! ```text
//! production/stable: profile soak (sha256:...)
//! claims qualified, soak 604800s, 4 ring(s)
//! change scope: image, container, and 3 package cell(s) affected
//! override: none
//! gates:
//!   [x] build build-integrity (blocking)
//!   [ ] staging staging-delivery (blocking)
//! reviews:
//!   [ ] staging: 0 of 1
//! fitness:
//!   [x] storage-restore: 3d 4h old, max 14d 0h; bindings match
//!   [!] key-rotation: 120d 0h old, max 90d 0h; bindings match
//!   [ ] hub-restore: no attestation
//! surface metadata:
//!   [ ] release record
//!   [ ] TUF metadata
//!   [ ] timestamp
//!   [ ] composed surface
//!   [ ] timestamp published
//! rings:
//!   [ ] ring 1: 4 partitions, observe 86400s: pending
//! completion approvals:
//!   [ ] 0 of 2
//! Next: qualify-run production/stable staging (collect)
//! ```
//!
//! `[x]` is satisfied, `[ ]` missing, `[!]` expired or no longer matching.
//! Nothing is written.

use std::time::{Duration, SystemTime};

use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_release_format::canonical;
use aos_release_format::evidence::{Outcome, QualificationReport};
use aos_release_format::fitness::signer_roster_digest;
use aos_release_format::plan::{PlannedDestination, SurfaceRole};
use aos_release_format::qualification::{
    ClaimSelection, QualificationContract, QualificationPhase,
};
use aos_release_format::release_tests::ReleaseTest;
use aos_release_format::state::ReleaseState;
use serde::Serialize;

use super::super::capture;
use super::fitness::{self, KindStatus, format_age};
use super::planner::{
    self, DestinationFacts, Next, Options, PhaseFacts, SurfaceMetadataFacts,
    TIMESTAMP_RENEWAL_MARGIN, format_time,
};
use super::workdir::{Phase, WorkDir};
use super::{Session, observe};
use crate::options::ReleaseExplainArgs;

/// Status marker of one obligation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Mark {
    /// The obligation is met.
    Satisfied,
    /// The obligation is not met yet.
    Missing,
    /// Evidence exists but is too old or no longer matches.
    Expired,
}

impl Mark {
    const fn glyph(self) -> &'static str {
        match self {
            Self::Satisfied => "[x]",
            Self::Missing => "[ ]",
            Self::Expired => "[!]",
        }
    }
}

/// One expanded qualification case and its observed status at a hold point.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) struct CaseExplanation {
    /// Obligation status marker.
    pub(super) mark: Mark,
    /// Hold point label (for example `staging`, `rollout ring 1`, `complete`).
    pub(super) phase: String,
    /// Unique case identifier within the phase.
    pub(super) case_id: String,
    /// Shared requirement identifier.
    pub(super) requirement_id: String,
    /// Target platform, when platform-specific.
    pub(super) platform: Option<String>,
    /// Current evaluation status (for example `passed (signed)` or `not yet evaluated`).
    pub(super) status: String,
}

/// Everything `explain` prints for one destination.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Explanation {
    /// Destination name.
    pub(super) destination: String,
    /// Profile name and digest.
    pub(super) profile: (String, String),
    /// Claim selection, soak in force, and ring count line.
    pub(super) obligations: String,
    /// Change scope summary.
    pub(super) change_scope: String,
    /// Override in force, if any.
    pub(super) override_in_force: Option<String>,
    /// Gates as (mark, phase, policy id, blocking).
    pub(super) gates: Vec<(Mark, String, String, bool)>,
    /// Whether the finalized manifest was available to expand qualification cases.
    pub(super) manifest_available: bool,
    /// Applicable qualification cases across phases and their current results.
    pub(super) cases: Vec<CaseExplanation>,
    /// Reviews per hold point as (mark, phase, present, required).
    pub(super) reviews: Vec<(Mark, String, u16, u16)>,
    /// Fitness kinds as (mark, detail).
    pub(super) fitness: Vec<(Mark, String)>,
    /// Surface metadata the publication carries as (mark, detail); empty when
    /// the destination reuses its surface's publication.
    pub(super) surface_metadata: Vec<(Mark, String)>,
    /// Rings as (mark, detail).
    pub(super) rings: Vec<(Mark, String)>,
    /// Completion approvals as (mark, present, required), for qualified profiles.
    pub(super) completion: Option<(Mark, u16, u16)>,
    /// The first unmet condition: the planner's next line.
    pub(super) next: String,
}

/// Prints the destination's obligations with their status.
///
/// # Errors
/// Returns an error for an unknown destination or unreadable release state.
pub(super) fn run(args: &ReleaseExplainArgs, printer: &Printer) -> Result<()> {
    let session = Session::open_read_only(args.config.as_deref(), args.work.as_deref())?;
    let destination = session.destination(&args.to)?;
    let observation = observe::release(&session)?;
    let facts = observe::destination(&session, &observation, destination)?;
    let now = SystemTime::now();
    let fitness = fitness_statuses(&session, destination, now)?;
    let next = match planner::next(
        &observation.release,
        &facts,
        &Options {
            accept_transaction: false,
            ring_limit: None,
            allow_uploaded_candidate: false,
            now,
        },
    )? {
        Next::Run(step) => format!("Next: {}", step.describe(&destination.name)),
        Next::Wait(instruction) => format!("Waiting: {instruction}"),
        Next::Done(message) => format!("Done: {message}"),
    };
    let explanation = explain(
        &session,
        &observation,
        destination,
        &facts,
        &fitness,
        next,
        now,
    )?;
    if printer.json_if_active(&explanation_json(&session.plan.release_id, &explanation)) {
        return Ok(());
    }
    for line in render(&explanation) {
        printer.plain(&line);
    }
    Ok(())
}

/// Encodes one explanation as stable JSON for `--json`.
fn explanation_json(release_id: &str, explanation: &Explanation) -> serde_json::Value {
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

/// Builds the explanation from observed facts.
fn explain(
    session: &Session,
    observation: &observe::Observation,
    destination: &PlannedDestination,
    facts: &DestinationFacts,
    fitness: &[KindStatus],
    next: String,
    now: SystemTime,
) -> Result<Explanation> {
    let plan = &session.plan;
    let contract = &plan.qualification;
    let profile = contract.profile(&destination.profile)?;
    let overridden = plan
        .profile_overrides
        .iter()
        .find(|reference| reference.destination == destination.name);
    let effective = if overridden.is_some() {
        " (override)"
    } else {
        ""
    };

    let finalized = matches!(observation.release.global, Some(ReleaseState::Finalized));
    let gates = destination
        .gates
        .iter()
        .map(|gate| {
            let phase = gate_phase(contract, &gate.policy_id);
            let mark = if phase_satisfied(phase, facts, finalized) {
                Mark::Satisfied
            } else {
                Mark::Missing
            };
            (
                mark,
                phase.map_or_else(
                    || "unknown".to_owned(),
                    |phase| format!("{phase:?}").to_lowercase(),
                ),
                gate.policy_id.clone(),
                gate.blocking,
            )
        })
        .collect();
    let reviews = facts
        .phases
        .iter()
        .filter(|(phase, phase_facts)| phase_facts.has_cases || **phase == Phase::Staging)
        .map(|(phase, phase_facts)| {
            let mark =
                if phase_facts.signed || phase_facts.accepted_reviews >= facts.review_threshold {
                    Mark::Satisfied
                } else {
                    Mark::Missing
                };
            (
                mark,
                phase.to_string(),
                phase_facts.accepted_reviews,
                facts.review_threshold,
            )
        })
        .collect();
    let fitness = fitness
        .iter()
        .filter(|status| profile.fitness.contains_key(&status.kind))
        .map(|status| fitness_line(status, &profile.name))
        .collect();
    let rings = ring_lines(destination, facts, now);
    let surface_metadata = facts
        .surface_metadata
        .as_ref()
        .map(|metadata| surface_metadata_lines(metadata, now))
        .unwrap_or_default();
    let (manifest_available, cases) = expand_cases(session, observation, destination, facts)?;

    Ok(Explanation {
        destination: destination.name.clone(),
        profile: (profile.name.clone(), destination.profile_digest.to_string()),
        obligations: format!(
            "claims {}, soak {}s{effective}, {} ring(s){effective}, reviews {} per report",
            claim_label(profile.claims),
            destination.soak_seconds,
            destination.rings.len(),
            facts.review_threshold
        ),
        change_scope: plan.change_scope.as_ref().map_or_else(
            || "not recorded".to_owned(),
            |scope| {
                format!(
                    "image {}, container {}, {} package cell(s) affected ({})",
                    affected(scope.image_affecting),
                    affected(scope.container_affecting),
                    scope.changed_package_cells.len(),
                    scope.reason
                )
            },
        ),
        override_in_force: overridden.map(|reference| reference.override_digest.to_string()),
        gates,
        manifest_available,
        cases,
        reviews,
        fitness,
        surface_metadata,
        rings,
        completion: facts.requires_completion.then(|| {
            let mark = if facts.state == Some(ReleaseState::Complete)
                || facts.completion_approvals >= facts.completion_threshold
            {
                Mark::Satisfied
            } else {
                Mark::Missing
            };
            (mark, facts.completion_approvals, facts.completion_threshold)
        }),
        next,
    })
}

/// Expands applicable qualification cases for every hold point of `destination`
/// using the frozen plan and manifest, pairing each case with its observed
/// result from any prepared or signed qualification report.
fn expand_cases(
    session: &Session,
    observation: &observe::Observation,
    destination: &PlannedDestination,
    facts: &DestinationFacts,
) -> Result<(bool, Vec<CaseExplanation>)> {
    let Some(manifest) = &observation.manifest else {
        return Ok((false, Vec::new()));
    };
    let mut expanded = Vec::new();
    for (phase, phase_facts) in &facts.phases {
        let cases = aos_release_format::release_tests::cases(
            &session.plan,
            &manifest.payload,
            Some(&destination.name),
            phase.qualification_phase(),
        )?;
        if cases.is_empty() {
            continue;
        }
        let report = load_phase_report(&session.work, &destination.name, *phase, *phase_facts)?;
        for case in cases {
            let (mark, status) = assess_case(&case, report.as_ref(), *phase_facts)?;
            expanded.push(CaseExplanation {
                mark,
                phase: phase.to_string(),
                case_id: case.id,
                requirement_id: case.requirement_id,
                platform: case.platform.map(|platform| platform.to_string()),
                status,
            });
        }
    }
    Ok((true, expanded))
}

/// Loads the signed or prepared qualification report for one phase, if present.
fn load_phase_report(
    work: &WorkDir,
    destination: &str,
    phase: Phase,
    phase_facts: PhaseFacts,
) -> Result<Option<(QualificationReport, bool)>> {
    let dir = work.phase(destination, phase);
    let candidates = [
        (dir.join("signed/qualification-report.json"), true),
        (dir.join("prepared/qualification-report.json"), false),
    ];
    for (path, is_signed) in candidates {
        if !path.is_file() {
            continue;
        }
        if let Ok(bytes) = capture::control_file(&path, "qualification report")
            && let Ok(report) =
                canonical::from_slice::<QualificationReport>(&bytes, "qualification report")
        {
            return Ok(Some((report, is_signed && phase_facts.signed)));
        }
    }
    Ok(None)
}

/// Computes the mark and status label of one case against an optional phase report.
fn assess_case(
    case: &ReleaseTest,
    report: Option<&(QualificationReport, bool)>,
    phase_facts: PhaseFacts,
) -> Result<(Mark, String)> {
    let Some((report, is_signed)) = report else {
        return Ok((Mark::Missing, "not yet evaluated".to_owned()));
    };
    let digest = case.digest()?;
    let matched = report.evidence.iter().find(|entry| {
        entry
            .qualification
            .as_ref()
            .is_some_and(|obs| obs.case_digest == digest)
            || (entry.policy_id == case.requirement_id
                && entry.platform == case.platform
                && entry.subjects == case.subjects)
    });
    match matched {
        Some(entry) if entry.result == Outcome::Passed => {
            if *is_signed {
                if phase_facts.stale {
                    Ok((
                        Mark::Expired,
                        "passed (stale, will be recollected)".to_owned(),
                    ))
                } else {
                    Ok((Mark::Satisfied, "passed (signed)".to_owned()))
                }
            } else if phase_facts.rejected {
                Ok((Mark::Expired, "passed (rejected in review)".to_owned()))
            } else {
                Ok((
                    Mark::Missing,
                    "passed (prepared, awaiting review)".to_owned(),
                ))
            }
        }
        Some(_) => Ok((Mark::Expired, "failed".to_owned())),
        None => Ok((Mark::Missing, "not yet evaluated".to_owned())),
    }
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
fn surface_metadata_lines(metadata: &SurfaceMetadataFacts, now: SystemTime) -> Vec<(Mark, String)> {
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

/// Returns the fitness status of every kind against the destination's live identities.
fn fitness_statuses(
    session: &Session,
    destination: &PlannedDestination,
    now: SystemTime,
) -> Result<Vec<KindStatus>> {
    let plan = &session.plan;
    let profile = plan.qualification.profile(&destination.profile)?;
    if profile.fitness.is_empty() {
        return Ok(Vec::new());
    }
    let live = fitness::live_bindings(
        &session.config,
        destination.surface,
        signer_roster_digest(plan)?,
    )?;
    let attestations = fitness::load_attestations(
        &session.config.fitness_root,
        &fitness::planned_evidence_keys(plan)?,
        &fitness::trusted_keys(&session.config)?,
    )?;
    plan.qualification
        .fitness
        .iter()
        .filter(|kind| profile.fitness.contains_key(&kind.kind))
        .map(|kind| {
            fitness::kind_status(
                &plan.qualification,
                std::slice::from_ref(destination),
                kind,
                &attestations,
                &live,
                now,
            )
        })
        .collect()
}

/// Renders one fitness kind for one profile.
fn fitness_line(status: &KindStatus, profile: &str) -> (Mark, String) {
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
fn ring_lines(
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

/// Maps a gate policy id to the hold point of its requirement or claim.
fn gate_phase(contract: &QualificationContract, policy_id: &str) -> Option<QualificationPhase> {
    contract
        .requirements
        .iter()
        .find(|requirement| {
            contract
                .requirement_gate(requirement)
                .is_ok_and(|gate| gate.policy_id == policy_id)
        })
        .map(|requirement| requirement.phase)
        .or_else(|| {
            contract
                .claims
                .iter()
                .find(|claim| {
                    contract
                        .claim_gate(claim)
                        .is_ok_and(|gate| gate.policy_id == policy_id)
                })
                .map(|claim| claim.phase)
        })
}

/// Returns whether the evidence for a hold point has been admitted.
fn phase_satisfied(
    phase: Option<QualificationPhase>,
    facts: &DestinationFacts,
    finalized: bool,
) -> bool {
    let complete = facts.state == Some(ReleaseState::Complete);
    match phase {
        Some(QualificationPhase::Build) => finalized,
        Some(QualificationPhase::Staging) => match facts.surface {
            SurfaceRole::Production => facts
                .phases
                .get(&Phase::Staging)
                .is_some_and(|phase| phase.signed),
            SurfaceRole::Staging => facts.state.is_some(),
        },
        Some(QualificationPhase::Rollout) => {
            complete || facts.advanced.len() == facts.ring_observations.len()
        }
        Some(QualificationPhase::Complete) => {
            complete
                || facts
                    .phases
                    .get(&Phase::Complete)
                    .is_some_and(|phase| phase.signed)
        }
        None => false,
    }
}

fn claim_label(claims: ClaimSelection) -> &'static str {
    match claims {
        ClaimSelection::None => "none",
        ClaimSelection::Functional => "functional",
        ClaimSelection::Qualified => "qualified",
    }
}

const fn affected(value: bool) -> &'static str {
    if value { "affected" } else { "unaffected" }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explanation_renders_every_obligation_with_markers() {
        let explanation = Explanation {
            destination: "production/stable".to_owned(),
            profile: ("soak".to_owned(), "sha256:abc".to_owned()),
            obligations: "claims qualified, soak 86400s (override), 2 ring(s) (override), reviews 1 per report".to_owned(),
            change_scope: "image affected, container affected, 0 package cell(s) affected (no predecessor)".to_owned(),
            override_in_force: Some("sha256:override".to_owned()),
            gates: vec![
                (Mark::Satisfied, "build".to_owned(), "build-integrity".to_owned(), true),
                (Mark::Missing, "complete".to_owned(), "rollout-observation".to_owned(), true),
            ],
            manifest_available: true,
            cases: vec![
                CaseExplanation {
                    mark: Mark::Satisfied,
                    phase: "staging".to_owned(),
                    case_id: "install-x86_64".to_owned(),
                    requirement_id: "install-boot".to_owned(),
                    platform: Some("x86_64-linux".to_owned()),
                    status: "passed (signed)".to_owned(),
                },
                CaseExplanation {
                    mark: Mark::Missing,
                    phase: "complete".to_owned(),
                    case_id: "soak-check".to_owned(),
                    requirement_id: "rollout-observation".to_owned(),
                    platform: None,
                    status: "not yet evaluated".to_owned(),
                },
            ],
            reviews: vec![(Mark::Missing, "staging".to_owned(), 0, 1)],
            fitness: vec![
                (Mark::Satisfied, "storage-restore: 3d 0h old, max 14d 0h; bindings match".to_owned()),
                (Mark::Expired, "key-rotation: 120d 0h old, max 90d 0h; bindings match".to_owned()),
                (Mark::Missing, "hub-restore: no attestation, max 90d 0h".to_owned()),
            ],
            surface_metadata: surface_metadata_lines(
                &SurfaceMetadataFacts {
                    record_required: true,
                    record: true,
                    ..SurfaceMetadataFacts::default()
                },
                SystemTime::UNIX_EPOCH,
            ),
            rings: vec![(Mark::Missing, "ring 1: 128 partitions, observe 3600s: pending".to_owned())],
            completion: Some((Mark::Missing, 0, 2)),
            next: "Waiting: 1 reviewer signature(s) needed".to_owned(),
        };
        let lines = render(&explanation);
        assert_eq!(lines[0], "production/stable: profile soak (sha256:abc)");
        assert!(lines.contains(&"override: sha256:override".to_owned()));
        assert!(lines.contains(&"  [x] build build-integrity (blocking)".to_owned()));
        assert!(lines.contains(&"  [ ] complete rollout-observation (blocking)".to_owned()));
        assert!(
            lines.contains(
                &"  [x] staging install-x86_64 [x86_64-linux] (install-boot): passed (signed)"
                    .to_owned()
            )
        );
        assert!(lines.contains(
            &"  [ ] complete soak-check (rollout-observation): not yet evaluated".to_owned()
        ));
        let json = explanation_json("release-1", &explanation);
        assert_eq!(json["schema_version"], "aos.release.porcelain-explain/v1");
        assert_eq!(json["cases"].as_array().map(Vec::len), Some(2));
        assert!(lines.contains(&"  [ ] staging: 0 of 1".to_owned()));
        assert!(
            lines.contains(
                &"  [!] key-rotation: 120d 0h old, max 90d 0h; bindings match".to_owned()
            )
        );
        assert!(lines.contains(&"  [ ] 0 of 2".to_owned()));
        assert!(lines.contains(&"  [x] release record".to_owned()));
        assert!(lines.contains(&"  [ ] TUF metadata".to_owned()));
        assert!(lines.contains(&"  [ ] timestamp published".to_owned()));
        assert_eq!(
            lines.last().map(String::as_str),
            Some("Waiting: 1 reviewer signature(s) needed")
        );
    }

    #[test]
    fn staging_explanations_have_no_reviews_or_fitness() {
        let explanation = Explanation {
            destination: "staging/edge".to_owned(),
            profile: ("build".to_owned(), "sha256:def".to_owned()),
            obligations: "claims none, soak 0s, 1 ring(s), reviews 0 per report".to_owned(),
            change_scope: "not recorded".to_owned(),
            override_in_force: None,
            gates: Vec::new(),
            manifest_available: true,
            cases: Vec::new(),
            reviews: Vec::new(),
            fitness: Vec::new(),
            surface_metadata: Vec::new(),
            rings: vec![(
                Mark::Satisfied,
                "ring 1: 256 partitions, observe 0s: advanced".to_owned(),
            )],
            completion: None,
            next: "Done: staging/edge is complete".to_owned(),
        };
        let lines = render(&explanation);
        assert!(lines.contains(&"override: none".to_owned()));
        assert_eq!(
            lines
                .iter()
                .filter(|line| line.as_str() == "  none required")
                .count(),
            2
        );
        assert!(!lines.iter().any(|line| line == "completion approvals:"));
    }

    #[test]
    fn surface_metadata_marks_missing_configuration_and_expiring_timestamps() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_790_000_000);
        let lines = surface_metadata_lines(
            &SurfaceMetadataFacts {
                tuf: true,
                timestamp_expires: Some(now + Duration::from_secs(600)),
                missing_config: Some("[tuf] (root)".to_owned()),
                ..SurfaceMetadataFacts::default()
            },
            now,
        );
        assert_eq!(
            lines[0],
            (
                Mark::Missing,
                "configuration: [tuf] (root) is missing".to_owned()
            )
        );
        assert!(lines.iter().any(
            |(mark, detail)| *mark == Mark::Expired && detail.ends_with("will be signed again")
        ));
        assert!(!lines.iter().any(|(_, detail)| detail == "release record"));
    }
}
