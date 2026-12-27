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

mod cases;
mod render;
#[cfg(test)]
mod tests;

use std::time::SystemTime;

use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_release_format::fitness::signer_roster_digest;
use aos_release_format::plan::PlannedDestination;
use aos_release_format::qualification::{
    ClaimSelection, QualificationContract, QualificationPhase,
};
use aos_release_format::state::ReleaseState;
use serde::Serialize;

use super::fitness::{self, KindStatus};
use super::planner::{self, DestinationFacts, Next, Options};
use super::workdir::Phase;
use super::{Session, observe};
use crate::options::ReleaseExplainArgs;

use self::cases::expand_cases;
use self::render::{explanation_json, fitness_line, ring_lines, surface_metadata_lines};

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
    pub(super) const fn glyph(self) -> &'static str {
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
    for line in render::render(&explanation) {
        printer.plain(&line);
    }
    Ok(())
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
        Some(QualificationPhase::Staging) => {
            if facts.requires_staging {
                facts
                    .phases
                    .get(&Phase::Staging)
                    .is_some_and(|phase| phase.signed)
            } else {
                facts.state.is_some()
            }
        }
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
