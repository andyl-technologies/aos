//! Qualification case expansion and phase-report assessment for `explain`.

use anyhow::Result;
use aos_release_format::canonical;
use aos_release_format::evidence::{Outcome, QualificationReport};
use aos_release_format::plan::PlannedDestination;
use aos_release_format::release_tests::ReleaseTest;

use crate::capture;
use crate::workflow::planner::{DestinationFacts, PhaseFacts};
use crate::workflow::workdir::{Phase, WorkDir};
use crate::workflow::{Session, observe};

use super::{CaseExplanation, Mark};

/// Expands applicable qualification cases for every hold point of `destination`
/// using the frozen plan and manifest, pairing each case with its observed
/// result from any prepared or signed qualification report.
pub(super) fn expand_cases(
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
