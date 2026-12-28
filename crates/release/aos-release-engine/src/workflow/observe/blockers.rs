//! Prerequisite blockers observed before a destination can publish or advance.

use std::path::Path;

use anyhow::{Result, bail};
use aos_release_format::canonical;
use aos_release_format::plan::{PlannedDestination, SurfaceRole};

use crate::bootstrap::{BOOTSTRAP_EVIDENCE, BOOTSTRAP_EVIDENCE_FILE, BootstrapEvidence};
use crate::capture;
use crate::fitness_gate;
use crate::verify;

use super::super::{Session, keys};
use super::Observation;

/// Returns the bootstrap instruction while an unbootstrapped first release's
/// base is missing.
///
/// When `session.plan.registry_base_generation > 0`, the surface already held
/// a bootstrapped zero-release base at plan time (and `publish_surface` still
/// compare-and-swaps against `plan.registry_base_commit`), so no
/// `step bootstrap` evidence is required.
///
/// Otherwise (`registry_base_generation == 0`), `step bootstrap` installs its
/// output directory atomically, and only after the surface accepted the
/// parentless base publication and it was read back in full, so a complete
/// `bootstrap/<role>/` naming the planned base commit is the observation. The
/// publication leaf still refuses a surface without a compare-and-swap parent,
/// whatever this directory holds.
///
/// # Errors
/// Returns an error for a bootstrap directory without evidence, or evidence
/// for another environment or base commit.
pub(super) fn bootstrap_blocker(session: &Session, role: SurfaceRole) -> Result<Option<String>> {
    if !session.first_release || session.plan.registry_base_generation > 0 {
        return Ok(None);
    }
    let directory = session.work.bootstrap(role);
    let path = directory.join(BOOTSTRAP_EVIDENCE_FILE);
    if !path.is_file() {
        if directory.exists() {
            bail!(
                "{} exists without {BOOTSTRAP_EVIDENCE_FILE}; it is not step bootstrap output",
                directory.display()
            );
        }
        return Ok(Some(bootstrap_instruction(session, role, &directory)));
    }

    let evidence: BootstrapEvidence = canonical::from_slice(
        &capture::control_file(&path, "registry bootstrap evidence")?,
        "registry bootstrap evidence",
    )?;
    if evidence.schema_version != BOOTSTRAP_EVIDENCE
        || evidence.environment != role.as_str()
        || evidence.default_commit != session.plan.registry_base_commit
    {
        bail!(
            "{} records a bootstrap of another surface or base than the plan's {} base {}",
            path.display(),
            role,
            session.plan.registry_base_commit
        );
    }
    Ok(None)
}

/// Renders the `step bootstrap` invocation a first release waits for.
fn bootstrap_instruction(session: &Session, role: SurfaceRole, output: &Path) -> String {
    format!(
        "this first release's base {} is not installed on the {role} surface: sign \
         registry-bootstrap intents for {} and run aos maintain release step bootstrap \
         --plan {} --environment {role} --registry-surface <base surface> \
         --signed-intent <intent> --approval-key <KEY_ID=PATH> --config {} --output {}, \
         then rerun advance",
        session.plan.registry_base_commit,
        session.work.plan().display(),
        session.work.plan().display(),
        session.config_path.display(),
        output.display()
    )
}

/// Returns the `after` instruction for an unpublished destination, if blocked.
pub(super) fn after_blocker(
    session: &Session,
    observation: &Observation,
    destination: &PlannedDestination,
) -> Result<Option<String>> {
    let plan = &session.plan;
    let tier = plan.registry_tier()?;
    let cell =
        plan.qualification
            .destination(tier, destination.surface, destination.channel_kind()?)?;
    let summary = observation
        .journal
        .as_ref()
        .map(|(_, journal)| &journal.summary);
    for role in &cell.after {
        if summary.is_some_and(|summary| summary.surface_holds_publication(*role)) {
            continue;
        }
        // Prefer the same channel on the prerequisite surface.
        let suggestion = plan
            .destinations
            .iter()
            .filter(|candidate| candidate.surface == *role)
            .min_by_key(|candidate| candidate.channel != destination.channel)
            .map_or_else(
                || format!("a {role} destination"),
                |candidate| format!("aos maintain release advance --to {}", candidate.name),
            );
        return Ok(Some(format!(
            "{} follows a {role} publication; publish it first with {suggestion}",
            destination.name
        )));
    }
    Ok(None)
}

/// Returns why the destination's demanded fitness is unmet, if it is.
pub(super) fn fitness_blocker(
    session: &Session,
    destination: &PlannedDestination,
) -> Option<String> {
    let check = || -> Result<()> {
        let keys = verify::load_trusted_keys(&keys::trusted(&session.config)?)?;
        fitness_gate::require_fitness(
            &session.plan,
            destination,
            &crate::options::ReleaseFitnessInputArgs::default(),
            Some(&session.config_path),
            &keys,
        )
    };
    check().err().map(|error| format!("{error:#}"))
}
