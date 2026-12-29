//! Planner facts gathered from the journal and the work directory.
//!
//! Observation is read-only and offline. Signed files the driver will later
//! hand to a leaf command (reviews, completion approvals, channel receipts)
//! are verified here against the configured keys, so the planner counts only
//! evidence the leaf would accept; the leaf verifies everything again.

mod blockers;
mod evidence;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::{Context as _, Result, bail};
use aos_registry_format::staging::{StageRecord, StageState};
use aos_release_format::digest::Sha256Digest;
use aos_release_format::manifest::ManifestEnvelopeV1;
use aos_release_format::plan::PlannedDestination;
use aos_release_format::platform::MatrixCell;
use aos_release_format::qualification::{ClaimSelection, TargetKind};
use aos_release_format::signing::SignerRole;
use aos_release_format::state::ReleaseState;

use super::super::capture;
use super::super::journal::Journal;
use super::super::surface::key_map;
use super::Session;
use super::keys;
use super::planner::{
    ContainerFact, DestinationFacts, ImageFact, Output, PhaseFacts, ReleaseFacts, UploadedCandidate,
};
use super::workdir::{Phase, WorkDir};

use self::blockers::{after_blocker, bootstrap_blocker, fitness_blocker};
pub(super) use self::evidence::{
    admission_journal, read_admission, ring_receipts, tally_completions, tally_reviews,
};
use self::evidence::{advanced_rings, published_at};

/// Release-wide observations shared by every destination.
pub(super) struct Observation {
    /// Newest verified journal and its work path.
    pub(super) journal: Option<(PathBuf, Journal)>,
    /// Signed manifest envelope, once the bundle is finalized.
    pub(super) manifest: Option<ManifestEnvelopeV1>,
    /// Planner facts.
    pub(super) release: ReleaseFacts,
    /// Release-evidence keys trusted for reviews and approvals.
    pub(super) evidence_keys: BTreeMap<String, [u8; 32]>,
}

impl Observation {
    /// Returns the replayed state of a destination.
    pub(super) fn state_of(&self, destination: &str) -> Option<ReleaseState> {
        self.journal
            .as_ref()
            .and_then(|(_, journal)| journal.summary.state_of(destination))
    }

    /// Returns the newest journal, which every post-build step requires.
    ///
    /// # Errors
    /// Returns an error before the build journal exists.
    pub(super) fn require_journal(&self) -> Result<&(PathBuf, Journal)> {
        self.journal
            .as_ref()
            .context("the release has no journal yet; run aos maintain release advance")
    }
}

/// Observes the release-wide facts of a session.
///
/// # Errors
/// Returns an error for an invalid or diverging journal, an inconsistent
/// output, or unreadable configured keys.
pub(super) fn release(session: &Session) -> Result<Observation> {
    let work = &session.work;
    let plan = &session.plan;
    let journal = work.latest_journal(plan)?;
    let manifest = session.manifest()?;

    let mut images = Vec::new();
    for image in &plan.images {
        for cell in &image.platforms {
            if !matches!(cell.decision, MatrixCell::Artifact { .. }) {
                continue;
            }
            let path = work.image_work(cell.platform, &image.system_variant);
            let output = if path.join("finalized/finalized-image-set.json").is_file() {
                Output::Complete
            } else {
                Output::Absent
            };
            images.push(ImageFact {
                system_variant: image.system_variant.clone(),
                platform: cell.platform,
                output,
            });
        }
    }

    let registry_prepared = work.transaction().is_file();
    if !registry_prepared && work.registry().exists() {
        bail!(
            "registry/prepared exists without registry/transaction.json; retain it elsewhere, \
             remove it from the work directory, and rerun"
        );
    }
    let multiparty = session.config.effective_signing_mode()
        == aos_release_coordinator::config::SigningMode::Multiparty;
    let finalize_signing = super::sign::signing_facts(
        &session.config,
        &work.finalized_signing(),
        aos_release_format::multiparty::ThresholdArtifactKind::ReleaseManifest,
        evidence_threshold(session),
        multiparty,
    )?;

    let mut containers = Vec::new();
    for container in &plan.containers {
        let finalized_release = work
            .container_finalized(&container.repository, &container.image)
            .join("container-release.json");
        let output = if finalized_release.is_file() {
            Output::Complete
        } else {
            Output::Absent
        };
        containers.push(ContainerFact {
            repository: container.repository.clone(),
            image: container.image.clone(),
            output,
        });
    }

    let contract = &plan.qualification;
    let container_required = plan.containers.is_empty()
        && !plan.images.is_empty()
        && contract
            .targets
            .iter()
            .any(|target| target.kind == TargetKind::Container && target.required);
    let container_input = work.container().is_dir();
    let container_auto_signable =
        container_required && !container_input && has_container_signer(&session.config, plan);
    let release = ReleaseFacts {
        global: journal.as_ref().map(|(_, journal)| journal.summary.global),
        images,
        containers,
        container_required,
        container_input,
        container_auto_signable,
        source_registry_input: work.source_registry().is_dir(),
        registry_prepared,
        transaction_review_required: plan.destinations.iter().any(|destination| {
            contract
                .profile(&destination.profile)
                .is_ok_and(|profile| profile.review_registry_transaction)
        }),
        transaction_accepted: work.transaction_acceptance().is_file(),
        registry_finalized: work.registry_result().is_file(),
        cache: work.cache().is_dir(),
        advisory_input: work.advisory_disposition().is_file(),
        assembled: work
            .assembled()
            .join("release-manifest-payload.json")
            .is_file(),
        finalize_signing,
        verified: work.verification().is_file(),
    };

    let mut specs = keys::trusted(&session.config)?;
    if let Ok(evidence) = keys::role_specs(&session.config, SignerRole::ReleaseEvidence) {
        specs.extend(evidence);
    }
    specs.sort();
    specs.dedup();
    Ok(Observation {
        journal,
        manifest,
        release,
        evidence_keys: key_map(&specs)?,
    })
}

/// Observes one destination's facts.
///
/// # Errors
/// Returns an error for an unknown profile, a journal that records a ring
/// whose receipt is missing, or unreadable evidence.
pub(super) fn destination(
    session: &Session,
    observation: &Observation,
    destination: &PlannedDestination,
) -> Result<DestinationFacts> {
    let plan = &session.plan;
    let work = &session.work;
    let name = destination.name.as_str();
    let profile = plan.qualification.profile(&destination.profile)?;
    let state = observation.state_of(name);
    let requires_completion = profile.claims == ClaimSelection::Qualified;

    let requires_staging = plan.destination_requires_staging(destination)?;
    let mut phases = BTreeMap::new();
    let mut hold_points = Vec::new();
    if requires_staging {
        hold_points.push(Phase::Staging);
    }
    for ring in 1..=destination.rings.len() {
        hold_points.push(Phase::Rollout(u16::try_from(ring)?));
    }
    if requires_completion {
        hold_points.push(Phase::Complete);
    }
    let (advanced, published_at) = match &observation.journal {
        Some((_, journal)) => (
            advanced_rings(work, journal, name)?,
            published_at(journal, name)?,
        ),
        None => (Vec::new(), None),
    };
    let journal_digest = observation
        .journal
        .as_ref()
        .map(|(_, journal)| Sha256Digest::of_bytes(&journal.bytes));
    let plan_digest = Sha256Digest::of_bytes(&session.plan_bytes);
    for phase in hold_points {
        let has_cases = match &observation.manifest {
            Some(manifest) => !aos_release_format::release_tests::cases(
                plan,
                &manifest.payload,
                Some(name),
                phase.qualification_phase(),
            )?
            .is_empty(),
            None => false,
        };
        let tally = tally_reviews(work, plan_digest, name, phase, &observation.evidence_keys)?;
        let signed_directory = work.phase(name, phase).join("signed");
        let signed = signed_directory.join("signed-qualification.json").is_file();
        // A rollout or completion admission binds the exact journal it was
        // signed over; once another step appends, it can no longer be used.
        let pending = match phase {
            Phase::Staging => false,
            Phase::Rollout(ring) => !advanced.iter().any(|done| done.ring == ring),
            Phase::Complete => state != Some(ReleaseState::Complete),
        };
        let stale = signed && pending && admission_journal(&signed_directory)? != journal_digest;
        phases.insert(
            phase,
            PhaseFacts {
                has_cases,
                prepared: tally.report_digest.is_some(),
                accepted_reviews: u16::try_from(tally.accepted.len())?,
                rejected: !tally.rejected.is_empty(),
                signed,
                stale,
            },
        );
    }

    let needs_gate = matches!(
        state,
        None | Some(ReleaseState::Published | ReleaseState::Rolling)
    );
    let completion_approvals = match (&observation.journal, state) {
        (Some((_, journal)), Some(ReleaseState::Rolling)) => {
            let head = journal
                .entries
                .last()
                .context("release journal is empty")?
                .digest()?;
            u16::try_from(tally_completions(work, name, head, &observation.evidence_keys)?.len())?
        }
        _ => 0,
    };

    let uploaded_candidate = if state.is_none() {
        observe_uploaded_candidate(work, name)
    } else {
        None
    };

    let halt_blocker = observe_halt_blocker(work, name)?;

    Ok(DestinationFacts {
        name: name.to_owned(),
        surface: destination.surface,
        requires_staging,
        state,
        halt_blocker,
        uploaded_candidate,
        after_blocker: match state {
            None => after_blocker(session, observation, destination)?,
            Some(_) => None,
        },
        bootstrap_blocker: match state {
            None => bootstrap_blocker(session, destination.surface)?,
            Some(_) => None,
        },
        fitness_blocker: if needs_gate {
            fitness_blocker(session, destination)
        } else {
            None
        },
        surface_metadata: super::surface_metadata::facts(session, observation, destination)?,
        review_threshold: profile.review_threshold,
        phases,
        ring_observations: destination
            .rings
            .iter()
            .map(|ring| ring.observe_seconds)
            .collect(),
        advanced,
        published_at,
        soak_seconds: destination.soak_seconds,
        requires_completion,
        completion_threshold: evidence_threshold(session),
        completion_approvals,
    })
}

/// Returns an active uploaded candidate under `publish/<slug>/uploaded/`, or
/// `None` when none exists or the candidate was explicitly discarded.
pub(super) fn observe_uploaded_candidate(
    work: &WorkDir,
    destination: &str,
) -> Option<UploadedCandidate> {
    let dir = work.staged_upload(destination);
    if !dir.exists() {
        return None;
    }
    let stage_path = dir.join("stage.json");
    if !stage_path.is_file() {
        return Some(UploadedCandidate {
            revision: None,
            diagnostic: Some("missing stage.json".to_owned()),
        });
    }
    match capture::control_file(&stage_path, "candidate stage record").and_then(|bytes| {
        serde_json::from_slice::<StageRecord>(&bytes).context("decoding candidate stage record")
    }) {
        Ok(record) if record.state == StageState::Discarded => None,
        Ok(record) => Some(UploadedCandidate {
            revision: Some(record.revision.revision),
            diagnostic: None,
        }),
        Err(error) => Some(UploadedCandidate {
            revision: None,
            diagnostic: Some(format!("{error:#}")),
        }),
    }
}

/// Returns an active rollout halt reason for `destination` from
/// `<work>/state.sqlite` (falling back to `channels/<slug>/halt-*.json` as
/// defense-in-depth).
fn observe_halt_blocker(work: &WorkDir, destination: &str) -> Result<Option<String>> {
    if let Some(db) = super::state_db::StateDb::open_read_only(&work.state_db())?
        && let Some(halt) = db.active_halt(destination)?
    {
        return Ok(Some(format!(
            "{} (halted by {} at {})",
            halt.reason, halt.operator_identity, halt.recorded_at
        )));
    }
    let halt_files = files_matching(&work.channels(destination), "halt-", ".json")?;
    if let Some(latest) = halt_files.last() {
        let bytes = capture::control_file(latest, "rollout halt record")?;
        let value: serde_json::Value =
            aos_release_format::canonical::from_slice(&bytes, "rollout halt record")?;
        let reason = value
            .get("reason")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("rollout halted");
        let operator = value
            .get("operator_identity")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("operator");
        let at = value
            .get("halted_at")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown");
        return Ok(Some(format!("{reason} (halted by {operator} at {at})")));
    }
    Ok(None)
}

/// Returns whether the maintainer config and frozen plan both authorize a
/// single-key `SignerRole::Container` signer for automated OCI signing.
fn has_container_signer(
    config: &crate::config::MaintainerConfig,
    plan: &aos_release_format::plan::ReleasePlan,
) -> bool {
    let Ok(key) = keys::single(config, SignerRole::Container) else {
        return false;
    };
    plan.signers.iter().any(|requirement| {
        requirement.role == SignerRole::Container
            && requirement.threshold == 1
            && requirement.key_ids.as_slice() == [key.key_id.as_str()]
    })
}

/// Returns the planned release-evidence threshold.
fn evidence_threshold(session: &Session) -> u16 {
    session
        .plan
        .signers
        .iter()
        .find(|requirement| requirement.role == SignerRole::ReleaseEvidence)
        .map_or(1, |requirement| requirement.threshold)
}

/// Lists `<directory>/<prefix>*<suffix>` regular files in name order.
///
/// # Errors
/// Returns an error for an unreadable directory other than a missing one.
pub(super) fn files_matching(directory: &Path, prefix: &str, suffix: &str) -> Result<Vec<PathBuf>> {
    let entries = match std::fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}", directory.display()));
        }
    };
    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with(prefix) && name.ends_with(suffix) && entry.file_type()?.is_file() {
            paths.push(entry.path());
        }
    }
    paths.sort();
    Ok(paths)
}

/// Parses an RFC 3339 time.
///
/// # Errors
/// Returns an error for a malformed time.
pub(super) fn parse_time(value: &str) -> Result<SystemTime> {
    humantime::parse_rfc3339(value).with_context(|| format!("parsing time {value}"))
}
