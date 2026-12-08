//! Planner facts gathered from the journal and the work directory.
//!
//! Observation is read-only and offline. Signed files the driver will later
//! hand to a leaf command (reviews, completion approvals, channel receipts)
//! are verified here against the configured keys, so the planner counts only
//! evidence the leaf would accept; the leaf verifies everything again.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::{Context as _, Result, bail};
use aos_registry_format::staging::{StageRecord, StageState};
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::manifest::ManifestEnvelopeV1;
use aos_release_format::plan::{PlannedDestination, SurfaceRole};
use aos_release_format::platform::MatrixCell;
use aos_release_format::qualification::{ClaimSelection, TargetKind};
use aos_release_format::qualification_admission::{
    QUALIFICATION_REVIEW, QualificationReview, RingApproval,
};
use aos_release_format::receipt::{
    ChannelReceipt, CompletionReceipt, verify_signed_receipt_with_key,
};
use aos_release_format::registry::registry_policy;
use aos_release_format::signing::SignerRole;
use aos_release_format::state::ReleaseState;

use super::super::bootstrap::{BOOTSTRAP_EVIDENCE, BOOTSTRAP_EVIDENCE_FILE, BootstrapEvidence};
use super::super::capture;
use super::super::journal::Journal;
use super::super::surface::{key_map, receipt_payload};
use super::Session;
use super::keys;
use super::planner::{
    AdvancedRing, DestinationFacts, ImageFact, Output, PhaseFacts, ReleaseFacts, UploadedCandidate,
};
use super::workdir::{Phase, WorkDir};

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
            } else if path.exists() {
                Output::Incomplete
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

    let contract = &plan.qualification;
    let release = ReleaseFacts {
        global: journal.as_ref().map(|(_, journal)| journal.summary.global),
        images,
        container_required: !plan.images.is_empty()
            && contract
                .targets
                .iter()
                .any(|target| target.kind == TargetKind::Container && target.required),
        container_input: work.container().is_dir(),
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

    let mut phases = BTreeMap::new();
    let mut hold_points = Vec::new();
    if destination.surface == SurfaceRole::Production {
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

    Ok(DestinationFacts {
        name: name.to_owned(),
        surface: destination.surface,
        state,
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

/// Returns the bootstrap instruction while a first release's base is missing.
///
/// `step bootstrap` installs its output directory atomically, and only after
/// the surface accepted the parentless base publication and it was read back
/// in full, so a complete `bootstrap/<role>/` naming the planned base commit
/// is the observation. The publication leaf still refuses a surface without
/// a compare-and-swap parent, whatever this directory holds.
///
/// # Errors
/// Returns an error for a bootstrap directory without evidence, or evidence
/// for another environment or base commit.
fn bootstrap_blocker(session: &Session, role: SurfaceRole) -> Result<Option<String>> {
    if !session.first_release {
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

/// Reviews of one collected report.
#[derive(Debug, Default)]
pub(super) struct ReviewTally {
    /// Digest of the collected report, once one exists.
    pub(super) report_digest: Option<Sha256Digest>,
    /// Accepting reviewer key ids and their review files.
    pub(super) accepted: Vec<(String, PathBuf)>,
    /// Rejecting reviewer key ids.
    pub(super) rejected: Vec<String>,
}

/// Verifies and counts the reviews beside one collected report.
///
/// Only reviews signed by a trusted release-evidence key over this exact
/// plan and report count; other files are ignored here and would fail the
/// leaf's own verification.
///
/// # Errors
/// Returns an error for an unreadable report or review directory.
pub(super) fn tally_reviews(
    work: &WorkDir,
    plan_digest: Sha256Digest,
    destination: &str,
    phase: Phase,
    keys: &BTreeMap<String, [u8; 32]>,
) -> Result<ReviewTally> {
    let directory = work.phase(destination, phase);
    let report = directory.join("prepared/qualification-report.json");
    if !report.is_file() {
        return Ok(ReviewTally::default());
    }
    let report_digest = Sha256Digest::of_bytes(capture::control_file(
        &report,
        "prepared qualification report",
    )?);
    let mut tally = ReviewTally {
        report_digest: Some(report_digest),
        ..ReviewTally::default()
    };
    let mut seen = BTreeSet::new();
    for path in files_matching(&directory, "review-", ".json")? {
        let bytes = capture::control_file(&path, "qualification review")?;
        let Ok((key_id, review)) =
            verify_signed_receipt_with_key::<QualificationReview>(&bytes, keys)
        else {
            continue;
        };
        if review.schema_version != QUALIFICATION_REVIEW
            || review.authority_id != key_id
            || review.plan_digest != plan_digest
            || review.report_digest != report_digest
            || !seen.insert(key_id.clone())
        {
            continue;
        }
        if review.accepted {
            tally.accepted.push((key_id, path));
        } else {
            tally.rejected.push(key_id);
        }
    }
    Ok(tally)
}

/// Verifies the completion approvals of a destination for the current head.
///
/// # Errors
/// Returns an error for an unreadable approval directory.
pub(super) fn tally_completions(
    work: &WorkDir,
    destination: &str,
    head: Sha256Digest,
    keys: &BTreeMap<String, [u8; 32]>,
) -> Result<Vec<(String, PathBuf, CompletionReceipt)>> {
    let directory = work.channels(destination);
    let mut approvals = Vec::new();
    let mut seen = BTreeSet::new();
    for path in files_matching(&directory, "completion-", ".json")? {
        let bytes = capture::control_file(&path, "completion approval")?;
        let Ok((key_id, receipt)) =
            verify_signed_receipt_with_key::<CompletionReceipt>(&bytes, keys)
        else {
            continue;
        };
        if receipt.prior_journal_entry_digest == head && seen.insert(key_id.clone()) {
            approvals.push((key_id, path, receipt));
        }
    }
    Ok(approvals)
}

/// Returns the channel receipt of every advanced ring, in ring order.
///
/// # Errors
/// Returns an error when the journal records a ring whose receipt is absent
/// or unreadable.
pub(super) fn ring_receipts(
    work: &WorkDir,
    journal: &Journal,
    destination: &str,
) -> Result<Vec<(u16, PathBuf, ChannelReceipt)>> {
    let count = journal
        .entries
        .iter()
        .filter(|entry| {
            entry.new_state == ReleaseState::Rolling
                && entry.destination.as_deref() == Some(destination)
        })
        .count();
    (1..=count)
        .map(|ring| {
            let ring = u16::try_from(ring)?;
            let path = work.ring_receipt(destination, ring);
            let bytes = capture::control_file(&path, "channel receipt").with_context(|| {
                format!(
                    "the journal records ring {ring} of {destination} but its receipt is missing"
                )
            })?;
            let receipt: ChannelReceipt = receipt_payload(&bytes)?;
            if receipt.ring != ring {
                bail!("{} names ring {}", work.relative(&path), receipt.ring);
            }
            Ok((ring, path, receipt))
        })
        .collect()
}

/// Returns the journal digest a signed rollout or completion admission binds.
///
/// # Errors
/// Returns an error for an unreadable or malformed admission payload.
pub(super) fn admission_journal(signed: &Path) -> Result<Option<Sha256Digest>> {
    Ok(read_admission(signed)?.map(|admission| admission.journal_digest))
}

/// Reads the admission payload a signed rollout or completion decision carries.
///
/// # Errors
/// Returns an error for an unreadable or malformed payload.
pub(super) fn read_admission(signed: &Path) -> Result<Option<RingApproval>> {
    let path = signed.join("qualification-receipt.json");
    if !path.is_file() {
        return Ok(None);
    }
    let bytes = capture::control_file(&path, "qualification admission")?;
    Ok(Some(aos_release_format::canonical::from_slice(
        &bytes,
        "qualification admission",
    )?))
}

fn advanced_rings(
    work: &WorkDir,
    journal: &Journal,
    destination: &str,
) -> Result<Vec<AdvancedRing>> {
    ring_receipts(work, journal, destination)?
        .into_iter()
        .map(|(ring, _, receipt)| {
            Ok(AdvancedRing {
                ring,
                committed_at: parse_time(&receipt.committed_at)?,
            })
        })
        .collect()
}

fn published_at(journal: &Journal, destination: &str) -> Result<Option<SystemTime>> {
    journal
        .entries
        .iter()
        .find(|entry| {
            entry.new_state == ReleaseState::Published
                && entry.destination.as_deref() == Some(destination)
        })
        .map(|entry| parse_time(&entry.recorded_at))
        .transpose()
}

/// Returns the `after` instruction for an unpublished destination, if blocked.
fn after_blocker(
    session: &Session,
    observation: &Observation,
    destination: &PlannedDestination,
) -> Result<Option<String>> {
    let plan = &session.plan;
    let tier = registry_policy(&plan.registry)?.tier();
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
fn fitness_blocker(session: &Session, destination: &PlannedDestination) -> Option<String> {
    let check = || -> Result<()> {
        let keys = super::super::verify::load_trusted_keys(&keys::trusted(&session.config)?)?;
        super::super::fitness_gate::require_fitness(
            &session.plan,
            destination,
            &crate::options::ReleaseFitnessInputArgs::default(),
            Some(&session.config_path),
            &keys,
        )
    };
    check().err().map(|error| format!("{error:#}"))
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

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::{Duration, UNIX_EPOCH};

    use aos_registry_format::staging::{STAGE_SCHEMA, StageRevision};
    use aos_release_format::qualification::QualificationPhase;
    use aos_release_format::qualification_admission::QUALIFICATION_ADMISSION;
    use aos_release_format::receipt::{
        COMPLETION_RECEIPT, RECEIPT_SIGNATURE_DOMAIN, SIGNED_RECEIPT, SignedEnvelope,
    };
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use ed25519_dalek::{Signer as _, SigningKey};
    use serde::Serialize;

    use super::*;

    fn sign_envelope<T: Serialize>(
        key_id: &str,
        signing_key: &SigningKey,
        payload: &T,
    ) -> Result<Vec<u8>> {
        let payload_bytes = canonical::to_vec(payload)?;
        let digest = Sha256Digest::separated(RECEIPT_SIGNATURE_DOMAIN, &payload_bytes);
        let signature = signing_key.sign(digest.as_bytes());
        let envelope = SignedEnvelope {
            schema_version: SIGNED_RECEIPT.to_owned(),
            key_id: key_id.to_owned(),
            payload: serde_json::from_slice(&payload_bytes)?,
            signature_base64: STANDARD.encode(signature.to_bytes()),
        };
        canonical::to_vec(&envelope)
    }

    fn stage_record(revision: u64, state: StageState) -> StageRecord {
        StageRecord {
            revision: StageRevision {
                schema: STAGE_SCHEMA.to_owned(),
                id: "cand-1".to_owned(),
                registry: "aos-official".to_owned(),
                revision,
                release_id: "1.0.0".to_owned(),
                source_branch: "main".to_owned(),
                commit: "a".repeat(40),
                inventory_digest: "b".repeat(64),
                inventory: Vec::new(),
                container: None,
                publication: Vec::new(),
                store_roots: Vec::new(),
            },
            state,
            released_version: None,
        }
    }

    #[test]
    fn files_matching_sorts_filters_and_handles_missing_dir() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let missing = dir.path().join("does-not-exist");
        assert!(files_matching(&missing, "review-", ".json")?.is_empty());

        fs::write(dir.path().join("review-z.json"), b"{}")?;
        fs::write(dir.path().join("review-a.json"), b"{}")?;
        fs::write(dir.path().join("review-ignored.txt"), b"nope")?;
        fs::write(dir.path().join("other-b.json"), b"{}")?;
        fs::create_dir(dir.path().join("review-subdir.json"))?;

        let matched = files_matching(dir.path(), "review-", ".json")?;
        let names: Vec<_> = matched
            .iter()
            .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["review-a.json", "review-z.json"]);
        Ok(())
    }

    #[test]
    fn parse_time_accepts_rfc3339_and_rejects_malformed() -> Result<()> {
        let epoch = parse_time("1970-01-01T00:00:05Z")?;
        assert_eq!(epoch, UNIX_EPOCH + Duration::from_secs(5));
        assert!(parse_time("not-a-timestamp").is_err());
        assert!(parse_time("2026-13-45T99:99:99Z").is_err());
        Ok(())
    }

    #[test]
    fn observe_uploaded_candidate_covers_lifecycle_and_diagnostics() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let work = WorkDir::new(dir.path())?;
        let destination = "production/stable";

        assert!(observe_uploaded_candidate(&work, destination).is_none());

        let staged_dir = work.staged_upload(destination);
        fs::create_dir_all(&staged_dir)?;
        let missing_stage = observe_uploaded_candidate(&work, destination)
            .expect("uploaded dir without stage.json yields diagnostic");
        assert_eq!(missing_stage.revision, None);
        assert_eq!(
            missing_stage.diagnostic.as_deref(),
            Some("missing stage.json")
        );

        let stage_path = staged_dir.join("stage.json");
        fs::write(&stage_path, b"{not json")?;
        let malformed = observe_uploaded_candidate(&work, destination)
            .expect("malformed stage.json yields diagnostic");
        assert_eq!(malformed.revision, None);
        assert!(
            malformed
                .diagnostic
                .as_deref()
                .is_some_and(|msg| msg.contains("decoding candidate stage record"))
        );

        fs::write(
            &stage_path,
            serde_json::to_vec(&stage_record(2, StageState::Discarded))?,
        )?;
        assert!(observe_uploaded_candidate(&work, destination).is_none());

        fs::write(
            &stage_path,
            serde_json::to_vec(&stage_record(3, StageState::Ready))?,
        )?;
        let active = observe_uploaded_candidate(&work, destination)
            .expect("ready stage yields active revision");
        assert_eq!(active.revision, Some(3));
        assert_eq!(active.diagnostic, None);
        Ok(())
    }

    #[test]
    fn tally_reviews_verifies_trust_deduplicates_and_filters_mismatches() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let work = WorkDir::new(dir.path())?;
        let destination = "production/stable";
        let phase = Phase::Staging;
        let plan_digest = Sha256Digest::of_bytes(b"plan-v1");

        let reviewer_a = SigningKey::from_bytes(&[1_u8; 32]);
        let reviewer_b = SigningKey::from_bytes(&[2_u8; 32]);
        let untrusted = SigningKey::from_bytes(&[3_u8; 32]);
        let mut trusted = BTreeMap::new();
        trusted.insert(
            "rev-a".to_owned(),
            reviewer_a.verifying_key().to_bytes(),
        );
        trusted.insert(
            "rev-b".to_owned(),
            reviewer_b.verifying_key().to_bytes(),
        );

        // Absent prepared report yields empty tally.
        let empty = tally_reviews(&work, plan_digest, destination, phase, &trusted)?;
        assert!(empty.report_digest.is_none());
        assert!(empty.accepted.is_empty());
        assert!(empty.rejected.is_empty());

        let phase_dir = work.phase(destination, phase);
        fs::create_dir_all(phase_dir.join("prepared"))?;
        let report_bytes = br#"{"report":1}"#;
        let report_digest = Sha256Digest::of_bytes(report_bytes);
        fs::write(
            phase_dir.join("prepared/qualification-report.json"),
            report_bytes,
        )?;

        let make_review = |authority_id: &str, plan: Sha256Digest, report: Sha256Digest, accepted| {
            QualificationReview {
                schema_version: QUALIFICATION_REVIEW.to_owned(),
                plan_digest: plan,
                report_digest: report,
                authority_id: authority_id.to_owned(),
                accepted,
            }
        };

        // Valid accept from rev-a, plus a duplicate from rev-a (should count once).
        fs::write(
            phase_dir.join("review-01-a.json"),
            sign_envelope(
                "rev-a",
                &reviewer_a,
                &make_review("rev-a", plan_digest, report_digest, true),
            )?,
        )?;
        fs::write(
            phase_dir.join("review-02-a-dup.json"),
            sign_envelope(
                "rev-a",
                &reviewer_a,
                &make_review("rev-a", plan_digest, report_digest, false),
            )?,
        )?;

        // Valid rejection from rev-b.
        fs::write(
            phase_dir.join("review-03-b.json"),
            sign_envelope(
                "rev-b",
                &reviewer_b,
                &make_review("rev-b", plan_digest, report_digest, false),
            )?,
        )?;

        // Ignored: untrusted signer, wrong plan digest, wrong report digest, mismatched authority_id.
        fs::write(
            phase_dir.join("review-04-untrusted.json"),
            sign_envelope(
                "rev-u",
                &untrusted,
                &make_review("rev-u", plan_digest, report_digest, true),
            )?,
        )?;
        fs::write(
            phase_dir.join("review-05-wrong-plan.json"),
            sign_envelope(
                "rev-b",
                &reviewer_b,
                &make_review("rev-b", Sha256Digest::of_bytes(b"other"), report_digest, true),
            )?,
        )?;
        fs::write(
            phase_dir.join("review-06-wrong-report.json"),
            sign_envelope(
                "rev-b",
                &reviewer_b,
                &make_review("rev-b", plan_digest, Sha256Digest::of_bytes(b"other"), true),
            )?,
        )?;
        fs::write(
            phase_dir.join("review-07-authority-mismatch.json"),
            sign_envelope(
                "rev-b",
                &reviewer_b,
                &make_review("rev-a", plan_digest, report_digest, true),
            )?,
        )?;

        let tally = tally_reviews(&work, plan_digest, destination, phase, &trusted)?;
        assert_eq!(tally.report_digest, Some(report_digest));
        assert_eq!(tally.accepted.len(), 1);
        assert_eq!(tally.accepted[0].0, "rev-a");
        assert_eq!(tally.rejected, vec!["rev-b".to_owned()]);
        Ok(())
    }

    #[test]
    fn tally_completions_matches_head_and_deduplicates_signers() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let work = WorkDir::new(dir.path())?;
        let destination = "production/stable";
        let head = Sha256Digest::of_bytes(b"journal-head");
        let stale_head = Sha256Digest::of_bytes(b"journal-old");

        let signer_a = SigningKey::from_bytes(&[4_u8; 32]);
        let untrusted = SigningKey::from_bytes(&[5_u8; 32]);
        let mut trusted = BTreeMap::new();
        trusted.insert("ev-a".to_owned(), signer_a.verifying_key().to_bytes());

        let channels_dir = work.channels(destination);
        fs::create_dir_all(&channels_dir)?;

        let make_completion = |prior: Sha256Digest| CompletionReceipt {
            schema_version: COMPLETION_RECEIPT.to_owned(),
            release_id: "1.0.0".to_owned(),
            plan_digest: Sha256Digest::of_bytes(b"plan"),
            manifest_digest: Sha256Digest::of_bytes(b"manifest"),
            production_receipt_digest: Sha256Digest::of_bytes(b"pub"),
            channel_receipt_digests: vec![Sha256Digest::of_bytes(b"ring-1")],
            prior_journal_entry_digest: prior,
            retention_policy_id: "standard".to_owned(),
            retention_policy_digest: Sha256Digest::of_bytes(b"retention"),
            corresponding_source_retained: true,
            operational_handoff_complete: true,
            authority_id: "release-evidence".to_owned(),
            completed_at: "2026-01-01T00:00:00Z".to_owned(),
        };

        fs::write(
            channels_dir.join("completion-01.json"),
            sign_envelope("ev-a", &signer_a, &make_completion(head))?,
        )?;
        fs::write(
            channels_dir.join("completion-02-dup.json"),
            sign_envelope("ev-a", &signer_a, &make_completion(head))?,
        )?;
        fs::write(
            channels_dir.join("completion-03-stale.json"),
            sign_envelope("ev-a", &signer_a, &make_completion(stale_head))?,
        )?;
        fs::write(
            channels_dir.join("completion-04-untrusted.json"),
            sign_envelope("ev-u", &untrusted, &make_completion(head))?,
        )?;

        let approvals = tally_completions(&work, destination, head, &trusted)?;
        assert_eq!(approvals.len(), 1);
        assert_eq!(approvals[0].0, "ev-a");
        assert_eq!(approvals[0].2.prior_journal_entry_digest, head);
        Ok(())
    }

    #[test]
    fn read_admission_and_admission_journal_cover_absent_valid_and_malformed() -> Result<()> {
        let dir = tempfile::tempdir()?;
        assert!(read_admission(dir.path())?.is_none());
        assert!(admission_journal(dir.path())?.is_none());

        let expected_journal = Sha256Digest::of_bytes(b"journal-bytes");
        let approval = RingApproval {
            schema_version: QUALIFICATION_ADMISSION.to_owned(),
            phase: QualificationPhase::Complete,
            destination: "production/stable".to_owned(),
            rollout: None,
            registry: "aos-official".to_owned(),
            release_id: "1.0.0".to_owned(),
            plan_digest: Sha256Digest::of_bytes(b"plan"),
            manifest_digest: Sha256Digest::of_bytes(b"manifest"),
            publication_receipt_digest: Sha256Digest::of_bytes(b"pub"),
            journal_digest: expected_journal,
            report_digest: Sha256Digest::of_bytes(b"report"),
            policy_digest: Sha256Digest::of_bytes(b"policy"),
            authority_id: "qual-1".to_owned(),
            admitted_at: "2026-01-01T00:00:00Z".to_owned(),
        };
        fs::write(
            dir.path().join("qualification-receipt.json"),
            canonical::to_vec(&approval)?,
        )?;
        assert_eq!(admission_journal(dir.path())?, Some(expected_journal));

        fs::write(dir.path().join("qualification-receipt.json"), b"{bad json")?;
        assert!(read_admission(dir.path()).is_err());
        Ok(())
    }
}
