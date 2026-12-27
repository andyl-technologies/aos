//! Audited emergency override workflow (`aos maintain release override-emergency`
//! and `aos maintain release run --emergency-override`).
//!
//! Records explicit operator reason and justification in an immutable canonical
//! JSON file (`overrides/emergency-<slug>-<n>.json`), in `<work>/state.sqlite`,
//! and as a hash-chained audit entry in `<work>/journal.jsonl`.
//!
//! Emergency overrides NEVER weaken cryptographic signature verification,
//! role-separated signer thresholds, or TUF monotonic anti-rollback floors.

use std::path::PathBuf;

use anyhow::{Context as _, Result, bail};
use aos_cli_ui::output::Printer;
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::state::{JournalEntry, ReleaseState};
use serde::Serialize;

use super::super::journal::{self, Transition};
use super::halt::operator_identity;
use super::state_db::{EmergencyOverrideLedgerEntry, StateDb};
use super::workdir::{self, destination_slug};
use super::{Session, confirm_action, steps};
use crate::options::ReleaseEmergencyOverrideArgs;

/// Exact schema identifier of `overrides/emergency-<slug>-<n>.json`.
const EMERGENCY_OVERRIDE_SCHEMA: &str = "aos.release.emergency-override/v1";

#[derive(Serialize)]
struct EmergencyOverrideRecord<'a> {
    schema_version: &'static str,
    release_id: &'a str,
    version: &'a str,
    registry: &'a str,
    plan_digest: Sha256Digest,
    destination: &'a str,
    reason: &'a str,
    justification: &'a str,
    operator_identity: &'a str,
    crypto_invariants_preserved: bool,
    recorded_at: &'a str,
}

/// Standalone entry point for `aos maintain release override-emergency`.
///
/// # Errors
///
/// Returns an error when reason or justification is blank, `--to` is not a
/// planned destination, confirmation is declined, or durable ledger/journal
/// persistence fails.
pub(super) fn run(args: &ReleaseEmergencyOverrideArgs, printer: &Printer) -> Result<()> {
    let session = Session::open(args.config.as_deref(), args.work.as_deref())?;
    let recorded = record_for_session(
        &session,
        &args.to,
        &args.reason,
        &args.justification,
        args.yes,
        printer,
    )?;

    if printer.json_if_active(&serde_json::json!({
        "schema_version": "aos.release.porcelain-emergency-override/v1",
        "release_id": session.plan.release_id,
        "version": session.plan.version,
        "destination": recorded.entry.destination,
        "reason": recorded.entry.reason,
        "justification": recorded.entry.justification,
        "operator_identity": recorded.entry.operator_identity,
        "override_digest": recorded.entry.override_digest,
        "crypto_invariants_preserved": true,
        "recorded_at": recorded.entry.recorded_at,
        "record": session.work.relative(&recorded.record_path),
        "journal": recorded
            .journal_recorded
            .then(|| session.work.relative(&session.work.journal())),
    })) {
        return Ok(());
    }

    printer.success(&format!(
        "Recorded audited emergency override for {} on {} ({}); crypto verification and \
         monotonic anti-rollback remain enforced",
        recorded.entry.destination,
        session.plan.release_id,
        session.work.relative(&recorded.record_path),
    ));
    Ok(())
}

/// Durable outputs returned by [`record_for_session`].
pub(super) struct RecordedEmergencyOverride {
    /// Ledger entry committed to `state.sqlite`.
    pub(super) entry: EmergencyOverrideLedgerEntry,
    /// Immutable canonical record file under `overrides/`.
    pub(super) record_path: PathBuf,
    /// Whether an audit entry was appended immediately to an existing journal
    /// (pre-build overrides defer journal export until `Step::Build` writes
    /// `build/release-journal.jsonl`).
    pub(super) journal_recorded: bool,
}

/// Records an audited emergency override for an open release [`Session`].
///
/// Shared by `aos maintain release override-emergency` and
/// `aos maintain release run --emergency-override`.
///
/// # Errors
///
/// Returns an error when `reason` or `justification` is empty, `destination`
/// is not planned, the release has failed terminally, confirmation is declined,
/// or persisting to `state.sqlite` / `journal.jsonl` fails.
pub(super) fn record_for_session(
    session: &Session,
    destination: &str,
    reason: &str,
    justification: &str,
    yes: bool,
    printer: &Printer,
) -> Result<RecordedEmergencyOverride> {
    let reason = reason.trim();
    if reason.is_empty() {
        bail!("emergency override --reason must be non-empty text");
    }
    let justification = justification.trim();
    if justification.is_empty() {
        bail!("emergency override --justification must be non-empty text");
    }

    let planned = session.destination(destination)?;
    let existing = session.work.latest_journal(&session.plan)?;
    if let Some((_, existing_journal)) = &existing {
        if existing_journal.summary.is_failed() {
            bail!(
                "release {} has failed terminally and cannot accept an emergency override",
                session.plan.release_id
            );
        }
        if existing_journal.summary.state_of(&planned.name) == Some(ReleaseState::Complete) {
            bail!("{} is already complete", planned.name);
        }
    }

    if !yes {
        printer.warning(&format!(
            "Recording audited emergency override for {} on {} \
             (cryptographic signature verification and monotonic anti-rollback remain enforced)",
            planned.name, session.plan.release_id
        ));
        printer.kv("Reason", reason);
        printer.kv("Justification", justification);
    }

    confirm_action(
        &format!(
            "Record audited emergency override for {} on {}?",
            planned.name, session.plan.release_id
        ),
        yes,
        "record emergency override",
    )?;

    let recorded_at = steps::now();
    let plan_digest = Sha256Digest::of_bytes(&session.plan_bytes);
    let operator = operator_identity(session);
    let record_bytes = canonical::to_vec(&EmergencyOverrideRecord {
        schema_version: EMERGENCY_OVERRIDE_SCHEMA,
        release_id: &session.plan.release_id,
        version: &session.plan.version,
        registry: &session.plan.registry,
        plan_digest,
        destination: &planned.name,
        reason,
        justification,
        operator_identity: &operator,
        crypto_invariants_preserved: true,
        recorded_at: &recorded_at,
    })?;
    let override_digest = Sha256Digest::of_bytes(&record_bytes);

    let record_path = next_override_path(&session.work, &planned.name)?;
    workdir::write_new_file(&record_path, &record_bytes)?;

    let entry = EmergencyOverrideLedgerEntry {
        destination: planned.name.clone(),
        reason: reason.to_owned(),
        justification: justification.to_owned(),
        operator_identity: operator,
        override_digest: override_digest.to_string(),
        recorded_at: recorded_at.clone(),
    };

    let mut db = StateDb::open_or_init(
        &session.work.state_db(),
        &session.plan,
        plan_digest,
        &session.index.created_at,
    )?;
    db.record_emergency_override(&entry)?;

    // Only append to <work>/journal.jsonl when a real build/release journal
    // already exists. Pre-build overrides stay in state.sqlite + overrides/
    // and are flushed onto the real journal as soon as Step::Build completes.
    let journal_recorded = if let Some((_, existing_journal)) = &existing {
        let updated_entries = append_override_journal_entry(
            &existing_journal.entries,
            &planned.name,
            override_digest,
            &recorded_at,
        )?;
        db.ingest_and_export_journal(&session.plan, &updated_entries, &session.work.journal())?;
        session
            .work
            .record_latest_journal(&session.work.journal())?;
        true
    } else {
        false
    };

    Ok(RecordedEmergencyOverride {
        entry,
        record_path,
        journal_recorded,
    })
}

fn next_override_path(work: &workdir::WorkDir, destination: &str) -> Result<PathBuf> {
    let dir = work.overrides_dir();
    let slug = destination_slug(destination);
    (1..=u32::MAX)
        .map(|attempt| dir.join(format!("emergency-{slug}-{attempt}.json")))
        .find(|candidate| !candidate.exists())
        .context("no free emergency override record filename")
}

/// Appends a verified non-transitional `emergency-override` audit entry onto an
/// existing release journal, preserving the current global or destination state.
pub(super) fn append_override_journal_entry(
    prior_entries: &[JournalEntry],
    destination: &str,
    override_digest: Sha256Digest,
    recorded_at: &str,
) -> Result<Vec<JournalEntry>> {
    let summary = aos_release_format::verify::verify_journal(prior_entries)?;
    let (audit_destination, state) = match summary.state_of(destination) {
        Some(dest_state) if dest_state != ReleaseState::Complete => (Some(destination), dest_state),
        _ => (None, summary.global),
    };
    let successor_bytes = journal::append(
        prior_entries,
        Transition {
            new_state: state,
            destination: audit_destination,
            operation_ids: vec![format!("emergency-override:{override_digest}")],
            evidence: vec![override_digest],
            recorded_at: recorded_at.to_owned(),
        },
    )?;
    aos_release_format::state::parse_journal(&successor_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workflow::testing::{config_fixture, sample_plan};
    use crate::workflow::workdir::{ReleaseIndex, WORK_INDEX, WorkDir, digest_string};

    #[test]
    fn emergency_override_writes_audited_ledger_and_journal_entries() -> Result<()> {
        let fixture = config_fixture()?;
        let plan = sample_plan("release-2026.10.0-dev.20261001.1")?;
        let plan_bytes = canonical::to_vec(&plan)?;

        let work = WorkDir::new(&fixture.config.work_root.join(&plan.release_id))?;
        std::fs::create_dir_all(work.root())?;
        workdir::write_new_file(&work.plan(), &plan_bytes)?;
        let req = aos_release_format::plan::ReleasePlanRequest {
            schema_version: aos_release_format::plan::PLAN_REQUEST.to_owned(),
            qualification_predecessor: plan.qualification_predecessor.clone(),
            release_id: plan.release_id.clone(),
            version: plan.version.clone(),
            release_class: plan.release_class,
            registry: plan.registry.clone(),
            registry_tier: plan.registry_tier,
            registry_base_commit: plan.registry_base_commit.clone(),
            registry_base_generation: plan.registry_base_generation,
            first_release: plan.first_release,
            source: aos_release_format::plan::PlanningSource {
                protected_branch: plan.source.protected_branch.clone(),
                source_tag: plan.source.source_tag.clone(),
                contributor_authorization_digest: plan.source.contributor_authorization_digest,
            },
            images: plan.images.clone(),
            containers: plan.containers.clone(),
            signers: plan.signers.clone(),
            surfaces: plan.surfaces.clone(),
            destinations: Vec::new(),
            change_scope: plan.change_scope.clone(),
            profile_overrides: plan.profile_overrides.clone(),
            retention: plan.retention.clone(),
            public_evidence_policy_digest: plan.public_evidence_policy_digest,
            restricted_operator_policy_digest: plan.restricted_operator_policy_digest,
        };
        workdir::write_new_json(&work.request(), &req)?;
        work.create_index(&ReleaseIndex {
            schema_version: WORK_INDEX.to_owned(),
            registry: plan.registry.clone(),
            version: plan.version.clone(),
            release_id: plan.release_id.clone(),
            config_digest: digest_string(&std::fs::read(&fixture.path)?),
            created_at: "2026-10-01T00:00:00Z".to_owned(),
            latest_journal: None,
        })?;

        let printer = Printer::new(0, true, false);
        // Blank justification fails closed.
        assert!(
            run(
                &ReleaseEmergencyOverrideArgs {
                    to: "production/edge".to_owned(),
                    reason: "INC-2026-1001".to_owned(),
                    justification: "  ".to_owned(),
                    yes: true,
                    work: Some(work.root().to_path_buf()),
                    config: Some(fixture.path.clone()),
                },
                &printer,
            )
            .is_err()
        );

        run(
            &ReleaseEmergencyOverrideArgs {
                to: "production/edge".to_owned(),
                reason: "INC-2026-1001".to_owned(),
                justification: "critical CVE patch rollout".to_owned(),
                yes: true,
                work: Some(work.root().to_path_buf()),
                config: Some(fixture.path.clone()),
            },
            &printer,
        )?;

        let db = StateDb::open_read_only(&work.state_db())?.context("state.sqlite missing")?;
        let overrides = db.emergency_overrides("production/edge")?;
        assert_eq!(overrides.len(), 1);
        assert_eq!(overrides[0].reason, "INC-2026-1001");
        assert_eq!(overrides[0].justification, "critical CVE patch rollout");
        // Pre-build override must NOT synthesize a conflicting sequence-1 Planned journal.
        assert!(!work.journal().exists());
        drop(db);

        // Verify planner::next still schedules Step::Build (work directory is not bricked!)
        // and that real build journal ingestion flushes the pre-build override cleanly.
        let key_bytes = ed25519_dalek::SigningKey::from_bytes(&[1_u8; 32])
            .verifying_key()
            .to_bytes();
        for name in ["evidence-1.pub", "evidence-2.pub"] {
            std::fs::write(fixture.directory.path().join("keys").join(name), key_bytes)?;
        }
        let session = Session::from_work(fixture.path, fixture.config, work)?;
        let obs = crate::workflow::observe::release(&session)?;
        assert_eq!(obs.release.global, None);
        let staging = session.destination("staging/edge")?;
        let facts = crate::workflow::observe::destination(&session, &obs, staging)?;
        let next = crate::workflow::planner::next(
            &obs.release,
            &facts,
            &crate::workflow::planner::Options {
                accept_transaction: false,
                ring_limit: None,
                allow_uploaded_candidate: false,
                now: std::time::SystemTime::now(),
            },
        )?;
        assert_eq!(
            next,
            crate::workflow::planner::Next::Run(crate::workflow::planner::Step::Build)
        );

        // Simulate Step::Build writing build/release-journal.jsonl and syncing into state.sqlite.
        let plan_digest = Sha256Digest::of_bytes(&plan_bytes);
        let planned = JournalEntry {
            schema_version: aos_release_format::RELEASE_JOURNAL_ENTRY.to_owned(),
            sequence: 1,
            previous_entry_digest: None,
            plan_digest,
            manifest_digest: None,
            prior_state: None,
            new_state: ReleaseState::Planned,
            destination: None,
            operation_ids: vec!["release-plan".to_owned()],
            attachments: Vec::new(),
            recorded_at: "2026-10-01T00:00:00Z".to_owned(),
        };
        let built = JournalEntry {
            schema_version: aos_release_format::RELEASE_JOURNAL_ENTRY.to_owned(),
            sequence: 2,
            previous_entry_digest: Some(planned.digest()?),
            plan_digest,
            manifest_digest: None,
            prior_state: Some(ReleaseState::Planned),
            new_state: ReleaseState::Built,
            destination: None,
            operation_ids: vec!["nix-realise-check".to_owned()],
            attachments: Vec::new(),
            recorded_at: "2026-10-01T01:00:00Z".to_owned(),
        };
        let mut build_bytes = Vec::new();
        for entry in [&planned, &built] {
            build_bytes.extend_from_slice(&canonical::to_vec(entry)?);
            build_bytes.push(b'\n');
        }
        workdir::write_new_file(&session.work.build_journal(), &build_bytes)?;

        let mut db = StateDb::open_or_init(
            &session.work.state_db(),
            &session.plan,
            plan_digest,
            &session.index.created_at,
        )?;
        crate::workflow::run::sync_step_journal(
            &session,
            &mut db,
            &crate::workflow::planner::Step::Build,
            "staging/edge",
        )?;

        let exported = journal::Journal::read(&session.work.journal(), "exported journal")?;
        aos_release_format::verify::verify_journal_for_plan(&session.plan, &exported.entries)?;
        assert_eq!(exported.entries.len(), 3);
        assert!(
            exported
                .entries
                .last()
                .context("missing audit entry")?
                .operation_ids
                .iter()
                .any(|op| op.starts_with("emergency-override:"))
        );
        Ok(())
    }
}
