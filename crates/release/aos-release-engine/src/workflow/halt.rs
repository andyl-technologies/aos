//! `aos maintain release halt --to <dest> --reason <text>`: audited rollout halt.
//!
//! Records an immutable canonical halt record at
//! `channels/<slug>/halt-<n>.json`, appends a hash-chained `rollout-halt`
//! audit entry into `<work>/state.sqlite` and `<work>/journal.jsonl`, and
//! activates a destination halt in `<work>/state.sqlite` that immediately
//! prevents further ring expansion or promotion for that destination.

use std::path::PathBuf;

use anyhow::{Context as _, Result, bail};
use aos_cli_ui::output::Printer;
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::state::{JournalEntry, ReleaseState};
use serde::Serialize;

use super::super::journal::{self, Transition};
use super::state_db::{HaltLedgerEntry, StateDb};
use super::workdir;
use super::{Session, confirm_action, steps};
use crate::options::ReleaseHaltArgs;

/// Exact schema identifier of `channels/<slug>/halt-<n>.json`.
const ROLLOUT_HALT_SCHEMA: &str = "aos.release.rollout-halt/v1";

#[derive(Serialize)]
struct RolloutHaltRecord<'a> {
    schema_version: &'static str,
    release_id: &'a str,
    version: &'a str,
    registry: &'a str,
    plan_digest: Sha256Digest,
    destination: &'a str,
    reason: &'a str,
    operator_identity: &'a str,
    halted_at: &'a str,
}

/// Halts further rollout expansion for `--to` and records the audited halt in
/// `<work>/state.sqlite` and `<work>/journal.jsonl`.
///
/// # Errors
///
/// Returns an error when `--reason` is empty, `--to` is not a planned
/// destination, the release is already failed or the destination is already
/// complete, operator confirmation is declined, or durable persistence fails.
pub(super) fn run(args: &ReleaseHaltArgs, printer: &Printer) -> Result<()> {
    let reason = args.reason.trim();
    if reason.is_empty() {
        bail!("--reason must be non-empty text");
    }

    let session = Session::open(args.config.as_deref(), args.work.as_deref())?;
    let destination = session.destination(&args.to)?.clone();

    let existing = session.work.latest_journal(&session.plan)?;
    if let Some((_, existing_journal)) = &existing {
        if existing_journal.summary.is_failed() {
            bail!(
                "release {} has already failed terminally",
                session.plan.release_id
            );
        }
        if existing_journal.summary.state_of(&destination.name) == Some(ReleaseState::Complete) {
            bail!(
                "{} is already complete; prepare a fix-forward patch release with \
                 aos maintain release revert --bad {} --to-commit <sha>",
                destination.name,
                session.plan.release_id
            );
        }
    }

    confirm_action(
        &format!(
            "Halt further rollout expansion for {} on release {}?",
            destination.name, session.plan.release_id
        ),
        args.yes,
        "halt rollout",
    )?;

    let halted_at = steps::now();
    let plan_digest = Sha256Digest::of_bytes(&session.plan_bytes);
    let operator_identity = operator_identity(&session);
    let record_bytes = canonical::to_vec(&RolloutHaltRecord {
        schema_version: ROLLOUT_HALT_SCHEMA,
        release_id: &session.plan.release_id,
        version: &session.plan.version,
        registry: &session.plan.registry,
        plan_digest,
        destination: &destination.name,
        reason,
        operator_identity: &operator_identity,
        halted_at: &halted_at,
    })?;
    let halt_digest = Sha256Digest::of_bytes(&record_bytes);

    let record_path = next_halt_path(&session.work, &destination.name)?;
    workdir::write_new_file(&record_path, &record_bytes)?;

    let mut db = StateDb::open_or_init(
        &session.work.state_db(),
        &session.plan,
        plan_digest,
        &session.index.created_at,
    )?;
    db.record_halt(&HaltLedgerEntry {
        destination: destination.name.clone(),
        reason: reason.to_owned(),
        operator_identity: operator_identity.clone(),
        halt_digest: halt_digest.to_string(),
        recorded_at: halted_at.clone(),
    })?;

    // Only append a hash-chained audit entry when a real build/release journal
    // already exists; never synthesize a conflicting sequence-1 Planned journal
    // before Step::Build writes build/release-journal.jsonl.
    let journal_recorded = if let Some((_, existing_journal)) = &existing {
        let updated_entries = append_halt_journal_entry(
            &existing_journal.entries,
            &destination.name,
            halt_digest,
            &halted_at,
        )?;
        db.ingest_and_export_journal(&session.plan, &updated_entries, &session.work.journal())?;
        session
            .work
            .record_latest_journal(&session.work.journal())?;
        Some(session.work.relative(&session.work.journal()))
    } else {
        None
    };

    if printer.json_if_active(&serde_json::json!({
        "schema_version": "aos.release.porcelain-halt/v1",
        "release_id": session.plan.release_id,
        "version": session.plan.version,
        "destination": destination.name,
        "status": "halted",
        "reason": reason,
        "operator_identity": operator_identity,
        "halt_digest": halt_digest,
        "halted_at": halted_at,
        "record": session.work.relative(&record_path),
        "journal": journal_recorded,
    })) {
        return Ok(());
    }

    if let Some(journal_rel) = journal_recorded {
        printer.success(&format!(
            "Halted rollout expansion for {} on {} (reason: {}); recorded {} and {}",
            destination.name,
            session.plan.release_id,
            reason,
            session.work.relative(&record_path),
            journal_rel,
        ));
    } else {
        printer.success(&format!(
            "Halted rollout expansion for {} on {} (reason: {}); recorded {} in state.sqlite",
            destination.name,
            session.plan.release_id,
            reason,
            session.work.relative(&record_path),
        ));
    }
    Ok(())
}

/// Derives an auditable operator identity from the configured reviewer key or
/// Git release identity.
pub(super) fn operator_identity(session: &Session) -> String {
    session
        .config
        .reviewer
        .as_ref()
        .map(|reviewer| reviewer.key_id.clone())
        .unwrap_or_else(|| format!("{} <{}>", session.config.git.name, session.config.git.email))
}

fn next_halt_path(work: &workdir::WorkDir, destination: &str) -> Result<PathBuf> {
    let dir = work.channels(destination);
    (1..=u32::MAX)
        .map(|attempt| dir.join(format!("halt-{attempt}.json")))
        .find(|candidate| !candidate.exists())
        .context("no free rollout halt record filename")
}

/// Appends a verified non-transitional `rollout-halt` audit entry onto an
/// existing release journal, preserving the current global or destination state.
pub(super) fn append_halt_journal_entry(
    prior_entries: &[JournalEntry],
    destination: &str,
    halt_digest: Sha256Digest,
    halted_at: &str,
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
            operation_ids: vec![format!("rollout-halt:{halt_digest}")],
            evidence: vec![halt_digest],
            recorded_at: halted_at.to_owned(),
        },
    )?;
    aos_release_format::state::parse_journal(&successor_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workflow::observe;
    use crate::workflow::testing::{config_fixture, sample_plan};
    use crate::workflow::workdir::{ReleaseIndex, WORK_INDEX, WorkDir, digest_string};

    #[test]
    fn halt_records_ledger_and_journal_and_immediately_blocks_destination() -> Result<()> {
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
        // Empty reason fails closed.
        assert!(
            run(
                &ReleaseHaltArgs {
                    to: "production/edge".to_owned(),
                    reason: "   ".to_owned(),
                    yes: true,
                    work: Some(work.root().to_path_buf()),
                    config: Some(fixture.path.clone()),
                },
                &printer,
            )
            .is_err()
        );

        run(
            &ReleaseHaltArgs {
                to: "production/edge".to_owned(),
                reason: "canary latency spike".to_owned(),
                yes: true,
                work: Some(work.root().to_path_buf()),
                config: Some(fixture.path.clone()),
            },
            &printer,
        )?;

        assert!(work.state_db().is_file());
        // Pre-build halt must NOT synthesize a conflicting sequence-1 Planned journal.
        assert!(!work.journal().exists());
        assert!(
            work.channels("production/edge")
                .join("halt-1.json")
                .is_file()
        );

        let db = StateDb::open_read_only(&work.state_db())?.context("state.sqlite missing")?;
        let active = db
            .active_halt("production/edge")?
            .context("active halt missing")?;
        assert_eq!(active.reason, "canary latency spike");

        // Verify observe::destination sees the halt blocker immediately while
        // keeping global release state unbuilt (None) so Step::Build is not bricked.
        let session = Session::from_work(fixture.path, fixture.config, work)?;
        let key_bytes = ed25519_dalek::SigningKey::from_bytes(&[1_u8; 32])
            .verifying_key()
            .to_bytes();
        for name in ["evidence-1.pub", "evidence-2.pub"] {
            std::fs::write(fixture.directory.path().join("keys").join(name), key_bytes)?;
        }
        let obs = observe::release(&session)?;
        assert_eq!(obs.release.global, None);
        let dest = session.destination("production/edge")?;
        let facts = observe::destination(&session, &obs, dest)?;
        assert!(
            facts
                .halt_blocker
                .as_deref()
                .is_some_and(|text| text.contains("canary latency spike"))
        );

        // Once a real build journal exists, a subsequent halt appends a verified
        // hash-chained rollout-halt audit entry onto the real journal.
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
        let mut build_lines = Vec::new();
        for entry in [&planned, &built] {
            build_lines.extend_from_slice(&canonical::to_vec(entry)?);
            build_lines.push(b'\n');
        }
        workdir::write_new_file(&session.work.build_journal(), &build_lines)?;
        let mut db_mut = StateDb::open_or_init(
            &session.work.state_db(),
            &session.plan,
            plan_digest,
            &session.index.created_at,
        )?;
        crate::workflow::run::sync_step_journal(
            &session,
            &mut db_mut,
            &crate::workflow::planner::Step::Build,
            "staging/edge",
        )?;
        assert!(session.work.journal().is_file());
        let exported = journal::Journal::read(&session.work.journal(), "exported journal")?;
        aos_release_format::verify::verify_journal_for_plan(&session.plan, &exported.entries)?;
        assert!(
            exported
                .entries
                .last()
                .context("missing flushed halt audit entry")?
                .operation_ids
                .iter()
                .any(|op| op.starts_with("rollout-halt:"))
        );
        Ok(())
    }
}
