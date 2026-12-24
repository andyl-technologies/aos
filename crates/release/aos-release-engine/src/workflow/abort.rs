//! `aos maintain release abort`: append a terminal `failed` journal entry.
//!
//! Aborting permanently closes an active release by recording a durable
//! `abort/abort-reason.json` payload and a successor journal entry entering
//! [`ReleaseState::Failed`] under `abort/release-journal.jsonl`, then updating
//! `release.toml` and `journal.jsonl`. Releases that have already failed or
//! completed on every planned destination are refused.

use anyhow::{Result, bail};
use aos_cli_ui::output::Printer;
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::state::{JournalEntry, ReleaseState};
use serde::Serialize;

use super::super::journal::{self, Transition};
use super::{Session, confirm_action, status};
use crate::options::ReleaseAbortArgs;

/// Exact schema identifier of `abort/abort-reason.json`.
const ABORT_REASON_SCHEMA: &str = "aos.release.abort/v1";

#[derive(Serialize)]
struct AbortRecord<'a> {
    schema_version: &'static str,
    release_id: &'a str,
    plan_digest: Sha256Digest,
    reason: &'a str,
    aborted_at: &'a str,
}

/// Aborts the selected active release with a terminal `failed` journal entry.
///
/// # Errors
/// Returns an error when the reason is blank, the release is already failed or
/// complete on all destinations, confirmation is declined or missing `--yes` on
/// a non-TTY, or persisting the abort journal fails.
pub(super) fn run(args: &ReleaseAbortArgs, printer: &Printer) -> Result<()> {
    let reason = args.reason.trim();
    if reason.is_empty() {
        bail!("--reason must be non-empty text");
    }

    let session = Session::open(args.config.as_deref(), args.work.as_deref())?;
    let existing = session.work.latest_journal(&session.plan)?;
    if let Some((_, journal)) = &existing {
        if journal.summary.is_failed() {
            bail!("release {} is already failed", session.plan.release_id);
        }
        if journal.summary.is_complete(&session.plan) {
            bail!(
                "release {} is already complete on all planned destinations and cannot be aborted",
                session.plan.release_id
            );
        }
    }

    let current_state = existing
        .as_ref()
        .map_or(ReleaseState::Planned, |(_, journal)| journal.summary.global);
    if !args.yes {
        printer.warning(&format!(
            "About to permanently abort release {} ({}) currently in state {current_state}",
            session.plan.release_id, session.plan.version
        ));
        for destination in status::ordered(&session.plan.destinations) {
            let state = existing
                .as_ref()
                .and_then(|(_, journal)| journal.summary.state_of(&destination.name))
                .map_or_else(|| "pending".to_owned(), |state| state.to_string());
            printer.kv(&destination.name, &state);
        }
        printer.kv("Reason", reason);
    }

    confirm_action(
        &format!(
            "Abort release {} (irreversible terminal failure)?",
            session.plan.release_id
        ),
        args.yes,
        "abort release",
    )?;

    let aborted_at = super::steps::now();
    let plan_digest = Sha256Digest::of_bytes(&session.plan_bytes);
    let prior_entries = existing.map(|(_, journal)| journal.entries);
    let (reason_bytes, successor) = build_abort_artifacts(
        &session.plan.release_id,
        plan_digest,
        &session.index.created_at,
        prior_entries.as_deref(),
        reason,
        &aborted_at,
    )?;

    let abort_dir = session.work.abort_dir();
    journal::persist_tree(
        &abort_dir,
        &[
            ("abort-reason.json", &reason_bytes),
            ("release-journal.jsonl", &successor),
        ],
        "release abort",
    )?;
    let abort_entries = aos_release_format::state::parse_journal(&successor)?;
    let mut db = super::state_db::StateDb::open_or_init(
        &session.work.state_db(),
        &session.plan,
        plan_digest,
        &session.index.created_at,
    )?;
    db.ingest_and_export_journal(&session.plan, &abort_entries, &session.work.journal())?;
    db.record_stage_transition(
        super::state_db::ReleaseStage::Promote,
        None,
        super::state_db::StageStatus::Failed,
        &plan_digest.to_string(),
        reason,
        &aborted_at,
    )?;
    let canonical_journal = session.work.journal();
    session.work.record_latest_journal(&canonical_journal)?;

    if printer.json_if_active(&serde_json::json!({
        "schema_version": "aos.release.porcelain-abort/v1",
        "release_id": session.plan.release_id,
        "version": session.plan.version,
        "state": "failed",
        "reason": reason,
        "aborted_at": aborted_at,
        "journal": session.work.relative(&canonical_journal),
        "output": abort_dir,
    })) {
        return Ok(());
    }
    printer.success(&format!(
        "Aborted release {} (state: failed); recorded {}",
        session.plan.release_id,
        session.work.relative(&canonical_journal)
    ));
    Ok(())
}

/// Builds the canonical abort reason payload and verified successor journal bytes.
fn build_abort_artifacts(
    release_id: &str,
    plan_digest: Sha256Digest,
    created_at: &str,
    prior_entries: Option<&[JournalEntry]>,
    reason: &str,
    aborted_at: &str,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let reason_bytes = canonical::to_vec(&AbortRecord {
        schema_version: ABORT_REASON_SCHEMA,
        release_id,
        plan_digest,
        reason,
        aborted_at,
    })?;
    let reason_digest = Sha256Digest::of_bytes(&reason_bytes);

    let base_entries = match prior_entries {
        Some(entries) => entries.to_vec(),
        None => vec![JournalEntry {
            schema_version: aos_release_format::RELEASE_JOURNAL_ENTRY.to_owned(),
            sequence: 1,
            previous_entry_digest: None,
            plan_digest,
            manifest_digest: None,
            prior_state: None,
            new_state: ReleaseState::Planned,
            destination: None,
            operation_ids: Vec::new(),
            attachments: Vec::new(),
            recorded_at: created_at.to_owned(),
        }],
    };

    let successor = journal::append(
        &base_entries,
        Transition {
            new_state: ReleaseState::Failed,
            destination: None,
            operation_ids: vec![format!("abort:{reason_digest}")],
            evidence: vec![reason_digest],
            recorded_at: aborted_at.to_owned(),
        },
    )?;
    Ok((reason_bytes, successor))
}

#[cfg(test)]
mod tests {
    use aos_release_format::state::parse_journal;

    use super::*;

    #[test]
    fn abort_creates_valid_failed_journal_from_planned_or_existing_entries() -> Result<()> {
        let plan_digest = Sha256Digest::of_bytes("plan");
        let (reason_bytes, journal_bytes) = build_abort_artifacts(
            "release-2026.10.0",
            plan_digest,
            "2026-10-01T00:00:00Z",
            None,
            "superseded by security fix",
            "2026-10-01T02:00:00Z",
        )?;

        let entries = parse_journal(&journal_bytes)?;
        assert_eq!(entries.len(), 2);
        let summary = aos_release_format::verify::verify_journal(&entries)?;
        assert!(summary.is_failed());
        assert_eq!(
            entries[1].attachments,
            vec![Sha256Digest::of_bytes(&reason_bytes)]
        );

        // Appending a second abort to an already-failed journal fails closed.
        assert!(
            build_abort_artifacts(
                "release-2026.10.0",
                plan_digest,
                "2026-10-01T00:00:00Z",
                Some(&entries),
                "duplicate abort",
                "2026-10-01T03:00:00Z",
            )
            .is_err()
        );
        Ok(())
    }
}
