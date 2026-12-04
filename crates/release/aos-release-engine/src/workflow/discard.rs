//! `aos maintain release discard`: discard an uploaded unreleased candidate.
//!
//! Marks an unpublished `--stop-after-upload` candidate under
//! `publish/<slug>/uploaded/stage.json` as [`StageState::Discarded`], under the
//! same candidate lock `step publish` uses. Refuses candidates whose
//! publication has already started (`releasing` or `released`) or whose
//! revision disagrees with `--stage-revision`.

use std::fs::{self, File};
use std::io::Write as _;
use std::path::Path;

use anyhow::{Context as _, Result, bail, ensure};
use aos_cli_ui::output::Printer;
use aos_registry_format::staging::{StageRecord, StageState};
use aos_release_format::canonical;

use super::super::capture;
use super::{Session, confirm_action};
use crate::options::ReleaseDiscardArgs;

/// Discards an uploaded unreleased candidate for `--to`.
///
/// # Errors
/// Returns an error when the destination has no uploaded candidate, the
/// candidate lock is held, the candidate is already discarded or releasing/
/// released, `--stage-revision` disagrees, confirmation is declined, or
/// persisting `stage.json` fails.
pub(super) fn run(args: &ReleaseDiscardArgs, printer: &Printer) -> Result<()> {
    let session = Session::open(args.config.as_deref(), args.work.as_deref())?;
    let destination = session.destination(&args.to)?.clone();
    let uploaded_dir = session.work.staged_upload(&destination.name);
    let stage_path = uploaded_dir.join("stage.json");
    if !stage_path.is_file() {
        bail!(
            "{} has no uploaded candidate at {}",
            destination.name,
            session.work.relative(&uploaded_dir)
        );
    }

    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(uploaded_dir.join(".stage.lock"))
        .with_context(|| format!("opening candidate lock in {}", uploaded_dir.display()))?;
    lock.try_lock()
        .context("another process is updating or finalizing this candidate")?;

    let bytes = capture::control_file(&stage_path, "candidate stage record")?;
    let mut record: StageRecord =
        serde_json::from_slice(&bytes).context("decoding candidate stage record")?;
    validate_discardable(&record, &destination.name, args.stage_revision)?;

    confirm_action(
        &format!(
            "Discard uploaded candidate {} revision {} for {}?",
            record.revision.id, record.revision.revision, destination.name
        ),
        args.yes,
        "discard uploaded candidate",
    )?;

    record.state = StageState::Discarded;
    persist_stage_record(&stage_path, &record)?;
    drop(lock);

    if printer.json_if_active(&serde_json::json!({
        "schema_version": "aos.release.porcelain-discard/v1",
        "release_id": session.plan.release_id,
        "destination": destination.name,
        "candidate_id": record.revision.id,
        "stage_revision": record.revision.revision,
        "state": "discarded",
        "stage_path": session.work.relative(&stage_path),
    })) {
        return Ok(());
    }
    printer.success(&format!(
        "Discarded uploaded candidate {} revision {} for {}",
        record.revision.id, record.revision.revision, destination.name
    ));
    Ok(())
}

/// Validates that `record` can be discarded and matches `expected_revision`.
fn validate_discardable(
    record: &StageRecord,
    destination: &str,
    expected_revision: Option<u64>,
) -> Result<()> {
    record.revision.validate()?;
    if let Some(expected) = expected_revision {
        ensure!(
            expected == record.revision.revision,
            "candidate revision changed: expected {expected}, current {}",
            record.revision.revision
        );
    }
    match record.state {
        StageState::Draft | StageState::Ready => Ok(()),
        StageState::Discarded => bail!(
            "{destination} candidate revision {} is already discarded",
            record.revision.revision
        ),
        StageState::Releasing | StageState::Released => bail!(
            "{destination} candidate revision {} is already {:?} and cannot be discarded",
            record.revision.revision,
            record.state
        ),
    }
}

/// Atomically replaces `stage.json` with canonical JSON bytes.
fn persist_stage_record(path: &Path, record: &StageRecord) -> Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let bytes = canonical::to_vec(record)?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    temporary.write_all(&bytes)?;
    temporary.as_file_mut().sync_all()?;
    temporary
        .persist(path)
        .map_err(|error| error.error)
        .with_context(|| format!("updating {}", path.display()))?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use aos_registry_format::staging::{STAGE_SCHEMA, StageRevision, inventory_digest};

    use super::*;

    fn record_in(state: StageState, revision: u64) -> StageRecord {
        StageRecord {
            revision: StageRevision {
                schema: STAGE_SCHEMA.into(),
                id: "candidate-1".into(),
                registry: "andyl/experimental".into(),
                revision,
                release_id: "2026.10.0".into(),
                source_branch: "master".into(),
                commit: "a".repeat(40),
                inventory_digest: inventory_digest(&[]).expect("empty digest"),
                inventory: Vec::new(),
                container: None,
                publication: Vec::new(),
                store_roots: Vec::new(),
            },
            state,
            released_version: (state == StageState::Released).then(|| "2026.10.0".into()),
        }
    }

    #[test]
    fn discard_accepts_draft_and_ready_and_rejects_releasing_released_or_mismatched_revision() {
        assert!(
            validate_discardable(&record_in(StageState::Ready, 2), "staging/edge", Some(2)).is_ok()
        );
        assert!(
            validate_discardable(&record_in(StageState::Draft, 1), "staging/edge", None).is_ok()
        );
        assert!(
            validate_discardable(&record_in(StageState::Ready, 2), "staging/edge", Some(1))
                .is_err()
        );
        assert!(
            validate_discardable(&record_in(StageState::Discarded, 2), "staging/edge", None)
                .is_err()
        );
        assert!(
            validate_discardable(&record_in(StageState::Releasing, 2), "staging/edge", None)
                .is_err()
        );
        assert!(
            validate_discardable(&record_in(StageState::Released, 2), "staging/edge", None)
                .is_err()
        );
    }
}
