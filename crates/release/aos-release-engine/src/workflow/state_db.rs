//! Durable SQLite state ledger (`<work>/state.sqlite`) for the 6-stage
//! resumable release engine and single canonical `<work>/journal.jsonl` export.
//!
//! Every release work directory maintains one hardened SQLite ledger opened
//! through [`aos_fs::sqlite`] (`SQLITE_OPEN_NOFOLLOW`,
//! `SQLITE_DBCONFIG_DEFENSIVE`, `foreign_keys = ON`, `trusted_schema = OFF`,
//! `synchronous = EXTRA`). The ledger tracks:
//!
//! ```text
//! release_meta         immutable release identity and frozen plan digest
//! stage_transitions    append-only transitions across the 6 canonical stages:
//!                      plan -> build -> sign -> publish -> verify -> promote
//! item_checkpoints     per-item resumable settlement keyed by (stage, item_key)
//!                      with input_digest invalidation so interrupted runs never
//!                      re-sign or re-upload already-settled items
//! journal_entries      hash-chained canonical JournalEntry rows exported
//!                      atomically to one authoritative <work>/journal.jsonl
//! destination_halts    audited rollout halt records that immediately block
//!                      further ring expansion for a destination
//! emergency_overrides  audited operator emergency overrides recording reason
//!                      and justification without weakening crypto or TUF floors
//! ```

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use aos_fs::AtomicWriteOptions;
use aos_fs::sqlite::{SqliteProfile, open as open_sqlite};
use aos_release_coordinator::journal::{self, Journal};
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::plan::ReleasePlan;
use aos_release_format::state::JournalEntry;
use rusqlite::{Connection, OptionalExtension as _, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use super::planner::Step;

/// Exact schema identifier stored in `release_meta`.
pub const STATE_DB_SCHEMA: &str = "aos.release.state-db/v1";

/// SQLite `PRAGMA user_version` for [`STATE_DB_SCHEMA`].
const SCHEMA_USER_VERSION: i64 = 1;

/// Busy timeout for read-only ledger inspection.
const READ_ONLY_BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// Canonical six stages of the resumable release state machine.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReleaseStage {
    /// Source identity, contract binding, and frozen `plan.json`.
    Plan,
    /// Nix derivation realization and predecessor-attested delta `--check`.
    Build,
    /// Image, container, registry, cache, advisory, assembly, and manifest signing.
    Sign,
    /// Surface TUF/timestamp composition and immutable artifact publication.
    Publish,
    /// Offline bundle verification and hold-point qualification verification.
    Verify,
    /// Progressive rollout ring advancement and channel completion.
    Promote,
}

impl ReleaseStage {
    /// All six canonical stages in pipeline order.
    pub const ALL: [Self; 6] = [
        Self::Plan,
        Self::Build,
        Self::Sign,
        Self::Publish,
        Self::Verify,
        Self::Promote,
    ];

    /// Returns the stable lowercase string spelling stored in SQLite.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Plan => "plan",
            Self::Build => "build",
            Self::Sign => "sign",
            Self::Publish => "publish",
            Self::Verify => "verify",
            Self::Promote => "promote",
        }
    }

    /// Maps a planner leaf [`Step`] onto its owning canonical [`ReleaseStage`].
    #[must_use]
    pub(super) const fn for_step(step: &Step) -> Self {
        match step {
            Step::Build => Self::Build,
            Step::FinalizeImages(_)
            | Step::FinalizeContainers(_)
            | Step::PrepareContainer
            | Step::PrepareRegistry
            | Step::AcceptTransaction
            | Step::FinalizeRegistry
            | Step::FinalizeCache
            | Step::GenerateAdvisoryDisposition
            | Step::Assemble
            | Step::PrepareFinalizeSigning
            | Step::Finalize => Self::Sign,
            Step::Record
            | Step::PrepareTufSigning
            | Step::PrepareTufSnapshotSigning
            | Step::Tuf
            | Step::PrepareTimestampSigning
            | Step::RefreshTimestamp
            | Step::RetireTimestamp
            | Step::ComposeSurface
            | Step::Publish
            | Step::PublishTimestamp => Self::Publish,
            Step::Verify | Step::Retire(_) | Step::Collect(_) | Step::Admit(_) => Self::Verify,
            Step::AdvanceRing(_) | Step::Complete => Self::Promote,
        }
    }
}

impl fmt::Display for ReleaseStage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for ReleaseStage {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "plan" => Ok(Self::Plan),
            "build" => Ok(Self::Build),
            "sign" => Ok(Self::Sign),
            "publish" => Ok(Self::Publish),
            "verify" => Ok(Self::Verify),
            "promote" => Ok(Self::Promote),
            other => bail!("unknown release stage {other:?}"),
        }
    }
}

/// Lifecycle state recorded for one stage transition in `stage_transitions`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum StageStatus {
    /// Stage has not started yet.
    Pending,
    /// Stage is currently executing.
    InProgress,
    /// Stage paused awaiting an operator review, signature share, or soak window.
    Waiting,
    /// Stage finished cleanly and its outputs are durably committed.
    Completed,
    /// Stage was explicitly halted by an operator rollout halt.
    Halted,
    /// Stage terminated with an error (resumable after resolving the fault).
    Failed,
}

impl StageStatus {
    /// Returns the stable lowercase string spelling stored in SQLite.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::InProgress => "in-progress",
            Self::Waiting => "waiting",
            Self::Completed => "completed",
            Self::Halted => "halted",
            Self::Failed => "failed",
        }
    }
}

impl fmt::Display for StageStatus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for StageStatus {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "pending" => Ok(Self::Pending),
            "in-progress" => Ok(Self::InProgress),
            "waiting" => Ok(Self::Waiting),
            "completed" => Ok(Self::Completed),
            "halted" => Ok(Self::Halted),
            "failed" => Ok(Self::Failed),
            other => bail!("unknown stage status {other:?}"),
        }
    }
}

/// Settlement state of one resumable item checkpoint inside a stage.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CheckpointStatus {
    /// Item queued but not yet started.
    Pending,
    /// Item started; if interrupted before settlement it will safely retry.
    InProgress,
    /// Item durably committed and verified; skipped on resume when `input_digest` matches.
    Settled,
    /// Item failed; retried on next resume without affecting settled siblings.
    Failed,
}

impl CheckpointStatus {
    /// Returns the stable lowercase string spelling stored in SQLite.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::InProgress => "in-progress",
            Self::Settled => "settled",
            Self::Failed => "failed",
        }
    }
}

impl FromStr for CheckpointStatus {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "pending" => Ok(Self::Pending),
            "in-progress" => Ok(Self::InProgress),
            "settled" => Ok(Self::Settled),
            "failed" => Ok(Self::Failed),
            other => bail!("unknown checkpoint status {other:?}"),
        }
    }
}

/// One audited rollout halt record stored in `<work>/state.sqlite`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct HaltLedgerEntry {
    /// Planned destination whose rollout is halted.
    pub destination: String,
    /// Non-empty operator reason for the halt.
    pub reason: String,
    /// Operator identity recorded at halt time.
    pub operator_identity: String,
    /// SHA-256 digest of the canonical halt record file.
    pub halt_digest: String,
    /// RFC 3339 UTC timestamp of the halt.
    pub recorded_at: String,
}

/// One audited emergency override record stored in `<work>/state.sqlite`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct EmergencyOverrideLedgerEntry {
    /// Planned destination covered by the emergency override.
    pub destination: String,
    /// Incident identifier or concise reason.
    pub reason: String,
    /// Detailed operational justification.
    pub justification: String,
    /// Operator identity recorded at override time.
    pub operator_identity: String,
    /// SHA-256 digest of the canonical emergency override record file.
    pub override_digest: String,
    /// RFC 3339 UTC timestamp of the override.
    pub recorded_at: String,
}

/// Parameters for creating or updating one resumable item checkpoint.
#[derive(Clone, Copy, Debug)]
pub(super) struct ItemCheckpoint<'a> {
    /// Owning canonical release stage.
    pub(super) stage: ReleaseStage,
    /// Stable per-item key within `stage`.
    pub(super) item_key: &'a str,
    /// New settlement status.
    pub(super) status: CheckpointStatus,
    /// Digest of inputs bound by this checkpoint.
    pub(super) input_digest: &'a str,
    /// Optional digest of committed outputs once settled.
    pub(super) output_digest: Option<&'a str>,
    /// Human-readable status or diagnostic detail.
    pub(super) detail: &'a str,
    /// RFC 3339 UTC timestamp.
    pub(super) updated_at: &'a str,
}

/// Snapshot of one canonical stage's newest observed status.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct StageSummary {
    /// Canonical stage.
    pub stage: ReleaseStage,
    /// Latest recorded status for this stage.
    pub status: StageStatus,
    /// Destination scope, or empty for release-wide stages.
    pub destination: String,
    /// Human-readable detail of the latest transition.
    pub detail: String,
    /// RFC 3339 UTC timestamp of the latest transition.
    pub recorded_at: String,
}

/// Handle to one release work directory's `<work>/state.sqlite` ledger.
pub(super) struct StateDb {
    conn: Connection,
}

impl StateDb {
    /// Opens or initializes `<work>/state.sqlite` for writing with strict
    /// `0o600` permissions (never following symlinks) and verifies that its
    /// `release_meta` matches `plan` and `plan_digest`.
    ///
    /// # Errors
    ///
    /// Returns an error when `db_path` is a symlink or non-regular file, the
    /// database cannot be opened or hardened, schema initialization fails, or
    /// an existing database belongs to another release or plan digest.
    pub(super) fn open_or_init(
        db_path: &Path,
        plan: &ReleasePlan,
        plan_digest: Sha256Digest,
        created_at: &str,
    ) -> Result<Self> {
        if let Some(parent) = db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating state ledger parent {}", parent.display()))?;
        }
        ensure_private_ledger_file(db_path)?;
        let mut conn = open_sqlite(db_path, SqliteProfile::strict_delete_journal())
            .with_context(|| format!("opening release state ledger {}", db_path.display()))?;
        init_schema(&mut conn, plan, plan_digest, created_at)?;
        Ok(Self { conn })
    }

    /// Opens an existing `<work>/state.sqlite` in read-only mode without
    /// mutating the filesystem.
    ///
    /// Returns `Ok(None)` only when `db_path` does not exist; any symlink
    /// (including a dangling symlink) or non-regular file fails closed.
    ///
    /// # Errors
    ///
    /// Returns an error when `db_path` is a symlink or non-regular file, or
    /// exists and cannot be opened read-only or fails SQLite hardening.
    pub(super) fn open_read_only(db_path: &Path) -> Result<Option<Self>> {
        let meta = match std::fs::symlink_metadata(db_path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("inspecting release state ledger {}", db_path.display())
                });
            }
        };
        if !meta.file_type().is_file() {
            bail!(
                "release state ledger {} must be a regular file",
                db_path.display()
            );
        }
        let conn = open_sqlite(
            db_path,
            SqliteProfile::ReadOnly {
                busy_timeout: READ_ONLY_BUSY_TIMEOUT,
            },
        )
        .with_context(|| {
            format!(
                "opening read-only release state ledger {}",
                db_path.display()
            )
        })?;
        Ok(Some(Self { conn }))
    }

    /// Atomically appends one stage state transition to `stage_transitions`.
    ///
    /// # Errors
    ///
    /// Returns an error when the SQLite transaction fails to commit.
    pub(super) fn record_stage_transition(
        &mut self,
        stage: ReleaseStage,
        destination: Option<&str>,
        status: StageStatus,
        input_digest: &str,
        detail: &str,
        recorded_at: &str,
    ) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .context("starting stage transition transaction")?;
        tx.execute(
            "INSERT INTO stage_transitions (stage, destination, status, input_digest, detail, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                stage.as_str(),
                destination.unwrap_or(""),
                status.as_str(),
                input_digest,
                detail,
                recorded_at,
            ],
        )
        .context("recording stage transition")?;
        tx.execute(
            "UPDATE release_meta SET updated_at = ?1 WHERE id = 1",
            params![recorded_at],
        )
        .context("updating release_meta timestamp")?;
        tx.commit().context("committing stage transition")?;
        Ok(())
    }

    /// Atomically creates or updates a resumable item checkpoint.
    ///
    /// # Errors
    ///
    /// Returns an error when the SQLite transaction fails to commit.
    pub(super) fn upsert_checkpoint(&mut self, checkpoint: &ItemCheckpoint<'_>) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .context("starting checkpoint transaction")?;
        tx.execute(
            "INSERT INTO item_checkpoints (stage, item_key, status, input_digest, output_digest, detail, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(stage, item_key) DO UPDATE SET
               status = excluded.status,
               input_digest = excluded.input_digest,
               output_digest = excluded.output_digest,
               detail = excluded.detail,
               updated_at = excluded.updated_at",
            params![
                checkpoint.stage.as_str(),
                checkpoint.item_key,
                checkpoint.status.as_str(),
                checkpoint.input_digest,
                checkpoint.output_digest,
                checkpoint.detail,
                checkpoint.updated_at,
            ],
        )
        .context("upserting item checkpoint")?;
        tx.commit().context("committing item checkpoint")?;
        Ok(())
    }

    /// Returns whether `(stage, item_key)` is already durably [`CheckpointStatus::Settled`]
    /// for the exact `expected_input_digest`.
    ///
    /// # Errors
    ///
    /// Returns an error when querying SQLite fails.
    pub(super) fn is_checkpoint_settled(
        &self,
        stage: ReleaseStage,
        item_key: &str,
        expected_input_digest: &str,
    ) -> Result<bool> {
        let row: Option<(String, String)> = self
            .conn
            .query_row(
                "SELECT status, input_digest FROM item_checkpoints WHERE stage = ?1 AND item_key = ?2",
                params![stage.as_str(), item_key],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .context("querying item checkpoint")?;
        Ok(matches!(
            row,
            Some((status, digest))
                if status == CheckpointStatus::Settled.as_str()
                    && digest == expected_input_digest
        ))
    }

    /// Verifies `entries` against `plan` and existing ledger entries (enforcing
    /// strict prefix continuity with zero divergence), atomically commits them
    /// into `journal_entries`, and atomically exports the single canonical
    /// `<work>/journal.jsonl` file.
    ///
    /// # Errors
    ///
    /// Returns an error if `entries` fails journal verification, diverges from
    /// any already-committed entry in `state.sqlite`, or cannot be exported.
    pub(super) fn ingest_and_export_journal(
        &mut self,
        plan: &ReleasePlan,
        entries: &[JournalEntry],
        export_path: &Path,
    ) -> Result<()> {
        aos_release_format::verify::verify_journal_for_plan(plan, entries)
            .context("verifying journal entries before ledger commit")?;

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .context("starting journal ingestion transaction")?;

        let existing: Vec<(i64, String)> = {
            let mut stmt = tx
                .prepare("SELECT sequence, entry_digest FROM journal_entries ORDER BY sequence ASC")
                .context("preparing existing journal lookup")?;
            let rows = stmt
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                .context("reading existing journal entries")?;
            rows.collect::<rusqlite::Result<Vec<_>>>()
                .context("collecting existing journal entries")?
        };

        if entries.len() < existing.len() {
            bail!(
                "incoming journal ({} entries) is shorter than committed ledger ({} entries)",
                entries.len(),
                existing.len()
            );
        }

        for (index, entry) in entries.iter().enumerate() {
            let seq = i64::try_from(entry.sequence).context("journal sequence exceeds i64")?;
            let digest = entry.digest()?.to_string();
            let canonical_json = String::from_utf8(canonical::to_vec(entry)?)
                .context("canonical journal entry is not UTF-8")?;
            let prev = entry.previous_entry_digest.map(|value| value.to_string());

            if let Some((existing_seq, existing_digest)) = existing.get(index) {
                if *existing_seq != seq || *existing_digest != digest {
                    bail!(
                        "journal entry at sequence {} diverges from committed ledger state",
                        entry.sequence
                    );
                }
                continue;
            }

            tx.execute(
                "INSERT INTO journal_entries (sequence, entry_digest, previous_entry_digest, canonical_json, recorded_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![seq, digest, prev, canonical_json, entry.recorded_at],
            )
            .with_context(|| format!("inserting journal entry sequence {}", entry.sequence))?;
        }

        if let Some(last) = entries.last() {
            tx.execute(
                "UPDATE release_meta SET updated_at = ?1 WHERE id = 1",
                params![last.recorded_at],
            )
            .context("updating release_meta timestamp from journal")?;
        }

        tx.commit().context("committing journal entries")?;

        let exported_bytes = journal::encode(entries)?;
        aos_fs::write_atomic(export_path, &exported_bytes, AtomicWriteOptions::new())
            .with_context(|| format!("exporting canonical journal {}", export_path.display()))?;
        Ok(())
    }

    /// Reads and verifies the canonical [`Journal`] stored in `state.sqlite`.
    ///
    /// Returns `Ok(None)` if no journal entries have been committed yet.
    ///
    /// # Errors
    ///
    /// Returns an error if stored entries are corrupted or fail verification
    /// against `plan`.
    pub(super) fn load_journal(&self, plan: &ReleasePlan) -> Result<Option<Journal>> {
        let mut stmt = self
            .conn
            .prepare("SELECT canonical_json FROM journal_entries ORDER BY sequence ASC")
            .context("preparing journal_entries query")?;
        let raw_rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .context("reading journal_entries")?
            .collect::<rusqlite::Result<Vec<_>>>()
            .context("collecting journal_entries")?;
        if raw_rows.is_empty() {
            return Ok(None);
        }

        let mut bytes = Vec::new();
        for line in &raw_rows {
            bytes.extend_from_slice(line.as_bytes());
            bytes.push(b'\n');
        }
        let entries = aos_release_format::state::parse_journal(&bytes)?;
        let summary = aos_release_format::verify::verify_journal_for_plan(plan, &entries)?;
        Ok(Some(Journal {
            bytes,
            entries,
            summary,
        }))
    }

    /// Atomically records an active rollout halt for `destination`.
    ///
    /// # Errors
    ///
    /// Returns an error when the SQLite transaction fails to commit.
    pub(super) fn record_halt(&mut self, entry: &HaltLedgerEntry) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .context("starting rollout halt transaction")?;
        tx.execute(
            "INSERT INTO destination_halts (destination, reason, operator_identity, halt_digest, active, recorded_at)
             VALUES (?1, ?2, ?3, ?4, 1, ?5)",
            params![
                entry.destination,
                entry.reason,
                entry.operator_identity,
                entry.halt_digest,
                entry.recorded_at,
            ],
        )
        .context("recording destination halt")?;
        tx.execute(
            "INSERT INTO stage_transitions (stage, destination, status, input_digest, detail, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                ReleaseStage::Promote.as_str(),
                entry.destination,
                StageStatus::Halted.as_str(),
                entry.halt_digest,
                entry.reason,
                entry.recorded_at,
            ],
        )
        .context("recording halted stage transition")?;
        tx.execute(
            "UPDATE release_meta SET updated_at = ?1 WHERE id = 1",
            params![entry.recorded_at],
        )
        .context("updating release_meta timestamp for halt")?;
        tx.commit().context("committing rollout halt")?;
        Ok(())
    }

    /// Returns the newest active rollout halt for `destination`, if any.
    ///
    /// # Errors
    ///
    /// Returns an error when querying `destination_halts` fails.
    pub(super) fn active_halt(&self, destination: &str) -> Result<Option<HaltLedgerEntry>> {
        self.conn
            .query_row(
                "SELECT destination, reason, operator_identity, halt_digest, recorded_at
                 FROM destination_halts
                 WHERE destination = ?1 AND active = 1
                 ORDER BY id DESC
                 LIMIT 1",
                params![destination],
                |row| {
                    Ok(HaltLedgerEntry {
                        destination: row.get(0)?,
                        reason: row.get(1)?,
                        operator_identity: row.get(2)?,
                        halt_digest: row.get(3)?,
                        recorded_at: row.get(4)?,
                    })
                },
            )
            .optional()
            .context("querying active destination halt")
    }

    /// Returns all active rollout halts across all destinations, ordered oldest
    /// first.
    ///
    /// # Errors
    ///
    /// Returns an error when querying `destination_halts` fails.
    pub(super) fn all_active_halts(&self) -> Result<Vec<HaltLedgerEntry>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT destination, reason, operator_identity, halt_digest, recorded_at
                 FROM destination_halts
                 WHERE active = 1
                 ORDER BY id ASC",
            )
            .context("preparing all active halts query")?;
        let rows = stmt
            .query_map([], |row| {
                Ok(HaltLedgerEntry {
                    destination: row.get(0)?,
                    reason: row.get(1)?,
                    operator_identity: row.get(2)?,
                    halt_digest: row.get(3)?,
                    recorded_at: row.get(4)?,
                })
            })
            .context("querying all active halts")?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("collecting all active halts")
    }

    /// Atomically records an audited emergency override for `destination`.
    ///
    /// # Errors
    ///
    /// Returns an error when the SQLite transaction fails to commit.
    pub(super) fn record_emergency_override(
        &mut self,
        entry: &EmergencyOverrideLedgerEntry,
    ) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .context("starting emergency override transaction")?;
        tx.execute(
            "INSERT INTO emergency_overrides
               (destination, reason, justification, operator_identity, override_digest, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                entry.destination,
                entry.reason,
                entry.justification,
                entry.operator_identity,
                entry.override_digest,
                entry.recorded_at,
            ],
        )
        .context("recording emergency override")?;
        tx.execute(
            "INSERT INTO stage_transitions (stage, destination, status, input_digest, detail, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                ReleaseStage::Promote.as_str(),
                entry.destination,
                StageStatus::InProgress.as_str(),
                entry.override_digest,
                format!("emergency-override: {} ({})", entry.reason, entry.justification),
                entry.recorded_at,
            ],
        )
        .context("recording emergency override stage transition")?;
        tx.execute(
            "UPDATE release_meta SET updated_at = ?1 WHERE id = 1",
            params![entry.recorded_at],
        )
        .context("updating release_meta timestamp for emergency override")?;
        tx.commit().context("committing emergency override")?;
        Ok(())
    }

    /// Returns all recorded emergency overrides for `destination`, ordered
    /// oldest first.
    ///
    /// # Errors
    ///
    /// Returns an error when querying `emergency_overrides` fails.
    pub(super) fn emergency_overrides(
        &self,
        destination: &str,
    ) -> Result<Vec<EmergencyOverrideLedgerEntry>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT destination, reason, justification, operator_identity, override_digest, recorded_at
                 FROM emergency_overrides
                 WHERE destination = ?1
                 ORDER BY id ASC",
            )
            .context("preparing emergency_overrides query")?;
        let rows = stmt
            .query_map(params![destination], |row| {
                Ok(EmergencyOverrideLedgerEntry {
                    destination: row.get(0)?,
                    reason: row.get(1)?,
                    justification: row.get(2)?,
                    operator_identity: row.get(3)?,
                    override_digest: row.get(4)?,
                    recorded_at: row.get(5)?,
                })
            })
            .context("querying emergency_overrides")?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("collecting emergency_overrides")
    }

    /// Returns all recorded emergency overrides across all destinations,
    /// ordered oldest first.
    ///
    /// # Errors
    ///
    /// Returns an error when querying `emergency_overrides` fails.
    pub(super) fn all_emergency_overrides(&self) -> Result<Vec<EmergencyOverrideLedgerEntry>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT destination, reason, justification, operator_identity, override_digest, recorded_at
                 FROM emergency_overrides
                 ORDER BY id ASC",
            )
            .context("preparing all emergency_overrides query")?;
        let rows = stmt
            .query_map([], |row| {
                Ok(EmergencyOverrideLedgerEntry {
                    destination: row.get(0)?,
                    reason: row.get(1)?,
                    justification: row.get(2)?,
                    operator_identity: row.get(3)?,
                    override_digest: row.get(4)?,
                    recorded_at: row.get(5)?,
                })
            })
            .context("querying all emergency_overrides")?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("collecting all emergency_overrides")
    }

    /// Returns the newest recorded status for each canonical stage present in
    /// the ledger.
    ///
    /// # Errors
    ///
    /// Returns an error when querying `stage_transitions` or parsing stored
    /// enum values fails.
    pub(super) fn stage_summaries(&self) -> Result<BTreeMap<ReleaseStage, StageSummary>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT stage, destination, status, detail, recorded_at
                 FROM stage_transitions
                 ORDER BY id ASC",
            )
            .context("preparing stage_transitions query")?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                ))
            })
            .context("querying stage_transitions")?;

        let mut summaries = BTreeMap::new();
        for row in rows {
            let (stage_raw, destination, status_raw, detail, recorded_at) =
                row.context("reading stage_transitions row")?;
            let stage = ReleaseStage::from_str(&stage_raw)?;
            let status = StageStatus::from_str(&status_raw)?;
            summaries.insert(
                stage,
                StageSummary {
                    stage,
                    status,
                    destination,
                    detail,
                    recorded_at,
                },
            );
        }
        Ok(summaries)
    }
}

/// Creates `db_path` atomically with `0o600` permissions if absent (never
/// following symlinks), or validates that an existing `db_path` is a regular
/// file and enforces `0o600` permissions via `fchmod` on an `O_NOFOLLOW` fd.
fn ensure_private_ledger_file(db_path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(db_path) {
        Ok(meta) => {
            if !meta.file_type().is_file() {
                bail!(
                    "release state ledger {} must be a regular file",
                    db_path.display()
                );
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let _ = rustix::fs::open(
                db_path,
                rustix::fs::OFlags::CREATE
                    | rustix::fs::OFlags::EXCL
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::RDWR,
                rustix::fs::Mode::from_raw_mode(0o600),
            )
            .with_context(|| format!("creating private state ledger {}", db_path.display()))?;
        }
        Err(error) => {
            return Err(error)
                .with_context(|| format!("inspecting release state ledger {}", db_path.display()));
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        let fd = rustix::fs::open(
            db_path,
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NOFOLLOW,
            rustix::fs::Mode::empty(),
        )
        .with_context(|| format!("opening state ledger {} for chmod", db_path.display()))?;
        let file = std::fs::File::from(fd);
        if !file.metadata()?.file_type().is_file() {
            bail!(
                "release state ledger {} must be a regular file",
                db_path.display()
            );
        }
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .with_context(|| {
                format!(
                    "enforcing 0600 permissions on release state ledger {}",
                    db_path.display()
                )
            })?;
    }
    Ok(())
}

fn init_schema(
    conn: &mut Connection,
    plan: &ReleasePlan,
    plan_digest: Sha256Digest,
    created_at: &str,
) -> Result<()> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .context("starting state.sqlite schema transaction")?;

    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS release_meta (
             id INTEGER PRIMARY KEY CHECK (id = 1),
             schema_version TEXT NOT NULL,
             release_id TEXT NOT NULL,
             version TEXT NOT NULL,
             registry TEXT NOT NULL,
             plan_digest TEXT NOT NULL,
             created_at TEXT NOT NULL,
             updated_at TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS stage_transitions (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             stage TEXT NOT NULL,
             destination TEXT NOT NULL DEFAULT '',
             status TEXT NOT NULL,
             input_digest TEXT NOT NULL,
             detail TEXT NOT NULL DEFAULT '',
             recorded_at TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS item_checkpoints (
             stage TEXT NOT NULL,
             item_key TEXT NOT NULL,
             status TEXT NOT NULL,
             input_digest TEXT NOT NULL,
             output_digest TEXT,
             detail TEXT NOT NULL DEFAULT '',
             updated_at TEXT NOT NULL,
             PRIMARY KEY (stage, item_key)
         );
         CREATE TABLE IF NOT EXISTS journal_entries (
             sequence INTEGER PRIMARY KEY,
             entry_digest TEXT NOT NULL UNIQUE,
             previous_entry_digest TEXT,
             canonical_json TEXT NOT NULL,
             recorded_at TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS destination_halts (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             destination TEXT NOT NULL,
             reason TEXT NOT NULL,
             operator_identity TEXT NOT NULL,
             halt_digest TEXT NOT NULL UNIQUE,
             active INTEGER NOT NULL DEFAULT 1,
             recorded_at TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS emergency_overrides (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             destination TEXT NOT NULL,
             reason TEXT NOT NULL,
             justification TEXT NOT NULL,
             operator_identity TEXT NOT NULL,
             override_digest TEXT NOT NULL UNIQUE,
             recorded_at TEXT NOT NULL
         );",
    )
    .context("initializing state.sqlite tables")?;

    let existing: Option<(String, String, String, String)> = tx
        .query_row(
            "SELECT schema_version, release_id, registry, plan_digest FROM release_meta WHERE id = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()
        .context("reading release_meta")?;

    let plan_digest_str = plan_digest.to_string();
    match existing {
        Some((schema, release_id, registry, stored_digest)) => {
            if schema != STATE_DB_SCHEMA {
                bail!("unsupported state.sqlite schema version: {schema}");
            }
            if release_id != plan.release_id || registry != plan.registry {
                bail!(
                    "state.sqlite belongs to {registry}/{release_id}, not {}/{}",
                    plan.registry,
                    plan.release_id
                );
            }
            // Allow updating plan_digest only if a profile override re-froze an unbuilt plan
            // (no journal entries exist yet). Once build/journal entries exist, plan_digest is frozen.
            if stored_digest != plan_digest_str {
                let journal_count: i64 = tx
                    .query_row("SELECT COUNT(*) FROM journal_entries", [], |row| row.get(0))
                    .context("counting journal entries during plan digest check")?;
                if journal_count > 0 {
                    bail!(
                        "state.sqlite binds plan digest {stored_digest}, refusing foreign plan {plan_digest_str}"
                    );
                }
                tx.execute(
                    "UPDATE release_meta SET plan_digest = ?1, updated_at = ?2 WHERE id = 1",
                    params![plan_digest_str, created_at],
                )
                .context("updating re-frozen unbuilt plan digest in state.sqlite")?;
            }
        }
        None => {
            tx.execute(
                "INSERT INTO release_meta
                   (id, schema_version, release_id, version, registry, plan_digest, created_at, updated_at)
                 VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?6)",
                params![
                    STATE_DB_SCHEMA,
                    plan.release_id,
                    plan.version,
                    plan.registry,
                    plan_digest_str,
                    created_at,
                ],
            )
            .context("inserting release_meta")?;
            tx.execute(
                "INSERT INTO stage_transitions (stage, destination, status, input_digest, detail, recorded_at)
                 VALUES (?1, '', ?2, ?3, 'plan frozen', ?4)",
                params![
                    ReleaseStage::Plan.as_str(),
                    StageStatus::Completed.as_str(),
                    plan_digest_str,
                    created_at,
                ],
            )
            .context("recording initial Plan completion in state.sqlite")?;
        }
    }

    tx.pragma_update(None, "user_version", SCHEMA_USER_VERSION)
        .context("setting state.sqlite user_version")?;
    tx.commit().context("committing state.sqlite schema")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use aos_release_format::state::ReleaseState;

    use super::*;

    fn sample_entries(plan_digest: Sha256Digest) -> Result<Vec<JournalEntry>> {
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
        Ok(vec![planned, built])
    }

    #[test]
    fn state_db_persists_six_stages_checkpoints_single_journal_halts_and_overrides() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db_path = dir.path().join("state.sqlite");
        let journal_path = dir.path().join("journal.jsonl");
        let plan = crate::workflow::testing::sample_plan("release-2026.10.0-dev.20261001.1")?;
        let plan_digest = Sha256Digest::of_bytes(canonical::to_vec(&plan)?);

        let mut db = StateDb::open_or_init(&db_path, &plan, plan_digest, "2026-10-01T00:00:00Z")?;

        // Initial Plan stage is automatically recorded as Completed.
        let summaries = db.stage_summaries()?;
        assert_eq!(
            summaries.get(&ReleaseStage::Plan).map(|s| s.status),
            Some(StageStatus::Completed)
        );

        // Record resumable item checkpoint and verify input-digest binding.
        db.upsert_checkpoint(&ItemCheckpoint {
            stage: ReleaseStage::Sign,
            item_key: "image:server:x86_64-linux",
            status: CheckpointStatus::Settled,
            input_digest: "sha256:input-a",
            output_digest: Some("sha256:output-a"),
            detail: "finalized",
            updated_at: "2026-10-01T01:30:00Z",
        })?;
        assert!(db.is_checkpoint_settled(
            ReleaseStage::Sign,
            "image:server:x86_64-linux",
            "sha256:input-a"
        )?);
        assert!(!db.is_checkpoint_settled(
            ReleaseStage::Sign,
            "image:server:x86_64-linux",
            "sha256:input-b"
        )?);

        // Ingest journal and verify single canonical export to <work>/journal.jsonl.
        let entries = sample_entries(plan_digest)?;
        db.ingest_and_export_journal(&plan, &entries, &journal_path)?;
        assert!(journal_path.is_file());
        let exported = Journal::read(&journal_path, "exported journal")?;
        assert_eq!(exported.entries, entries);

        // Diverging journal fails closed!
        let mut diverging = entries.clone();
        diverging[1].operation_ids = vec!["different-op".to_owned()];
        assert!(
            db.ingest_and_export_journal(&plan, &diverging, &journal_path)
                .is_err()
        );

        // Record halt and emergency override, then reopen read-only to confirm durability.
        let halt = HaltLedgerEntry {
            destination: "production/edge".to_owned(),
            reason: "elevated error rate on ring 1".to_owned(),
            operator_identity: "evidence-1".to_owned(),
            halt_digest: Sha256Digest::of_bytes(b"halt-1").to_string(),
            recorded_at: "2026-10-01T02:00:00Z".to_owned(),
        };
        db.record_halt(&halt)?;

        let emergency = EmergencyOverrideLedgerEntry {
            destination: "production/edge".to_owned(),
            reason: "INC-2026-1001".to_owned(),
            justification: "zero-day kernel mitigation".to_owned(),
            operator_identity: "evidence-1".to_owned(),
            override_digest: Sha256Digest::of_bytes(b"override-1").to_string(),
            recorded_at: "2026-10-01T02:05:00Z".to_owned(),
        };
        db.record_emergency_override(&emergency)?;
        drop(db);

        let ro = StateDb::open_read_only(&db_path)?.context("state.sqlite should exist")?;
        assert_eq!(ro.active_halt("production/edge")?, Some(halt));
        assert_eq!(ro.active_halt("staging/edge")?, None);
        assert_eq!(ro.emergency_overrides("production/edge")?, vec![emergency]);
        assert_eq!(
            ro.load_journal(&plan)?
                .context("journal should persist")?
                .entries,
            entries
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn state_db_enforces_0600_permissions_and_rejects_live_and_dangling_symlinks() -> Result<()> {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir()?;
        let db_path = dir.path().join("state.sqlite");
        let plan = crate::workflow::testing::sample_plan("release-2026.10.0-dev.20261001.1")?;
        let plan_digest = Sha256Digest::of_bytes(canonical::to_vec(&plan)?);

        let _db = StateDb::open_or_init(&db_path, &plan, plan_digest, "2026-10-01T00:00:00Z")?;
        let mode = std::fs::symlink_metadata(&db_path)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "state.sqlite must be created with 0o600");

        // Reopening tightens looser permissions back to 0o600.
        std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o644))?;
        let _db = StateDb::open_or_init(&db_path, &plan, plan_digest, "2026-10-01T00:00:00Z")?;
        let tightened = std::fs::symlink_metadata(&db_path)?.permissions().mode() & 0o777;
        assert_eq!(tightened, 0o600);

        // Live symlink fails closed in both open_read_only and open_or_init.
        let live_link = dir.path().join("live.sqlite");
        std::os::unix::fs::symlink(&db_path, &live_link)?;
        assert!(StateDb::open_read_only(&live_link).is_err());
        assert!(
            StateDb::open_or_init(&live_link, &plan, plan_digest, "2026-10-01T00:00:00Z").is_err()
        );

        // Dangling symlink fails closed in both open_read_only and open_or_init (never Ok(None)).
        let dangling_link = dir.path().join("dangling.sqlite");
        std::os::unix::fs::symlink(dir.path().join("nonexistent.sqlite"), &dangling_link)?;
        assert!(StateDb::open_read_only(&dangling_link).is_err());
        assert!(
            StateDb::open_or_init(&dangling_link, &plan, plan_digest, "2026-10-01T00:00:00Z")
                .is_err()
        );
        Ok(())
    }
}
