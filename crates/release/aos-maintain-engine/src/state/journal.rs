//! Authoritative append-only run journal and state transitions.
//!
//! Reads, verifies, and appends hash-chained `journal.ndjson` events under the
//! repository lock, keeping the rebuildable `run.json` projection synchronized
//! with the verified journal state.

use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;

use anyhow::{Context as _, Result, bail};
use aos_core::{Sha256Digest, json};
use aos_package_maintenance::run::PackageUpdateRunV1;
use aos_package_maintenance::workflow::{
    ActorClass, EventBindings, GateOutcome, JournalEvent, JournalPayload, RunState, verify_journal,
};

use super::StateStore;
use super::io::{MAX_STATE_DOCUMENT_BYTES, now_unix};

impl StateStore {
    /// Reads and verifies the complete authoritative journal prefix.
    pub(crate) fn read_journal(&self, run_id: &str) -> Result<Vec<JournalEvent>> {
        let directory = self.run_directory(run_id)?;
        let path = directory.join("journal.ndjson");
        let max_bytes = usize::try_from(MAX_STATE_DOCUMENT_BYTES).unwrap_or(usize::MAX);
        let Some(bytes) =
            aos_fs::read_regular_optional(&path, aos_fs::RegularReadOptions::nofollow(max_bytes))
                .map_err(|error| match error {
                aos_fs::FsError::ExceedsLimit { .. } => {
                    anyhow::anyhow!("maintenance journal exceeds size limit")
                }
                other => anyhow::Error::new(other).context("reading maintenance journal"),
            })?
        else {
            return Ok(Vec::new());
        };
        let mut events = Vec::new();
        for line in bytes.split(|byte| *byte == b'\n') {
            if line.is_empty() {
                continue;
            }
            events.push(json::from_slice(line, "maintenance journal event")?);
        }
        if !events.is_empty() {
            let _ = verify_journal(&events)?;
        }
        Ok(events)
    }

    /// Appends one legal transition and updates the validated run projection.
    pub(crate) fn transition(
        &self,
        run: &mut PackageUpdateRunV1,
        next: RunState,
        actor: ActorClass,
        now_unix: u64,
    ) -> Result<()> {
        self.with_repository_lock(|| {
            let events = self.read_journal(run.run_id.as_str())?;
            if let Some(state) = (!events.is_empty())
                .then(|| verify_journal(&events))
                .transpose()?
            {
                if state != run.state {
                    bail!("run projection disagrees with its journal");
                }
            } else if run.state != RunState::Observed {
                bail!("new journal must begin in observed state");
            }
            if !run.state.can_transition_to(next) {
                bail!("illegal maintenance run transition");
            }
            let sequence = u64::try_from(events.len())
                .context("journal length overflow")?
                .saturating_add(1);
            let previous = events.last().map(|event| event.record_digest);
            let event = JournalEvent::new(aos_package_maintenance::workflow::JournalEventInput {
                journal_sequence: sequence,
                previous_record_digest: previous,
                run_id: run.run_id.clone(),
                attempt: Some(run.attempt),
                operation: aos_package_maintenance::identity::OperationId::parse(
                    "state-transition",
                )?,
                actor,
                bindings: EventBindings {
                    plan: Some(run.plan_digest),
                    tree: None,
                    head: None,
                },
                payload: JournalPayload::Transition {
                    from: run.state,
                    to: next,
                },
                observed_at: format!("unix:{now_unix}"),
            })?;
            self.append_journal_event(run.run_id.as_str(), &event)?;
            run.state = next;
            run.updated_at_unix = now_unix;
            self.write_run(run)
        })
    }

    /// Appends a durable request before an external effect begins.
    ///
    /// # Errors
    ///
    /// Returns an error when the journal disagrees with the run or the event
    /// cannot be appended atomically.
    pub(crate) fn effect_intent(
        &self,
        run: &PackageUpdateRunV1,
        operation: &str,
        actor: ActorClass,
        request: Sha256Digest,
    ) -> Result<u64> {
        self.append_effect_event(
            run,
            operation,
            actor,
            JournalPayload::EffectIntent { request },
        )
    }

    /// Appends the observed result of one durable external-effect request.
    ///
    /// # Errors
    ///
    /// Returns an error when the intent is absent or mismatched, the journal
    /// disagrees with the run, or the event cannot be appended atomically.
    pub(crate) fn effect_result(
        &self,
        run: &PackageUpdateRunV1,
        operation: &str,
        actor: ActorClass,
        intent_sequence: u64,
        outcome: GateOutcome,
        output: Option<Sha256Digest>,
    ) -> Result<u64> {
        let events = self.read_journal(run.run_id.as_str())?;
        let intent = events
            .iter()
            .find(|event| event.journal_sequence == intent_sequence)
            .ok_or_else(|| anyhow::anyhow!("effect intent is absent from the journal"))?;
        if intent.operation.as_str() != operation
            || !matches!(intent.payload, JournalPayload::EffectIntent { .. })
        {
            bail!("effect result does not match its journaled intent");
        }
        self.append_effect_event(
            run,
            operation,
            actor,
            JournalPayload::EffectResult {
                intent_sequence,
                outcome,
                output,
            },
        )
    }

    fn append_effect_event(
        &self,
        run: &PackageUpdateRunV1,
        operation: &str,
        actor: ActorClass,
        payload: JournalPayload,
    ) -> Result<u64> {
        self.with_repository_lock(|| {
            let events = self.read_journal(run.run_id.as_str())?;
            if verify_journal(&events)? != run.state {
                bail!("run projection disagrees with its journal");
            }
            let sequence = u64::try_from(events.len())
                .context("journal length overflow")?
                .checked_add(1)
                .ok_or_else(|| anyhow::anyhow!("journal sequence overflow"))?;
            let event = JournalEvent::new(aos_package_maintenance::workflow::JournalEventInput {
                journal_sequence: sequence,
                previous_record_digest: events.last().map(|event| event.record_digest),
                run_id: run.run_id.clone(),
                attempt: Some(run.attempt),
                operation: aos_package_maintenance::identity::OperationId::parse(operation)?,
                actor,
                bindings: EventBindings {
                    plan: Some(run.plan_digest),
                    tree: run.accepted_candidate,
                    head: run.candidate_commit.as_ref().map(|commit| {
                        Sha256Digest::separated(
                            "aos.package-update-commit/v1",
                            commit.value.as_bytes(),
                        )
                    }),
                },
                payload,
                observed_at: format!("unix:{}", now_unix()?),
            })?;
            self.append_journal_event(run.run_id.as_str(), &event)?;
            Ok(sequence)
        })
    }

    fn append_journal_event(&self, run_id: &str, event: &JournalEvent) -> Result<()> {
        event.verify()?;
        let directory = self.run_directory(run_id)?;
        let path = directory.join("journal.ndjson");
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .context("opening maintenance journal")?;
        let bytes = json::to_vec(event)?;
        file.write_all(&bytes)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        File::open(directory)?.sync_all()?;
        Ok(())
    }
}
