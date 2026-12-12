//! Read-only replay-checked inspection of generation and activation journals.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::Result;
use aos_activation::journal::{FileJournal, JournalLimits, JournalReader};
use aos_deployment_format::model::Deployment;

use super::Generation;
use super::replay::{Event, GenerationState, verify_journal_pair};

/// Holds a read-only, replay-checked view of package and activation history.
///
/// The generation journal's shared lock remains held until this value is
/// dropped. Writers acquire that journal before the activation journal, so
/// profile links can be read consistently while this snapshot is retained.
/// Retained outcomes do not establish the current state of external resources.
pub struct Snapshot {
    journal: JournalReader<Event>,
    state: GenerationState,
    activation: aos_activation::activation::ActivationInspection,
}

impl Snapshot {
    /// Returns the last durably committed generation.
    #[must_use]
    pub fn current(&self) -> Option<&Generation> {
        self.state.current()
    }

    /// Returns the retained committed generation history.
    #[must_use]
    pub fn generations(&self) -> &BTreeMap<u64, Generation> {
        &self.state.generations
    }

    /// Returns the desired document awaiting generation or reconciliation completion.
    #[must_use]
    pub fn pending(&self) -> Option<&Deployment> {
        self.state.pending_deployment()
    }

    /// Returns the generation sequence associated with pending recovery.
    #[must_use]
    pub fn pending_sequence(&self) -> Option<u64> {
        self.state.pending_sequence()
    }

    /// Reports whether activation or pruning requires writable recovery.
    #[must_use]
    pub fn has_pending_work(&self) -> bool {
        self.state.pending.is_some()
            || self.state.reconciliation.is_some()
            || self.state.pruning.is_some()
            || self.activation.transaction.is_some()
            || self.activation.restoration.is_some()
    }

    /// Reports incomplete generation bytes without repairing them.
    #[must_use]
    pub fn incomplete_tail_bytes(&self) -> u64 {
        self.journal.snapshot().incomplete_tail_bytes()
    }

    /// Returns the checked effect history without claiming live verification.
    #[must_use]
    pub fn activation(&self) -> &aos_activation::activation::ActivationInspection {
        &self.activation
    }
}

/// Inspects existing native journals without creation, repair, or execution.
///
/// The same event decoder and generation state machine serve readers and
/// writers. The shared generation lock is held for the returned snapshot's
/// lifetime, including reads of profile links protected by that journal.
///
/// # Errors
/// Returns an error for missing or insecure journals, lock contention, corrupt
/// complete frames, exceeded limits, or invalid generation/activation history.
pub fn inspect(directory: &Path, limits: JournalLimits) -> Result<Snapshot> {
    let journal = FileJournal::<Event>::read_locked(directory.join("generations.journal"), limits)?;
    let mut state = GenerationState::default();
    for record in journal.snapshot().records() {
        state.replay(record.body())?;
    }
    let activation =
        aos_activation::activation::inspect(directory.join("effects.journal"), limits)?;
    let active = activation
        .transaction
        .as_deref()
        .zip(activation.desired.as_ref())
        .zip(activation.policy)
        .map(|((identity, graph), policy)| (identity, graph, policy));
    verify_journal_pair(&state, active, activation.completed.as_ref())?;
    Ok(Snapshot {
        journal,
        state,
        activation,
    })
}
