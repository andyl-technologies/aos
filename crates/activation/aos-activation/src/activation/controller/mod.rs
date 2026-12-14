//! Serial, journaled convergence and teardown of module-owned effects.
//!
//! - [`phases`] executes transaction convergence, teardown, interrupted
//!   dispatch recovery, and artifact release draining.
//! - [`restoration`] revalidates the completed prefix of an interrupted
//!   transaction before continuing.

mod phases;
#[path = "../restoration.rs"]
mod restoration;

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Result, ensure};
use aos_module_format::graph::CheckedModuleGraph;

use crate::adapter::CancellationToken;
use crate::journal::{FileJournal, JournalLimits};

use super::journal::{Event, State};
use super::{
    ActivationAdapter, ActivationOutcome, ActivationResults, Boundary, BoundaryEvent,
    ExecutionPolicy, Invocation, Observation,
};

/// Owns the exclusive activation journal and its recovered resource state.
pub struct Activation {
    journal: FileJournal<Event>,
    state: State,
    pending_sequence: Option<u64>,
    restoration_sequences: Vec<u64>,
}

impl Activation {
    /// Opens and replays the shared durable journal without executing handlers.
    ///
    /// # Errors
    /// Returns an error for lock contention, invalid records, corruption, or
    /// journal I/O failure. Only an incomplete final frame may be repaired.
    pub fn open(path: impl AsRef<Path>, limits: JournalLimits) -> Result<Self> {
        let opened = FileJournal::<Event>::open(path, limits)?;
        let mut state = State::default();
        let mut pending_sequence = None;
        let mut restoration_sequences = Vec::new();
        for record in opened.recovery.records() {
            state.apply(record.body())?;
            match record.body() {
                Event::Started { .. } => pending_sequence = Some(record.sequence()),
                Event::Finished { .. } => pending_sequence = None,
                Event::RestorationStarted { .. } => restoration_sequences.push(record.sequence()),
                Event::RestorationFinished { .. } => {
                    restoration_sequences.pop();
                }
                _ => {}
            }
        }
        Ok(Self {
            journal: opened.journal,
            state,
            pending_sequence,
            restoration_sequences,
        })
    }

    /// Converges a checked graph, recovering any unfinished prior transaction.
    ///
    /// `retire` explicitly authorizes deletion of named persistent effects that
    /// are absent from the desired graph. All required artifacts are authenticated
    /// and retained before recording or executing a new transaction.
    ///
    /// # Errors
    /// Returns an error for inadmissible artifacts, invalid retirement,
    /// cancellation, uncertain observation, handler failure, or journal failure.
    pub fn activate(
        &mut self,
        desired: &CheckedModuleGraph,
        retire: &BTreeSet<String>,
        adapter: &mut impl ActivationAdapter,
        cancellation: &CancellationToken,
    ) -> Result<ActivationResults> {
        self.activate_keyed(
            None,
            desired,
            retire,
            ExecutionPolicy::Complete,
            adapter,
            cancellation,
        )
        .map(|outcome| outcome.outputs)
    }

    /// Resumes a caller-identified transaction across process restarts.
    ///
    /// A completed transaction returns its durable completion record without repeating
    /// transaction-scoped effects when its caller is recovering a generation commit.
    /// The record covers the most recent transaction; callers must use fresh
    /// identities for subsequent transactions and recover them in order.
    ///
    /// # Errors
    /// Returns an error when an identity is reused with different content or
    /// when activation, observation, retention, or journal operations fail.
    pub fn activate_once(
        &mut self,
        transaction: &str,
        desired: &CheckedModuleGraph,
        retire: &BTreeSet<String>,
        adapter: &mut impl ActivationAdapter,
        cancellation: &CancellationToken,
    ) -> Result<ActivationResults> {
        self.activate_once_with_policy(
            transaction,
            desired,
            retire,
            ExecutionPolicy::Complete,
            adapter,
            cancellation,
        )
        .map(|outcome| outcome.outputs)
    }

    /// Executes a caller-identified transaction under the available lifecycle policy.
    ///
    /// Installation completion closes the transaction durably while recording
    /// only actual outcomes and the exact dependency closure awaiting startup.
    /// Subsequent installation transactions may replace unstarted desired work.
    ///
    /// # Errors
    /// Returns an error for identity reuse, artifact authentication, recovery, handler, or
    /// journal failures. Recovery requires the original execution policy.
    pub fn activate_once_with_policy(
        &mut self,
        transaction: &str,
        desired: &CheckedModuleGraph,
        retire: &BTreeSet<String>,
        policy: ExecutionPolicy,
        adapter: &mut impl ActivationAdapter,
        cancellation: &CancellationToken,
    ) -> Result<ActivationOutcome> {
        self.activate_keyed(
            Some(transaction),
            desired,
            retire,
            policy,
            adapter,
            cancellation,
        )
    }

    fn activate_keyed(
        &mut self,
        transaction: Option<&str>,
        desired: &CheckedModuleGraph,
        retire: &BTreeSet<String>,
        policy: ExecutionPolicy,
        adapter: &mut impl ActivationAdapter,
        cancellation: &CancellationToken,
    ) -> Result<ActivationOutcome> {
        let retirement: Vec<_> = retire.iter().cloned().collect();
        let fingerprint = super::journal::policy_fingerprint(desired, &retirement, policy)?;
        if let Some((id, content, outputs)) = &self.state.completed
            && transaction == Some(id.as_str())
        {
            ensure!(
                content == &fingerprint,
                "transaction identity reused with different content"
            );
            self.preflight(desired, adapter)?;
            return Ok(ActivationOutcome {
                outputs: outputs.clone(),
                deferred: self.state.completed_deferred.clone(),
            });
        }
        self.preflight(desired, adapter)?;
        if let Some(active) = self.state.active.clone() {
            self.preflight(&active, adapter)?;
            let same_transaction = self.state.policy == policy
                && active.canonical_bytes()? == desired.canonical_bytes()?
                && self.state.retire.iter().cloned().collect::<BTreeSet<_>>() == *retire;
            let same_identity =
                transaction.is_none() || transaction == self.state.transaction.as_deref();
            ensure!(
                !same_identity || same_transaction || transaction.is_none(),
                "active transaction identity reused with different content"
            );
            ensure!(
                self.state.policy == policy,
                "unfinished activation requires its original execution policy"
            );
            let results = self.run(&active, adapter, cancellation)?;
            if same_transaction && same_identity {
                return Ok(results);
            }
        }

        for id in retire {
            ensure!(
                !desired.graph().nodes.contains_key(id),
                "cannot retire an effect that remains configured"
            );
            ensure!(
                self.state.retained.contains_key(id) || self.state.retired.contains(id),
                "cannot retire an unknown effect"
            );
        }
        let document = serde_json::from_slice(&desired.canonical_bytes()?)?;
        let begin = Event::Begin {
            transaction: transaction
                .map(str::to_owned)
                .unwrap_or_else(|| format!("local-{}", self.state.sequence + 1)),
            document,
            retire: retire.iter().cloned().collect(),
        };
        self.record(match (policy, begin) {
            (
                ExecutionPolicy::Installation,
                Event::Begin {
                    transaction,
                    document,
                    retire,
                },
            ) => Event::BeginInstallation {
                transaction,
                document,
                retire,
            },
            (_, begin) => begin,
        })?;
        self.run(desired, adapter, cancellation)
    }

    /// Borrows the identity of the last durably completed transaction.
    ///
    /// This reports journal completion, not current external resource state.
    /// A caller recovering publication can distinguish cached completion from
    /// an activation that still needs live observation and repair.
    #[must_use]
    pub fn completed_transaction(&self) -> Option<&str> {
        self.state
            .completed
            .as_ref()
            .map(|(identity, _, _)| identity.as_str())
    }

    /// Returns identities with a durable removal outcome and no later application.
    ///
    /// This inventory makes declarative retirement repeatable across generations
    /// without treating an unknown identity as successfully removed.
    #[must_use]
    pub fn retired(&self) -> &BTreeSet<String> {
        &self.state.retired
    }

    /// Returns the latest durable completion record without observing external resources.
    #[must_use]
    pub fn completed_transaction_record(&self) -> Option<super::CompletedTransaction> {
        self.state
            .completed
            .as_ref()
            .map(
                |(transaction, content, outputs)| super::CompletedTransaction {
                    transaction: transaction.clone(),
                    content: content.clone(),
                    deferred: self.state.completed_deferred.clone(),
                    policy: self.state.completed_policy,
                    outputs: outputs.clone(),
                },
            )
    }

    /// Borrows the active transaction identity, checked graph, and execution policy.
    #[must_use]
    pub fn active_transaction(&self) -> Option<(&str, &CheckedModuleGraph, ExecutionPolicy)> {
        self.state
            .transaction
            .as_deref()
            .zip(self.state.active.as_ref())
            .map(|(transaction, graph)| (transaction, graph, self.state.policy))
    }

    /// Lists currently retained resources, including persistent orphaned state.
    #[must_use]
    pub fn retained(&self) -> ActivationResults {
        self.state
            .retained
            .iter()
            .map(|(id, state)| (id.clone(), state.outputs.clone()))
            .collect()
    }

    /// Restores handler retention from the checked journal without dispatching effects.
    ///
    /// Callers may lose their GC-root filesystem across boot while retaining the
    /// journal. Original artifacts must still be authenticated before their exact
    /// ownership roots can be recreated.
    ///
    /// # Errors
    /// Returns an error when any active, retained, pending, or retiring handler
    /// cannot be authenticated or retained.
    pub fn restore_retention(&self, adapter: &mut impl ActivationAdapter) -> Result<()> {
        let effects = self
            .state
            .active
            .iter()
            .flat_map(|graph| graph.graph().nodes.values())
            .chain(self.retention_effects())
            .collect::<Vec<_>>();
        adapter.retain_batch(&effects)
    }

    fn retention_effects(&self) -> impl Iterator<Item = &aos_module_format::graph::Effect> {
        self.state
            .retained
            .values()
            .map(|state| &state.invocation.effect)
            .chain(&self.state.releases)
            .chain(self.state.pending.as_ref().map(|pending| &pending.effect))
            .chain(self.state.restoration.iter().map(|pending| &pending.effect))
    }

    fn preflight(
        &self,
        graph: &CheckedModuleGraph,
        adapter: &mut impl ActivationAdapter,
    ) -> Result<()> {
        let effects = graph
            .graph()
            .nodes
            .values()
            .chain(self.retention_effects())
            .collect::<Vec<_>>();
        adapter.retain_batch(&effects)
    }

    pub(super) fn record(&mut self, event: Event) -> Result<u64> {
        self.state.check(&event)?;
        let sequence = self.journal.append(&event)?.sequence();
        self.state.apply(&event)?;
        match event {
            Event::Started { .. } => self.pending_sequence = Some(sequence),
            Event::Finished { .. } => self.pending_sequence = None,
            Event::RestorationStarted { .. } => self.restoration_sequences.push(sequence),
            Event::RestorationFinished { .. } => {
                self.restoration_sequences.pop();
            }
            _ => {}
        }
        Ok(sequence)
    }

    pub(super) fn boundary(
        &self,
        invocation: &Invocation,
        sequence: u64,
        boundary: Boundary,
        adapter: &mut impl ActivationAdapter,
        cancellation: &CancellationToken,
    ) -> Result<()> {
        let event = BoundaryEvent {
            schema: "aos.activation.boundary".into(),
            transaction: self
                .state
                .transaction
                .clone()
                .ok_or_else(|| anyhow::anyhow!("boundary outside activation transaction"))?,
            effect: invocation.id.clone(),
            revision: invocation.revision.clone(),
            action: invocation.action,
            journal_sequence: sequence,
            boundary,
        };
        adapter.boundary(&event, cancellation)?;
        ensure!(
            !cancellation.is_cancelled(),
            "activation cancelled at execution boundary"
        );
        Ok(())
    }

    pub(super) fn observe(
        &self,
        invocation: &Invocation,
        sequence: u64,
        adapter: &mut impl ActivationAdapter,
        cancellation: &CancellationToken,
    ) -> Result<Observation> {
        self.boundary(
            invocation,
            sequence,
            Boundary::ObservationStarted,
            adapter,
            cancellation,
        )?;
        let observation = adapter.observe(invocation, cancellation)?;
        self.boundary(
            invocation,
            sequence,
            Boundary::ObservationReturned,
            adapter,
            cancellation,
        )?;
        Ok(observation)
    }

    pub(super) fn invoke(
        &self,
        invocation: &Invocation,
        sequence: u64,
        adapter: &mut impl ActivationAdapter,
        cancellation: &CancellationToken,
    ) -> Result<serde_json::Value> {
        self.boundary(
            invocation,
            sequence,
            Boundary::DispatchStarted,
            adapter,
            cancellation,
        )?;
        let outputs = adapter.invoke(invocation, cancellation)?;
        self.boundary(
            invocation,
            sequence,
            Boundary::DispatchReturned,
            adapter,
            cancellation,
        )?;
        Ok(outputs)
    }
}
