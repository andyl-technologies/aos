//! Durable package generations coordinated with the effect journal.
//!
//! A prepared generation retains its exact module transaction before dispatch.
//! The activation journal records a caller-supplied transaction identity, so a
//! restart between effect completion and generation commit does not repeat
//! one-shot operations. The committed journal record is the authoritative
//! generation pointer; profile frontends may publish their links from it.
//! Live reconciliation has its own recoverable execution identity and preserves
//! that generation's publication while refreshing its checked effect results.
//!
//! ```text
//! prepared { sequence, document, packages }
//! committed { sequence, outputs }
//! reconciliation-prepared { sequence, attempt, content }
//! reconciled { sequence, attempt, outputs }
//! ```
//!
//! Submodules:
//! - `replay`: journal event encoding, deterministic [`GenerationState`] replay,
//!   receipt checking, and cross-journal verification.
//! - `snapshot`: read-only [`Snapshot`] views and [`inspect`].

mod replay;
mod snapshot;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Result, ensure};
use aos_activation::activation::{Activation, ActivationResults, ExecutionPolicy};
use aos_activation::adapter::CancellationToken;
use aos_activation::journal::{FileJournal, JournalLimits};
use aos_deployment_format::model::Deployment;
use aos_module_format::graph::GRAPH_LIMITS;

use super::handler::{HandlerArtifacts, ProcessAdapter};
use replay::{Event, GenerationState, package_identity, verify_journal_pair};
pub use snapshot::{Snapshot, inspect};

/// Bounds native generation and effect journals using the deployment document contract.
///
/// A prepared generation contains both the transaction and its resolved package
/// context. The latter duplicates a subset of the transaction, so records admit
/// two document budgets plus the event envelope. Additional nesting covers
/// invocation migration state. Readers must use the same policy as writers.
///
/// The file budget leaves room for multi-record dispatch reservations and bounded
/// history. Reaching it still stops activation; it does not enable compaction or
/// remove the journal's record-count, integrity, or durable-write checks.
#[must_use]
pub fn journal_limits() -> JournalLimits {
    let max_body_bytes = 2 * GRAPH_LIMITS.max_bytes + 1024;
    JournalLimits {
        max_body_bytes,
        max_depth: GRAPH_LIMITS.max_depth + 4,
        max_items: 2 * GRAPH_LIMITS.max_items + 16,
        max_string_bytes: GRAPH_LIMITS.max_string_bytes,
        max_file_bytes: 8 * max_body_bytes as u64,
        ..JournalLimits::default()
    }
}

/// Retains deployment inputs and handler closures in the owning package store.
pub trait DeploymentStore: HandlerArtifacts {
    /// Retains a generation's payloads, module sources, dependency outputs, and runtime library.
    ///
    /// The implementation must preserve all retained generations across restart
    /// and admit only artifacts authenticated by package resolution.
    ///
    /// # Errors
    /// Returns an error if any artifact is unavailable or cannot be retained.
    fn retain_generation(&mut self, generation: &str, deployment: &Deployment) -> Result<()>;

    /// Releases a forgotten generation while preserving independent effect roots.
    ///
    /// This operation must be idempotent: journal recovery can repeat it.
    ///
    /// # Errors
    /// Returns an error if any generation root cannot be released durably.
    fn release_generation(&mut self, generation: &str, deployment: &Deployment) -> Result<()>;
}

/// Identifies a completed package generation and its checked operation results.
#[derive(Clone, Debug)]
pub struct Generation {
    /// Monotonically orders generation attempts within this deployment scope.
    pub sequence: u64,
    /// Identifies the desired transaction document by content.
    pub content: String,
    /// Contains named runtime outputs for its configured effects.
    pub outputs: ActivationResults,
    /// Names startup effects that have not produced an installation result.
    pub deferred: BTreeSet<String>,
    /// Retains the exact document for inspection or a subsequent rollback transaction.
    pub deployment: Deployment,
    /// Distinguishes an installation receipt from complete runtime convergence.
    pub policy: ExecutionPolicy,
}

/// Identifies a package deployment that recovery must complete live.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LiveRecovery {
    /// Orders the original package publication attempt.
    pub sequence: u64,
    /// Binds the exact desired deployment recovered by that attempt.
    pub content: String,
}

/// Owns one installation scope's generation and effect journals.
pub struct Transactions<S> {
    journal: FileJournal<Event>,
    activation: Activation,
    adapter: ProcessAdapter<S>,
    state: GenerationState,
}

impl<S: DeploymentStore> Transactions<S> {
    /// Selects optional instrumentation for subsequent activation and recovery.
    ///
    /// The owning profile must authenticate the observer configuration. Clearing
    /// an observer is an explicit caller decision, never an error fallback.
    pub fn set_observer(
        &mut self,
        observer: Option<Box<dyn aos_activation::activation::BoundaryObserver>>,
    ) {
        self.adapter.set_observer(observer);
    }

    /// Opens an existing private scope directory and recovers both durable journals.
    ///
    /// # Errors
    /// Returns an error for lock contention, invalid journal history, or I/O failure.
    pub fn open(directory: &Path, store: S, limits: JournalLimits) -> Result<Self> {
        let opened = FileJournal::<Event>::open(directory.join("generations.journal"), limits)?;
        let activation = Activation::open(directory.join("effects.journal"), limits)?;
        let mut result = Self {
            journal: opened.journal,
            activation,
            adapter: ProcessAdapter::new(store),
            state: GenerationState::default(),
        };
        for record in opened.recovery.records() {
            result.state.replay(record.body())?;
        }
        let completed = result.activation.completed_transaction_record();
        let active = result
            .activation
            .active_transaction()
            .map(|(identity, graph, policy)| (identity, graph.document(), policy));
        verify_journal_pair(&result.state, active, completed.as_ref())?;
        Ok(result)
    }

    /// Returns the last durably committed generation, if any.
    #[must_use]
    pub fn current(&self) -> Option<&Generation> {
        self.state.current()
    }

    /// Returns the committed generation history retained by this scope.
    #[must_use]
    pub fn generations(&self) -> &BTreeMap<u64, Generation> {
        &self.state.generations
    }

    /// Reports the next generation sequence while this scope is exclusively locked.
    ///
    /// Consumers can durably associate a staged profile generation with this sequence
    /// before calling `apply`. The value is not a reservation: it remains valid only
    /// while the caller retains this transaction owner without applying another document.
    ///
    /// # Errors
    /// Returns an error when activation or pruning still needs recovery, or the
    /// sequence space is exhausted.
    pub fn next_sequence(&self) -> Result<u64> {
        self.state.next_sequence()
    }

    /// Returns the desired document awaiting generation or reconciliation recovery.
    #[must_use]
    pub fn pending(&self) -> Option<&Deployment> {
        self.state.pending_deployment()
    }

    /// Returns the generation sequence associated with pending recovery.
    ///
    /// Reconciliation uses its already committed generation. Publication uses
    /// the staged generation, even when desired content matches an older one.
    #[must_use]
    pub fn pending_sequence(&self) -> Option<u64> {
        self.state.pending_sequence()
    }

    /// Returns the recorded policy that interruption recovery must preserve.
    #[must_use]
    pub fn pending_policy(&self) -> Option<ExecutionPolicy> {
        self.state
            .pending
            .as_ref()
            .map(|pending| pending.policy)
            .or_else(|| {
                self.state
                    .reconciliation
                    .as_ref()
                    .map(|pending| pending.policy)
            })
    }

    /// Lists retained effect results, including persistent state absent from the current graph.
    #[must_use]
    pub fn retained_effects(&self) -> ActivationResults {
        self.activation.retained()
    }

    /// Recreates retention roots from exclusively locked, replayed journal state.
    ///
    /// A boot stage can preserve its journals on a filesystem without symlinks
    /// while keeping Nix GC roots on a private transient filesystem. Restoration
    /// admits the original artifacts and preserves their original ownership keys;
    /// it neither prepares a generation nor invokes a handler.
    ///
    /// # Errors
    /// Returns an error when any recorded generation input or handler cannot be
    /// authenticated or retained.
    pub fn restore_retention(&mut self) -> Result<()> {
        for generation in self.state.generations.values() {
            if self.state.pruning == Some(generation.sequence) {
                continue;
            }
            let identity = package_identity(generation.sequence, &generation.content);
            self.adapter
                .artifacts_mut()
                .retain_generation(&identity, &generation.deployment)?;
        }
        if let Some(pending) = &self.state.pending {
            let identity = package_identity(pending.sequence, &pending.deployment.id()?);
            self.adapter
                .artifacts_mut()
                .retain_generation(&identity, &pending.deployment)?;
        }
        self.activation.restore_retention(&mut self.adapter)
    }

    /// Recovers recorded work before reconciling unchanged or applying changed content.
    ///
    /// Completing the requested pending transaction is the whole recovery attempt;
    /// it must not immediately start a second transaction-scoped invocation. A
    /// fresh invocation against unchanged content repairs live state without
    /// publishing a package generation for every boot.
    ///
    /// # Errors
    /// Returns an error for failed recovery, reconciliation, or application.
    pub fn converge(
        &mut self,
        deployment: &Deployment,
        cancellation: &CancellationToken,
    ) -> Result<Generation> {
        let recovering = self.pending().is_some();
        self.resume(cancellation)?;
        if let Some(current) = self.current()
            && current.content == deployment.id()?
        {
            if recovering {
                return Ok(current.clone());
            }
            return self.reconcile_current(cancellation);
        }
        self.apply(deployment, cancellation)
    }

    /// Replaces artifact admission without releasing either journal lock.
    pub fn replace_store(&mut self, store: S) {
        *self.adapter.artifacts_mut() = store;
    }

    /// Returns the retained publication whose effects still require recovery.
    ///
    /// Both journals remain exclusively locked. A completed effects transaction
    /// requires only publication repair; it has not observed live state this boot.
    ///
    /// # Errors
    /// Returns an error if the retained deployment cannot produce a canonical identity.
    pub fn pending_live_package(&self) -> Result<Option<LiveRecovery>> {
        let Some(pending) = &self.state.pending else {
            return Ok(None);
        };
        let content = pending.deployment.id()?;
        let identity = package_identity(pending.sequence, &content);
        Ok(
            (self.activation.completed_transaction() != Some(identity.as_str())).then_some(
                LiveRecovery {
                    sequence: pending.sequence,
                    content,
                },
            ),
        )
    }

    /// Reports whether live reconciliation has a durable unfinished reservation.
    pub fn pending_reconciliation(&self) -> bool {
        self.state.reconciliation.is_some()
    }

    /// Resumes prepared generation or live reconciliation work.
    ///
    /// # Errors
    /// Returns an error for failed artifact admission, uncertain effects, failed
    /// recovery, cancellation, or failure to commit the generation journal.
    pub fn resume(&mut self, cancellation: &CancellationToken) -> Result<Option<Generation>> {
        self.finish_pruning()?;
        if self.state.reconciliation.is_some() {
            return self.resume_reconciliation(cancellation).map(Some);
        }
        let Some(pending) = &self.state.pending else {
            return Ok(None);
        };
        let content = pending.deployment.id()?;
        let identity = package_identity(pending.sequence, &content);
        self.adapter
            .artifacts_mut()
            .retain_generation(&identity, &pending.deployment)?;
        self.activate_pending(cancellation).map(Some)
    }

    // Fresh preparation already admitted and durably retained every input.
    // Recovery enters through resume, which repeats that verification first.
    fn activate_pending(&mut self, cancellation: &CancellationToken) -> Result<Generation> {
        let pending = self
            .state
            .pending
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("prepared generation is absent"))?;
        let identity = package_identity(pending.sequence, &pending.deployment.id()?);
        self.journal.ensure_capacity(1)?;
        let outcome = self.activation.activate_once_with_policy(
            &identity,
            pending.deployment.graph(),
            pending.deployment.retire(),
            pending.policy,
            &mut self.adapter,
            cancellation,
        )?;
        let event = Event::Committed {
            sequence: pending.sequence,
            outputs: outcome.outputs,
            deferred: outcome.deferred,
        };
        self.journal.append(&event)?;
        self.state.replay(&event)?;
        self.current()
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("prepared generation did not commit"))
    }

    /// Observes and repairs the committed deployment without publishing a generation.
    ///
    /// Each attempt has a durable activation identity bound to the current
    /// generation and content. Recovery resumes that identity; a later call
    /// observes live state again rather than reusing an earlier completion.
    /// Existing generation roots and checked runtime results remain authoritative.
    ///
    /// # Errors
    /// Returns an error when no generation is committed, recovery or artifact
    /// admission fails, an effect is uncertain, cancellation occurs, or a
    /// reconciliation record cannot be committed durably.
    pub fn reconcile_current(&mut self, cancellation: &CancellationToken) -> Result<Generation> {
        self.reconcile_current_with_policy(ExecutionPolicy::Complete, cancellation)
    }

    /// Reconciles the current generation within the selected execution phase.
    ///
    /// Installation records real results and explicitly pending startup work.
    /// It never turns pending startup effects into a completed activation.
    ///
    /// # Errors
    /// Returns an error for journal recovery, admission, dispatch or publication failure.
    pub fn reconcile_current_with_policy(
        &mut self,
        policy: ExecutionPolicy,
        cancellation: &CancellationToken,
    ) -> Result<Generation> {
        let recovering = self.state.reconciliation.is_some();
        self.resume(cancellation)?;
        if recovering {
            return self
                .current()
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("reconciled generation is absent"));
        }

        let current = self
            .current()
            .ok_or_else(|| anyhow::anyhow!("no committed generation to reconcile"))?;
        let event = Event::ReconciliationPrepared {
            sequence: current.sequence,
            attempt: self.state.next_reconciliation_attempt()?,
            content: current.content.clone(),
            policy,
        };
        self.journal.ensure_capacity(2)?;
        self.journal.append(&event)?;
        self.state.replay(&event)?;
        self.resume_reconciliation(cancellation)
    }

    fn resume_reconciliation(&mut self, cancellation: &CancellationToken) -> Result<Generation> {
        let reconciliation = self
            .state
            .reconciliation
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("reconciliation intent is absent"))?;
        let current = self
            .state
            .current()
            .ok_or_else(|| anyhow::anyhow!("reconciliation has no committed generation"))?;
        let identity = reconciliation.identity();
        let retained_identity = package_identity(current.sequence, &current.content);
        self.adapter
            .artifacts_mut()
            .retain_generation(&retained_identity, &current.deployment)?;
        self.journal.ensure_capacity(1)?;
        let outcome = self.activation.activate_once_with_policy(
            &identity,
            current.deployment.graph(),
            current.deployment.retire(),
            reconciliation.policy,
            &mut self.adapter,
            cancellation,
        )?;
        let event = Event::Reconciled {
            sequence: reconciliation.sequence,
            attempt: reconciliation.attempt,
            outputs: outcome.outputs,
            deferred: outcome.deferred,
        };
        self.journal.append(&event)?;
        self.state.replay(&event)?;
        self.current()
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("reconciled generation is absent"))
    }

    /// Prepares and activates a package generation in this installation scope.
    ///
    /// Reconfiguration and rollback use the same method with a newly evaluated
    /// desired package set. A scope change requires a different journal directory.
    ///
    /// # Errors
    /// Returns an error for a mismatched scope, failed preparation, or any resume error.
    pub fn apply(
        &mut self,
        deployment: &Deployment,
        cancellation: &CancellationToken,
    ) -> Result<Generation> {
        self.apply_with_policy(deployment, ExecutionPolicy::Complete, cancellation)
    }

    /// Publishes installed desired state and an explicit startup receipt.
    ///
    /// The recorded policy also governs interruption recovery. A later installation
    /// can supersede unstarted effects without trying to start the previous runtime.
    ///
    /// # Errors
    /// Returns an error for incompatible scope, admission, recovery or execution failure.
    pub fn apply_with_policy(
        &mut self,
        deployment: &Deployment,
        policy: ExecutionPolicy,
        cancellation: &CancellationToken,
    ) -> Result<Generation> {
        self.finish_pruning()?;
        if self.state.reconciliation.is_some() {
            self.resume_reconciliation(cancellation)?;
        }
        if let Some(pending) = &self.state.pending {
            let same = pending.deployment.id()? == deployment.id()?;
            let recovered = self.resume(cancellation)?;
            if same {
                return recovered.ok_or_else(|| anyhow::anyhow!("recovered generation is absent"));
            }
        }
        ensure!(
            self.state
                .scope
                .as_deref()
                .is_none_or(|scope| scope == deployment.scope()),
            "transaction targets a different installation scope"
        );
        let retained = self.activation.retained();
        for id in deployment.retire() {
            ensure!(
                !deployment.graph().graph().nodes.contains_key(id),
                "cannot retire a configured effect"
            );
            ensure!(
                retained.contains_key(id) || self.activation.retired().contains(id),
                "cannot retire an unknown effect"
            );
        }
        let sequence = self.next_sequence()?;
        let identity = package_identity(sequence, &deployment.id()?);
        self.adapter
            .artifacts_mut()
            .retain_generation(&identity, deployment)?;
        self.journal.ensure_capacity(2)?;
        let event = Event::Prepared {
            sequence,
            document: serde_json::from_slice(&deployment.canonical_bytes()?)?,
            packages: deployment.resolved(),
            policy,
        };
        self.journal.append(&event)?;
        self.state.replay(&event)?;
        self.activate_pending(cancellation)
    }

    /// Forgets an old generation and durably releases its artifact roots.
    ///
    /// Current and pending generations cannot be pruned. Persistent effects keep
    /// their own handler roots even after their originating generation is forgotten.
    ///
    /// # Errors
    /// Returns an error for an unknown or current generation, pending activation,
    /// artifact release failure, or journal failure.
    pub fn prune(&mut self, sequence: u64) -> Result<()> {
        let recovering = self.state.pruning == Some(sequence);
        self.finish_pruning()?;
        if recovering {
            return Ok(());
        }
        ensure!(
            self.state.pending.is_none() && self.state.reconciliation.is_none(),
            "cannot prune during pending activation"
        );
        ensure!(
            self.state.generations.contains_key(&sequence),
            "cannot prune an unknown generation"
        );
        ensure!(
            self.current()
                .is_some_and(|current| current.sequence != sequence),
            "cannot prune the current generation"
        );
        self.journal.ensure_capacity(2)?;
        let event = Event::Pruning { sequence };
        self.journal.append(&event)?;
        self.state.replay(&event)?;
        self.finish_pruning()
    }

    fn finish_pruning(&mut self) -> Result<()> {
        let Some(sequence) = self.state.pruning else {
            return Ok(());
        };
        let generation = self
            .state
            .generations
            .get(&sequence)
            .ok_or_else(|| anyhow::anyhow!("pruned generation is absent"))?;
        let identity = package_identity(sequence, &generation.content);
        self.journal.ensure_capacity(1)?;
        self.adapter
            .artifacts_mut()
            .release_generation(&identity, &generation.deployment)?;
        let event = Event::Pruned { sequence };
        self.journal.append(&event)?;
        self.state.replay(&event)
    }
}
