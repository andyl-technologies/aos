//! Generation journal event schema, deterministic replay, and cross-journal verification.
//!
//! [`GenerationState`] replays [`Event`] records to reconstruct the committed
//! generation history and any pending publication, reconciliation, or pruning
//! step. [`check_receipt`] and [`verify_journal_pair`] bind the generation
//! journal's state against the companion activation effects journal.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};
use aos_activation::activation::{ActivationResults, CompletedTransaction, ExecutionPolicy};
use aos_activation::journal::{JournalError, JournalLimits, JournalPayload};
use aos_core::{
    json,
    limits::{BoundedWriter, JsonLimits},
};
use aos_deployment_format::model::{Deployment, ResolvedPackages};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::Generation;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "event", rename_all = "kebab-case", deny_unknown_fields)]
pub(super) enum Event {
    Prepared {
        sequence: u64,
        document: Value,
        packages: ResolvedPackages,
        policy: ExecutionPolicy,
    },
    Committed {
        sequence: u64,
        outputs: ActivationResults,
        deferred: BTreeSet<String>,
    },
    ReconciliationPrepared {
        sequence: u64,
        attempt: u64,
        content: String,
        policy: ExecutionPolicy,
    },
    Reconciled {
        sequence: u64,
        attempt: u64,
        outputs: ActivationResults,
        deferred: BTreeSet<String>,
    },
    Pruning {
        sequence: u64,
    },
    Pruned {
        sequence: u64,
    },
}

impl JournalPayload for Event {
    fn validate_for_journal(&self, limits: JournalLimits) -> Result<(), JournalError> {
        let mut counter =
            BoundedWriter::new(limits.max_body_bytes as u64, "package transaction journal");
        serde_json::to_writer(&mut counter, self)
            .map_err(|error| JournalError::Limit(error.to_string()))?;
        let bytes =
            serde_json::to_vec(self).map_err(|error| JournalError::Limit(error.to_string()))?;
        let bounds = JsonLimits {
            max_bytes: limits.max_body_bytes,
            max_depth: limits.max_depth,
            max_items: limits.max_items,
            max_string_bytes: limits.max_string_bytes,
        };
        bounds
            .decode::<Value>(&bytes, "package transaction journal")
            .map_err(|error| JournalError::Limit(error.to_string()))?;
        Ok(())
    }
}

pub(super) struct Pending {
    pub(super) sequence: u64,
    pub(super) deployment: Deployment,
    pub(super) policy: ExecutionPolicy,
}

pub(super) struct Reconciliation {
    pub(super) sequence: u64,
    pub(super) attempt: u64,
    pub(super) content: String,
    pub(super) policy: ExecutionPolicy,
}

impl Reconciliation {
    pub(super) fn identity(&self) -> String {
        format!(
            "reconcile-{}-{}-{}",
            self.sequence, self.attempt, self.content
        )
    }
}

pub(super) fn package_identity(sequence: u64, content: &str) -> String {
    format!("package-{sequence}-{content}")
}

#[derive(Default)]
pub(super) struct GenerationState {
    pub(super) scope: Option<Vec<String>>,
    pub(super) pending: Option<Pending>,
    pub(super) reconciliation: Option<Reconciliation>,
    reconciliation_attempt: u64,
    completed_activation: Option<String>,
    pub(super) generations: BTreeMap<u64, Generation>,
    pub(super) pruning: Option<u64>,
}

impl GenerationState {
    pub(super) fn pending_deployment(&self) -> Option<&Deployment> {
        self.pending
            .as_ref()
            .map(|pending| &pending.deployment)
            .or_else(|| {
                self.reconciliation
                    .as_ref()
                    .and_then(|_| self.current().map(|current| &current.deployment))
            })
    }

    pub(super) fn pending_sequence(&self) -> Option<u64> {
        self.pending
            .as_ref()
            .map(|pending| pending.sequence)
            .or_else(|| self.reconciliation.as_ref().map(|pending| pending.sequence))
    }

    fn pending_identity(&self) -> Result<Option<String>> {
        if let Some(reconciliation) = &self.reconciliation {
            return Ok(Some(reconciliation.identity()));
        }
        self.pending
            .as_ref()
            .map(|pending| {
                pending
                    .deployment
                    .id()
                    .map(|content| package_identity(pending.sequence, &content))
            })
            .transpose()
    }

    pub(super) fn next_reconciliation_attempt(&self) -> Result<u64> {
        ensure!(
            self.pending.is_none() && self.reconciliation.is_none() && self.pruning.is_none(),
            "generation work is pending"
        );
        self.reconciliation_attempt
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("reconciliation attempt sequence is exhausted"))
    }

    pub(super) fn current(&self) -> Option<&Generation> {
        self.generations
            .last_key_value()
            .map(|(_, generation)| generation)
    }

    pub(super) fn next_sequence(&self) -> Result<u64> {
        ensure!(
            self.pending.is_none() && self.reconciliation.is_none(),
            "package generation recovery is pending"
        );
        ensure!(self.pruning.is_none(), "generation pruning is pending");
        self.current().map_or(Ok(1), |generation| {
            generation
                .sequence
                .checked_add(1)
                .ok_or_else(|| anyhow::anyhow!("package generation sequence is exhausted"))
        })
    }

    pub(super) fn replay(&mut self, event: &Event) -> Result<()> {
        match event {
            Event::Prepared {
                sequence,
                document,
                packages,
                policy,
            } => {
                ensure!(self.pruning.is_none(), "generation pruning is pending");
                ensure!(
                    self.pending.is_none() && self.reconciliation.is_none(),
                    "package generation already pending"
                );
                ensure!(
                    *sequence == self.next_sequence()?,
                    "invalid package generation sequence"
                );
                let deployment = Deployment::decode(&json::to_vec(document)?, packages)?;
                ensure!(
                    self.scope
                        .as_deref()
                        .is_none_or(|scope| scope == deployment.scope()),
                    "generation scope changed"
                );
                self.scope = Some(deployment.scope().to_vec());
                self.pending = Some(Pending {
                    sequence: *sequence,
                    deployment,
                    policy: *policy,
                });
            }
            Event::Committed {
                sequence,
                outputs,
                deferred,
            } => {
                let pending = self
                    .pending
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("commit without prepared package generation"))?;
                ensure!(
                    pending.sequence == *sequence,
                    "package generation commit mismatch"
                );
                check_receipt(&pending.deployment, outputs, deferred, pending.policy)?;
                let generation = Generation {
                    sequence: *sequence,
                    content: pending.deployment.id()?,
                    outputs: outputs.clone(),
                    deferred: deferred.clone(),
                    deployment: pending.deployment.clone(),
                    policy: pending.policy,
                };
                self.completed_activation = Some(package_identity(*sequence, &generation.content));
                self.generations.insert(*sequence, generation);
                self.pending = None;
            }
            Event::ReconciliationPrepared {
                sequence,
                attempt,
                content,
                policy,
            } => {
                ensure!(
                    *attempt == self.next_reconciliation_attempt()?,
                    "invalid reconciliation attempt sequence"
                );
                let current = self
                    .current()
                    .ok_or_else(|| anyhow::anyhow!("reconciliation has no committed generation"))?;
                ensure!(
                    current.sequence == *sequence && current.content == *content,
                    "reconciliation differs from the committed generation"
                );
                self.reconciliation = Some(Reconciliation {
                    sequence: *sequence,
                    attempt: *attempt,
                    content: content.clone(),
                    policy: *policy,
                });
                self.reconciliation_attempt = *attempt;
            }
            Event::Reconciled {
                sequence,
                attempt,
                outputs,
                deferred,
            } => {
                let pending = self
                    .reconciliation
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("completion without prepared reconciliation"))?;
                ensure!(
                    pending.sequence == *sequence && pending.attempt == *attempt,
                    "reconciliation completion mismatch"
                );
                let current = self
                    .current()
                    .ok_or_else(|| anyhow::anyhow!("reconciliation has no committed generation"))?;
                ensure!(
                    current.sequence == pending.sequence && current.content == pending.content,
                    "reconciliation differs from the committed generation"
                );
                check_receipt(&current.deployment, outputs, deferred, pending.policy)?;
                let identity = pending.identity();
                let generation = self
                    .generations
                    .get_mut(sequence)
                    .ok_or_else(|| anyhow::anyhow!("reconciled generation is absent"))?;
                generation.outputs = outputs.clone();
                generation.deferred = deferred.clone();
                generation.policy = pending.policy;
                self.completed_activation = Some(identity);
                self.reconciliation = None;
            }
            Event::Pruning { sequence } => {
                ensure!(
                    self.pending.is_none()
                        && self.reconciliation.is_none()
                        && self.pruning.is_none(),
                    "generation work is pending"
                );
                ensure!(
                    self.generations.contains_key(sequence),
                    "cannot prune an unknown generation"
                );
                ensure!(
                    self.current()
                        .is_some_and(|current| current.sequence != *sequence),
                    "cannot prune the current generation"
                );
                self.pruning = Some(*sequence);
            }
            Event::Pruned { sequence } => {
                ensure!(
                    self.pruning == Some(*sequence),
                    "generation pruning mismatch"
                );
                self.generations.remove(sequence);
                self.pruning = None;
            }
        }
        Ok(())
    }
}

pub(super) fn check_receipt(
    deployment: &Deployment,
    outputs: &ActivationResults,
    deferred: &BTreeSet<String>,
    policy: ExecutionPolicy,
) -> Result<()> {
    ensure!(
        *deferred == policy.deferred_effects(deployment.graph()),
        "generation deferred effects differ from the execution policy"
    );
    ensure!(
        outputs.len() + deferred.len() == deployment.graph().graph().nodes.len(),
        "generation result set differs from its graph"
    );
    for (id, effect) in &deployment.graph().graph().nodes {
        if deferred.contains(id) {
            ensure!(
                !outputs.contains_key(id),
                "deferred effect has fabricated results"
            );
            continue;
        }
        effect.check_results(
            outputs
                .get(id)
                .ok_or_else(|| anyhow::anyhow!("generation omitted effect results"))?,
        )?;
    }
    Ok(())
}

/// Checks publication authority against exact durable effect receipts.
pub(super) fn verify_journal_pair(
    state: &GenerationState,
    active: Option<(&str, &Value, ExecutionPolicy)>,
    completed: Option<&CompletedTransaction>,
) -> Result<()> {
    let pending_identity = state.pending_identity()?;
    let current_identity = &state.completed_activation;
    if let Some((identity, graph, policy)) = active {
        ensure!(
            Some(identity) == pending_identity.as_deref(),
            "activation journal does not match the pending package generation"
        );
        let desired = state
            .pending_deployment()
            .context("active effect journal has no pending deployment")?;
        let expected_policy = state
            .pending
            .as_ref()
            .map(|pending| pending.policy)
            .or_else(|| state.reconciliation.as_ref().map(|pending| pending.policy))
            .context("active effect journal has no pending policy")?;
        ensure!(
            graph == desired.graph().document() && policy == expected_policy,
            "active effect journal differs from pending package content or policy"
        );
    }
    let Some(completed) = completed else {
        ensure!(
            current_identity.is_none(),
            "committed generation has no activation receipt"
        );
        return Ok(());
    };
    ensure!(
        Some(&completed.transaction) == current_identity.as_ref()
            || Some(&completed.transaction) == pending_identity.as_ref(),
        "activation receipt does not match package generation history"
    );
    let (policy, desired, outputs) = if Some(&completed.transaction) == current_identity.as_ref() {
        let current = state
            .current()
            .context("activation receipt has no generation")?;
        (current.policy, &current.deployment, Some(&current.outputs))
    } else if let Some(pending) = &state.pending {
        (pending.policy, &pending.deployment, None)
    } else {
        let pending = state
            .reconciliation
            .as_ref()
            .context("activation receipt has no pending work")?;
        let current = state
            .current()
            .context("pending reconciliation has no generation")?;
        (pending.policy, &current.deployment, None)
    };
    check_receipt(desired, &completed.outputs, &completed.deferred, policy)?;
    ensure!(
        completed.policy == policy
            && completed.content
                == policy.content_fingerprint(desired.graph(), desired.retire())?,
        "activation receipt differs from package content or policy"
    );
    if let Some(outputs) = outputs {
        ensure!(
            outputs == &completed.outputs,
            "package results differ from the durable activation receipt"
        );
    }
    Ok(())
}

#[cfg(test)]
#[path = "replay_tests.rs"]
mod tests;
