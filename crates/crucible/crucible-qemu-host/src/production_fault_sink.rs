//! Atomic routing across host-owned and live-QEMU fault adapters.
//!
//! A signal boundary can produce network, storage, and node actions together.
//! This sink prepares the complete batch before making any action visible,
//! commits live QEMU first, and commits the infallible host ledger only after
//! QEMU has acknowledged the architectural mutation. A QEMU rejection aborts
//! the still-hidden host transaction; ambiguous QEMU visibility is terminal.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crucible_engine::formal_trace::FormalEventSink;
use crucible_engine::model::{
    ContentHash, FaultActionCommitError, FaultActionSink, FaultAdapter, FaultRuntimeError,
    HostFaultActionSink, PreparedActionBatch, PreparedActionResult, RejectedActionBatch,
    ResolvedBindingAction,
};

use crate::fault_action_sink::CommittedQemuActionEvidence;
use crate::{QemuFaultActionSink, QemuNodeSet};

#[derive(Clone, Debug)]
struct PreparedProductionBatch {
    transaction: ContentHash,
    action_order: Vec<ContentHash>,
    results: Vec<PreparedActionResult>,
    host_transaction: Option<ContentHash>,
    qemu_transaction: Option<ContentHash>,
}

/// Production transaction sink spanning host devices and live patched QEMU.
pub struct ProductionFaultActionSink<'a> {
    host: &'a mut HostFaultActionSink,
    qemu: QemuFaultActionSink<'a>,
    prepared: Option<PreparedProductionBatch>,
}

impl<'a> ProductionFaultActionSink<'a> {
    /// Binds the host device state and live QEMU node set for one transaction.
    #[must_use]
    pub fn new(
        host: &'a mut HostFaultActionSink,
        nodes: &'a mut QemuNodeSet,
        resource_limits: crucible_engine::model::FaultResourceLimits,
    ) -> Self {
        let maximum_event_records =
            usize::try_from(resource_limits.event_records).unwrap_or(usize::MAX);
        Self::new_with_event_limit(host, nodes, resource_limits, maximum_event_records)
    }

    pub(crate) fn new_with_event_limit(
        host: &'a mut HostFaultActionSink,
        nodes: &'a mut QemuNodeSet,
        resource_limits: crucible_engine::model::FaultResourceLimits,
        maximum_event_records: usize,
    ) -> Self {
        Self {
            host,
            qemu: QemuFaultActionSink::new_with_event_limit(
                nodes,
                resource_limits,
                maximum_event_records,
            ),
            prepared: None,
        }
    }

    /// Attaches a zero-perturbation formal-trace observer sink to the live QEMU
    /// transaction sink.
    ///
    /// Events are emitted lazily on
    /// [`TraceChannel::FAULT_SIGNAL`](crucible_engine::formal_trace::TraceChannel::FAULT_SIGNAL)
    /// and [`TraceChannel::SHMEM_RR`](crucible_engine::formal_trace::TraceChannel::SHMEM_RR)
    /// and never allocate or influence simulation state when disabled.
    #[must_use]
    pub fn with_formal_sink(mut self, sink: Arc<dyn FormalEventSink>) -> Self {
        self.set_formal_sink(Some(sink));
        self
    }

    /// Replaces or clears the formal-trace observer sink attached to the live
    /// QEMU transaction sink.
    pub fn set_formal_sink(&mut self, sink: Option<Arc<dyn FormalEventSink>>) {
        self.qemu.set_formal_sink(sink);
    }

    /// Removes authenticated QEMU APPLY-result identities committed by the sink.
    pub(crate) fn take_qemu_commit_evidence(
        &mut self,
    ) -> Vec<(ContentHash, CommittedQemuActionEvidence)> {
        self.qemu.take_committed_evidence()
    }

    fn reject(error: FaultRuntimeError) -> Box<RejectedActionBatch> {
        Box::new(RejectedActionBatch {
            error,
            observations: Vec::new(),
            rejected_action: None,
        })
    }
}

impl FaultActionSink for ProductionFaultActionSink<'_> {
    fn prepare_batch(
        &mut self,
        actions: &[ResolvedBindingAction],
    ) -> Result<PreparedActionBatch, Box<RejectedActionBatch>> {
        if self.prepared.is_some() {
            return Err(Self::reject(FaultRuntimeError::AdapterTransactionPending));
        }

        let mut host_actions = Vec::new();
        let mut qemu_actions = Vec::new();
        let mut seen = BTreeSet::new();
        let node_implementations =
            crate::fault_implementation::node_effect_implementation_registry()
                .map_err(|_| Self::reject(FaultRuntimeError::AdapterActionMismatch))?;
        for action in actions {
            if !seen.insert(action.id()) {
                return Err(Self::reject(FaultRuntimeError::DuplicateAdapterAction));
            }
            match action.effect.kind().descriptor().adapter {
                FaultAdapter::Network | FaultAdapter::Storage => host_actions.push(action.clone()),
                FaultAdapter::Node => {
                    node_implementations
                        .require_implemented(action.effect.kind())
                        .map_err(|_| Self::reject(FaultRuntimeError::AdapterActionMismatch))?;
                    qemu_actions.push(action.clone());
                }
            }
        }

        let host_batch = if host_actions.is_empty() {
            None
        } else {
            Some(self.host.prepare_batch(&host_actions)?)
        };
        let qemu_batch = if qemu_actions.is_empty() {
            None
        } else {
            match self.qemu.prepare_batch(&qemu_actions) {
                Ok(batch) => Some(batch),
                Err(error) => {
                    if let Some(host_batch) = &host_batch
                        && self.host.abort_batch(host_batch.transaction).is_err()
                    {
                        return Err(Self::reject(FaultRuntimeError::AdapterTransactionRollback));
                    }
                    return Err(error);
                }
            }
        };

        let action_order = actions
            .iter()
            .map(ResolvedBindingAction::id)
            .collect::<Vec<_>>();
        let mut material = Vec::with_capacity((action_order.len() + 2) * 32);
        for action in &action_order {
            material.extend_from_slice(&action.bytes);
        }
        for transaction in [
            host_batch.as_ref().map(|batch| batch.transaction),
            qemu_batch.as_ref().map(|batch| batch.transaction),
        ]
        .into_iter()
        .flatten()
        {
            material.extend_from_slice(&transaction.bytes);
        }
        let transaction = ContentHash::from_bytes(&material);
        let mut predicted = host_batch
            .iter()
            .chain(qemu_batch.iter())
            .flat_map(|batch| batch.results.iter().cloned())
            .map(|result| (result.action, result))
            .collect::<BTreeMap<_, _>>();
        let results = match reorder_results(&action_order, &mut predicted) {
            Ok(results) => results,
            Err(error) => {
                let qemu_abort = qemu_batch
                    .as_ref()
                    .map_or(Ok(()), |batch| self.qemu.abort_batch(batch.transaction));
                let host_abort = host_batch
                    .as_ref()
                    .map_or(Ok(()), |batch| self.host.abort_batch(batch.transaction));
                if qemu_abort.is_err() || host_abort.is_err() {
                    return Err(Self::reject(FaultRuntimeError::AdapterTransactionRollback));
                }
                return Err(Self::reject(error));
            }
        };

        self.prepared = Some(PreparedProductionBatch {
            transaction,
            action_order,
            results: results.clone(),
            host_transaction: host_batch.map(|batch| batch.transaction),
            qemu_transaction: qemu_batch.map(|batch| batch.transaction),
        });
        Ok(PreparedActionBatch {
            transaction,
            results,
        })
    }

    fn abort_batch(&mut self, transaction: ContentHash) -> Result<(), FaultRuntimeError> {
        let prepared = self
            .prepared
            .take()
            .ok_or(FaultRuntimeError::UnknownAdapterTransaction)?;
        if prepared.transaction != transaction {
            self.prepared = Some(prepared);
            return Err(FaultRuntimeError::UnknownAdapterTransaction);
        }
        let qemu_result = prepared
            .qemu_transaction
            .map_or(Ok(()), |transaction| self.qemu.abort_batch(transaction));
        let host_result = prepared
            .host_transaction
            .map_or(Ok(()), |transaction| self.host.abort_batch(transaction));
        if qemu_result.is_err() || host_result.is_err() {
            return Err(FaultRuntimeError::AdapterTransactionRollback);
        }
        Ok(())
    }

    fn commit_batch(
        &mut self,
        transaction: ContentHash,
    ) -> Result<PreparedActionBatch, FaultActionCommitError> {
        let prepared = self.prepared.take().ok_or({
            FaultActionCommitError::Fatal(FaultRuntimeError::UnknownAdapterTransaction)
        })?;
        if prepared.transaction != transaction {
            self.prepared = Some(prepared);
            return Err(FaultActionCommitError::Fatal(
                FaultRuntimeError::UnknownAdapterTransaction,
            ));
        }

        let qemu_batch = match prepared.qemu_transaction {
            Some(qemu_transaction) => match self.qemu.commit_batch(qemu_transaction) {
                Ok(batch) => Some(batch),
                Err(FaultActionCommitError::Rejected(error)) => {
                    if let Some(host_transaction) = prepared.host_transaction
                        && self.host.abort_batch(host_transaction).is_err()
                    {
                        return Err(FaultActionCommitError::Fatal(
                            FaultRuntimeError::AdapterTransactionRollback,
                        ));
                    }
                    return Err(FaultActionCommitError::Rejected(error));
                }
                Err(FaultActionCommitError::Fatal(error)) => {
                    if let Some(host_transaction) = prepared.host_transaction {
                        let _ = self.host.abort_batch(host_transaction);
                    }
                    return Err(FaultActionCommitError::Fatal(error));
                }
            },
            None => None,
        };

        let host_batch = match prepared.host_transaction {
            Some(host_transaction) => match self.host.commit_batch(host_transaction) {
                Ok(batch) => Some(batch),
                Err(error) if qemu_batch.is_some() => {
                    let _ = error;
                    return Err(FaultActionCommitError::Fatal(
                        FaultRuntimeError::AdapterTransactionRollback,
                    ));
                }
                Err(error) => return Err(error),
            },
            None => None,
        };
        let mut host_results = host_batch.map_or_else(Vec::new, |batch| batch.results);
        let mut qemu_results = qemu_batch.map_or_else(Vec::new, |batch| batch.results);
        let mut results = prepared.results;
        for (action, slot) in prepared.action_order.iter().zip(&mut results) {
            let result = take_result(&mut host_results, *action)
                .or_else(|| take_result(&mut qemu_results, *action))
                .ok_or(FaultActionCommitError::Fatal(
                    FaultRuntimeError::IncompleteAdapterState,
                ))?;
            *slot = result;
        }
        if !host_results.is_empty() || !qemu_results.is_empty() {
            return Err(FaultActionCommitError::Fatal(
                FaultRuntimeError::IncompleteAdapterState,
            ));
        }
        Ok(PreparedActionBatch {
            transaction,
            results,
        })
    }
}

fn take_result(
    results: &mut Vec<PreparedActionResult>,
    action: ContentHash,
) -> Option<PreparedActionResult> {
    let index = results.iter().position(|result| result.action == action)?;
    Some(results.swap_remove(index))
}

fn reorder_results(
    action_order: &[ContentHash],
    results: &mut BTreeMap<ContentHash, PreparedActionResult>,
) -> Result<Vec<PreparedActionResult>, FaultRuntimeError> {
    let ordered = action_order
        .iter()
        .map(|action| results.remove(action))
        .collect::<Option<Vec<_>>>()
        .ok_or(FaultRuntimeError::IncompleteAdapterState)?;
    if !results.is_empty() {
        return Err(FaultRuntimeError::IncompleteAdapterState);
    }
    Ok(ordered)
}
