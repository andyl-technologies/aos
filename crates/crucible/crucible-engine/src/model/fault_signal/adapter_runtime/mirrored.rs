//! Atomic mirroring into canonical adapter state and a live backend.

use std::sync::Arc;

use super::*;

const DEFAULT_MIRRORED_SINK_ID: &str = "mirrored_fault_action_sink";

/// One transaction mirrored into canonical adapter state and a live backend.
pub(in crate::model::fault_signal) struct MirroredFaultActionSink<'a, B> {
    state: &'a mut TransactionalFaultAdapters,
    backend: &'a mut B,
    prepared: Option<PreparedMirroredBatch>,
    sink_id: Option<String>,
    action_seq: u64,
    formal_sink: crate::formal_trace::FormalSinkSlot,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PreparedMirroredBatch {
    transaction: ContentHash,
    state_transaction: ContentHash,
    backend_transaction: ContentHash,
    state_before: TransactionalFaultAdapters,
}

impl<'a, B> MirroredFaultActionSink<'a, B>
where
    B: FaultActionSink,
{
    /// Couples canonical adapter state to one live production backend.
    #[must_use]
    pub(in crate::model::fault_signal) fn new(
        state: &'a mut TransactionalFaultAdapters,
        backend: &'a mut B,
    ) -> Self {
        Self {
            state,
            backend,
            prepared: None,
            sink_id: None,
            action_seq: 0,
            formal_sink: crate::formal_trace::FormalSinkSlot::none(),
        }
    }

    /// Attaches an observational [`FormalEventSink`](crate::formal_trace::FormalEventSink)
    /// for zero-perturbation `FAULT_SIGNAL` mirror-sync tracing.
    #[must_use]
    pub(in crate::model::fault_signal) fn with_formal_sink(
        mut self,
        sink: Arc<dyn crate::formal_trace::FormalEventSink>,
    ) -> Self {
        self.set_formal_sink(Some(sink));
        self
    }

    /// Replaces or clears the observational [`FormalEventSink`](crate::formal_trace::FormalEventSink)
    /// attached to this mirrored sink.
    pub(in crate::model::fault_signal) fn set_formal_sink(
        &mut self,
        sink: Option<Arc<dyn crate::formal_trace::FormalEventSink>>,
    ) {
        self.formal_sink.set(sink);
    }

    /// Sets the stable sink identifier reported in `FaultMirrorActionSynced` events.
    #[cfg(test)]
    #[must_use]
    pub(in crate::model::fault_signal) fn with_sink_id(
        mut self,
        sink_id: impl Into<String>,
    ) -> Self {
        self.sink_id = Some(sink_id.into());
        self
    }

    /// Sets the starting monotonic action sequence number reported to formal trace sinks.
    #[must_use]
    pub(in crate::model::fault_signal) const fn with_action_seq(mut self, action_seq: u64) -> Self {
        self.action_seq = action_seq;
        self
    }

    /// Returns the next monotonic action sequence number after any mirrored sync attempts.
    #[must_use]
    pub(in crate::model::fault_signal) const fn next_action_seq(&self) -> u64 {
        self.action_seq
    }

    fn emit_mirror_sync(&mut self, mirrored: bool) {
        let action_seq = self.action_seq;
        self.action_seq = self.action_seq.saturating_add(1);
        let sink_id = self.sink_id.as_deref().unwrap_or(DEFAULT_MIRRORED_SINK_ID);
        self.formal_sink
            .emit(crate::formal_trace::TraceChannel::FAULT_SIGNAL, || {
                crate::formal_trace::FormalTraceEvent::FaultMirrorActionSynced {
                    sink_id: sink_id.to_owned(),
                    action_seq,
                    mirrored,
                }
            });
    }

    fn abort_prepared(
        &mut self,
        prepared: &PreparedMirroredBatch,
    ) -> Result<(), FaultRuntimeError> {
        let state = self.state.abort_batch(prepared.state_transaction);
        let backend = self.backend.abort_batch(prepared.backend_transaction);
        if state.is_err() || backend.is_err() {
            *self.state = prepared.state_before.clone();
            return Err(FaultRuntimeError::AdapterTransactionRollback);
        }
        Ok(())
    }
}

impl<B> FaultActionSink for MirroredFaultActionSink<'_, B>
where
    B: FaultActionSink,
{
    fn prepare_batch(
        &mut self,
        actions: &[ResolvedBindingAction],
    ) -> Result<PreparedActionBatch, Box<RejectedActionBatch>> {
        if self.prepared.is_some() {
            return Err(Box::new(RejectedActionBatch {
                error: FaultRuntimeError::AdapterTransactionPending,
                observations: Vec::new(),
                rejected_action: None,
            }));
        }
        let state_before = self.state.clone();
        let backend_batch = self.backend.prepare_batch(actions)?;
        let state_batch = match self.state.prepare_batch(actions) {
            Ok(batch) => batch,
            Err(error) => {
                let backend_aborted = self.backend.abort_batch(backend_batch.transaction).is_ok();
                self.emit_mirror_sync(false);
                if !backend_aborted {
                    return Err(Box::new(RejectedActionBatch {
                        error: FaultRuntimeError::AdapterTransactionRollback,
                        observations: error.observations,
                        rejected_action: error.rejected_action,
                    }));
                }
                return Err(error);
            }
        };
        let expected = actions
            .iter()
            .map(ResolvedBindingAction::id)
            .collect::<Vec<_>>();
        let backend_actions = backend_batch
            .results
            .iter()
            .map(|result| result.action)
            .collect::<Vec<_>>();
        let state_actions = state_batch
            .results
            .iter()
            .map(|result| result.action)
            .collect::<Vec<_>>();
        if backend_actions != expected || state_actions != expected {
            let prepared = PreparedMirroredBatch {
                transaction: ContentHash::default(),
                state_transaction: state_batch.transaction,
                backend_transaction: backend_batch.transaction,
                state_before,
            };
            let error = if self.abort_prepared(&prepared).is_ok() {
                FaultRuntimeError::IncompleteAdapterState
            } else {
                FaultRuntimeError::AdapterTransactionRollback
            };
            self.emit_mirror_sync(false);
            return Err(Box::new(RejectedActionBatch {
                error,
                observations: Vec::new(),
                rejected_action: None,
            }));
        }
        let transaction = mirrored_transaction_digest(
            state_batch.transaction,
            backend_batch.transaction,
            &expected,
        );
        self.prepared = Some(PreparedMirroredBatch {
            transaction,
            state_transaction: state_batch.transaction,
            backend_transaction: backend_batch.transaction,
            state_before,
        });
        Ok(PreparedActionBatch {
            transaction,
            results: backend_batch.results,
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
        let outcome = self.abort_prepared(&prepared);
        self.emit_mirror_sync(false);
        outcome
    }

    fn commit_batch(
        &mut self,
        transaction: ContentHash,
    ) -> Result<PreparedActionBatch, FaultActionCommitError> {
        let prepared = self.prepared.take().ok_or_else(|| {
            FaultActionCommitError::Rejected(Box::new(RejectedActionBatch {
                error: FaultRuntimeError::UnknownAdapterTransaction,
                observations: Vec::new(),
                rejected_action: None,
            }))
        })?;
        if prepared.transaction != transaction {
            self.prepared = Some(prepared);
            return Err(FaultActionCommitError::Rejected(Box::new(
                RejectedActionBatch {
                    error: FaultRuntimeError::UnknownAdapterTransaction,
                    observations: Vec::new(),
                    rejected_action: None,
                },
            )));
        }
        let backend = match self.backend.commit_batch(prepared.backend_transaction) {
            Ok(committed) => committed,
            Err(FaultActionCommitError::Rejected(error)) => {
                let state_abort = self.state.abort_batch(prepared.state_transaction);
                *self.state = prepared.state_before;
                self.emit_mirror_sync(false);
                if state_abort.is_err() {
                    return Err(FaultActionCommitError::Fatal(
                        FaultRuntimeError::AdapterTransactionRollback,
                    ));
                }
                return Err(FaultActionCommitError::Rejected(error));
            }
            Err(FaultActionCommitError::Fatal(error)) => {
                *self.state = prepared.state_before;
                self.emit_mirror_sync(false);
                return Err(FaultActionCommitError::Fatal(error));
            }
        };
        if self.state.commit_batch(prepared.state_transaction).is_err() {
            *self.state = prepared.state_before;
            self.emit_mirror_sync(false);
            return Err(FaultActionCommitError::Fatal(
                FaultRuntimeError::AdapterTransactionRollback,
            ));
        }
        self.emit_mirror_sync(true);
        Ok(PreparedActionBatch {
            transaction,
            results: backend.results,
        })
    }
}
