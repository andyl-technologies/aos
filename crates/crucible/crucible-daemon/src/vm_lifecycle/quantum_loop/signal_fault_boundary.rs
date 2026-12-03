//! Signal-fault boundary evaluation and lifecycle work application.

use super::*;

impl ProductionVmLifecycleLoop {
    /// Evaluates the signal program exactly once in the ordered sequence of
    /// scheduler visits to the current virtual-time coordinate.
    pub(in crate::vm_lifecycle) fn evaluate_signal_fault_boundary(
        &mut self,
    ) -> Result<SchedulerEventLogAppend, SchedulerError> {
        let coordinate = self
            .authority
            .inner
            .loop_impl()
            .condition_event_log_prefix()
            .point()
            .at()
            .ticks;
        let fault_coordinate = FaultCoordinate {
            virtual_ticks: coordinate,
            retired_instructions: None,
        };
        let lifecycle_intents = {
            let (_scheduler, backend, interceptor, _pending_outputs) =
                self.authority.inner.network_transaction_parts_mut();
            interceptor.preview_node_lifecycle_intents(fault_coordinate, backend)?
        };
        let (resource_limits, runtime_event_records, runtime_event_log_bytes) =
            {
                let runtime = self.arena.fault_runtime.lock().map_err(|_| {
                    SchedulerError::BoundaryViolation {
                        message: String::from("production fault runtime lock is poisoned"),
                    }
                })?;
                let (event_records, event_log_bytes) = runtime
                    .lifecycle_journal_resource_usage()
                    .map_err(|error| match error {
                    crucible_qemu_host::ProductionFaultRuntimeError::ResourceLimit(error) => {
                        map_journal_limit(error, runtime.resource_limits())
                    }
                    error => SchedulerError::BoundaryViolation {
                        message: format!("measure lifecycle journal resource base: {error}"),
                    },
                })?;
                (runtime.resource_limits(), event_records, event_log_bytes)
            };
        let mut lifecycle_precommit = if lifecycle_intents.is_empty() {
            None
        } else {
            let scheduler_checkpoint =
                self.authority
                    .inner
                    .loop_impl()
                    .checkpoint()
                    .map_err(|error| SchedulerError::BoundaryViolation {
                        message: format!("capture lifecycle scheduler continuation: {error}"),
                    })?;
            Some(self.begin_terminal_lifecycle_intent(
                &lifecycle_intents,
                &scheduler_checkpoint,
                resource_limits,
                runtime_event_records,
                runtime_event_log_bytes,
            )?)
        };
        let (reserved_event_records, reserved_event_log_bytes) =
            lifecycle_precommit.as_ref().map_or((0, 0), |precommit| {
                (
                    precommit.reserved_event_records,
                    precommit.reserved_event_log_bytes,
                )
            });
        let evaluation = {
            let (scheduler, backend, interceptor, pending_outputs) =
                self.authority.inner.network_transaction_parts_mut();
            interceptor.evaluate_boundary_with_event_reservation(
                fault_coordinate,
                scheduler,
                backend,
                pending_outputs,
                (reserved_event_records, reserved_event_log_bytes),
            )
        };
        let append = match evaluation {
            Ok(append) => append,
            Err(error) if lifecycle_intents.is_empty() => return Err(error),
            Err(error) => {
                if let Ok(mut runtime) = self.arena.fault_runtime.lock() {
                    runtime.poison();
                }
                return Err(self.quarantine_precommit_lifecycle_intent(&lifecycle_intents, error));
            }
        };
        if !lifecycle_intents.is_empty()
            && let Err(error) = self.persist_lifecycle_state()
        {
            if let Ok(mut runtime) = self.arena.fault_runtime.lock() {
                runtime.poison();
            }
            return Err(self.quarantine_precommit_lifecycle_intent(&lifecycle_intents, error));
        }
        let lifecycle_work = self
            .arena
            .fault_runtime
            .lock()
            .map_err(|_| SchedulerError::BoundaryViolation {
                message: String::from("production fault runtime lock is poisoned"),
            })?
            .take_node_lifecycle_work()
            .map_err(|error| SchedulerError::BoundaryViolation {
                message: format!("take production lifecycle work: {error}"),
            })?;
        if let Err(error) = self.authenticate_terminal_lifecycle_intent(
            lifecycle_work.decisions(),
            lifecycle_work.boot_requests(),
        ) {
            self.arena
                .fault_runtime
                .lock()
                .map_err(|_| SchedulerError::BoundaryViolation {
                    message: String::from("production fault runtime lock is poisoned"),
                })?
                .poison();
            return Err(if lifecycle_intents.is_empty() {
                self.quarantine_terminal_lifecycle_transaction(
                    lifecycle_work.decisions(),
                    lifecycle_work.boot_requests(),
                    error,
                )
            } else {
                self.quarantine_precommit_lifecycle_intent(&lifecycle_intents, error)
            });
        }
        if let Err(error) = self.apply_signal_fault_lifecycle_work(
            lifecycle_work.decisions(),
            lifecycle_work.boot_requests(),
            lifecycle_precommit.as_mut(),
        ) {
            self.arena
                .fault_runtime
                .lock()
                .map_err(|_| SchedulerError::BoundaryViolation {
                    message: String::from("production fault runtime lock is poisoned"),
                })?
                .poison();
            return Err(error);
        }
        let fault_runtime = Arc::clone(&self.arena.fault_runtime);
        let mut release_runtime = match fault_runtime.lock() {
            Ok(runtime) => runtime,
            Err(_) => {
                return Err(self.quarantine_terminal_lifecycle_transaction(
                    lifecycle_work.decisions(),
                    lifecycle_work.boot_requests(),
                    SchedulerError::BoundaryViolation {
                        message: String::from("production fault runtime lock is poisoned"),
                    },
                ));
            }
        };
        let lifecycle_release =
            match release_runtime.acknowledge_node_lifecycle_work(lifecycle_work) {
                Ok(release) => release,
                Err(work) => {
                    release_runtime.poison();
                    drop(release_runtime);
                    return Err(self.quarantine_terminal_lifecycle_transaction(
                        work.decisions(),
                        work.boot_requests(),
                        SchedulerError::BoundaryViolation {
                            message: String::from(
                                "acknowledge production lifecycle work: lifecycle owner mismatch",
                            ),
                        },
                    ));
                }
            };
        // Hold this same guard from acknowledgement through release completion.
        // A newly resumed generation can immediately enter a block or 9p
        // coordinator on another host thread; that callback waits here until
        // the barrier is cleared instead of interleaving canonical fault state.
        for decision in lifecycle_release.decisions() {
            let service_state = match decision.effective_transition {
                crucible_engine::model::NodeLifecycleTransition::Crash => {
                    ProductionNodeServiceState::Running
                }
                crucible_engine::model::NodeLifecycleTransition::PowerOff => {
                    ProductionNodeServiceState::PoweredOff
                }
                crucible_engine::model::NodeLifecycleTransition::PermanentFailure => {
                    ProductionNodeServiceState::PermanentlyFailed
                }
                _ => continue,
            };
            if let Err(error) = release_restored_generation_after_scheduler_publication(
                self,
                &decision.node,
                service_state,
            ) {
                release_runtime.poison();
                drop(release_runtime);
                return Err(self.quarantine_terminal_lifecycle_transaction(
                    lifecycle_release.decisions(),
                    lifecycle_release.boot_requests(),
                    error,
                ));
            }
        }
        for node in lifecycle_release.boot_requests() {
            if let Err(error) = release_restored_generation_after_scheduler_publication(
                self,
                node,
                ProductionNodeServiceState::Running,
            ) {
                release_runtime.poison();
                drop(release_runtime);
                return Err(self.quarantine_terminal_lifecycle_transaction(
                    lifecycle_release.decisions(),
                    lifecycle_release.boot_requests(),
                    error,
                ));
            }
        }
        if let Err(release) = release_runtime.complete_node_lifecycle_release(lifecycle_release) {
            release_runtime.poison();
            drop(release_runtime);
            return Err(self.quarantine_terminal_lifecycle_transaction(
                release.decisions(),
                release.boot_requests(),
                SchedulerError::BoundaryViolation {
                    message: String::from(
                        "complete production lifecycle release: lifecycle owner mismatch",
                    ),
                },
            ));
        }
        drop(release_runtime);
        Ok(append)
    }

    fn apply_signal_fault_lifecycle_work(
        &mut self,
        decisions: &[QemuNodeLifecycleDecision],
        boot_requests: &[NodeId],
        mut lifecycle_precommit: Option<&mut PreparedLifecyclePrecommit>,
    ) -> Result<(), SchedulerError> {
        let has_lifecycle = !decisions.is_empty();
        let needs_terminal_v9_capture = decisions.iter().any(|decision| {
            matches!(
                decision.effective_transition,
                crucible_engine::model::NodeLifecycleTransition::Crash
                    | crucible_engine::model::NodeLifecycleTransition::PowerOff
            )
        });
        // A mixed Boot/terminal batch must capture the pre-Boot scheduler
        // state recorded in its precommit checkpoint. Other batches retain
        // the existing Boot-before-prepare order.
        if !needs_terminal_v9_capture
            && let Err(error) = self.commit_node_boot_requests(boot_requests)
        {
            return Err(self.quarantine_terminal_lifecycle_transaction(
                decisions,
                boot_requests,
                error,
            ));
        }
        let mut prepared = match self
            .prepare_terminal_replacements(decisions, lifecycle_precommit.as_deref_mut())
        {
            Ok(prepared) => prepared,
            Err(capture_error) => {
                return Err(self.quarantine_terminal_lifecycle_transaction(
                    decisions,
                    boot_requests,
                    capture_error,
                ));
            }
        };
        if needs_terminal_v9_capture
            && let Err(error) = self.commit_node_boot_requests(boot_requests)
        {
            return Err(self.quarantine_terminal_lifecycle_transaction_with_staged(
                decisions,
                boot_requests,
                &mut prepared,
                error,
            ));
        }
        if has_lifecycle && let Err(error) = self.record_prepared_lifecycle_processes(&mut prepared)
        {
            return Err(self.quarantine_terminal_lifecycle_transaction_with_staged(
                decisions,
                boot_requests,
                &mut prepared,
                error,
            ));
        }
        if !prepared.is_empty() {
            let precommit = lifecycle_precommit.as_deref_mut().ok_or_else(|| {
                SchedulerError::BoundaryViolation {
                    message: String::from(
                        "terminal lifecycle supervision lost its precommit storage",
                    ),
                }
            })?;
            if let Err(error) = self.supervise_terminal_lifecycle_exits(
                &mut prepared,
                &mut precommit.observed_exit_codes,
            ) {
                return Err(self.quarantine_terminal_lifecycle_transaction_with_staged(
                    decisions,
                    boot_requests,
                    &mut prepared,
                    error,
                ));
            }
        }
        for replacement in &prepared {
            if let Err(error) = self
                .authority
                .inner
                .backend()
                .validate_terminal_exits_reaped(std::slice::from_ref(&replacement.decision.node))
            {
                return Err(self.quarantine_terminal_lifecycle_transaction_with_staged(
                    decisions,
                    boot_requests,
                    &mut prepared,
                    error,
                ));
            }
        }
        if has_lifecycle
            && let Err(error) =
                self.advance_lifecycle_journal(ProductionLifecycleJournalPhase::ExitsReaped)
        {
            return Err(self.quarantine_terminal_lifecycle_transaction_with_staged(
                decisions,
                boot_requests,
                &mut prepared,
                error,
            ));
        }
        for replacement in &prepared {
            if let Err(error) =
                self.finish_reaped_node_leases(std::slice::from_ref(&replacement.decision.node))
            {
                return Err(self.quarantine_terminal_lifecycle_transaction_with_staged(
                    decisions,
                    boot_requests,
                    &mut prepared,
                    error,
                ));
            }
        }
        if !prepared.is_empty() {
            let precommit = lifecycle_precommit.as_deref_mut().ok_or_else(|| {
                SchedulerError::BoundaryViolation {
                    message: String::from("terminal lifecycle commit lost its precommit storage"),
                }
            })?;
            if let Err(error) = self.commit_terminal_replacements(&mut prepared, precommit) {
                return Err(self.quarantine_terminal_lifecycle_transaction_with_staged(
                    decisions,
                    boot_requests,
                    &mut prepared,
                    error,
                ));
            }
        }
        if has_lifecycle
            && let Err(error) = self.retain_completed_lifecycle_exits(
                decisions,
                lifecycle_precommit
                    .as_deref()
                    .map_or(&[], |precommit| precommit.observed_exit_codes.as_slice()),
            )
        {
            return Err(self.quarantine_terminal_lifecycle_transaction(
                decisions,
                boot_requests,
                error,
            ));
        }
        if !has_lifecycle && !self.authority.lifecycle_journal.nodes.is_empty() {
            self.authority.lifecycle_journal.nodes.clear();
            self.authority.lifecycle_journal.phase = ProductionLifecycleJournalPhase::Committed;
            self.persist_lifecycle_state()?;
        }
        Ok(())
    }
}
