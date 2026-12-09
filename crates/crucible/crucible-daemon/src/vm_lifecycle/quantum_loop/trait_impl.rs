//! [`QuantumLoop`] trait implementation for [`ProductionVmLifecycleLoop`].

use super::*;

impl ProductionVmLifecycleLoop {
    /// Synchronously tears down processes, leases, and storage when a retained
    /// hot-fork source world is dropped.
    ///
    /// Unlike relying on `LinuxQemuAttemptHostOwner::drop`'s detached
    /// quarantine worker, running synchronous shutdown and forced node drop
    /// guarantees that attempt storage directories are removed before the
    /// owning process exits even when one source child already died.
    pub(in crate::vm_lifecycle) fn shutdown_for_source_drop(&mut self) {
        if QuantumLoop::shutdown(self).is_err() {
            if let Some(paging) = self.authority.ram_paging.take() {
                paging.shutdown();
            }
            self.authority.inner.backend_mut().drop_all_nodes();
            let _ = self.finish_all_reaped_node_leases();
            self.authority.retained_hot_fork_disk_owners.clear();
            let _ = self.authority.node_launcher.finish();
        }
    }
}

impl QuantumLoop for ProductionVmLifecycleLoop {
    fn drive_quantum(&mut self, request: QuantumRequest) -> Result<QuantumOutcome, SchedulerError> {
        if let Some(paging) = self.authority.ram_paging.as_ref() {
            for (node, state) in &self.arena.node_service_states {
                if *state == ProductionNodeServiceState::Running {
                    paging.ensure_node_runnable(node).map_err(|error| {
                        SchedulerError::BoundaryViolation {
                            message: format!(
                                "cannot drive quantum for `{}` with unrestored paged RAM: {error}",
                                node.name
                            ),
                        }
                    })?;
                }
            }
        }
        let report = self.transients.runtime_progress.begin();
        if report {
            self.report_runtime_progress("before-quantum");
        }
        let result = self.drive_quantum_runtime(request);
        if let Ok(outcome) = &result
            && let Some(stride) = self.inputs.config.checkpoint_stride
            && stride > 0
            && self.authority.inner.loop_impl().quanta() > 0
            && self
                .authority
                .inner
                .loop_impl()
                .quanta()
                .is_multiple_of(stride)
            && self.exact_checkpoint_refusal().ok().flatten().is_none()
        {
            // Opportunistic stride capture is a performance optimization for
            // debug time travel; failure does not abort forward execution.
            let _ = self.capture_exact_checkpoint_set(&outcome.configuration);
        }
        let stage_observed = result.as_ref().is_ok_and(|outcome| {
            self.transients
                .runtime_progress
                .observe(outcome, self.inputs.source.world().vm_nodes())
        });
        // Boot attestations and failures keep their actual event evidence visible
        // between periodic samples, within the same finite diagnostic budget.
        if report
            || ((stage_observed || result.is_err())
                && self.transients.runtime_progress.reserve_evidence_report())
        {
            self.report_runtime_progress(if result.is_ok() {
                "after-quantum"
            } else {
                "quantum-error"
            });
        }
        result
    }

    fn current_event_log_offset(&self) -> crucible_engine::EventLogOffset {
        self.authority.inner.loop_impl().event_log_offset()
    }

    fn backend_step_ceiling(
        &self,
        outcome: &QuantumOutcome,
    ) -> Result<VirtualTime, SchedulerError> {
        self.authority.inner.backend_step_ceiling(outcome)
    }

    fn sample_fingerprint(&mut self, node: NodeId) -> Result<FingerprintSample, SchedulerError> {
        if self.arena.node_service_states.get(&node)
            == Some(&ProductionNodeServiceState::PermanentlyFailed)
        {
            return self
                .arena
                .failed_host_io
                .get(&node)
                .map(|failed| failed.fingerprint.clone())
                .ok_or_else(|| SchedulerError::BoundaryViolation {
                    message: format!(
                        "permanently failed node `{}` has no retained fingerprint authority",
                        node.name
                    ),
                });
        }

        self.authority.inner.sample_fingerprint(node)
    }

    fn bind_debug_runtime_evidence(
        &mut self,
        configuration: &Configuration,
        runtime: &RuntimeState,
    ) -> Result<RuntimeState, SchedulerError> {
        self.bind_latest_debug_runtime_evidence(configuration, runtime)
    }

    fn resolve_debug_runtime_evidence(
        &self,
        runtime: &RuntimeState,
    ) -> Result<RuntimeState, SchedulerError> {
        self.resolve_recorded_debug_runtime_evidence(runtime)
    }

    fn resolve_debug_coordinate_runtime_evidence(
        &self,
        coordinate: &crucible_engine::DebugCoordinate,
        runtime: &RuntimeState,
    ) -> Result<RuntimeState, SchedulerError> {
        self.resolve_recorded_debug_coordinate_runtime_evidence(coordinate, runtime)
    }

    fn resolve_debug_coordinate_frontier(
        &self,
        coordinate: &crucible_engine::DebugCoordinate,
        runtime: &RuntimeState,
        graph_fallback: VirtualTime,
    ) -> Result<VirtualTime, SchedulerError> {
        self.resolve_recorded_debug_coordinate_frontier(coordinate, runtime, graph_fallback)
    }

    fn poll_gdb_run_control(&mut self) -> Result<Option<Vec<u8>>, SchedulerError> {
        self.reconcile_indeterminate_debug_ownership()?;
        self.authority
            .debug_gateway
            .as_mut()
            .map_or(Ok(None), |gateway| {
                gateway
                    .poll_run_control()
                    .map_err(|error| SchedulerError::BoundaryViolation {
                        message: format!("poll debugger scheduler run control: {error}"),
                    })
            })
    }

    fn complete_gdb_run_control(&mut self, response: &[u8]) -> Result<(), SchedulerError> {
        self.reconcile_indeterminate_debug_ownership()?;
        self.authority
            .debug_gateway
            .as_mut()
            .ok_or_else(|| SchedulerError::BoundaryViolation {
                message: String::from("production debugger gateway process is unavailable"),
            })?
            .complete_run_control(response)
            .map_err(|error| SchedulerError::BoundaryViolation {
                message: format!("complete debugger scheduler run control: {error}"),
            })
    }

    fn acquire_internal_debug_run(&mut self) -> Result<(), SchedulerError> {
        self.reconcile_indeterminate_debug_ownership()?;
        self.authority
            .debug_gateway
            .as_mut()
            .ok_or_else(|| SchedulerError::BoundaryViolation {
                message: String::from("production debugger gateway process is unavailable"),
            })?
            .acquire_scheduler_lease()
            .map_err(|error| SchedulerError::BoundaryViolation {
                message: format!("acquire internal debugger scheduler ownership: {error}"),
            })
    }

    fn release_internal_debug_run(&mut self) -> Result<(), SchedulerError> {
        self.reconcile_indeterminate_debug_ownership()?;
        self.authority
            .debug_gateway
            .as_mut()
            .ok_or_else(|| SchedulerError::BoundaryViolation {
                message: String::from("production debugger gateway process is unavailable"),
            })?
            .release_scheduler_lease()
            .map_err(|error| SchedulerError::BoundaryViolation {
                message: format!("release internal debugger scheduler ownership: {error}"),
            })
    }

    fn apply_control_at_boundary(
        &mut self,
        control: Vec<ControlOperation>,
    ) -> Result<Vec<SchedulerEventLogEntry>, SchedulerError> {
        self.invalidate_settled_trigger_graph_cache();
        let snapshot_requested = control.iter().any(|operation| {
            matches!(
                operation.kind,
                crucible_engine::ControlOperationKind::Snapshot
            )
        });
        let events = self.authority.inner.apply_control_at_boundary(control)?;
        if snapshot_requested {
            let configuration = self.authority.inner.loop_impl().configuration().clone();
            self.capture_exact_checkpoint_set(&configuration)?;
        }
        Ok(events)
    }

    fn capture_checkpoint(
        &mut self,
        configuration: &Configuration,
    ) -> Result<Option<ContentHash>, SchedulerError> {
        if self.authority.inner.loop_impl().configuration() != configuration {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from(
                    "production checkpoint configuration differs from the scheduler boundary",
                ),
            });
        }
        self.capture_exact_checkpoint_set(configuration).map(Some)
    }

    fn append_noncanonical_debug_event_log_entries(
        &mut self,
        entries: Vec<crucible_engine::SchedulerEventLogEntry>,
    ) -> Result<Vec<crucible_engine::SchedulerEventLogEntry>, SchedulerError> {
        self.invalidate_settled_trigger_graph_cache();
        self.authority
            .inner
            .append_noncanonical_debug_event_log_entries(entries)
    }

    fn authorize_noncanonical_guest_write(&mut self) -> Result<(), SchedulerError> {
        let gateway = self.authority.debug_gateway.as_mut().ok_or_else(|| {
            SchedulerError::BoundaryViolation {
                message: String::from("private debugger gateway is not attached"),
            }
        })?;
        gateway
            .authorize_noncanonical_guest_write()
            .map_err(|error| SchedulerError::BoundaryViolation {
                message: format!("authorize noncanonical guest write at private gateway: {error}"),
            })
    }

    fn activate_debug_guest(&mut self, node: NodeId) -> Result<(), SchedulerError> {
        self.authority.inner.activate_debug_guest(node)
    }

    fn send_guest_introspection(
        &mut self,
        node: NodeId,
        record: crucible_qemu_protocol::guest_introspection::GuestIntrospectionRecord,
    ) -> Result<(), SchedulerError> {
        self.authority.inner.send_guest_introspection(node, record)
    }

    fn receive_guest_introspection(
        &mut self,
        node: NodeId,
    ) -> Result<
        Option<crucible_qemu_protocol::guest_introspection::GuestIntrospectionRecord>,
        SchedulerError,
    > {
        self.authority.inner.receive_guest_introspection(node)
    }

    fn open_gdbstub(
        &mut self,
        node: NodeId,
        listen: GdbListen,
    ) -> Result<GdbAttachInfo, SchedulerError> {
        self.reconcile_indeterminate_debug_ownership()?;
        if let Some(attach) = &self.authority.debug_attach {
            if attach.node == node && attach.operator_listen == listen {
                return Ok(attach.clone());
            }
            return Err(SchedulerError::BoundaryViolation {
                message: String::from(
                    "production debugger gateway is already attached to another node or listener",
                ),
            });
        }
        let backend_path = self
            .authority
            .debug_backend_paths
            .get(&node)
            .cloned()
            .ok_or_else(|| SchedulerError::BoundaryViolation {
                message: format!(
                    "QEMU node `{}` has no configured debugger channel",
                    node.name
                ),
            })?;
        let configured =
            self.inputs
                .config
                .debug
                .as_ref()
                .ok_or_else(|| SchedulerError::BoundaryViolation {
                    message: String::from("production debugger configuration is unavailable"),
                })?;
        private_gateway_listener_request(configured, &listen)?;
        let executable = self
            .inputs
            .config
            .debug_gateway_executable
            .as_ref()
            .ok_or_else(|| SchedulerError::BoundaryViolation {
                message: String::from("standalone debugger gateway executable is unavailable"),
            })?;
        let mut gateway =
            DebugGatewayProcess::launch_with_owner_unix(executable).map_err(|error| {
                SchedulerError::BoundaryViolation {
                    message: format!("launch production debugger gateway: {error}"),
                }
            })?;
        gateway.promote_backend(&backend_path).map_err(|error| {
            SchedulerError::BoundaryViolation {
                message: format!("promote production QEMU debugger backend: {error}"),
            }
        })?;
        let actual =
            gateway
                .operator_endpoint()
                .ok_or_else(|| SchedulerError::BoundaryViolation {
                    message: String::from(
                        "production debugger gateway did not bind a GDB listener",
                    ),
                })?;
        let actual_listen = GdbListen::new(actual.to_owned()).map_err(SchedulerError::Backend)?;
        let info = GdbAttachInfo::new(
            node,
            backend_path.to_string_lossy().into_owned(),
            actual_listen,
        )
        .map_err(SchedulerError::Backend)?;
        self.authority.debug_gateway = Some(gateway);
        self.authority.debug_attach = Some(info.clone());
        Ok(info)
    }

    fn debug_node_icount(&self, node: &NodeId) -> Result<Option<Icount>, SchedulerError> {
        let now = self.authority.inner.backend().node_now(node)?;
        Ok(Some(Icount { retired: now.ticks }))
    }

    fn reposition_debug_runtime(
        &mut self,
        request: DebugRuntimeRepositionRequest,
    ) -> Result<DebugRuntimeRepositionReport, SchedulerError> {
        self.reposition_debug_world(request)
    }

    fn append_backend_observable_events(
        &mut self,
        events: Vec<crucible_engine::ObservableEvent>,
    ) -> Result<SchedulerEventLogAppend, SchedulerError> {
        self.invalidate_settled_trigger_graph_cache();
        self.authority
            .inner
            .append_backend_observable_events(events)
    }

    fn append_backend_evaluation_boundary(
        &mut self,
        at: VirtualTime,
    ) -> Result<SchedulerEventLogAppend, SchedulerError> {
        self.invalidate_settled_trigger_graph_cache();
        self.authority.inner.append_backend_evaluation_boundary(at)
    }

    fn append_backend_observations_at_boundary(
        &mut self,
        events: Vec<crucible_engine::ObservableEvent>,
        at: VirtualTime,
    ) -> Result<SchedulerEventLogAppend, SchedulerError> {
        self.invalidate_settled_trigger_graph_cache();
        self.authority
            .inner
            .append_backend_observations_at_boundary(events, at)
    }

    fn append_backend_rng_evidence(
        &mut self,
        decisions: Vec<BackendRngEvidence>,
    ) -> Result<
        (
            Vec<Decision>,
            Vec<crucible_engine::campaign::ChoiceDiscovery>,
            Configuration,
            SchedulerEventLogAppend,
        ),
        SchedulerError,
    > {
        self.invalidate_settled_trigger_graph_cache();
        self.authority.inner.append_backend_rng_evidence(decisions)
    }

    fn search_frontiers(
        &self,
    ) -> Result<Vec<crucible_engine::SearchRuntimeFrontier>, SchedulerError> {
        Ok(self.authority.inner.loop_impl().search_frontiers().to_vec())
    }

    fn pending_search_branch_choices(&self) -> usize {
        self.authority
            .inner
            .loop_impl()
            .pending_branch_effect_choice_count()
    }

    fn resolved_effect_trace(&self) -> Result<Option<Vec<u8>>, SchedulerError> {
        let runtime =
            self.arena
                .fault_runtime
                .lock()
                .map_err(|_| SchedulerError::BoundaryViolation {
                    message: String::from("production fault runtime lock is poisoned"),
                })?;
        let recorded = match runtime
            .recorded_trace(crucible_engine::model::FaultReplayMode::RecomputedCause)
        {
            Ok(trace) => Some(trace),
            Err(crucible_qemu_host::ProductionFaultRuntimeError::Execution(
                crucible_engine::model::FaultExecutionError::CheckpointPresence,
            )) => None,
            Err(error) => {
                return Err(SchedulerError::BoundaryViolation {
                    message: format!("capture production resolved-effect trace: {error}"),
                });
            }
        };
        let network = self.authority.inner.network_output_interceptor();
        let combined = super::network_faults::trace_with_campaign_network_records(
            recorded,
            network.campaign_effect_records(),
            network.resource_limits(),
            crucible_engine::model::FaultReplayMode::RecomputedCause,
        )?;
        combined
            .map(|trace| {
                trace
                    .canonical_bytes()
                    .map_err(|error| SchedulerError::BoundaryViolation {
                        message: format!("encode production resolved-effect trace: {error}"),
                    })
            })
            .transpose()
    }

    fn take_terminal_verdict(&mut self) -> Option<QuantumTerminalVerdict> {
        if self.terminal_stop_ready() {
            self.invalidate_settled_trigger_graph_cache();
            self.arena.terminal_verdict.take()
        } else {
            None
        }
    }

    fn terminal_verdict_for_stop(&mut self) -> Option<QuantumTerminalVerdict> {
        if self.terminal_stop_ready() {
            self.arena.terminal_verdict.clone()
        } else {
            None
        }
    }

    fn prepare_terminal_checkpoint(
        &mut self,
        cause: CheckpointTerminalCause,
    ) -> Result<(), SchedulerError> {
        if self
            .arena
            .checkpoint_terminal_cause
            .as_ref()
            .is_some_and(|retained| retained != &cause)
        {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from(
                    "production lifecycle already retained a different terminal cause",
                ),
            });
        }
        self.arena.checkpoint_terminal_cause = Some(cause);
        Ok(())
    }

    fn shutdown(&mut self) -> Result<Vec<SchedulerEventLogEntry>, SchedulerError> {
        self.reconcile_indeterminate_debug_ownership()?;
        let pending = self
            .authority
            .inner
            .loop_impl()
            .pending_branch_effect_choice_count();
        let pending_error = (pending != 0).then(|| SchedulerError::BoundaryViolation {
            message: format!(
                "production lifecycle stopped with {pending} unconsumed branch effect choices"
            ),
        });
        let signal_fault_branch_error = (!self.arena.signal_fault_branches.is_empty()).then(|| {
            SchedulerError::BoundaryViolation {
                message: format!(
                    "production lifecycle stopped with {} unconsumed signal-fault branches",
                    self.arena.signal_fault_branches.len()
                ),
            }
        });
        let replay_error =
            if self.arena.fault_replay_installed {
                let runtime = self.arena.fault_runtime.lock().map_err(|_| {
                    SchedulerError::BoundaryViolation {
                        message: String::from("production fault runtime lock is poisoned"),
                    }
                })?;
                runtime.verify_replay_exhausted().err().map(|error| {
                    SchedulerError::BoundaryViolation {
                        message: format!("production fault replay was not exhausted: {error}"),
                    }
                })
            } else {
                None
            };
        let campaign_replay_error = self
            .authority
            .inner
            .network_output_interceptor()
            .verify_campaign_effect_replay_exhausted()
            .err();
        let search_override_error = if self.arena.fault_search_overrides_installed {
            let runtime =
                self.arena
                    .fault_runtime
                    .lock()
                    .map_err(|_| SchedulerError::BoundaryViolation {
                        message: String::from("production fault runtime lock is poisoned"),
                    })?;
            runtime
                .verify_search_overrides_consumed()
                .err()
                .map(|error| SchedulerError::BoundaryViolation {
                    message: format!("production fault search override was not consumed: {error}"),
                })
        } else {
            None
        };
        let gateway_shutdown = self.authority.debug_gateway.take().map(|gateway| {
            gateway
                .shutdown()
                .map(|_| ())
                .map_err(|error| SchedulerError::BoundaryViolation {
                    message: format!("shutdown production debugger gateway: {error}"),
                })
        });
        let prior_node_lease_cleanup_failure = self.authority.node_lease_cleanup_failed;
        let shutdown = self.authority.inner.shutdown();
        if let Some(paging) = self.authority.ram_paging.take() {
            paging.shutdown();
        }
        let lease_shutdown = if shutdown.is_ok() {
            self.finish_all_reaped_node_leases()
        } else {
            Ok(())
        };
        let launcher_shutdown = if shutdown.is_ok()
            && lease_shutdown.is_ok()
            && !self.authority.node_lease_cleanup_failed
        {
            // Reaped processes no longer need their pinned backing files.
            // Close those owners before aggregate storage cleanup checks
            // quota usage: unlinked open inodes remain charged to it.
            self.authority.retained_hot_fork_disk_owners.clear();

            self.authority.node_launcher.finish().map_err(|error| {
                SchedulerError::BoundaryViolation {
                    message: format!("finish production node-launch authority: {error}"),
                }
            })
        } else {
            Ok(())
        };

        let mut failures = Vec::new();
        if let Some(Err(error)) = gateway_shutdown {
            failures.push(error);
        }
        let events = match shutdown {
            Ok(events) => Some(events),
            Err(error) => {
                failures.push(error);
                None
            }
        };
        if let Err(error) = lease_shutdown {
            failures.push(error);
        } else if prior_node_lease_cleanup_failure {
            failures.push(SchedulerError::BoundaryViolation {
                message: String::from(
                    "production QEMU generation lease remains owned by quarantine",
                ),
            });
        }
        if let Err(error) = launcher_shutdown {
            failures.push(error);
        }
        if let Some(error) = pending_error {
            failures.push(error);
        }
        if let Some(error) = signal_fault_branch_error {
            failures.push(error);
        }
        if let Some(error) = replay_error {
            failures.push(error);
        }
        if let Some(error) = campaign_replay_error {
            failures.push(error);
        }
        if let Some(error) = search_override_error {
            failures.push(error);
        }
        if failures.len() == 1 {
            return Err(failures.remove(0));
        }
        if !failures.is_empty() {
            return Err(SchedulerError::BoundaryViolation {
                message: format!(
                    "production lifecycle shutdown failed: {}",
                    failures
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join("; ")
                ),
            });
        }
        let events = events.ok_or_else(|| SchedulerError::BoundaryViolation {
            message: String::from("production lifecycle shutdown lost its event-log result"),
        })?;
        self.authority.run_manifest.clean_shutdown = true;
        self.persist_lifecycle_state()?;
        Ok(events)
    }
}
