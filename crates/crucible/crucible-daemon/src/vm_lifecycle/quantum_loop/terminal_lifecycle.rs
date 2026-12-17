//! Terminal replacement staging, lease reaping, and modeled node boot commits.

use super::*;

impl ProductionVmLifecycleLoop {
    /// Retains failed-node counter origins without querying a retired process.
    pub(super) fn checkpoint_node_icount(&self, node: &NodeId) -> Result<Icount, SchedulerError> {
        let retired = match self.arena.node_service_states.get(node) {
            Some(ProductionNodeServiceState::PermanentlyFailed) => {
                // A failed node has no executable backend state. Its scheduler
                // counter remains metadata for the exact world continuation;
                // shifting logical time would lose a rebased counter origin.
                self.authority
                    .inner
                    .loop_impl()
                    .scheduler_counter_for_node(node)?
                    .ticks
            }
            Some(ProductionNodeServiceState::Running | ProductionNodeServiceState::PoweredOff) => {
                self.authority.inner.backend().node_now(node)?.ticks
            }
            None => {
                return Err(SchedulerError::BoundaryViolation {
                    message: format!("checkpoint has no service state for `{}`", node.name),
                });
            }
        };
        Ok(Icount { retired })
    }

    pub(super) fn terminal_lifecycle_checkpoint(&mut self) -> Result<Checkpoint, SchedulerError> {
        let configuration = self.authority.inner.loop_impl().configuration().clone();
        let parent = if configuration.schedule.is_empty() {
            None
        } else {
            let parent_len = configuration.schedule.len().saturating_sub(1);
            let parent_schedule = configuration.schedule.prefix(parent_len).map_err(|error| {
                SchedulerError::BoundaryViolation {
                    message: format!(
                        "derive terminal lifecycle checkpoint parent at schedule length {parent_len}: {error}"
                    ),
                }
            })?;
            Some(Configuration {
                def: configuration.def.clone(),
                schedule: parent_schedule,
            })
        };
        let mut node_icounts = BTreeMap::new();
        for vm in self.inputs.source.world().vm_nodes() {
            node_icounts.insert(vm.id.clone(), self.checkpoint_node_icount(&vm.id)?);
        }
        Checkpoint::from_recorded_configuration(
            &configuration,
            parent.as_ref(),
            self.authority.inner.loop_impl().frontier(),
            node_icounts,
            CheckpointKind::Fat,
            BTreeMap::new(),
        )
        .map_err(|error| SchedulerError::BoundaryViolation {
            message: format!("materialize terminal lifecycle checkpoint: {error}"),
        })
    }

    pub(super) fn prepare_terminal_replacements(
        &mut self,
        decisions: &[QemuNodeLifecycleDecision],
        lifecycle_work: &crucible_qemu_host::QemuNodeLifecycleWork,
        lifecycle_precommit: Option<&mut PreparedLifecyclePrecommit>,
    ) -> Result<Vec<PreparedTerminalReplacement>, SchedulerError> {
        let terminal_count = decisions
            .iter()
            .filter(|decision| decision.expected_exit_code.is_some())
            .count();
        if terminal_count == 0 {
            return Ok(Vec::new());
        }
        let lifecycle_precommit =
            lifecycle_precommit.ok_or_else(|| SchedulerError::BoundaryViolation {
                message: String::from(
                    "terminal lifecycle decision has no precommit checkpoint owner",
                ),
            })?;
        let mut terminal = std::mem::take(&mut lifecycle_precommit.terminal_decisions);
        for decision in decisions
            .iter()
            .filter(|decision| decision.expected_exit_code.is_some())
        {
            let process_owner_index = lifecycle_precommit
                .process_owners
                .iter()
                .position(|owner| {
                    owner.as_ref().is_some_and(|owner| {
                        owner.action == decision.action
                            && owner.decision_node.as_ref() == Some(&decision.node)
                    })
                })
                .ok_or_else(|| SchedulerError::BoundaryViolation {
                    message: format!(
                        "terminal lifecycle action for `{}` lost its precommit process owner",
                        decision.node.name
                    ),
                })?;
            let mut process_owner = lifecycle_precommit.process_owners[process_owner_index]
                .take()
                .ok_or_else(|| SchedulerError::BoundaryViolation {
                    message: format!(
                        "terminal lifecycle action for `{}` reused its precommit process owner",
                        decision.node.name
                    ),
                })?;
            let decision_node = process_owner.decision_node.take().ok_or_else(|| {
                SchedulerError::BoundaryViolation {
                    message: format!(
                        "terminal lifecycle action for `{}` lost its precommit node owner",
                        decision.node.name
                    ),
                }
            })?;
            terminal.push(PreparedLifecycleTerminal {
                decision: QemuNodeLifecycleDecision {
                    node: decision_node,
                    action: decision.action,
                    requested_transition: decision.requested_transition,
                    effective_transition: decision.effective_transition,
                    cause: decision.cause,
                    expected_exit_code: decision.expected_exit_code,
                    observed_icount: decision.observed_icount,
                    pre_exit_hash: decision.pre_exit_hash,
                    event_evidence: decision.event_evidence,
                },
                process_owner,
            });
        }
        for terminal in &terminal {
            let decision = &terminal.decision;
            if !matches!(
                decision.effective_transition,
                crucible_engine::model::NodeLifecycleTransition::Crash
                    | crucible_engine::model::NodeLifecycleTransition::PowerOff
                    | crucible_engine::model::NodeLifecycleTransition::PermanentFailure
            ) {
                return Err(SchedulerError::BoundaryViolation {
                    message: format!(
                        "terminal lifecycle decision for `{}` is not terminal",
                        decision.node.name
                    ),
                });
            }
            let ownership = terminal
                .process_owner
                .terminal_ownership
                .as_ref()
                .ok_or_else(|| SchedulerError::BoundaryViolation {
                    message: format!(
                        "terminal lifecycle node `{}` lost its precommit restart ownership",
                        decision.node.name
                    ),
                })?;
            for source in &ownership.current.artifact_paths {
                File::open(source).map_err(|error| SchedulerError::BoundaryViolation {
                    message: format!(
                        "open terminal lifecycle source artifact {}: {error}",
                        source.display()
                    ),
                })?;
            }
        }
        self.authority
            .inner
            .backend_mut()
            .prevalidate_terminal_lifecycle_snapshots(
                terminal.iter().map(|item| &item.decision.node),
                &lifecycle_precommit.checkpoint,
            )?;
        let terminal_restart_nodes = terminal
            .iter()
            .filter_map(|item| {
                (item.decision.effective_transition
                    != crucible_engine::model::NodeLifecycleTransition::PermanentFailure)
                    .then_some(item.decision.node.clone())
            })
            .collect::<BTreeSet<_>>();
        let mut exact_checkpoint = if !terminal_restart_nodes.is_empty() {
            let configuration = self.authority.inner.loop_impl().configuration().clone();
            // Terminal RR stop fences are already installed. Capture those
            // nodes through QEMU's terminal stop path and retain their pause.
            let identity = self.capture_fresh_exact_checkpoint_set_with_terminal_nodes(
                &configuration,
                &terminal_restart_nodes,
                Some(lifecycle_work),
                &mut || Ok(()),
            )?;
            let closure = open_exact_checkpoint_closure(
                &self.inputs.config.run_state_root,
                &self.inputs.source,
                identity,
            )
            .map_err(|error| SchedulerError::BoundaryViolation {
                message: format!("open terminal v9 checkpoint: {error}"),
            })?;
            let decoded = self
                .authority
                .node_launcher
                .prepare_terminal_exact_checkpoint(closure)
                .map_err(|error| SchedulerError::BoundaryViolation {
                    message: format!("authenticate terminal v9 checkpoint: {error}"),
                })?;
            let checkpoint = decoded.into_checkpoint();
            validate_terminal_v9_checkpoint(
                &checkpoint,
                &configuration,
                &lifecycle_precommit.checkpoint,
                &terminal_restart_nodes,
            )?;
            Some(checkpoint)
        } else {
            None
        };
        let mut terminal_fingerprints = BTreeMap::new();
        for item in &terminal {
            let node = &item.decision.node;
            if item.decision.effective_transition
                != crucible_engine::model::NodeLifecycleTransition::PermanentFailure
            {
                continue;
            }

            let sample = self
                .authority
                .inner
                .backend_mut()
                .fingerprint(node.clone())?;
            let observed_time = self.authority.inner.backend().node_now(node)?;
            if sample.node != *node || sample.at != observed_time {
                return Err(SchedulerError::BoundaryViolation {
                    message: format!(
                        "terminal fingerprint for `{}` differs from its live node boundary",
                        node.name
                    ),
                });
            }
            if terminal_fingerprints.insert(node.clone(), sample).is_some() {
                return Err(SchedulerError::BoundaryViolation {
                    message: format!(
                        "terminal lifecycle batch repeats permanently failed node `{}`",
                        node.name
                    ),
                });
            }
        }
        let mut prepared = std::mem::take(&mut lifecycle_precommit.prepared_replacements);
        debug_assert!(prepared.capacity() >= terminal.len());
        for terminal in terminal {
            let decision = terminal.decision;
            let mut process_owner = terminal.process_owner;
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
                transition => {
                    return Err(SchedulerError::BoundaryViolation {
                        message: format!(
                            "terminal lifecycle replacement for `{}` has nonterminal transition {transition:?}",
                            decision.node.name
                        ),
                    });
                }
            };
            if !lifecycle_precommit.actions.contains(&decision.action) {
                return Err(SchedulerError::BoundaryViolation {
                    message: format!(
                        "terminal lifecycle action for `{}` lost its precommit checkpoint",
                        decision.node.name
                    ),
                });
            }
            let terminal_fingerprint = terminal_fingerprints.remove(&decision.node);
            let snapshot = if service_state == ProductionNodeServiceState::PermanentlyFailed {
                self.authority
                    .inner
                    .backend_mut()
                    .capture_terminal_lifecycle_snapshot_shared(
                        &decision.node,
                        Arc::clone(&lifecycle_precommit.checkpoint),
                    )?
            } else {
                let target = exact_checkpoint
                    .as_ref()
                    .and_then(|checkpoint| checkpoint.targets.get(&decision.node))
                    .ok_or_else(|| SchedulerError::BoundaryViolation {
                        message: format!(
                            "terminal v9 checkpoint has no target for `{}`",
                            decision.node.name
                        ),
                    })?;
                target.snapshot.clone()
            };
            debug_assert!(terminal_fingerprint.as_ref().is_none_or(|sample| {
                sample.at == snapshot.node_continuation().last_observed_time()
            }));
            let ownership = process_owner.terminal_ownership.take().ok_or_else(|| {
                SchedulerError::BoundaryViolation {
                    message: format!(
                        "terminal lifecycle node `{}` reused its precommit restart ownership",
                        decision.node.name
                    ),
                }
            })?;
            let (selected, current_ownership) = select_preowned_terminal_generation(
                ownership.current,
                ownership.successor,
                service_state,
            )
            .ok_or_else(|| SchedulerError::BoundaryViolation {
                message: format!(
                    "terminal lifecycle node `{}` has no preowned successor",
                    decision.node.name
                ),
            })?;
            if current_ownership.is_some()
                != (service_state != ProductionNodeServiceState::PermanentlyFailed)
            {
                return Err(SchedulerError::BoundaryViolation {
                    message: format!(
                        "terminal lifecycle node `{}` selected an invalid generation",
                        decision.node.name
                    ),
                });
            }
            let next_network_sequence = u32::try_from(
                snapshot
                    .node_continuation()
                    .next_plugin_network_output_sequence(),
            )
            .map_err(|_error| SchedulerError::BoundaryViolation {
                message: format!(
                    "terminal network TX continuation for `{}` exceeds the plugin ABI",
                    decision.node.name
                ),
            })?;
            let next_ninep_request_id = match snapshot.host_io().ninep() {
                Some(ninep) => ninep.next_plugin_request_id().ok_or_else(|| {
                    SchedulerError::BoundaryViolation {
                        message: format!(
                            "terminal 9p continuation for `{}` exceeds the plugin ABI",
                            decision.node.name
                        ),
                    }
                })?,
                None => 0,
            };
            let mut launch = selected
                .launch
                .with_network_tx_next_sequence(next_network_sequence)
                .with_ninep_next_request_id(next_ninep_request_id);
            if service_state != ProductionNodeServiceState::PermanentlyFailed {
                let checkpoint_plan = exact_checkpoint
                    .as_ref()
                    .and_then(|checkpoint| checkpoint.selectable_catalog_plans.get(&decision.node));
                launch = bind_terminal_successor_selectable_catalog_plan(
                    &decision.node,
                    launch,
                    checkpoint_plan,
                )?;
            }
            let run_directory = selected.run_directory;
            fs::create_dir_all(&run_directory).map_err(|error| {
                SchedulerError::BoundaryViolation {
                    message: format!(
                        "create terminal lifecycle generation directory {}: {error}",
                        run_directory.display()
                    ),
                }
            })?;
            prepared.push(PreparedTerminalReplacement {
                debug_backend_path: selected.debug_backend_path,
                decision,
                snapshot,
                terminal_fingerprint,
                run_directory,
                launch,
                generation: selected.generation,
                replacement: None,
                service_state,
                backend_node: process_owner.backend_node.take(),
                observed_exit_node: process_owner.observed_exit_node.take(),
                process_owner: Some(process_owner),
            });
        }
        debug_assert!(terminal_fingerprints.is_empty());
        if let Some(checkpoint) = exact_checkpoint.as_mut() {
            let mut admissions = Vec::new();
            admissions
                .try_reserve_exact(prepared.len())
                .map_err(|error| SchedulerError::BoundaryViolation {
                    message: format!("reserve terminal v9 restore admissions: {error}"),
                })?;
            for (index, item) in prepared.iter().enumerate() {
                if item.service_state == ProductionNodeServiceState::PermanentlyFailed {
                    continue;
                }
                let admission = checkpoint
                    .repository_restore
                    .as_mut()
                    .ok_or_else(|| SchedulerError::BoundaryViolation {
                        message: String::from(
                            "terminal v9 checkpoint lost repository restore authority",
                        ),
                    })?
                    .take_node_admission(&item.decision.node, item.snapshot.clone(), true)
                    .map_err(|error| SchedulerError::BoundaryViolation {
                        message: format!(
                            "admit terminal v9 restore for `{}`: {error}",
                            item.decision.node.name
                        ),
                    })?;
                admissions.push((index, admission));
            }

            // Resolve every fallible claim before spawning the first successor.
            // A later launch failure reaps all already staged generations.
            for (index, admission) in admissions {
                let item = &prepared[index];
                let crash_detector = format!(
                    "lifecycle-{}-generation-{}",
                    item.decision.node.name, item.generation
                );
                let launch = launch_production_node_generation(
                    self.authority.node_launcher.as_mut(),
                    ProductionVmNodeLaunchBasis::new(
                        &item.launch,
                        &item.run_directory,
                        &item.decision.node,
                        item.generation,
                    ),
                    &crash_detector,
                    ProductionVmNodePreparationKind::Exact,
                    ProductionVmNodeLaunchKind::Exact(Box::new(admission)),
                )
                .map_err(|error| SchedulerError::BoundaryViolation {
                    message: format!(
                        "stage terminal v9 replacement for `{}`: {error}",
                        item.decision.node.name
                    ),
                });
                match launch {
                    Ok(launch) => prepared[index].replacement = Some(launch),
                    Err(error) => {
                        let cleanup = Self::abort_staged_terminal_replacements(&mut prepared);
                        return Err(match cleanup {
                            Ok(()) => error,
                            Err(cleanup) => SchedulerError::BoundaryViolation {
                                message: format!(
                                    "terminal v9 replacement failed ({error}); staged process cleanup failed ({cleanup})"
                                ),
                            },
                        });
                    }
                }
            }
        }
        Ok(prepared)
    }

    pub(super) fn abort_staged_terminal_replacements(
        prepared: &mut [PreparedTerminalReplacement],
    ) -> Result<(), SchedulerError> {
        let mut first_error = None;
        for item in prepared {
            if let Some(replacement) = item.replacement.take()
                && let Err(error) = replacement.quarantine_and_finish()
                && first_error.is_none()
            {
                first_error = Some(format!(
                    "reap staged replacement for `{}`: {error}",
                    item.decision.node.name
                ));
            }
        }
        first_error.map_or(Ok(()), |message| {
            Err(SchedulerError::BoundaryViolation { message })
        })
    }

    pub(in crate::vm_lifecycle) fn finish_reaped_node_leases(
        &mut self,
        nodes: &[NodeId],
    ) -> Result<(), SchedulerError> {
        let result = finish_reaped_node_lease_map(
            &self.authority.node_generations,
            &mut self.authority.node_leases,
            nodes,
        );
        if result.is_err() {
            self.authority.node_lease_cleanup_failed = true;
        }
        result
    }

    pub(super) fn finish_all_reaped_node_leases(&mut self) -> Result<(), SchedulerError> {
        let nodes = self
            .authority
            .node_leases
            .keys()
            .cloned()
            .collect::<Vec<_>>();
        self.finish_reaped_node_leases(&nodes)
    }

    pub(super) fn commit_terminal_replacements(
        &mut self,
        prepared: &mut [PreparedTerminalReplacement],
        lifecycle_precommit: &mut PreparedLifecyclePrecommit,
    ) -> Result<(), SchedulerError> {
        if prepared.is_empty() {
            return Ok(());
        }
        if self.authority.node_lease_cleanup_failed {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from(
                    "production QEMU generation lease remains owned by quarantine",
                ),
            });
        }
        let mut block_handles = std::mem::take(&mut lifecycle_precommit.block_handles);
        debug_assert!(block_handles.capacity() >= prepared.len());
        let mut committed_failed_host_io = self.arena.failed_host_io.clone();
        let mut failed_block_devices = Vec::new();
        for item in prepared.iter() {
            self.authority
                .inner
                .loop_impl()
                .validate_vm_node_activity_target(&item.decision.node)?;
            if let Some(binding) = self.inputs.block_bindings.get(&item.decision.node)
                && let Some(replacement) = &item.replacement
            {
                let handle = replacement.node().shared_block_device().ok_or_else(|| {
                    SchedulerError::BoundaryViolation {
                        message: format!(
                            "replacement QEMU node `{}` lost its block device before commit",
                            item.decision.node.name
                        ),
                    }
                })?;
                block_handles.push((binding.device_hash(), handle));
            }
            if item.service_state == ProductionNodeServiceState::PermanentlyFailed {
                let failed = ProductionFailedNodeState::new(
                    &item.decision.node,
                    item.snapshot.host_io().clone(),
                    item.terminal_fingerprint.clone().ok_or_else(|| {
                        SchedulerError::BoundaryViolation {
                            message: format!(
                                "permanently failed node `{}` lost its terminal fingerprint",
                                item.decision.node.name
                            ),
                        }
                    })?,
                )?;
                if committed_failed_host_io
                    .insert(item.decision.node.clone(), failed)
                    .is_some()
                {
                    return Err(SchedulerError::BoundaryViolation {
                        message: format!(
                            "permanently failed node `{}` already owns retained host I/O",
                            item.decision.node.name
                        ),
                    });
                }
                if let Some(binding) = self.inputs.block_bindings.get(&item.decision.node) {
                    failed_block_devices.push(binding.device_hash());
                }
            }
            if !self
                .arena
                .node_service_states
                .contains_key(&item.decision.node)
                || !self
                    .authority
                    .node_run_directories
                    .contains_key(&item.decision.node)
                || !self
                    .authority
                    .node_generations
                    .contains_key(&item.decision.node)
                || !self.caches.launch_configs.contains_key(&item.decision.node)
                || (self
                    .authority
                    .debug_backend_paths
                    .contains_key(&item.decision.node)
                    && item.debug_backend_path.is_none())
            {
                return Err(SchedulerError::BoundaryViolation {
                    message: format!(
                        "terminal replacement for `{}` lost a prevalidated host owner",
                        item.decision.node.name
                    ),
                });
            }
            self.validate_terminal_process_ownership(&item.decision.node, item.service_state)?;
            let requires_replacement = matches!(
                item.service_state,
                ProductionNodeServiceState::Running | ProductionNodeServiceState::PoweredOff
            );
            if item.replacement.is_some() != requires_replacement {
                return Err(SchedulerError::BoundaryViolation {
                    message: format!(
                        "terminal replacement for `{}` lost its staged process ownership",
                        item.decision.node.name
                    ),
                });
            }
            if item.replacement.is_some()
                && self.authority.node_leases.contains_key(&item.decision.node)
            {
                return Err(SchedulerError::BoundaryViolation {
                    message: format!(
                        "terminal replacement for `{}` retained its reaped generation lease",
                        item.decision.node.name
                    ),
                });
            }
        }
        let mut replacement_nodes = std::mem::take(&mut lifecycle_precommit.replacement_nodes);
        debug_assert!(replacement_nodes.capacity() >= prepared.len());
        for item in prepared.iter_mut() {
            replacement_nodes.push(item.backend_node.take().ok_or_else(|| {
                SchedulerError::BoundaryViolation {
                    message: format!(
                        "terminal replacement for `{}` lost its precommit backend owner",
                        item.decision.node.name
                    ),
                }
            })?);
        }
        let plan = self
            .authority
            .inner
            .backend_mut()
            .prepare_terminal_replacements(replacement_nodes)?;
        let mut block_devices =
            self.authority
                .block_devices
                .lock()
                .map_err(|_| SchedulerError::BoundaryViolation {
                    message: String::from("production block-device map lock is poisoned"),
                })?;
        if block_handles
            .iter()
            .any(|(device, _handle)| block_devices.get(device).is_none())
            || failed_block_devices
                .iter()
                .any(|device| block_devices.get(device).is_none())
        {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from("terminal replacement lost a prevalidated block owner"),
            });
        }
        // Keep staged launches jointly owned until every fallible scheduler
        // update has succeeded. The error path can then reap each successor.
        for item in prepared.iter() {
            let activity = match item.service_state {
                ProductionNodeServiceState::Running => SchedulerNodeActivity::Runnable,
                ProductionNodeServiceState::PoweredOff => SchedulerNodeActivity::Halted,
                ProductionNodeServiceState::PermanentlyFailed => SchedulerNodeActivity::Done,
            };
            self.authority
                .inner
                .loop_impl_mut()
                .set_vm_node_activity(&item.decision.node, activity)?;
        }
        let mut replacement_leases = BTreeMap::new();
        let mut replacement_values = std::mem::take(&mut lifecycle_precommit.replacement_values);
        debug_assert!(replacement_values.capacity() >= prepared.len());
        for item in prepared.iter_mut() {
            let replacement = item.replacement.take().map(|replacement| {
                let (node, lease) = replacement.into_parts();
                replacement_leases.insert(item.decision.node.clone(), lease);
                node
            });
            replacement_values.push(replacement);
        }
        let retired = self
            .authority
            .inner
            .backend_mut()
            .commit_terminal_replacements(plan, replacement_values);
        self.arena.failed_host_io = committed_failed_host_io;
        // Backend ownership changes atomically, but the exact generation
        // leases still have to move into the active map. Keep aggregate
        // authority quarantined if any invariant fails during that handoff.
        self.authority.node_lease_cleanup_failed = true;
        for (node, lease) in replacement_leases {
            let previous = self.authority.node_leases.insert(node, lease);
            debug_assert!(previous.is_none());
        }
        debug_assert!(retired.iter().all(|(_, node)| node.child_reaped()));
        for (device, handle) in block_handles {
            let slot = block_devices.get_mut(&device).ok_or_else(|| {
                SchedulerError::BoundaryViolation {
                    message: String::from(
                        "terminal replacement block owner disappeared during commit",
                    ),
                }
            })?;
            *slot = handle;
        }
        for device in failed_block_devices {
            let removed = block_devices.remove(&device);
            debug_assert!(removed.is_some());
        }
        drop(block_devices);

        // Re-attach signal-driven block and 9p fault coordinators onto every
        // newly committed replacement node. `NinepSnapshot` and `BlockDevice`
        // restore `require_fault_directives = true`, so omitting coordinator
        // installation after a crash/restart fails closed on the first host I/O
        // request.
        let fault_cursor = self
            .authority
            .inner
            .network_output_interceptor()
            .shared_cursor();
        let formal_sink = self
            .arena
            .fault_runtime
            .lock()
            .map_err(|_| SchedulerError::BoundaryViolation {
                message: String::from("production fault runtime lock is poisoned"),
            })?
            .formal_sink();
        for item in prepared
            .iter()
            .filter(|item| item.service_state != ProductionNodeServiceState::PermanentlyFailed)
        {
            if let Some(block) = self.inputs.block_bindings.get(&item.decision.node) {
                let mut coordinator = storage_faults::ProductionBlockFaultCoordinator::new(
                    Arc::clone(&self.arena.fault_runtime),
                    Arc::clone(&fault_cursor),
                    Arc::clone(&self.transients.storage_fault_observations),
                    Arc::clone(&self.authority.block_devices),
                    self.inputs.source.world().clone(),
                    item.decision.node.clone(),
                    block.target.clone(),
                    self.inputs.source.plan().fault_signals(),
                    self.inputs.scenario.id(),
                )
                .with_choice_pause(self.transients.storage_choice_pause.clone());
                if let Some(sink) = formal_sink.as_ref() {
                    coordinator.set_formal_sink(Some(Arc::clone(sink)));
                }
                self.authority
                    .inner
                    .backend_mut()
                    .install_block_fault_coordinator(&item.decision.node, Box::new(coordinator))
                    .map_err(|error| SchedulerError::BoundaryViolation {
                        message: format!(
                            "re-attach signal-driven block coordinator to `{}` after terminal replacement: {error}",
                            item.decision.node.name
                        ),
                    })?;
            }
            if let Some(ninep) = self.inputs.ninep_bindings.get(&item.decision.node) {
                self.authority
                    .inner
                    .backend_mut()
                    .install_ninep_fault_coordinator(
                        &item.decision.node,
                        Box::new(storage_faults::ProductionNinepFaultCoordinator::new(
                            Arc::clone(&self.arena.fault_runtime),
                            Arc::clone(&fault_cursor),
                            Arc::clone(&self.transients.storage_fault_observations),
                            self.inputs.source.world().clone(),
                            item.decision.node.clone(),
                            ninep.target.clone(),
                            self.inputs.source.plan().fault_signals().resource_limits(),
                        )),
                    )
                    .map_err(|error| SchedulerError::BoundaryViolation {
                        message: format!(
                            "re-attach signal-driven 9p coordinator to `{}` after terminal replacement: {error}",
                            item.decision.node.name
                        ),
                    })?;
            }
        }

        // Every Crash replacement is restored under the native QEMU pause.
        // Restore paged host RAM before committing ownership; guest release
        // (QMP `cont`) happens once under the fault-runtime release lock in
        // `evaluate_signal_fault_boundary`.
        for item in prepared
            .iter()
            .filter(|item| item.service_state == ProductionNodeServiceState::Running)
        {
            if let Some(paging) = self.authority.ram_paging.as_mut() {
                paging
                    .restore_node_before_resume(
                        &item.decision.node,
                        &mut self.caches.ram_paging_stats,
                    )
                    .map_err(|error| SchedulerError::BoundaryViolation {
                        message: format!(
                            "restore paged host RAM before releasing restarted `{}`: {error}",
                            item.decision.node.name
                        ),
                    })?;
            }
        }

        for item in prepared.iter_mut() {
            let node = &item.decision.node;
            self.commit_terminal_process_ownership(node, item.service_state)?;
            match item.service_state {
                ProductionNodeServiceState::PermanentlyFailed => {
                    self.authority.node_leases.remove(node);
                    if let Some(paging) = self.authority.ram_paging.as_mut() {
                        paging.release_node(node);
                    }
                }
                ProductionNodeServiceState::Running | ProductionNodeServiceState::PoweredOff => {
                    debug_assert!(self.authority.node_leases.contains_key(node));
                }
            }
            *self
                .arena
                .node_service_states
                .get_mut(node)
                .ok_or_else(|| SchedulerError::BoundaryViolation {
                    message: String::from("validated lifecycle service owner disappeared"),
                })? = item.service_state;
            std::mem::swap(
                self.authority
                    .node_run_directories
                    .get_mut(node)
                    .ok_or_else(|| SchedulerError::BoundaryViolation {
                        message: String::from("validated lifecycle directory owner disappeared"),
                    })?,
                &mut item.run_directory,
            );
            *self
                .authority
                .node_generations
                .get_mut(node)
                .ok_or_else(|| SchedulerError::BoundaryViolation {
                    message: String::from("validated lifecycle generation owner disappeared"),
                })? = item.generation;
            std::mem::swap(
                self.caches.launch_configs.get_mut(node).ok_or_else(|| {
                    SchedulerError::BoundaryViolation {
                        message: String::from("validated lifecycle launch owner disappeared"),
                    }
                })?,
                &mut item.launch,
            );
            if let Some(path) = item.debug_backend_path.as_mut() {
                std::mem::swap(
                    self.authority
                        .debug_backend_paths
                        .get_mut(node)
                        .ok_or_else(|| SchedulerError::BoundaryViolation {
                            message: String::from("validated lifecycle debug owner disappeared"),
                        })?,
                    path,
                );
            }
        }
        self.authority.node_lease_cleanup_failed = false;
        Ok(())
    }

    pub(super) fn supervise_terminal_lifecycle_exits(
        &mut self,
        prepared: &mut [PreparedTerminalReplacement],
        observed_exit_codes: &mut Vec<(NodeId, i32)>,
    ) -> Result<(), SchedulerError> {
        let mut first_error = None;
        debug_assert!(observed_exit_codes.capacity() >= prepared.len());
        for item in prepared.iter() {
            let decision = &item.decision;
            let generation = self
                .authority
                .node_generations
                .get(&decision.node)
                .copied()
                .ok_or_else(|| SchedulerError::BoundaryViolation {
                    message: format!(
                        "terminal lifecycle node `{}` has no authenticated process generation",
                        decision.node.name
                    ),
                })?;
            if generation == 0 {
                return Err(SchedulerError::BoundaryViolation {
                    message: format!(
                        "terminal lifecycle process generation is not positive for `{}`",
                        decision.node.name
                    ),
                });
            }
            if let Err(error) = self
                .authority
                .inner
                .backend_mut()
                .complete_terminal_lifecycle_exit(
                    &decision.node,
                    decision.action,
                    decision.event_evidence,
                    generation,
                )
                && first_error.is_none()
            {
                first_error = Some(error.to_string());
            }
        }
        for item in prepared.iter_mut() {
            let decision = &item.decision;
            let expected =
                decision
                    .expected_exit_code
                    .ok_or_else(|| SchedulerError::BoundaryViolation {
                        message: String::from("terminal lifecycle decision lost its exit status"),
                    })?;
            match self
                .authority
                .inner
                .backend_mut()
                .await_intended_lifecycle_exit(&decision.node, expected, decision.action)
            {
                Ok(actual) => {
                    let node = item.observed_exit_node.take().ok_or_else(|| {
                        SchedulerError::BoundaryViolation {
                            message: format!(
                                "terminal lifecycle node `{}` lost its precommit exit owner",
                                decision.node.name
                            ),
                        }
                    })?;
                    observed_exit_codes.push((node, actual));
                }
                Err(error) if first_error.is_none() => {
                    first_error = Some(error.to_string());
                }
                Err(_) => {}
            }
        }
        if let Some(message) = first_error {
            Err(SchedulerError::BoundaryViolation {
                message: format!("terminal lifecycle process supervision failed: {message}"),
            })
        } else {
            Ok(())
        }
    }

    pub(super) fn commit_node_boot_requests(
        &mut self,
        requests: &[NodeId],
    ) -> Result<(), SchedulerError> {
        for node in requests {
            match self.arena.node_service_states.get(node).copied() {
                Some(ProductionNodeServiceState::PoweredOff) => {}
                Some(ProductionNodeServiceState::Running) => {
                    return Err(SchedulerError::BoundaryViolation {
                        message: format!(
                            "boot requires powered-off node `{}`, but it is already running",
                            node.name
                        ),
                    });
                }
                Some(ProductionNodeServiceState::PermanentlyFailed) => {
                    return Err(SchedulerError::BoundaryViolation {
                        message: format!(
                            "boot cannot resurrect permanently failed node `{}`",
                            node.name
                        ),
                    });
                }
                None => {
                    return Err(SchedulerError::BoundaryViolation {
                        message: format!("boot names unknown lifecycle node `{}`", node.name),
                    });
                }
            }
        }
        if let Some(paging) = self.authority.ram_paging.as_mut() {
            for node in requests {
                paging
                    .restore_node_before_resume(node, &mut self.caches.ram_paging_stats)
                    .map_err(|error| SchedulerError::BoundaryViolation {
                        message: format!(
                            "restore paged host RAM before booting `{}`: {error}",
                            node.name
                        ),
                    })?;
            }
        }
        self.authority
            .inner
            .loop_impl_mut()
            .set_vm_nodes_activity(requests, SchedulerNodeActivity::Runnable)?;
        for node in requests {
            let Some(state) = self.arena.node_service_states.get_mut(node) else {
                return Err(SchedulerError::BoundaryViolation {
                    message: String::from("validated boot node disappeared before commit"),
                });
            };
            *state = ProductionNodeServiceState::Running;
        }
        Ok(())
    }

    /// Commits a selected modeled Boot request in production lifecycle tests.
    ///
    /// # Errors
    ///
    /// Returns an error when the node is not powered off or its scheduler
    /// activity cannot become runnable at the current frontier.
    #[cfg(any(test, feature = "test-support"))]
    pub fn commit_modeled_boot_for_test(&mut self, node: &NodeId) -> Result<(), SchedulerError> {
        self.commit_node_boot_requests(std::slice::from_ref(node))
    }
}

fn bind_terminal_successor_selectable_catalog_plan(
    node: &NodeId,
    launch: QemuLiveNodeStepGateConfig,
    checkpoint_plan: Option<
        &crucible_qemu_protocol::selectable_catalog_plan::SelectableCatalogPlan,
    >,
) -> Result<QemuLiveNodeStepGateConfig, SchedulerError> {
    match (launch.selectable_catalog_plan(), checkpoint_plan) {
        (None, None) => Ok(launch),
        (Some(existing), Some(restored))
            if restored.limits() == existing.limits()
                && restored.declarations() == existing.declarations() =>
        {
            Ok(launch.with_selectable_catalog_plan(restored.clone()))
        }
        (Some(_), None) => Err(SchedulerError::BoundaryViolation {
            message: format!(
                "terminal v9 checkpoint has no selectable catalog continuation for `{}`",
                node.name
            ),
        }),
        (None, Some(_)) | (Some(_), Some(_)) => Err(SchedulerError::BoundaryViolation {
            message: format!(
                "terminal v9 checkpoint selectable catalog basis differs for `{}`",
                node.name
            ),
        }),
    }
}
