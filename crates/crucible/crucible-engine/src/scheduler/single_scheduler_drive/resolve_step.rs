//! Authoritative quantum execution, event-log emission, and control-inbox draining.

use super::super::*;

impl SingleScheduler {
    pub(in crate::scheduler) fn drive_concurrent_authoritative_quantum(
        &mut self,
        request: QuantumRequest,
    ) -> Result<SchedulerConcurrentQuantumOutcome, SchedulerError> {
        self.drive_concurrent_authoritative_quantum_limited(request, usize::MAX)
    }

    pub(in crate::scheduler) fn drive_concurrent_authoritative_quantum_limited(
        &mut self,
        request: QuantumRequest,
        maximum_runs: usize,
    ) -> Result<SchedulerConcurrentQuantumOutcome, SchedulerError> {
        let PreparedHostConcurrentQuantum {
            next: mut staged,
            run_set,
            runs,
            mut boundary_events,
            mut control_applications,
            topology_recomputed,
        } = self.prepare_host_concurrent_quantum_limited(request, maximum_runs)?;

        if runs.is_empty() {
            let clock_advanced = boundary_events.is_empty()
                && !topology_recomputed
                && staged.advance_inactive_clock();
            let at = SimInstant {
                ticks: staged.frontier.ticks,
            };
            let decisions = staged.emit_quantum_decisions(&boundary_events, &[], &[], at)?;
            let emit_boundary = !decisions.is_empty() || topology_recomputed || clock_advanced;
            let event_log = staged.emit_quantum_event_log(
                &boundary_events,
                &decisions,
                &[],
                at,
                emit_boundary,
            )?;
            let configuration = staged.step_quantum(&decisions)?;
            let quantum_index = staged.quanta;
            let committed_control = !decisions.is_empty() || topology_recomputed || clock_advanced;
            if !decisions.is_empty() {
                staged.configuration = configuration.clone();
                staged.quanta = staged.quanta.saturating_add(1);
                staged.yield_to_control_inbox();
            } else if topology_recomputed || clock_advanced {
                staged.quanta = staged.quanta.saturating_add(1);
                staged.yield_to_control_inbox();
            }
            staged.commit_control_applications(control_applications);
            if committed_control {
                let committed_ticks = staged.frontier.ticks;
                let event_count = event_log.entries.len();
                staged.emit_scheduler_formal_event(|| {
                    crate::formal_trace::FormalTraceEvent::SchedulerCommit {
                        quantum_index,
                        committed_ticks,
                        worker_count: 0,
                        event_count,
                    }
                });
            }
            let outcome = QuantumOutcome {
                configuration,
                frontier: staged.frontier,
                advanced_node: None,
                resolved_events: boundary_events,
                decisions,
                discovered_choices: Vec::new(),
                event_log_entries: event_log.entries,
                event_log_segment_bytes: event_log.segment_bytes,
                event_log_segment_text: event_log.segment_text,
                event_log_segment_hash: event_log.segment_hash,
                event_log_offset: event_log.offset,
                scheduler_quiescence: Some(staged.quiescence()?),
            };
            *self = staged;
            return Ok(SchedulerConcurrentQuantumOutcome {
                run_set,
                outcomes: vec![outcome],
            });
        }

        staged.emit_scheduler_formal_event(|| {
            let floor_ticks = staged.frontier.ticks;
            let horizon_ticks = runs
                .iter()
                .map(|run| run.plan.projected_target_time.ticks)
                .max()
                .unwrap_or(floor_ticks);
            crate::formal_trace::FormalTraceEvent::SchedulerPick {
                quantum_index: staged.quanta,
                floor_ticks,
                horizon_ticks,
                node_count: runs.len(),
            }
        });

        let mut ordered_runs = runs
            .into_iter()
            .enumerate()
            .map(|(index, run)| {
                Ok((
                    concurrent_completion_order_key(&run.plan, &run.preemptions)?,
                    index,
                    run,
                ))
            })
            .collect::<Result<Vec<_>, SchedulerError>>()?;
        ordered_runs.sort_by(|left, right| {
            left.0
                .ticks
                .cmp(&right.0.ticks)
                .then_with(|| left.1.cmp(&right.1))
        });

        let mut outcomes = Vec::with_capacity(ordered_runs.len());
        for (index, (_, _, run)) in ordered_runs.into_iter().enumerate() {
            let reached = run.plan.ceiling.max_advance_icount;
            let applied_preemptions = run
                .preemptions
                .iter()
                .map(|application| application.decision.clone())
                .collect::<Vec<_>>();
            outcomes.push(staged.commit_prepared_host_run(
                run,
                reached,
                &applied_preemptions,
                if index == 0 {
                    std::mem::take(&mut boundary_events)
                } else {
                    Vec::new()
                },
                if index == 0 {
                    std::mem::take(&mut control_applications)
                } else {
                    Vec::new()
                },
            )?);
        }

        *self = staged;
        Ok(SchedulerConcurrentQuantumOutcome { run_set, outcomes })
    }

    /// Commits one physically completed host RUN before later RUNs can emit.
    pub(in crate::scheduler) fn commit_prepared_host_run(
        &mut self,
        run: PreparedHostRun,
        reached: u64,
        applied_preemptions: &[PreemptionDecision],
        boundary_events: Vec<ScheduledEvent>,
        control_applications: Vec<SchedulerControlApplication>,
    ) -> Result<QuantumOutcome, SchedulerError> {
        let physical_stop = if reached == run.plan.ceiling.max_advance_icount {
            crate::guest_tape::GuestTapePhysicalStop::Horizon
        } else {
            crate::guest_tape::GuestTapePhysicalStop::UnclassifiedPause
        };
        self.commit_prepared_host_run_with_stop(
            run,
            reached,
            physical_stop,
            applied_preemptions,
            boundary_events,
            control_applications,
        )
    }

    /// Commits one physically completed host RUN with its authenticated physical stop.
    pub(in crate::scheduler) fn commit_prepared_host_run_with_stop(
        &mut self,
        run: PreparedHostRun,
        reached: u64,
        physical_stop: crate::guest_tape::GuestTapePhysicalStop,
        applied_preemptions: &[PreemptionDecision],
        boundary_events: Vec<ScheduledEvent>,
        control_applications: Vec<SchedulerControlApplication>,
    ) -> Result<QuantumOutcome, SchedulerError> {
        self.commit_prepared_host_run_with_stop_and_observations(
            run,
            reached,
            physical_stop,
            applied_preemptions,
            boundary_events,
            control_applications,
            &[],
            &[],
        )
    }

    /// Commits one physically completed host RUN with its authenticated physical stop
    /// and pure observer-only network/console metadata for guest-tape recording.
    ///
    /// `observed_network_outputs` and `observed_observations` are strictly
    /// read-only observer inputs consumed lazily inside
    /// [`Self::record_guest_tape_step`] when a guest-tape sink is attached,
    /// guaranteeing zero perturbation to scheduler state and zero allocation on
    /// the hot path when recording is disabled.
    // crucible-lint: allow rust-allow -- commit entrypoint preserves separate physical stop, boundary event, and read-only observer inputs.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::scheduler) fn commit_prepared_host_run_with_stop_and_observations(
        &mut self,
        mut run: PreparedHostRun,
        reached: u64,
        physical_stop: crate::guest_tape::GuestTapePhysicalStop,
        applied_preemptions: &[PreemptionDecision],
        mut boundary_events: Vec<ScheduledEvent>,
        control_applications: Vec<SchedulerControlApplication>,
        observed_network_outputs: &[crate::BackendNetworkOutput],
        observed_observations: &[crate::ObservableEvent],
    ) -> Result<QuantumOutcome, SchedulerError> {
        // A stop strictly inside an earlier attested gap is a retirement the
        // backend attested could not happen there.
        self.reject_inside_settled_gap(
            run.plan.index,
            super::super::settled_attestation::SettledGapEvidence::Retirement,
            NodeCounter { ticks: reached },
        )?;
        if reached < run.plan.before.ticks || reached > run.plan.ceiling.max_advance_icount {
            return Err(SchedulerError::BoundaryViolation {
                message: format!(
                    "host RUN for `{}` reached {} outside published window {}..={}",
                    run.plan.node.node.name,
                    reached,
                    run.plan.before.ticks,
                    run.plan.ceiling.max_advance_icount,
                ),
            });
        }
        let reached_time = self
            .node_time_for_counter(&self.nodes[run.plan.index], NodeCounter { ticks: reached })?;
        if applied_preemptions
            .iter()
            .enumerate()
            .any(|(index, decision)| {
                decision.at.ticks > reached
                    || applied_preemptions[..index].contains(decision)
                    || !run
                        .preemptions
                        .iter()
                        .any(|planned| &planned.decision == decision)
            })
        {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from(
                    "native preemption acknowledgement exceeds the prepared RUN authorization",
                ),
            });
        }
        run.preemptions
            .retain(|preemption| applied_preemptions.contains(&preemption.decision));
        if reached != run.plan.target_counter {
            run.plan.subdivision =
                self.planned_run_subdivision(&run.plan.node, run.plan.before, reached)?;
            run.plan.target_counter = reached;
            run.plan.projected_target_time = reached_time;
        }

        let selected_node = run.plan.node.clone();
        let before = run.plan.before;
        let (after, after_time, yielded_before_advance) =
            self.advance_node_after_yield(&run.plan)?;
        let frame_deliveries =
            resolve_due_scheduled_events(&mut self.pending_events, &selected_node, after_time)?;
        let (device_events, mut device_decisions) =
            self.resolve_device_completions(&selected_node, after.ticks)?;
        boundary_events.extend(
            self.settled_fixed_input_events
                .iter()
                .filter(|event| event.key.consumer() == &selected_node)
                .cloned(),
        );
        boundary_events.extend(run.staged_input_events);
        boundary_events.extend(merge_node_deliveries(frame_deliveries, device_events));
        device_decisions.extend(run.staged_device_decisions);

        let decisions = self.emit_quantum_decisions(
            &boundary_events,
            &run.preemptions,
            &device_decisions,
            after_time,
        )?;
        let event_log = self.emit_quantum_event_log(
            &boundary_events,
            &decisions,
            &run.preemptions,
            after_time,
            true,
        )?;
        let configuration = self.step_quantum(&decisions)?;
        self.configuration = configuration.clone();
        self.settled_fixed_input_events
            .retain(|event| event.key.consumer() != &selected_node);
        self.frontier = frontier_for(&self.nodes, Some(self.frontier))?;
        let committed_quantum_index = self.quanta;
        self.quanta = self.quanta.saturating_add(1);
        self.last_advance = Some(NodeAdvance {
            node: selected_node.clone(),
            before,
            after,
            ceiling: run.plan.ceiling.clone(),
            yielded_before_advance,
        });
        self.yield_to_control_inbox();
        self.commit_control_applications(control_applications);
        let run_seq = run.plan.ceiling.sequence;
        let published_ceiling_icount = run.plan.ceiling.max_advance_icount;
        if let Some(subdivision) = run.plan.subdivision {
            self.record_run_subdivision(subdivision, run.plan.ceiling.clone());
        }
        self.commit_preemption_applications(run.preemptions);
        let committed_ticks = self.frontier.ticks;
        let event_count = event_log.entries.len();
        self.emit_scheduler_formal_event(|| {
            crate::formal_trace::FormalTraceEvent::SchedulerCommit {
                quantum_index: committed_quantum_index,
                committed_ticks,
                worker_count: 1,
                event_count,
            }
        });
        self.record_guest_tape_step(|| {
            let tx_frames = observed_network_outputs
                .iter()
                .map(|output| self.guest_tape_tx_frame_for_output(output))
                .collect();
            let mut console_bytes = Vec::new();
            for observation in observed_observations {
                if let crate::ObservableEventPayload::ConsoleOutput { bytes, .. } =
                    observation.payload()
                {
                    console_bytes.extend_from_slice(bytes);
                }
            }
            let console_hex = (!console_bytes.is_empty())
                .then(|| crate::guest_tape::encode_lower_hex(&console_bytes));

            crate::guest_tape::GuestTapeStepRecord {
                quantum_index: committed_quantum_index,
                node_id: selected_node.node.name.clone(),
                run_seq,
                before_icount: before.ticks,
                published_ceiling_icount,
                reached_icount: after.ticks,
                physical_stop,
                tx_frames,
                block_ops: Vec::new(),
                ninep_ops: Vec::new(),
                events: event_log
                    .entries
                    .iter()
                    .map(crate::guest_tape::GuestTapeEventRecord::from_scheduler_entry)
                    .collect(),
                fault_effects: Vec::new(),
                console_hex,
                console_utf8: None,
                scheduler_bytes_hex: None,
                state_root_override: None,
                expected_checkpoint: Some(
                    self.guest_tape_step_checkpoint(&event_log.segment_bytes),
                ),
            }
        });

        Ok(QuantumOutcome {
            configuration,
            frontier: self.frontier,
            advanced_node: Some(selected_node),
            resolved_events: boundary_events,
            decisions,
            discovered_choices: Vec::new(),
            event_log_entries: event_log.entries,
            event_log_segment_bytes: event_log.segment_bytes,
            event_log_segment_text: event_log.segment_text,
            event_log_segment_hash: event_log.segment_hash,
            event_log_offset: event_log.offset,
            scheduler_quiescence: Some(self.quiescence()?),
        })
    }

    pub(in crate::scheduler) fn drive_authoritative_quantum(
        &mut self,
        request: QuantumRequest,
    ) -> Result<QuantumOutcome, SchedulerError> {
        if request.configuration != self.configuration {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from(
                    "quantum request configuration is not the scheduler frontier",
                ),
            });
        }

        self.last_advance = None;
        self.last_topology_recompute = false;

        // Fold each device sub-node's in-flight head into its target node's exact
        // I/O-completion horizon term BEFORE PICK, so the requester's horizon is
        // the device's real next completion.
        self.refresh_device_horizons()?;

        // Boundary admission phase: accept control exposed by the previous STEP yield.
        self.admit_control_at_boundary(request.control);
        let SchedulerControlDrain {
            events: mut resolved_events,
            applications: mut control_applications,
        } = self.drain_control_events()?;
        let topology_recomputed = self.apply_topology_changes_at_boundary()?;
        self.last_topology_recompute = topology_recomputed;
        // PICK phase: select the next effective-horizon candidate once.
        let candidate = match self.pick_global_minimum_horizon_node()? {
            Some(candidate) => candidate,
            None => {
                // Control-only EMIT/STEP: no node RUN occurs.
                let clock_advanced = resolved_events.is_empty()
                    && !topology_recomputed
                    && self.advance_inactive_clock();
                let decisions = self.emit_quantum_decisions(
                    &resolved_events,
                    &[],
                    &[],
                    SimInstant {
                        ticks: self.frontier.ticks,
                    },
                )?;
                let emit_boundary = !decisions.is_empty() || topology_recomputed || clock_advanced;
                let event_log = self.emit_quantum_event_log(
                    &resolved_events,
                    &decisions,
                    &[],
                    SimInstant {
                        ticks: self.frontier.ticks,
                    },
                    emit_boundary,
                )?;
                let configuration = self.step_quantum(&decisions)?;
                let quantum_index = self.quanta;
                let committed_control =
                    !decisions.is_empty() || topology_recomputed || clock_advanced;
                if !decisions.is_empty() {
                    self.configuration = configuration.clone();
                    self.quanta = self.quanta.saturating_add(1);
                    // STEP yield phase: expose the control inbox before the next PICK.
                    self.yield_to_control_inbox();
                } else if topology_recomputed || clock_advanced {
                    self.quanta = self.quanta.saturating_add(1);
                    self.yield_to_control_inbox();
                }
                self.commit_control_applications(std::mem::take(&mut control_applications));
                if committed_control {
                    let committed_ticks = self.frontier.ticks;
                    let event_count = event_log.entries.len();
                    self.emit_scheduler_formal_event(|| {
                        crate::formal_trace::FormalTraceEvent::SchedulerCommit {
                            quantum_index,
                            committed_ticks,
                            worker_count: 0,
                            event_count,
                        }
                    });
                }
                return Ok(QuantumOutcome {
                    configuration,
                    frontier: self.frontier,
                    advanced_node: None,
                    resolved_events,
                    decisions,
                    discovered_choices: Vec::new(),
                    event_log_entries: event_log.entries,
                    event_log_segment_bytes: event_log.segment_bytes,
                    event_log_segment_text: event_log.segment_text,
                    event_log_segment_hash: event_log.segment_hash,
                    event_log_offset: event_log.offset,
                    scheduler_quiescence: Some(self.quiescence()?),
                });
            }
        };

        // RUN phase: compute one plan under the scheduler lock, then advance after yield.
        let plan = {
            let critical_section = SchedulerCriticalSection::enter(self);
            critical_section.advance_plan(candidate)?
        };
        let quantum_index = self.quanta;
        let floor_ticks = self.frontier.ticks;
        self.emit_scheduler_formal_event(|| crate::formal_trace::FormalTraceEvent::SchedulerPick {
            quantum_index,
            floor_ticks,
            horizon_ticks: plan.projected_target_time.ticks,
            node_count: 1,
        });

        let selected_node = plan.node.clone();
        let before = plan.before;
        let preemptions =
            self.planned_preemptions_for_run(&selected_node, before, &plan.ceiling)?;
        let (after, after_time, yielded_before_advance) = self.advance_node_after_yield(&plan)?;
        // RESOLVE phase: collect due events for the node that just advanced.
        let frame_deliveries =
            resolve_due_scheduled_events(&mut self.pending_events, &selected_node, after_time)?;

        // Device I/O completions are cross-node events too: drain each targeting
        // sub-node's due completions at the exact delivery icount, minting their
        // sequence from the owned counter on the LIVE RESOLVE path, and append the
        // fault decisions they drew.
        let (device_events, device_decisions) =
            self.resolve_device_completions(&selected_node, after.ticks)?;
        // Order (frame ++ device) deliveries by the total-order key, keeping the
        // control events prefixed exactly as the no-device path does.
        resolved_events.extend(merge_node_deliveries(frame_deliveries, device_events));

        // EMIT phase: convert happenings into decisions and append event-log entries.
        let decisions = self.emit_quantum_decisions(
            &resolved_events,
            &preemptions,
            &device_decisions,
            after_time,
        )?;
        let event_log = self.emit_quantum_event_log(
            &resolved_events,
            &decisions,
            &preemptions,
            after_time,
            true,
        )?;
        // STEP phase: apply the emitted decisions to the frontier configuration.
        let configuration = self.step_quantum(&decisions)?;
        let frontier = frontier_for(&self.nodes, Some(self.frontier))?;

        self.configuration = configuration.clone();
        self.frontier = frontier;
        self.quanta = self.quanta.saturating_add(1);
        self.last_advance = Some(NodeAdvance {
            node: selected_node.clone(),
            before,
            after,
            ceiling: plan.ceiling.clone(),
            yielded_before_advance,
        });
        // STEP yield phase: expose the control inbox before the next PICK.
        self.yield_to_control_inbox();
        self.commit_control_applications(std::mem::take(&mut control_applications));
        let run_seq = plan.ceiling.sequence;
        let published_ceiling_icount = plan.ceiling.max_advance_icount;
        if let Some(subdivision) = plan.subdivision {
            self.record_run_subdivision(subdivision, plan.ceiling.clone());
        }
        self.commit_preemption_applications(preemptions);
        let committed_ticks = self.frontier.ticks;
        let event_count = event_log.entries.len();
        self.emit_scheduler_formal_event(|| {
            crate::formal_trace::FormalTraceEvent::SchedulerCommit {
                quantum_index,
                committed_ticks,
                worker_count: 1,
                event_count,
            }
        });
        let physical_stop = if after.ticks == published_ceiling_icount {
            crate::guest_tape::GuestTapePhysicalStop::Horizon
        } else {
            crate::guest_tape::GuestTapePhysicalStop::UnclassifiedPause
        };
        self.record_guest_tape_step(|| crate::guest_tape::GuestTapeStepRecord {
            quantum_index,
            node_id: selected_node.node.name.clone(),
            run_seq,
            before_icount: before.ticks,
            published_ceiling_icount,
            reached_icount: after.ticks,
            physical_stop,
            tx_frames: Vec::new(),
            block_ops: Vec::new(),
            ninep_ops: Vec::new(),
            events: event_log
                .entries
                .iter()
                .map(crate::guest_tape::GuestTapeEventRecord::from_scheduler_entry)
                .collect(),
            fault_effects: Vec::new(),
            console_hex: None,
            console_utf8: None,
            scheduler_bytes_hex: None,
            state_root_override: None,
            expected_checkpoint: Some(self.guest_tape_step_checkpoint(&event_log.segment_bytes)),
        });

        Ok(QuantumOutcome {
            configuration,
            frontier: self.frontier,
            advanced_node: Some(selected_node),
            resolved_events,
            decisions,
            discovered_choices: Vec::new(),
            event_log_entries: event_log.entries,
            event_log_segment_bytes: event_log.segment_bytes,
            event_log_segment_text: event_log.segment_text,
            event_log_segment_hash: event_log.segment_hash,
            event_log_offset: event_log.offset,
            scheduler_quiescence: Some(self.quiescence()?),
        })
    }

    pub(in crate::scheduler) fn emit_quantum_event_log(
        &mut self,
        resolved_events: &[ScheduledEvent],
        decisions: &[Decision],
        preemptions: &[PlannedPreemptionApplication],
        at: SimInstant,
        emit_boundary: bool,
    ) -> Result<SchedulerEventLogAppend, SchedulerError> {
        self.emit_quantum_event_log_with_drops(
            resolved_events,
            decisions,
            preemptions,
            &[],
            at,
            emit_boundary,
        )
    }

    pub(in crate::scheduler) fn emit_quantum_event_log_with_drops(
        &mut self,
        resolved_events: &[ScheduledEvent],
        decisions: &[Decision],
        preemptions: &[PlannedPreemptionApplication],
        dropped_messages: &[NetworkMessageDrop],
        at: SimInstant,
        emit_boundary: bool,
    ) -> Result<SchedulerEventLogAppend, SchedulerError> {
        let evaluation_at =
            VirtualTime { ticks: at.ticks }.max(self.event_log.condition_prefix().point().at());
        let mut payloads = Vec::with_capacity(resolved_events.len() + decisions.len());
        let preemption_times = preemption_event_times(preemptions);

        for event in ordered_scheduled_events(resolved_events) {
            payloads.push((
                event.key.virtual_time(),
                SchedulerEventLogPayload::ResolvedHappening(event.clone()),
            ));
            if let ScheduledEventPayload::BackendInput(input) = &event.payload
                && let Some(link) = self
                    .world_network_links
                    .values()
                    .find(|runtime| &runtime.scheduler_node == event.key.producer())
                    .map(|runtime| runtime.canonical_id.clone())
            {
                // The resolved happening retains the link's exact delivery
                // time. Its black-box observation becomes visible at this
                // monotone evaluation boundary so a node-local RUN ahead of
                // the conservative frontier cannot make condition time move
                // backwards.
                let observation = ObservableEvent::network_delivered(
                    evaluation_at,
                    Some(link),
                    input.payload.clone(),
                );
                payloads.push((
                    observation.at(),
                    SchedulerEventLogPayload::Observable(observation.payload().clone()),
                ));
            }
        }
        for decision in decisions {
            payloads.push((
                scheduler_decision_event_log_time(decision, at, &preemption_times)?,
                SchedulerEventLogPayload::Decision(decision.clone()),
            ));
        }
        payloads.sort_by_key(|payload| payload.0.ticks);

        let mut entries = Vec::with_capacity(payloads.len() + dropped_messages.len() + 1);
        for (entry_time, payload) in payloads {
            let sequence = self.event_log.next_sequence(entries.len())?;
            let entry = if let SchedulerEventLogPayload::ResolvedHappening(event) = &payload
                && let ScheduledEventPayload::BackendInput(input) = &event.payload
            {
                // The exact backend coordinate is fixed at RESOLVE. A later
                // restart may rebase this VM without changing this delivery.
                let node = input.node.clone();
                let physical_time = self.backend_effect_time(&node, entry_time)?;
                scheduler_event_log_entry_with_physical_icount(
                    sequence,
                    entry_time,
                    payload,
                    node,
                    Icount {
                        retired: physical_time.ticks,
                    },
                )
            } else {
                scheduler_event_log_entry(sequence, entry_time, payload)
            };
            entries.push(entry);
        }
        for drop in dropped_messages {
            let sequence = self.event_log.next_sequence(entries.len())?;
            entries.push(SchedulerEventLogEntry::message_dropped(sequence, drop));
        }
        if emit_boundary {
            let sequence = self.event_log.next_sequence(entries.len())?;
            entries.push(scheduler_event_log_entry(
                sequence,
                evaluation_at,
                SchedulerEventLogPayload::EvaluationBoundary(
                    SchedulerEvaluationBoundaryKind::Quantum,
                ),
            ));
        }

        self.event_log.append_entries(entries)
    }

    pub(in crate::scheduler) fn step_quantum(
        &self,
        decisions: &[Decision],
    ) -> Result<Configuration, SchedulerError> {
        let mut configuration = self.configuration.clone();
        for decision in decisions {
            configuration = try_step(&configuration, decision.clone()).map_err(|source| {
                SchedulerError::BoundaryViolation {
                    message: format!("scheduler decision violated the scenario model: {source}"),
                }
            })?;
        }
        Ok(configuration)
    }

    pub(in crate::scheduler) fn admit_control_at_boundary(
        &mut self,
        control: Vec<ControlOperation>,
    ) {
        for operation in control {
            self.accept_control_at_boundary(operation);
        }
    }

    pub(in crate::scheduler) fn accept_control_at_boundary(&mut self, operation: ControlOperation) {
        self.control_admissions.push(SchedulerControlAdmission {
            operation: operation.clone(),
            accepted_after_quanta: self.quanta,
            accepted_after_boundary_yield: self.boundary_yields,
        });
        self.control_inbox.push(operation);
    }

    pub(in crate::scheduler) fn yield_to_control_inbox(&mut self) {
        self.boundary_yields = self.boundary_yields.saturating_add(1);
    }

    pub(in crate::scheduler) fn take_control_admission(
        &mut self,
        operation: &ControlOperation,
    ) -> Result<SchedulerControlAdmission, SchedulerError> {
        let Some(index) = self
            .control_admissions
            .iter()
            .position(|admission| &admission.operation == operation)
        else {
            return Err(SchedulerError::BoundaryViolation {
                message: format!(
                    "scheduler control operation missing boundary admission: sequence={} kind={}",
                    operation.sequence,
                    control_operation_kind_label(&operation.kind)
                ),
            });
        };

        Ok(self.control_admissions.remove(index))
    }

    pub(in crate::scheduler) fn commit_control_applications(
        &mut self,
        mut applications: Vec<SchedulerControlApplication>,
    ) {
        self.control_applications.append(&mut applications);
    }

    pub(in crate::scheduler) fn drain_control_events(
        &mut self,
    ) -> Result<SchedulerControlDrain, SchedulerError> {
        let mut control = std::mem::take(&mut self.control_inbox);
        control.sort();
        let node = SchedulerNodeId {
            node: NodeId {
                name: String::from("control-plane"),
            },
            kind: SchedulingNodeKind::ControlPlane,
        };

        let mut events = Vec::with_capacity(control.len());
        let mut applications = Vec::with_capacity(control.len());
        for operation in control {
            let admission = self.take_control_admission(&operation)?;
            let key = next_scheduled_event_key(
                &mut self.event_sequences,
                self.frontier,
                node.clone(),
                node.clone(),
            )?;
            let application_delta_quanta = self
                .quanta
                .checked_sub(admission.accepted_after_quanta)
                .ok_or_else(|| SchedulerError::BoundaryViolation {
                    message: format!(
                        "scheduler control operation applied before admission: sequence={} kind={}",
                        operation.sequence,
                        control_operation_kind_label(&operation.kind)
                    ),
                })?;
            if application_delta_quanta > SCHEDULER_CONTROL_RESPONSE_BOUND_QUANTA {
                return Err(SchedulerError::BoundaryViolation {
                    message: format!(
                        "scheduler control operation exceeded quantum response bound: sequence={} kind={} delta={} bound={}",
                        operation.sequence,
                        control_operation_kind_label(&operation.kind),
                        application_delta_quanta,
                        SCHEDULER_CONTROL_RESPONSE_BOUND_QUANTA
                    ),
                });
            }
            applications.push(SchedulerControlApplication {
                sequence: (self.control_applications.len() + applications.len()) as u64,
                operation: operation.clone(),
                accepted_after_quanta: admission.accepted_after_quanta,
                applied_in_quantum: self.quanta,
                application_delta_quanta,
                accepted_after_boundary_yield: admission.accepted_after_boundary_yield,
                applied_at_boundary_yield: self.boundary_yields,
                event_key: key.clone(),
            });
            events.push(ScheduledEvent {
                key,
                payload: ScheduledEventPayload::Control(operation),
            });
        }
        if applications
            .iter()
            .any(|application| matches!(application.operation.kind, ControlOperationKind::Snapshot))
        {
            let nodes = self
                .nodes
                .iter()
                .filter(|runtime| runtime.id.kind == SchedulingNodeKind::Vm)
                .map(|runtime| runtime.id.node.clone())
                .collect::<Vec<_>>();
            for node in nodes {
                self.record_node_checkpoint(&node)?;
            }
        }
        Ok(SchedulerControlDrain {
            events,
            applications,
        })
    }

    pub(in crate::scheduler) fn advance_decision_rng_cursor_for(&mut self, stream: RngStreamId) {
        let position = self
            .decision_rng_cursor
            .positions
            .entry(stream)
            .or_insert_with(|| RngStreamPosition::new(0));
        position.draws = position.draws.saturating_add(1);
    }

    pub(in crate::scheduler) fn advance_node_after_yield(
        &mut self,
        plan: &AdvancePlan,
    ) -> Result<(NodeCounter, SimInstant, bool), SchedulerError> {
        if self.lock_held {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from("scheduler lock spans node advance"),
            });
        }
        if plan.target_counter < plan.before.ticks
            || plan.target_counter > plan.ceiling.max_advance_icount
        {
            return Err(SchedulerError::BoundaryViolation {
                message: format!(
                    "RUN endpoint for {}:{:?} is outside its published window: before={} reached={} ceiling={}",
                    plan.node.node.name,
                    plan.node.kind,
                    plan.before.ticks,
                    plan.target_counter,
                    plan.ceiling.max_advance_icount
                ),
            });
        }

        let after = NodeCounter {
            ticks: plan.target_counter,
        };
        self.nodes[plan.index].counter = after;
        if self.nodes[plan.index]
            .attested_settled_gap
            .is_some_and(|gap| after >= gap.settled)
        {
            self.nodes[plan.index].attested_settled_gap = None;
        }
        let after_time = self.node_time_for_counter(&self.nodes[plan.index], after)?;
        if self.nodes[plan.index]
            .exact_local_event
            .virtual_time()
            .is_some_and(|virtual_time| after_time >= virtual_time)
        {
            self.nodes[plan.index].exact_local_event = ExactLocalEvent::NoArmedTimer;
        }
        for state in &mut self.nodes[plan.index].vcpu_idle_states {
            if state
                .next_deadline
                .is_some_and(|deadline| after_time >= deadline)
            {
                state.next_deadline = None;
            }
        }
        if plan
            .quiescent_horizon
            .is_some_and(|horizon| after_time >= horizon)
        {
            // Don't park `Idle` if this node still owes a later device completion:
            // its next sequential completion is a fresh exact local event it must
            // advance to, so keep it `Runnable`. The next quantum's
            // `refresh_device_horizons` re-activation also covers this; this guard
            // avoids a spurious one-quantum park.
            if self
                .device_completion_due_after(&plan.node, after_time)?
                .is_none()
            {
                self.nodes[plan.index].activity = SchedulerNodeActivity::Idle;
            }
        }

        Ok((after, after_time, true))
    }

    pub(in crate::scheduler) fn stalled_active_node(&self) -> Option<&RuntimeSchedulerNode> {
        self.nodes
            .iter()
            .find(|node| self.effective_node_activity(node) == SchedulerNodeActivity::Runnable)
    }
}
