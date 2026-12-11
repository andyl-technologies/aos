//! Authenticated guest-stop release and retained physical peer publication.
//!
//! Replies and marker releases join the engine's original held-stop witness;
//! completed causal peer outcomes remain owned until the lifecycle publishes
//! their effects once. No live controller capability is serialized or inferred
//! from a guest request or clock value.

use super::*;

impl ProductionVmLifecycleLoop {
    /// Reports whether the host-concurrent scheduler holds a committed guest stop.
    ///
    /// When true, [`Self::drain_pending_selectable_requests`] already restricts
    /// visible requests to that single canonical stop whose causal peers have
    /// already caught up and are held awaiting its release.
    #[must_use]
    pub fn has_held_host_stop(&self) -> bool {
        self.authority.inner.held_host_stop_witness().is_some()
    }

    /// Drains node-qualified guest selectable requests at the paused boundary.
    ///
    /// The returned requests remain untrusted guest input. Callers must bind
    /// each one to the authenticated scenario declaration and choose a legal
    /// value before enqueueing a reply or advancing another quantum.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when any node's shared-memory request stream
    /// is malformed or violates the one-pending-request contract.
    pub fn drain_pending_selectable_requests(
        &mut self,
    ) -> Result<Vec<crucible_qemu_host::QemuNodeSelectablePendingRequest>, SchedulerError> {
        if self.transients.pending_held_host_outcomes.is_some()
            || self.authority.inner.live_network_preselection().is_some()
        {
            return Ok(Vec::new());
        }
        let witness = self.authority.inner.held_host_stop_witness();
        if let Some(witness) = &witness {
            self.authority.inner.validate_held_host_stop(witness)?;
        } else if self.authority.inner.has_unsettled_host_continuation() {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from(
                    "guest requests cannot bypass an unsettled physical continuation",
                ),
            });
        }
        let mut pending = self
            .authority
            .inner
            .backend_mut()
            .drain_pending_selectable_requests()?;
        if let Some(witness) = witness {
            // A peer's physical pause is private until canonical publication.
            pending.retain(|request| {
                witness.kind() == crucible_engine::HeldHostStopKind::GuestSelectable
                    && request.node() == witness.node()
            });
        }
        Ok(pending)
    }

    /// Projects a retained selectable pause into the shared scheduler clock.
    ///
    /// # Errors
    ///
    /// Rejects an overflowing pause or a node without an admitted counter mapping.
    pub fn pending_selectable_request_time(
        &self,
        pending: &crucible_qemu_host::QemuNodeSelectablePendingRequest,
    ) -> Result<VirtualTime, SchedulerError> {
        let ticks = pending
            .pending()
            .trap_tick_ps()
            .checked_add(
                crucible_qemu_protocol::selectable_catalog_plan::SELECTABLE_NATIVE_HANDOFF_TICKS_PS,
            )
            .ok_or_else(|| SchedulerError::BoundaryViolation {
                message: String::from("guest selectable pause boundary overflowed"),
            })?;
        self.authority
            .inner
            .backend_network_output_time(pending.node(), Icount { retired: ticks })
    }

    /// Applies one exact host-authorized selectable reply at the scheduler frontier.
    ///
    /// The scheduler stages its event-log transition before publishing the reply
    /// to QEMU and rolls that stage back if transport publication fails. Its
    /// authoritative configuration and resumed counter mapping advance only
    /// after publication succeeds. Frames emitted before the pause retain their
    /// original logical emission time across the mapping change.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the decision does not exactly match the
    /// pending request and reply, the parent or selected configuration is not
    /// the scheduler's exact transition, event-log append fails, the node
    /// generation is absent, the physical pause counter or a pending frame
    /// cannot be projected, or shared-memory transport rejects the binding.
    pub fn apply_selectable_reply(
        &mut self,
        parent: &Configuration,
        decision: SelectionDecision,
        selected: &Configuration,
        pending: &crucible_qemu_host::QemuNodeSelectablePendingRequest,
        reply: &crucible_qemu_protocol::SelectionReply,
    ) -> Result<Vec<SchedulerEventLogEntry>, SchedulerError> {
        validate_selectable_reply_pairing(&decision, pending.pending(), reply)?;
        if self.transients.pending_held_host_outcomes.is_some() {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from("guest reply preceded retained peer publication"),
            });
        }
        let witness = self.authority.inner.held_host_stop_witness();
        if let Some(witness) = &witness {
            if witness.node() != pending.node()
                || witness.kind() != crucible_engine::HeldHostStopKind::GuestSelectable
            {
                return Err(SchedulerError::BoundaryViolation {
                    message: String::from("guest reply differs from the canonical held stop"),
                });
            }
        } else if self.authority.inner.has_unsettled_host_continuation() {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from(
                    "guest reply cannot bypass an unsettled physical continuation",
                ),
            });
        }
        let release = |scheduler: &mut SingleScheduler, backend: &mut QemuNodeSet| {
            let physical = backend
                .node_now(pending.node())
                .map_err(SchedulerError::Backend)?;
            let pause_tick = pending
                .pending()
                .trap_tick_ps()
                .checked_add(
                    crucible_qemu_protocol::selectable_catalog_plan::SELECTABLE_NATIVE_HANDOFF_TICKS_PS,
                )
                .ok_or_else(|| SchedulerError::BoundaryViolation {
                    message: String::from("guest selectable pause boundary overflowed"),
                })?;
            if physical.ticks != pause_tick {
                return Err(SchedulerError::BoundaryViolation {
                    message: format!(
                        "guest selectable physical counter {} differs from retained pause boundary {pause_tick}",
                        physical.ticks
                    ),
                });
            }
            scheduler.apply_external_selection_with_counter_rebase(
                pending.node(),
                crucible_engine::NodeCounter {
                    ticks: physical.ticks,
                },
                parent,
                decision,
                selected,
                || {
                    backend
                        .enqueue_selectable_reply(pending, reply)
                        .map_err(SchedulerError::Backend)
                },
            )
        };
        let (mut append, outcomes) = if let Some(witness) = witness {
            self.authority
                .inner
                .settle_held_host_stop(&witness, |scheduler, backend, _| {
                    release(scheduler, backend)
                })?
        } else {
            // Admission and restored pending requests have no concurrent RUN loan.
            let frozen = self
                .authority
                .inner
                .pending_network_output_times_for_node(pending.node())?;
            let (scheduler, backend) = self.authority.inner.parts_mut();
            let append = release(scheduler, backend)?;
            self.authority
                .inner
                .retain_pending_network_output_times(pending.node(), frozen);
            (append, Vec::new())
        };
        if outcomes.is_empty() {
            self.invalidate_settled_trigger_graph_cache();
            for _ in 0..8 {
                let assertion_outcomes = self.arena.assertion_evaluator.observe_prefix(
                    self.authority
                        .inner
                        .loop_impl()
                        .condition_event_log_prefix(),
                    &mut self.caches.assertion_oracle,
                );
                let assertion_events = assertion_outcomes
                    .iter()
                    .filter_map(super::observation::assertion_state_event_from_outcome)
                    .collect::<Vec<_>>();
                if assertion_events.is_empty() {
                    break;
                }
                let assertion_append = self
                    .authority
                    .inner
                    .loop_impl_mut()
                    .append_observable_events(assertion_events)?;
                append.entries.extend(assertion_append.entries);
            }
        }
        self.retain_released_host_outcomes(selected.clone(), outcomes)?;
        Ok(append.entries)
    }

    /// Reads one VM's physical marker park for an atomic network fault boundary.
    ///
    /// # Errors
    ///
    /// Returns an error when QEMU cannot authenticate the stopped node's
    /// physical instruction count.
    pub fn parked_campaign_marker(
        &mut self,
        node: &NodeId,
    ) -> Result<Option<crucible_qemu_host::QemuParkedCampaignMarker>, SchedulerError> {
        Ok(self
            .authority
            .inner
            .backend_mut()
            .parked_campaign_marker(node)?)
    }

    /// Releases one VM only after its atomic network selection is committed.
    ///
    /// # Errors
    ///
    /// Returns an error when the retained park is absent, stale, or names a
    /// different phase marker.
    pub fn release_parked_campaign_marker(
        &mut self,
        node: &NodeId,
        marker: &str,
        selected: ContentHash,
    ) -> Result<(), SchedulerError> {
        let proof = self
            .authority
            .inner
            .backend_mut()
            .parked_campaign_marker(node)?
            .ok_or_else(|| SchedulerError::BoundaryViolation {
                message: String::from("selected network marker park vanished before release"),
            })?;
        if proof.marker != marker {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from("selected network marker phase changed before release"),
            });
        }
        let release = network_faults::CampaignMarkerRelease {
            node,
            marker,
            marker_icount: proof.marker_icount,
            physical_raw_icount: proof.physical_raw_icount,
            physical_icount: proof.physical_icount,
            selected,
        };
        self.authority
            .inner
            .network_output_interceptor()
            .validate_campaign_marker_release(release)?;
        if self.transients.pending_held_host_outcomes.is_some() {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from("marker release preceded retained peer publication"),
            });
        }
        if self.authority.inner.has_unsettled_host_continuation() {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from(
                    "marker release cannot bypass an unsettled physical continuation",
                ),
            });
        }
        let frozen_outputs = self
            .authority
            .inner
            .pending_network_output_times_for_node(node)?;
        let mut staged_scheduler = self.authority.inner.loop_impl().clone();
        staged_scheduler.rebase_restarted_backend_counter(
            node,
            crucible_engine::NodeCounter {
                ticks: proof.physical_icount.retired,
            },
        )?;
        let (scheduler, backend, network, _) = self.authority.inner.network_transaction_parts_mut();
        // The ledger advances only after the genuine backend release succeeds.
        release_then_record_campaign_marker(
            || {
                backend.release_parked_campaign_marker(node, marker)?;
                Ok(())
            },
            || network.record_campaign_marker_release(release),
        )?;
        *scheduler = staged_scheduler;
        self.authority
            .inner
            .retain_pending_network_output_times(node, frozen_outputs);
        Ok(())
    }

    /// Commits one default atomic network-fault branch at a parked all-VM barrier.
    ///
    /// Extends the active campaign network replay plan with the validated
    /// default branch, releases every parked VM for that phase, and advances
    /// the authoritative scheduler frontier.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the branch is not a valid default
    /// selection, peer publication or physical continuation is unsettled, or
    /// any parked VM marker fails pre-commit validation.
    pub fn apply_default_network_fault_branch(
        &mut self,
        branch: &crucible_engine::NetworkFaultCampaignBranch,
        nodes: &BTreeSet<NodeId>,
    ) -> Result<Vec<SchedulerEventLogEntry>, SchedulerError> {
        let Decision::Selection(selection_decision) = branch.decision() else {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from("default network-fault branch lacks a selection decision"),
            });
        };
        let selection =
            selection_decision
                .selection()
                .map_err(|error| SchedulerError::BoundaryViolation {
                    message: format!("default network-fault selection is malformed: {error}"),
                })?;
        if selection.origin() != crucible_campaign::SelectionOrigin::Default {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from(
                    "default network-fault application requires a default selection origin",
                ),
            });
        }
        if self.transients.pending_held_host_outcomes.is_some() {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from(
                    "default network-fault selection preceded retained peer publication",
                ),
            });
        }
        if self.authority.inner.has_unsettled_host_continuation() {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from(
                    "default network-fault selection cannot bypass an unsettled physical continuation",
                ),
            });
        }

        let marker = match branch.phase() {
            crucible_engine::NetworkFaultPhase::First => "fault.transport.ready",
            crucible_engine::NetworkFaultPhase::Followup => "fault.followup.ready",
        };
        let selected_id = branch.selected().id();
        let staged_plan = self
            .authority
            .inner
            .network_output_interceptor()
            .stage_default_campaign_branch(branch.clone())?;

        for node in nodes {
            let proof = self
                .authority
                .inner
                .backend_mut()
                .parked_campaign_marker(node)?
                .ok_or_else(|| SchedulerError::BoundaryViolation {
                    message: String::from("default network marker park vanished before release"),
                })?;
            if proof.marker != marker {
                return Err(SchedulerError::BoundaryViolation {
                    message: String::from("default network marker phase changed before release"),
                });
            }
            self.authority
                .inner
                .network_output_interceptor()
                .validate_campaign_marker_release_for_plan(
                    Some(&staged_plan),
                    network_faults::CampaignMarkerRelease {
                        node,
                        marker,
                        marker_icount: proof.marker_icount,
                        physical_raw_icount: proof.physical_raw_icount,
                        physical_icount: proof.physical_icount,
                        selected: selected_id,
                    },
                )?;
        }

        let (_, _, network, _) = self.authority.inner.network_transaction_parts_mut();
        network.commit_default_campaign_replay(staged_plan);

        for node in nodes {
            self.release_parked_campaign_marker(node, marker, selected_id)?;
        }

        self.apply_network_fault_selection(
            branch.parent(),
            selection_decision.clone(),
            branch.selected(),
        )
    }

    /// Commits one replayed atomic network-fault selection on the scheduler frontier.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when peer publication is pending, a physical
    /// continuation is unsettled, or the scheduler rejects the selection step.
    pub fn apply_network_fault_selection(
        &mut self,
        parent: &Configuration,
        decision: SelectionDecision,
        selected: &Configuration,
    ) -> Result<Vec<SchedulerEventLogEntry>, SchedulerError> {
        if self.transients.pending_held_host_outcomes.is_some() {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from("network-fault selection preceded retained peer publication"),
            });
        }
        if self.authority.inner.has_unsettled_host_continuation() {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from(
                    "network-fault selection cannot bypass an unsettled physical continuation",
                ),
            });
        }
        let mut append = self
            .authority
            .inner
            .loop_impl_mut()
            .apply_external_selection(parent, decision, selected, || Ok(()))?;
        self.invalidate_settled_trigger_graph_cache();
        for _ in 0..8 {
            let assertion_outcomes = self.arena.assertion_evaluator.observe_prefix(
                self.authority
                    .inner
                    .loop_impl()
                    .condition_event_log_prefix(),
                &mut self.caches.assertion_oracle,
            );
            let assertion_events = assertion_outcomes
                .iter()
                .filter_map(super::observation::assertion_state_event_from_outcome)
                .collect::<Vec<_>>();
            if assertion_events.is_empty() {
                break;
            }
            let assertion_append = self
                .authority
                .inner
                .loop_impl_mut()
                .append_observable_events(assertion_events)?;
            append.entries.extend(assertion_append.entries);
        }
        Ok(append.entries)
    }

    fn retain_released_host_outcomes(
        &mut self,
        released_configuration: Configuration,
        outcomes: Vec<QuantumOutcome>,
    ) -> Result<(), SchedulerError> {
        let Some(last) = outcomes.last() else {
            return Ok(());
        };
        let inconsistent = last.configuration != *self.authority.inner.loop_impl().configuration()
            || last.event_log_offset != self.authority.inner.loop_impl().event_log_offset();
        self.transients.pending_held_host_outcomes = Some(quantum_loop::PendingHeldHostOutcomes {
            released_configuration,
            outcomes,
            // An inconsistent physical publication must remain owned for retirement.
            publication_started: inconsistent,
        });
        if inconsistent {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from(
                    "retained peer outcomes differ from the authoritative settled prefix",
                ),
            });
        }
        Ok(())
    }

    /// Rejects physical capture until retained host execution is published.
    pub(in crate::vm_lifecycle) fn require_published_host_continuation(
        &self,
    ) -> Result<(), SchedulerError> {
        if self.transients.pending_held_host_outcomes.is_some()
            || self
                .authority
                .inner
                .has_non_checkpointable_host_continuation()
        {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from(
                    "physical checkpoint cannot retain held or unpublished host RUN outcomes",
                ),
            });
        }
        Ok(())
    }
}
