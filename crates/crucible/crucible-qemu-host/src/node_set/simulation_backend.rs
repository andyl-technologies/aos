//! [`SimulationBackend`] implementation for [`QemuNodeSet`].

use super::*;

/// Projects a physically parked selectable through one scheduler catch-up RUN.
pub(super) fn parked_selectable_step(
    node: &NodeId,
    pending: &SelectablePlanPendingRequest,
    ceiling: VirtualTime,
) -> Result<StepObservation, BackendError> {
    let boundary_tick_ps = pending
        .trap_tick_ps()
        .checked_add(SELECTABLE_NATIVE_HANDOFF_TICKS_PS)
        .ok_or_else(|| BackendError::Rejected {
            message: format!(
                "QEMU node `{}` selectable pause boundary overflowed",
                node.name
            ),
        })?;
    if ceiling.ticks < boundary_tick_ps {
        return Err(BackendError::Rejected {
            message: format!(
                "QEMU node `{}` cannot project its selectable pause at {} behind scheduler ceiling {}",
                node.name, boundary_tick_ps, ceiling.ticks,
            ),
        });
    }
    // The retained selectable witness fixes the physical pause coordinate;
    // a later scheduler ceiling does not manufacture guest progress.
    Ok(StepObservation {
        requested_ceiling: ceiling,
        reached: VirtualTime {
            ticks: boundary_tick_ps,
        },
        outcome: crucible_engine::AdvanceOutcome::Paused {
            at: Icount {
                retired: boundary_tick_ps,
            },
        },
        physical_stop: BackendPhysicalStop::GuestSelectable,
        applied_preemptions: Vec::new(),
    })
}

impl QemuNodeSet {
    /// Advances one node to `ceiling` with any scheduler-authorized preemptions.
    ///
    /// Preemptions are validated and staged before guest execution begins, then
    /// tracked across bounded quantum reissues so every plugin-acknowledged
    /// preemption that executed at or before the returned stop coordinate is
    /// reported in [`StepObservation::applied_preemptions`].
    ///
    /// # Errors
    ///
    /// Returns [`BackendError`] when the node is absent or closed, a preemption
    /// targets another node or exceeds the single-preemption mailbox limit, or
    /// the bounded step fails.
    pub fn step_node_to_with_preemptions(
        &mut self,
        node: &NodeId,
        ceiling: VirtualTime,
        preemptions: &[crucible_engine::PreemptionDecision],
    ) -> Result<StepObservation, BackendError> {
        if preemptions.len() > 1 {
            return Err(BackendError::Rejected {
                message: format!(
                    "QEMU node `{}` supports at most one scheduler preemption per RUN, got {}",
                    node.name,
                    preemptions.len(),
                ),
            });
        }
        for decision in preemptions {
            if decision.node != *node {
                return Err(BackendError::Rejected {
                    message: format!(
                        "QEMU preemption targets node `{}` rather than `{}`",
                        decision.node.name, node.name,
                    ),
                });
            }
        }
        if let Some(parked) = self.parked_campaign_marker(node)? {
            if ceiling.ticks < parked.physical_icount.retired {
                return Err(BackendError::Rejected {
                    message: format!(
                        "QEMU node `{}` cannot project its campaign marker park at {} behind scheduler ceiling {}",
                        node.name, parked.physical_icount.retired, ceiling.ticks,
                    ),
                });
            }
            // A parked barrier VM sends zero RUNs to QEMU while reporting the
            // scheduler ceiling so peers advance instead of re-PICK livelock.
            return Ok(StepObservation {
                requested_ceiling: ceiling,
                reached: ceiling,
                outcome: crucible_engine::AdvanceOutcome::Paused {
                    at: parked.physical_icount,
                },
                physical_stop: BackendPhysicalStop::CampaignMarker,
                applied_preemptions: Vec::new(),
            });
        }
        if let Some(pending) = self.pending_selectable_requests.get(node) {
            return parked_selectable_step(node, pending, ceiling);
        }
        self.arm_selected_fault_event_staging(node)?;
        let mut previous = SimulationBackend::now(self.node_mut(node)?);
        if let Some(decision) = preemptions.first() {
            self.node_mut(node)?
                .apply(&BackendEffect::Preemption(decision.clone()), previous)?;
        }
        let mut applied_preemptions = Vec::new();
        let mut last_stagnant_pause = None;
        for reissue in 0..=MAX_STEP_REISSUES {
            let (mut observation, final_state, inbound_frames_consumed, effective_ceiling) = {
                let backend = self.node_mut(node)?;
                let observation = backend.step_to(ceiling)?;
                (
                    observation,
                    backend.last_step_final_state(),
                    backend.last_step_inbound_frames_consumed(),
                    backend.last_step_ceiling(),
                )
            };
            applied_preemptions.append(&mut observation.applied_preemptions);
            if let crucible_engine::AdvanceOutcome::Paused { at } = observation.outcome {
                match self.retain_pending_selectable_request(node)? {
                    PendingSelectableRetention::NewlyRetained { boundary_tick_ps }
                        if boundary_tick_ps == at.retired =>
                    {
                        // The plugin retains the exact request while native
                        // VMStop prevents more guest execution. Return to the
                        // modeled driver so it can select and enqueue a reply.
                        observation.reached = VirtualTime { ticks: at.retired };
                        observation.physical_stop = BackendPhysicalStop::GuestSelectable;
                        observation.applied_preemptions = applied_preemptions;
                        return Ok(observation);
                    }
                    PendingSelectableRetention::NewlyRetained { boundary_tick_ps } => {
                        return Err(BackendError::Rejected {
                            message: format!(
                                "QEMU node `{}` selectable boundary {} differs from physical pause {}",
                                node.name, boundary_tick_ps, at.retired,
                            ),
                        });
                    }
                    PendingSelectableRetention::AlreadyRetained => {
                        return Err(BackendError::Rejected {
                            message: format!(
                                "QEMU node `{}` cannot step with an unresolved selectable request",
                                node.name,
                            ),
                        });
                    }
                    PendingSelectableRetention::Absent => {}
                }
                if observation.physical_stop != BackendPhysicalStop::NetworkOutput
                    && self.retain_campaign_marker_if_paused(node, at)?
                {
                    observation.reached = ceiling;
                    observation.physical_stop = BackendPhysicalStop::CampaignMarker;
                    observation.applied_preemptions = applied_preemptions;
                    return Ok(observation);
                }
            }
            if observation.physical_stop == BackendPhysicalStop::NetworkOutput
                || observation.reached == ceiling
            {
                observation.applied_preemptions = applied_preemptions;
                return Ok(observation);
            }
            // The hot path caps a quantum at the delivery tick of the earliest
            // staged inbound frame, a fact of the host's own delivery ledger.
            // A park reported under that cap attests nothing beyond it, even
            // when the plugin published it before observing the frame, so it
            // never settles the node through the scheduler ceiling.
            let quantum_covers_ceiling =
                effective_ceiling.is_none_or(|effective| effective.retired >= ceiling.ticks);
            if let crucible_engine::AdvanceOutcome::Paused { .. } = observation.outcome
                && let Some(deadline) = final_state.and_then(|state| state.next_deadline)
                && deadline.retired > ceiling.ticks
                && quantum_covers_ceiling
            {
                observation.reached = ceiling;
                observation.physical_stop = BackendPhysicalStop::Idle;
                observation.applied_preemptions = applied_preemptions;
                return Ok(observation);
            }
            if matches!(
                observation.outcome,
                crucible_engine::AdvanceOutcome::Paused { .. }
            ) {
                // A delivery-capped quantum can stop exactly where an idle
                // timer is also due. Both causes are within the original
                // scheduler horizon, so resume through a fresh quantum.
                // The monotone-progress check below still rejects a plugin
                // that reports the same reachable deadline twice.
                // An inbound frame already staged in the shared-memory ring can
                // likewise cap a running (non-idle) quantum. The hot path drains
                // it before returning; issue a fresh quantum for the remainder.
            }
            if observation.reached <= previous {
                if consumed_input_without_retiring(&observation, previous, inbound_frames_consumed)
                {
                    // Consuming an input due at the current coordinate is real
                    // boundary progress even though it retires no guest
                    // instruction. Reissue once that complete batch has left
                    // the ring; the bounded loop still rejects a backend that
                    // cannot subsequently move or consume another due batch.
                    last_stagnant_pause = None;
                    continue;
                }
                if let Some(boundary) = stagnant_pause_boundary(&observation, previous, final_state)
                    && last_stagnant_pause.as_ref() != Some(&boundary)
                {
                    // A fresh timer or control boundary can become visible at
                    // the current coordinate without retiring an instruction.
                    // Reissue it once; only an identical repeated boundary is
                    // a stall. Distinct boundaries remain bounded by the outer
                    // reissue limit.
                    last_stagnant_pause = Some(boundary);
                    continue;
                }
                return Err(BackendError::Rejected {
                    message: format!(
                        "QEMU node `{}` stalled at {} while stepping to {} after {reissue} reissues: effective ceiling {:?}, outcome {:?}, completed state {:?}, consumed inbound {}",
                        node.name,
                        observation.reached.ticks,
                        ceiling.ticks,
                        effective_ceiling,
                        observation.outcome,
                        final_state,
                        inbound_frames_consumed,
                    ),
                });
            }
            previous = observation.reached;
            last_stagnant_pause = None;
        }
        Err(BackendError::Rejected {
            message: format!(
                "QEMU node `{}` did not reach {} within {} reissues",
                node.name, ceiling.ticks, MAX_STEP_REISSUES
            ),
        })
    }
}

impl SimulationBackend for QemuNodeSet {
    fn dispatch_contract(&self) -> crucible_engine::BackendDispatchContract {
        // This adapter implements the selected installed protocol, not the
        // unimplemented native Source admission contract.
        const _: () = assert!(crucible_qemu_protocol::CONTROL_PROTOCOL_VERSION == 3);
        const _: () = assert!(crucible_qemu_shmem::ABI_VERSION == 31);
        crucible_engine::BackendDispatchContract::ControlV3
    }

    fn step_node_with_admission(
        &mut self,
        admission: &crucible_engine::PreparedRunAdmission,
    ) -> Result<crucible_engine::BackendRunResult, BackendError> {
        #[cfg(any(test, feature = "test-support"))]
        {
            self.node_mut(admission.node())?
                .validate_scripted_run_admission_for_test(admission)?;
            self.step_node_to(
                admission.node(),
                VirtualTime {
                    ticks: admission.dispatch_horizon().icount.retired,
                },
            )
            .map(crucible_engine::BackendRunResult::Completed)
        }
        #[cfg(not(any(test, feature = "test-support")))]
        {
            let _ = admission;
            Err(BackendError::Unsupported {
                capability: "step_node_with_admission",
            })
        }
    }

    fn observe_node_io_inventory(
        &mut self,
        node: &NodeId,
    ) -> Result<crucible_engine::BackendIoInventory, BackendError> {
        // Only an explicitly bound scripted runtime supplies model facts.
        // Operational Mode8/Source observation remains a separate native join.
        #[cfg(any(test, feature = "test-support"))]
        {
            self.node_mut(node)?
                .observe_scripted_io_inventory_for_test(node)
        }
        #[cfg(not(any(test, feature = "test-support")))]
        {
            let _ = node;
            Err(BackendError::Unsupported {
                capability: "observe_node_io_inventory",
            })
        }
    }

    fn step_to(&mut self, ceiling: VirtualTime) -> Result<StepObservation, BackendError> {
        let node = {
            let mut nodes = self.nodes.keys();
            let node = nodes
                .next()
                .cloned()
                .ok_or_else(|| BackendError::Rejected {
                    message: String::from("QEMU backend set cannot step without a node"),
                })?;
            if nodes.next().is_some() {
                return Err(BackendError::Unsupported {
                    capability: "backend-global step on a multi-node QEMU set",
                });
            }
            node
        };
        self.arm_selected_fault_event_staging(&node)?;
        self.node_mut(&node)?.step_to(ceiling)
    }

    fn step_node_to(
        &mut self,
        node: &NodeId,
        ceiling: VirtualTime,
    ) -> Result<StepObservation, BackendError> {
        self.step_node_to_with_preemptions(node, ceiling, &[])
    }

    fn drain_observable_events(&mut self) -> Result<Vec<ObservableEvent>, BackendError> {
        let mut events = std::mem::take(&mut self.retained_observable_events);
        for node in self.nodes.values_mut() {
            events.extend(node.drain_observable_events()?);
        }
        Ok(events)
    }

    fn drain_rng_evidence(&mut self) -> Result<Vec<BackendRngEvidence>, BackendError> {
        let mut decisions = Vec::new();
        for node in self.nodes.values_mut() {
            decisions.extend(node.drain_rng_evidence()?);
        }
        Ok(decisions)
    }

    fn drain_network_outputs(&mut self) -> Result<Vec<BackendNetworkOutput>, BackendError> {
        let mut outputs = Vec::new();
        for node in self.nodes.values_mut() {
            outputs.extend(node.drain_network_outputs()?);
        }
        Ok(outputs)
    }

    fn set_guest_tape_storage_recording(&mut self, enabled: bool) {
        QemuNodeSet::set_guest_tape_storage_recording(self, enabled);
    }

    fn drain_guest_tape_block_ops(
        &mut self,
    ) -> Result<Vec<crucible_engine::GuestTapeBlockOp>, BackendError> {
        let mut ops = Vec::new();
        for node in self.nodes.values_mut() {
            ops.extend(node.drain_guest_tape_block_ops());
        }
        Ok(ops)
    }

    fn drain_guest_tape_ninep_ops(
        &mut self,
    ) -> Result<Vec<crucible_engine::GuestTapeNinepOp>, BackendError> {
        let mut ops = Vec::new();
        for node in self.nodes.values_mut() {
            ops.extend(node.drain_guest_tape_ninep_ops());
        }
        Ok(ops)
    }

    fn apply(&mut self, effect: &BackendEffect, at: VirtualTime) -> Result<(), BackendError> {
        match effect {
            BackendEffect::DeliverInput(input) => {
                let delivery_at = self.delivery_time_for_parked_campaign_marker(&input.node, at)?;
                self.node_mut(&input.node)?.apply(effect, delivery_at)
            }
            BackendEffect::Preemption(preemption) => {
                self.node_mut(&preemption.node)?.apply(effect, at)
            }
            BackendEffect::Shutdown => self.shutdown(),
            BackendEffect::Noop => Ok(()),
        }
    }

    fn apply_to_node(
        &mut self,
        node: &NodeId,
        effect: &BackendEffect,
        at: VirtualTime,
    ) -> Result<(), BackendError> {
        let delivery_at = if matches!(effect, BackendEffect::DeliverInput(_)) {
            self.delivery_time_for_parked_campaign_marker(node, at)?
        } else {
            at
        };
        self.node_mut(node)?.apply(effect, delivery_at)
    }

    fn snapshot(&mut self) -> Result<BackendSnapshot, BackendError> {
        Err(BackendError::Unsupported {
            capability: "QEMU node-set snapshot without realization admission",
        })
    }

    fn restore(&mut self, snapshot: &BackendSnapshot) -> Result<(), BackendError> {
        let _ = snapshot;
        Err(BackendError::Unsupported {
            capability: "QEMU node-set restore without realization admission",
        })
    }

    fn now(&self) -> VirtualTime {
        self.nodes
            .values()
            .map(SimulationBackend::now)
            .min()
            .unwrap_or_default()
    }

    fn node_now(&self, node: &NodeId) -> Result<VirtualTime, BackendError> {
        self.nodes
            .get(node)
            .map(SimulationBackend::now)
            .ok_or_else(|| BackendError::Rejected {
                message: format!("QEMU backend set has no node `{}`", node.name),
            })
    }

    fn fingerprint(&mut self, node: NodeId) -> Result<FingerprintSample, BackendError> {
        self.node_mut(&node)?.fingerprint(node)
    }

    fn activate_debug_guest(&mut self, node: &NodeId) -> Result<(), BackendError> {
        Ok(self.node_mut(node)?.activate_debug_guest()?)
    }

    fn send_guest_introspection(
        &mut self,
        node: &NodeId,
        record: GuestIntrospectionRecord,
    ) -> Result<(), BackendError> {
        Ok(self.node_mut(node)?.send_guest_introspection(record)?)
    }

    fn receive_guest_introspection(
        &mut self,
        node: &NodeId,
    ) -> Result<Option<GuestIntrospectionRecord>, BackendError> {
        Ok(self.node_mut(node)?.receive_guest_introspection()?)
    }

    fn shutdown(&mut self) -> Result<(), BackendError> {
        let mut first_error = None;
        for (id, node) in &mut self.nodes {
            if self.permanently_closed.contains(id) {
                continue;
            }
            if let Err(error) = SimulationBackend::shutdown(node)
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        }
        if let Some(error) = first_error {
            return Err(error);
        }

        // Reaping children is not enough to release unlinked attempt files:
        // node-owned channels and host-I/O descriptors must close before the
        // launch authority attests zero project-quota usage.
        self.nodes.clear();
        Ok(())
    }
}
