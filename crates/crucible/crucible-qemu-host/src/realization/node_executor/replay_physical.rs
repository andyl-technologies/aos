//! Physical QEMU boundaries used by guarded exact-checkpoint replay.
//!
//! Semantic decisions do not reveal the instruction count of a guest choice.
//! The thin node must reach an actual paused request before a recorded
//! selection can be bound to it and delivered as a reply.

use super::*;

impl QemuReplayValidationExecutor {
    /// Reports whether the replay guest consumed every selected reply.
    ///
    /// # Errors
    ///
    /// Returns an error when no replay node is active.
    pub fn replay_selectable_reply_is_quiescent(&self) -> Result<bool, QemuVmRealizationError> {
        self.active_node
            .as_ref()
            .map(QemuNode::selectable_reply_is_checkpoint_quiescent)
            .ok_or_else(|| QemuVmRealizationError::Executor {
                operation: "inspect guarded replay selectable reply",
                message: String::from("no QEMU replay node is active"),
            })
    }

    /// Returns the authenticated thin node instruction count for a physical replay step.
    ///
    /// # Errors
    ///
    /// Returns an error when the observation is stale or lacks the modeled node.
    pub fn materialized_replay_icount(
        &self,
        thin: &QemuReplayOracleThinObservation,
    ) -> Result<Icount, QemuVmRealizationError> {
        self.validate_observation(
            &thin.authority,
            thin.generation,
            self.thin_observation_generation,
            "thin replay observation",
        )?;
        self.validate_active_replay_runtime(&thin.runtime)?;
        replay_node_icount(&thin.runtime, &self.node)
    }

    /// Drains guest choice requests at the current guarded replay boundary.
    ///
    /// # Errors
    ///
    /// Returns an error when no replay node is active or its request transport
    /// cannot be authenticated.
    pub fn drain_replay_selectable_requests(
        &mut self,
    ) -> Result<
        Vec<crucible_qemu_protocol::selectable_catalog_plan::SelectablePlanPendingRequest>,
        QemuVmRealizationError,
    > {
        self.active_node
            .as_mut()
            .ok_or_else(|| QemuVmRealizationError::Executor {
                operation: "drain guarded replay selectable requests",
                message: String::from("no QEMU replay node is active"),
            })?
            .drain_pending_selectable_requests()
            .map_err(|error| QemuVmRealizationError::Executor {
                operation: "drain guarded replay selectable requests",
                message: error.to_string(),
            })
    }

    /// Delivers a validated recorded choice to the paused replay guest.
    ///
    /// # Errors
    ///
    /// Returns an error when no replay node is active or the physical pending
    /// request does not accept the exact recorded reply.
    pub fn enqueue_replay_selectable_reply(
        &mut self,
        pending: &crucible_qemu_protocol::selectable_catalog_plan::SelectablePlanPendingRequest,
        reply: &crucible_qemu_protocol::SelectionReply,
    ) -> Result<(), QemuVmRealizationError> {
        self.active_node
            .as_mut()
            .ok_or_else(|| QemuVmRealizationError::Executor {
                operation: "enqueue guarded replay selectable reply",
                message: String::from("no QEMU replay node is active"),
            })?
            .enqueue_selectable_reply(pending, reply)
            .map_err(|error| QemuVmRealizationError::Executor {
                operation: "enqueue guarded replay selectable reply",
                message: error.to_string(),
            })
    }

    /// Queues one root-authenticated backend input at its recorded physical time.
    ///
    /// The input ring retains a future delivery count while the guest is idle;
    /// enqueuing it does not advance the guest or the replay event log.
    ///
    /// # Errors
    ///
    /// Returns an error when the observation is stale, the input belongs to
    /// another node or a past boundary, or the QEMU transport rejects it.
    pub fn enqueue_materialized_replay_input(
        &mut self,
        thin: QemuReplayOracleThinObservation,
        input: BackendInput,
        delivery: crucible_engine::SimInstant,
    ) -> Result<QemuReplayOracleThinObservation, QemuVmRealizationError> {
        self.validate_observation(
            &thin.authority,
            thin.generation,
            self.thin_observation_generation,
            "thin replay observation",
        )?;
        self.validate_active_replay_runtime(&thin.runtime)?;
        let current = replay_node_icount(&thin.runtime, &self.node)?;
        if input.node != self.node || delivery.ticks < current.retired {
            return Err(QemuVmRealizationError::InvalidCheckpoint {
                role: "guarded replay backend input",
                message: String::from("input node or delivery count differs from the live replay"),
            });
        }

        let node = self
            .active_node
            .as_mut()
            .ok_or_else(|| QemuVmRealizationError::Executor {
                operation: "enqueue guarded replay backend input",
                message: String::from("no QEMU replay node is active"),
            })?;
        SimulationBackend::apply(
            node,
            &BackendEffect::DeliverInput(input),
            VirtualTime {
                ticks: delivery.ticks,
            },
        )
        .map_err(|source| node_backend_error("enqueue guarded replay backend input", source))?;

        let generation = self.issue_observation_generation()?;
        self.thin_observation_generation = Some(generation);
        Ok(QemuReplayOracleThinObservation {
            runtime: thin.runtime,
            authority: Arc::clone(&self.authority),
            generation,
        })
    }

    /// Advances thin replay toward a checkpoint ceiling without changing its schedule.
    ///
    /// The caller bounds `ceiling` by the exact checkpoint and charges the
    /// aggregate guard for each physical step. A paused result can then be
    /// inspected for an authenticated guest-selectable request. The returned
    /// idle deadline is the completed plugin boundary's own observation; it
    /// lets the caller advance only its scheduler ceiling across an idle park.
    ///
    /// # Errors
    ///
    /// Returns an error when the thin observation is stale, the ceiling does
    /// not advance its node, or the backend cannot complete the bounded step.
    pub fn advance_materialized_replay_to_ceiling(
        &mut self,
        thin: QemuReplayOracleThinObservation,
        ceiling: Icount,
    ) -> Result<
        (
            QemuReplayOracleThinObservation,
            AdvanceOutcome,
            Option<Icount>,
        ),
        QemuVmRealizationError,
    > {
        self.validate_observation(
            &thin.authority,
            thin.generation,
            self.thin_observation_generation,
            "thin replay observation",
        )?;
        let mut runtime = thin.runtime;
        self.validate_active_replay_runtime(&runtime)?;

        let current = replay_node_icount(&runtime, &self.node)?;
        if ceiling.retired <= current.retired {
            return Err(QemuVmRealizationError::InvalidCheckpoint {
                role: "thin replay physical boundary",
                message: String::from("physical ceiling must exceed the recorded node count"),
            });
        }

        let node = self
            .active_node
            .as_mut()
            .ok_or_else(|| QemuVmRealizationError::Executor {
                operation: "advance guarded replay to physical boundary",
                message: String::from("no QEMU replay node is active"),
            })?;
        let (outcome, marker_events) = QemuRealizedNodeBackend::advance_live_to_horizon(
            node,
            crucible_engine::ExecutionHorizon { icount: ceiling },
            &mut self.event_log,
        )
        .map_err(|source| {
            node_backend_error("advance guarded replay to physical boundary", source)
        })?;
        let current_icount = QemuRealizedNodeBackend::current_icount(node).map_err(|source| {
            node_backend_error("sample guarded replay instruction count", source)
        })?;
        let mut idle_deadline = node.last_step_final_state().and_then(|state| {
            (state.current_icount == current_icount)
                .then_some(state.next_deadline)
                .flatten()
        });
        if current_icount.retired > ceiling.retired {
            return Err(QemuVmRealizationError::Executor {
                operation: "advance guarded replay to physical boundary",
                message: String::from("QEMU exceeded the authenticated replay ceiling"),
            });
        }
        match outcome {
            AdvanceOutcome::ReachedHorizon if current_icount != ceiling => {
                return Err(QemuVmRealizationError::Executor {
                    operation: "advance guarded replay to physical boundary",
                    message: String::from("QEMU reported the ceiling without reaching it"),
                });
            }
            AdvanceOutcome::Paused { at } if at != current_icount => {
                return Err(QemuVmRealizationError::Executor {
                    operation: "advance guarded replay to physical boundary",
                    message: String::from("QEMU pause count differs from the live node count"),
                });
            }
            _ => {}
        }
        if !node.has_pending_stopped_boundary_resume() && !marker_events.is_empty() {
            let calibration = node
                .logical_time_calibration()
                .map_err(BackendError::from)
                .map_err(|source| {
                    node_backend_error("read guarded replay logical-time calibration", source)
                })?;
            if let Some(parked) = resolve_replay_parked_campaign_marker(
                &self.node,
                outcome,
                current_icount,
                calibration,
                &marker_events,
            )? {
                // Thin replay inherits campaign-marker VMStop parking so guest
                // TB-exit parity matches the live run. Confirm the stop, arm
                // QMP resume for the next bounded quantum, and clear any idle
                // deadline so the replay cursor does not treat the marker stop
                // as an idle-timer park.
                node.clamp_queued_inbound_delivery_icounts(parked.physical_icount)
                    .map_err(BackendError::from)
                    .map_err(|source| {
                        node_backend_error(
                            "clamp guarded replay inbound queue at campaign marker",
                            source,
                        )
                    })?;
                node.arm_campaign_marker_resume()
                    .map_err(BackendError::from)
                    .map_err(|source| {
                        node_backend_error(
                            "arm guarded replay resume after campaign marker",
                            source,
                        )
                    })?;
                idle_deadline = None;
            }
        }
        // The opaque observation keeps its last sampled identity while the
        // physical count, event-log offset, and generation bind this step.
        // The oracle takes a fresh full fingerprint at the final comparison.
        runtime
            .node_icounts
            .insert(self.node.clone(), current_icount);
        runtime.event_log = self.event_log.offset();
        let generation = self.issue_observation_generation()?;
        self.thin_observation_generation = Some(generation);
        Ok((
            QemuReplayOracleThinObservation {
                runtime,
                authority: Arc::clone(&self.authority),
                generation,
            },
            outcome,
            idle_deadline,
        ))
    }

    /// Applies an authenticated replay decision at an already reached physical boundary.
    ///
    /// This updates only the modeled configuration. Guest-selectable reply
    /// delivery remains a separate operation at the exact paused QEMU request.
    ///
    /// # Errors
    ///
    /// Returns an error when the observation or transition is stale or invalid.
    pub fn apply_materialized_replay_decision(
        &mut self,
        thin: QemuReplayOracleThinObservation,
        request: QemuVmReplayRequest,
    ) -> Result<QemuReplayOracleThinObservation, QemuVmRealizationError> {
        self.validate_observation(
            &thin.authority,
            thin.generation,
            self.thin_observation_generation,
            "thin replay observation",
        )?;
        let mut runtime = thin.runtime;
        validate_replay_transition(
            self.active_configuration.as_ref(),
            self.active_runtime_id,
            &runtime,
            &request,
        )?;
        if runtime.event_log != self.event_log.offset() {
            return Err(QemuVmRealizationError::Executor {
                operation: "apply guarded replay decision",
                message: String::from("runtime event-log offset differs from the live replay"),
            });
        }

        runtime.scheduler.apply_decision(request.decision());
        runtime.configuration = request.to().id();
        self.active_configuration = Some(request.to().clone());
        let generation = self.issue_observation_generation()?;
        self.thin_observation_generation = Some(generation);
        Ok(QemuReplayOracleThinObservation {
            runtime,
            authority: Arc::clone(&self.authority),
            generation,
        })
    }

    fn validate_active_replay_runtime(
        &self,
        runtime: &RuntimeState,
    ) -> Result<(), QemuVmRealizationError> {
        if self.active_configuration.as_ref().map(Configuration::id) != Some(runtime.configuration)
            || self.active_runtime_id != Some(runtime.id)
            || runtime.event_log != self.event_log.offset()
        {
            return Err(QemuVmRealizationError::Executor {
                operation: "advance guarded replay to physical boundary",
                message: String::from("thin observation differs from the installed live runtime"),
            });
        }
        Ok(())
    }
}

fn resolve_replay_parked_campaign_marker(
    node: &NodeId,
    outcome: AdvanceOutcome,
    current_icount: Icount,
    calibration: QemuLogicalTimeCalibration,
    marker_events: &[crucible_engine::ObservableEvent],
) -> Result<Option<crate::QemuParkedCampaignMarker>, QemuVmRealizationError> {
    match outcome {
        AdvanceOutcome::Paused { .. } => crate::node_set::campaign_marker_parked_at(
            node,
            current_icount,
            calibration,
            marker_events,
        )
        .map_err(|source| {
            node_backend_error("validate guarded replay campaign marker pause", source)
        }),
        AdvanceOutcome::ReachedHorizon => Ok(crate::node_set::campaign_marker_parked_at(
            node,
            current_icount,
            calibration,
            marker_events,
        )
        .ok()
        .flatten()),
    }
}

fn replay_node_icount(
    runtime: &RuntimeState,
    node: &NodeId,
) -> Result<Icount, QemuVmRealizationError> {
    runtime.node_icounts.get(node).copied().ok_or_else(|| {
        QemuVmRealizationError::InvalidCheckpoint {
            role: "thin replay physical boundary",
            message: String::from("restored runtime has no instruction count for replay node"),
        }
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use crucible_engine::{
        Configuration, EventLogOffset, MarkerId, ObservableEvent, SIM_TICKS_PER_INSTRUCTION,
        ScenarioDef, Schedule, SchedulerState,
    };

    use super::*;

    #[test]
    fn physical_replay_reads_only_the_owned_node_clock() -> Result<(), QemuVmRealizationError> {
        let configuration = Configuration::genesis(ScenarioDef::from_canonical_material(
            "crucible.test.qemu.replay-physical",
            "multi-node-clock",
        ));
        let local = NodeId {
            name: String::from("local"),
        };
        let remote = NodeId {
            name: String::from("remote"),
        };
        let runtime = RuntimeState {
            id: ContentHash::from_bytes(b"multi-node physical replay"),
            configuration: configuration.id(),
            node_blobs: BTreeMap::new(),
            node_icounts: BTreeMap::from([
                (local.clone(), Icount { retired: 41 }),
                (remote.clone(), Icount { retired: 900 }),
            ]),
            scheduler: SchedulerState::from_schedule(&Schedule::empty()),
            event_log: EventLogOffset::default(),
        };

        assert_eq!(replay_node_icount(&runtime, &local)?.retired, 41);
        assert_eq!(replay_node_icount(&runtime, &remote)?.retired, 900);
        assert!(
            replay_node_icount(
                &runtime,
                &NodeId {
                    name: String::from("missing"),
                },
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn physical_replay_recognizes_parked_campaign_marker_boundary()
    -> Result<(), QemuVmRealizationError> {
        let node = NodeId {
            name: String::from("router-a"),
        };
        let logical_offset = 10_000;
        let pre_raw = 42_u64;
        let post_raw = pre_raw + 1;
        let pre_tick = pre_raw * SIM_TICKS_PER_INSTRUCTION + logical_offset;
        let stop_tick = post_raw * SIM_TICKS_PER_INSTRUCTION + logical_offset;
        let calibration = QemuLogicalTimeCalibration {
            logical_icount: stop_tick,
            raw_icount: post_raw,
        };
        let marker_event = ObservableEvent::guest_marker(
            Icount { retired: pre_tick },
            node.clone(),
            MarkerId::from_name("fault.transport.ready"),
        );

        let parked = resolve_replay_parked_campaign_marker(
            &node,
            AdvanceOutcome::Paused {
                at: Icount { retired: stop_tick },
            },
            Icount { retired: stop_tick },
            calibration,
            std::slice::from_ref(&marker_event),
        )?;
        assert_eq!(
            parked.as_ref().map(|entry| entry.marker.as_str()),
            Some("fault.transport.ready")
        );
        assert_eq!(
            parked.as_ref().map(|entry| entry.physical_icount.retired),
            Some(stop_tick)
        );

        let mismatched = resolve_replay_parked_campaign_marker(
            &node,
            AdvanceOutcome::Paused {
                at: Icount {
                    retired: stop_tick + SIM_TICKS_PER_INSTRUCTION,
                },
            },
            Icount {
                retired: stop_tick + SIM_TICKS_PER_INSTRUCTION,
            },
            QemuLogicalTimeCalibration {
                logical_icount: stop_tick + SIM_TICKS_PER_INSTRUCTION,
                raw_icount: post_raw + 1,
            },
            std::slice::from_ref(&marker_event),
        );
        assert!(mismatched.is_err());

        let exact_horizon_parked = resolve_replay_parked_campaign_marker(
            &node,
            AdvanceOutcome::ReachedHorizon,
            Icount { retired: stop_tick },
            calibration,
            std::slice::from_ref(&marker_event),
        )?;
        assert!(exact_horizon_parked.is_some());
        Ok(())
    }
}
