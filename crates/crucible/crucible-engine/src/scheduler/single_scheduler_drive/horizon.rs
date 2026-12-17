//! Scheduler node clock conversion, quiescence, topology boundary, and time-limit horizon helpers.

use super::super::*;

impl SingleScheduler {
    pub(in crate::scheduler) fn queue_control(&mut self, operation: ControlOperation) {
        self.accept_control_at_boundary(operation);
    }

    pub(in crate::scheduler) fn vm_node_index(
        &self,
        node: &NodeId,
    ) -> Result<usize, SchedulerError> {
        self.nodes
            .iter()
            .position(|candidate| {
                candidate.id.node == *node && candidate.id.kind == SchedulingNodeKind::Vm
            })
            .ok_or_else(|| SchedulerError::BoundaryViolation {
                message: format!("node timing fault targets missing VM node: {}", node.name),
            })
    }

    pub(in crate::scheduler) fn node_current_time(
        &self,
        node: &RuntimeSchedulerNode,
    ) -> Result<SimInstant, SchedulerError> {
        self.node_time_for_counter(node, node.counter)
    }

    pub(in crate::scheduler) fn node_time_for_counter(
        &self,
        node: &RuntimeSchedulerNode,
        counter: NodeCounter,
    ) -> Result<SimInstant, SchedulerError> {
        if node.id.kind == SchedulingNodeKind::Vm {
            node.time_mapping
                .logical_time(counter)
                .map_err(SchedulerError::from)
        } else {
            Ok(counter.to_virtual())
        }
    }

    pub(in crate::scheduler) fn node_counter_for_time_ceil(
        &self,
        node: &RuntimeSchedulerNode,
        target_time: SimInstant,
    ) -> Result<NodeCounter, SchedulerError> {
        if node.id.kind == SchedulingNodeKind::Vm {
            node.time_mapping
                .counter_for_logical_time_ceil(target_time)
                .map_err(SchedulerError::from)
        } else {
            Ok(self.timeline.max_advance_counter_for_horizon(target_time))
        }
    }

    pub(in crate::scheduler) fn node_counter_for_time_floor(
        &self,
        node: &RuntimeSchedulerNode,
        target_time: SimInstant,
    ) -> Result<NodeCounter, SchedulerError> {
        if node.id.kind == SchedulingNodeKind::Vm {
            node.time_mapping
                .counter_for_logical_time_floor(target_time)
                .map_err(SchedulerError::from)
        } else {
            Ok(self
                .timeline
                .max_advance_counter_for_conservative_horizon(target_time))
        }
    }

    pub(in crate::scheduler) fn node_timeline_key(
        &self,
        node: &RuntimeSchedulerNode,
        sequence: u64,
    ) -> Result<SharedTimelineKey, SchedulerError> {
        Ok(SharedTimelineKey {
            virtual_time: self.node_current_time(node)?,
            node: node.id.clone(),
            sequence,
        })
    }

    pub(in crate::scheduler) fn vm_delivery_time_for_tick(
        &self,
        node: &NodeId,
        tick: SimInstant,
    ) -> Result<SimInstant, SchedulerError> {
        let index = self.vm_node_index(node)?;
        self.node_time_for_counter(&self.nodes[index], NodeCounter::from_tick(tick))
    }

    pub(in crate::scheduler) fn network_time_for_tick(&self, tick: u64) -> SimInstant {
        NodeCounter { ticks: tick }.to_virtual()
    }

    pub(in crate::scheduler) fn network_tick_for_time(&self, time: SimInstant) -> u64 {
        self.timeline.max_advance_counter_for_horizon(time).ticks
    }

    pub(in crate::scheduler) fn project_device_decisions_for_vm_time(
        &self,
        node: &NodeId,
        decisions: Vec<Decision>,
    ) -> Result<Vec<Decision>, SchedulerError> {
        let _ = node;
        Ok(decisions)
    }

    pub(in crate::scheduler) fn effective_node_activity(
        &self,
        node: &RuntimeSchedulerNode,
    ) -> SchedulerNodeActivity {
        if node.activity == SchedulerNodeActivity::Idle
            && node
                .vcpu_idle_states
                .iter()
                .any(|state| !state.halted || state.pending_input)
        {
            SchedulerNodeActivity::Runnable
        } else {
            node.activity
        }
    }

    pub(in crate::scheduler) fn vcpu_quiescence_blockers(
        &self,
        node: &RuntimeSchedulerNode,
    ) -> Vec<SchedulerQuiescenceBlocker> {
        let mut states = node.vcpu_idle_states.clone();
        states.sort();
        let mut blockers = Vec::new();
        for state in states {
            if !state.halted {
                blockers.push(SchedulerQuiescenceBlocker::ActiveVcpu {
                    node: node.id.clone(),
                    vcpu: state.vcpu,
                });
            }
            if let Some(deadline) = state.next_deadline {
                blockers.push(SchedulerQuiescenceBlocker::PendingVcpuTimer {
                    node: node.id.clone(),
                    vcpu: state.vcpu,
                    deadline,
                });
            }
            if state.pending_input {
                blockers.push(SchedulerQuiescenceBlocker::PendingVcpuInput {
                    node: node.id.clone(),
                    vcpu: state.vcpu,
                });
            }
        }
        blockers
    }

    /// Consumes a network-link latency recompute signal and schedules lookahead refresh.
    ///
    /// `crucible-device` owns the live network-link fault table. When a link's
    /// conservative minimum-latency bound changes, [`crucible_device::NetLink`]
    /// raises a one-shot recompute flag. This adapter consumes that flag and, when
    /// set, queues a [`SchedulerTopologyChangeTrigger::LatencyChange`] that updates
    /// exactly the directed scheduler edge `from -> to`, when that edge is still
    /// present, with the link's current
    /// [`crucible_device::NetLink::effective_latency_ticks`] value. The existing
    /// topology-change path then applies the new edge set at the next quantum
    /// boundary before PICK, preserving the scheduler's boundary invariant while
    /// making live I/O fault latency changes visible to lookahead.
    ///
    /// Returns `Ok(true)` when a change was queued and `Ok(false)` when the link
    /// had no pending recompute flag.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError::BoundaryViolation`] if the link reports a zero
    /// effective latency or if the directed edge is absent from the current
    /// effective topology or from a topology edge suppressed by a crashed or
    /// stopped node. Returns [`SchedulerError::TopologyActivationInPast`] if
    /// enqueue-time validation observes an impossible activation time, which does
    /// not occur for this no-activation latency-change path but is propagated from
    /// [`SingleScheduler::schedule_topology_change`] for uniformity.
    pub fn schedule_link_latency_recompute(
        &mut self,
        sequence: u64,
        from: SchedulerNodeId,
        to: SchedulerNodeId,
        link: &mut crucible_device::NetLink,
    ) -> Result<bool, SchedulerError> {
        if !link.lookahead_recompute_pending() {
            return Ok(false);
        }
        let effective_latency_ticks = link.effective_latency_ticks();
        if effective_latency_ticks == 0 {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from("network link effective latency must be strictly positive"),
            });
        }
        let endpoint = SchedulerLookaheadEdgeEndpoint::new(from.clone(), to.clone());
        let mut found = false;
        let updated_edge = SchedulerLookaheadEdge::new(
            from.clone(),
            to.clone(),
            SimDuration {
                ticks: effective_latency_ticks,
            },
        );
        for edge in self.effective_topology.edges() {
            if edge.endpoint() == endpoint {
                found = true;
                break;
            }
        }
        if !found {
            return Err(SchedulerError::BoundaryViolation {
                message: format!(
                    "network link latency recompute has no effective topology edge: producer={}:{:?} consumer={}:{:?}",
                    from.node.name, from.kind, to.node.name, to.kind
                ),
            });
        }
        self.schedule_topology_change(SchedulerTopologyChange::update_effective_edges(
            sequence,
            SchedulerTopologyChangeTrigger::LatencyChange,
            vec![updated_edge],
        ))?;
        let consumed = link.take_lookahead_recompute();
        if !consumed {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from("network link recompute flag disappeared before queueing"),
            });
        }
        Ok(true)
    }

    /// Schedules a topology change for the next quantum boundary, validating the
    /// activation time at enqueue time.
    ///
    /// An activation-timed change is enqueued when `at` is at or above the current
    /// frontier and applied at the next quantum boundary once every node has
    /// converged on the activation instant (via the activation cap); it is rejected
    /// at enqueue time when `at` is strictly below the frontier, since the
    /// activation cap could never move a node backwards onto a passed instant.
    /// Changes with no activation time are always enqueued.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError::TopologyActivationInPast`] when `change`'s
    /// activation virtual time is strictly below the current frontier.
    pub fn schedule_topology_change(
        &mut self,
        change: SchedulerTopologyChange,
    ) -> Result<(), SchedulerError> {
        if let Some(activation_time) = change.activation_time {
            let frontier = SimInstant {
                ticks: self.frontier.ticks,
            };
            if activation_time < frontier {
                return Err(SchedulerError::TopologyActivationInPast {
                    at: activation_time.ticks,
                    frontier: frontier.ticks,
                });
            }
        }
        self.topology_changes.push(change);
        self.topology_changes.sort_by(topology_change_order);
        Ok(())
    }

    /// Applies queued topology changes at the current scheduler boundary.
    ///
    /// This is the topology-only portion of the authoritative quantum boundary.
    /// Callers that already own a checked event-log boundary can use it after
    /// deterministic trigger actions enqueue partition or latency
    /// topology changes, without also running PICK/RUN/RESOLVE for a synthetic
    /// scheduler quantum.
    ///
    /// # Errors
    ///
    /// Returns the errors documented by the scheduler topology boundary,
    /// including topology activations armed in the past or inconsistent
    /// activation rendezvous state.
    pub fn apply_queued_topology_changes_at_boundary(&mut self) -> Result<bool, SchedulerError> {
        self.apply_topology_changes_at_boundary()
    }

    pub(in crate::scheduler) fn apply_topology_changes_at_boundary(
        &mut self,
    ) -> Result<bool, SchedulerError> {
        if self.topology_changes.is_empty() {
            return Ok(false);
        }

        let mut changes = std::mem::take(&mut self.topology_changes);
        changes.sort_by(topology_change_order);
        let mut deferred = Vec::new();
        let mut applied = false;

        let frontier = SimInstant {
            ticks: self.frontier.ticks,
        };
        for change in changes {
            if let Some(activation_time) = change.activation_time {
                // Keep boundary admission fail-closed even though current enqueue
                // paths reject a change armed in the past. This guards decoded or
                // otherwise reconstructed scheduler state before applying it.
                if activation_time < frontier {
                    return Err(SchedulerError::TopologyActivationInPast {
                        at: activation_time.ticks,
                        frontier: frontier.ticks,
                    });
                }
                if !self.topology_activation_ready(activation_time)? {
                    deferred.push(change);
                    continue;
                }
            }

            let SchedulerTopologyChange {
                sequence,
                trigger,
                activation_time,
                effect,
            } = change;
            if let Some(activation_time) = activation_time {
                self.record_rendezvous(SchedulerRendezvousPurpose::TopologySwap, activation_time)?;
            }
            let formal_effect = self
                .formal_sink
                .is_enabled(crate::formal_trace::TraceChannel::NET_FRAMES)
                .then(|| effect.clone());
            let graph = match effect {
                SchedulerTopologyChangeEffect::ReplaceEffectiveEdges(effective_edges) => {
                    SchedulerLookaheadGraph::from_edges(effective_edges)
                }
                SchedulerTopologyChangeEffect::RemoveEffectiveEdges(endpoints) => {
                    self.effective_topology.remove_effective_edges(endpoints)
                }
                SchedulerTopologyChangeEffect::UpdateEffectiveEdges(updated_edges) => self
                    .effective_topology
                    .update_effective_edges(updated_edges),
                SchedulerTopologyChangeEffect::RestoreEffectiveEdges(restored_edges) => self
                    .effective_topology
                    .restore_effective_edges(restored_edges),
            };
            let mut updates = Vec::with_capacity(self.nodes.len());
            for node in &mut self.nodes {
                let previous_lookahead = node.network_lookahead;
                let recomputed_lookahead = graph.lookahead(&node.id);
                node.network_lookahead = recomputed_lookahead;
                updates.push(SchedulerTopologyLookaheadUpdate {
                    node: node.id.clone(),
                    previous_lookahead,
                    recomputed_lookahead,
                });
            }

            self.effective_topology = graph;
            self.topology_epoch = self.topology_epoch.checked_add(1).ok_or_else(|| {
                SchedulerError::BoundaryViolation {
                    message: String::from("scheduler topology epoch overflow"),
                }
            })?;
            let epoch = self.topology_epoch;
            self.topology_change_applications
                .push(SchedulerTopologyChangeApplication {
                    topology_epoch: epoch,
                    sequence,
                    trigger,
                    activation_time,
                    updates,
                });
            self.formal_sink
                .emit(crate::formal_trace::TraceChannel::NET_FRAMES, || {
                    let edges = self.effective_topology.edges();
                    let active_routes = edges
                        .iter()
                        .filter(|edge| edge.from != edge.to)
                        .map(SchedulerLookaheadEdge::endpoint)
                        .collect::<BTreeSet<_>>()
                        .len();
                    crate::formal_trace::FormalTraceEvent::TopologyEpochChanged {
                        epoch,
                        link_count: edges.len(),
                        active_routes,
                    }
                });
            if let Some(effect) = formal_effect.as_ref() {
                let change_ticks = activation_time.map_or(self.frontier.ticks, |at| at.ticks);
                self.emit_formal_trace_for_topology_effect(change_ticks, effect);
            }
            applied = true;
        }

        deferred.sort_by(topology_change_order);
        self.topology_changes = deferred;

        Ok(applied)
    }

    pub(in crate::scheduler) fn record_rendezvous(
        &mut self,
        purpose: SchedulerRendezvousPurpose,
        virtual_time: SimInstant,
    ) -> Result<(), SchedulerError> {
        let mut nodes = Vec::new();
        for node in &self.nodes {
            if matches!(
                node.activity,
                SchedulerNodeActivity::Halted | SchedulerNodeActivity::Done
            ) {
                continue;
            }

            let current_time = self.node_current_time(node)?;
            if current_time != virtual_time {
                return Err(SchedulerError::BoundaryViolation {
                    message: format!(
                        "scheduler {:?} rendezvous requires zero skew for {}:{:?}: current={} rendezvous={}",
                        purpose,
                        node.id.node.name,
                        node.id.kind,
                        current_time.ticks,
                        virtual_time.ticks
                    ),
                });
            }
            nodes.push(SchedulerRendezvousNode {
                node: node.id.clone(),
                virtual_time: current_time,
            });
        }

        self.rendezvous_records.push(SchedulerRendezvousRecord {
            sequence: self.rendezvous_records.len() as u64,
            purpose,
            virtual_time,
            nodes,
        });
        Ok(())
    }

    pub(in crate::scheduler) fn actor_state_snapshot(&self) -> SchedulerActorStateSnapshot {
        SchedulerActorStateSnapshot {
            configuration: self.configuration.clone(),
            node_counters: self
                .nodes
                .iter()
                .map(|node| (node.id.clone(), node.counter))
                .collect(),
            pending_event_count: self.pending_events.len(),
            pending_control_count: self.control_inbox.len(),
            decision_rng_cursor: self.decision_rng_cursor.clone(),
            control_applications: self.control_applications.clone(),
            preemption_applications: self.preemption_applications.clone(),
            boundary_yields: self.boundary_yields,
        }
    }

    pub(in crate::scheduler) fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Reports whether the scheduler has reached its virtual-time run ceiling.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when a live node counter or idle wake target
    /// cannot be projected onto the scheduler timeline.
    pub fn reached_time_limit(&self) -> Result<bool, SchedulerError> {
        if self.frontier.ticks >= self.time_limit.ticks {
            return Ok(true);
        }
        let mut saw_time_limited_state = false;

        for node in &self.nodes {
            let has_finite_projection = match self.effective_node_activity(node) {
                SchedulerNodeActivity::Runnable => true,
                SchedulerNodeActivity::Idle => self.idle_wake_time(node)?.is_some(),
                SchedulerNodeActivity::Halted | SchedulerNodeActivity::Done => false,
            };
            if has_finite_projection {
                saw_time_limited_state = true;
                let current_time = self.node_current_time(node)?;
                if current_time < self.time_limit {
                    return Ok(false);
                }
            }
        }

        Ok(saw_time_limited_state)
    }

    pub(in crate::scheduler) fn exhausted_quantum_budget(&self) -> bool {
        self.quanta >= self.quantum_budget
    }
}
