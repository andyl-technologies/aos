//! Scheduler advance candidate selection, window subdivision, and preemption planning.

use super::super::*;

impl SingleScheduler {
    pub(in crate::scheduler) fn pick_global_minimum_horizon_node(
        &self,
    ) -> Result<Option<AdvanceCandidate>, SchedulerError> {
        Ok(self.advance_candidates()?.into_iter().next())
    }

    pub(in crate::scheduler) fn advance_candidates(
        &self,
    ) -> Result<Vec<AdvanceCandidate>, SchedulerError> {
        let mut candidates = Vec::new();
        let rendezvous_cap = self.shared_rendezvous_cap()?;
        let topology_activation_cap = self.pending_topology_activation_cap()?;

        for (index, node) in self.nodes.iter().enumerate() {
            if let Some(candidate) =
                self.advance_candidate(index, node, rendezvous_cap, topology_activation_cap)?
            {
                candidates.push(candidate);
            }
        }

        candidates.sort_by(|left, right| {
            left.target_time
                .cmp(&right.target_time)
                .then_with(|| left.key.node.cmp(&right.key.node))
                .then_with(|| left.key.virtual_time.cmp(&right.key.virtual_time))
                .then_with(|| left.index.cmp(&right.index))
        });

        let Some(minimum_target) = candidates.first().map(|candidate| candidate.target_time) else {
            return Ok(candidates);
        };
        let mut minimum_advanceable = Vec::new();
        let mut later = Vec::new();
        for candidate in candidates.iter().cloned() {
            if candidate.target_time == minimum_target {
                if self.candidate_has_representable_advance(&candidate)? {
                    minimum_advanceable.push(candidate);
                }
            } else {
                later.push(candidate);
            }
        }
        if minimum_advanceable.is_empty() {
            // Retain the canonical first blocked candidate so RUN returns its
            // complete conversion diagnostic. A later target cannot bypass an
            // unrepresentable global minimum without violating PICK ordering.
            return Ok(candidates);
        }
        minimum_advanceable.extend(later);

        Ok(minimum_advanceable)
    }

    pub(in crate::scheduler) fn candidate_has_representable_advance(
        &self,
        candidate: &AdvanceCandidate,
    ) -> Result<bool, SchedulerError> {
        let node = &self.nodes[candidate.index];
        let target_counter = match candidate.icount_rounding {
            SchedulerIcountRounding::ConservativeFloor => {
                self.node_counter_for_time_floor(node, candidate.target_time)?
            }
            SchedulerIcountRounding::ExactCeil => {
                self.node_counter_for_time_ceil(node, candidate.target_time)?
            }
        };

        Ok(target_counter > node.counter)
    }

    pub(in crate::scheduler) fn advance_plan_draft(
        &self,
        candidate: &AdvanceCandidate,
    ) -> Result<AdvancePlanDraft, SchedulerError> {
        let selected_index = candidate.index;
        let selected_node = self.nodes[selected_index].id.clone();
        let before = self.nodes[selected_index].counter;
        let selected_runtime_node = &self.nodes[selected_index];
        let target_counter = match candidate.icount_rounding {
            SchedulerIcountRounding::ConservativeFloor => {
                self.node_counter_for_time_floor(selected_runtime_node, candidate.target_time)?
            }
            SchedulerIcountRounding::ExactCeil => {
                self.node_counter_for_time_ceil(selected_runtime_node, candidate.target_time)?
            }
        };
        let current_time = self.node_time_for_counter(selected_runtime_node, before)?;
        let projected_target = self.node_time_for_counter(selected_runtime_node, target_counter)?;
        let ticks_per_counter_tick = NodeCounter { ticks: 1 }.to_virtual().ticks;
        let projection = SchedulerIcountProjection {
            source_counter: before,
            source_time: current_time,
            target_counter,
            target_time: candidate.target_time,
            projected_target_time: projected_target,
            time_mapping: selected_runtime_node.time_mapping,
            ticks_per_counter_tick,
            rounding: candidate.icount_rounding,
        };
        if candidate.icount_rounding == SchedulerIcountRounding::ConservativeFloor
            && projected_target > candidate.target_time
        {
            return Err(scheduler_ceiling_overshoot_error(
                &selected_node,
                "target_at",
                candidate.target_time,
                &projection,
            ));
        }
        if candidate.icount_rounding == SchedulerIcountRounding::ConservativeFloor
            && target_counter == before
            && current_time < candidate.target_time
        {
            return Err(scheduler_unrepresentable_advance_error(
                &selected_node,
                &projection,
            ));
        }
        if projected_target > candidate.target_time {
            if let NetworkLookahead::Finite(duration) = selected_runtime_node.network_lookahead {
                let network_target = current_time + duration;
                if network_target > candidate.target_time && projected_target > network_target {
                    return Err(scheduler_ceiling_overshoot_error(
                        &selected_node,
                        "network_cap_at",
                        network_target,
                        &projection,
                    ));
                }
            }
            if self.time_limit > candidate.target_time && projected_target > self.time_limit {
                return Err(scheduler_ceiling_overshoot_error(
                    &selected_node,
                    "time_limit_at",
                    self.time_limit,
                    &projection,
                ));
            }
            if let Some(cap) = self.shared_rendezvous_cap()?
                && cap > candidate.target_time
                && projected_target > cap
            {
                return Err(scheduler_ceiling_overshoot_error(
                    &selected_node,
                    "rendezvous_at",
                    cap,
                    &projection,
                ));
            }
            if let Some(dependency) =
                unresolved_cross_node_dependencies(&selected_node, &self.pending_events)
                    .into_iter()
                    .find(|dependency| {
                        dependency.virtual_time > candidate.target_time
                            && projected_target > dependency.virtual_time
                    })
            {
                return Err(scheduler_ceiling_overshoot_error(
                    &selected_node,
                    "dependency_at",
                    dependency.virtual_time,
                    &projection,
                ));
            }
            for event in &self.pending_events {
                if event.key.consumer() == &selected_node {
                    let event_time = SimInstant {
                        ticks: event.key.virtual_time().ticks,
                    };
                    if event_time > candidate.target_time && projected_target > event_time {
                        return Err(scheduler_ceiling_overshoot_error(
                            &selected_node,
                            "pending_event_at",
                            event_time,
                            &projection,
                        ));
                    }
                }
            }
        } else if let Some(dependency) = &candidate.conservative_dependency
            && projected_target > dependency.virtual_time
        {
            return Err(scheduler_ceiling_overshoot_error(
                &selected_node,
                "dependency_at",
                dependency.virtual_time,
                &projection,
            ));
        }

        Ok(AdvancePlanDraft {
            index: selected_index,
            node: selected_node,
            before,
            target_counter: target_counter.ticks,
            projected_target_time: projected_target,
            quiescent_horizon: candidate.quiescent_horizon,
        })
    }

    pub(in crate::scheduler) fn advance_candidate(
        &self,
        index: usize,
        node: &RuntimeSchedulerNode,
        rendezvous_cap: Option<SimInstant>,
        topology_activation_cap: Option<SimInstant>,
    ) -> Result<Option<AdvanceCandidate>, SchedulerError> {
        let current_time = self.node_current_time(node)?;
        let EffectiveHorizonProjection::Finite {
            target_time,
            quiescent_horizon,
            conservative_dependency,
            icount_rounding,
        } = self.effective_horizon(node, current_time, rendezvous_cap, topology_activation_cap)?
        else {
            return Ok(None);
        };

        if current_time >= target_time {
            return Ok(None);
        }

        Ok(Some(AdvanceCandidate {
            index,
            key: self.node_timeline_key(node, index as u64)?,
            target_time,
            quiescent_horizon,
            conservative_dependency,
            icount_rounding,
        }))
    }

    pub(in crate::scheduler) fn effective_horizon(
        &self,
        node: &RuntimeSchedulerNode,
        current_time: SimInstant,
        rendezvous_cap: Option<SimInstant>,
        topology_activation_cap: Option<SimInstant>,
    ) -> Result<EffectiveHorizonProjection, SchedulerError> {
        match self.effective_node_activity(node) {
            SchedulerNodeActivity::Runnable => {
                let window = self.advance_window(
                    node,
                    current_time,
                    rendezvous_cap,
                    topology_activation_cap,
                )?;
                Ok(EffectiveHorizonProjection::Finite {
                    target_time: window.target_time,
                    quiescent_horizon: window.quiescent_horizon,
                    conservative_dependency: window.conservative_dependency,
                    icount_rounding: window.icount_rounding,
                })
            }
            SchedulerNodeActivity::Idle => {
                self.idle_advance_candidate(node, rendezvous_cap, topology_activation_cap)
            }
            SchedulerNodeActivity::Halted | SchedulerNodeActivity::Done => {
                Ok(EffectiveHorizonProjection::Infinite)
            }
        }
    }

    pub(in crate::scheduler) fn quantum_step_cap(
        &self,
        current_time: SimInstant,
    ) -> Option<SimInstant> {
        self.max_quantum_ticks
            .filter(|step| *step > 0)
            .map(|step| SimInstant {
                ticks: current_time.ticks.saturating_add(step),
            })
    }

    pub(in crate::scheduler) fn idle_advance_candidate(
        &self,
        node: &RuntimeSchedulerNode,
        rendezvous_cap: Option<SimInstant>,
        topology_activation_cap: Option<SimInstant>,
    ) -> Result<EffectiveHorizonProjection, SchedulerError> {
        let projection = self.effective_clock_for_node(node)?;
        if projection.source != SchedulerEffectiveClockSource::IdleWake {
            if let Some(activation_time) = topology_activation_cap {
                let requested_target = rendezvous_cap.unwrap_or(activation_time);
                let mut target_time = min_instant(requested_target, self.time_limit);
                if let Some(quantum_cap) = self.quantum_step_cap(projection.current_time) {
                    target_time = min_instant(target_time, quantum_cap);
                }
                if projection.current_time < target_time {
                    return Ok(EffectiveHorizonProjection::Finite {
                        target_time,
                        quiescent_horizon: None,
                        conservative_dependency: None,
                        icount_rounding: SchedulerIcountRounding::ConservativeFloor,
                    });
                }
            }
            return Ok(EffectiveHorizonProjection::Infinite);
        }
        let Some(wake_target) = self.idle_wake_target(node)? else {
            return Ok(EffectiveHorizonProjection::Infinite);
        };
        let mut wake_time = wake_target.wake_time;
        let mut icount_rounding = wake_target.icount_rounding;
        wake_time = min_instant(wake_time, self.time_limit);
        if self.time_limit <= wake_target.wake_time {
            icount_rounding = SchedulerIcountRounding::ConservativeFloor;
        }
        if let Some(cap) = rendezvous_cap {
            if cap <= wake_time {
                icount_rounding = SchedulerIcountRounding::ConservativeFloor;
            }
            wake_time = min_instant(wake_time, cap);
        }
        let mut quantum_bounded = false;
        if let Some(quantum_cap) = self.quantum_step_cap(projection.current_time)
            && quantum_cap < wake_time
        {
            wake_time = quantum_cap;
            icount_rounding = SchedulerIcountRounding::ConservativeFloor;
            quantum_bounded = true;
        }

        let native_bounded = self
            .imported_native_boundary(&node.id.node)
            .map(|boundary| self.node_time_for_counter(node, boundary))
            .transpose()?
            .is_some_and(|deadline| deadline == wake_time);
        Ok(EffectiveHorizonProjection::Finite {
            target_time: wake_time,
            quiescent_horizon: (!native_bounded && !quantum_bounded).then_some(wake_time),
            conservative_dependency: None,
            icount_rounding,
        })
    }

    pub(in crate::scheduler) fn effective_clock_for_node(
        &self,
        node: &RuntimeSchedulerNode,
    ) -> Result<SchedulerEffectiveClock, SchedulerError> {
        let current_time = self.node_current_time(node)?;
        let (effective_time, source) = match self.effective_node_activity(node) {
            SchedulerNodeActivity::Idle => match self.idle_wake_time(node)? {
                Some(wake_time) if wake_time > current_time => {
                    (wake_time, SchedulerEffectiveClockSource::IdleWake)
                }
                _ => (current_time, SchedulerEffectiveClockSource::Current),
            },
            SchedulerNodeActivity::Runnable
            | SchedulerNodeActivity::Halted
            | SchedulerNodeActivity::Done => (current_time, SchedulerEffectiveClockSource::Current),
        };

        Ok(SchedulerEffectiveClock {
            node: node.id.clone(),
            current_time,
            effective_time,
            source,
        })
    }

    pub(in crate::scheduler) fn idle_wake_time(
        &self,
        node: &RuntimeSchedulerNode,
    ) -> Result<Option<SimInstant>, SchedulerError> {
        Ok(self.idle_wake_target(node)?.map(|target| target.wake_time))
    }

    pub(in crate::scheduler) fn effective_exact_local_event(
        &self,
        node: &RuntimeSchedulerNode,
    ) -> Result<ExactLocalEvent, SchedulerError> {
        self.effective_exact_local_event_with_trigger(node, self.trigger_wakeup)
    }

    pub(in crate::scheduler) fn effective_exact_local_event_with_trigger(
        &self,
        node: &RuntimeSchedulerNode,
        trigger_deadline: Option<SimInstant>,
    ) -> Result<ExactLocalEvent, SchedulerError> {
        let mut exact_local_event = next_exact_local_event(
            &node.id,
            node.exact_local_event.clone(),
            &self.pending_events,
        )?;
        // Fold the device sub-node's in-flight head into the node's exact horizon:
        // the requester is fast-forwarded EXACTLY to its next device completion,
        // with no conservative slack. The term wins only when it
        // is at or before any timer/pending term already selected.
        if let Some(device_time) = self.device_horizons.get(&node.id.node).copied() {
            let device_event = ExactLocalEvent::IoCompletion {
                virtual_time: device_time,
                sub_node: node.id.clone(),
            };
            match exact_local_event.virtual_time() {
                Some(current) if current <= device_time => {}
                _ => exact_local_event = device_event,
            }
        }
        if let Some(vcpu_deadline) = self.earliest_vcpu_deadline(node) {
            match exact_local_event.virtual_time() {
                Some(current) if current <= vcpu_deadline => {}
                _ => {
                    exact_local_event = ExactLocalEvent::TimerDeadline {
                        virtual_time: vcpu_deadline,
                    };
                }
            }
        }
        if let Some(wakeup) = self.signal_fault_wakeup {
            match exact_local_event.virtual_time() {
                Some(current) if current <= wakeup => {}
                _ => {
                    exact_local_event = ExactLocalEvent::SignalFaultEvaluation {
                        virtual_time: wakeup,
                    };
                }
            }
        }
        if let Some(wakeup) = trigger_deadline {
            match exact_local_event.virtual_time() {
                Some(current) if current <= wakeup => {}
                _ => {
                    exact_local_event = ExactLocalEvent::TriggerEvaluation {
                        virtual_time: wakeup,
                    }
                }
            }
        }
        Ok(exact_local_event)
    }

    pub(in crate::scheduler) fn idle_wake_target(
        &self,
        node: &RuntimeSchedulerNode,
    ) -> Result<Option<IdleWakeTarget>, SchedulerError> {
        let exact_local_event = self.effective_exact_local_event(node)?;
        let mut target = exact_local_event
            .virtual_time()
            .map(|wake_time| IdleWakeTarget {
                wake_time,
                icount_rounding: horizon_source_icount_rounding(exact_local_event_horizon_source(
                    &exact_local_event,
                )),
            });

        for event in &self.pending_events {
            if event.key.consumer() == &node.id {
                let event_time = SimInstant {
                    ticks: event.key.virtual_time().ticks,
                };
                merge_idle_wake_target(
                    &mut target,
                    event_time,
                    SchedulerIcountRounding::ConservativeFloor,
                );
            }
        }

        if let Some(boundary) = self.imported_native_boundary(&node.id.node) {
            merge_idle_wake_target(
                &mut target,
                self.node_time_for_counter(node, boundary)?,
                SchedulerIcountRounding::ConservativeFloor,
            );
        }
        Ok(target)
    }

    pub(in crate::scheduler) fn earliest_vcpu_deadline(
        &self,
        node: &RuntimeSchedulerNode,
    ) -> Option<SimInstant> {
        node.vcpu_idle_states
            .iter()
            .filter_map(|state| state.next_deadline)
            .min()
    }

    pub(in crate::scheduler) fn advance_window(
        &self,
        node: &RuntimeSchedulerNode,
        current_time: SimInstant,
        rendezvous_cap: Option<SimInstant>,
        topology_activation_cap: Option<SimInstant>,
    ) -> Result<AdvanceWindow, SchedulerError> {
        let exact_local_event = self.effective_exact_local_event(node)?;
        let horizon = horizon_from_network_lookahead(
            current_time,
            node.network_lookahead,
            exact_local_event.clone(),
        );
        let finite_horizon = horizon.virtual_time().unwrap_or(self.time_limit);
        let mut icount_rounding = horizon
            .virtual_time()
            .map_or(SchedulerIcountRounding::ConservativeFloor, |_| {
                horizon_source_icount_rounding(horizon.source)
            });
        if let NetworkLookahead::Finite(duration) = node.network_lookahead {
            let network_target = current_time + duration;
            if network_target <= finite_horizon {
                icount_rounding = SchedulerIcountRounding::ConservativeFloor;
            }
        }
        let mut requested_target = min_instant(finite_horizon, self.time_limit);
        if self.time_limit <= finite_horizon {
            icount_rounding = SchedulerIcountRounding::ConservativeFloor;
        }
        if let Some(cap) = rendezvous_cap {
            if cap <= requested_target {
                icount_rounding = SchedulerIcountRounding::ConservativeFloor;
            }
            requested_target = min_instant(requested_target, cap);
        }
        // Native event bounds join the actual mapping before conservative
        // authorization; a later dependency must not block an earlier timer.
        let native_time = self
            .imported_native_boundary(&node.id.node)
            .map(|boundary| self.node_time_for_counter(node, boundary))
            .transpose()?;
        let native_bounded = native_time.is_some_and(|deadline| deadline <= requested_target);
        if let Some(deadline) = native_time.filter(|deadline| *deadline <= requested_target) {
            requested_target = deadline;
            icount_rounding = SchedulerIcountRounding::ConservativeFloor;
        }
        let authorization = authorize_conservative_advance(
            &node.id,
            current_time,
            requested_target,
            &self.pending_events,
        )?;
        let mut target_time = authorization.authorized_target;
        let conservative_dependency = authorization.blocking_dependency;
        if conservative_dependency.is_some() {
            icount_rounding = SchedulerIcountRounding::ConservativeFloor;
        }

        for event in &self.pending_events {
            if event.key.consumer() == &node.id {
                let event_time = SimInstant {
                    ticks: event.key.virtual_time().ticks,
                };
                if event_time > current_time && event_time <= target_time {
                    if event_time < target_time {
                        target_time = event_time;
                    }
                    icount_rounding = SchedulerIcountRounding::ConservativeFloor;
                }
            }
        }

        let mut pipeline_bounded = false;
        if let Some(boundary) = self.imported_pipeline_boundary(&node.id.node) {
            let pipeline_time = self.node_time_for_counter(node, boundary)?;
            if pipeline_time <= target_time {
                target_time = pipeline_time;
                icount_rounding = SchedulerIcountRounding::ConservativeFloor;
                pipeline_bounded = true;
            }
        }

        // Per-RUN step slicing is an authored control bound: it caps both the
        // dispatched window and its semantic RUN ownership without lowering
        // `time_limit` or prematurely parking the node `Idle` at the slice.
        let mut quantum_bounded = false;
        if let Some(quantum_cap) = self.quantum_step_cap(current_time)
            && quantum_cap < target_time
        {
            target_time = quantum_cap;
            icount_rounding = SchedulerIcountRounding::ConservativeFloor;
            quantum_bounded = true;
        }

        // A moving topology lookahead limits this physical wave. It does not
        // replace the original RUN authorization. Every factual local/input
        // deadline and authored control bound still limits semantic ownership.
        let mut semantic_target_time = exact_local_event.virtual_time().unwrap_or(self.time_limit);
        let mut semantic_icount_rounding = if exact_local_event.virtual_time().is_some() {
            horizon_source_icount_rounding(exact_local_event_horizon_source(&exact_local_event))
        } else {
            SchedulerIcountRounding::ConservativeFloor
        };
        if self.time_limit <= semantic_target_time {
            semantic_target_time = self.time_limit;
            semantic_icount_rounding = SchedulerIcountRounding::ConservativeFloor;
        }
        if self.effective_topology.edges().is_empty()
            && let NetworkLookahead::Finite(duration) = node.network_lookahead
        {
            let fixed_target = current_time + duration;
            if fixed_target <= semantic_target_time {
                semantic_target_time = fixed_target;
                semantic_icount_rounding = SchedulerIcountRounding::ConservativeFloor;
            }
        }
        if let Some(cap) = rendezvous_cap
            && cap <= semantic_target_time
        {
            semantic_target_time = cap;
            semantic_icount_rounding = SchedulerIcountRounding::ConservativeFloor;
        }
        if let Some(cap) = topology_activation_cap
            && cap <= semantic_target_time
        {
            semantic_target_time = cap;
            semantic_icount_rounding = SchedulerIcountRounding::ConservativeFloor;
        }
        if let Some(deadline) = native_time.filter(|deadline| *deadline <= semantic_target_time) {
            semantic_target_time = deadline;
            semantic_icount_rounding = SchedulerIcountRounding::ConservativeFloor;
        }
        let semantic_authorization = authorize_conservative_advance(
            &node.id,
            current_time,
            semantic_target_time,
            &self.pending_events,
        )?;
        if semantic_authorization.authorized_target < semantic_target_time {
            semantic_target_time = semantic_authorization.authorized_target;
            semantic_icount_rounding = SchedulerIcountRounding::ConservativeFloor;
        }
        for event in &self.pending_events {
            let event_time = SimInstant {
                ticks: event.key.virtual_time().ticks,
            };
            if event.key.consumer() == &node.id && event_time <= semantic_target_time {
                semantic_target_time = event_time;
                semantic_icount_rounding = SchedulerIcountRounding::ConservativeFloor;
            }
        }
        if let Some(quantum_cap) = self.quantum_step_cap(current_time)
            && quantum_cap < semantic_target_time
        {
            semantic_target_time = quantum_cap;
            semantic_icount_rounding = SchedulerIcountRounding::ConservativeFloor;
        }

        let mut quiescent_horizon = horizon.virtual_time();
        // A node bound by the conservative network-lookahead term *derived from a
        // live effective topology* is held at a *moving* cap (`vt(n) +
        // lookahead(n)`), not a genuine local quiescence point: as the global
        // frontier climbs, that bound climbs with it. Parking such a node `Idle` is
        // the scheduler freeze defect - the only
        // `Idle -> Runnable` re-promotion path (`effective_node_activity`) requires
        // a non-halted or pending-input vCPU, so a network/disk sub-node, or a VM
        // whose vCPUs are all halted with no pending input, would never be re-PICKed
        // and the run would freeze. Only a genuine local stop (an exact-local timer
        // / I/O completion / fault, the same set that
        // `horizon_source_icount_rounding` maps to exact-ceil) is a quiescence
        // point. A node held at the moving network cap keeps no `quiescent_horizon`,
        // so it stays `Runnable` and is re-PICKed for the next interval (iterative
        // conservative-PDES advance).
        //
        // The gate on a non-empty `effective_topology` mirrors the synthetic-
        // liveness exemption: when no live edge set is installed, the per-node
        // `network_lookahead` is a pre-supplied fixed parking point rather than a
        // frontier-tracking CMB bound, so the fixed-cap idle-on-reach behavior is
        // retained.
        let network_bounded = !self.effective_topology.edges().is_empty()
            && horizon.source == SchedulerHorizonSource::NetworkLookahead;
        if network_bounded || pipeline_bounded || native_bounded || quantum_bounded {
            quiescent_horizon = None;
        }
        if let (Some(horizon_time), Some(activation_time)) =
            (quiescent_horizon, topology_activation_cap)
            && current_time < activation_time
            && horizon_time < activation_time
        {
            quiescent_horizon = None;
        }

        Ok(AdvanceWindow {
            target_time,
            semantic_target_time,
            semantic_icount_rounding,
            quiescent_horizon,
            conservative_dependency,
            icount_rounding,
        })
    }

    pub(in crate::scheduler) fn publish_run_ceiling(
        &mut self,
        node: SchedulerNodeId,
        current_icount: NodeCounter,
        max_advance_icount: u64,
        target_time: SimInstant,
    ) -> Result<SchedulerRunCeilingPublication, SchedulerError> {
        if max_advance_icount < current_icount.ticks {
            return Err(SchedulerError::BoundaryViolation {
                message: format!(
                    "RUN max-advance ceiling for {}:{:?} is before current icount: current={} ceiling={}",
                    node.node.name, node.kind, current_icount.ticks, max_advance_icount
                ),
            });
        }

        let sequence = u64::try_from(self.ceiling_publications.len()).map_err(|_| {
            SchedulerError::BoundaryViolation {
                message: String::from("RUN publication table exceeds its sequence width"),
            }
        })?;
        // A publication also mints its one-based admission revision. Refuse
        // exhaustion before publishing any planner state.
        let _revision =
            sequence
                .checked_add(1)
                .ok_or_else(|| SchedulerError::BoundaryViolation {
                    message: String::from("RUN publication revision is exhausted"),
                })?;
        let publication = SchedulerRunCeilingPublication {
            sequence,
            quantum: self.quanta,
            node,
            current_icount,
            max_advance_icount,
            target_time,
        };
        self.ceiling_publications.push(publication.clone());
        Ok(publication)
    }

    pub(in crate::scheduler) fn planned_run_subdivision(
        &self,
        node: &SchedulerNodeId,
        current_icount: NodeCounter,
        max_advance_icount: u64,
    ) -> Result<Option<PlannedRunSubdivision>, SchedulerError> {
        let Some(policy) = self
            .run_subdivision_policies
            .iter()
            .find(|policy| &policy.node == node)
        else {
            return Ok(None);
        };
        let slices = scheduler_rr_run_subdivision(
            current_icount,
            max_advance_icount,
            policy.vcpu_count,
            policy.rr_switch_quantum,
        )?;

        Ok(Some(PlannedRunSubdivision {
            policy: policy.clone(),
            slices,
        }))
    }

    pub(in crate::scheduler) fn record_run_subdivision(
        &mut self,
        planned: PlannedRunSubdivision,
        ceiling: SchedulerRunCeilingPublication,
    ) {
        self.run_subdivision_records
            .push(SchedulerRunSubdivisionRecord {
                sequence: self.run_subdivision_records.len() as u64,
                quantum: ceiling.quantum,
                policy: planned.policy,
                ceiling,
                slices: planned.slices,
            });
    }

    pub(in crate::scheduler) fn planned_preemptions_for_run(
        &self,
        node: &SchedulerNodeId,
        current_icount: NodeCounter,
        ceiling: &SchedulerRunCeilingPublication,
    ) -> Result<Vec<PlannedPreemptionApplication>, SchedulerError> {
        self.planned_preemptions_for_authorized_run(
            node,
            current_icount,
            ceiling,
            ceiling.max_advance_icount,
        )
    }

    /// Keeps commands beyond an artificial catch-up cap pending within their natural RUN.
    pub(in crate::scheduler) fn planned_preemptions_for_authorized_run(
        &self,
        node: &SchedulerNodeId,
        current_icount: NodeCounter,
        ceiling: &SchedulerRunCeilingPublication,
        authorized_horizon: u64,
    ) -> Result<Vec<PlannedPreemptionApplication>, SchedulerError> {
        let Some(runtime_node) = self.nodes.iter().find(|runtime| &runtime.id == node) else {
            return Err(SchedulerError::BoundaryViolation {
                message: format!(
                    "preemption targets missing scheduler node: {}:{:?}",
                    node.node.name, node.kind
                ),
            });
        };
        let deadline_tick = SimInstant {
            ticks: current_icount.ticks,
        };
        let horizon_tick = SimInstant {
            ticks: ceiling.max_advance_icount,
        };
        let mut decisions = self
            .preemption_requests
            .iter()
            .filter(|decision| decision.node == node.node && node.kind == SchedulingNodeKind::Vm)
            .cloned()
            .collect::<Vec<_>>();
        decisions.sort_by(preemption_decision_order);
        if decisions.len() > 1 {
            return Err(SchedulerError::BoundaryViolation {
                message: format!(
                    "multiple explorer preemptions for one RUN are not supported: node={} count={}",
                    node.node.name,
                    decisions.len()
                ),
            });
        }

        let mut planned = Vec::with_capacity(decisions.len());
        for decision in decisions {
            if decision.at < deadline_tick || decision.at.ticks > authorized_horizon {
                return Err(SchedulerError::BoundaryViolation {
                    message: format!(
                        "explorer preemption for {} outside authorized window: at={} deadline={} horizon={} ceiling={}",
                        decision.node.name,
                        decision.at.ticks,
                        deadline_tick.ticks,
                        authorized_horizon,
                        ceiling.max_advance_icount
                    ),
                });
            }
            if decision.at > horizon_tick {
                continue;
            }
            let virtual_time = self.node_time_for_counter(
                runtime_node,
                NodeCounter {
                    ticks: decision.at.ticks,
                },
            )?;
            planned.push(PlannedPreemptionApplication {
                node: node.clone(),
                decision,
                virtual_time,
                deadline_tick,
                horizon_tick,
                ceiling: ceiling.clone(),
            });
        }

        Ok(planned)
    }

    pub(in crate::scheduler) fn commit_preemption_applications(
        &mut self,
        planned: Vec<PlannedPreemptionApplication>,
    ) {
        for planned in planned {
            if let Some(index) = self
                .preemption_requests
                .iter()
                .position(|decision| decision == &planned.decision)
            {
                self.preemption_requests.remove(index);
            }
            self.preemption_applications
                .push(SchedulerPreemptionApplication {
                    sequence: self.preemption_applications.len() as u64,
                    quantum: planned.ceiling.quantum,
                    node: planned.node,
                    decision: planned.decision,
                    virtual_time: planned.virtual_time,
                    deadline_tick: planned.deadline_tick,
                    horizon_tick: planned.horizon_tick,
                    ceiling: planned.ceiling,
                });
        }
    }

    pub(in crate::scheduler) fn topology_activation_ready(
        &self,
        activation_time: SimInstant,
    ) -> Result<bool, SchedulerError> {
        if self.frontier.ticks < activation_time.ticks {
            return Ok(false);
        }
        for node in &self.nodes {
            if matches!(
                node.activity,
                SchedulerNodeActivity::Halted | SchedulerNodeActivity::Done
            ) {
                continue;
            }

            let current_time = self.node_current_time(node)?;
            if current_time > activation_time {
                return Err(SchedulerError::BoundaryViolation {
                    message: format!(
                        "topology activation rendezvous missed exact virtual time for {}:{:?}: current={} activation={}",
                        node.id.node.name, node.id.kind, current_time.ticks, activation_time.ticks
                    ),
                });
            }
            if current_time < activation_time {
                return Ok(false);
            }
        }

        Ok(true)
    }

    pub(in crate::scheduler) fn pending_topology_activation_cap(
        &self,
    ) -> Result<Option<SimInstant>, SchedulerError> {
        let mut cap = None;

        for change in &self.topology_changes {
            let Some(activation_time) = change.activation_time else {
                continue;
            };
            if self.topology_activation_ready(activation_time)? {
                continue;
            }

            cap = Some(match cap {
                Some(current) => min_instant(current, activation_time),
                None => activation_time,
            });
        }

        Ok(cap)
    }

    pub(in crate::scheduler) fn shared_rendezvous_cap(
        &self,
    ) -> Result<Option<SimInstant>, SchedulerError> {
        let fixed_cap = rendezvous_cap_for(
            SimInstant {
                ticks: self.frontier.ticks,
            },
            self.rendezvous,
        )?;
        let topology_cap = self.pending_topology_activation_cap()?;
        Ok([
            fixed_cap,
            topology_cap,
            self.branch_frontier_cap,
            self.attempt_stop_frontier_cap,
        ]
        .into_iter()
        .flatten()
        .min())
    }
}
