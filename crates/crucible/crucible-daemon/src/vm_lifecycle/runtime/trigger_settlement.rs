//! Trigger-graph settlement, genesis entrypoints, and terminal-stop readiness.

use super::*;

impl ProductionVmLifecycleLoop {
    // Terminal firings already live in the checkpointed trigger state, so a
    // restored lifecycle can recover the settlement point without new state.
    fn terminal_settlement_target(&self) -> Option<VirtualTime> {
        self.arena.terminal_verdict.as_ref()?;

        self.caches
            .trigger_graph
            .events()
            .iter()
            .filter_map(|event| {
                let mut passed = false;
                let mut violations = Vec::new();
                collect_terminal_actions(&event.action, &mut passed, &mut violations);
                (passed || !violations.is_empty())
                    .then(|| self.arena.trigger_state.last_firing(&event.id))
                    .flatten()
            })
            .max()
    }

    pub(in crate::vm_lifecycle) fn terminal_stop_ready(&self) -> bool {
        self.arena.terminal_verdict.is_some()
            && self
                .terminal_settlement_target()
                .is_some_and(|at| self.authority.inner.loop_impl().frontier() >= at)
    }

    /// Clears the non-canonical trigger-settlement skip cache.
    pub(in crate::vm_lifecycle) fn invalidate_settled_trigger_graph_cache(&mut self) {
        self.caches.last_settled_trigger_key = None;
    }

    fn matches_settled_trigger_graph_key(
        &self,
        key: &run_state::SettledTriggerGraphKey,
    ) -> Result<bool, SchedulerError> {
        let scheduler = self.authority.inner.loop_impl();
        if key.frontier != scheduler.frontier()
            || key.event_log_offset != scheduler.event_log_offset()
            || key.terminal_verdict_present != self.arena.terminal_verdict.is_some()
            || key.trigger_wakeup != scheduler.trigger_wakeup()
            || key.armed_timers != scheduler.trigger_actions().armed_timers
        {
            return Ok(false);
        }
        Ok(key.quiescence == scheduler.quiescence()?)
    }

    fn capture_settled_trigger_graph_key(
        &self,
    ) -> Result<run_state::SettledTriggerGraphKey, SchedulerError> {
        let scheduler = self.authority.inner.loop_impl();
        Ok(run_state::SettledTriggerGraphKey {
            frontier: scheduler.frontier(),
            event_log_offset: scheduler.event_log_offset(),
            armed_timers: scheduler.trigger_actions().armed_timers.clone(),
            quiescence: scheduler.quiescence()?,
            terminal_verdict_present: self.arena.terminal_verdict.is_some(),
            trigger_wakeup: scheduler.trigger_wakeup(),
        })
    }

    /// Fires authored entrypoints before any record leaves the genesis prefix.
    pub(in crate::vm_lifecycle) fn settle_genesis_entrypoints(
        &mut self,
    ) -> Result<Option<SchedulerEventLogAppend>, SchedulerError> {
        if !self.arena.initial_lifecycle_observations_pending {
            return Ok(None);
        }
        self.invalidate_settled_trigger_graph_cache();
        // Initial node-state and fault observations turn the prefix into an
        // event boundary. Entrypoints must run first; conditional events still
        // wait for the ordinary pass over those initial observations.
        let entrypoints = EventGraph::new_for_world(
            self.caches
                .trigger_graph
                .events()
                .iter()
                .filter(|event| event.trigger.is_none())
                .cloned()
                .collect(),
            &self.inputs.trigger_world,
        )
        .map_err(|error| SchedulerError::BoundaryViolation {
            message: format!("isolate initial trigger entrypoints: {error}"),
        })?;
        if entrypoints.events().is_empty() {
            return Ok(None);
        }
        let scheduler = self.authority.inner.loop_impl();
        let prefix = scheduler.condition_event_log_prefix();
        if prefix.point().kind() != crucible_engine::EventEvaluationKind::Genesis {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from("initial trigger entrypoints lost their genesis boundary"),
            });
        }
        let mut pass = ConditionEvaluationPass::from_log_prefix_ref(prefix, no_named_trigger_leaf)
            .with_timer_fires(scheduler.trigger_actions().armed_timers.clone())
            .with_scheduler_quiescence(scheduler.quiescence()?)
            .with_world_white_box_policies(&self.inputs.trigger_world);
        let firings = pass.evaluate_event_graph(&entrypoints, &mut self.arena.trigger_state);
        if firings.is_empty() {
            return Ok(None);
        }
        merge_terminal_verdict(&mut self.arena.terminal_verdict, &firings);
        let append = self
            .authority
            .inner
            .loop_impl_mut()
            .apply_trigger_firings(&firings)?;
        self.authority
            .inner
            .loop_impl_mut()
            .apply_queued_topology_changes_at_boundary()?;
        Ok(Some(append))
    }

    pub(in crate::vm_lifecycle) fn settle_trigger_graph(
        &mut self,
    ) -> Result<Vec<SchedulerEventLogAppend>, SchedulerError> {
        if !self.arena.initial_lifecycle_observations_pending
            && let Some(key) = self.caches.last_settled_trigger_key.as_ref()
            && self.matches_settled_trigger_graph_key(key)?
        {
            return Ok(Vec::new());
        }
        self.caches.last_settled_trigger_key = None;
        #[cfg(test)]
        {
            self.caches.trigger_settle_evaluations =
                self.caches.trigger_settle_evaluations.saturating_add(1);
        }

        let mut appends = Vec::new();
        if self.arena.initial_lifecycle_observations_pending {
            let at = self.authority.inner.loop_impl().frontier();
            let initial_events = initial_node_state_events(&self.inputs.source, at);
            appends.push(
                self.authority
                    .inner
                    .loop_impl_mut()
                    .append_observable_events(initial_events)?,
            );
            self.arena.initial_lifecycle_observations_pending = false;
        }
        let max_batches = self.inputs.config.max_trigger_settle_batches;
        for _ in 0..max_batches {
            // Rebuild this derived horizon from restored/settled authority before
            // quiescence evaluation. In particular, a consumed deadline must not
            // remain a stale blocker, and a newly armed timer must cap the next RUN.
            let scheduler = self.authority.inner.loop_impl();
            let (wakeup, activation) = if self.arena.terminal_verdict.is_some() {
                let target = self.terminal_settlement_target().ok_or_else(|| {
                    SchedulerError::BoundaryViolation {
                        message: String::from(
                            "terminal verdict has no checkpointed trigger firing",
                        ),
                    }
                })?;
                let wakeup = (target > scheduler.frontier()).then_some(target);
                // A terminal pulse from a leading node is observable before the
                // shared frontier reaches it. Keep the scheduler capped at that
                // point until earlier network outputs are committed.
                (wakeup, None)
            } else {
                let wakeup = self.arena.trigger_state.next_evaluation_deadline(
                    &self.caches.trigger_graph,
                    &scheduler.trigger_actions().armed_timers,
                    scheduler.frontier(),
                )?;
                let activation = self.arena.trigger_state.next_activation_deadline(
                    &self.caches.trigger_graph,
                    &scheduler.trigger_actions().armed_timers,
                    scheduler.frontier(),
                )?;
                (wakeup, activation)
            };
            self.authority
                .inner
                .loop_impl_mut()
                .set_trigger_wakeup(wakeup, activation)?;
            if self.arena.terminal_verdict.is_some() {
                let assertion_outcomes = self.arena.assertion_evaluator.observe_prefix(
                    self.authority
                        .inner
                        .loop_impl()
                        .condition_event_log_prefix(),
                    &mut self.caches.assertion_oracle,
                );
                let assertion_events = assertion_outcomes
                    .iter()
                    .filter_map(assertion_state_event_from_outcome)
                    .collect::<Vec<_>>();
                if !assertion_events.is_empty() {
                    appends.push(
                        self.authority
                            .inner
                            .loop_impl_mut()
                            .append_observable_events(assertion_events)?,
                    );
                    continue;
                }
                self.caches.last_settled_trigger_key =
                    Some(self.capture_settled_trigger_graph_key()?);
                return Ok(appends);
            }
            let assertion_outcomes = self.arena.assertion_evaluator.observe_prefix(
                self.authority
                    .inner
                    .loop_impl()
                    .condition_event_log_prefix(),
                &mut self.caches.assertion_oracle,
            );
            let assertion_events = assertion_outcomes
                .iter()
                .filter_map(assertion_state_event_from_outcome)
                .collect::<Vec<_>>();
            let assertions_changed = !assertion_events.is_empty();
            if assertions_changed {
                appends.push(
                    self.authority
                        .inner
                        .loop_impl_mut()
                        .append_observable_events(assertion_events)?,
                );
            }

            let scheduler = self.authority.inner.loop_impl();
            let mut pass = ConditionEvaluationPass::from_log_prefix_ref(
                scheduler.condition_event_log_prefix(),
                no_named_trigger_leaf,
            )
            .with_timer_fires(scheduler.trigger_actions().armed_timers.clone())
            .with_scheduler_quiescence(scheduler.quiescence()?)
            .with_world_white_box_policies(&self.inputs.trigger_world);
            let firings = pass.evaluate_event_graph_at_frontier(
                &self.caches.trigger_graph,
                &mut self.arena.trigger_state,
                scheduler.frontier(),
            );
            if firings.is_empty() && !assertions_changed {
                self.caches.last_settled_trigger_key =
                    Some(self.capture_settled_trigger_graph_key()?);
                return Ok(appends);
            }
            if !firings.is_empty() {
                merge_terminal_verdict(&mut self.arena.terminal_verdict, &firings);
                let append = self
                    .authority
                    .inner
                    .loop_impl_mut()
                    .apply_trigger_firings(&firings)?;
                appends.push(append);
                self.authority
                    .inner
                    .loop_impl_mut()
                    .apply_queued_topology_changes_at_boundary()?;
            }
        }
        Err(SchedulerError::BoundaryViolation {
            message: format!("trigger graph did not settle within {max_batches} batches"),
        })
    }
}
