//! Completes deferred production evidence after a live-network choice resolves.

use super::*;

impl ProductionVmLifecycleLoop {
    pub(in crate::vm_lifecycle) fn finish_quantum_after_backend(
        &mut self,
        mut outcome: QuantumOutcome,
        prefix: PendingLiveNetworkPrefix,
    ) -> Result<QuantumOutcome, SchedulerError> {
        let held_stop = self.authority.inner.held_host_stop_witness();
        if let Some(witness) = &held_stop {
            self.authority.inner.validate_held_host_stop(witness)?;
        }
        let PendingLiveNetworkPrefix {
            decisions,
            appends,
            discoveries,
            signal_fault_frontier_start,
            quantum_start_frontier,
        } = prefix;
        let observations = Arc::clone(&self.transients.storage_fault_observations);
        let mut queued = observations
            .lock()
            .map_err(|_| SchedulerError::BoundaryViolation {
                message: String::from("production fault observation journal lock is poisoned"),
            })?;
        let prefix_at = self
            .authority
            .inner
            .loop_impl()
            .condition_event_log_prefix()
            .point()
            .at();
        let storage_observations = queued.drain_ready(prefix_at.ticks);
        let io_completions = queued.drain_ready_io_completions(outcome.frontier);
        drop(queued);
        if !storage_observations.is_empty() {
            let append = self
                .authority
                .inner
                .loop_impl_mut()
                .append_fault_observations(storage_observations)?;
            merge_event_log_append(&mut outcome, append);
        }
        if !io_completions.is_empty() {
            // Keep black-box I/O completion timestamps bounded by the
            // conservative frontier while preserving a monotonic closing
            // evaluation boundary when a leading sibling is ahead of frontier.
            let boundary_at = outcome.frontier.max(
                self.authority
                    .inner
                    .loop_impl()
                    .condition_event_log_prefix()
                    .point()
                    .at(),
            );
            let append = self
                .authority
                .inner
                .loop_impl_mut()
                .append_observations_at_boundary(
                    io_completions,
                    boundary_at,
                    crucible_engine::SchedulerEvaluationBoundaryKind::Quantum,
                )?;
            merge_event_log_append(&mut outcome, append);
        }

        let pending_search_choices = self
            .arena
            .fault_runtime
            .lock()
            .map_err(|_| SchedulerError::BoundaryViolation {
                message: String::from("production fault runtime lock is poisoned"),
            })?
            .drain_search_choices();
        self.authority
            .inner
            .loop_impl_mut()
            .record_pending_signal_fault_search_frontiers(pending_search_choices)?;
        if !decisions.is_empty() {
            let mut prefix_decisions = decisions;
            prefix_decisions.extend(std::mem::take(&mut outcome.decisions));
            outcome.decisions = prefix_decisions;
        }
        if !discoveries.is_empty() {
            let mut prefix_discoveries = discoveries;
            prefix_discoveries.extend(std::mem::take(&mut outcome.discovered_choices));
            outcome.discovered_choices = prefix_discoveries;
        }
        prepend_event_log_appends(&mut outcome, appends);
        for append in self.settle_trigger_graph()? {
            merge_event_log_append(&mut outcome, append);
        }
        self.append_live_signal_fault_campaign_discoveries(
            signal_fault_frontier_start,
            quantum_start_frontier,
            &mut outcome,
        )?;
        if let Some(storage_choice) = self.live_storage_preselection()
            && !outcome
                .discovered_choices
                .contains(&storage_choice.discovery)
        {
            outcome.discovered_choices.push(storage_choice.discovery);
        }
        if let Some(witness) = held_stop {
            self.authority
                .inner
                .refresh_held_host_stop_prefix_after_transition(&witness)?;
        }
        self.capture_debug_runtime_evidence()?;
        Ok(outcome)
    }
}
