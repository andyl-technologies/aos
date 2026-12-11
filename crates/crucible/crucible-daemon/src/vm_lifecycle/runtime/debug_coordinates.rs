//! Debug runtime boundary sampling, graph-runtime binding, and coordinate resolution.

use super::debug_reposition::align_production_debug_target_icount;
use super::*;

impl ProductionVmLifecycleLoop {
    pub(in crate::vm_lifecycle) fn capture_debug_runtime_evidence(
        &mut self,
    ) -> Result<(), SchedulerError> {
        if self.inputs.config.debug.is_none() {
            return Ok(());
        }
        let nodes = self
            .inputs
            .source
            .world()
            .vm_nodes()
            .iter()
            .map(|vm| vm.id.clone())
            .collect::<Vec<_>>();
        let mut node_icounts = BTreeMap::new();
        let mut node_times = BTreeMap::new();
        // A later node's clock error must not hide an earlier fingerprint error.
        // Sample the valid prefix before reporting its first metadata failure.
        let mut sampled_nodes = Vec::with_capacity(nodes.len());
        let mut first_metadata_error = None;
        for node in &nodes {
            let now = match self.authority.inner.backend().node_now(node) {
                Ok(now) => now,
                Err(error) => {
                    first_metadata_error = Some(SchedulerError::Backend(error));
                    break;
                }
            };
            let scheduler_time = match self
                .authority
                .inner
                .loop_impl()
                .scheduler_time_for_node(node)
            {
                Ok(time) => time,
                Err(error) => {
                    first_metadata_error = Some(error);
                    break;
                }
            };
            if let Err(error) = self
                .authority
                .inner
                .backend()
                .validate_fingerprint_node(node)
            {
                first_metadata_error = Some(SchedulerError::Backend(error));
                break;
            }

            node_icounts.insert(node.clone(), Icount { retired: now.ticks });
            node_times.insert(node.clone(), scheduler_time);
            sampled_nodes.push(node.clone());
        }
        let maximum_host_workers = sampled_nodes
            .len()
            .min(self.inputs.config.maximum_host_workers)
            .max(1);
        let fingerprints = self
            .authority
            .inner
            .backend_mut()
            .fingerprints_at_boundary(&sampled_nodes, maximum_host_workers)?;
        if let Some(error) = first_metadata_error {
            return Err(error);
        }
        let evidence = ProductionVmDebugRuntimeEvidence {
            configuration: self.authority.inner.loop_impl().configuration().id(),
            event_log: self.authority.inner.loop_impl().event_log_offset(),
            scheduler: self
                .authority
                .inner
                .loop_impl()
                .materialized_scheduler_state(),
            node_icounts,
            node_times,
            fingerprints,
            graph_runtimes: Vec::new(),
            runtime: None,
        };
        if self
            .caches
            .debug_runtime_evidence
            .last()
            .is_none_or(|last| !last.same_sample(&evidence))
        {
            self.caches.debug_runtime_evidence.push(evidence);
        }
        Ok(())
    }

    pub(in crate::vm_lifecycle) fn bind_latest_debug_runtime_evidence(
        &mut self,
        configuration: &Configuration,
        runtime: &RuntimeState,
    ) -> Result<RuntimeState, SchedulerError> {
        if self.inputs.config.debug.is_none() {
            return Ok(runtime.clone());
        }
        let reduced = crucible_engine::reduce(&configuration.def, &configuration.schedule)
            .map_err(|error| SchedulerError::BoundaryViolation {
                message: format!("reduce graph runtime before debugger evidence binding: {error}"),
            })?;
        let latest_index = self
            .caches
            .debug_runtime_evidence
            .len()
            .checked_sub(1)
            .ok_or_else(|| SchedulerError::BoundaryViolation {
                message: String::from(
                    "production debugger runtime has no sampled boundary evidence to bind",
                ),
            })?;
        let evidence = &self.caches.debug_runtime_evidence[latest_index];
        evidence.validate_graph_runtime(configuration.id(), reduced.id, runtime)?;
        let bound_runtime = evidence.bind_graph_runtime(runtime);
        let evidence = &mut self.caches.debug_runtime_evidence[latest_index];
        if !evidence.graph_runtimes.contains(runtime) {
            evidence.graph_runtimes.push(runtime.clone());
        }
        evidence.runtime = Some(bound_runtime.clone());
        Ok(bound_runtime)
    }

    pub(in crate::vm_lifecycle) fn resolve_recorded_debug_runtime_evidence(
        &self,
        runtime: &RuntimeState,
    ) -> Result<RuntimeState, SchedulerError> {
        if self.inputs.config.debug.is_none() {
            return Ok(runtime.clone());
        }
        let evidence = self
            .caches
            .debug_runtime_evidence
            .iter()
            .rev()
            .find(|evidence| evidence.matches_graph_runtime(runtime))
            .ok_or_else(|| SchedulerError::BoundaryViolation {
                message: String::from(
                    "graph debug target has no matching production runtime evidence",
                ),
            })?;
        evidence
            .runtime
            .clone()
            .ok_or_else(|| SchedulerError::BoundaryViolation {
                message: String::from(
                    "production runtime evidence was not bound to graph materialization",
                ),
            })
    }

    pub(in crate::vm_lifecycle) fn resolve_recorded_debug_coordinate_runtime_evidence(
        &self,
        coordinate: &crucible_engine::DebugCoordinate,
        runtime: &RuntimeState,
    ) -> Result<RuntimeState, SchedulerError> {
        let evidence = match coordinate {
            crucible_engine::DebugCoordinate::EventSequence(sequence) => self
                .caches
                .debug_runtime_evidence
                .iter()
                .filter(|evidence| {
                    evidence.matches_graph_runtime(runtime) && evidence.runtime.is_some()
                })
                .find(|evidence| evidence.event_log.events > *sequence),
            crucible_engine::DebugCoordinate::VirtualTime(time) => self
                .caches
                .debug_runtime_evidence
                .iter()
                .rev()
                .filter(|evidence| {
                    evidence.matches_graph_runtime(runtime) && evidence.runtime.is_some()
                })
                .find(|evidence| evidence.scheduler_frontier(*time) <= *time),
            crucible_engine::DebugCoordinate::NodeIcount { node, icount } => self
                .caches
                .debug_runtime_evidence
                .iter()
                .rev()
                .filter(|evidence| {
                    evidence.matches_graph_runtime(runtime) && evidence.runtime.is_some()
                })
                .find(|evidence| {
                    evidence
                        .node_icounts
                        .get(node)
                        .is_some_and(|observed| observed <= icount)
                }),
            crucible_engine::DebugCoordinate::Configuration(_)
            | crucible_engine::DebugCoordinate::Checkpoint(_) => self
                .caches
                .debug_runtime_evidence
                .iter()
                .find(|evidence| evidence.runtime.as_ref() == Some(runtime))
                .or_else(|| {
                    self.caches.debug_runtime_evidence.iter().rev().find(|evidence| {
                        evidence.matches_graph_runtime(runtime) && evidence.runtime.is_some()
                    })
                }),
        }
        .ok_or_else(|| SchedulerError::BoundaryViolation {
            message: format!(
                "debug coordinate {coordinate:?} has no matching production runtime boundary evidence"
            ),
        })?;
        let mut bound =
            evidence
                .runtime
                .clone()
                .ok_or_else(|| SchedulerError::BoundaryViolation {
                    message: String::from(
                        "production coordinate evidence was not bound to graph materialization",
                    ),
                })?;
        if let crucible_engine::DebugCoordinate::NodeIcount { node, icount } = coordinate {
            let exact_match = evidence
                .node_icounts
                .get(node)
                .is_some_and(|observed| observed == icount);
            if !exact_match {
                let aligned = align_production_debug_target_icount(*icount);
                bound.node_icounts.insert(node.clone(), aligned);
            }
        }
        Ok(bound)
    }

    /// Resolves the production scheduler frontier recorded for a debug target.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError::BoundaryViolation`] when the resolved runtime
    /// has no corresponding production evidence sample.
    pub(in crate::vm_lifecycle) fn resolve_recorded_debug_coordinate_frontier(
        &self,
        coordinate: &crucible_engine::DebugCoordinate,
        runtime: &RuntimeState,
        graph_fallback: VirtualTime,
    ) -> Result<VirtualTime, SchedulerError> {
        if let Some(evidence) = self
            .caches
            .debug_runtime_evidence
            .iter()
            .find(|evidence| evidence.runtime.as_ref() == Some(runtime))
        {
            return Ok(evidence.scheduler_frontier(graph_fallback));
        }
        if let crucible_engine::DebugCoordinate::NodeIcount { icount, .. } = coordinate {
            let aligned = align_production_debug_target_icount(*icount);
            return Ok(VirtualTime {
                ticks: aligned.retired,
            });
        }
        Err(SchedulerError::BoundaryViolation {
            message: format!(
                "debug coordinate {coordinate:?} has no matching production frontier evidence"
            ),
        })
    }
}
