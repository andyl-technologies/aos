//! Read-only activation journal queries: removal policy, installation reuse,
//! and authorized invocation reconstruction.

use std::collections::BTreeMap;

use anyhow::{Result, ensure};
use aos_core::json;
use aos_module_format::graph::{CheckedModuleGraph, Effect, Lifetime};

use super::super::{Action, ExecutionPolicy, Invocation, PreviousState};
use super::State;

impl State {
    pub(super) fn expected_apply_invocation(
        &self,
        graph: &CheckedModuleGraph,
        id: &str,
    ) -> Result<Invocation> {
        let next = graph.graph().order.iter().find(|candidate| {
            !self.deferred.contains(*candidate)
                && !self.transaction_results.contains_key(*candidate)
        });
        ensure!(
            next.map(String::as_str) == Some(id),
            "dispatch violates graph order"
        );
        self.application(id)
    }

    pub(super) fn expected_remove_invocation(
        &self,
        graph: &CheckedModuleGraph,
        id: &str,
    ) -> Result<Invocation> {
        let retained = self
            .retained
            .get(id)
            .ok_or_else(|| anyhow::anyhow!("teardown of unknown state"))?;
        let absent = !graph.graph().nodes.contains_key(id);
        let temporary = retained.invocation.effect.lifetime == Lifetime::Transaction;
        ensure!(
            (absent
                && self.removal_allowed(&retained.invocation.effect)
                && (retained.invocation.effect.lifetime != Lifetime::Persistent
                    || self.retire.iter().any(|entry| entry == id)))
                || (temporary
                    && self.removal_allowed(&retained.invocation.effect)
                    && self.transaction_results.len() == graph.graph().nodes.len()),
            "teardown is not authorized by the active transaction"
        );
        let mut expected = retained.invocation.clone();
        expected.action = Action::Remove;
        expected.previous = None;
        Ok(expected)
    }

    /// Returns whether `effect` may be removed under the active execution policy.
    pub fn removal_allowed(&self, effect: &Effect) -> bool {
        if self.policy == ExecutionPolicy::Complete {
            return true;
        }
        // Preserve the original graph's lifecycle requirement even when a
        // transaction-scoped prerequisite has already been released.
        effect.phase != aos_module_format::graph::ExecutionPhase::Startup
            && !aos_module_format::graph::identity_key(&effect.identity)
                .is_ok_and(|id| self.startup_established.contains(&id))
    }

    /// Returns whether effect `id` can reuse its prior installation-phase result.
    ///
    /// # Errors
    ///
    /// Returns an error if reconstructing the authorized invocation for `id` fails.
    pub fn can_reuse_installation(&self, id: &str) -> Result<bool> {
        if self.policy != ExecutionPolicy::Complete
            || self.completed_policy != ExecutionPolicy::Installation
        {
            return Ok(false);
        }
        let Some(previous) = self.retained.get(id) else {
            return Ok(false);
        };
        if previous.invocation.effect.lifetime != Lifetime::Transaction
            || previous.invocation.effect.phase
                != aos_module_format::graph::ExecutionPhase::Installation
            || self.completed_deferred.contains(id)
        {
            return Ok(false);
        }
        let invocation = self.application(id)?;
        Ok(previous.invocation.revision == invocation.revision
            && previous.invocation.effect == invocation.effect
            && self
                .completed
                .as_ref()
                .is_some_and(|(_, _, outputs)| outputs.get(id) == Some(&previous.outputs)))
    }

    /// Reconstructs the only application authorized by the active graph.
    ///
    /// # Errors
    ///
    /// Returns an error when no graph is active, `id` is not in the graph,
    /// deferred input resolution fails, or revision serialization fails.
    pub fn application(&self, id: &str) -> Result<Invocation> {
        let graph = self
            .active
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("no active graph"))?;
        let effect = graph
            .graph()
            .nodes
            .get(id)
            .ok_or_else(|| anyhow::anyhow!("unknown effect"))?;
        // The checked graph's dependency set contains every deferred reference.
        // Project only those outputs, preserving fresh transaction precedence,
        // rather than cloning the growing retained inventory for each dispatch.
        let results: BTreeMap<_, _> = effect
            .dependencies
            .iter()
            .filter_map(|id| {
                self.transaction_results
                    .get(id)
                    .or_else(|| self.retained.get(id).map(|state| &state.outputs))
                    .map(|outputs| (id.clone(), outputs.clone()))
            })
            .collect();
        let input = effect.resolve_input(&results)?;
        let revision =
            aos_core::Sha256Digest::of_bytes(json::to_vec(&(effect.revision.as_str(), &input))?)
                .hex();
        let previous = self.retained.get(id).map(|state| PreviousState {
            effect: state.invocation.effect.clone(),
            input: state.invocation.input.clone(),
            outputs: state.outputs.clone(),
            revision: state.invocation.revision.clone(),
        });
        Ok(Invocation {
            id: id.to_owned(),
            effect: effect.clone(),
            input,
            revision,
            action: Action::Apply,
            previous,
        })
    }
}
