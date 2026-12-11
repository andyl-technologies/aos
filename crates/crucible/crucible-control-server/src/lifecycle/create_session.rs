//! Non-blocking session creation preparation and commitment.
//!
//! Launching a production QEMU session is blocking host work. Splitting
//! `CreateSession` into `prepare_create_session`, off-lock `build`, and
//! `commit_create_session` keeps the lifecycle registry mutex free while
//! QEMU boots and preserves `max_sessions` admission via an atomic permit.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crucible_control_api::lifecycle::inline_scenario_form;
use crucible_control_api::{CreateSessionRequest, LifecycleApiError};
use crucible_engine::{
    Configuration, GenesisCheckpoint, NodeId, QuantumLoop, ScenarioDef, ScenarioDefForm, Seed,
    TemporalGraph, WhiteBoxPolicy,
};

use super::SessionLifetimeRetention;

/// Source-aware loop factory returning a loop paired with session-lifetime retention.
///
/// The retention guard stays attached to the live session runtime until the
/// session is destroyed or the control plane shuts down, ensuring per-session
/// host state (such as isolated `run_state_root` directories) is cleaned up
/// after the actor stops and reaps its child processes.
pub type RetainedLifecycleLoopFactory<L> = Arc<
    dyn Fn(
            &ScenarioDef,
            Option<&ScenarioDefForm>,
            Seed,
        ) -> Result<(L, SessionLifetimeRetention), LifecycleApiError>
        + Send
        + Sync,
>;

/// Validated `CreateSession` work item ready to construct its backend off-lock.
pub(crate) struct PendingCreateSession<L, F> {
    pub(super) request: CreateSessionRequest,
    pub(super) scenario: ScenarioDef,
    pub(super) configuration: Configuration,
    pub(super) graph: TemporalGraph,
    pub(super) debug_genesis: Option<GenesisCheckpoint>,
    pub(super) white_box_policies: BTreeMap<NodeId, WhiteBoxPolicy>,
    pub(super) loop_factory: Arc<F>,
    pub(super) retained_loop_factory: Option<RetainedLifecycleLoopFactory<L>>,
    pub(super) permit: CreateSessionPreparationPermit,
}

impl<L, F> PendingCreateSession<L, F>
where
    L: QuantumLoop + Send + 'static,
    F: Fn(&ScenarioDef, Option<&ScenarioDefForm>, Seed) -> Result<L, LifecycleApiError>,
{
    /// Constructs the quantum loop (and optional lifetime retention) without holding the registry lock.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError`] when the configured loop factory rejects
    /// session admission or fails to launch backend resources.
    pub(crate) fn build(self) -> Result<PreparedCreateSession<L>, LifecycleApiError> {
        let scenario_form = inline_scenario_form(&self.request);
        let (loop_instance, retention) = match self.retained_loop_factory.as_ref() {
            Some(factory) => {
                let (loop_instance, retention) =
                    factory(&self.scenario, scenario_form, self.request.seed)?;
                (loop_instance, Some(retention))
            }
            None => {
                let loop_instance =
                    (self.loop_factory)(&self.scenario, scenario_form, self.request.seed)?;
                (loop_instance, None)
            }
        };

        Ok(PreparedCreateSession {
            request: self.request,
            configuration: self.configuration,
            graph: self.graph,
            debug_genesis: self.debug_genesis,
            white_box_policies: self.white_box_policies,
            loop_instance,
            retention,
            _permit: self.permit,
        })
    }
}

/// Constructed session backend awaiting actor startup and registry publication.
pub(crate) struct PreparedCreateSession<L> {
    pub(super) request: CreateSessionRequest,
    pub(super) configuration: Configuration,
    pub(super) graph: TemporalGraph,
    pub(super) debug_genesis: Option<GenesisCheckpoint>,
    pub(super) white_box_policies: BTreeMap<NodeId, WhiteBoxPolicy>,
    pub(super) loop_instance: L,
    pub(super) retention: Option<SessionLifetimeRetention>,
    pub(super) _permit: CreateSessionPreparationPermit,
}

/// Counts one in-flight `CreateSession` preparation against `max_sessions`.
pub(crate) struct CreateSessionPreparationPermit {
    pub(super) active: Arc<AtomicU64>,
}

impl Drop for CreateSessionPreparationPermit {
    fn drop(&mut self) {
        let previous = self.active.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(previous > 0);
    }
}
