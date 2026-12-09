//! Live session actor runtime entries, startup/teardown helpers, and genesis baking.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use crucible_control_api::lifecycle::{
    LIFECYCLE_SESSION_STARTUP_MAX_ACTOR_YIELDS, LifecycleApiError, SessionRef, SessionSummary,
};
use crucible_engine::{
    Checkpoint, CheckpointKind, Configuration, ContentHash, EngineError, GenesisCheckpoint,
    ScenarioDef, ScenarioDefForm, TemporalGraph, VirtualTime, bake,
};
use crucible_session::{
    CommandReply, DebugCoordinator, LiveSnapshot, LiveStateKind, SessionCommand, SessionError,
    SessionReproductionLog, SessionRunReport, SessionStateTransitionBus,
};
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinHandle;

use crate::ControlPlaneEventLog;

use super::SessionLifetimeRetention;

pub(super) struct SessionRuntime {
    pub(super) session: SessionRef,
    pub(super) sender: mpsc::Sender<SessionCommand>,
    pub(super) live: Arc<LiveSnapshot>,
    pub(super) event_log: ControlPlaneEventLog,
    pub(super) reproduction_log: SessionReproductionLog,
    pub(super) state_transitions: SessionStateTransitionBus,
    pub(super) debug_access: DebugCoordinator,
    pub(super) debug_operation_gate: Arc<Mutex<()>>,
    pub(super) debug_genesis: Option<GenesisCheckpoint>,
    pub(super) access: SessionAccess,
    // Dropping the runtime releases the owner-provided immutable source guard.
    pub(super) _lifetime_retention: Option<SessionLifetimeRetention>,
    pub(super) actor_task: JoinHandle<Result<SessionRunReport, SessionError>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SessionAccess {
    ReadWrite,
    ReadOnlyDebug,
    WritableDebugBranch { branch: ContentHash },
}

impl SessionAccess {
    pub(super) const fn is_read_only(self) -> bool {
        matches!(self, Self::ReadOnlyDebug)
    }
}

impl SessionRuntime {
    pub(super) fn summary(&self) -> SessionSummary {
        let status = self.live.read();
        SessionSummary {
            session: self.session,
            state: status.state_kind,
            outcome: status.outcome,
            terminal_savepoint: status.terminal_savepoint,
            frontier: status.virtual_time,
            event_log_len: status.event_log_len,
            quanta_stepped: status.quanta_stepped,
        }
    }
}

pub(super) async fn start_runtime(
    runtime: &SessionRuntime,
    start_paused: bool,
    max_actor_yields: u64,
) -> Result<(), LifecycleApiError> {
    send_runtime_command(runtime, SessionCommand::Start).await?;
    wait_for_live_state(runtime, LiveStateKind::Paused, max_actor_yields).await?;
    if !start_paused {
        send_runtime_command(runtime, SessionCommand::Continue).await?;
        wait_for_live_state(runtime, LiveStateKind::Running, max_actor_yields).await?;
    }
    Ok(())
}

async fn send_runtime_command(
    runtime: &SessionRuntime,
    command: SessionCommand,
) -> Result<(), LifecycleApiError> {
    runtime
        .sender
        .send(command)
        .await
        .map_err(|_| LifecycleApiError::CommandChannelClosed {
            session_id: runtime.session.id,
        })
}

async fn wait_for_live_state(
    runtime: &SessionRuntime,
    expected: LiveStateKind,
    max_actor_yields: u64,
) -> Result<(), LifecycleApiError> {
    for _ in 0..max_actor_yields {
        if runtime.live.read().state_kind == expected {
            return Ok(());
        }
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    Err(LifecycleApiError::StateDidNotAdvance {
        session_id: runtime.session.id,
        expected,
    })
}

pub(super) async fn cleanup_runtime(runtime: SessionRuntime) {
    let _ = runtime.sender.send(actor_shutdown_command()).await;
    if runtime.actor_task.is_finished() {
        let _ = runtime.actor_task.await;
        return;
    }
    for _ in 0..LIFECYCLE_SESSION_STARTUP_MAX_ACTOR_YIELDS {
        if runtime.actor_task.is_finished() {
            let _ = runtime.actor_task.await;
            return;
        }
        tokio::task::yield_now().await;
    }
    runtime.actor_task.abort();
    let _ = runtime.actor_task.await;
}

pub(super) fn actor_shutdown_command() -> SessionCommand {
    SessionCommand::Acknowledge {
        command: Box::new(SessionCommand::Stop),
        reply: CommandReply::discard(),
    }
}

pub(super) async fn join_actor(
    actor_task: JoinHandle<Result<SessionRunReport, SessionError>>,
) -> Result<SessionRunReport, LifecycleApiError> {
    match actor_task.await {
        Ok(Ok(report)) => Ok(report),
        Ok(Err(error)) => Err(LifecycleApiError::ActorFailed {
            message: error.to_string(),
        }),
        Err(error) => Err(LifecycleApiError::ActorJoin {
            message: error.to_string(),
        }),
    }
}

pub(super) fn graph_with_baked_genesis(
    scenario: &ScenarioDef,
) -> Result<TemporalGraph, LifecycleApiError> {
    let genesis = Configuration::genesis(scenario.clone());
    TemporalGraph::empty()
        .with_baked_genesis(scenario, genesis_checkpoint(&genesis)?)
        .map_err(engine_error)
}

fn genesis_checkpoint(
    configuration: &Configuration,
) -> Result<GenesisCheckpoint, LifecycleApiError> {
    let checkpoint = Checkpoint::from_recorded_configuration(
        configuration,
        None,
        VirtualTime::default(),
        BTreeMap::new(),
        CheckpointKind::Fat,
        BTreeMap::new(),
    )
    .map_err(engine_error)?;
    Ok(GenesisCheckpoint { checkpoint })
}

pub(super) fn debug_genesis_checkpoint(
    configuration: &Configuration,
    source: &ScenarioDefForm,
) -> Result<GenesisCheckpoint, LifecycleApiError> {
    let baked = bake(source.world()).map_err(engine_error)?;
    let checkpoint = Checkpoint::from_recorded_configuration(
        configuration,
        None,
        VirtualTime::default(),
        baked.checkpoint.node_icounts,
        CheckpointKind::Fat,
        baked.checkpoint.node_blobs,
    )
    .map_err(engine_error)?;
    Ok(GenesisCheckpoint { checkpoint })
}

fn engine_error(error: EngineError) -> LifecycleApiError {
    LifecycleApiError::GenesisGraph {
        message: error.to_string(),
    }
}

pub(super) fn resume_checkpoint_error(error: EngineError) -> LifecycleApiError {
    LifecycleApiError::ResumeCheckpoint {
        message: error.to_string(),
    }
}
