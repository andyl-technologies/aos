//! Core session-lifecycle operations on `LifecycleControlPlane`.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use crucible_control_api::lifecycle::{
    CreateSessionRequest, CreateSessionResponse, CreateSessionSource, DestroySessionRequest,
    DestroySessionResponse, GetReproductionRequest, GetReproductionResponse, LifecycleApiError,
    ListScenariosResponse, ListSessionsResponse, ReproductionCommandRecord, ResumeReplayClosure,
    ResumeSessionRequest, ResumeSessionResponse, ScenarioCatalogEntry, SessionId, SessionRef,
    inline_scenario_form, scenario_form_white_box_policies,
};
use crucible_control_api::rpc_abi::{RPC_OPEN_SET_PAYLOAD_KINDS, negotiate_rpc_protocol};
use crucible_control_api::wire_model::{ControlTransportKind, HelloRequest, HelloResponse};
use crucible_engine::{
    Checkpoint, Configuration, NodeId, QuantumLoop, ScenarioDef, ScenarioDefForm, Seed,
    TemporalGraph, WhiteBoxPolicy,
};
use crucible_session::{
    CommandReply, DebugCoordinator, Engine, LiveStateKind, SessionActor, SessionCommand,
};
use tokio::sync::{Mutex, mpsc};

use crate::ControlPlaneEventLog;

use super::create_session::{
    CreateSessionPreparationPermit, PendingCreateSession, PreparedCreateSession,
};
use super::observation_resume::{
    PendingObservationResume, PreparedObservationResume, ResumeObservationPreparationContext,
    ResumeObservationPreparationPermit,
};
use super::resume_validation::{
    ResumeReplayClosureValidationError, validate_resume_checkpoint_closure,
    validate_resume_observation_source_binding, validate_resume_replay_closure_binding,
    validate_resume_replay_closure_presence,
};
use super::runtime_actor::{
    SessionAccess, SessionRuntime, actor_shutdown_command, cleanup_runtime,
    debug_genesis_checkpoint, graph_with_baked_genesis, join_actor, resume_checkpoint_error,
    start_runtime,
};
use super::{LifecycleControlPlane, SessionLifetimeRetention};

impl<L, F> LifecycleControlPlane<L, F>
where
    L: QuantumLoop + Send + 'static,
    F: Fn(&ScenarioDef, Option<&ScenarioDefForm>, Seed) -> Result<L, LifecycleApiError>,
{
    /// Installs the authority that authenticates campaign choice evidence on resume.
    ///
    /// The validator receives the scenario, exact recorded configuration, and
    /// checkpoint only after their ordinary identity checks pass. It runs before
    /// backend construction or session allocation.
    #[must_use]
    pub fn with_resume_replay_closure_validator(
        mut self,
        validator: impl Fn(
            &ScenarioDefForm,
            &Configuration,
            &Checkpoint,
            &ResumeReplayClosure,
        ) -> Result<(), ResumeReplayClosureValidationError>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        self.resume_replay_closure_validator = Some(Box::new(validator));
        self
    }

    /// Installs campaign-owned authentication and restore for portable observation resumes.
    ///
    /// Requests carrying an observation source fail closed when this factory is
    /// absent. The factory completes before the actor or session reference is
    /// created and must return a loop restored at the claimed source boundary.
    #[must_use]
    pub fn with_resume_observation_loop_factory(
        mut self,
        factory: impl Fn(
            &ResumeSessionRequest,
            &Configuration,
            &ResumeObservationPreparationContext,
        ) -> Result<L, LifecycleApiError>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        self.resume_observation_loop_factory = Some(Arc::new(factory));
        self
    }

    /// Sets the maximum number of expensive observation preparations in flight.
    #[must_use]
    pub const fn with_resume_observation_preparation_capacity(mut self, capacity: usize) -> Self {
        self.resume_observation_preparation_capacity = capacity;
        self
    }

    /// Overrides the session actor mailbox capacity for subsequently-created sessions.
    #[must_use]
    pub fn with_mailbox_capacity(mut self, mailbox_capacity: usize) -> Self {
        self.mailbox_capacity = mailbox_capacity;
        self
    }

    /// Overrides the maximum number of live sessions accepted by `CreateSession`.
    #[must_use]
    pub const fn with_max_sessions(mut self, max_sessions: usize) -> Self {
        self.max_sessions = Some(max_sessions);
        self
    }

    /// Keeps stopped session actors registered for terminal queries and reproduction reads.
    #[must_use]
    pub const fn with_terminal_session_retention(mut self, enabled: bool) -> Self {
        self.retain_stopped_sessions = enabled;
        self
    }

    /// Installs a fail-closed initializer invoked on each newly constructed
    /// session [`Engine`] before its actor begins executing.
    ///
    /// Any [`crucible_session::FormalOracleError`] returned by `initializer`
    /// aborts session creation before the actor starts.
    #[must_use]
    pub fn with_engine_initializer(
        mut self,
        initializer: impl Fn(&mut Engine<L>) -> Result<(), crucible_session::FormalOracleError>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        self.engine_initializer = Some(Box::new(initializer));
        self
    }

    /// Returns the number of live sessions in the registry.
    #[must_use]
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Returns the lifecycle API `Hello` response.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError::RpcAbi`] when the client offers an
    /// a protocol version other than the sole version admitted by this build.
    pub fn hello(&self, request: HelloRequest) -> Result<HelloResponse, LifecycleApiError> {
        let version = negotiate_rpc_protocol(request.version)?;
        Ok(HelloResponse::new(
            self.server_name.clone(),
            version,
            RPC_OPEN_SET_PAYLOAD_KINDS,
            ControlTransportKind::InProcess,
        ))
    }

    /// Lists registered scenario metadata without touching session actors.
    #[must_use]
    pub fn list_scenarios(&self) -> ListScenariosResponse {
        ListScenariosResponse {
            scenarios: self
                .scenarios
                .values()
                .map(ScenarioCatalogEntry::summary)
                .collect(),
        }
    }

    /// Creates a session actor and issues the session `Start` command.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError::SessionLimitReached`] when the live-session
    /// cap has been reached, [`LifecycleApiError::ScenarioNotFound`] when a
    /// named scenario is unknown, [`LifecycleApiError::GenesisGraph`] when the
    /// genesis temporal graph cannot be built,
    /// [`LifecycleApiError::CommandChannelClosed`] when the actor mailbox closes
    /// before startup, or [`LifecycleApiError::StateDidNotAdvance`] when the
    /// actor does not publish the expected startup state within the bounded
    /// yield budget.
    pub async fn create_session(
        &mut self,
        request: CreateSessionRequest,
    ) -> Result<CreateSessionResponse, LifecycleApiError> {
        let pending = self.prepare_create_session(request)?;
        let prepared = pending.build()?;
        self.commit_create_session(prepared).await
    }

    /// Validates a `CreateSession` request and reserves capacity for off-lock construction.
    ///
    /// Callers with a shared `Arc<Mutex<LifecycleControlPlane>>` invoke this
    /// under the registry lock, release the lock while running
    /// [`PendingCreateSession::build`] on a blocking worker thread, and then
    /// re-acquire the lock for [`Self::commit_create_session`].
    pub(crate) fn prepare_create_session(
        &self,
        request: CreateSessionRequest,
    ) -> Result<PendingCreateSession<L, F>, LifecycleApiError> {
        let permit = self.acquire_create_session_preparation()?;
        let scenario = self.resolve_scenario(&request)?;
        let scenario_form = inline_scenario_form(&request);
        let configuration = Configuration::genesis(scenario.clone());
        let graph = graph_with_baked_genesis(&scenario)?;
        let debug_genesis = scenario_form
            .map(|source| debug_genesis_checkpoint(&configuration, source))
            .transpose()?;
        let white_box_policies = self.white_box_policies_for_source(scenario_form);
        Ok(PendingCreateSession {
            request,
            scenario,
            configuration,
            graph,
            debug_genesis,
            white_box_policies,
            loop_factory: Arc::clone(&self.loop_factory),
            retained_loop_factory: self.retained_loop_factory.clone(),
            permit,
        })
    }

    /// Starts the constructed session actor and inserts it into the registry.
    pub(crate) async fn commit_create_session(
        &mut self,
        prepared: PreparedCreateSession<L>,
    ) -> Result<CreateSessionResponse, LifecycleApiError> {
        if let Some(limit) = self.max_sessions
            && self.sessions.len() >= limit
        {
            if let Some(retention) = prepared.retention.as_ref() {
                let _ = retention.destroyed();
            }
            return Err(LifecycleApiError::SessionLimitReached { limit });
        }
        let mut engine = Engine::new(
            prepared.configuration,
            prepared.graph,
            prepared.loop_instance,
        )
        .with_white_box_policies(prepared.white_box_policies);
        if let Some(initializer) = self.engine_initializer.as_deref()
            && let Err(error) = initializer(&mut engine)
        {
            if let Some(retention) = prepared.retention.as_ref() {
                let _ = retention.destroyed();
            }
            return Err(LifecycleApiError::LoopFactory {
                message: format!("formal oracle engine initialization failed: {error}"),
            });
        }
        let (sender, receiver) = mpsc::channel(self.mailbox_capacity);
        let actor = SessionActor::new(engine, receiver)
            .with_terminal_command_keepalive(self.retain_stopped_sessions);
        let live = actor.live_snapshot();
        let event_log = ControlPlaneEventLog::new(actor.event_log());
        let reproduction_log = actor.reproduction_log();
        let state_transitions = actor.state_transition_bus();
        let actor_task = tokio::spawn(async move { actor.run().await });

        let session_ref = self.next_session_ref(prepared.request.seed);
        let runtime = SessionRuntime {
            session: session_ref,
            sender,
            live,
            event_log,
            reproduction_log,
            state_transitions,
            debug_access: DebugCoordinator::new(),
            debug_operation_gate: Arc::new(Mutex::new(())),
            debug_genesis: prepared.debug_genesis,
            access: SessionAccess::ReadWrite,
            _lifetime_retention: prepared.retention,
            actor_task,
        };

        if let Err(error) = start_runtime(
            &runtime,
            prepared.request.start_paused,
            self.startup_max_actor_yields,
        )
        .await
        {
            if let Some(retention) = runtime._lifetime_retention.as_ref() {
                let _ = retention.destroyed();
            }
            cleanup_runtime(runtime).await;
            return Err(error);
        }

        let state = runtime.live.read().state_kind;
        self.sessions.insert(session_ref.id, runtime);
        Ok(CreateSessionResponse {
            session: session_ref,
            state,
        })
    }

    fn acquire_create_session_preparation(
        &self,
    ) -> Result<CreateSessionPreparationPermit, LifecycleApiError> {
        let active_u64 = self
            .active_create_session_preparations
            .load(Ordering::Acquire);
        let active = usize::try_from(active_u64).unwrap_or(usize::MAX);
        if let Some(limit) = self.max_sessions
            && self.sessions.len().saturating_add(active) >= limit
        {
            return Err(LifecycleApiError::SessionLimitReached { limit });
        }
        self.active_create_session_preparations
            .fetch_add(1, Ordering::AcqRel);
        Ok(CreateSessionPreparationPermit {
            active: Arc::clone(&self.active_create_session_preparations),
        })
    }

    pub(crate) fn prepare_observation_resume(
        &self,
        request: ResumeSessionRequest,
    ) -> Result<PendingObservationResume<L>, LifecycleApiError> {
        self.validate_resume_capacity_and_seed(&request)?;
        let permit = self.acquire_resume_observation_preparation()?;
        let configuration = self.validate_direct_resume_request(&request)?;
        let factory = self
            .resume_observation_loop_factory
            .clone()
            .ok_or_else(|| LifecycleApiError::ResumeObservationSource {
                message: String::from(
                    "daemon has no campaign-owned portable observation resume factory",
                ),
            })?;
        Ok(PendingObservationResume {
            request,
            configuration,
            factory,
            context: ResumeObservationPreparationContext::new(
                self.resume_observation_preparation_timeout,
            ),
            permit,
        })
    }

    pub(crate) async fn commit_observation_resume(
        &mut self,
        prepared: PreparedObservationResume<L>,
    ) -> Result<ResumeSessionResponse, LifecycleApiError> {
        if prepared.context.cancellation.is_canceled() {
            return Err(LifecycleApiError::ResumeObservationSource {
                message: String::from("portable observation source preparation was canceled"),
            });
        }
        if prepared.context.is_expired() {
            return Err(LifecycleApiError::ResumeObservationSource {
                message: String::from("portable observation preparation deadline elapsed"),
            });
        }
        self.validate_resume_capacity_and_seed(&prepared.request)?;
        self.finish_direct_resume(
            prepared.request,
            prepared.configuration,
            prepared.loop_instance,
        )
        .await
    }

    fn validate_resume_capacity_and_seed(
        &self,
        request: &ResumeSessionRequest,
    ) -> Result<(), LifecycleApiError> {
        if let Some(limit) = self.max_sessions
            && self.sessions.len() >= limit
        {
            return Err(LifecycleApiError::SessionLimitReached { limit });
        }
        if request.scenario.seed() != request.seed {
            return Err(LifecycleApiError::ScenarioSeedMismatch {
                scenario_seed: request.scenario.seed(),
                request_seed: request.seed,
            });
        }
        Ok(())
    }

    fn acquire_resume_observation_preparation(
        &self,
    ) -> Result<ResumeObservationPreparationPermit, LifecycleApiError> {
        let active_u64 = self
            .active_resume_observation_preparations
            .load(Ordering::Acquire);
        let active = usize::try_from(active_u64).unwrap_or(usize::MAX);
        if active >= self.resume_observation_preparation_capacity {
            return Err(LifecycleApiError::ResumeObservationSource {
                message: format!(
                    "portable observation preparation capacity {} is exhausted",
                    self.resume_observation_preparation_capacity,
                ),
            });
        }
        if let Some(limit) = self.max_sessions
            && self.sessions.len().saturating_add(active) >= limit
        {
            return Err(LifecycleApiError::SessionLimitReached { limit });
        }
        self.active_resume_observation_preparations
            .fetch_add(1, Ordering::AcqRel);
        Ok(ResumeObservationPreparationPermit {
            active: Arc::clone(&self.active_resume_observation_preparations),
        })
    }

    fn validate_direct_resume_request(
        &self,
        request: &ResumeSessionRequest,
    ) -> Result<Configuration, LifecycleApiError> {
        let scenario = request.scenario.scenario_def();
        let configuration = Configuration {
            def: scenario,
            schedule: request.schedule.clone(),
        };
        validate_resume_checkpoint_closure(&configuration, &request.checkpoint)?;
        validate_resume_replay_closure_presence(
            &request.schedule,
            request.replay_closure.as_ref(),
            self.resume_replay_closure_validator.is_some()
                || self.resume_observation_loop_factory.is_some(),
        )?;
        validate_resume_replay_closure_binding(request)?;
        validate_resume_observation_source_binding(request)?;
        if let (Some(closure), Some(validator)) = (
            request.replay_closure.as_ref(),
            self.resume_replay_closure_validator.as_deref(),
        ) {
            validator(
                &request.scenario,
                &configuration,
                &request.checkpoint,
                closure,
            )
            .map_err(|error| LifecycleApiError::ResumeReplayClosure {
                message: error.message,
            })?;
        }
        Ok(configuration)
    }

    async fn finish_direct_resume(
        &mut self,
        request: ResumeSessionRequest,
        configuration: Configuration,
        resumed_loop: L,
    ) -> Result<ResumeSessionResponse, LifecycleApiError> {
        let scenario = configuration.def.clone();

        let mut graph = graph_with_baked_genesis(&scenario)?;
        if !configuration.is_genesis() {
            graph
                .cache_snapshot(&configuration, request.checkpoint.clone())
                .map_err(resume_checkpoint_error)?;
        }

        let white_box_policies = self.white_box_policies_for_source(Some(&request.scenario));
        let mut engine =
            Engine::from_recorded_checkpoint(graph, resumed_loop, request.checkpoint.id)
                .map_err(|error| LifecycleApiError::ResumeCheckpoint {
                    message: error.to_string(),
                })?
                .with_white_box_policies(white_box_policies);
        if let Some(initializer) = self.engine_initializer.as_deref()
            && let Err(error) = initializer(&mut engine)
        {
            return Err(LifecycleApiError::LoopFactory {
                message: format!("formal oracle engine initialization failed: {error}"),
            });
        }

        let checkpoint = request.checkpoint.id;
        let configuration = configuration.id();
        let (sender, receiver) = mpsc::channel(self.mailbox_capacity);
        let actor = SessionActor::new(engine, receiver)
            .with_terminal_command_keepalive(self.retain_stopped_sessions);
        let live = actor.live_snapshot();
        let event_log = ControlPlaneEventLog::new(actor.event_log());
        let reproduction_log = actor.reproduction_log();
        let state_transitions = actor.state_transition_bus();
        let debug_genesis = Some(debug_genesis_checkpoint(
            &Configuration::genesis(scenario.clone()),
            &request.scenario,
        )?);
        let actor_task = tokio::spawn(async move { actor.run().await });

        let session_ref = self.next_session_ref(request.seed);
        let runtime = SessionRuntime {
            session: session_ref,
            sender,
            live,
            event_log,
            reproduction_log,
            state_transitions,
            debug_access: DebugCoordinator::new(),
            debug_operation_gate: Arc::new(Mutex::new(())),
            debug_genesis,
            access: SessionAccess::ReadWrite,
            _lifetime_retention: None,
            actor_task,
        };
        let state = runtime.live.read().state_kind;
        self.sessions.insert(session_ref.id, runtime);
        Ok(ResumeSessionResponse {
            session: session_ref,
            state,
            checkpoint,
            configuration,
        })
    }

    /// Admits an owner-authenticated exact restore as an exclusive read-only session.
    ///
    /// The caller supplies a checkpoint whose immutable production closure has
    /// already been authenticated by its storage owner. Capacity and every
    /// modeled identity are validated before `build_loop` acquires runtime
    /// resources. The actor is registered paused and rejects all canonical
    /// mutation for its complete lifetime.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError`] when capacity is exhausted, source,
    /// configuration, checkpoint, or seed identities disagree, the temporal
    /// graph cannot admit the checkpoint, or `build_loop` rejects restoration.
    pub fn admit_authenticated_read_only_session<E>(
        &mut self,
        source: ScenarioDefForm,
        configuration: Configuration,
        checkpoint: Checkpoint,
        seed: Seed,
        retention: SessionLifetimeRetention,
        build_loop: impl FnOnce() -> Result<L, E>,
    ) -> Result<ResumeSessionResponse, LifecycleApiError>
    where
        E: fmt::Display,
    {
        if let Some(limit) = self.max_sessions
            && self.sessions.len() >= limit
        {
            return Err(LifecycleApiError::SessionLimitReached { limit });
        }
        let scenario = source.scenario_def();
        if scenario.seed() != seed {
            return Err(LifecycleApiError::ScenarioSeedMismatch {
                scenario_seed: scenario.seed(),
                request_seed: seed,
            });
        }
        if configuration.def != scenario
            || checkpoint.configuration != configuration.id()
            || checkpoint.scenario_ref != scenario.id()
            || checkpoint.id != configuration.id()
        {
            return Err(LifecycleApiError::ResumeCheckpoint {
                message: String::from(
                    "owner-authenticated debug checkpoint has inconsistent modeled identities",
                ),
            });
        }

        // A non-genesis authenticated debug checkpoint is instantiated as a
        // standalone exact cached snapshot rather than expanding an N-step thin
        // closure from genesis (which is O(N^2) in schedule length).
        let graph = if configuration.is_genesis() {
            graph_with_baked_genesis(&scenario)?
        } else {
            let mut graph = TemporalGraph::empty();
            graph
                .cache_snapshot(&configuration, checkpoint.clone())
                .map_err(resume_checkpoint_error)?;
            graph
        };
        let resumed_loop = build_loop().map_err(|error| LifecycleApiError::LoopFactory {
            message: error.to_string(),
        })?;
        let mut engine = Engine::from_recorded_checkpoint(graph, resumed_loop, checkpoint.id)
            .map_err(|error| LifecycleApiError::ResumeCheckpoint {
                message: error.to_string(),
            })?
            .with_white_box_policies(self.white_box_policies_for_source(Some(&source)));
        if let Some(initializer) = self.engine_initializer.as_deref()
            && let Err(error) = initializer(&mut engine)
        {
            let _ = retention.destroyed();
            return Err(LifecycleApiError::LoopFactory {
                message: format!("formal oracle engine initialization failed: {error}"),
            });
        }
        let (sender, receiver) = mpsc::channel(self.mailbox_capacity);
        let actor = SessionActor::new(engine, receiver)
            .with_terminal_command_keepalive(self.retain_stopped_sessions);
        let live = actor.live_snapshot();
        let event_log = ControlPlaneEventLog::new(actor.event_log());
        let reproduction_log = actor.reproduction_log();
        let state_transitions = actor.state_transition_bus();
        let debug_genesis = Some(debug_genesis_checkpoint(
            &Configuration::genesis(scenario.clone()),
            &source,
        )?);
        let actor_task = tokio::spawn(async move { actor.run().await });
        let session = self.next_session_ref(seed);
        let runtime = SessionRuntime {
            session,
            sender,
            live,
            event_log,
            reproduction_log,
            state_transitions,
            debug_access: DebugCoordinator::new(),
            debug_operation_gate: Arc::new(Mutex::new(())),
            debug_genesis,
            access: SessionAccess::ReadOnlyDebug,
            _lifetime_retention: Some(retention),
            actor_task,
        };
        let state = runtime.live.read().state_kind;
        self.sessions.insert(session.id, runtime);
        Ok(ResumeSessionResponse {
            session,
            state,
            checkpoint: checkpoint.id,
            configuration: configuration.id(),
        })
    }

    /// Lists live sessions from the registry and lock-free mirrors.
    #[must_use]
    pub fn list_sessions(&self) -> ListSessionsResponse {
        ListSessionsResponse {
            sessions: self
                .sessions
                .values()
                .map(SessionRuntime::summary)
                .collect(),
        }
    }

    /// Stops and drops a session actor.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError::EpochMismatch`] when the supplied epoch does
    /// not match the live session, [`LifecycleApiError::CommandChannelClosed`]
    /// when the actor mailbox closes before `Stop`, [`LifecycleApiError::ActorJoin`]
    /// when the actor task cannot be joined, or
    /// [`LifecycleApiError::ActorFailed`] when the actor returns a session error.
    pub async fn destroy_session(
        &mut self,
        request: DestroySessionRequest,
    ) -> Result<DestroySessionResponse, LifecycleApiError> {
        let Some(runtime) = self.sessions.get(&request.session.id) else {
            return Ok(DestroySessionResponse {
                session: request.session,
                already_absent: true,
                stopped: false,
            });
        };

        if runtime.session.epoch != request.session.epoch {
            return Err(LifecycleApiError::EpochMismatch {
                session_id: request.session.id,
                expected: runtime.session.epoch,
                actual: request.session.epoch,
            });
        }
        if let Some(expected_epoch) = request.expected_epoch
            && runtime.session.epoch != expected_epoch
        {
            return Err(LifecycleApiError::EpochMismatch {
                session_id: request.session.id,
                expected: runtime.session.epoch,
                actual: expected_epoch,
            });
        }

        if let Some(retention) = runtime._lifetime_retention.as_ref() {
            retention.destroyed()?;
        }
        let runtime = self.sessions.remove(&request.session.id).ok_or(
            LifecycleApiError::CommandChannelClosed {
                session_id: request.session.id,
            },
        )?;
        if runtime.live.read().state_kind == LiveStateKind::Stopped {
            let _ = runtime.sender.send(actor_shutdown_command()).await;
            join_actor(runtime.actor_task).await?;
            return Ok(DestroySessionResponse {
                session: request.session,
                already_absent: false,
                stopped: true,
            });
        }
        let (reply, receiver) = CommandReply::channel();
        let shutdown = SessionCommand::Acknowledge {
            command: Box::new(SessionCommand::Teardown),
            reply,
        };
        if runtime.sender.send(shutdown).await.is_err() {
            join_actor(runtime.actor_task).await?;
            return Err(LifecycleApiError::CommandChannelClosed {
                session_id: request.session.id,
            });
        }
        match receiver.await {
            Ok(Ok(())) => {
                // Teardown already sets terminal_shutdown_requested on live
                // actors; send a follow-up shutdown command only in case the
                // actor was already in keepalive mode.
                let _ = runtime.sender.send(actor_shutdown_command()).await;
            }
            Ok(Err(error)) => {
                runtime.actor_task.abort();
                let _ = runtime.actor_task.await;
                return Err(LifecycleApiError::ActorFailed {
                    message: format!("session shutdown was rejected: {error}"),
                });
            }
            Err(_) => {
                join_actor(runtime.actor_task).await?;
                return Err(LifecycleApiError::CommandChannelClosed {
                    session_id: request.session.id,
                });
            }
        }
        join_actor(runtime.actor_task).await?;
        Ok(DestroySessionResponse {
            session: request.session,
            already_absent: false,
            stopped: true,
        })
    }

    /// Gracefully stops and joins all live session actors on server shutdown.
    ///
    /// Unlike [`Self::destroy_session`], this does not invoke durable destroy
    /// callbacks, so restart-recoverable session records remain persisted while
    /// live QEMU processes and attempt-storage directories are cleanly released
    /// without capturing throwaway terminal checkpoints.
    pub async fn shutdown_all_sessions(&mut self) -> Vec<String> {
        let mut errors = Vec::new();
        let runtimes = std::mem::take(&mut self.sessions);
        for (session_id, runtime) in runtimes {
            if runtime.live.read().state_kind != LiveStateKind::Stopped {
                let (reply, receiver) = CommandReply::channel();
                let shutdown = SessionCommand::Acknowledge {
                    command: Box::new(SessionCommand::Teardown),
                    reply,
                };
                if runtime.sender.send(shutdown).await.is_ok() {
                    match receiver.await {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) => {
                            errors.push(format!("session {session_id:?} teardown failed: {error}"));
                        }
                        Err(_) => {
                            errors.push(format!("session {session_id:?} teardown channel dropped"));
                        }
                    }
                }
            }
            let _ = runtime.sender.send(actor_shutdown_command()).await;
            if let Err(error) = join_actor(runtime.actor_task).await {
                errors.push(format!("session {session_id:?} actor join failed: {error}"));
            }
        }
        errors
    }

    /// Returns the deterministic reproduction context for a live session.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError::SessionNotFound`] when the session is absent
    /// or [`LifecycleApiError::EpochMismatch`] when the supplied session epoch
    /// or expected epoch is stale.
    pub fn get_reproduction(
        &self,
        request: GetReproductionRequest,
    ) -> Result<GetReproductionResponse, LifecycleApiError> {
        let runtime = self.checked_runtime(request.session, request.expected_epoch)?;
        Ok(GetReproductionResponse {
            session: runtime.session,
            commands: runtime
                .reproduction_log
                .snapshot()
                .into_iter()
                .map(ReproductionCommandRecord::from)
                .collect(),
        })
    }

    fn resolve_scenario(
        &self,
        request: &CreateSessionRequest,
    ) -> Result<ScenarioDef, LifecycleApiError> {
        match &request.source {
            CreateSessionSource::ScenarioRef { name } => self
                .scenarios
                .get(name)
                .ok_or_else(|| LifecycleApiError::ScenarioNotFound { name: name.clone() })?
                .scenario_for_seed(request.seed),
            CreateSessionSource::Inline { scenario } => {
                let scenario = scenario.scenario_def();
                if scenario.seed() != request.seed {
                    return Err(LifecycleApiError::ScenarioSeedMismatch {
                        scenario_seed: scenario.seed(),
                        request_seed: request.seed,
                    });
                }
                Ok(scenario)
            }
        }
    }

    fn white_box_policies_for_source(
        &self,
        scenario_form: Option<&ScenarioDefForm>,
    ) -> BTreeMap<NodeId, WhiteBoxPolicy> {
        scenario_form
            .map(scenario_form_white_box_policies)
            .unwrap_or_default()
    }

    fn next_session_ref(&mut self, seed: Seed) -> SessionRef {
        let id = SessionId::new(self.next_session_id);
        self.next_session_id = self.next_session_id.saturating_add(1);
        let epoch = self.next_epoch;
        self.next_epoch = self.next_epoch.saturating_add(1);
        SessionRef::new(id, epoch, seed)
    }
}
