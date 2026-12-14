//! Server-owned lifecycle registry, actors, recovery, and in-process client.

use std::collections::BTreeMap;
use std::fmt;
use std::marker::PhantomData;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use crucible_control_api::*;
#[cfg(test)]
use crucible_control_client::ControlClient;
use crucible_control_client::ControlClientError;
#[cfg(test)]
use crucible_engine::{
    Checkpoint, CheckpointKind, Decision, DeliveryOrderDecision, Schedule, TemporalGraph,
};
use crucible_engine::{
    Configuration, ContentHash, DebugAttachReport, DebugGdbEndpoint, GdbListen, NodeId,
    QuantumLoop, ScenarioDef, ScenarioDefForm, Seed, VirtualTime,
};
#[cfg(test)]
use crucible_session::CheckpointRef;
use crucible_session::{
    CommandReply, DebugCapability, DebugClientId, DebugControllerLease, DebugRole, QueryKind,
    QueryResult, SessionCommand, SessionCommandKind, SessionError, SessionRunReport,
};
use tokio::sync::{Mutex, mpsc};

use crate::InProcessStreamingSession;
use crate::debug_relay::DebugRelayAccess;

mod constructors;
#[path = "lifecycle/create_session.rs"]
mod create_session;
#[path = "lifecycle/debug_dispatch.rs"]
mod debug_dispatch;
mod in_process_client;
#[path = "lifecycle/observation_resume.rs"]
mod observation_resume;
mod operations;
#[cfg(any(test, feature = "test-double"))]
mod quiescent_loop;
mod resume_validation;
mod runtime_actor;

pub use create_session::RetainedLifecycleLoopFactory;
pub use in_process_client::InProcessLifecycleClient;
pub(crate) use observation_resume::ResumeObservationCancellationGuard;
pub use observation_resume::{
    ResumeObservationCancellation, ResumeObservationCancellationRegistration,
    ResumeObservationLoopFactory, ResumeObservationPreparationContext,
};
#[cfg(any(test, feature = "test-double"))]
pub use quiescent_loop::QuiescentLifecycleLoop;
pub use resume_validation::{ResumeReplayClosureValidationError, ResumeReplayClosureValidator};

#[cfg(test)]
use runtime_actor::debug_genesis_checkpoint;
use runtime_actor::{SessionAccess, SessionRuntime, join_actor};

/// Opaque authority retained for the complete lifetime of one admitted session.
///
/// Owner-side session composition uses this guard to keep immutable source and
/// retention capabilities alive until the session is destroyed.
pub struct SessionLifetimeRetention {
    _capability: Box<dyn Send + Sync>,
    on_destroy: Option<Arc<dyn Fn() -> Result<(), SessionRetentionUpdateError> + Send + Sync>>,
}

impl SessionLifetimeRetention {
    /// Wraps one owner-bound capability for session-lifetime retention.
    #[must_use]
    pub fn new(capability: impl Send + Sync + 'static) -> Self {
        Self {
            _capability: Box::new(capability),
            on_destroy: None,
        }
    }

    /// Installs cleanup that runs only when the lifecycle registry explicitly
    /// removes this session.
    ///
    /// Dropping the complete control plane does not run this callback. Durable
    /// owners use that distinction to retain restart records across daemon
    /// shutdown while still deleting them after an explicit session destroy.
    #[must_use]
    pub fn with_destroy_callback(
        mut self,
        callback: impl Fn() -> Result<(), SessionRetentionUpdateError> + Send + Sync + 'static,
    ) -> Self {
        self.on_destroy = Some(Arc::new(callback));
        self
    }

    pub(super) fn destroyed(&self) -> Result<(), LifecycleApiError> {
        self.on_destroy
            .as_ref()
            .map_or(Ok(()), |callback| callback())
            .map_err(|source| LifecycleApiError::SessionRetention { source })
    }
}

impl fmt::Debug for SessionLifetimeRetention {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("SessionLifetimeRetention").finish()
    }
}

/// Authorized actor dispatch handle captured without retaining the global registry lock.
#[derive(Clone)]
pub struct GuestIntrospectionDispatch {
    sender: mpsc::Sender<SessionCommand>,
    session_id: SessionId,
}

/// Authorized actor dispatch handle for debugger time-travel operations.
#[derive(Clone)]
pub struct DebugRepositionDispatch {
    sender: mpsc::Sender<SessionCommand>,
    session_id: SessionId,
}

/// Source-aware loop factory used by the lifecycle control plane.
pub type LifecycleLoopFactory<L> = Box<
    dyn Fn(&ScenarioDef, Option<&ScenarioDefForm>, Seed) -> Result<L, LifecycleApiError>
        + Send
        + Sync,
>;

/// Fail-closed hook invoked on each newly created session [`crucible_session::Engine`]
/// before its actor starts (for example, attaching formal trace sinks and oracles).
pub type LifecycleEngineInitializer<L> = Box<
    dyn Fn(&mut crucible_session::Engine<L>) -> Result<(), crucible_session::FormalOracleError>
        + Send
        + Sync,
>;

/// In-process lifecycle control plane for unary API methods.
pub struct LifecycleControlPlane<L, F> {
    server_name: String,
    scenarios: BTreeMap<String, ScenarioCatalogEntry>,
    sessions: BTreeMap<SessionId, SessionRuntime>,
    next_session_id: u64,
    next_epoch: u64,
    loop_factory: Arc<F>,
    retained_loop_factory: Option<RetainedLifecycleLoopFactory<L>>,
    engine_initializer: Option<LifecycleEngineInitializer<L>>,
    active_create_session_preparations: Arc<AtomicU64>,
    resume_replay_closure_validator: Option<ResumeReplayClosureValidator>,
    resume_observation_loop_factory: Option<ResumeObservationLoopFactory<L>>,
    resume_observation_preparation_timeout: Duration,
    resume_observation_preparation_capacity: usize,
    active_resume_observation_preparations: Arc<AtomicU64>,
    mailbox_capacity: usize,
    startup_max_actor_yields: u64,
    max_sessions: Option<usize>,
    retain_stopped_sessions: bool,
    _loop: PhantomData<fn() -> L>,
}

impl<L, F> LifecycleControlPlane<L, F>
where
    L: QuantumLoop + Send + 'static,
    F: Fn(&ScenarioDef, Option<&ScenarioDefForm>, Seed) -> Result<L, LifecycleApiError>,
{
    fn checked_runtime(
        &self,
        requested: SessionRef,
        expected_epoch: Option<u64>,
    ) -> Result<&SessionRuntime, LifecycleApiError> {
        let runtime = self
            .sessions
            .get(&requested.id)
            .ok_or(LifecycleApiError::SessionNotFound { session: requested })?;
        if runtime.session.epoch != requested.epoch {
            return Err(LifecycleApiError::EpochMismatch {
                session_id: requested.id,
                expected: runtime.session.epoch,
                actual: requested.epoch,
            });
        }
        if runtime.session != requested {
            return Err(LifecycleApiError::SessionNotFound { session: requested });
        }
        if let Some(expected_epoch) = expected_epoch
            && runtime.session.epoch != expected_epoch
        {
            return Err(LifecycleApiError::EpochMismatch {
                session_id: requested.id,
                expected: runtime.session.epoch,
                actual: expected_epoch,
            });
        }
        Ok(runtime)
    }

    fn checked_runtime_mut(
        &mut self,
        requested: SessionRef,
    ) -> Result<&mut SessionRuntime, LifecycleApiError> {
        let runtime = self
            .sessions
            .get_mut(&requested.id)
            .ok_or(LifecycleApiError::SessionNotFound { session: requested })?;
        if runtime.session.epoch != requested.epoch {
            return Err(LifecycleApiError::EpochMismatch {
                session_id: requested.id,
                expected: runtime.session.epoch,
                actual: requested.epoch,
            });
        }
        if runtime.session != requested {
            return Err(LifecycleApiError::SessionNotFound { session: requested });
        }
        Ok(runtime)
    }

    /// Acquires the session's exclusive debugger controller lease.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError`] when the session reference is stale, the
    /// role lacks control capability, or another client owns the lease.
    pub fn acquire_debug_controller(
        &mut self,
        session: SessionRef,
        client: DebugClientId,
        role: &DebugRole,
    ) -> Result<DebugControllerLease, LifecycleApiError> {
        Ok(self
            .checked_runtime_mut(session)?
            .debug_access
            .acquire_controller(client, role)?)
    }

    /// Releases the session's debugger controller lease.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError`] when the session reference or lease is
    /// stale.
    pub fn release_debug_controller(
        &mut self,
        session: SessionRef,
        lease: &DebugControllerLease,
    ) -> Result<(), LifecycleApiError> {
        self.checked_runtime_mut(session)?
            .debug_access
            .release_controller(lease)?;
        Ok(())
    }

    /// Authorizes an operation against the current controller lease.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError`] when the session reference or lease is
    /// stale or the supplied role lacks the requested capability.
    pub fn authorize_debug_controller_operation(
        &self,
        session: SessionRef,
        lease: &DebugControllerLease,
        role: &DebugRole,
        capability: DebugCapability,
    ) -> Result<(), LifecycleApiError> {
        let runtime = self.checked_runtime(session, None)?;
        if runtime.access.is_read_only()
            && matches!(
                capability,
                DebugCapability::Mutate | DebugCapability::Shell | DebugCapability::Admin
            )
        {
            return Err(LifecycleApiError::ReadOnlySession { session });
        }
        runtime
            .debug_access
            .authorize_controller_operation(lease, role, capability)?;
        Ok(())
    }

    /// Authorizes the one explicit fork that turns a retained campaign debug
    /// restore into a writable, non-canonical branch.
    ///
    /// This is narrower than ordinary mutation authorization: a read-only
    /// campaign restore remains immutable until the actor has recorded the
    /// complete [`crucible_engine::DebugNonCanonicalBranchReport`].
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError`] when the session or controller lease is
    /// stale, or when the role lacks control, mutation, or shell capability.
    pub fn authorize_debug_branch_fork(
        &self,
        session: SessionRef,
        lease: &DebugControllerLease,
        role: &DebugRole,
    ) -> Result<(), LifecycleApiError> {
        let runtime = self.checked_runtime(session, None)?;
        for capability in [
            DebugCapability::Control,
            DebugCapability::Mutate,
            DebugCapability::Shell,
        ] {
            runtime
                .debug_access
                .authorize_controller_operation(lease, role, capability)?;
        }
        Ok(())
    }

    /// Returns the attached node and stable operator-facing GDB endpoint.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError`] when the session reference is stale, its
    /// actor is unavailable, the query fails, or no debugger is attached.
    pub async fn debug_operator_target(
        &self,
        session: SessionRef,
    ) -> Result<(NodeId, DebugGdbEndpoint), LifecycleApiError> {
        let runtime = self.checked_runtime(session, None)?;
        let sender = runtime.sender.clone();
        let session_id = runtime.session.id;
        let (reply, receiver) = CommandReply::channel();
        sender
            .send(SessionCommand::Query {
                kind: QueryKind::DebugOperatorEndpoint,
                reply,
            })
            .await
            .map_err(|_| LifecycleApiError::CommandChannelClosed { session_id })?;
        let result = receiver
            .await
            .map_err(|error| LifecycleApiError::ActorFailed {
                message: format!("debug endpoint query reply closed: {error}"),
            })?
            .map_err(|error| LifecycleApiError::ActorFailed {
                message: error.to_string(),
            })?;
        match result {
            QueryResult::DebugOperatorEndpoint(Some(endpoint)) => Ok(endpoint),
            QueryResult::DebugOperatorEndpoint(None) => {
                Err(LifecycleApiError::DebugEndpointUnavailable)
            }
            _ => Err(LifecycleApiError::ActorFailed {
                message: String::from("debug endpoint query returned an unexpected result"),
            }),
        }
    }

    /// Attaches the session debugger to one node through a daemon-local gateway.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError`] when the session reference is stale, its
    /// actor mailbox closes, or the backend rejects debugger attachment.
    pub async fn attach_debugger(
        &self,
        session: SessionRef,
        node: NodeId,
        listen: GdbListen,
    ) -> Result<DebugAttachReport, LifecycleApiError> {
        let runtime = self.checked_runtime(session, None)?;
        let sender = runtime.sender.clone();
        let session_id = runtime.session.id;
        let debug_genesis = runtime.debug_genesis.clone();
        let (reply, receiver) = CommandReply::channel();
        sender
            .send(SessionCommand::AttachGdb {
                node,
                listen,
                debug_genesis: debug_genesis.map(Box::new),
                reply,
            })
            .await
            .map_err(|_| LifecycleApiError::CommandChannelClosed { session_id })?;
        receiver
            .await
            .map_err(|error| LifecycleApiError::ActorFailed {
                message: format!("debug attach reply closed: {error}"),
            })?
            .map_err(|error| LifecycleApiError::ActorFailed {
                message: error.to_string(),
            })
    }

    /// Captures a guest-introspection actor dispatch handle.
    ///
    /// The returned handle owns the mailbox sender needed for later asynchronous
    /// exchange, so callers can release the lifecycle registry lock first.
    /// Authorization must be completed before capturing this handle.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError`] when the session reference is stale.
    pub fn guest_introspection_dispatch(
        &self,
        session: SessionRef,
    ) -> Result<GuestIntrospectionDispatch, LifecycleApiError> {
        let runtime = self.checked_runtime(session, None)?;
        if runtime.access.is_read_only() {
            return Err(LifecycleApiError::ReadOnlySession { session });
        }
        Ok(GuestIntrospectionDispatch {
            sender: runtime.sender.clone(),
            session_id: runtime.session.id,
        })
    }

    /// Captures the actor dispatch used for the explicit non-canonical branch
    /// transition of a retained campaign debug restore.
    ///
    /// The returned dispatch can only submit the branch-producing guest
    /// introspection command. Ordinary writable operations remain blocked by
    /// [`Self::guest_introspection_dispatch`] until
    /// [`Self::commit_writable_debug_branch`] authenticates the actor report.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError`] when the session reference is stale.
    pub fn debug_branch_fork_dispatch(
        &self,
        session: SessionRef,
    ) -> Result<GuestIntrospectionDispatch, LifecycleApiError> {
        let runtime = self.checked_runtime(session, None)?;
        Ok(GuestIntrospectionDispatch {
            sender: runtime.sender.clone(),
            session_id: runtime.session.id,
        })
    }

    /// Commits an actor-proven writable debug branch to lifecycle access state.
    ///
    /// The actor report is the provenance boundary. Access changes only after
    /// it proves that the campaign-derived canonical source stayed unchanged,
    /// the new branch is visibly non-canonical, and the branch is excluded from
    /// replay-oracle and reproduction-artifact use.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError`] when the session is stale, the actor report
    /// does not satisfy the non-canonical provenance contract, or a different
    /// writable branch was already committed for the session.
    pub fn commit_writable_debug_branch(
        &mut self,
        session: SessionRef,
        report: &crucible_engine::DebugNonCanonicalBranchReport,
    ) -> Result<(), LifecycleApiError> {
        if !report.canonical_run_bit_identical()
            || !report.visibly_marked_non_canonical()
            || !report.excluded_from_oracles_and_artifacts()
            || !report.inside_virtual_time_single_execution_path()
        {
            return Err(LifecycleApiError::SessionCommandRejected {
                message: String::from(
                    "debug branch report does not satisfy writable provenance invariants",
                ),
            });
        }

        let runtime = self.checked_runtime_mut(session)?;
        let live = runtime.live.read();
        if report.branch.fork_point != live.configuration
            || report.canonical_footprint_before.attached_configuration != live.configuration
            || report.canonical_footprint_after.attached_configuration != live.configuration
        {
            return Err(LifecycleApiError::SessionCommandRejected {
                message: String::from(
                    "writable debug branch provenance belongs to another session boundary",
                ),
            });
        }
        let branch = report.branch.id;
        match runtime.access {
            SessionAccess::ReadOnlyDebug | SessionAccess::ReadWrite => {
                runtime.access = SessionAccess::WritableDebugBranch { branch };
                Ok(())
            }
            SessionAccess::WritableDebugBranch { branch: existing } if existing == branch => Ok(()),
            SessionAccess::WritableDebugBranch { .. } => {
                Err(LifecycleApiError::SessionCommandRejected {
                    message: String::from(
                        "session already has a different writable debug branch provenance",
                    ),
                })
            }
        }
    }

    /// Returns the explicit non-canonical branch provenance for a writable
    /// debug session.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError`] when the session reference is stale.
    pub fn writable_debug_branch(
        &self,
        session: SessionRef,
    ) -> Result<Option<ContentHash>, LifecycleApiError> {
        let runtime = self.checked_runtime(session, None)?;
        Ok(match runtime.access {
            SessionAccess::WritableDebugBranch { branch } => Some(branch),
            SessionAccess::ReadWrite | SessionAccess::ReadOnlyDebug => None,
        })
    }

    /// Captures a debugger-reposition actor dispatch handle.
    ///
    /// The caller must authorize the controller lease before requesting this
    /// handle. The returned sender permits the registry lock to be released
    /// before restore, replay, and live-runtime replacement are awaited.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError`] when the session reference is stale.
    pub(crate) fn debug_reposition_dispatch(
        &self,
        session: SessionRef,
    ) -> Result<DebugRepositionDispatch, LifecycleApiError> {
        let runtime = self.checked_runtime(session, None)?;
        if runtime.access.is_read_only() {
            return Err(LifecycleApiError::ReadOnlySession { session });
        }
        Ok(DebugRepositionDispatch {
            sender: runtime.sender.clone(),
            session_id: runtime.session.id,
        })
    }

    pub(crate) fn debug_relay_access(
        &self,
        session: SessionRef,
    ) -> Result<DebugRelayAccess, LifecycleApiError> {
        let runtime = self.checked_runtime(session, None)?;
        Ok(match runtime.access {
            SessionAccess::ReadWrite | SessionAccess::WritableDebugBranch { .. } => {
                DebugRelayAccess::ReadWrite
            }
            SessionAccess::ReadOnlyDebug => DebugRelayAccess::ReadOnly,
        })
    }

    /// Captures the session-owned serialization gate for debugger operations.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError`] when the session reference is absent or stale.
    pub(crate) fn debug_operation_gate(
        &self,
        session: SessionRef,
    ) -> Result<Arc<Mutex<()>>, LifecycleApiError> {
        Ok(Arc::clone(
            &self.checked_runtime(session, None)?.debug_operation_gate,
        ))
    }

    /// Builds an in-process streaming handle for a live session.
    ///
    /// # Errors
    ///
    /// Returns [`StreamingApiError::SessionNotFound`] when the session id is not
    /// live, [`StreamingApiError::EpochMismatch`] when the supplied epoch is
    /// stale, or [`StreamingApiError::SessionMismatch`] when the full session
    /// reference does not match the live registry entry.
    pub fn streaming_session(
        &self,
        requested: SessionRef,
    ) -> Result<InProcessStreamingSession, StreamingApiError> {
        let Some(runtime) = self.sessions.get(&requested.id) else {
            return Err(StreamingApiError::SessionNotFound { session: requested });
        };
        if runtime.session.epoch != requested.epoch {
            return Err(StreamingApiError::EpochMismatch {
                expected: requested.epoch,
                actual: runtime.session.epoch,
            });
        }
        if runtime.session != requested {
            return Err(StreamingApiError::SessionMismatch {
                requested,
                actual: runtime.session,
            });
        }
        let streaming = InProcessStreamingSession::new(
            runtime.session,
            runtime.sender.clone(),
            Arc::clone(&runtime.live),
            runtime.event_log.clone(),
            runtime.reproduction_log.clone(),
            runtime.state_transitions.clone(),
        );
        Ok(match runtime.access {
            SessionAccess::ReadWrite | SessionAccess::WritableDebugBranch { .. } => streaming,
            SessionAccess::ReadOnlyDebug => streaming.with_read_only_debug_policy(),
        })
    }

    /// Dispatches one streaming command against a lifecycle-owned session.
    ///
    /// # Errors
    ///
    /// Returns [`ControlClientError`] if the streaming request is rejected, the
    /// actor mailbox closes, or an accepted `Stop` cannot be joined cleanly.
    pub async fn send_streaming_command(
        &mut self,
        request: SendRequest,
    ) -> Result<SendResponse, ControlClientError> {
        let session = request.session;
        let command_id = request.command_id;
        let command_kind = SessionCommandKind::from(&request.command);
        if self.checked_runtime(session, None)?.access.is_read_only()
            && !matches!(
                command_kind,
                SessionCommandKind::Query | SessionCommandKind::Stop
            )
        {
            return Err(LifecycleApiError::ReadOnlySession { session }.into());
        }
        let streaming_session = self.streaming_session(session)?;
        let mut response = match streaming_session.send(request).await {
            Ok(response) => response,
            Err(error @ StreamingApiError::CommandChannelClosed { .. }) => {
                if let Some(runtime) = self.sessions.remove(&session.id)
                    && let Err(actor_error) = join_actor(runtime.actor_task).await
                {
                    return Err(actor_error.into());
                }
                return Err(error.into());
            }
            Err(error) => return Err(error.into()),
        };

        if command_kind == SessionCommandKind::Stop
            && response.result.status == CommandResultStatus::Accepted
        {
            if self.retain_stopped_sessions {
                let snapshot = streaming_session
                    .send(SendRequest::new(
                        session,
                        command_id,
                        SessionCommand::Query {
                            kind: QueryKind::Snapshot,
                            reply: CommandReply::discard(),
                        },
                    ))
                    .await?;
                response.query_result = match snapshot.query_result {
                    Some(result @ QueryResult::Snapshot(_)) => Some(result),
                    _ => {
                        return Err(StreamingApiError::CommandResponseMissing {
                            command: SessionCommandKind::Query,
                        }
                        .into());
                    }
                };
            } else {
                let report = self.cleanup_accepted_streaming_stop(session).await?;
                response.query_result =
                    Some(QueryResult::Snapshot(Box::new(report.final_snapshot)));
            }
        }

        Ok(response)
    }

    async fn cleanup_accepted_streaming_stop(
        &mut self,
        session: SessionRef,
    ) -> Result<SessionRunReport, ControlClientError> {
        let Some(runtime) = self.sessions.remove(&session.id) else {
            return Err(StreamingApiError::SessionNotFound { session }.into());
        };
        if let Some(retention) = runtime._lifetime_retention.as_ref() {
            retention.destroyed().map_err(ControlClientError::from)?;
        }
        join_actor(runtime.actor_task).await.map_err(Into::into)
    }
}

#[cfg(test)]
#[path = "lifecycle/tests.rs"]
mod tests;
