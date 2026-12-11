//! In-process `ControlClient` adapter over a shared `LifecycleControlPlane`.

use std::fmt;
use std::sync::Arc;

use crucible_control_api::lifecycle::{
    CreateSessionRequest, CreateSessionResponse, DestroySessionRequest, DestroySessionResponse,
    GetReproductionRequest, GetReproductionResponse, LifecycleApiError, ListScenariosResponse,
    ListSessionsResponse, ResumeSessionRequest, ResumeSessionResponse,
};
use crucible_control_api::streaming::{AttachRequest, SendRequest, SendResponse};
use crucible_control_api::wire_model::{
    ControlTransportKind, ControlWireModel, HelloRequest, HelloResponse,
};
use crucible_control_client::{
    ClientControlStream, ClientWatchStream, ControlClient, ControlClientError, ControlClientFuture,
    InProcessLifecycleControlStream,
};
use crucible_engine::{Checkpoint, Configuration, QuantumLoop, ScenarioDef, ScenarioDefForm, Seed};

use super::observation_resume::ResumeObservationCancellationGuard;
use super::{LifecycleControlPlane, SessionLifetimeRetention};

/// In-process [`ControlClient`] implementation for unary lifecycle methods.
pub struct InProcessLifecycleClient<L, F> {
    control_plane: Arc<tokio::sync::Mutex<LifecycleControlPlane<L, F>>>,
    wire_model: ControlWireModel,
}

impl<L, F> Clone for InProcessLifecycleClient<L, F> {
    fn clone(&self) -> Self {
        Self {
            control_plane: Arc::clone(&self.control_plane),
            wire_model: self.wire_model,
        }
    }
}

impl<L, F> InProcessLifecycleClient<L, F> {
    /// Builds an in-process lifecycle client from a lifecycle control plane.
    #[must_use]
    pub fn new(control_plane: LifecycleControlPlane<L, F>) -> Self {
        Self::from_shared_control_plane(Arc::new(tokio::sync::Mutex::new(control_plane)))
    }

    /// Builds an in-process client over an already shared lifecycle control plane.
    #[must_use]
    pub fn from_shared_control_plane(
        control_plane: Arc<tokio::sync::Mutex<LifecycleControlPlane<L, F>>>,
    ) -> Self {
        Self {
            control_plane,
            wire_model: ControlWireModel::current(),
        }
    }
}

impl<L, F> InProcessLifecycleClient<L, F>
where
    L: QuantumLoop + Send + 'static,
    F: Fn(&ScenarioDef, Option<&ScenarioDefForm>, Seed) -> Result<L, LifecycleApiError>
        + Send
        + Sync
        + 'static,
{
    /// Returns the number of live sessions in the wrapped control plane.
    pub async fn session_count(&self) -> usize {
        self.control_plane.lock().await.session_count()
    }

    /// Admits one owner-authenticated exact restore into this client's control plane.
    ///
    /// This is the in-process ownership boundary used by daemon services that
    /// already authenticated immutable storage. It shares the same session
    /// capacity and mutation enforcement as every HTTP lifecycle request.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError`] when owner authentication disagrees with
    /// modeled identities, capacity is exhausted, or runtime construction fails.
    pub async fn admit_authenticated_read_only_session<E>(
        &self,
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
        self.control_plane
            .lock()
            .await
            .admit_authenticated_read_only_session(
                source,
                configuration,
                checkpoint,
                seed,
                retention,
                build_loop,
            )
    }
}

impl<L, F> ControlClient for InProcessLifecycleClient<L, F>
where
    L: QuantumLoop + Send + 'static,
    F: Fn(&ScenarioDef, Option<&ScenarioDefForm>, Seed) -> Result<L, LifecycleApiError>
        + Send
        + Sync
        + 'static,
{
    fn transport(&self) -> ControlTransportKind {
        ControlTransportKind::InProcess
    }

    fn wire_model(&self) -> ControlWireModel {
        self.wire_model
    }

    fn hello(&self, request: HelloRequest) -> ControlClientFuture<'_, HelloResponse> {
        Box::pin(async move {
            self.control_plane
                .lock()
                .await
                .hello(request)
                .map_err(ControlClientError::from)
        })
    }

    fn list_scenarios(&self) -> ControlClientFuture<'_, ListScenariosResponse> {
        Box::pin(async move { Ok(self.control_plane.lock().await.list_scenarios()) })
    }

    fn create_session(
        &self,
        request: CreateSessionRequest,
    ) -> ControlClientFuture<'_, CreateSessionResponse> {
        Box::pin(async move {
            let pending = self
                .control_plane
                .lock()
                .await
                .prepare_create_session(request)
                .map_err(ControlClientError::from)?;
            let prepared = tokio::task::spawn_blocking(move || pending.build())
                .await
                .map_err(|error| {
                    ControlClientError::from(LifecycleApiError::LoopFactory {
                        message: format!("session construction task failed: {error}"),
                    })
                })?
                .map_err(ControlClientError::from)?;
            self.control_plane
                .lock()
                .await
                .commit_create_session(prepared)
                .await
                .map_err(ControlClientError::from)
        })
    }

    fn resume_session(
        &self,
        request: ResumeSessionRequest,
    ) -> ControlClientFuture<'_, ResumeSessionResponse> {
        Box::pin(async move {
            let pending = self
                .control_plane
                .lock()
                .await
                .prepare_observation_resume(request)
                .map_err(ControlClientError::from)?;
            let deadline = pending.context().deadline();
            let cancellation = pending.context().cancellation().clone();
            let mut cancellation_guard = ResumeObservationCancellationGuard::new(cancellation);
            let preparation = tokio::task::spawn_blocking(move || pending.authenticate());
            let prepared = match tokio::time::timeout_at(
                tokio::time::Instant::from_std(deadline),
                preparation,
            )
            .await
            {
                Ok(Ok(Ok(prepared))) => prepared,
                Ok(Ok(Err(error))) => return Err(ControlClientError::from(error)),
                Ok(Err(error)) => {
                    return Err(ControlClientError::from(
                        LifecycleApiError::ResumeObservationSource {
                            message: format!(
                                "portable observation preparation task failed: {error}"
                            ),
                        },
                    ));
                }
                Err(_) => {
                    cancellation_guard.cancel();
                    return Err(ControlClientError::from(
                        LifecycleApiError::ResumeObservationSource {
                            message: String::from(
                                "portable observation preparation deadline elapsed",
                            ),
                        },
                    ));
                }
            };
            let commit_deadline = prepared.context().deadline();
            let mut control_plane = match tokio::time::timeout_at(
                tokio::time::Instant::from_std(commit_deadline),
                self.control_plane.lock(),
            )
            .await
            {
                Ok(control_plane) => control_plane,
                Err(_) => {
                    cancellation_guard.cancel();
                    return Err(ControlClientError::from(
                        LifecycleApiError::ResumeObservationSource {
                            message: String::from(
                                "portable observation preparation deadline elapsed before publication",
                            ),
                        },
                    ));
                }
            };
            let response = control_plane
                .commit_observation_resume(prepared)
                .await
                .map_err(ControlClientError::from)?;
            cancellation_guard.disarm();
            Ok(response)
        })
    }

    fn list_sessions(&self) -> ControlClientFuture<'_, ListSessionsResponse> {
        Box::pin(async move { Ok(self.control_plane.lock().await.list_sessions()) })
    }

    fn destroy_session(
        &self,
        request: DestroySessionRequest,
    ) -> ControlClientFuture<'_, DestroySessionResponse> {
        Box::pin(async move {
            self.control_plane
                .lock()
                .await
                .destroy_session(request)
                .await
                .map_err(ControlClientError::from)
        })
    }

    fn get_reproduction(
        &self,
        request: GetReproductionRequest,
    ) -> ControlClientFuture<'_, GetReproductionResponse> {
        Box::pin(async move {
            self.control_plane
                .lock()
                .await
                .get_reproduction(request)
                .map_err(ControlClientError::from)
        })
    }

    fn control_attach(
        &self,
        request: AttachRequest,
    ) -> ControlClientFuture<'_, ClientControlStream> {
        Box::pin(async move {
            let control_plane = Arc::clone(&self.control_plane);
            let streaming_session = control_plane
                .lock()
                .await
                .streaming_session(request.session)?;
            let stream = streaming_session.control(request)?;
            let command_control_plane = Arc::clone(&control_plane);
            Ok(ClientControlStream::InProcessLifecycle(
                InProcessLifecycleControlStream::new(Box::new(stream), move |request| {
                    let command_control_plane = Arc::clone(&command_control_plane);
                    async move {
                        command_control_plane
                            .lock()
                            .await
                            .send_streaming_command(request)
                            .await
                    }
                }),
            ))
        })
    }

    fn control_send(&self, request: SendRequest) -> ControlClientFuture<'_, SendResponse> {
        Box::pin(async move {
            self.control_plane
                .lock()
                .await
                .send_streaming_command(request)
                .await
        })
    }

    fn watch_attach(&self, request: AttachRequest) -> ControlClientFuture<'_, ClientWatchStream> {
        Box::pin(async move {
            let streaming_session = self
                .control_plane
                .lock()
                .await
                .streaming_session(request.session)?;
            Ok(ClientWatchStream::InProcess(Box::new(
                streaming_session.watch(request)?,
            )))
        })
    }

    fn send_command(&self, request: SendRequest) -> ControlClientFuture<'_, SendResponse> {
        Box::pin(async move {
            self.control_plane
                .lock()
                .await
                .send_streaming_command(request)
                .await
        })
    }
}
