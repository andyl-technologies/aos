//! HTTP/2 and mutual-TLS lifecycle server entry points and router wiring.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::Extension;
use axum::routing::post;
use crucible_control_api::lifecycle::{LifecycleApiError, SessionRef};
use crucible_engine::{QuantumLoop, ScenarioDef, ScenarioDefForm, Seed};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use hyper_util::service::TowerToHyperService;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, OwnedMutexGuard, Semaphore, watch};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;

use crate::DebugAuthorizationPolicy;
use crate::debug_holders::DebugControllerHolderRegistry;
use crate::debug_relay::DebugRelayRegistry;
use crate::lifecycle::LifecycleControlPlane;
use crate::transport_security::DebugTransportIdentity;

use super::body::RPC_BODY_IN_FLIGHT_MAX_BYTES;
use super::debug_handlers::{
    handle_debug_attach, handle_debug_controller_acquire, handle_debug_controller_release,
    handle_debug_guest_exchange, handle_debug_guest_fork, handle_debug_relay_close,
    handle_debug_relay_open, handle_debug_relay_read, handle_debug_relay_write,
};
use super::debug_reposition::{
    handle_debug_goto, handle_debug_reverse_continue, handle_debug_reverse_step,
};
use super::handlers::{
    handle_control_attach, handle_control_send, handle_create_session, handle_destroy_session,
    handle_get_reproduction, handle_list_scenarios, handle_list_sessions, handle_resume_session,
    handle_rpc_hello, handle_send_command, handle_watch_attach,
};

pub(super) type SharedLifecycleControlPlane<L, F> = Arc<Mutex<LifecycleControlPlane<L, F>>>;

const TLS_CONNECTION_LIMIT: usize = 256;
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const TLS_SHUTDOWN_GRACE_PERIOD: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug)]
pub(super) struct TlsTransportLimits {
    pub(super) maximum_connections: usize,
    pub(super) handshake_timeout: Duration,
    pub(super) shutdown_grace_period: Duration,
}

impl Default for TlsTransportLimits {
    fn default() -> Self {
        Self {
            maximum_connections: TLS_CONNECTION_LIMIT,
            handshake_timeout: TLS_HANDSHAKE_TIMEOUT,
            shutdown_grace_period: TLS_SHUTDOWN_GRACE_PERIOD,
        }
    }
}

/// Runtime policy for the HTTP/2 lifecycle server.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LifecycleServerMode {
    read_only: bool,
}

impl LifecycleServerMode {
    /// Builds the default read-write server mode.
    #[must_use]
    pub const fn read_write() -> Self {
        Self { read_only: false }
    }

    /// Builds a mode that rejects state-mutating lifecycle and control calls.
    #[must_use]
    pub const fn read_only() -> Self {
        Self { read_only: true }
    }

    /// Returns whether the server rejects state-mutating calls.
    #[must_use]
    pub const fn is_read_only(self) -> bool {
        self.read_only
    }
}

pub(super) struct Http2LifecycleState<L, F> {
    pub(super) control_plane: SharedLifecycleControlPlane<L, F>,
    pub(super) mode: LifecycleServerMode,
    pub(super) shutdown: watch::Receiver<bool>,
    pub(super) debug_authorization: DebugAuthorizationPolicy,
    pub(super) debug_holders: Arc<Mutex<DebugControllerHolderRegistry>>,
    pub(super) debug_relays: Arc<Mutex<DebugRelayRegistry>>,
    pub(super) rpc_body_budget: Arc<Semaphore>,
}

impl<L, F> Clone for Http2LifecycleState<L, F> {
    fn clone(&self) -> Self {
        Self {
            control_plane: Arc::clone(&self.control_plane),
            mode: self.mode,
            shutdown: self.shutdown.clone(),
            debug_authorization: self.debug_authorization.clone(),
            debug_holders: Arc::clone(&self.debug_holders),
            debug_relays: Arc::clone(&self.debug_relays),
            rpc_body_budget: Arc::clone(&self.rpc_body_budget),
        }
    }
}

pub(super) async fn debug_operation_guard<L, F>(
    state: &Http2LifecycleState<L, F>,
    session: SessionRef,
) -> OwnedMutexGuard<()>
where
    L: QuantumLoop + Send + 'static,
    F: Fn(&ScenarioDef, Option<&ScenarioDefForm>, Seed) -> Result<L, LifecycleApiError>,
{
    let gate = match state
        .control_plane
        .lock()
        .await
        .debug_operation_gate(session)
    {
        Ok(gate) => gate,
        Err(_) => Arc::new(Mutex::new(())),
    };
    gate.lock_owned().await
}

/// Runs an authorized actor operation while retaining its session gate after caller cancellation.
pub(super) async fn complete_debug_operation<T>(
    guard: OwnedMutexGuard<()>,
    operation: impl Future<Output = T> + Send + 'static,
) -> Result<T, LifecycleApiError>
where
    T: Send + 'static,
{
    tokio::spawn(async move {
        let _guard = guard;
        operation.await
    })
    .await
    .map_err(|error| LifecycleApiError::ActorFailed {
        message: format!("debug operation task failed: {error}"),
    })
}

/// Serves a [`LifecycleControlPlane`] over the Crucible HTTP/2 RPC transport.
///
/// The function binds no sockets itself; callers supply an already-bound
/// listener so command-line and test harness code can decide whether to use a
/// stable or ephemeral address.
///
/// # Errors
///
/// Returns the underlying `axum` server I/O error if the listener fails while
/// serving requests.
pub async fn serve_lifecycle_http2<L, F>(
    listener: TcpListener,
    control_plane: LifecycleControlPlane<L, F>,
) -> Result<(), std::io::Error>
where
    L: QuantumLoop + Send + 'static,
    F: Fn(&ScenarioDef, Option<&ScenarioDefForm>, Seed) -> Result<L, LifecycleApiError>
        + Send
        + Sync
        + 'static,
{
    serve_lifecycle_http2_with_mode(listener, control_plane, LifecycleServerMode::read_write())
        .await
}

/// Serves a [`LifecycleControlPlane`] over HTTP/2 with an explicit server mode.
///
/// Use [`LifecycleServerMode::read_only`] when the daemon should accept only
/// observation calls and reject lifecycle or session-control mutations.
///
/// # Errors
///
/// Returns the underlying `axum` server I/O error if the listener fails while
/// serving requests.
pub async fn serve_lifecycle_http2_with_mode<L, F>(
    listener: TcpListener,
    control_plane: LifecycleControlPlane<L, F>,
    mode: LifecycleServerMode,
) -> Result<(), std::io::Error>
where
    L: QuantumLoop + Send + 'static,
    F: Fn(&ScenarioDef, Option<&ScenarioDefForm>, Seed) -> Result<L, LifecycleApiError>
        + Send
        + Sync
        + 'static,
{
    serve_lifecycle_http2_with_mode_until_shutdown(
        listener,
        control_plane,
        mode,
        std::future::pending(),
    )
    .await
}

/// Serves a [`LifecycleControlPlane`] over HTTP/2 until a shutdown future resolves.
///
/// This variant is used by process-level hosts that need clean signal-driven
/// termination while preserving the same router and transport behavior as
/// [`serve_lifecycle_http2_with_mode`].
///
/// # Errors
///
/// Returns the underlying `axum` server I/O error if the listener fails while
/// serving requests.
pub async fn serve_lifecycle_http2_with_mode_until_shutdown<L, F, S>(
    listener: TcpListener,
    control_plane: LifecycleControlPlane<L, F>,
    mode: LifecycleServerMode,
    shutdown: S,
) -> Result<(), std::io::Error>
where
    L: QuantumLoop + Send + 'static,
    F: Fn(&ScenarioDef, Option<&ScenarioDefForm>, Seed) -> Result<L, LifecycleApiError>
        + Send
        + Sync
        + 'static,
    S: Future<Output = ()> + Send + 'static,
{
    serve_lifecycle_http2_with_debug_policy_until_shutdown(
        listener,
        control_plane,
        mode,
        DebugAuthorizationPolicy::deny_all(),
        shutdown,
    )
    .await
}

/// Serves cleartext HTTP/2 with an explicit debugger authorization policy.
///
/// This function does not authenticate its transport. It is intended only for
/// an explicitly trusted listener whose role is represented by
/// `debug_authorization`.
///
/// # Errors
///
/// Returns the underlying server I/O error if the listener fails while serving
/// requests.
pub async fn serve_lifecycle_http2_with_debug_policy_until_shutdown<L, F, S>(
    listener: TcpListener,
    control_plane: LifecycleControlPlane<L, F>,
    mode: LifecycleServerMode,
    debug_authorization: DebugAuthorizationPolicy,
    shutdown: S,
) -> Result<(), std::io::Error>
where
    L: QuantumLoop + Send + 'static,
    F: Fn(&ScenarioDef, Option<&ScenarioDefForm>, Seed) -> Result<L, LifecycleApiError>
        + Send
        + Sync
        + 'static,
    S: Future<Output = ()> + Send + 'static,
{
    serve_shared_lifecycle_http2_with_debug_policy_until_shutdown(
        listener,
        Arc::new(Mutex::new(control_plane)),
        mode,
        debug_authorization,
        shutdown,
    )
    .await
}

/// Serves cleartext HTTP/2 over an already shared lifecycle control plane.
///
/// This owner-composition entry point lets another daemon-local service admit
/// sessions into the exact registry served by the debugger relay.
///
/// # Errors
///
/// Returns the underlying server I/O error if the listener fails while serving.
pub async fn serve_shared_lifecycle_http2_with_debug_policy_until_shutdown<L, F, S>(
    listener: TcpListener,
    control_plane: SharedLifecycleControlPlane<L, F>,
    mode: LifecycleServerMode,
    debug_authorization: DebugAuthorizationPolicy,
    shutdown: S,
) -> Result<(), std::io::Error>
where
    L: QuantumLoop + Send + 'static,
    F: Fn(&ScenarioDef, Option<&ScenarioDefForm>, Seed) -> Result<L, LifecycleApiError>
        + Send
        + Sync
        + 'static,
    S: Future<Output = ()> + Send + 'static,
{
    let (shutdown_sender, shutdown_receiver) = watch::channel(false);
    let app = lifecycle_router(Http2LifecycleState {
        control_plane,
        mode,
        shutdown: shutdown_receiver.clone(),
        debug_authorization,
        debug_holders: Arc::new(Mutex::new(DebugControllerHolderRegistry::default())),
        debug_relays: Arc::new(Mutex::new(DebugRelayRegistry::default())),
        rpc_body_budget: Arc::new(Semaphore::new(RPC_BODY_IN_FLIGHT_MAX_BYTES)),
    });
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown.await;
            let _ = shutdown_sender.send(true);
        })
        .await
}

/// Serves the lifecycle API over HTTP/2 with mandatory mutual TLS.
///
/// The caller supplies an acceptor configured to validate client certificates.
/// Each connection receives a [`DebugTransportIdentity`] request extension
/// derived from its authenticated leaf certificate for debugger authorization.
/// TLS handshake failures affect only the rejected connection.
///
/// # Errors
///
/// Returns an I/O error when the listening socket cannot accept connections.
pub async fn serve_lifecycle_http2_mtls_with_mode_until_shutdown<L, F, S>(
    listener: TcpListener,
    control_plane: LifecycleControlPlane<L, F>,
    mode: LifecycleServerMode,
    tls_acceptor: TlsAcceptor,
    debug_authorization: DebugAuthorizationPolicy,
    shutdown: S,
) -> Result<(), std::io::Error>
where
    L: QuantumLoop + Send + 'static,
    F: Fn(&ScenarioDef, Option<&ScenarioDefForm>, Seed) -> Result<L, LifecycleApiError>
        + Send
        + Sync
        + 'static,
    S: Future<Output = ()> + Send + 'static,
{
    serve_shared_lifecycle_http2_mtls_with_mode_until_shutdown(
        listener,
        Arc::new(Mutex::new(control_plane)),
        mode,
        tls_acceptor,
        debug_authorization,
        shutdown,
    )
    .await
}

/// Serves mutual-TLS HTTP/2 over an already shared lifecycle control plane.
///
/// # Errors
///
/// Returns an I/O error when the listener cannot accept or serve connections.
pub async fn serve_shared_lifecycle_http2_mtls_with_mode_until_shutdown<L, F, S>(
    listener: TcpListener,
    control_plane: SharedLifecycleControlPlane<L, F>,
    mode: LifecycleServerMode,
    tls_acceptor: TlsAcceptor,
    debug_authorization: DebugAuthorizationPolicy,
    shutdown: S,
) -> Result<(), std::io::Error>
where
    L: QuantumLoop + Send + 'static,
    F: Fn(&ScenarioDef, Option<&ScenarioDefForm>, Seed) -> Result<L, LifecycleApiError>
        + Send
        + Sync
        + 'static,
    S: Future<Output = ()> + Send + 'static,
{
    serve_shared_lifecycle_http2_mtls_with_limits_until_shutdown(
        listener,
        control_plane,
        mode,
        tls_acceptor,
        debug_authorization,
        TlsTransportLimits::default(),
        shutdown,
    )
    .await
}

pub(super) async fn serve_shared_lifecycle_http2_mtls_with_limits_until_shutdown<L, F, S>(
    listener: TcpListener,
    control_plane: SharedLifecycleControlPlane<L, F>,
    mode: LifecycleServerMode,
    tls_acceptor: TlsAcceptor,
    debug_authorization: DebugAuthorizationPolicy,
    limits: TlsTransportLimits,
    shutdown: S,
) -> Result<(), std::io::Error>
where
    L: QuantumLoop + Send + 'static,
    F: Fn(&ScenarioDef, Option<&ScenarioDefForm>, Seed) -> Result<L, LifecycleApiError>
        + Send
        + Sync
        + 'static,
    S: Future<Output = ()> + Send + 'static,
{
    let (shutdown_sender, shutdown_receiver) = watch::channel(false);
    let app = lifecycle_router(Http2LifecycleState {
        control_plane,
        mode,
        shutdown: shutdown_receiver.clone(),
        debug_authorization,
        debug_holders: Arc::new(Mutex::new(DebugControllerHolderRegistry::default())),
        debug_relays: Arc::new(Mutex::new(DebugRelayRegistry::default())),
        rpc_body_budget: Arc::new(Semaphore::new(RPC_BODY_IN_FLIGHT_MAX_BYTES)),
    });
    tokio::pin!(shutdown);
    let mut connections = JoinSet::new();
    let connection_permits = Arc::new(Semaphore::new(limits.maximum_connections));

    loop {
        tokio::select! {
            biased;
            () = &mut shutdown => {
                let _ = shutdown_sender.send(true);
                break;
            }
            _completed = connections.join_next(), if !connections.is_empty() => {}
            result = listener.accept() => {
                let (stream, _peer) = result?;
                let Ok(permit) = Arc::clone(&connection_permits).try_acquire_owned() else {
                    continue;
                };
                let acceptor = tls_acceptor.clone();
                let app = app.clone();
                let connection_shutdown = shutdown_receiver.clone();
                connections.spawn(async move {
                    let _permit = permit;
                    serve_authenticated_connection(
                        stream,
                        acceptor,
                        app,
                        connection_shutdown,
                        limits,
                    )
                    .await;
                });
            }
        }
    }

    let drain_connections = async { while connections.join_next().await.is_some() {} };
    if tokio::time::timeout(limits.shutdown_grace_period, drain_connections)
        .await
        .is_err()
    {
        connections.abort_all();
        while connections.join_next().await.is_some() {}
    }
    Ok(())
}

pub(super) async fn serve_authenticated_connection(
    stream: tokio::net::TcpStream,
    acceptor: TlsAcceptor,
    app: Router,
    mut shutdown: watch::Receiver<bool>,
    limits: TlsTransportLimits,
) {
    let handshake = tokio::time::timeout(limits.handshake_timeout, acceptor.accept(stream));
    let tls_stream = tokio::select! {
        biased;
        () = wait_for_shutdown(&mut shutdown) => return,
        result = handshake => {
            let Ok(Ok(tls_stream)) = result else {
                return;
            };
            tls_stream
        }
    };
    let Some(certificate) = tls_stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certificates| certificates.first())
    else {
        return;
    };
    let identity = DebugTransportIdentity::from_leaf_certificate(certificate.as_ref());
    let authenticated_app = app.layer(Extension(identity));
    let service = TowerToHyperService::new(authenticated_app);
    let io = TokioIo::new(tls_stream);
    let builder = auto::Builder::new(TokioExecutor::new());
    let connection = builder.serve_connection(io, service);
    tokio::pin!(connection);
    tokio::select! {
        biased;
        _result = &mut connection => {}
        changed = shutdown.changed() => {
            if changed.is_ok() && *shutdown.borrow() {
                connection.as_mut().graceful_shutdown();
                let _ = tokio::time::timeout(
                    limits.shutdown_grace_period,
                    connection.as_mut(),
                )
                .await;
            }
        }
    }
}

async fn wait_for_shutdown(shutdown: &mut watch::Receiver<bool>) {
    if *shutdown.borrow() {
        return;
    }

    while shutdown.changed().await.is_ok() {
        if *shutdown.borrow() {
            return;
        }
    }
}

pub(super) fn lifecycle_router<L, F>(state: Http2LifecycleState<L, F>) -> Router
where
    L: QuantumLoop + Send + 'static,
    F: Fn(&ScenarioDef, Option<&ScenarioDefForm>, Seed) -> Result<L, LifecycleApiError>
        + Send
        + Sync
        + 'static,
{
    Router::new()
        .route("/crucible.rpc/hello", post(handle_rpc_hello::<L, F>))
        .route(
            "/crucible.rpc/list-scenarios",
            post(handle_list_scenarios::<L, F>),
        )
        .route(
            "/crucible.rpc/create-session",
            post(handle_create_session::<L, F>),
        )
        .route(
            "/crucible.rpc/resume-session",
            post(handle_resume_session::<L, F>),
        )
        .route(
            "/crucible.rpc/list-sessions",
            post(handle_list_sessions::<L, F>),
        )
        .route(
            "/crucible.rpc/destroy-session",
            post(handle_destroy_session::<L, F>),
        )
        .route(
            "/crucible.rpc/get-reproduction",
            post(handle_get_reproduction::<L, F>),
        )
        .route(
            "/crucible.rpc/control/attach",
            post(handle_control_attach::<L, F>),
        )
        .route(
            "/crucible.rpc/control/send",
            post(handle_control_send::<L, F>),
        )
        .route("/crucible.rpc/watch", post(handle_watch_attach::<L, F>))
        .route("/crucible.rpc/send", post(handle_send_command::<L, F>))
        .route(
            "/crucible.rpc/debug/controller/acquire",
            post(handle_debug_controller_acquire::<L, F>),
        )
        .route(
            "/crucible.rpc/debug/controller/release",
            post(handle_debug_controller_release::<L, F>),
        )
        .route(
            "/crucible.rpc/debug/attach",
            post(handle_debug_attach::<L, F>),
        )
        .route("/crucible.rpc/debug/goto", post(handle_debug_goto::<L, F>))
        .route(
            "/crucible.rpc/debug/reverse-step",
            post(handle_debug_reverse_step::<L, F>),
        )
        .route(
            "/crucible.rpc/debug/reverse-continue",
            post(handle_debug_reverse_continue::<L, F>),
        )
        .route(
            "/crucible.rpc/debug/relay/open",
            post(handle_debug_relay_open::<L, F>),
        )
        .route(
            "/crucible.rpc/debug/relay/write",
            post(handle_debug_relay_write::<L, F>),
        )
        .route(
            "/crucible.rpc/debug/relay/read",
            post(handle_debug_relay_read::<L, F>),
        )
        .route(
            "/crucible.rpc/debug/relay/close",
            post(handle_debug_relay_close::<L, F>),
        )
        .route(
            "/crucible.rpc/debug/guest/exchange",
            post(handle_debug_guest_exchange::<L, F>),
        )
        .route(
            "/crucible.rpc/debug/guest/fork",
            post(handle_debug_guest_fork::<L, F>),
        )
        .with_state(state)
}

/// Starts an authenticated shared lifecycle server on the current Tokio runtime.
///
/// The returned task retains listener and registry ownership until shutdown;
/// callers can join or cancel it using the ordinary Tokio task interface.
///
/// # Panics
///
/// Panics if no Tokio runtime is active.
pub fn spawn_shared_lifecycle_http2_mtls_with_mode_until_shutdown<L, F, S>(
    listener: TcpListener,
    control_plane: SharedLifecycleControlPlane<L, F>,
    mode: LifecycleServerMode,
    tls_acceptor: TlsAcceptor,
    debug_authorization: DebugAuthorizationPolicy,
    shutdown: S,
) -> tokio::task::JoinHandle<Result<(), std::io::Error>>
where
    L: QuantumLoop + Send + 'static,
    F: Fn(&ScenarioDef, Option<&ScenarioDefForm>, Seed) -> Result<L, LifecycleApiError>
        + Send
        + Sync
        + 'static,
    S: Future<Output = ()> + Send + 'static,
{
    tokio::spawn(serve_shared_lifecycle_http2_mtls_with_mode_until_shutdown(
        listener,
        control_plane,
        mode,
        tls_acceptor,
        debug_authorization,
        shutdown,
    ))
}
