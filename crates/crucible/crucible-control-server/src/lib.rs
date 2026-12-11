//! Crucible session dispatch and authenticated HTTP/2 server integration.
//!
//! Module map: lifecycle owns actor registries and in-process client adapters;
//! streaming owns actor streams; server and transport_security own HTTP/2 and
//! TLS. Debug modules manage authorization, leases, and the standalone gateway.
//! Production QEMU lifecycle composition belongs to crucible-daemon.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod control_responsive;
pub mod debug_access;
pub mod debug_gateway;
pub mod debug_holders;
pub mod debug_relay;
pub mod event_log_stream;
pub mod in_process;
pub mod lifecycle;
pub mod server;
pub mod streaming;
pub mod transport_security;
pub use control_responsive::ControlResponsiveSessionProbe;
use crucible_control_api::*;
pub use debug_access::{DebugAuthorizationPolicy, DebugAuthorizationPolicyError};
pub use debug_gateway::{
    DEBUG_GATEWAY_STARTUP_TIMEOUT, DEBUG_GATEWAY_V1_CAPABILITY, DebugGatewayClientError,
    DebugGatewayControlClient, DebugGatewayProcess,
};
pub use event_log_stream::{ControlPlaneEventLog, SessionEventLogHub, SessionEventLogStream};
pub use in_process::InProcessControlClient;
#[cfg(any(test, feature = "test-double"))]
pub use lifecycle::QuiescentLifecycleLoop;
pub use lifecycle::{
    DebugRepositionDispatch, GuestIntrospectionDispatch, InProcessLifecycleClient,
    LifecycleControlPlane, LifecycleLoopFactory, ResumeObservationCancellation,
    ResumeObservationCancellationRegistration, ResumeObservationLoopFactory,
    ResumeObservationPreparationContext, ResumeReplayClosureValidationError,
    ResumeReplayClosureValidator, RetainedLifecycleLoopFactory, SessionLifetimeRetention,
};
pub use server::{
    LifecycleServerMode, serve_lifecycle_http2,
    serve_lifecycle_http2_mtls_with_mode_until_shutdown,
    serve_lifecycle_http2_with_debug_policy_until_shutdown, serve_lifecycle_http2_with_mode,
    serve_lifecycle_http2_with_mode_until_shutdown,
    serve_shared_lifecycle_http2_mtls_with_mode_until_shutdown,
    serve_shared_lifecycle_http2_with_debug_policy_until_shutdown,
};
pub use streaming::{ControlStream, InProcessStreamingSession, WatchStream};
pub use transport_security::{
    DebugTransportIdentity, MutualTlsServerConfigError, mutual_tls_acceptor_from_pem,
};

pub use server::spawn_shared_lifecycle_http2_mtls_with_mode_until_shutdown;
