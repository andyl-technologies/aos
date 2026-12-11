//! HTTP/2 daemon transport for the lifecycle and streaming control API.
//!
//! The server owns only transport concerns. It accepts the same canonical text
//! RPC ABI that [`crucible_control_client::RpcControlClient`] emits, dispatches into a
//! [`LifecycleControlPlane`], and serializes lifecycle, `Control`, `Watch`, and
//! unary `Send` responses without taking ownership of scheduler semantics.

use std::convert::Infallible;
#[cfg(test)]
use std::sync::Arc;

#[cfg(test)]
use axum::Router;
use axum::body::Body;
use axum::extract::{Extension, State};
#[cfg(test)]
use axum::http::header::CONTENT_LENGTH;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use bytes::Bytes;
use crucible_control_api::lifecycle::{
    CreateSessionResponse, DestroySessionResponse, GetReproductionResponse, LifecycleApiError,
    ListScenariosResponse, ListSessionsResponse, ReproductionCommandRecord,
    ReproductionCommandResult, ResumeSessionResponse, SessionId, SessionRef,
};
use crucible_control_api::open_set::{
    OpenSetAttributeValue, OpenSetEventSource, open_set_command_kind,
};
use crucible_control_api::rpc_abi::{RpcStatusCode, rpc_status_code_wire_name};
use crucible_control_api::session_mapping::API_COMMAND_MAPPINGS;
use crucible_control_api::streaming::{
    Attached, CommandResultStatus, SendResponse, StateUpdate, StreamingApiError,
    StreamingEventFrame, StreamingFrame, StreamingStateUpdateFrame,
};
use crucible_control_api::*;
#[cfg(test)]
use crucible_engine::Checkpoint;
use crucible_engine::{
    ContentHash, EventLevel, GdbListen, NodeId, QuantumLoop, ScenarioDef, ScenarioDefForm,
    Schedule, Seed,
};
use crucible_qemu_protocol::guest_introspection::GuestIntrospectionRecord;
#[cfg(test)]
use crucible_session::SessionCommand;
use crucible_session::{
    BreakpointDisposition, DebugCapability, DebugClientId, DebugControllerLease, DebugRole,
    EngineState, LifecycleStateKind, LiveStateKind, Outcome, OutcomeKind, PauseReason, QueryKind,
    QueryResult, SessionCommandKind, StepMode,
};
use futures_util::stream;
#[cfg(test)]
use tokio::net::TcpListener;
use tokio::sync::watch;
#[cfg(test)]
use tokio::sync::{Mutex, Semaphore};
#[cfg(test)]
use tokio_rustls::TlsAcceptor;

use crate::DebugAuthorizationPolicy;
#[cfg(test)]
use crate::debug_holders::DebugControllerHolderRegistry;
use crate::debug_holders::{DebugControllerHolderId, DebugHolderRelease};
use crate::debug_relay::DebugRelayRegistry;
#[cfg(test)]
use crate::lifecycle::LifecycleControlPlane;
use crate::streaming::{ControlStream, WatchStream};
use crate::transport_security::DebugTransportIdentity;

mod body;
mod debug_handlers;
mod debug_reposition;
mod debug_wire;
mod handlers;
mod http2;
mod query_wire;
mod request_wire;
mod resource_limit;
mod response_wire;

pub use http2::{
    LifecycleServerMode, serve_lifecycle_http2,
    serve_lifecycle_http2_mtls_with_mode_until_shutdown,
    serve_lifecycle_http2_with_debug_policy_until_shutdown, serve_lifecycle_http2_with_mode,
    serve_lifecycle_http2_with_mode_until_shutdown,
    serve_shared_lifecycle_http2_mtls_with_mode_until_shutdown,
    serve_shared_lifecycle_http2_with_debug_policy_until_shutdown,
    spawn_shared_lifecycle_http2_mtls_with_mode_until_shutdown,
};

use body::*;
use debug_handlers::*;
#[cfg(test)]
use debug_reposition::handle_debug_goto;
use debug_wire::*;
#[cfg(test)]
use handlers::*;
use http2::*;
use query_wire::*;
use request_wire::*;
use response_wire::*;

#[cfg(test)]
// crucible-lint: allow panic-shortcut -- test assertions use panic shortcuts for fixture setup and failure localization.
#[allow(clippy::expect_used)]
mod tests;
