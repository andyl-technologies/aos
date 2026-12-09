//! Transport-agnostic control client trait and client handles.
//!
//! This module owns the client boundary: callers use one typed
//! [`ControlClient`] trait while implementations choose either the same-process
//! session actor path or the HTTP/2 RPC path. The two paths intentionally share
//! [`ControlWireModel`], which is backed by the frozen RPC ABI message encoder.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use crucible_control_api::lifecycle::{
    CreateSessionRequest, CreateSessionResponse, DestroySessionRequest, DestroySessionResponse,
    GetReproductionRequest, GetReproductionResponse, LifecycleApiError, ListScenariosResponse,
    ListSessionsResponse, ResumeSessionRequest, ResumeSessionResponse, SessionRef,
};
use crucible_control_api::rpc_abi::RpcStatusCode;
use crucible_control_api::session_mapping::api_command_for_session_command;
use crucible_control_api::streaming::{
    AttachRequest, Attached, SendRequest, SendResponse, StreamingApiError, StreamingEventFrame,
    StreamingStateUpdateFrame,
};
use crucible_engine::{
    Configuration, ContentHash, DebugGdbEndpoint, ExecutionFingerprint, FingerprintSample, NodeId,
    Schedule, VirtualTime,
};
use crucible_session::{
    DebugControllerLease, EngineSnapshot, QueryResult, SessionCommand, SessionCommandKind,
};
use tokio::sync::mpsc;

pub use crucible_control_api::wire_model::{
    ControlTransportKind, ControlWireModel, HelloRequest, HelloResponse,
};

mod debug;
mod error;
mod query_result;
mod resource_limit;
mod streams;
mod transport;
mod wire_decode;
mod wire_encode;
mod wire_parse;

pub use debug::{DebugControllerAccess, DebugControllerAcquisition, WritableDebugBranch};
pub use error::ControlClientError;
pub use streams::{
    ClientControlStream, ClientWatchStream, InProcessLifecycleControlStream, LocalControlStream,
    LocalWatchStream, RpcControlStream, RpcWatchStream,
};
pub use transport::{RpcControlClient, RpcEndpoint, RpcMutualTlsConfig, RpcTransportProtocol};

#[cfg(test)]
use crucible_control_api::lifecycle::SessionId;
#[cfg(test)]
use crucible_control_api::open_set::{
    OpenSetEventEnvelope, OpenSetEventSource, OpenSetEventTime, OpenSetPayload,
};
#[cfg(test)]
use crucible_control_api::streaming::StateUpdate;
#[cfg(test)]
use crucible_engine::{EventLevel, Seed};
#[cfg(test)]
use crucible_session::{EventLogCursor, LiveStateKind};
#[cfg(test)]
use wire_decode::{decode_error_response, decode_streaming_event_frame};

use query_result::*;
use transport::{RPC_STREAM_PENDING_FRAME_CAPACITY, RpcStreamingFrame};
use wire_decode::{
    decode_debug_controller_acquire_response, decode_debug_relay_read_response,
    require_rpc_error_status,
};
use wire_parse::{
    expect_header, parse_breakpoint_firings_fields, parse_engine_state_field, parse_hex_bytes,
    parse_hex_bytes_field, parse_hex_string, parse_hex_string_field, parse_lifecycle_state_field,
    parse_optional_checkpoint_field, parse_prefixed_line, parse_required_content_hash_field,
    parse_seed_field, parse_u64_field, parse_u64_line, parse_usize_field,
    reject_extra_query_result_fields, reject_trailing, response_text,
};

/// Boxed asynchronous result returned by [`ControlClient`] methods.
pub type ControlClientFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, ControlClientError>> + Send + 'a>>;

/// Typed, asynchronous control-plane client shared by in-process and RPC paths.
pub trait ControlClient {
    /// Returns the transport used by this client.
    #[must_use]
    fn transport(&self) -> ControlTransportKind;

    /// Returns the serialized message model used by this client.
    #[must_use]
    fn wire_model(&self) -> ControlWireModel;

    /// Negotiates protocol compatibility and returns endpoint capabilities.
    ///
    /// # Errors
    ///
    /// Returns [`ControlClientError::RpcAbi`] when the client offers an
    /// a protocol version other than the sole version admitted by this build.
    fn hello(&self, request: HelloRequest) -> ControlClientFuture<'_, HelloResponse>;

    /// Lists scenarios known by the control plane.
    ///
    /// # Errors
    ///
    /// Returns [`ControlClientError`] when the transport rejects the request or
    /// when this client handle does not implement lifecycle discovery.
    fn list_scenarios(&self) -> ControlClientFuture<'_, ListScenariosResponse> {
        Box::pin(async move {
            Err(ControlClientError::UnsupportedLifecycleMethod {
                method: "ListScenarios",
            })
        })
    }

    /// Creates a session through the lifecycle unary API.
    ///
    /// # Errors
    ///
    /// Returns [`ControlClientError`] when the transport rejects the request,
    /// the lifecycle server rejects the scenario, or this client handle does not
    /// implement lifecycle creation.
    fn create_session(
        &self,
        _request: CreateSessionRequest,
    ) -> ControlClientFuture<'_, CreateSessionResponse> {
        Box::pin(async move {
            Err(ControlClientError::UnsupportedLifecycleMethod {
                method: "CreateSession",
            })
        })
    }

    /// Resumes a session through the lifecycle unary API.
    ///
    /// # Errors
    ///
    /// Returns [`ControlClientError`] when the transport rejects the request,
    /// the lifecycle server rejects the checkpoint closure, or this client
    /// handle does not implement lifecycle resume.
    fn resume_session(
        &self,
        _request: ResumeSessionRequest,
    ) -> ControlClientFuture<'_, ResumeSessionResponse> {
        Box::pin(async move {
            Err(ControlClientError::UnsupportedLifecycleMethod {
                method: "ResumeSession",
            })
        })
    }

    /// Lists sessions from the lifecycle registry and live mirrors.
    ///
    /// # Errors
    ///
    /// Returns [`ControlClientError`] when the transport rejects the request or
    /// when this client handle does not implement lifecycle listing.
    fn list_sessions(&self) -> ControlClientFuture<'_, ListSessionsResponse> {
        Box::pin(async move {
            Err(ControlClientError::UnsupportedLifecycleMethod {
                method: "ListSessions",
            })
        })
    }

    /// Destroys a session through the lifecycle unary API.
    ///
    /// # Errors
    ///
    /// Returns [`ControlClientError`] when the transport rejects the request,
    /// the lifecycle server rejects the epoch, or this client handle does not
    /// implement lifecycle destruction.
    fn destroy_session(
        &self,
        _request: DestroySessionRequest,
    ) -> ControlClientFuture<'_, DestroySessionResponse> {
        Box::pin(async move {
            Err(ControlClientError::UnsupportedLifecycleMethod {
                method: "DestroySession",
            })
        })
    }

    /// Returns the deterministic reproduction context for a session.
    ///
    /// # Errors
    ///
    /// Returns [`ControlClientError`] when the transport rejects the request,
    /// the lifecycle server rejects the epoch, or this client handle does not
    /// implement reproduction-context retrieval.
    fn get_reproduction(
        &self,
        _request: GetReproductionRequest,
    ) -> ControlClientFuture<'_, GetReproductionResponse> {
        Box::pin(async move {
            Err(ControlClientError::UnsupportedLifecycleMethod {
                method: "GetReproduction",
            })
        })
    }

    /// Attaches the bidirectional `Control` stream.
    ///
    /// # Errors
    ///
    /// Returns [`ControlClientError`] when the transport rejects the request or
    /// when this client handle does not implement streaming attach.
    fn control_attach(
        &self,
        _request: AttachRequest,
    ) -> ControlClientFuture<'_, ClientControlStream> {
        Box::pin(async move {
            Err(ControlClientError::UnsupportedLifecycleMethod { method: "Control" })
        })
    }

    /// Dispatches one command envelope over the bidirectional `Control` stream.
    ///
    /// # Errors
    ///
    /// Returns [`ControlClientError`] when the transport rejects the request or
    /// when this client handle does not implement streaming command dispatch.
    fn control_send(&self, _request: SendRequest) -> ControlClientFuture<'_, SendResponse> {
        Box::pin(async move {
            Err(ControlClientError::UnsupportedLifecycleMethod {
                method: "Control.Send",
            })
        })
    }

    /// Attaches the read-only `Watch` stream.
    ///
    /// # Errors
    ///
    /// Returns [`ControlClientError`] when the transport rejects the request or
    /// when this client handle does not implement watch attach.
    fn watch_attach(&self, _request: AttachRequest) -> ControlClientFuture<'_, ClientWatchStream> {
        Box::pin(
            async move { Err(ControlClientError::UnsupportedLifecycleMethod { method: "Watch" }) },
        )
    }

    /// Dispatches one unary `Send` command.
    ///
    /// # Errors
    ///
    /// Returns [`ControlClientError`] when the transport rejects the request or
    /// when this client handle does not implement unary command dispatch.
    fn send_command(&self, _request: SendRequest) -> ControlClientFuture<'_, SendResponse> {
        Box::pin(
            async move { Err(ControlClientError::UnsupportedLifecycleMethod { method: "Send" }) },
        )
    }
}

/// Verifies that two client transports expose the same serialized wire model.
///
/// # Errors
///
/// Returns [`ControlClientError::WireModelMismatch`] when the two clients would
/// serialize typed API messages differently.
pub fn assert_shared_wire_model<A, B>(
    left: &A,
    right: &B,
) -> Result<ControlWireModel, ControlClientError>
where
    A: ControlClient,
    B: ControlClient,
{
    let left_model = left.wire_model();
    let right_model = right.wire_model();
    if left_model != right_model {
        return Err(ControlClientError::WireModelMismatch {
            left: left_model,
            right: right_model,
        });
    }
    let request = HelloRequest::new("crucible-api-wire-model-check", left_model.protocol_version);
    let left_request = left_model.encode_hello_request(&request);
    let right_request = right_model.encode_hello_request(&request);
    if left_request != right_request {
        return Err(ControlClientError::WireModelMismatch {
            left: left_model,
            right: right_model,
        });
    }
    let response = HelloResponse::new(
        "crucible-api-wire-model-check",
        left_model.protocol_version,
        left_model.payload_kinds,
        left.transport(),
    );
    let left_response = left_model.encode_hello_response(&response);
    let right_response = right_model.encode_hello_response(&response);
    if left_response != right_response {
        return Err(ControlClientError::WireModelMismatch {
            left: left_model,
            right: right_model,
        });
    }
    Ok(left_model)
}
