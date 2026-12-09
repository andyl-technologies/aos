//! Control-client error vocabulary and shared wire-parse conversions.

use crucible_control_api::WireParseError;
use crucible_control_api::lifecycle::LifecycleApiError;
use crucible_control_api::rpc_abi::{RpcAbiError, RpcStatusCode};
use crucible_control_api::streaming::StreamingApiError;
use crucible_control_api::wire_model::ControlWireModel;
use thiserror::Error;

/// Error returned by transport-agnostic control clients.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum ControlClientError {
    /// Protocol negotiation failed.
    #[error("control client RPC ABI negotiation failed: {source}")]
    RpcAbi {
        /// Underlying RPC ABI error.
        #[from]
        source: RpcAbiError,
    },
    /// Lifecycle unary API operation failed.
    #[error("control client lifecycle operation failed: {source}")]
    Lifecycle {
        /// Underlying lifecycle API error.
        #[from]
        source: LifecycleApiError,
    },
    /// Streaming API operation failed.
    #[error("control client streaming operation failed: {source}")]
    Streaming {
        /// Underlying streaming API error.
        #[from]
        source: StreamingApiError,
    },
    /// This client handle does not implement a lifecycle unary method.
    #[error("control client does not support lifecycle method {method}")]
    UnsupportedLifecycleMethod {
        /// Unsupported lifecycle method name.
        method: &'static str,
    },
    /// The RPC transport cannot represent this command payload.
    #[error("control RPC command is unsupported: {message}")]
    UnsupportedRpcCommand {
        /// Deterministic unsupported-command detail.
        message: String,
    },
    /// Two client transports do not expose the same serialized wire model.
    #[error("control client wire models differ: left={left:?} right={right:?}")]
    WireModelMismatch {
        /// Wire model exposed by the left client.
        left: ControlWireModel,
        /// Wire model exposed by the right client.
        right: ControlWireModel,
    },
    /// The HTTP/2 client could not be built.
    #[error("failed to build HTTP/2 control client: {message}")]
    HttpClientBuild {
        /// Deterministic client-build failure detail.
        message: String,
    },
    /// An HTTP/2 request failed.
    #[error("HTTP/2 control request failed: {message}")]
    HttpRequest {
        /// Deterministic request failure detail.
        message: String,
    },
    /// The HTTP/2 endpoint returned a non-success status.
    #[error("HTTP/2 control request returned status {status}")]
    HttpStatus {
        /// Numeric HTTP status code.
        status: u16,
    },
    /// The RPC endpoint returned a typed non-success status.
    #[error("RPC control request failed with {status:?}: {message}")]
    RpcStatus {
        /// Closed RPC status returned by the endpoint.
        status: RpcStatusCode,
        /// Deterministic status detail.
        message: String,
    },
    /// The RPC response body could not be decoded.
    #[error("failed to decode control RPC response: {message}")]
    RpcDecode {
        /// Deterministic decode failure detail.
        message: String,
    },
}

impl From<WireParseError> for ControlClientError {
    fn from(error: WireParseError) -> Self {
        Self::RpcDecode {
            message: error.to_string(),
        }
    }
}
