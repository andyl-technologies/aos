//! Bounded HTTP/2 request body collection, in-flight budget, and read timeouts.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode, Version, header::CONTENT_LENGTH};
use axum::response::Response;
use bytes::{Bytes, BytesMut};
use crucible_control_api::rpc_abi::RpcStatusCode;
use crucible_control_api::{DEBUG_RELAY_CHUNK_MAX_BYTES, RESUME_SESSION_RPC_INLINE_MAX_BYTES};
use http_body_util::BodyExt;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::response_wire::{http2_response, typed_rpc_status_response};

// Resume inline HTTP/2 payloads are strictly bounded so a single frame cannot
// allocate multi-hundred-MiB hex bodies in host RAM. Larger payloads must use
// bounded chunked transfer or durable content-addressed artifact references.
pub(super) const RESUME_SESSION_RPC_BODY_MAX_BYTES: usize = RESUME_SESSION_RPC_INLINE_MAX_BYTES;
pub(super) const RPC_BODY_IN_FLIGHT_MAX_BYTES: usize = 64 * 1024 * 1024;
const RPC_BODY_READ_TIMEOUT: Duration = Duration::from_secs(15);

// Control-plane frames remain small, while session creation and streaming send
// accept bounded inline inputs. Each category has a fixed wire envelope so one
// request cannot grow with the available process memory.
pub(super) const SMALL_RPC_BODY_MAX_BYTES: usize = 64 * 1024;
pub(super) const CREATE_SESSION_RPC_BODY_MAX_BYTES: usize = 16 * 1024 * 1024;
pub(super) const SEND_RPC_BODY_MAX_BYTES: usize = 16 * 1024 * 1024;
pub(super) const DEBUG_RPC_BODY_MAX_BYTES: usize = DEBUG_RELAY_CHUNK_MAX_BYTES * 2 + 1024;

#[derive(Debug)]
pub(super) struct BoundedRpcBody {
    bytes: Bytes,
    _reservations: Vec<OwnedSemaphorePermit>,
}

impl std::ops::Deref for BoundedRpcBody {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.bytes
    }
}

impl BoundedRpcBody {
    pub(super) fn as_slice(&self) -> &[u8] {
        &self.bytes
    }
}

pub(super) async fn read_rpc_body(
    request: Request<Body>,
    max_bytes: usize,
    budget: &Arc<Semaphore>,
) -> Result<BoundedRpcBody, Box<Response>> {
    read_bounded_rpc_body(request, max_bytes, budget, "request-too-large").await
}

pub(super) async fn read_resume_session_rpc_body(
    request: Request<Body>,
    budget: &Arc<Semaphore>,
) -> Result<BoundedRpcBody, Box<Response>> {
    read_bounded_rpc_body(
        request,
        RESUME_SESSION_RPC_BODY_MAX_BYTES,
        budget,
        "resume-session-request-too-large",
    )
    .await
}

pub(super) async fn read_bounded_rpc_body(
    request: Request<Body>,
    max_bytes: usize,
    budget: &Arc<Semaphore>,
    too_large_code: &'static str,
) -> Result<BoundedRpcBody, Box<Response>> {
    read_bounded_rpc_body_with_timeout(
        request,
        max_bytes,
        budget,
        too_large_code,
        RPC_BODY_READ_TIMEOUT,
    )
    .await
}

pub(super) async fn read_bounded_rpc_body_with_timeout(
    request: Request<Body>,
    max_bytes: usize,
    budget: &Arc<Semaphore>,
    too_large_code: &'static str,
    read_timeout: Duration,
) -> Result<BoundedRpcBody, Box<Response>> {
    if request.version() != Version::HTTP_2 {
        return Err(Box::new(http2_response(
            StatusCode::BAD_REQUEST,
            "Crucible RPC requires HTTP/2",
        )));
    }
    let declared_too_large = request
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
        .is_some_and(|length| length > u64::try_from(max_bytes).unwrap_or(u64::MAX));
    if declared_too_large {
        return Err(Box::new(typed_rpc_status_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            RpcStatusCode::InvalidArgument,
            too_large_code,
            "RPC request exceeds its bounded wire envelope",
        )));
    }

    let collection =
        collect_bounded_rpc_body(request.into_body(), max_bytes, budget, too_large_code);
    let (body, reservations) = tokio::time::timeout(read_timeout, collection)
        .await
        .map_err(|_| {
            Box::new(typed_rpc_status_response(
                StatusCode::REQUEST_TIMEOUT,
                RpcStatusCode::InvalidArgument,
                "request-body-timeout",
                "RPC request body did not complete before its deadline",
            ))
        })??;

    Ok(BoundedRpcBody {
        bytes: body,
        _reservations: reservations,
    })
}

async fn collect_bounded_rpc_body(
    mut body: Body,
    max_bytes: usize,
    budget: &Arc<Semaphore>,
    too_large_code: &'static str,
) -> Result<(Bytes, Vec<OwnedSemaphorePermit>), Box<Response>> {
    let mut chunks = Vec::new();
    let mut reservations = Vec::new();
    let mut body_bytes = 0usize;

    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|error| {
            Box::new(typed_rpc_status_response(
                StatusCode::BAD_REQUEST,
                RpcStatusCode::InvalidArgument,
                "request-body-invalid",
                &error.to_string(),
            ))
        })?;
        let Ok(data) = frame.into_data() else {
            continue;
        };

        body_bytes = body_bytes.checked_add(data.len()).ok_or_else(|| {
            Box::new(typed_rpc_status_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                RpcStatusCode::InvalidArgument,
                too_large_code,
                "RPC request exceeds its bounded wire envelope",
            ))
        })?;
        if body_bytes > max_bytes {
            return Err(Box::new(typed_rpc_status_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                RpcStatusCode::InvalidArgument,
                too_large_code,
                "RPC request exceeds its bounded wire envelope",
            )));
        }

        let chunk_bytes = u32::try_from(data.len()).map_err(|_| {
            Box::new(typed_rpc_status_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                RpcStatusCode::InvalidArgument,
                too_large_code,
                "RPC request frame exceeds the runtime accounting range",
            ))
        })?;
        let reservation = Arc::clone(budget)
            .try_acquire_many_owned(chunk_bytes)
            .map_err(|_| {
                Box::new(typed_rpc_status_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    RpcStatusCode::Internal,
                    "request-budget-exhausted",
                    "RPC request body capacity is temporarily unavailable",
                ))
            })?;

        reservations.push(reservation);
        chunks.push(data);
    }

    let bytes = if chunks.len() == 1 {
        match chunks.pop() {
            Some(chunk) => chunk,
            None => Bytes::new(),
        }
    } else {
        let mut contiguous = BytesMut::with_capacity(body_bytes);
        for chunk in chunks {
            contiguous.extend_from_slice(&chunk);
        }
        contiguous.freeze()
    };

    Ok((bytes, reservations))
}

pub(super) async fn read_debug_rpc_body(
    request: Request<Body>,
    budget: &Arc<Semaphore>,
) -> Result<BoundedRpcBody, Box<Response>> {
    read_bounded_rpc_body(
        request,
        DEBUG_RPC_BODY_MAX_BYTES,
        budget,
        "debug-request-too-large",
    )
    .await
}
