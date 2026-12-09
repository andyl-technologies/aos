//! HTTP/2 RPC request handlers for lifecycle, streaming, and unary commands.

use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use crucible_control_api::lifecycle::LifecycleApiError;
use crucible_control_api::rpc_abi::{RpcStatusCode, encode_rpc_hello_response};
use crucible_control_client::ControlClientError;
use crucible_engine::{QuantumLoop, ScenarioDef, ScenarioDefForm, Seed};

use super::body::{
    CREATE_SESSION_RPC_BODY_MAX_BYTES, SEND_RPC_BODY_MAX_BYTES, SMALL_RPC_BODY_MAX_BYTES,
    read_resume_session_rpc_body, read_rpc_body,
};
use super::http2::Http2LifecycleState;
use super::request_wire::{
    parse_attach_request, parse_create_session_request, parse_destroy_session_request,
    parse_get_reproduction_request, parse_hello_request, parse_resume_session_request,
    parse_send_request,
};
use super::response_wire::{
    control_event_body, encode_create_session_response, encode_destroy_session_response,
    encode_get_reproduction_response, encode_list_scenarios_response,
    encode_list_sessions_response, encode_resume_session_response, encode_send_response,
    http2_response, http2_stream_response, lifecycle_error_response, read_only_rejection_response,
    send_parse_error_response, streaming_error_response, typed_rpc_status_response,
    watch_event_body,
};

pub(super) async fn handle_rpc_hello<L, F>(
    State(state): State<Http2LifecycleState<L, F>>,
    request: Request<Body>,
) -> Response
where
    L: QuantumLoop + Send + 'static,
    F: Fn(&ScenarioDef, Option<&ScenarioDefForm>, Seed) -> Result<L, LifecycleApiError>
        + Send
        + Sync
        + 'static,
{
    let body = match read_rpc_body(request, SMALL_RPC_BODY_MAX_BYTES, &state.rpc_body_budget).await
    {
        Ok(body) => body,
        Err(response) => return *response,
    };
    let hello = match parse_hello_request(&body) {
        Ok(hello) => hello,
        Err(error) => return http2_response(StatusCode::BAD_REQUEST, error),
    };
    let response = match state.control_plane.lock().await.hello(hello) {
        Ok(response) => response,
        Err(error) => return lifecycle_error_response(error),
    };
    http2_response(
        StatusCode::OK,
        encode_rpc_hello_response(
            &response.server_name,
            response.version,
            response.payload_kinds,
        ),
    )
}

pub(super) async fn handle_list_scenarios<L, F>(
    State(state): State<Http2LifecycleState<L, F>>,
    request: Request<Body>,
) -> Response
where
    L: QuantumLoop + Send + 'static,
    F: Fn(&ScenarioDef, Option<&ScenarioDefForm>, Seed) -> Result<L, LifecycleApiError>
        + Send
        + Sync
        + 'static,
{
    let body = match read_rpc_body(request, SMALL_RPC_BODY_MAX_BYTES, &state.rpc_body_budget).await
    {
        Ok(body) => body,
        Err(response) => return *response,
    };
    if body.as_slice() != b"crucible.rpc/list-scenarios-request\n" {
        return http2_response(StatusCode::BAD_REQUEST, "unexpected list scenarios request");
    }
    let response = state.control_plane.lock().await.list_scenarios();
    http2_response(StatusCode::OK, encode_list_scenarios_response(&response))
}

pub(super) async fn handle_create_session<L, F>(
    State(state): State<Http2LifecycleState<L, F>>,
    request: Request<Body>,
) -> Response
where
    L: QuantumLoop + Send + 'static,
    F: Fn(&ScenarioDef, Option<&ScenarioDefForm>, Seed) -> Result<L, LifecycleApiError>
        + Send
        + Sync
        + 'static,
{
    let body = match read_rpc_body(
        request,
        CREATE_SESSION_RPC_BODY_MAX_BYTES,
        &state.rpc_body_budget,
    )
    .await
    {
        Ok(body) => body,
        Err(response) => return *response,
    };
    if state.mode.is_read_only() {
        return read_only_rejection_response("create-session");
    }
    let create = match parse_create_session_request(&body) {
        Ok(create) => create,
        Err(error) => return http2_response(StatusCode::BAD_REQUEST, error),
    };
    let pending = match state
        .control_plane
        .lock()
        .await
        .prepare_create_session(create)
    {
        Ok(pending) => pending,
        Err(error) => return lifecycle_error_response(error),
    };
    let prepared = match tokio::task::spawn_blocking(move || pending.build()).await {
        Ok(Ok(prepared)) => prepared,
        Ok(Err(error)) => return lifecycle_error_response(error),
        Err(error) => {
            return lifecycle_error_response(LifecycleApiError::LoopFactory {
                message: format!("session construction task failed: {error}"),
            });
        }
    };
    let response = match state
        .control_plane
        .lock()
        .await
        .commit_create_session(prepared)
        .await
    {
        Ok(response) => response,
        Err(error) => return lifecycle_error_response(error),
    };
    http2_response(StatusCode::OK, encode_create_session_response(&response))
}

pub(super) async fn handle_resume_session<L, F>(
    State(state): State<Http2LifecycleState<L, F>>,
    request: Request<Body>,
) -> Response
where
    L: QuantumLoop + Send + 'static,
    F: Fn(&ScenarioDef, Option<&ScenarioDefForm>, Seed) -> Result<L, LifecycleApiError>
        + Send
        + Sync
        + 'static,
{
    let body = match read_resume_session_rpc_body(request, &state.rpc_body_budget).await {
        Ok(body) => body,
        Err(response) => return *response,
    };
    if state.mode.is_read_only() {
        return read_only_rejection_response("resume-session");
    }
    let resume = match parse_resume_session_request(&body) {
        Ok(resume) => resume,
        Err(error) => return http2_response(StatusCode::BAD_REQUEST, error),
    };
    let pending = match state
        .control_plane
        .lock()
        .await
        .prepare_observation_resume(resume)
    {
        Ok(pending) => pending,
        Err(error) => return lifecycle_error_response(error),
    };
    let deadline = pending.context().deadline();
    let cancellation = pending.context().cancellation().clone();
    let mut cancellation_guard =
        crate::lifecycle::ResumeObservationCancellationGuard::new(cancellation);
    let mut preparation = tokio::task::spawn_blocking(move || pending.authenticate());
    let mut shutdown = state.shutdown.clone();
    let prepared = tokio::select! {
        biased;
        _ = async move {
            if !*shutdown.borrow() {
                let _ = shutdown.changed().await;
            }
        } => {
            cancellation_guard.cancel();
            return lifecycle_error_response(LifecycleApiError::ResumeObservationSource {
                message: String::from("portable observation preparation canceled by daemon shutdown"),
            });
        }
        () = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {
            cancellation_guard.cancel();
            return lifecycle_error_response(LifecycleApiError::ResumeObservationSource {
                message: String::from("portable observation preparation deadline elapsed"),
            });
        }
        result = &mut preparation => match result {
            Ok(Ok(prepared)) => prepared,
            Ok(Err(error)) => return lifecycle_error_response(error),
            Err(error) => {
                return lifecycle_error_response(LifecycleApiError::ResumeObservationSource {
                    message: format!("portable observation preparation task failed: {error}"),
                });
            }
        },
    };
    let commit_deadline = prepared.context().deadline();
    let mut commit_shutdown = state.shutdown.clone();
    let mut control_plane = tokio::select! {
        biased;
        _ = async move {
            if !*commit_shutdown.borrow() {
                let _ = commit_shutdown.changed().await;
            }
        } => {
            cancellation_guard.cancel();
            return lifecycle_error_response(LifecycleApiError::ResumeObservationSource {
                message: String::from("portable observation publication canceled by daemon shutdown"),
            });
        }
        () = tokio::time::sleep_until(tokio::time::Instant::from_std(commit_deadline)) => {
            cancellation_guard.cancel();
            return lifecycle_error_response(LifecycleApiError::ResumeObservationSource {
                message: String::from("portable observation preparation deadline elapsed before publication"),
            });
        }
        control_plane = state.control_plane.lock() => control_plane,
    };
    let response = match control_plane.commit_observation_resume(prepared).await {
        Ok(response) => response,
        Err(error) => return lifecycle_error_response(error),
    };
    cancellation_guard.disarm();
    http2_response(StatusCode::OK, encode_resume_session_response(&response))
}

pub(super) async fn handle_list_sessions<L, F>(
    State(state): State<Http2LifecycleState<L, F>>,
    request: Request<Body>,
) -> Response
where
    L: QuantumLoop + Send + 'static,
    F: Fn(&ScenarioDef, Option<&ScenarioDefForm>, Seed) -> Result<L, LifecycleApiError>
        + Send
        + Sync
        + 'static,
{
    let body = match read_rpc_body(request, SMALL_RPC_BODY_MAX_BYTES, &state.rpc_body_budget).await
    {
        Ok(body) => body,
        Err(response) => return *response,
    };
    if body.as_slice() != b"crucible.rpc/list-sessions-request\n" {
        return http2_response(StatusCode::BAD_REQUEST, "unexpected list sessions request");
    }
    let response = state.control_plane.lock().await.list_sessions();
    http2_response(StatusCode::OK, encode_list_sessions_response(&response))
}

pub(super) async fn handle_destroy_session<L, F>(
    State(state): State<Http2LifecycleState<L, F>>,
    request: Request<Body>,
) -> Response
where
    L: QuantumLoop + Send + 'static,
    F: Fn(&ScenarioDef, Option<&ScenarioDefForm>, Seed) -> Result<L, LifecycleApiError>
        + Send
        + Sync
        + 'static,
{
    let body = match read_rpc_body(request, SMALL_RPC_BODY_MAX_BYTES, &state.rpc_body_budget).await
    {
        Ok(body) => body,
        Err(response) => return *response,
    };
    if state.mode.is_read_only() {
        return read_only_rejection_response("destroy-session");
    }
    let destroy = match parse_destroy_session_request(&body) {
        Ok(destroy) => destroy,
        Err(error) => return http2_response(StatusCode::BAD_REQUEST, error),
    };
    let response = match state
        .control_plane
        .lock()
        .await
        .destroy_session(destroy)
        .await
    {
        Ok(response) => response,
        Err(error) => return lifecycle_error_response(error),
    };
    let _closed = state
        .debug_relays
        .lock()
        .await
        .close_for_session(response.session);
    state
        .debug_holders
        .lock()
        .await
        .remove_session(response.session);
    http2_response(StatusCode::OK, encode_destroy_session_response(&response))
}

pub(super) async fn handle_get_reproduction<L, F>(
    State(state): State<Http2LifecycleState<L, F>>,
    request: Request<Body>,
) -> Response
where
    L: QuantumLoop + Send + 'static,
    F: Fn(&ScenarioDef, Option<&ScenarioDefForm>, Seed) -> Result<L, LifecycleApiError>
        + Send
        + Sync
        + 'static,
{
    let body = match read_rpc_body(request, SMALL_RPC_BODY_MAX_BYTES, &state.rpc_body_budget).await
    {
        Ok(body) => body,
        Err(response) => return *response,
    };
    let get_reproduction = match parse_get_reproduction_request(&body) {
        Ok(get_reproduction) => get_reproduction,
        Err(error) => return http2_response(StatusCode::BAD_REQUEST, error),
    };
    let response = match state
        .control_plane
        .lock()
        .await
        .get_reproduction(get_reproduction)
    {
        Ok(response) => response,
        Err(error) => return lifecycle_error_response(error),
    };
    http2_response(StatusCode::OK, encode_get_reproduction_response(&response))
}

pub(super) async fn handle_control_attach<L, F>(
    State(state): State<Http2LifecycleState<L, F>>,
    request: Request<Body>,
) -> Response
where
    L: QuantumLoop + Send + 'static,
    F: Fn(&ScenarioDef, Option<&ScenarioDefForm>, Seed) -> Result<L, LifecycleApiError>
        + Send
        + Sync
        + 'static,
{
    let body = match read_rpc_body(request, SMALL_RPC_BODY_MAX_BYTES, &state.rpc_body_budget).await
    {
        Ok(body) => body,
        Err(response) => return *response,
    };
    let attach = match parse_attach_request(&body) {
        Ok(attach) => attach,
        Err(error) => return http2_response(StatusCode::BAD_REQUEST, error),
    };
    if state.mode.is_read_only() {
        return read_only_rejection_response("control-attach");
    }
    let streaming = match state
        .control_plane
        .lock()
        .await
        .streaming_session(attach.session)
    {
        Ok(streaming) => streaming,
        Err(error) => return streaming_error_response(error),
    };
    let control = match streaming.control(attach) {
        Ok(control) => control,
        Err(error) => return streaming_error_response(error),
    };
    http2_stream_response(control_event_body(control, state.shutdown.clone()))
}

pub(super) async fn handle_control_send<L, F>(
    state: State<Http2LifecycleState<L, F>>,
    request: Request<Body>,
) -> Response
where
    L: QuantumLoop + Send + 'static,
    F: Fn(&ScenarioDef, Option<&ScenarioDefForm>, Seed) -> Result<L, LifecycleApiError>
        + Send
        + Sync
        + 'static,
{
    handle_streaming_send(state, request).await
}

pub(super) async fn handle_watch_attach<L, F>(
    State(state): State<Http2LifecycleState<L, F>>,
    request: Request<Body>,
) -> Response
where
    L: QuantumLoop + Send + 'static,
    F: Fn(&ScenarioDef, Option<&ScenarioDefForm>, Seed) -> Result<L, LifecycleApiError>
        + Send
        + Sync
        + 'static,
{
    let body = match read_rpc_body(request, SMALL_RPC_BODY_MAX_BYTES, &state.rpc_body_budget).await
    {
        Ok(body) => body,
        Err(response) => return *response,
    };
    let attach = match parse_attach_request(&body) {
        Ok(attach) => attach,
        Err(error) => return http2_response(StatusCode::BAD_REQUEST, error),
    };
    let streaming = match state
        .control_plane
        .lock()
        .await
        .streaming_session(attach.session)
    {
        Ok(streaming) => streaming,
        Err(error) => return streaming_error_response(error),
    };
    let watch = match streaming.watch(attach) {
        Ok(watch) => watch,
        Err(error) => return streaming_error_response(error),
    };
    http2_stream_response(watch_event_body(watch, state.shutdown.clone()))
}

pub(super) async fn handle_send_command<L, F>(
    state: State<Http2LifecycleState<L, F>>,
    request: Request<Body>,
) -> Response
where
    L: QuantumLoop + Send + 'static,
    F: Fn(&ScenarioDef, Option<&ScenarioDefForm>, Seed) -> Result<L, LifecycleApiError>
        + Send
        + Sync
        + 'static,
{
    handle_streaming_send(state, request).await
}

pub(super) async fn handle_streaming_send<L, F>(
    State(state): State<Http2LifecycleState<L, F>>,
    request: Request<Body>,
) -> Response
where
    L: QuantumLoop + Send + 'static,
    F: Fn(&ScenarioDef, Option<&ScenarioDefForm>, Seed) -> Result<L, LifecycleApiError>
        + Send
        + Sync
        + 'static,
{
    let body = match read_rpc_body(request, SEND_RPC_BODY_MAX_BYTES, &state.rpc_body_budget).await {
        Ok(body) => body,
        Err(response) => return *response,
    };
    let send = match parse_send_request(&body) {
        Ok(send) => send,
        Err(error) => return send_parse_error_response(&error),
    };
    if state.mode.is_read_only() && !send.command.is_read_only() {
        return read_only_rejection_response("send");
    }
    let response = match state
        .control_plane
        .lock()
        .await
        .send_streaming_command(send)
        .await
    {
        Ok(response) => response,
        Err(ControlClientError::Lifecycle { source }) => return lifecycle_error_response(source),
        Err(ControlClientError::Streaming { source }) => return streaming_error_response(source),
        Err(error) => {
            return typed_rpc_status_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                RpcStatusCode::Internal,
                "internal",
                &error.to_string(),
            );
        }
    };
    http2_response(StatusCode::OK, encode_send_response(&response))
}
