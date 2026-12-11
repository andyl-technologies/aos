//! HTTP/2 RPC transport client, endpoint configuration, and framed stream pump.

use aos_http::client::{HttpClientConfig, RedirectPolicy, client_builder};
use aos_http::{read_body_capped, read_error_body_capped};
use bytes::Bytes;
use crucible_control_api::lifecycle::{
    CreateSessionRequest, CreateSessionResponse, DestroySessionRequest, DestroySessionResponse,
    GetReproductionRequest, GetReproductionResponse, ListScenariosResponse, ListSessionsResponse,
    ResumeSessionRequest, ResumeSessionResponse,
};
use crucible_control_api::rpc_abi::negotiate_rpc_protocol;
use crucible_control_api::streaming::{
    AttachRequest, Attached, SendRequest, SendResponse, StreamingEventFrame,
    StreamingStateUpdateFrame,
};
use crucible_control_api::wire_model::{
    ControlTransportKind, ControlWireModel, HelloRequest, HelloResponse,
};
use crucible_session::SESSION_EVENT_LOG_BROADCAST_CAPACITY;
use futures_util::StreamExt;
use futures_util::stream::BoxStream;
use tokio::sync::mpsc;

use super::error::ControlClientError;
use super::query_result::rpc_decode;
use super::streams::{
    ClientControlStream, ClientWatchStream, RpcControlStream, RpcStreamingEventReceiver,
    RpcWatchStream,
};
use super::wire_decode::{
    decode_attached_response, decode_create_session_response, decode_destroy_session_response,
    decode_error_response, decode_get_reproduction_response, decode_hello_response,
    decode_list_scenarios_response, decode_list_sessions_response, decode_resume_session_response,
    decode_send_response, decode_streaming_frame,
};
use super::wire_encode::{
    encode_attach_request, encode_create_session_request, encode_destroy_session_request,
    encode_get_reproduction_request, encode_resume_session_request, encode_send_request,
    validate_rpc_send_request,
};
use super::{ControlClient, ControlClientFuture};

const HELLO_RPC_PATH: &str = "/crucible.rpc/hello";
const LIST_SCENARIOS_RPC_PATH: &str = "/crucible.rpc/list-scenarios";
const CREATE_SESSION_RPC_PATH: &str = "/crucible.rpc/create-session";
const RESUME_SESSION_RPC_PATH: &str = "/crucible.rpc/resume-session";
const LIST_SESSIONS_RPC_PATH: &str = "/crucible.rpc/list-sessions";
const DESTROY_SESSION_RPC_PATH: &str = "/crucible.rpc/destroy-session";
const GET_REPRODUCTION_RPC_PATH: &str = "/crucible.rpc/get-reproduction";
const CONTROL_ATTACH_RPC_PATH: &str = "/crucible.rpc/control/attach";
const CONTROL_SEND_RPC_PATH: &str = "/crucible.rpc/control/send";
const WATCH_ATTACH_RPC_PATH: &str = "/crucible.rpc/watch";
const SEND_COMMAND_RPC_PATH: &str = "/crucible.rpc/send";
const RPC_CONTENT_TYPE: &str = "application/vnd.crucible.rpc";
const RPC_RESPONSE_BODY_MAX_BYTES: u64 = 32 * 1024 * 1024;
const RPC_ERROR_BODY_MAX_BYTES: u64 = 64 * 1024;
const RPC_STREAM_EVENT_CHANNEL_CAPACITY: usize = 16;
pub(super) const RPC_STREAM_PENDING_FRAME_CAPACITY: usize = SESSION_EVENT_LOG_BROADCAST_CAPACITY;

/// RPC transport protocol used by [`RpcControlClient`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RpcTransportProtocol {
    /// HTTP/2 transport for the gRPC/Connect-style surface.
    Http2,
}

/// Endpoint used by the out-of-process RPC client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpcEndpoint {
    uri: String,
    protocol: RpcTransportProtocol,
}

/// PEM material used by an authenticated remote RPC client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpcMutualTlsConfig {
    server_ca_pem: Vec<u8>,
    client_identity_pem: Vec<u8>,
}

impl RpcMutualTlsConfig {
    /// Builds client mutual-TLS material from a server CA and a combined client
    /// certificate/private-key PEM document.
    #[must_use]
    pub fn from_pem(
        server_ca_pem: impl Into<Vec<u8>>,
        client_identity_pem: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            server_ca_pem: server_ca_pem.into(),
            client_identity_pem: client_identity_pem.into(),
        }
    }
}

impl RpcEndpoint {
    /// Builds an HTTP/2 RPC endpoint.
    #[must_use]
    pub fn http2(uri: impl Into<String>) -> Self {
        Self {
            uri: uri.into(),
            protocol: RpcTransportProtocol::Http2,
        }
    }

    /// Returns the endpoint URI.
    #[must_use]
    pub fn uri(&self) -> &str {
        &self.uri
    }

    /// Returns the endpoint transport protocol.
    #[must_use]
    pub const fn protocol(&self) -> RpcTransportProtocol {
        self.protocol
    }

    fn rpc_url(&self, path: &str) -> String {
        format!(
            "{}/{}",
            self.uri.trim_end_matches('/'),
            path.trim_start_matches('/')
        )
    }
}

/// Out-of-process control client over the HTTP/2 RPC surface.
#[derive(Clone)]
pub struct RpcControlClient {
    endpoint: RpcEndpoint,
    http: reqwest::Client,
    wire_model: ControlWireModel,
}

impl RpcControlClient {
    /// Builds an RPC client for `endpoint`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlClientError::HttpClientBuild`] when the HTTP/2 client
    /// cannot be initialized.
    pub fn new(endpoint: RpcEndpoint) -> Result<Self, ControlClientError> {
        let config = HttpClientConfig::default().with_redirect_policy(RedirectPolicy::None);
        let http = client_builder(&config)
            .http2_prior_knowledge()
            .build()
            .map_err(|error| ControlClientError::HttpClientBuild {
                message: error.to_string(),
            })?;
        Ok(Self {
            endpoint,
            http,
            wire_model: ControlWireModel::current(),
        })
    }

    /// Builds an authenticated HTTPS/2 RPC client.
    ///
    /// # Errors
    ///
    /// Returns [`ControlClientError::HttpClientBuild`] when `endpoint` is not
    /// HTTPS, either PEM document is invalid, or the HTTP client cannot be
    /// initialized.
    pub fn new_mtls(
        endpoint: RpcEndpoint,
        tls: RpcMutualTlsConfig,
    ) -> Result<Self, ControlClientError> {
        if !endpoint.uri().starts_with("https://") {
            return Err(ControlClientError::HttpClientBuild {
                message: String::from("mutual-TLS control endpoints must use https://"),
            });
        }
        let server_ca = reqwest::Certificate::from_pem(&tls.server_ca_pem).map_err(|error| {
            ControlClientError::HttpClientBuild {
                message: format!("invalid daemon CA certificate: {error}"),
            }
        })?;
        let identity = reqwest::Identity::from_pem(&tls.client_identity_pem).map_err(|error| {
            ControlClientError::HttpClientBuild {
                message: format!("invalid daemon client identity: {error}"),
            }
        })?;
        let config = HttpClientConfig::default()
            .with_redirect_policy(RedirectPolicy::None)
            .with_https_only(true)
            .with_additional_root(server_ca);
        let http = client_builder(&config)
            .http2_prior_knowledge()
            .identity(identity)
            .build()
            .map_err(|error| ControlClientError::HttpClientBuild {
                message: error.to_string(),
            })?;
        Ok(Self {
            endpoint,
            http,
            wire_model: ControlWireModel::current(),
        })
    }

    /// Returns the configured RPC endpoint.
    #[must_use]
    pub const fn endpoint(&self) -> &RpcEndpoint {
        &self.endpoint
    }

    pub(super) async fn post_rpc_body(
        &self,
        path: &str,
        body: Vec<u8>,
    ) -> Result<Vec<u8>, ControlClientError> {
        let response = self.post_rpc_stream(path, body).await?;
        read_body_capped(response, RPC_RESPONSE_BODY_MAX_BYTES)
            .await
            .map_err(|error| ControlClientError::HttpRequest {
                message: error.to_string(),
            })
    }

    async fn post_rpc_stream(
        &self,
        path: &str,
        body: Vec<u8>,
    ) -> Result<reqwest::Response, ControlClientError> {
        let response = self
            .http
            .post(self.endpoint.rpc_url(path))
            .header(reqwest::header::CONTENT_TYPE, RPC_CONTENT_TYPE)
            .body(body)
            .send()
            .await
            .map_err(|error| ControlClientError::HttpRequest {
                message: error.to_string(),
            })?;
        if !response.status().is_success() {
            let status = response.status().as_u16();
            let body = read_error_body_capped(response, RPC_ERROR_BODY_MAX_BYTES).await;
            if let Ok(error) = decode_error_response(body.as_bytes()) {
                return Err(error);
            }
            return Err(ControlClientError::HttpStatus { status });
        }
        Ok(response)
    }
}

impl ControlClient for RpcControlClient {
    fn transport(&self) -> ControlTransportKind {
        ControlTransportKind::Http2Rpc
    }

    fn wire_model(&self) -> ControlWireModel {
        self.wire_model
    }

    fn hello(&self, request: HelloRequest) -> ControlClientFuture<'_, HelloResponse> {
        Box::pin(async move {
            let _version = negotiate_rpc_protocol(request.version)?;
            let body = self
                .post_rpc_body(
                    HELLO_RPC_PATH,
                    self.wire_model.encode_hello_request(&request),
                )
                .await?;
            decode_hello_response(&body, self.transport())
        })
    }

    fn list_scenarios(&self) -> ControlClientFuture<'_, ListScenariosResponse> {
        Box::pin(async move {
            let body = self
                .post_rpc_body(
                    LIST_SCENARIOS_RPC_PATH,
                    b"crucible.rpc/list-scenarios-request\n".to_vec(),
                )
                .await?;
            decode_list_scenarios_response(&body)
        })
    }

    fn create_session(
        &self,
        request: CreateSessionRequest,
    ) -> ControlClientFuture<'_, CreateSessionResponse> {
        Box::pin(async move {
            let body = self
                .post_rpc_body(
                    CREATE_SESSION_RPC_PATH,
                    encode_create_session_request(&request),
                )
                .await?;
            decode_create_session_response(&body)
        })
    }

    fn resume_session(
        &self,
        request: ResumeSessionRequest,
    ) -> ControlClientFuture<'_, ResumeSessionResponse> {
        Box::pin(async move {
            let encoded = encode_resume_session_request(&request)?;
            let body = self.post_rpc_body(RESUME_SESSION_RPC_PATH, encoded).await?;
            decode_resume_session_response(&body)
        })
    }

    fn list_sessions(&self) -> ControlClientFuture<'_, ListSessionsResponse> {
        Box::pin(async move {
            let body = self
                .post_rpc_body(
                    LIST_SESSIONS_RPC_PATH,
                    b"crucible.rpc/list-sessions-request\n".to_vec(),
                )
                .await?;
            decode_list_sessions_response(&body)
        })
    }

    fn destroy_session(
        &self,
        request: DestroySessionRequest,
    ) -> ControlClientFuture<'_, DestroySessionResponse> {
        Box::pin(async move {
            let body = self
                .post_rpc_body(
                    DESTROY_SESSION_RPC_PATH,
                    encode_destroy_session_request(&request),
                )
                .await?;
            decode_destroy_session_response(&body)
        })
    }

    fn get_reproduction(
        &self,
        request: GetReproductionRequest,
    ) -> ControlClientFuture<'_, GetReproductionResponse> {
        Box::pin(async move {
            let body = self
                .post_rpc_body(
                    GET_REPRODUCTION_RPC_PATH,
                    encode_get_reproduction_request(&request),
                )
                .await?;
            decode_get_reproduction_response(&body)
        })
    }

    fn control_attach(
        &self,
        request: AttachRequest,
    ) -> ControlClientFuture<'_, ClientControlStream> {
        Box::pin(async move {
            let response = self
                .post_rpc_stream(CONTROL_ATTACH_RPC_PATH, encode_attach_request(&request))
                .await?;
            let (attached, events) = decode_attached_stream_response(response).await?;
            let stream = RpcControlStream::new(attached, events, self.clone());
            Ok(ClientControlStream::Rpc(Box::new(stream)))
        })
    }

    fn control_send(&self, request: SendRequest) -> ControlClientFuture<'_, SendResponse> {
        Box::pin(async move {
            validate_rpc_send_request(&request)?;
            let body = self
                .post_rpc_body(CONTROL_SEND_RPC_PATH, encode_send_request(&request))
                .await?;
            decode_send_response(&body)
        })
    }

    fn watch_attach(&self, request: AttachRequest) -> ControlClientFuture<'_, ClientWatchStream> {
        Box::pin(async move {
            let response = self
                .post_rpc_stream(WATCH_ATTACH_RPC_PATH, encode_attach_request(&request))
                .await?;
            let (attached, events) = decode_attached_stream_response(response).await?;
            let stream = RpcWatchStream::new(attached, events);
            Ok(ClientWatchStream::Rpc(Box::new(stream)))
        })
    }

    fn send_command(&self, request: SendRequest) -> ControlClientFuture<'_, SendResponse> {
        Box::pin(async move {
            validate_rpc_send_request(&request)?;
            let body = self
                .post_rpc_body(SEND_COMMAND_RPC_PATH, encode_send_request(&request))
                .await?;
            decode_send_response(&body)
        })
    }
}

pub(super) enum RpcStreamingFrame {
    Event(StreamingEventFrame),
    StateUpdate(StreamingStateUpdateFrame),
}

async fn decode_attached_stream_response(
    response: reqwest::Response,
) -> Result<(Attached, RpcStreamingEventReceiver), ControlClientError> {
    let mut stream = response.bytes_stream().boxed();
    let mut buffer = Vec::new();
    let attached_message = read_next_framed_rpc_message(&mut stream, &mut buffer)
        .await?
        .ok_or_else(|| rpc_decode("empty RPC stream attach response"))?;
    let attached = decode_attached_response(&attached_message)?;
    let (frame_sender, frame_receiver) = mpsc::channel(RPC_STREAM_EVENT_CHANNEL_CAPACITY);
    tokio::spawn(async move {
        pump_rpc_stream_frames(stream, buffer, frame_sender).await;
    });
    Ok((attached, RpcStreamingEventReceiver::new(frame_receiver)))
}

async fn pump_rpc_stream_frames(
    mut stream: BoxStream<'static, Result<Bytes, reqwest::Error>>,
    mut buffer: Vec<u8>,
    frame_sender: mpsc::Sender<Result<RpcStreamingFrame, ControlClientError>>,
) {
    loop {
        let message = match read_next_framed_rpc_message(&mut stream, &mut buffer).await {
            Ok(Some(message)) => message,
            Ok(None) => return,
            Err(error) => {
                let _send_result = frame_sender.send(Err(error)).await;
                return;
            }
        };
        if frame_sender
            .send(decode_streaming_frame(&message))
            .await
            .is_err()
        {
            return;
        }
    }
}

async fn read_next_framed_rpc_message(
    stream: &mut BoxStream<'static, Result<Bytes, reqwest::Error>>,
    buffer: &mut Vec<u8>,
) -> Result<Option<Vec<u8>>, ControlClientError> {
    loop {
        if let Some(position) = rpc_message_separator(buffer) {
            let message = buffer[..position].to_vec();
            buffer.drain(..position.saturating_add(2));
            if message.is_empty() {
                continue;
            }
            return Ok(Some(message));
        }

        let Some(chunk) = stream.next().await else {
            if buffer.is_empty() {
                return Ok(None);
            }
            return Ok(Some(std::mem::take(buffer)));
        };
        let chunk = chunk.map_err(|error| ControlClientError::HttpRequest {
            message: error.to_string(),
        })?;
        buffer.extend_from_slice(&chunk);
    }
}

fn rpc_message_separator(buffer: &[u8]) -> Option<usize> {
    buffer.windows(2).position(|window| window == b"\n\n")
}
