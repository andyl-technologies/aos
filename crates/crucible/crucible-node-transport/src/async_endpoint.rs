//! Asynchronous Tokio `SOCK_STREAM` Unix domain socket CNP/1 client and server
//! endpoints.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crucible_node_format::{
    BlobGetHeader, BlobGetRequest, BlobPutAck, BlobPutHeader, CNP_PROTOCOL_VERSION,
    CaptureCheckpointRequest, CaptureCheckpointResponse, CnpEnvelope, CnpErrorCode, CnpPayload,
    ContentRef, ErrorFrame, HandshakeRequest, HandshakeResponse, HashRef, PauseRequest,
    PauseResponse, RestoreCheckpointRequest, RestoreCheckpointResponse, ShutdownRequest,
    ShutdownResponse, StepRequest, StepResponse, U64, WorldActivationRequest,
    WorldActivationResponse, content_ref,
};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, oneshot};
use tokio::task::JoinHandle;

use crate::TransportError;
use crate::framing::{
    TransportLimits, read_blob_async, read_frame_async, write_blob_async, write_frame_async,
};
use crate::handler::{
    CnpEnvelopeObservation, CnpEnvelopeObserver, CnpServiceHandler, SessionPhase, SessionState,
    dispatch_control_envelope_observed, notify_cnp_observer,
};
use crate::peer_cred::{PeerCredPolicy, PeerCredentials, verify_peer_cred_async};

/// Asynchronous Tokio CNP/1 client over a `SOCK_STREAM` Unix domain socket.
pub struct AsyncCnpClient {
    stream: UnixStream,
    limits: TransportLimits,
    peer_creds: PeerCredentials,
    handshake: HandshakeResponse,
    next_request_id: u64,
}

impl AsyncCnpClient {
    /// Connects asynchronously to a CNP/1 Unix socket, verifies `SO_PEERCRED`,
    /// and completes the opening CNP/1 handshake.
    ///
    /// # Errors
    ///
    /// Fails closed on socket errors, unauthorized peer credentials, or
    /// handshake violations.
    pub async fn connect(
        path: impl AsRef<Path>,
        client_name: impl Into<String>,
        limits: TransportLimits,
        policy: &PeerCredPolicy,
    ) -> Result<Self, TransportError> {
        limits.validate()?;
        let mut stream = UnixStream::connect(path).await?;
        let peer_creds = verify_peer_cred_async(&stream, policy)?;

        let req = CnpEnvelope::new(
            1,
            CnpPayload::HandshakeRequest(HandshakeRequest {
                protocol_version: CNP_PROTOCOL_VERSION,
                client_name: client_name.into(),
                max_frame_bytes: U64::new(limits.max_frame_bytes as u64),
                max_blob_bytes: U64::new(limits.max_blob_bytes),
            }),
        );
        write_frame_async(&mut stream, &req, limits.max_frame_bytes).await?;
        let resp = read_frame_async(&mut stream, limits.max_frame_bytes).await?;

        let handshake = match resp.payload {
            CnpPayload::HandshakeResponse(reply) => reply,
            CnpPayload::Error(err) => {
                return Err(TransportError::RemoteError {
                    code: err.code,
                    message: err.message,
                    retryable: err.retryable,
                });
            }
            _ => {
                return Err(TransportError::ProtocolState {
                    reason: "expected HandshakeResponse from CNP/1 server".to_owned(),
                });
            }
        };

        let negotiated = limits.negotiate(
            handshake.negotiated_max_frame_bytes.get(),
            handshake.negotiated_max_blob_bytes.get(),
        )?;

        Ok(Self {
            stream,
            limits: negotiated,
            peer_creds,
            handshake,
            next_request_id: 2,
        })
    }

    /// Returns the authenticated peer credentials verified on connect.
    #[must_use]
    pub const fn peer_credentials(&self) -> PeerCredentials {
        self.peer_creds
    }

    /// Returns the negotiated connection limits.
    #[must_use]
    pub const fn negotiated_limits(&self) -> TransportLimits {
        self.limits
    }

    /// Returns the server's handshake response.
    #[must_use]
    pub const fn handshake(&self) -> &HandshakeResponse {
        &self.handshake
    }

    /// Sends a [`WorldActivationRequest`] asynchronously.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] on transport, protocol, or remote failure.
    pub async fn activate_world(
        &mut self,
        request: WorldActivationRequest,
    ) -> Result<WorldActivationResponse, TransportError> {
        match self
            .round_trip(CnpPayload::WorldActivationRequest(request))
            .await?
        {
            CnpPayload::WorldActivationResponse(reply) => Ok(reply),
            other => unexpected_reply("WorldActivationResponse", &other),
        }
    }

    /// Sends a [`StepRequest`] asynchronously.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] on transport, protocol, or remote failure.
    pub async fn step(&mut self, request: StepRequest) -> Result<StepResponse, TransportError> {
        match self.round_trip(CnpPayload::StepRequest(request)).await? {
            CnpPayload::StepResponse(reply) => Ok(reply),
            other => unexpected_reply("StepResponse", &other),
        }
    }

    /// Sends a [`PauseRequest`] asynchronously.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] on transport, protocol, or remote failure.
    pub async fn pause(&mut self, request: PauseRequest) -> Result<PauseResponse, TransportError> {
        match self.round_trip(CnpPayload::PauseRequest(request)).await? {
            CnpPayload::PauseResponse(reply) => Ok(reply),
            other => unexpected_reply("PauseResponse", &other),
        }
    }

    /// Sends a [`CaptureCheckpointRequest`] asynchronously.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] on transport, protocol, or remote failure.
    pub async fn capture_checkpoint(
        &mut self,
        request: CaptureCheckpointRequest,
    ) -> Result<CaptureCheckpointResponse, TransportError> {
        match self
            .round_trip(CnpPayload::CaptureCheckpointRequest(request))
            .await?
        {
            CnpPayload::CaptureCheckpointResponse(reply) => Ok(reply),
            other => unexpected_reply("CaptureCheckpointResponse", &other),
        }
    }

    /// Sends a [`RestoreCheckpointRequest`] asynchronously.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] on transport, protocol, or remote failure.
    pub async fn restore_checkpoint(
        &mut self,
        request: RestoreCheckpointRequest,
    ) -> Result<RestoreCheckpointResponse, TransportError> {
        match self
            .round_trip(CnpPayload::RestoreCheckpointRequest(request))
            .await?
        {
            CnpPayload::RestoreCheckpointResponse(reply) => Ok(reply),
            other => unexpected_reply("RestoreCheckpointResponse", &other),
        }
    }

    /// Streams a bounded blob asynchronously to the server.
    ///
    /// # Errors
    ///
    /// Fails closed on byte cap violations or remote rejection.
    pub async fn put_blob(
        &mut self,
        data: &[u8],
        media_type: &str,
    ) -> Result<ContentRef, TransportError> {
        let total = u64::try_from(data.len()).map_err(|_| TransportError::BlobVerification {
            reason: "blob length overflows u64".to_owned(),
        })?;
        if total > self.limits.max_blob_bytes {
            return Err(TransportError::BlobVerification {
                reason: format!(
                    "outgoing blob size {total} exceeds negotiated cap {}",
                    self.limits.max_blob_bytes
                ),
            });
        }
        let content = content_ref(data, media_type)?;
        let request_id = self.alloc_request_id();
        let header = CnpEnvelope::new(
            request_id,
            CnpPayload::BlobPutHeader(BlobPutHeader { content }),
        );
        write_frame_async(&mut self.stream, &header, self.limits.max_frame_bytes).await?;
        write_blob_async(&mut self.stream, data, self.limits).await?;
        let reply = read_frame_async(&mut self.stream, self.limits.max_frame_bytes).await?;
        match reply.payload {
            CnpPayload::BlobPutAck(ack) => Ok(ack.content),
            CnpPayload::Error(err) => Err(TransportError::RemoteError {
                code: err.code,
                message: err.message,
                retryable: err.retryable,
            }),
            other => unexpected_reply("BlobPutAck", &other),
        }
    }

    /// Requests and streams a bounded, BLAKE3-verified blob from the server.
    ///
    /// # Errors
    ///
    /// Fails closed on missing blobs, cap violations, or digest mismatches.
    pub async fn get_blob(
        &mut self,
        hash: HashRef,
    ) -> Result<(ContentRef, Vec<u8>), TransportError> {
        let request_id = self.alloc_request_id();
        let req = CnpEnvelope::new(
            request_id,
            CnpPayload::BlobGetRequest(BlobGetRequest { hash }),
        );
        write_frame_async(&mut self.stream, &req, self.limits.max_frame_bytes).await?;
        let reply = read_frame_async(&mut self.stream, self.limits.max_frame_bytes).await?;
        match reply.payload {
            CnpPayload::BlobGetHeader(header) => {
                let bytes = read_blob_async(&mut self.stream, &header.content, self.limits).await?;
                Ok((header.content, bytes))
            }
            CnpPayload::Error(err) => Err(TransportError::RemoteError {
                code: err.code,
                message: err.message,
                retryable: err.retryable,
            }),
            other => unexpected_reply("BlobGetHeader", &other),
        }
    }

    /// Sends a [`ShutdownRequest`] asynchronously.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] on transport, protocol, or remote failure.
    pub async fn shutdown(
        &mut self,
        request: ShutdownRequest,
    ) -> Result<ShutdownResponse, TransportError> {
        match self
            .round_trip(CnpPayload::ShutdownRequest(request))
            .await?
        {
            CnpPayload::ShutdownResponse(reply) => Ok(reply),
            other => unexpected_reply("ShutdownResponse", &other),
        }
    }

    fn alloc_request_id(&mut self) -> u64 {
        let id = self.next_request_id;
        self.next_request_id = self.next_request_id.saturating_add(1);
        id
    }

    async fn round_trip(&mut self, payload: CnpPayload) -> Result<CnpPayload, TransportError> {
        let request_id = self.alloc_request_id();
        let envelope = CnpEnvelope::new(request_id, payload);
        write_frame_async(&mut self.stream, &envelope, self.limits.max_frame_bytes).await?;
        let reply = read_frame_async(&mut self.stream, self.limits.max_frame_bytes).await?;
        if reply.request_id.get() != request_id {
            return Err(TransportError::ProtocolState {
                reason: format!(
                    "mismatched response request_id {} (expected {request_id})",
                    reply.request_id.get()
                ),
            });
        }
        match reply.payload {
            CnpPayload::Error(err) => Err(TransportError::RemoteError {
                code: err.code,
                message: err.message,
                retryable: err.retryable,
            }),
            other => Ok(other),
        }
    }
}

/// Asynchronous Tokio CNP/1 Unix socket server.
pub struct AsyncCnpServer {
    listener: UnixListener,
    socket_path: PathBuf,
    limits: TransportLimits,
    policy: PeerCredPolicy,
    observer: Option<Arc<dyn CnpEnvelopeObserver>>,
    next_session_seq: Arc<AtomicU64>,
}

/// Task handle returned by [`AsyncCnpServer::spawn`].
pub struct AsyncCnpServerHandle {
    socket_path: PathBuf,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl AsyncCnpServerHandle {
    /// Returns the filesystem path of the bound Unix socket.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Requests graceful server stop and awaits task completion.
    pub async fn stop(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = self.task.await;
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

impl AsyncCnpServer {
    /// Binds a Tokio `SOCK_STREAM` Unix socket at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] if limits are invalid or binding fails.
    pub fn bind(
        path: impl AsRef<Path>,
        limits: TransportLimits,
        policy: PeerCredPolicy,
    ) -> Result<Self, TransportError> {
        limits.validate()?;
        let socket_path = path.as_ref().to_path_buf();
        if socket_path.exists() {
            std::fs::remove_file(&socket_path)?;
        }
        let listener = UnixListener::bind(&socket_path)?;
        Ok(Self {
            listener,
            socket_path,
            limits,
            policy,
            observer: None,
            next_session_seq: Arc::new(AtomicU64::new(1)),
        })
    }

    /// Attaches an observation-only [`CnpEnvelopeObserver`] notified whenever
    /// peer credentials are checked or an envelope is dispatched.
    ///
    /// Observer callbacks run strictly after authorization or dispatch inside
    /// `catch_unwind` and never perturb [`PeerCredPolicy`] or wire bytes.
    #[must_use]
    pub fn with_observer(mut self, observer: Arc<dyn CnpEnvelopeObserver>) -> Self {
        self.observer = Some(observer);
        self
    }

    /// Returns the bound Unix socket path.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Spawns a Tokio task serving incoming CNP/1 connections until
    /// [`AsyncCnpServerHandle::stop`] is called.
    #[must_use]
    pub fn spawn(self, handler: Box<dyn CnpServiceHandler>) -> AsyncCnpServerHandle {
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
        let socket_path = self.socket_path.clone();
        let limits = self.limits;
        let policy = self.policy;
        let observer = self.observer;
        let next_session_seq = self.next_session_seq;
        let listener = self.listener;
        let shared = Arc::new(Mutex::new(handler));

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _)) => {
                                let seq = next_session_seq.fetch_add(1, Ordering::Relaxed);
                                serve_async_connection(
                                    stream,
                                    &shared,
                                    limits,
                                    &policy,
                                    seq,
                                    observer.as_deref(),
                                )
                                .await;
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });

        AsyncCnpServerHandle {
            socket_path,
            shutdown_tx: Some(shutdown_tx),
            task,
        }
    }
}

async fn serve_async_connection(
    mut stream: UnixStream,
    shared: &Arc<Mutex<Box<dyn CnpServiceHandler>>>,
    limits: TransportLimits,
    policy: &PeerCredPolicy,
    session_seq: u64,
    observer: Option<&dyn CnpEnvelopeObserver>,
) {
    let session_id = observer.map(|_| format!("cnp-session-{session_seq}"));
    if verify_peer_cred_async(&stream, policy).is_err() {
        notify_cnp_observer(observer, || CnpEnvelopeObservation {
            session_id: session_id.clone().unwrap_or_default(),
            request_id: 0,
            method: "peer_cred",
            peer_authorized: false,
            accepted: false,
        });
        return;
    }

    let mut session = SessionState::new(limits);
    loop {
        let active_limits = session.limits();
        let envelope = match read_frame_async(&mut stream, active_limits.max_frame_bytes).await {
            Ok(env) => env,
            Err(TransportError::Io(err))
                if matches!(
                    err.kind(),
                    ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset | ErrorKind::BrokenPipe
                ) =>
            {
                break;
            }
            Err(error) => {
                let err_env = CnpEnvelope::new(0, CnpPayload::Error(error.to_error_frame()));
                let _ =
                    write_frame_async(&mut stream, &err_env, active_limits.max_frame_bytes).await;
                break;
            }
        };

        let request_id = envelope.request_id.get();
        match envelope.payload {
            CnpPayload::BlobPutHeader(header) => {
                if let Err(err_frame) = session.require_ready() {
                    notify_cnp_observer(observer, || CnpEnvelopeObservation {
                        session_id: session_id.clone().unwrap_or_default(),
                        request_id,
                        method: "blob_put",
                        peer_authorized: true,
                        accepted: false,
                    });
                    let reply = CnpEnvelope::new(request_id, CnpPayload::Error(err_frame));
                    let _ =
                        write_frame_async(&mut stream, &reply, active_limits.max_frame_bytes).await;
                    break;
                }
                match read_blob_async(&mut stream, &header.content, active_limits).await {
                    Ok(bytes) => {
                        let payload = {
                            let mut guard = shared.lock().await;
                            match guard.put_blob(header.content, bytes) {
                                Ok(content) => CnpPayload::BlobPutAck(BlobPutAck { content }),
                                Err(err) => CnpPayload::Error(err),
                            }
                        };
                        let accepted = !matches!(payload, CnpPayload::Error(_));
                        notify_cnp_observer(observer, || CnpEnvelopeObservation {
                            session_id: session_id.clone().unwrap_or_default(),
                            request_id,
                            method: "blob_put",
                            peer_authorized: true,
                            accepted,
                        });
                        let reply = CnpEnvelope::new(request_id, payload);
                        if write_frame_async(&mut stream, &reply, active_limits.max_frame_bytes)
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(error) => {
                        notify_cnp_observer(observer, || CnpEnvelopeObservation {
                            session_id: session_id.clone().unwrap_or_default(),
                            request_id,
                            method: "blob_put",
                            peer_authorized: true,
                            accepted: false,
                        });
                        let reply =
                            CnpEnvelope::new(request_id, CnpPayload::Error(error.to_error_frame()));
                        let _ =
                            write_frame_async(&mut stream, &reply, active_limits.max_frame_bytes)
                                .await;
                        break;
                    }
                }
            }
            CnpPayload::BlobGetRequest(req) => {
                if let Err(err_frame) = session.require_ready() {
                    notify_cnp_observer(observer, || CnpEnvelopeObservation {
                        session_id: session_id.clone().unwrap_or_default(),
                        request_id,
                        method: "blob_get",
                        peer_authorized: true,
                        accepted: false,
                    });
                    let reply = CnpEnvelope::new(request_id, CnpPayload::Error(err_frame));
                    let _ =
                        write_frame_async(&mut stream, &reply, active_limits.max_frame_bytes).await;
                    break;
                }
                let result = {
                    let mut guard = shared.lock().await;
                    guard.get_blob(&req.hash)
                };
                match result {
                    Ok((content, bytes)) => {
                        if content.length.get() > active_limits.max_blob_bytes {
                            notify_cnp_observer(observer, || CnpEnvelopeObservation {
                                session_id: session_id.clone().unwrap_or_default(),
                                request_id,
                                method: "blob_get",
                                peer_authorized: true,
                                accepted: false,
                            });
                            let reply = CnpEnvelope::new(
                                request_id,
                                CnpPayload::Error(ErrorFrame {
                                    code: CnpErrorCode::LimitExceeded,
                                    message: "blob exceeds negotiated max_blob_bytes".to_owned(),
                                    retryable: false,
                                }),
                            );
                            let _ = write_frame_async(
                                &mut stream,
                                &reply,
                                active_limits.max_frame_bytes,
                            )
                            .await;
                            continue;
                        }
                        notify_cnp_observer(observer, || CnpEnvelopeObservation {
                            session_id: session_id.clone().unwrap_or_default(),
                            request_id,
                            method: "blob_get",
                            peer_authorized: true,
                            accepted: true,
                        });
                        let header = CnpEnvelope::new(
                            request_id,
                            CnpPayload::BlobGetHeader(BlobGetHeader { content }),
                        );
                        if write_frame_async(&mut stream, &header, active_limits.max_frame_bytes)
                            .await
                            .is_err()
                            || write_blob_async(&mut stream, &bytes, active_limits)
                                .await
                                .is_err()
                        {
                            break;
                        }
                    }
                    Err(err_frame) => {
                        notify_cnp_observer(observer, || CnpEnvelopeObservation {
                            session_id: session_id.clone().unwrap_or_default(),
                            request_id,
                            method: "blob_get",
                            peer_authorized: true,
                            accepted: false,
                        });
                        let reply = CnpEnvelope::new(request_id, CnpPayload::Error(err_frame));
                        if write_frame_async(&mut stream, &reply, active_limits.max_frame_bytes)
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
            _ => {
                let reply = {
                    let mut guard = shared.lock().await;
                    dispatch_control_envelope_observed(
                        guard.as_mut(),
                        &mut session,
                        envelope,
                        session_id.as_deref().unwrap_or(""),
                        true,
                        observer,
                    )
                };
                let frame_limit = session.limits().max_frame_bytes;
                if write_frame_async(&mut stream, &reply, frame_limit)
                    .await
                    .is_err()
                {
                    break;
                }
                if session.phase() == SessionPhase::Shutdown {
                    break;
                }
            }
        }
    }
}

fn unexpected_reply<T>(expected: &str, got: &CnpPayload) -> Result<T, TransportError> {
    Err(TransportError::ProtocolState {
        reason: format!("expected {expected}, received {got:?}"),
    })
}
