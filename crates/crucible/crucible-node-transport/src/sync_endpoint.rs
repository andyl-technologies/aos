//! Synchronous (blocking) `SOCK_STREAM` Unix domain socket CNP/1 client and
//! server endpoints.

use std::io::ErrorKind;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crucible_node_format::{
    BlobGetHeader, BlobGetRequest, BlobPutAck, BlobPutHeader, CNP_PROTOCOL_VERSION,
    CaptureCheckpointRequest, CaptureCheckpointResponse, CnpEnvelope, CnpErrorCode, CnpPayload,
    ContentRef, ErrorFrame, HandshakeRequest, HandshakeResponse, HashRef, PauseRequest,
    PauseResponse, RestoreCheckpointRequest, RestoreCheckpointResponse, ShutdownRequest,
    ShutdownResponse, StepRequest, StepResponse, U64, WorldActivationRequest,
    WorldActivationResponse, content_ref,
};

use crate::TransportError;
use crate::framing::{
    TransportLimits, read_blob_sync, read_frame_sync, write_blob_sync, write_frame_sync,
};
use crate::handler::{
    CnpEnvelopeObservation, CnpEnvelopeObserver, CnpServiceHandler, SessionState,
    dispatch_control_envelope_observed, notify_cnp_observer,
};
use crate::peer_cred::{PeerCredPolicy, PeerCredentials, verify_peer_cred_sync};

/// Blocking CNP/1 client connected over a `SOCK_STREAM` Unix domain socket.
pub struct CnpClient {
    stream: UnixStream,
    limits: TransportLimits,
    peer_creds: PeerCredentials,
    handshake: HandshakeResponse,
    next_request_id: u64,
}

impl CnpClient {
    /// Connects to a CNP/1 Unix socket, verifies `SO_PEERCRED` against `policy`,
    /// and completes the opening CNP/1 capability handshake.
    ///
    /// # Errors
    ///
    /// Fails closed if connecting fails, `SO_PEERCRED` verification fails, or
    /// the server refuses or violates the CNP/1 handshake.
    pub fn connect(
        path: impl AsRef<Path>,
        client_name: impl Into<String>,
        limits: TransportLimits,
        policy: &PeerCredPolicy,
    ) -> Result<Self, TransportError> {
        limits.validate()?;
        let mut stream = UnixStream::connect(path)?;
        let peer_creds = verify_peer_cred_sync(&stream, policy)?;

        let req = CnpEnvelope::new(
            1,
            CnpPayload::HandshakeRequest(HandshakeRequest {
                protocol_version: CNP_PROTOCOL_VERSION,
                client_name: client_name.into(),
                max_frame_bytes: U64::new(limits.max_frame_bytes as u64),
                max_blob_bytes: U64::new(limits.max_blob_bytes),
            }),
        );
        write_frame_sync(&mut stream, &req, limits.max_frame_bytes)?;
        let resp = read_frame_sync(&mut stream, limits.max_frame_bytes)?;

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

    /// Returns the negotiated connection frame and blob ceilings.
    #[must_use]
    pub const fn negotiated_limits(&self) -> TransportLimits {
        self.limits
    }

    /// Returns the server's handshake response and advertised node descriptors.
    #[must_use]
    pub const fn handshake(&self) -> &HandshakeResponse {
        &self.handshake
    }

    /// Sends a [`WorldActivationRequest`] and awaits the node's activation reply.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] on framing, protocol, or remote failure.
    pub fn activate_world(
        &mut self,
        request: WorldActivationRequest,
    ) -> Result<WorldActivationResponse, TransportError> {
        match self.round_trip(CnpPayload::WorldActivationRequest(request))? {
            CnpPayload::WorldActivationResponse(reply) => Ok(reply),
            other => unexpected_reply("WorldActivationResponse", &other),
        }
    }

    /// Sends a [`StepRequest`] and returns the node's [`StepResponse`].
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] on framing, protocol, or remote failure.
    pub fn step(&mut self, request: StepRequest) -> Result<StepResponse, TransportError> {
        match self.round_trip(CnpPayload::StepRequest(request))? {
            CnpPayload::StepResponse(reply) => Ok(reply),
            other => unexpected_reply("StepResponse", &other),
        }
    }

    /// Sends a [`PauseRequest`] and returns the node's [`PauseResponse`].
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] on framing, protocol, or remote failure.
    pub fn pause(&mut self, request: PauseRequest) -> Result<PauseResponse, TransportError> {
        match self.round_trip(CnpPayload::PauseRequest(request))? {
            CnpPayload::PauseResponse(reply) => Ok(reply),
            other => unexpected_reply("PauseResponse", &other),
        }
    }

    /// Sends a [`CaptureCheckpointRequest`] and returns the checkpoint identity.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] on framing, protocol, or remote failure.
    pub fn capture_checkpoint(
        &mut self,
        request: CaptureCheckpointRequest,
    ) -> Result<CaptureCheckpointResponse, TransportError> {
        match self.round_trip(CnpPayload::CaptureCheckpointRequest(request))? {
            CnpPayload::CaptureCheckpointResponse(reply) => Ok(reply),
            other => unexpected_reply("CaptureCheckpointResponse", &other),
        }
    }

    /// Sends a [`RestoreCheckpointRequest`] and returns the restored coordinate.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] on framing, protocol, or remote failure.
    pub fn restore_checkpoint(
        &mut self,
        request: RestoreCheckpointRequest,
    ) -> Result<RestoreCheckpointResponse, TransportError> {
        match self.round_trip(CnpPayload::RestoreCheckpointRequest(request))? {
            CnpPayload::RestoreCheckpointResponse(reply) => Ok(reply),
            other => unexpected_reply("RestoreCheckpointResponse", &other),
        }
    }

    /// Streams an opaque blob to the server and awaits BLAKE3-verified confirmation.
    ///
    /// # Errors
    ///
    /// Fails closed if `data` exceeds negotiated blob limits or the server
    /// rejects the transfer.
    pub fn put_blob(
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
        write_frame_sync(&mut self.stream, &header, self.limits.max_frame_bytes)?;
        write_blob_sync(&mut self.stream, data, self.limits)?;
        let reply = read_frame_sync(&mut self.stream, self.limits.max_frame_bytes)?;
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

    /// Requests and streams a BLAKE3-verified blob from the server.
    ///
    /// # Errors
    ///
    /// Fails closed if the blob is missing, exceeds negotiated byte caps, or
    /// fails incremental BLAKE3 verification.
    pub fn get_blob(&mut self, hash: HashRef) -> Result<(ContentRef, Vec<u8>), TransportError> {
        let request_id = self.alloc_request_id();
        let req = CnpEnvelope::new(
            request_id,
            CnpPayload::BlobGetRequest(BlobGetRequest { hash }),
        );
        write_frame_sync(&mut self.stream, &req, self.limits.max_frame_bytes)?;
        let reply = read_frame_sync(&mut self.stream, self.limits.max_frame_bytes)?;
        match reply.payload {
            CnpPayload::BlobGetHeader(header) => {
                let bytes = read_blob_sync(&mut self.stream, &header.content, self.limits)?;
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

    /// Sends a [`ShutdownRequest`] and awaits confirmation.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] on framing, protocol, or remote failure.
    pub fn shutdown(
        &mut self,
        request: ShutdownRequest,
    ) -> Result<ShutdownResponse, TransportError> {
        match self.round_trip(CnpPayload::ShutdownRequest(request))? {
            CnpPayload::ShutdownResponse(reply) => Ok(reply),
            other => unexpected_reply("ShutdownResponse", &other),
        }
    }

    fn alloc_request_id(&mut self) -> u64 {
        let id = self.next_request_id;
        self.next_request_id = self.next_request_id.saturating_add(1);
        id
    }

    fn round_trip(&mut self, payload: CnpPayload) -> Result<CnpPayload, TransportError> {
        let request_id = self.alloc_request_id();
        let envelope = CnpEnvelope::new(request_id, payload);
        write_frame_sync(&mut self.stream, &envelope, self.limits.max_frame_bytes)?;
        let reply = read_frame_sync(&mut self.stream, self.limits.max_frame_bytes)?;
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

/// Blocking `SOCK_STREAM` Unix socket server serving one [`CnpServiceHandler`].
pub struct CnpServer {
    listener: UnixListener,
    socket_path: PathBuf,
    limits: TransportLimits,
    policy: PeerCredPolicy,
    observer: Option<Arc<dyn CnpEnvelopeObserver>>,
    next_session_seq: Arc<AtomicU64>,
}

/// Background server handle returned by [`CnpServer::spawn`].
pub struct CnpServerHandle {
    socket_path: PathBuf,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl CnpServerHandle {
    /// Returns the filesystem path of the bound Unix socket.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Signals the background server thread to stop and joins it cleanly.
    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Poke the listener in case it is between polls, ignoring failure.
        let _ = UnixStream::connect(&self.socket_path);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

impl Drop for CnpServerHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = UnixStream::connect(&self.socket_path);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

impl CnpServer {
    /// Binds a fresh `SOCK_STREAM` Unix socket at `path`.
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

    /// Serves a single accepted connection to completion (EOF, protocol fault,
    /// or whole-provider shutdown).
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] if accepting fails.
    pub fn serve_one(&self, handler: &mut dyn CnpServiceHandler) -> Result<(), TransportError> {
        let (stream, _) = self.listener.accept()?;
        let seq = self.next_session_seq.fetch_add(1, Ordering::Relaxed);
        serve_sync_connection(
            stream,
            handler,
            self.limits,
            &self.policy,
            seq,
            self.observer.as_deref(),
        );
        Ok(())
    }

    /// Spawns a background thread serving sequential connections until
    /// [`CnpServerHandle::stop`] is called.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Io`] if configuring non-blocking accept fails.
    pub fn spawn(
        self,
        mut handler: Box<dyn CnpServiceHandler>,
    ) -> Result<CnpServerHandle, TransportError> {
        self.listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let socket_path = self.socket_path.clone();
        let limits = self.limits;
        let policy = self.policy;
        let observer = self.observer;
        let next_session_seq = self.next_session_seq;
        let listener = self.listener;

        let join = thread::spawn(move || {
            while !stop_flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if stop_flag.load(Ordering::SeqCst) {
                            break;
                        }
                        let _ = stream.set_nonblocking(false);
                        let seq = next_session_seq.fetch_add(1, Ordering::Relaxed);
                        serve_sync_connection(
                            stream,
                            handler.as_mut(),
                            limits,
                            &policy,
                            seq,
                            observer.as_deref(),
                        );
                    }
                    Err(err) if err.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(CnpServerHandle {
            socket_path,
            stop,
            join: Some(join),
        })
    }
}

fn serve_sync_connection(
    mut stream: UnixStream,
    handler: &mut dyn CnpServiceHandler,
    limits: TransportLimits,
    policy: &PeerCredPolicy,
    session_seq: u64,
    observer: Option<&dyn CnpEnvelopeObserver>,
) {
    let session_id = observer.map(|_| format!("cnp-session-{session_seq}"));
    if verify_peer_cred_sync(&stream, policy).is_err() {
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
        let envelope = match read_frame_sync(&mut stream, active_limits.max_frame_bytes) {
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
                let _ = write_frame_sync(&mut stream, &err_env, active_limits.max_frame_bytes);
                break;
            }
        };

        let request_id = envelope.request_id.get();
        match envelope.payload {
            CnpPayload::BlobPutHeader(header) => {
                if let Err(err_frame) = session.require_ready() {
                    let reply = CnpEnvelope::new(request_id, CnpPayload::Error(err_frame));
                    notify_cnp_observer(observer, || CnpEnvelopeObservation {
                        session_id: session_id.clone().unwrap_or_default(),
                        request_id,
                        method: "blob_put",
                        peer_authorized: true,
                        accepted: false,
                    });
                    let _ = write_frame_sync(&mut stream, &reply, active_limits.max_frame_bytes);
                    break;
                }
                match read_blob_sync(&mut stream, &header.content, active_limits) {
                    Ok(bytes) => {
                        let payload = match handler.put_blob(header.content, bytes) {
                            Ok(content) => CnpPayload::BlobPutAck(BlobPutAck { content }),
                            Err(err) => CnpPayload::Error(err),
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
                        if write_frame_sync(&mut stream, &reply, active_limits.max_frame_bytes)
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
                            write_frame_sync(&mut stream, &reply, active_limits.max_frame_bytes);
                        break;
                    }
                }
            }
            CnpPayload::BlobGetRequest(req) => {
                if let Err(err_frame) = session.require_ready() {
                    let reply = CnpEnvelope::new(request_id, CnpPayload::Error(err_frame));
                    notify_cnp_observer(observer, || CnpEnvelopeObservation {
                        session_id: session_id.clone().unwrap_or_default(),
                        request_id,
                        method: "blob_get",
                        peer_authorized: true,
                        accepted: false,
                    });
                    let _ = write_frame_sync(&mut stream, &reply, active_limits.max_frame_bytes);
                    break;
                }
                match handler.get_blob(&req.hash) {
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
                            let _ = write_frame_sync(
                                &mut stream,
                                &reply,
                                active_limits.max_frame_bytes,
                            );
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
                        if write_frame_sync(&mut stream, &header, active_limits.max_frame_bytes)
                            .is_err()
                            || write_blob_sync(&mut stream, &bytes, active_limits).is_err()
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
                        if write_frame_sync(&mut stream, &reply, active_limits.max_frame_bytes)
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
            _ => {
                let reply = dispatch_control_envelope_observed(
                    handler,
                    &mut session,
                    envelope,
                    session_id.as_deref().unwrap_or(""),
                    true,
                    observer,
                );
                let frame_limit = session.limits().max_frame_bytes;
                if write_frame_sync(&mut stream, &reply, frame_limit).is_err() {
                    break;
                }
                if session.phase() == crate::SessionPhase::Shutdown {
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
