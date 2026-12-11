//! CNP/1 service handler trait, multi-node router, and session state machine.

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};

use crucible_node_format::{
    CNP_PROTOCOL_VERSION, CaptureCheckpointRequest, CaptureCheckpointResponse, CnpEnvelope,
    CnpErrorCode, CnpPayload, ContentRef, ErrorFrame, HandshakeRequest, HandshakeResponse, HashRef,
    NodeDescriptor, NodeId, PauseRequest, PauseResponse, RestoreCheckpointRequest,
    RestoreCheckpointResponse, ShutdownRequest, ShutdownResponse, StepRequest, StepResponse, U64,
    WorldActivationRequest, WorldActivationResponse, content_ref,
};

use crate::{TransportError, TransportLimits};

/// Explicit connection lifecycle phase for a CNP/1 stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionPhase {
    /// Stream accepted; only [`HandshakeRequest`] is permitted.
    AwaitingHandshake,
    /// Handshake negotiated; node lifecycle and blob requests are permitted.
    Ready,
    /// Connection shut down cleanly or terminated after a fatal violation.
    Shutdown,
}

/// Tracks protocol phase and negotiated ceilings for one CNP/1 connection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionState {
    phase: SessionPhase,
    limits: TransportLimits,
}

impl SessionState {
    /// Creates a new session awaiting the opening handshake under `limits`.
    #[must_use]
    pub const fn new(limits: TransportLimits) -> Self {
        Self {
            phase: SessionPhase::AwaitingHandshake,
            limits,
        }
    }

    /// Returns the current session phase.
    #[must_use]
    pub const fn phase(&self) -> SessionPhase {
        self.phase
    }

    /// Returns the currently active frame and blob ceilings.
    #[must_use]
    pub const fn limits(&self) -> TransportLimits {
        self.limits
    }

    /// Transitions the session from [`SessionPhase::AwaitingHandshake`] to
    /// [`SessionPhase::Ready`] after negotiating ceilings.
    ///
    /// # Errors
    ///
    /// Rejects duplicate handshakes or invalid peer limits.
    pub fn accept_handshake(
        &mut self,
        request: &HandshakeRequest,
    ) -> Result<TransportLimits, TransportError> {
        if self.phase != SessionPhase::AwaitingHandshake {
            return Err(TransportError::ProtocolState {
                reason: "handshake is only permitted once at connection start".to_owned(),
            });
        }
        let negotiated = self
            .limits
            .negotiate(request.max_frame_bytes.get(), request.max_blob_bytes.get())?;
        self.limits = negotiated;
        self.phase = SessionPhase::Ready;
        Ok(negotiated)
    }

    /// Verifies that the session is in [`SessionPhase::Ready`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorFrame`] with [`CnpErrorCode::HandshakeRequired`] before
    /// handshake or [`CnpErrorCode::InvalidState`] after shutdown.
    pub fn require_ready(&self) -> Result<(), ErrorFrame> {
        match self.phase {
            SessionPhase::AwaitingHandshake => Err(ErrorFrame {
                code: CnpErrorCode::HandshakeRequired,
                message: "CNP/1 handshake must complete before dispatching operations".to_owned(),
                retryable: false,
            }),
            SessionPhase::Ready => Ok(()),
            SessionPhase::Shutdown => Err(ErrorFrame {
                code: CnpErrorCode::InvalidState,
                message: "CNP/1 session has already shut down".to_owned(),
                retryable: false,
            }),
        }
    }

    /// Marks the session as shut down.
    pub fn mark_shutdown(&mut self) {
        self.phase = SessionPhase::Shutdown;
    }
}

/// Server-side service contract implemented by concrete CNP/1 node providers
/// and routers.
pub trait CnpServiceHandler: Send {
    /// Human-readable provider name returned during handshake.
    fn provider_name(&self) -> &str;

    /// Returns all nodes hosted by this handler in strictly ascending `node_id` order.
    fn descriptors(&self) -> Vec<NodeDescriptor>;

    /// Handles a whole-world activation request for one hosted node.
    ///
    /// # Errors
    ///
    /// Returns an [`ErrorFrame`] describing any invalid state or capability failure.
    fn activate_world(
        &mut self,
        request: WorldActivationRequest,
    ) -> Result<WorldActivationResponse, ErrorFrame>;

    /// Advances one hosted node up to `request.target_ceiling`.
    ///
    /// # Errors
    ///
    /// Returns an [`ErrorFrame`] on timing mismatch, invalid state, or execution failure.
    fn step(&mut self, request: StepRequest) -> Result<StepResponse, ErrorFrame>;

    /// Pauses one hosted node cleanly.
    ///
    /// # Errors
    ///
    /// Returns an [`ErrorFrame`] if the node is unknown or not active.
    fn pause(&mut self, request: PauseRequest) -> Result<PauseResponse, ErrorFrame>;

    /// Captures a checkpoint for one hosted node.
    ///
    /// # Errors
    ///
    /// Returns an [`ErrorFrame`] if checkpointing is unsupported or fails.
    fn capture_checkpoint(
        &mut self,
        request: CaptureCheckpointRequest,
    ) -> Result<CaptureCheckpointResponse, ErrorFrame>;

    /// Restores a previously captured checkpoint on one hosted node.
    ///
    /// # Errors
    ///
    /// Returns an [`ErrorFrame`] if the checkpoint is unknown or restore fails.
    fn restore_checkpoint(
        &mut self,
        request: RestoreCheckpointRequest,
    ) -> Result<RestoreCheckpointResponse, ErrorFrame>;

    /// Shuts down one hosted node or the entire provider.
    ///
    /// # Errors
    ///
    /// Returns an [`ErrorFrame`] on teardown failure.
    fn shutdown(&mut self, request: ShutdownRequest) -> Result<ShutdownResponse, ErrorFrame>;

    /// Stores a verified opaque blob payload keyed by its [`ContentRef`].
    ///
    /// # Errors
    ///
    /// Returns an [`ErrorFrame`] if blob storage is unsupported or rejects the blob.
    fn put_blob(&mut self, content: ContentRef, _bytes: Vec<u8>) -> Result<ContentRef, ErrorFrame> {
        Err(ErrorFrame {
            code: CnpErrorCode::CapabilityUnavailable,
            message: format!(
                "provider `{}` does not store uploaded blob {}",
                self.provider_name(),
                content.hash.digest
            ),
            retryable: false,
        })
    }

    /// Retrieves a stored opaque blob by [`HashRef`].
    ///
    /// # Errors
    ///
    /// Returns an [`ErrorFrame`] when the requested blob is absent.
    fn get_blob(&mut self, hash: &HashRef) -> Result<(ContentRef, Vec<u8>), ErrorFrame> {
        Err(ErrorFrame {
            code: CnpErrorCode::NotFound,
            message: format!("blob {} not found", hash.digest),
            retryable: false,
        })
    }
}

/// Pure observation record emitted when a CNP/1 session evaluates peer
/// authorization or dispatches a request envelope.
///
/// Mirrors the `cnp_envelope_dispatched` wire schema on the
/// `crucible.formal-oracle.v1` `barrier` channel while keeping
/// `crucible-node-transport` free of engine dependencies.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CnpEnvelopeObservation {
    /// Stable identifier of the CNP/1 transport session.
    pub session_id: String,
    /// Wire request identifier carried by the incoming [`CnpEnvelope`] (`0` on
    /// connection-level peer authorization failures).
    pub request_id: u64,
    /// Canonical `snake_case` CNP/1 method label (for example `"handshake"`,
    /// `"activate_world"`, `"step"`, `"pause"`, `"capture_checkpoint"`,
    /// `"restore_checkpoint"`, `"blob_put"`, `"blob_get"`, `"shutdown"`, or
    /// `"peer_cred"`).
    pub method: &'static str,
    /// `true` when `SO_PEERCRED` peer authorization succeeded for the session.
    pub peer_authorized: bool,
    /// `true` when the request was accepted without returning a CNP/1
    /// [`ErrorFrame`].
    pub accepted: bool,
}

/// Infallible observer hook notified whenever a CNP/1 transport server checks
/// peer credentials or dispatches an envelope.
///
/// Invocations are strictly isolated via [`std::panic::catch_unwind`] and
/// return `()` so telemetry can never perturb [`crate::PeerCredPolicy`]
/// enforcement, [`SessionState`] transitions, or CNP/1 wire bytes.
pub trait CnpEnvelopeObserver: Send + Sync {
    /// Records one observed CNP/1 dispatch or authorization rejection.
    fn observe(&self, observation: CnpEnvelopeObservation);
}

/// Returns the canonical `snake_case` method name for a [`CnpPayload`].
#[must_use]
pub const fn cnp_payload_method_name(payload: &CnpPayload) -> &'static str {
    match payload {
        CnpPayload::HandshakeRequest(_) => "handshake",
        CnpPayload::WorldActivationRequest(_) => "activate_world",
        CnpPayload::StepRequest(_) => "step",
        CnpPayload::PauseRequest(_) => "pause",
        CnpPayload::CaptureCheckpointRequest(_) => "capture_checkpoint",
        CnpPayload::RestoreCheckpointRequest(_) => "restore_checkpoint",
        CnpPayload::ShutdownRequest(_) => "shutdown",
        CnpPayload::BlobPutHeader(_) => "blob_put",
        CnpPayload::BlobGetRequest(_) => "blob_get",
        _ => "unexpected",
    }
}

/// Delivers one lazily constructed [`CnpEnvelopeObservation`] to `observer`,
/// isolating any observer panic via `catch_unwind`.
#[inline]
pub(crate) fn notify_cnp_observer(
    observer: Option<&dyn CnpEnvelopeObserver>,
    make: impl FnOnce() -> CnpEnvelopeObservation,
) {
    let Some(observer) = observer else {
        return;
    };
    let observation = make();
    let _ = catch_unwind(AssertUnwindSafe(|| observer.observe(observation)));
}

/// Dispatches one control-plane request envelope against `handler` and `session`.
///
/// Blob streaming frames (`BlobPutHeader` and `BlobGetRequest`) are handled by
/// the endpoint loop so the byte stream remains strictly synchronized.
#[must_use]
pub fn dispatch_control_envelope(
    handler: &mut dyn CnpServiceHandler,
    session: &mut SessionState,
    request: CnpEnvelope,
) -> CnpEnvelope {
    dispatch_control_envelope_observed(handler, session, request, "", true, None)
}

/// Dispatches one control-plane request envelope against `handler` and
/// `session`, optionally notifying `observer` after producing the wire reply.
///
/// When `observer` is `None`, zero observation allocations occur. When `Some`,
/// the observer runs strictly after dispatch inside `catch_unwind` so it cannot
/// alter the returned [`CnpEnvelope`] or [`SessionState`].
#[must_use]
pub fn dispatch_control_envelope_observed(
    handler: &mut dyn CnpServiceHandler,
    session: &mut SessionState,
    request: CnpEnvelope,
    session_id: &str,
    peer_authorized: bool,
    observer: Option<&dyn CnpEnvelopeObserver>,
) -> CnpEnvelope {
    let request_id = request.request_id.get();
    let method = cnp_payload_method_name(&request.payload);
    let reply_payload = match request.payload {
        CnpPayload::HandshakeRequest(handshake) => match session.accept_handshake(&handshake) {
            Ok(negotiated) => {
                let mut nodes = handler.descriptors();
                nodes.sort_by(|left, right| left.node_id.cmp(&right.node_id));
                CnpPayload::HandshakeResponse(HandshakeResponse {
                    protocol_version: CNP_PROTOCOL_VERSION,
                    provider_name: handler.provider_name().to_owned(),
                    negotiated_max_frame_bytes: U64::new(negotiated.max_frame_bytes as u64),
                    negotiated_max_blob_bytes: U64::new(negotiated.max_blob_bytes),
                    nodes,
                })
            }
            Err(error) => CnpPayload::Error(error.to_error_frame()),
        },
        other => match session.require_ready() {
            Err(error) => CnpPayload::Error(error),
            Ok(()) => match other {
                CnpPayload::WorldActivationRequest(req) => match handler.activate_world(req) {
                    Ok(resp) => CnpPayload::WorldActivationResponse(resp),
                    Err(err) => CnpPayload::Error(err),
                },
                CnpPayload::StepRequest(req) => match handler.step(req) {
                    Ok(resp) => CnpPayload::StepResponse(resp),
                    Err(err) => CnpPayload::Error(err),
                },
                CnpPayload::PauseRequest(req) => match handler.pause(req) {
                    Ok(resp) => CnpPayload::PauseResponse(resp),
                    Err(err) => CnpPayload::Error(err),
                },
                CnpPayload::CaptureCheckpointRequest(req) => {
                    match handler.capture_checkpoint(req) {
                        Ok(resp) => CnpPayload::CaptureCheckpointResponse(resp),
                        Err(err) => CnpPayload::Error(err),
                    }
                }
                CnpPayload::RestoreCheckpointRequest(req) => {
                    match handler.restore_checkpoint(req) {
                        Ok(resp) => CnpPayload::RestoreCheckpointResponse(resp),
                        Err(err) => CnpPayload::Error(err),
                    }
                }
                CnpPayload::ShutdownRequest(req) => {
                    let whole_provider = req.node_id.is_none();
                    let payload = match handler.shutdown(req) {
                        Ok(resp) => CnpPayload::ShutdownResponse(resp),
                        Err(err) => CnpPayload::Error(err),
                    };
                    if whole_provider {
                        session.mark_shutdown();
                    }
                    payload
                }
                _ => CnpPayload::Error(ErrorFrame {
                    code: CnpErrorCode::ProtocolViolation,
                    message: "unexpected or response-only payload sent by client".to_owned(),
                    retryable: false,
                }),
            },
        },
    };

    let accepted = !matches!(reply_payload, CnpPayload::Error(_));
    let reply = CnpEnvelope::new(request_id, reply_payload);
    notify_cnp_observer(observer, || CnpEnvelopeObservation {
        session_id: session_id.to_owned(),
        request_id,
        method,
        peer_authorized,
        accepted,
    });
    reply
}

/// Multi-node CNP/1 router aggregating distinct node providers behind one Unix
/// socket endpoint alongside a bounded content-addressed blob store.
pub struct CnpRouter {
    provider_name: String,
    routes: BTreeMap<NodeId, Box<dyn CnpServiceHandler>>,
    blobs: BTreeMap<String, (ContentRef, Vec<u8>)>,
    max_total_blob_bytes: u64,
    stored_blob_bytes: u64,
}

impl CnpRouter {
    /// Creates an empty router with a bounded in-memory blob store cap.
    #[must_use]
    pub fn new(provider_name: impl Into<String>, max_total_blob_bytes: u64) -> Self {
        Self {
            provider_name: provider_name.into(),
            routes: BTreeMap::new(),
            blobs: BTreeMap::new(),
            max_total_blob_bytes,
            stored_blob_bytes: 0,
        }
    }

    /// Registers a single-node handler under its advertised [`NodeId`].
    ///
    /// # Errors
    ///
    /// Rejects handlers that advertise zero or multiple nodes, or duplicate
    /// [`NodeId`] registrations.
    pub fn register_single_node(
        &mut self,
        handler: Box<dyn CnpServiceHandler>,
    ) -> Result<(), TransportError> {
        let descriptors = handler.descriptors();
        if descriptors.len() != 1 {
            return Err(TransportError::Provider {
                reason: format!(
                    "expected single-node handler for router registration, got {}",
                    descriptors.len()
                ),
            });
        }
        let node_id = descriptors[0].node_id.clone();
        if self.routes.contains_key(&node_id) {
            return Err(TransportError::Provider {
                reason: format!("duplicate node registration `{node_id}`"),
            });
        }
        self.routes.insert(node_id, handler);
        Ok(())
    }

    /// Inserts an already-available blob into the router's content store.
    ///
    /// # Errors
    ///
    /// Rejects blobs that exceed the router's total byte cap.
    pub fn insert_blob(
        &mut self,
        bytes: Vec<u8>,
        media_type: &str,
    ) -> Result<ContentRef, TransportError> {
        let cref = content_ref(&bytes, media_type)?;
        self.store_verified_blob(cref.clone(), bytes)
            .map_err(|err| TransportError::BlobVerification {
                reason: err.message,
            })?;
        Ok(cref)
    }

    fn route_mut(
        &mut self,
        node_id: &NodeId,
    ) -> Result<&mut Box<dyn CnpServiceHandler>, ErrorFrame> {
        self.routes.get_mut(node_id).ok_or_else(|| ErrorFrame {
            code: CnpErrorCode::UnknownNode,
            message: format!("unknown node `{node_id}`"),
            retryable: false,
        })
    }

    fn store_verified_blob(
        &mut self,
        content: ContentRef,
        bytes: Vec<u8>,
    ) -> Result<ContentRef, ErrorFrame> {
        let digest = content.hash.digest.clone();
        if self.blobs.contains_key(&digest) {
            return Ok(content);
        }
        let len = bytes.len() as u64;
        let next_total = self.stored_blob_bytes.saturating_add(len);
        if next_total > self.max_total_blob_bytes {
            return Err(ErrorFrame {
                code: CnpErrorCode::LimitExceeded,
                message: format!(
                    "router blob store capacity exceeded ({next_total} > {})",
                    self.max_total_blob_bytes
                ),
                retryable: false,
            });
        }
        self.stored_blob_bytes = next_total;
        self.blobs.insert(digest, (content.clone(), bytes));
        Ok(content)
    }
}

impl CnpServiceHandler for CnpRouter {
    fn provider_name(&self) -> &str {
        &self.provider_name
    }

    fn descriptors(&self) -> Vec<NodeDescriptor> {
        let mut all = Vec::new();
        for handler in self.routes.values() {
            all.extend(handler.descriptors());
        }
        all.sort_by(|left, right| left.node_id.cmp(&right.node_id));
        all
    }

    fn activate_world(
        &mut self,
        request: WorldActivationRequest,
    ) -> Result<WorldActivationResponse, ErrorFrame> {
        self.route_mut(&request.node_id)?.activate_world(request)
    }

    fn step(&mut self, request: StepRequest) -> Result<StepResponse, ErrorFrame> {
        self.route_mut(&request.node_id)?.step(request)
    }

    fn pause(&mut self, request: PauseRequest) -> Result<PauseResponse, ErrorFrame> {
        self.route_mut(&request.node_id)?.pause(request)
    }

    fn capture_checkpoint(
        &mut self,
        request: CaptureCheckpointRequest,
    ) -> Result<CaptureCheckpointResponse, ErrorFrame> {
        self.route_mut(&request.node_id)?
            .capture_checkpoint(request)
    }

    fn restore_checkpoint(
        &mut self,
        request: RestoreCheckpointRequest,
    ) -> Result<RestoreCheckpointResponse, ErrorFrame> {
        self.route_mut(&request.node_id)?
            .restore_checkpoint(request)
    }

    fn shutdown(&mut self, request: ShutdownRequest) -> Result<ShutdownResponse, ErrorFrame> {
        if let Some(node_id) = &request.node_id {
            return self.route_mut(node_id)?.shutdown(request);
        }
        let mut all_clean = true;
        for (node_id, handler) in &mut self.routes {
            let resp = handler.shutdown(ShutdownRequest {
                node_id: Some(node_id.clone()),
                reason: request.reason.clone(),
            })?;
            all_clean &= resp.clean;
        }
        Ok(ShutdownResponse {
            node_id: None,
            clean: all_clean,
        })
    }

    fn put_blob(&mut self, content: ContentRef, bytes: Vec<u8>) -> Result<ContentRef, ErrorFrame> {
        self.store_verified_blob(content, bytes)
    }

    fn get_blob(&mut self, hash: &HashRef) -> Result<(ContentRef, Vec<u8>), ErrorFrame> {
        if let Some(entry) = self.blobs.get(&hash.digest) {
            return Ok(entry.clone());
        }
        for handler in self.routes.values_mut() {
            if let Ok(found) = handler.get_blob(hash) {
                return Ok(found);
            }
        }
        Err(ErrorFrame {
            code: CnpErrorCode::NotFound,
            message: format!("blob {} not found", hash.digest),
            retryable: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::sync::{Mutex, PoisonError};

    use crucible_node_format::Position;

    use crate::framing::write_frame_sync;

    use super::*;

    type TestResult = Result<(), Box<dyn Error>>;

    struct VecCnpObserver {
        events: Mutex<Vec<CnpEnvelopeObservation>>,
    }

    impl VecCnpObserver {
        fn new() -> Self {
            Self {
                events: Mutex::new(Vec::new()),
            }
        }

        fn snapshot(&self) -> Vec<CnpEnvelopeObservation> {
            self.events
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }
    }

    impl CnpEnvelopeObserver for VecCnpObserver {
        fn observe(&self, observation: CnpEnvelopeObservation) {
            self.events
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(observation);
        }
    }

    struct PanickingCnpObserver;

    impl CnpEnvelopeObserver for PanickingCnpObserver {
        fn observe(&self, _observation: CnpEnvelopeObservation) {
            panic!("CNP observer panic must never perturb envelope dispatch");
        }
    }

    #[test]
    fn dispatch_observer_is_zero_perturbation_and_panic_isolated() -> TestResult {
        let requests = vec![
            CnpEnvelope::new(
                1,
                CnpPayload::StepRequest(StepRequest {
                    node_id: NodeId::new("node/0")?,
                    target_ceiling: Position::at_ps(1_000),
                    max_quantum_ps: None,
                }),
            ),
            CnpEnvelope::new(
                2,
                CnpPayload::HandshakeRequest(HandshakeRequest {
                    protocol_version: CNP_PROTOCOL_VERSION,
                    client_name: "test-coord".to_owned(),
                    max_frame_bytes: U64::new(64 * 1024),
                    max_blob_bytes: U64::new(128 * 1024),
                }),
            ),
            CnpEnvelope::new(
                3,
                CnpPayload::ShutdownRequest(ShutdownRequest {
                    node_id: None,
                    reason: Some("done".to_owned()),
                }),
            ),
        ];

        let run_sequence = |observer: Option<&dyn CnpEnvelopeObserver>| -> Result<
            (Vec<Vec<u8>>, SessionPhase),
            Box<dyn Error>,
        > {
            let mut router = CnpRouter::new("observer-router", 64 * 1024);
            let mut session = SessionState::new(TransportLimits::default());
            let mut wire_replies = Vec::with_capacity(requests.len());
            for req in requests.clone() {
                let reply = match observer {
                    Some(obs) => dispatch_control_envelope_observed(
                        &mut router,
                        &mut session,
                        req,
                        "cnp-session-1",
                        true,
                        Some(obs),
                    ),
                    None => dispatch_control_envelope(&mut router, &mut session, req),
                };
                let mut frame = Vec::new();
                write_frame_sync(&mut frame, &reply, TransportLimits::default().max_frame_bytes)?;
                wire_replies.push(frame);
            }
            Ok((wire_replies, session.phase()))
        };

        let baseline = run_sequence(None)?;
        let recording = VecCnpObserver::new();
        let observed = run_sequence(Some(&recording))?;
        let panicked = run_sequence(Some(&PanickingCnpObserver))?;

        // Wire bytes and resulting session state must be 100% byte-identical.
        assert_eq!(observed, baseline);
        assert_eq!(panicked, baseline);
        assert_eq!(baseline.1, SessionPhase::Shutdown);

        assert_eq!(
            recording.snapshot(),
            vec![
                CnpEnvelopeObservation {
                    session_id: "cnp-session-1".to_owned(),
                    request_id: 1,
                    method: "step",
                    peer_authorized: true,
                    accepted: false,
                },
                CnpEnvelopeObservation {
                    session_id: "cnp-session-1".to_owned(),
                    request_id: 2,
                    method: "handshake",
                    peer_authorized: true,
                    accepted: true,
                },
                CnpEnvelopeObservation {
                    session_id: "cnp-session-1".to_owned(),
                    request_id: 3,
                    method: "shutdown",
                    peer_authorized: true,
                    accepted: true,
                },
            ]
        );
        Ok(())
    }
}
