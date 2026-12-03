//! 9p wire framing, request/response envelopes, completion traits, and error types.

use super::*;

/// A raw 9p request message forwarded from QEMU.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NinePRequest {
    payload: Vec<u8>,
}

impl NinePRequest {
    /// Builds a raw 9p request.
    #[must_use]
    pub fn new(payload: Vec<u8>) -> Self {
        Self { payload }
    }

    /// Returns the raw 9p request payload.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
}

/// A raw 9p response message ready to expose to QEMU.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NinePResponse {
    request_id: u32,
    payload: Vec<u8>,
}

impl NinePResponse {
    /// Builds a raw 9p response.
    #[must_use]
    pub fn new(request_id: u32, payload: Vec<u8>) -> Self {
        Self {
            request_id,
            payload,
        }
    }

    /// Returns the request id associated with this response.
    #[must_use]
    pub const fn request_id(&self) -> u32 {
        self.request_id
    }

    /// Returns the raw 9p response payload.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
}

/// A parsed 9p message envelope carried as a raw plugin payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NinePWireMessage {
    message_type: u8,
    tag: u16,
    payload: Vec<u8>,
}

impl NinePWireMessage {
    /// Builds a parsed 9p message envelope.
    #[must_use]
    pub fn new(message_type: u8, tag: u16, payload: Vec<u8>) -> Self {
        Self {
            message_type,
            tag,
            payload,
        }
    }

    /// Returns the 9p message type byte.
    #[must_use]
    pub const fn message_type(&self) -> u8 {
        self.message_type
    }

    /// Returns the 9p tag.
    #[must_use]
    pub const fn tag(&self) -> u16 {
        self.tag
    }

    /// Returns the body bytes following the 9p header.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// Encodes the message envelope as one 9p wire message.
    ///
    /// # Errors
    ///
    /// Returns [`NinePWireError::MessageSizeOverflow`] when the message length
    /// cannot fit in the 9p `size[4]` field.
    pub fn encode(&self) -> Result<Vec<u8>, NinePWireError> {
        let len = NINEP_WIRE_HEADER_LEN
            .checked_add(self.payload.len())
            .ok_or(NinePWireError::MessageSizeOverflow {
                len: self.payload.len(),
            })?;
        let size = u32::try_from(len).map_err(|_| NinePWireError::MessageSizeOverflow { len })?;
        let mut out = Vec::with_capacity(len);
        out.extend_from_slice(&size.to_le_bytes());
        out.push(self.message_type);
        out.extend_from_slice(&self.tag.to_le_bytes());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    /// Decodes exactly one 9p wire message envelope.
    ///
    /// # Errors
    ///
    /// Returns [`NinePWireError`] when the buffer is shorter than the fixed
    /// header, has an impossible declared size, or contains trailing bytes after
    /// the declared message.
    pub fn decode(frame: &[u8]) -> Result<Self, NinePWireError> {
        Self::decode_with_msize(frame, u32::MAX)
    }

    /// Decodes exactly one 9p wire message envelope under a negotiated `msize`.
    ///
    /// # Errors
    ///
    /// Returns [`NinePWireError`] when the frame is malformed or its declared
    /// size exceeds `msize`.
    pub fn decode_with_msize(frame: &[u8], msize: u32) -> Result<Self, NinePWireError> {
        if frame.len() < NINEP_WIRE_HEADER_LEN {
            return Err(NinePWireError::ShortHeader { len: frame.len() });
        }
        let size = u32::from_le_bytes(
            frame[0..4]
                .try_into()
                .map_err(|_| NinePWireError::ShortHeader { len: frame.len() })?,
        );
        if size < NINEP_WIRE_HEADER_LEN as u32 {
            return Err(NinePWireError::DeclaredSizeTooSmall { size });
        }
        if size > msize {
            return Err(NinePWireError::DeclaredSizeExceedsMsize { size, msize });
        }
        let size_usize =
            usize::try_from(size).map_err(|_| NinePWireError::DeclaredSizeExceedsFrame {
                size,
                available: frame.len(),
            })?;
        if size_usize > frame.len() {
            return Err(NinePWireError::DeclaredSizeExceedsFrame {
                size,
                available: frame.len(),
            });
        }
        if size_usize != frame.len() {
            return Err(NinePWireError::DeclaredSizeHasTrailingBytes {
                size,
                frame_len: frame.len(),
            });
        }
        let message_type = frame[4];
        let tag = u16::from_le_bytes(
            frame[5..7]
                .try_into()
                .map_err(|_| NinePWireError::ShortHeader { len: frame.len() })?,
        );
        Ok(Self {
            message_type,
            tag,
            payload: frame[NINEP_WIRE_HEADER_LEN..].to_vec(),
        })
    }
}

/// Result of running arbitrary 9p bytes through the fuzz-safe wire handler.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NinePWireHandlerOutcome {
    request: Result<NinePWireMessage, NinePWireError>,
    response: NinePWireMessage,
    errno: u32,
}

impl NinePWireHandlerOutcome {
    /// Returns the request decode result.
    pub const fn request(&self) -> &Result<NinePWireMessage, NinePWireError> {
        &self.request
    }

    /// Returns the deterministic 9p error response.
    #[must_use]
    pub const fn response(&self) -> &NinePWireMessage {
        &self.response
    }

    /// Returns the Linux errno encoded in the response payload.
    #[must_use]
    pub const fn errno(&self) -> u32 {
        self.errno
    }
}

/// Handles arbitrary 9p wire bytes for the fuzz target.
///
/// This is a fail-closed, state-free wire handler: it validates the 9p envelope
/// under the negotiated `msize` and returns a deterministic `Rlerror` response.
/// The real read-only filesystem server remains a separate I/O sub-node
/// implementation, but this path proves the raw wire boundary never panics and
/// always yields either a typed reject or a well-formed 9p error response.
#[must_use]
pub fn handle_ninep_wire_fuzz_message(frame: &[u8], msize: u32) -> NinePWireHandlerOutcome {
    match NinePWireMessage::decode_with_msize(frame, msize) {
        Ok(request) => {
            let errno = errno_for_valid_ninep_message(request.message_type());
            NinePWireHandlerOutcome {
                response: ninep_lerror(request.tag(), errno),
                request: Ok(request),
                errno,
            }
        }
        Err(error) => {
            let tag = tag_from_header(frame).unwrap_or(NINEP_NOTAG);
            NinePWireHandlerOutcome {
                request: Err(error),
                response: ninep_lerror(tag, NINEP_EINVAL),
                errno: NINEP_EINVAL,
            }
        }
    }
}

/// A request token that must be consumed by poll completion or failure handling.
#[must_use = "9p request tokens must be consumed by 9p poll completion or failure"]
#[derive(Debug, PartialEq, Eq)]
pub struct NinePRequestToken {
    pub(super) ninep_owner_id: u64,
    pub(super) request_id: u32,
    pub(super) device_token: DeviceIoRequestToken,
}

impl NinePRequestToken {
    /// Returns the 9p request id.
    #[must_use]
    pub const fn request_id(&self) -> u32 {
        self.request_id
    }

    /// Returns the submit icount carried by the device-I/O token.
    #[must_use]
    pub const fn submit_icount(&self) -> u64 {
        self.device_token.submit_icount()
    }
}

/// Metadata returned after one successful 9p submit.
#[derive(Debug, PartialEq, Eq)]
pub struct NinePSubmit {
    pub(super) ring_index: u32,
    pub(super) submit_icount: u64,
    pub(super) request_id: u32,
    pub(super) payload_len: usize,
    pub(super) token: NinePRequestToken,
}

impl NinePSubmit {
    /// Returns the outbound ring index.
    #[must_use]
    pub const fn ring_index(&self) -> u32 {
        self.ring_index
    }

    /// Returns the submit icount stamped onto the frame.
    #[must_use]
    pub const fn submit_icount(&self) -> u64 {
        self.submit_icount
    }

    /// Returns the assigned request id.
    #[must_use]
    pub const fn request_id(&self) -> u32 {
        self.request_id
    }

    /// Returns the raw 9p payload length.
    #[must_use]
    pub const fn payload_len(&self) -> usize {
        self.payload_len
    }

    /// Consumes this submit metadata and returns the completion token.
    pub fn into_token(self) -> NinePRequestToken {
        self.token
    }
}

/// The result of one 9p poll callback.
#[derive(Debug, PartialEq, Eq)]
pub enum NinePPoll {
    /// No matching response is ready; the token is returned to the caller.
    NotReady {
        /// The still-pending request token.
        token: NinePRequestToken,
    },
    /// Delivery or settlement can be retried with the retained original token.
    Retry {
        /// The original request token, still held by the freeze state.
        token: NinePRequestToken,
        /// The reason the original response remains pending.
        source: NinePIoError,
    },
    /// A consumed, mismatched head cannot be replayed as the original response.
    Quarantined {
        /// The original token remains held while the callback fails closed.
        token: NinePRequestToken,
        /// The terminal ring identity mismatch.
        source: NinePIoError,
    },
    /// A due response was delivered and the request token was released.
    Completed {
        /// The raw response delivered to the guest.
        response: NinePResponse,
        /// Device-I/O request release metadata.
        release: DeviceIoRequestRelease,
    },
}

/// A safe adapter for delivering a decoded raw 9p response to QEMU.
pub trait NinePGuestCompletion {
    /// Completes one guest 9p request.
    ///
    /// An error must leave the guest output unchanged so the same response can
    /// be retried. A successful completion must expose the entire response.
    ///
    /// # Errors
    ///
    /// Returns [`NinePGuestCompletionError`] when the QEMU-facing completion path
    /// cannot expose the response and must fail loudly.
    fn complete_9p_response(
        &mut self,
        response: &NinePResponse,
    ) -> Result<(), NinePGuestCompletionError>;
}

/// A loud 9p guest-completion failure.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
#[error("9p guest completion failed: {message}")]
pub struct NinePGuestCompletionError {
    message: String,
}

impl NinePGuestCompletionError {
    /// Builds a guest-completion error.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// A 9p wire-envelope decode or encode error.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum NinePWireError {
    /// The frame is shorter than the fixed 9p header.
    #[error("9p frame length {len} is shorter than header")]
    ShortHeader {
        /// The observed frame length.
        len: usize,
    },
    /// The declared message size is smaller than the header.
    #[error("9p declared size {size} is smaller than header")]
    DeclaredSizeTooSmall {
        /// The declared size field.
        size: u32,
    },
    /// The declared message size exceeds the supplied frame bytes.
    #[error("9p declared size {size} exceeds available frame length {available}")]
    DeclaredSizeExceedsFrame {
        /// The declared size field.
        size: u32,
        /// The supplied frame length.
        available: usize,
    },
    /// The frame has bytes after the declared single message.
    #[error("9p declared size {size} leaves trailing bytes in frame length {frame_len}")]
    DeclaredSizeHasTrailingBytes {
        /// The declared size field.
        size: u32,
        /// The supplied frame length.
        frame_len: usize,
    },
    /// The declared message size exceeds the negotiated `msize`.
    #[error("9p declared size {size} exceeds negotiated msize {msize}")]
    DeclaredSizeExceedsMsize {
        /// The declared size field.
        size: u32,
        /// The negotiated maximum message size.
        msize: u32,
    },
    /// An encoded message length cannot fit in the wire size field.
    #[error("9p message length {len} cannot fit in u32")]
    MessageSizeOverflow {
        /// The unrepresentable message length.
        len: usize,
    },
}

fn ninep_lerror(tag: u16, errno: u32) -> NinePWireMessage {
    NinePWireMessage::new(NINEP_RLERROR, tag, errno.to_le_bytes().to_vec())
}

fn tag_from_header(frame: &[u8]) -> Option<u16> {
    if frame.len() < NINEP_WIRE_HEADER_LEN {
        return None;
    }
    Some(u16::from_le_bytes([frame[5], frame[6]]))
}

fn errno_for_valid_ninep_message(message_type: u8) -> u32 {
    match message_type {
        14 | 26 | 72 | 74 | 76 | 118 => NINEP_EROFS,
        8 | 12 | 22 | 24 | 30 | 40 | 100 | 104 | 108 | 110 | 116 | 120 => NINEP_EIO,
        _ => NINEP_ENOSYS,
    }
}

/// An error produced by 9p callback handling.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum NinePIoError {
    /// The callback was handed a ring other than the fixed outbound 9p ring.
    #[error(
        "9p outbound ring mismatch: expected src={expected_src_slot} dst={expected_dst_slot} ring={expected_ring_index:?}, got src={actual_src_slot} dst={actual_dst_slot} ring={actual_ring_index}"
    )]
    WrongOutboundRing {
        /// The VM slot fixed at registration.
        expected_src_slot: u32,
        /// The 9p executor slot fixed at registration.
        expected_dst_slot: u32,
        /// The outbound ring index fixed at registration, if known.
        expected_ring_index: Option<u32>,
        /// The supplied ring's producer slot.
        actual_src_slot: u32,
        /// The supplied ring's consumer slot.
        actual_dst_slot: u32,
        /// The supplied ring's index.
        actual_ring_index: u32,
    },
    /// The callback was handed a ring other than the fixed inbound 9p ring.
    #[error(
        "9p inbound ring mismatch: expected src={expected_src_slot} dst={expected_dst_slot} ring={expected_ring_index:?}, got src={actual_src_slot} dst={actual_dst_slot} ring={actual_ring_index}"
    )]
    WrongInboundRing {
        /// The 9p executor slot fixed at registration.
        expected_src_slot: u32,
        /// The VM slot fixed at registration.
        expected_dst_slot: u32,
        /// The inbound ring index fixed at registration, if known.
        expected_ring_index: Option<u32>,
        /// The supplied ring's producer slot.
        actual_src_slot: u32,
        /// The supplied ring's consumer slot.
        actual_dst_slot: u32,
        /// The supplied ring's index.
        actual_ring_index: u32,
    },
    /// A 9p submit arrived without an active burst hold.
    #[error("9p submit arrived without an active burst")]
    SubmitOutsideBurst,
    /// The request id counter cannot represent another request.
    #[error("9p request id overflow at {request_id}")]
    RequestIdOverflow {
        /// The exhausted request id.
        request_id: u32,
    },
    /// The fixed pending-request table already contains this request id.
    #[error("9p request id {request_id} is already pending")]
    DuplicatePendingRequest {
        /// The duplicated request id.
        request_id: u32,
    },
    /// The fixed pending-request table has no free slot.
    #[error("9p pending request table is full at {capacity} requests")]
    PendingRequestCapacityExceeded {
        /// The fixed pending-request capacity.
        capacity: usize,
    },
    /// The fixed pending-request table was missing a request id being released.
    #[error("9p request id {request_id} was not pending")]
    PendingRequestMissing {
        /// The missing request id.
        request_id: u32,
    },
    /// The original request no longer has an active burst for atomic settlement.
    #[error("9p request {request_id} has no active burst custody")]
    BurstCustodyMissing {
        /// The original request id.
        request_id: u32,
    },
    /// Constructing a shared-memory frame failed.
    #[error("9p frame construction failed: {source}")]
    Frame {
        /// The frame construction error.
        source: FrameEntryError,
    },
    /// Device-I/O freeze state rejected a transition.
    #[error("9p device-I/O freeze failed: {source}")]
    DeviceIoFreeze {
        /// The device-I/O freeze error.
        source: DeviceIoFreezeError,
    },
    /// The outbound request enqueue failed after the freeze token was created.
    #[error("9p ring {ring_index} enqueue failed after freeze submit: {source}")]
    RingEnqueueFailed {
        /// The outbound ring index.
        ring_index: u32,
        /// The enqueue failure.
        source: SpscRingError,
        /// The release created by failing the just-created freeze token.
        release: DeviceIoRequestRelease,
    },
    /// The inbound ring operation failed.
    #[error("9p ring {ring_index} dequeue failed: {source}")]
    RingDequeue {
        /// The inbound ring index.
        ring_index: u32,
        /// The dequeue failure.
        source: SpscRingError,
    },
    /// The inbound ring head could not be decoded as a 9p response frame.
    #[error("9p ring {ring_index} malformed response at {frame:?}: {source}")]
    MalformedResponse {
        /// The inbound ring index.
        ring_index: u32,
        /// The frame key used to localize the malformed response.
        frame: FrameDeliveryKey,
        /// The frame payload error.
        source: FrameEntryError,
        /// The request release created by failing the pending token.
        release: DeviceIoRequestRelease,
    },
    /// The due response frame was not produced by the reserved 9p executor.
    #[error(
        "9p response source node {actual_src_node} does not match reserved 9p source {expected_src_node}"
    )]
    UnexpectedSource {
        /// The reserved 9p executor slot.
        expected_src_node: u32,
        /// The frame's advertised producer node.
        actual_src_node: u32,
        /// The response frame key.
        frame: FrameDeliveryKey,
        /// The request release created by failing the pending token.
        release: DeviceIoRequestRelease,
    },
    /// The due response did not match the request token being polled.
    #[error(
        "9p response request id {actual_request_id} does not match token {expected_request_id}"
    )]
    UnexpectedResponse {
        /// The token's request id.
        expected_request_id: u32,
        /// The response request id.
        actual_request_id: u32,
        /// The response frame key.
        frame: FrameDeliveryKey,
        /// The request release created by failing the pending token.
        release: DeviceIoRequestRelease,
    },
    /// The dequeued response did not match the previously peeked head.
    #[error("9p ring {ring_index} dequeued {actual:?} after peeking {expected:?}")]
    DequeuedUnexpectedFrame {
        /// The inbound ring index.
        ring_index: u32,
        /// The previewed frame key.
        expected: FrameDeliveryKey,
        /// The dequeued frame key, if any.
        actual: Option<FrameDeliveryKey>,
    },
    /// Delivering the raw response to the guest failed.
    #[error("9p request {request_id} guest completion failed: {source}")]
    GuestCompletion {
        /// The request id being completed.
        request_id: u32,
        /// The guest completion error.
        source: NinePGuestCompletionError,
    },
}
