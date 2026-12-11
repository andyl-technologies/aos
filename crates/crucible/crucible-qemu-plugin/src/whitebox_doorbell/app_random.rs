//! White-box application-random doorbell request decoding and reply service.

use super::*;

/// Handles one app-controlled randomness doorbell callback body.
///
/// The request is read through the same trap-icount guest-memory API as ordinary
/// white-box markers, decoded as a closed `random_request` frame, served through
/// the provided decision source, and written back through the host-to-guest
/// injection gate at the trap icount.
///
/// Malformed frames are returned as [`AppRandomDoorbellOutcome::Dropped`] so the
/// caller can record a decode diagnostic without drawing from the decision
/// source or writing into guest memory.
///
/// # Errors
///
/// Returns [`AppRandomDoorbellError`] when the white-box capability path fails,
/// the decision source cannot record the draw, or the reply cannot be delivered
/// at the trap icount.
pub(crate) fn handle_whitebox_app_random_callback<R, D, W>(
    doorbell: &PluginWhiteboxDoorbell,
    capability: &WhiteboxGuestInputCapability,
    reader: &mut R,
    decision_source: &mut D,
    writer: &mut W,
    node_name: &str,
    event: WhiteboxDoorbellTrapEvent,
) -> Result<AppRandomDoorbellOutcome, AppRandomDoorbellError>
where
    R: GuestMemoryReader + ?Sized,
    D: BackendRngEvidenceSource + ?Sized,
    W: WhiteboxGuestInputWriter + ?Sized,
{
    let payload =
        read_doorbell_payload(doorbell, reader, event).map_err(AppRandomDoorbellError::Doorbell)?;
    let frame = match WhiteboxDoorbellFrame::decode_bounded(&payload, doorbell.max_payload_len()) {
        Ok(frame) => frame,
        Err(error) => {
            return Ok(AppRandomDoorbellOutcome::Dropped {
                diagnostic: AppRandomDecodeDiagnostic::from(error),
            });
        }
    };
    let request = match AppRandomDoorbellRequest::from_frame(node_name, event, frame) {
        Ok(request) => request,
        Err(diagnostic) => return Ok(AppRandomDoorbellOutcome::Dropped { diagnostic }),
    };

    let decision = decision_source
        .serve_app_random(&request)
        .map_err(|source| AppRandomDoorbellError::DecisionSource {
            node_name: request.node_name().to_owned(),
            stream_tag: request.stream_tag().to_owned(),
            width_bits: request.width_bits(),
            source,
        })?;
    validate_decision_record(&request, &decision)?;

    let reply = WhiteboxGuestInput::new(
        request.trap_icount(),
        request.reply_range(),
        app_random_reply_payload(decision.value(), request.width_bytes()),
    );
    let outcome = doorbell
        .inject_guest_input(capability, writer, request.trap_icount(), &reply)
        .map_err(AppRandomDoorbellError::Doorbell)?;
    match outcome {
        WhiteboxGuestInputOutcome::Delivered(injection) => {
            Ok(AppRandomDoorbellOutcome::Served(AppRandomDoorbellService {
                request,
                decision,
                injection,
            }))
        }
        WhiteboxGuestInputOutcome::NotReady { delivery_icount } => {
            Err(AppRandomDoorbellError::ReplyNotDelivered { delivery_icount })
        }
    }
}

/// One decoded app-controlled randomness request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppRandomDoorbellRequest {
    pub(super) node_name: String,
    pub(super) guest_request_id: u32,
    pub(super) trap_icount: u64,
    pub(super) width_bytes: u8,
    pub(super) stream_tag: String,
    pub(super) reply_range: GuestMemoryRange,
}

impl AppRandomDoorbellRequest {
    #[cfg(test)]
    pub(crate) fn test_request(
        node_name: &str,
        guest_request_id: u32,
        width_bytes: u8,
        stream_tag: &str,
    ) -> Self {
        Self {
            node_name: node_name.to_owned(),
            guest_request_id,
            trap_icount: 1,
            width_bytes,
            stream_tag: stream_tag.to_owned(),
            reply_range: GuestMemoryRange::new(
                GuestMemoryAddressSpace::Virtual,
                0x1000,
                usize::from(width_bytes),
            ),
        }
    }

    pub(super) fn from_frame(
        node_name: &str,
        event: WhiteboxDoorbellTrapEvent,
        frame: WhiteboxDoorbellFrame,
    ) -> Result<Self, AppRandomDecodeDiagnostic> {
        if frame.kind() != WHITEBOX_DOORBELL_KIND_RANDOM_REQUEST {
            return Err(AppRandomDecodeDiagnostic::new(
                AppRandomDecodeDiagnosticKind::UnexpectedKind {
                    expected: WHITEBOX_DOORBELL_KIND_RANDOM_REQUEST,
                    actual: frame.kind(),
                },
            ));
        }

        let payload_len = frame.payload().len();
        let payload = match decode_whitebox_marker_payload(&frame) {
            Ok(WhiteboxMarkerPayload::RandomRequest(payload)) => payload,
            Ok(payload) => {
                return Err(AppRandomDecodeDiagnostic::new(
                    AppRandomDecodeDiagnosticKind::UnexpectedKind {
                        expected: WHITEBOX_DOORBELL_KIND_RANDOM_REQUEST,
                        actual: payload.kind().wire_value(),
                    },
                ));
            }
            Err(error) => {
                return Err(AppRandomDecodeDiagnostic::from_marker_payload_error(
                    error,
                    payload_len,
                ));
            }
        };

        let guest_request_id = payload.request_id;
        let width_bytes = payload.width_bytes;
        let stream_tag = payload.stream_tag;

        Ok(Self {
            node_name: node_name.to_owned(),
            guest_request_id,
            trap_icount: event.current_icount(),
            width_bytes,
            stream_tag,
            reply_range: GuestMemoryRange::new(
                event.payload_range().address_space(),
                event.payload_range().guest_address(),
                usize::from(width_bytes),
            ),
        })
    }

    /// Returns the canonical node name whose guest requested the draw.
    #[must_use]
    pub fn node_name(&self) -> &str {
        &self.node_name
    }

    /// Returns the guest-supplied request identifier.
    #[must_use]
    pub const fn guest_request_id(&self) -> u32 {
        self.guest_request_id
    }

    /// Returns the doorbell trap icount used as the reply delivery icount.
    #[must_use]
    pub const fn trap_icount(&self) -> u64 {
        self.trap_icount
    }

    /// Returns the requested reply width in bytes.
    #[must_use]
    pub const fn width_bytes(&self) -> u8 {
        self.width_bytes
    }

    /// Returns the requested decision width in bits.
    #[must_use]
    pub const fn width_bits(&self) -> u8 {
        self.width_bytes * 8
    }

    /// Returns the guest-provided decision stream tag.
    #[must_use]
    pub fn stream_tag(&self) -> &str {
        &self.stream_tag
    }

    /// Returns the guest-memory range used for the host-to-guest reply.
    #[must_use]
    pub const fn reply_range(&self) -> GuestMemoryRange {
        self.reply_range
    }
}

/// Typed backend evidence returned after serving application randomness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BackendRngEvidenceRecord {
    pub(super) node_name: String,
    pub(super) stream_tag: String,
    pub(super) request_id: u64,
    pub(super) width_bits: u8,
    pub(super) value: u64,
}

impl BackendRngEvidenceRecord {
    /// Builds a record matching the served backend RNG evidence.
    #[must_use]
    pub fn new(
        node_name: impl Into<String>,
        stream_tag: impl Into<String>,
        request_id: u64,
        width_bits: u8,
        value: u64,
    ) -> Self {
        Self {
            node_name: node_name.into(),
            stream_tag: stream_tag.into(),
            request_id,
            width_bits,
            value,
        }
    }

    /// Returns the node recorded in the decision.
    #[must_use]
    pub fn node_name(&self) -> &str {
        &self.node_name
    }

    /// Returns the stream recorded in the decision.
    #[must_use]
    pub fn stream_tag(&self) -> &str {
        &self.stream_tag
    }

    /// Returns the per-stream request id recorded in the decision.
    #[must_use]
    pub const fn request_id(&self) -> u64 {
        self.request_id
    }

    /// Returns the recorded draw width in bits.
    #[must_use]
    pub const fn width_bits(&self) -> u8 {
        self.width_bits
    }

    /// Returns the deterministic value served to the guest.
    #[must_use]
    pub const fn value(&self) -> u64 {
        self.value
    }
}

/// Source that records and serves app-controlled randomness decisions.
pub(crate) trait BackendRngEvidenceSource {
    /// Draws from the seeded decision source and returns typed RNG evidence.
    ///
    /// # Errors
    ///
    /// Returns [`BackendRngEvidenceError`] when the engine-side recorder cannot
    /// serve the request.
    fn serve_app_random(
        &mut self,
        request: &AppRandomDoorbellRequest,
    ) -> Result<BackendRngEvidenceRecord, BackendRngEvidenceError>;
}

/// A failure from the engine-side app-random decision source.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
#[error("app-random decision source failed: {message}")]
pub(crate) struct BackendRngEvidenceError {
    pub(super) message: String,
}

impl BackendRngEvidenceError {
    /// Builds an app-random decision source failure.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// Result of handling one app-random doorbell request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AppRandomDoorbellOutcome {
    /// A valid request was recorded and replied to at the trap icount.
    Served(AppRandomDoorbellService),
    /// A malformed or non-random-request frame was diagnosed and dropped.
    Dropped {
        /// The decode diagnostic to record as observational output.
        diagnostic: AppRandomDecodeDiagnostic,
    },
}

/// Metadata for one served app-random request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AppRandomDoorbellService {
    pub(super) request: AppRandomDoorbellRequest,
    pub(super) decision: BackendRngEvidenceRecord,
    pub(super) injection: WhiteboxGuestInputInjection,
}

impl AppRandomDoorbellService {
    /// Returns the decoded guest request.
    #[must_use]
    pub const fn request(&self) -> &AppRandomDoorbellRequest {
        &self.request
    }

    /// Returns the typed backend RNG evidence.
    #[must_use]
    pub const fn decision(&self) -> &BackendRngEvidenceRecord {
        &self.decision
    }
}

/// Decode diagnostic for malformed app-random doorbell frames.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppRandomDecodeDiagnostic {
    pub(super) kind: AppRandomDecodeDiagnosticKind,
}

impl AppRandomDecodeDiagnostic {
    /// Builds a decode diagnostic.
    #[must_use]
    pub const fn new(kind: AppRandomDecodeDiagnosticKind) -> Self {
        Self { kind }
    }

    /// Returns the diagnostic kind.
    #[must_use]
    pub const fn kind(&self) -> &AppRandomDecodeDiagnosticKind {
        &self.kind
    }

    fn from_marker_payload_error(
        error: WhiteboxMarkerPayloadDecodeError,
        payload_len: usize,
    ) -> Self {
        let kind = match error {
            WhiteboxMarkerPayloadDecodeError::PayloadTooShort {
                kind: WhiteboxDoorbellMarkerKind::RandomRequest,
                ..
            } => AppRandomDecodeDiagnosticKind::TruncatedRandomRequest {
                len: payload_len,
                minimum_len: 7,
            },
            WhiteboxMarkerPayloadDecodeError::InvalidRandomWidth {
                width_bytes,
                max_width_bytes,
            } => AppRandomDecodeDiagnosticKind::InvalidRandomWidth {
                width_bytes,
                max_width_bytes,
            },
            WhiteboxMarkerPayloadDecodeError::LengthPrefixExceedsPayload {
                kind: WhiteboxDoorbellMarkerKind::RandomRequest,
                field: "stream_tag",
                declared_len,
                remaining_len,
            } => AppRandomDecodeDiagnosticKind::StreamTagLengthMismatch {
                declared_len,
                actual_len: remaining_len,
            },
            WhiteboxMarkerPayloadDecodeError::TrailingBytes {
                kind: WhiteboxDoorbellMarkerKind::RandomRequest,
                trailing_len,
            } => {
                let actual_len = payload_len.saturating_sub(7);
                AppRandomDecodeDiagnosticKind::StreamTagLengthMismatch {
                    declared_len: actual_len.saturating_sub(trailing_len),
                    actual_len,
                }
            }
            WhiteboxMarkerPayloadDecodeError::InvalidUtf8 {
                kind: WhiteboxDoorbellMarkerKind::RandomRequest,
                field: "stream_tag",
            } => AppRandomDecodeDiagnosticKind::InvalidUtf8StreamTag,
            WhiteboxMarkerPayloadDecodeError::UnknownKind { kind } => {
                AppRandomDecodeDiagnosticKind::UnexpectedKind {
                    expected: WHITEBOX_DOORBELL_KIND_RANDOM_REQUEST,
                    actual: kind,
                }
            }
            WhiteboxMarkerPayloadDecodeError::BodyTooLarge { len, max_len } => {
                AppRandomDecodeDiagnosticKind::PayloadLengthExceedsBound {
                    declared_len: len,
                    max_payload_len: max_len,
                }
            }
            WhiteboxMarkerPayloadDecodeError::PayloadTooShort { kind, .. }
            | WhiteboxMarkerPayloadDecodeError::LengthPrefixExceedsPayload { kind, .. }
            | WhiteboxMarkerPayloadDecodeError::TrailingBytes { kind, .. }
            | WhiteboxMarkerPayloadDecodeError::InvalidUtf8 { kind, .. }
            | WhiteboxMarkerPayloadDecodeError::InvalidBool { kind, .. } => {
                AppRandomDecodeDiagnosticKind::UnexpectedKind {
                    expected: WHITEBOX_DOORBELL_KIND_RANDOM_REQUEST,
                    actual: kind.wire_value(),
                }
            }
            WhiteboxMarkerPayloadDecodeError::InvalidAssertionFlavor { .. } => {
                AppRandomDecodeDiagnosticKind::UnexpectedKind {
                    expected: WHITEBOX_DOORBELL_KIND_RANDOM_REQUEST,
                    actual: WHITEBOX_DOORBELL_KIND_ASSERTION,
                }
            }
            WhiteboxMarkerPayloadDecodeError::InvalidLifecycleEvent { .. } => {
                AppRandomDecodeDiagnosticKind::UnexpectedKind {
                    expected: WHITEBOX_DOORBELL_KIND_RANDOM_REQUEST,
                    actual: WHITEBOX_DOORBELL_KIND_LIFECYCLE,
                }
            }
            WhiteboxMarkerPayloadDecodeError::InvalidMeasurementIdentifier { kind, .. } => {
                AppRandomDecodeDiagnosticKind::UnexpectedKind {
                    expected: WHITEBOX_DOORBELL_KIND_RANDOM_REQUEST,
                    actual: kind.wire_value(),
                }
            }
            WhiteboxMarkerPayloadDecodeError::InvalidMeasurementValueKind { .. }
            | WhiteboxMarkerPayloadDecodeError::InvalidReducedRational { .. }
            | WhiteboxMarkerPayloadDecodeError::MeasurementVectorTooLong { .. } => {
                AppRandomDecodeDiagnosticKind::UnexpectedKind {
                    expected: WHITEBOX_DOORBELL_KIND_RANDOM_REQUEST,
                    actual: WHITEBOX_DOORBELL_KIND_METRIC_SAMPLE,
                }
            }
            WhiteboxMarkerPayloadDecodeError::TooManyTypedDetails { .. }
            | WhiteboxMarkerPayloadDecodeError::NonCanonicalDetailOrder { .. } => {
                AppRandomDecodeDiagnosticKind::UnexpectedKind {
                    expected: WHITEBOX_DOORBELL_KIND_RANDOM_REQUEST,
                    actual: WHITEBOX_DOORBELL_KIND_SEMANTIC_MARKER,
                }
            }
        };
        Self::new(kind)
    }
}

impl From<WhiteboxDoorbellFrameDecodeError> for AppRandomDecodeDiagnostic {
    fn from(error: WhiteboxDoorbellFrameDecodeError) -> Self {
        let kind = match error {
            WhiteboxDoorbellFrameDecodeError::TruncatedFrame { len, minimum_len } => {
                AppRandomDecodeDiagnosticKind::TruncatedFrame { len, minimum_len }
            }
            WhiteboxDoorbellFrameDecodeError::BadMagic { expected, actual } => {
                AppRandomDecodeDiagnosticKind::BadMagic { expected, actual }
            }
            WhiteboxDoorbellFrameDecodeError::UnsupportedVersion { expected, actual } => {
                AppRandomDecodeDiagnosticKind::UnsupportedVersion { expected, actual }
            }
            WhiteboxDoorbellFrameDecodeError::PayloadLengthExceedsBound {
                declared_len,
                max_payload_len,
            } => AppRandomDecodeDiagnosticKind::PayloadLengthExceedsBound {
                declared_len,
                max_payload_len,
            },
            WhiteboxDoorbellFrameDecodeError::PayloadLengthMismatch {
                declared_len,
                actual_len,
            } => AppRandomDecodeDiagnosticKind::PayloadLengthMismatch {
                declared_len,
                actual_len,
            },
        };
        Self::new(kind)
    }
}

/// Kind of app-random doorbell decode diagnostic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppRandomDecodeDiagnosticKind {
    /// The frame was shorter than the fixed header.
    TruncatedFrame {
        /// Observed byte length.
        len: usize,
        /// Minimum valid byte length.
        minimum_len: usize,
    },
    /// The fixed channel magic was not recognized.
    BadMagic {
        /// Expected fixed magic.
        expected: u32,
        /// Observed magic.
        actual: u32,
    },
    /// The protocol version was not recognized.
    UnsupportedVersion {
        /// Expected protocol version.
        expected: u16,
        /// Observed protocol version.
        actual: u16,
    },
    /// The header payload length did not match the received payload bytes.
    PayloadLengthMismatch {
        /// Header-declared payload length.
        declared_len: usize,
        /// Actual payload length after the header.
        actual_len: usize,
    },
    /// The header payload length exceeded the bounded trap-time allocation budget.
    PayloadLengthExceedsBound {
        /// Header-declared payload length.
        declared_len: usize,
        /// Configured maximum payload length.
        max_payload_len: usize,
    },
    /// The frame kind was not the random-request kind.
    UnexpectedKind {
        /// Expected random-request kind.
        expected: u16,
        /// Observed kind.
        actual: u16,
    },
    /// The random-request body was shorter than its fixed fields.
    TruncatedRandomRequest {
        /// Observed body length.
        len: usize,
        /// Minimum valid body length.
        minimum_len: usize,
    },
    /// The random-request width was outside `1..=8` bytes.
    InvalidRandomWidth {
        /// Observed byte width.
        width_bytes: u8,
        /// Maximum byte width.
        max_width_bytes: u8,
    },
    /// The stream-tag length prefix did not match the remaining bytes.
    StreamTagLengthMismatch {
        /// Declared tag length.
        declared_len: usize,
        /// Remaining body bytes after the tag-length field.
        actual_len: usize,
    },
    /// The stream tag was not UTF-8.
    InvalidUtf8StreamTag,
}

/// An error while serving an app-random doorbell request.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub(crate) enum AppRandomDoorbellError {
    /// The underlying white-box doorbell path failed.
    #[error("white-box doorbell path failed while serving app-random: {0}")]
    Doorbell(WhiteboxDoorbellError),
    /// The decision source failed to draw or record typed RNG evidence.
    #[error(
        "app-random decision source failed for node {node_name} stream {stream_tag} width {width_bits}: {source}"
    )]
    DecisionSource {
        /// Node whose guest requested the draw.
        node_name: String,
        /// Requested stream tag.
        stream_tag: String,
        /// Requested decision width in bits.
        width_bits: u8,
        /// Engine-side decision source error.
        source: BackendRngEvidenceError,
    },
    /// The decision source returned metadata for the wrong node.
    #[error("app-random decision node {actual} does not match request node {expected}")]
    DecisionNodeMismatch {
        /// Requested node name.
        expected: String,
        /// Recorded node name.
        actual: String,
    },
    /// The decision source returned metadata for the wrong stream.
    #[error("app-random decision stream {actual} does not match request stream {expected}")]
    DecisionStreamMismatch {
        /// Requested stream tag.
        expected: String,
        /// Recorded stream tag.
        actual: String,
    },
    /// The decision source returned a value with an invalid width.
    #[error("app-random decision width {actual_bits} does not match request width {expected_bits}")]
    DecisionWidthMismatch {
        /// Requested width in bits.
        expected_bits: u8,
        /// Recorded width in bits.
        actual_bits: u8,
    },
    /// The decision source returned metadata for the wrong request id.
    #[error("app-random decision request id {actual} does not match request id {expected}")]
    DecisionRequestIdMismatch {
        /// Guest-requested id.
        expected: u64,
        /// Recorded request id.
        actual: u64,
    },
    /// The decision source returned a value with high bits set outside the width.
    #[error("app-random decision value {value:#x} exceeds {width_bits} bits")]
    DecisionValueOutOfRange {
        /// Requested width in bits.
        width_bits: u8,
        /// Recorded value.
        value: u64,
    },
    /// The host-to-guest delivery gate did not deliver at the trap icount.
    #[error("app-random reply was not delivered at icount {delivery_icount}")]
    ReplyNotDelivered {
        /// Required reply delivery icount.
        delivery_icount: u64,
    },
}

fn validate_decision_record(
    request: &AppRandomDoorbellRequest,
    decision: &BackendRngEvidenceRecord,
) -> Result<(), AppRandomDoorbellError> {
    if decision.node_name() != request.node_name() {
        return Err(AppRandomDoorbellError::DecisionNodeMismatch {
            expected: request.node_name().to_owned(),
            actual: decision.node_name().to_owned(),
        });
    }
    if decision.stream_tag() != request.stream_tag() {
        return Err(AppRandomDoorbellError::DecisionStreamMismatch {
            expected: request.stream_tag().to_owned(),
            actual: decision.stream_tag().to_owned(),
        });
    }
    if decision.width_bits() != request.width_bits() {
        return Err(AppRandomDoorbellError::DecisionWidthMismatch {
            expected_bits: request.width_bits(),
            actual_bits: decision.width_bits(),
        });
    }
    if decision.request_id() != u64::from(request.guest_request_id()) {
        return Err(AppRandomDoorbellError::DecisionRequestIdMismatch {
            expected: u64::from(request.guest_request_id()),
            actual: decision.request_id(),
        });
    }
    if !value_fits_width(decision.value(), decision.width_bits()) {
        return Err(AppRandomDoorbellError::DecisionValueOutOfRange {
            width_bits: decision.width_bits(),
            value: decision.value(),
        });
    }
    Ok(())
}

fn value_fits_width(value: u64, width_bits: u8) -> bool {
    if width_bits == 64 {
        true
    } else {
        value <= ((1_u64 << width_bits) - 1)
    }
}

fn app_random_reply_payload(value: u64, width_bytes: u8) -> Vec<u8> {
    let bytes = value.to_le_bytes();
    bytes[..usize::from(width_bytes)].to_vec()
}
