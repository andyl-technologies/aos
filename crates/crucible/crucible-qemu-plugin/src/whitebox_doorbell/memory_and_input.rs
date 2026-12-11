//! White-box guest memory ranges, markers, decode diagnostics, and host-to-guest input traits.

use super::*;

/// An opaque range in guest memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuestMemoryRange {
    pub(super) address_space: GuestMemoryAddressSpace,
    pub(super) guest_address: u64,
    pub(super) len: usize,
}

impl GuestMemoryRange {
    /// Builds a guest-memory range.
    #[must_use]
    pub const fn new(
        address_space: GuestMemoryAddressSpace,
        guest_address: u64,
        len: usize,
    ) -> Self {
        Self {
            address_space,
            guest_address,
            len,
        }
    }

    /// Returns whether the address is physical or virtual.
    #[must_use]
    pub const fn address_space(self) -> GuestMemoryAddressSpace {
        self.address_space
    }

    /// Returns the guest address, opaque to Rust and meaningful only to QEMU.
    #[must_use]
    pub const fn guest_address(self) -> u64 {
        self.guest_address
    }

    /// Returns the number of bytes in the range.
    #[must_use]
    pub const fn len(self) -> usize {
        self.len
    }

    /// Returns whether the range is empty.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.len == 0
    }
}

/// One synchronous reserved-instruction or port-I/O doorbell event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WhiteboxDoorbellTrapEvent {
    pub(super) vcpu_index: u32,
    pub(super) current_icount: u64,
    pub(super) payload_source: WhiteboxDoorbellPayloadSource,
}

impl WhiteboxDoorbellTrapEvent {
    /// Builds a doorbell trap event whose payload lives in a configured shared page.
    #[must_use]
    pub const fn from_shared_page(
        vcpu_index: u32,
        current_icount: u64,
        payload_range: GuestMemoryRange,
    ) -> Self {
        Self {
            vcpu_index,
            current_icount,
            payload_source: WhiteboxDoorbellPayloadSource::SharedPage {
                range: payload_range,
            },
        }
    }

    /// Builds a doorbell trap event whose payload pointer and length came from registers.
    #[must_use]
    pub const fn from_register_pointer_length(
        vcpu_index: u32,
        current_icount: u64,
        payload_range: GuestMemoryRange,
    ) -> Self {
        Self {
            vcpu_index,
            current_icount,
            payload_source: WhiteboxDoorbellPayloadSource::RegisterPointerLength {
                range: payload_range,
            },
        }
    }

    /// Builds a doorbell trap event from the virtual-memory read resolution.
    #[must_use]
    pub const fn from_default_payload_addressing(
        vcpu_index: u32,
        current_icount: u64,
        addressing: WhiteboxGuestMemoryAddressingResolution,
        virtual_guest_address: u64,
        physical_shared_page_address: u64,
        payload_len: usize,
    ) -> Self {
        Self {
            vcpu_index,
            current_icount,
            payload_source: addressing.default_payload_source(
                virtual_guest_address,
                physical_shared_page_address,
                payload_len,
            ),
        }
    }

    /// Returns the vCPU that retired the doorbell instruction.
    #[must_use]
    pub const fn vcpu_index(self) -> u32 {
        self.vcpu_index
    }

    /// Returns the exact current icount stamped onto the marker.
    #[must_use]
    pub const fn current_icount(self) -> u64 {
        self.current_icount
    }

    /// Returns how the callback obtained the guest-memory payload range.
    #[must_use]
    pub const fn payload_source(self) -> WhiteboxDoorbellPayloadSource {
        self.payload_source
    }

    /// Returns the guest-memory payload range to read at this trap.
    #[must_use]
    pub const fn payload_range(self) -> GuestMemoryRange {
        self.payload_source.range()
    }
}

/// The allowed guest-memory source for a white-box doorbell payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WhiteboxDoorbellPayloadSource {
    /// Payload bytes were written by the guest into a configured shared page.
    SharedPage {
        /// Guest-memory range read at the doorbell trap.
        range: GuestMemoryRange,
    },
    /// Payload bytes are addressed by a pointer and length captured from registers.
    RegisterPointerLength {
        /// Guest-memory range read at the doorbell trap.
        range: GuestMemoryRange,
    },
}

impl WhiteboxDoorbellPayloadSource {
    /// Returns the guest-memory range read at the doorbell trap.
    #[must_use]
    pub const fn range(self) -> GuestMemoryRange {
        match self {
            Self::SharedPage { range } | Self::RegisterPointerLength { range } => range,
        }
    }
}

/// An icount-stamped white-box marker read from guest memory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WhiteboxMarker {
    pub(super) marker_icount: u64,
    pub(super) vcpu_index: u32,
    pub(super) payload_range: GuestMemoryRange,
    pub(super) kind: u16,
    pub(super) payload: Vec<u8>,
    pub(super) decoded_payload: WhiteboxMarkerPayload,
}

impl WhiteboxMarker {
    /// Returns the exact doorbell icount stamped on the marker.
    #[must_use]
    pub const fn marker_icount(&self) -> u64 {
        self.marker_icount
    }

    /// Returns the vCPU that retired the doorbell instruction.
    #[must_use]
    pub const fn vcpu_index(&self) -> u32 {
        self.vcpu_index
    }

    /// Returns the guest-memory range used for the payload read.
    #[must_use]
    pub const fn payload_range(&self) -> GuestMemoryRange {
        self.payload_range
    }

    /// Returns the decoded doorbell marker kind.
    #[must_use]
    pub const fn kind(&self) -> u16 {
        self.kind
    }

    /// Returns the decoded kind-specific doorbell body bytes.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// Returns the decoded closed marker payload.
    #[must_use]
    pub fn decoded_payload(&self) -> &WhiteboxMarkerPayload {
        &self.decoded_payload
    }
}

/// A defensive decode diagnostic for a dropped white-box doorbell payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WhiteboxDoorbellDecodeDiagnostic {
    pub(super) marker_icount: u64,
    pub(super) vcpu_index: u32,
    pub(super) payload_range: GuestMemoryRange,
    pub(super) kind: WhiteboxDoorbellDecodeDiagnosticKind,
}

impl WhiteboxDoorbellDecodeDiagnostic {
    pub(super) fn frame_decode(
        event: WhiteboxDoorbellTrapEvent,
        source: WhiteboxDoorbellFrameDecodeError,
    ) -> Self {
        Self::new(
            event,
            WhiteboxDoorbellDecodeDiagnosticKind::FrameDecode { source },
        )
    }

    pub(super) fn marker_decode(
        event: WhiteboxDoorbellTrapEvent,
        source: WhiteboxMarkerPayloadDecodeError,
    ) -> Self {
        Self::new(
            event,
            WhiteboxDoorbellDecodeDiagnosticKind::MarkerDecode { source },
        )
    }

    pub(super) fn non_observational_kind(
        event: WhiteboxDoorbellTrapEvent,
        kind: WhiteboxDoorbellMarkerKind,
    ) -> Self {
        Self::new(
            event,
            WhiteboxDoorbellDecodeDiagnosticKind::NonObservationalKind { kind },
        )
    }

    fn new(event: WhiteboxDoorbellTrapEvent, kind: WhiteboxDoorbellDecodeDiagnosticKind) -> Self {
        Self {
            marker_icount: event.current_icount(),
            vcpu_index: event.vcpu_index(),
            payload_range: event.payload_range(),
            kind,
        }
    }

    /// Returns the exact doorbell icount stamped on the diagnostic.
    #[must_use]
    pub const fn marker_icount(&self) -> u64 {
        self.marker_icount
    }

    /// Returns the vCPU that retired the malformed doorbell instruction.
    #[must_use]
    pub const fn vcpu_index(&self) -> u32 {
        self.vcpu_index
    }

    /// Returns the guest-memory range used for the malformed payload read.
    #[must_use]
    pub const fn payload_range(&self) -> GuestMemoryRange {
        self.payload_range
    }

    /// Returns the typed decode diagnostic kind.
    #[must_use]
    pub const fn kind(&self) -> &WhiteboxDoorbellDecodeDiagnosticKind {
        &self.kind
    }
}

/// The defensive decode diagnostic kind for a dropped white-box doorbell payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WhiteboxDoorbellDecodeDiagnosticKind {
    /// The fixed doorbell frame header or length was invalid.
    FrameDecode {
        /// The typed frame decode error.
        source: WhiteboxDoorbellFrameDecodeError,
    },
    /// The frame kind or kind-specific marker body was invalid.
    MarkerDecode {
        /// The typed marker payload decode error.
        source: WhiteboxMarkerPayloadDecodeError,
    },
    /// The marker path received a non-observational in-band kind.
    NonObservationalKind {
        /// The non-observational marker kind.
        kind: WhiteboxDoorbellMarkerKind,
    },
}

impl WhiteboxDoorbellDecodeDiagnosticKind {
    /// Returns a stable marker label for event-log diagnostic records.
    #[must_use]
    pub const fn semantic_label(&self) -> &'static str {
        match self {
            Self::FrameDecode { .. } => "frame_decode",
            Self::MarkerDecode { .. } => "marker_decode",
            Self::NonObservationalKind { .. } => "non_observational_kind",
        }
    }
}

/// A backend for reading guest memory at the doorbell trap.
pub trait GuestMemoryReader {
    /// Reads one guest-memory range through QEMU's plugin memory API.
    ///
    /// # Errors
    ///
    /// Returns [`GuestMemoryReadError`] when QEMU cannot snapshot the requested
    /// guest bytes at the trap icount.
    fn read_guest_memory(
        &mut self,
        vcpu_index: u32,
        current_icount: u64,
        range: GuestMemoryRange,
    ) -> Result<Vec<u8>, GuestMemoryReadError>;
}

/// A loud guest-memory read failure.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
#[error("guest-memory read failed: {message}")]
pub struct GuestMemoryReadError {
    pub(super) message: String,
}

impl GuestMemoryReadError {
    /// Builds a guest-memory read error.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    /// Returns the backend diagnostic.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

/// A sink for observational white-box marker entries.
pub trait WhiteboxMarkerSink {
    /// Records one marker as observational output.
    ///
    /// # Errors
    ///
    /// Returns [`WhiteboxMarkerSinkError`] when the event-log path cannot accept
    /// the marker and must fail loudly.
    fn record_whitebox_marker(
        &mut self,
        marker: &WhiteboxMarker,
    ) -> Result<(), WhiteboxMarkerSinkError>;

    /// Records one malformed doorbell decode diagnostic as observational output.
    ///
    /// # Errors
    ///
    /// Returns [`WhiteboxMarkerSinkError`] when the event-log path cannot accept
    /// the diagnostic and must fail loudly.
    fn record_whitebox_decode_diagnostic(
        &mut self,
        diagnostic: &WhiteboxDoorbellDecodeDiagnostic,
    ) -> Result<(), WhiteboxMarkerSinkError>;
}

/// A loud marker-sink failure.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
#[error("white-box marker sink failed: {message}")]
pub struct WhiteboxMarkerSinkError {
    pub(super) message: String,
}

impl WhiteboxMarkerSinkError {
    /// Builds a marker-sink error.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    /// Returns the backend diagnostic.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

/// One explicit host-to-guest white-box input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WhiteboxGuestInput {
    pub(super) delivery_icount: u64,
    pub(super) payload_range: GuestMemoryRange,
    pub(super) payload: Vec<u8>,
}

impl WhiteboxGuestInput {
    /// Builds a host-to-guest white-box input.
    #[must_use]
    pub fn new(delivery_icount: u64, payload_range: GuestMemoryRange, payload: Vec<u8>) -> Self {
        Self {
            delivery_icount,
            payload_range,
            payload,
        }
    }

    /// Returns the exact icount at which the input may become visible.
    #[must_use]
    pub const fn delivery_icount(&self) -> u64 {
        self.delivery_icount
    }

    /// Returns the guest-memory range written at delivery.
    #[must_use]
    pub const fn payload_range(&self) -> GuestMemoryRange {
        self.payload_range
    }

    /// Returns the payload written into guest memory.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
}

/// Proof that QEMU's guest-memory write API was available for white-box input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WhiteboxGuestInputCapability {
    pub(super) _private: (),
}

/// A backend for writing white-box input into guest memory.
pub trait WhiteboxGuestInputWriter {
    /// Writes one white-box input through QEMU's guest-memory API.
    ///
    /// # Errors
    ///
    /// Returns [`WhiteboxGuestInputWriteError`] when QEMU cannot make the input
    /// visible at the requested delivery icount.
    fn write_whitebox_input(
        &mut self,
        delivery_icount: u64,
        range: GuestMemoryRange,
        payload: &[u8],
    ) -> Result<(), WhiteboxGuestInputWriteError>;
}

/// A loud white-box guest-input write failure.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
#[error("white-box guest input write failed: {message}")]
pub struct WhiteboxGuestInputWriteError {
    pub(super) message: String,
}

impl WhiteboxGuestInputWriteError {
    /// Builds a guest-input write error.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    /// Returns the backend diagnostic.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

/// Result of attempting one white-box guest input delivery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WhiteboxGuestInputOutcome {
    /// The input is still in the future and must not be visible yet.
    NotReady {
        /// The pending explicit delivery icount.
        delivery_icount: u64,
    },
    /// The input was delivered at its exact icount.
    Delivered(WhiteboxGuestInputInjection),
}

/// Metadata for one delivered white-box guest input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WhiteboxGuestInputInjection {
    pub(super) delivery_icount: u64,
    pub(super) payload_range: GuestMemoryRange,
    pub(super) payload_len: usize,
}

impl WhiteboxGuestInputInjection {
    /// Returns the exact icount at which the input was written.
    #[must_use]
    pub const fn delivery_icount(self) -> u64 {
        self.delivery_icount
    }

    /// Returns the guest-memory range written.
    #[must_use]
    pub const fn payload_range(self) -> GuestMemoryRange {
        self.payload_range
    }

    /// Returns the number of payload bytes written.
    #[must_use]
    pub const fn payload_len(self) -> usize {
        self.payload_len
    }
}

/// An error produced by white-box doorbell handling.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum WhiteboxDoorbellError {
    /// Setup did not validate that the reserved trap is collision-free.
    #[error("white-box doorbell trap {trap:?} was not checked for setup collisions")]
    SetupCollisionUnchecked {
        /// The unchecked trap.
        trap: WhiteboxDoorbellTrap,
    },
    /// Setup found that the reserved trap collides with guest-owned state.
    #[error("white-box doorbell trap {trap:?} collides at setup: {collision:?}")]
    SetupCollision {
        /// The configured trap.
        trap: WhiteboxDoorbellTrap,
        /// The detected collision.
        collision: WhiteboxDoorbellCollision,
    },
    /// Setup validated a different trap than the configured doorbell trap.
    #[error(
        "white-box doorbell setup validated {validated:?}, but configured trap is {configured:?}"
    )]
    SetupValidationTrapMismatch {
        /// The configured trap.
        configured: WhiteboxDoorbellTrap,
        /// The trap that setup validated.
        validated: WhiteboxDoorbellTrap,
    },
    /// A required QEMU white-box capability is unavailable.
    #[error("required white-box capability {symbol} is unavailable")]
    CapabilityUnavailable {
        /// The missing capability label.
        symbol: &'static str,
    },
    /// The configured maximum payload length is unusable.
    #[error("white-box max payload length {max_payload_len} must be in 1..={max_frame_data}")]
    InvalidMaxPayloadLen {
        /// Configured maximum payload length.
        max_payload_len: usize,
        /// Shared-memory frame payload ceiling.
        max_frame_data: usize,
    },
    /// A trap fired even though white-box mode is disabled.
    #[error("white-box doorbell trap fired while white-box mode is disabled")]
    TrapWhileDisabled,
    /// A doorbell payload exceeds the configured bounded atomic-read size.
    #[error("white-box payload length {len} exceeds configured maximum {max_payload_len}")]
    PayloadTooLarge {
        /// Guest-requested payload length.
        len: usize,
        /// Configured maximum payload length.
        max_payload_len: usize,
    },
    /// Reading guest memory through QEMU failed.
    #[error("white-box guest-memory read failed for {range:?}: {source}")]
    GuestMemoryRead {
        /// The guest-memory range requested from QEMU.
        range: GuestMemoryRange,
        /// The backend read failure.
        source: GuestMemoryReadError,
    },
    /// The guest-memory API returned a byte count different from the request.
    #[error(
        "white-box guest-memory read returned {actual_len} bytes for requested length {requested_len}"
    )]
    GuestMemoryReadLengthMismatch {
        /// The requested byte count.
        requested_len: usize,
        /// The returned byte count.
        actual_len: usize,
    },
    /// The guest bytes did not decode as a white-box doorbell frame.
    #[error("white-box marker at icount {marker_icount} carried a malformed frame: {source}")]
    DoorbellFrameDecode {
        /// The marker icount.
        marker_icount: u64,
        /// The frame decode failure.
        source: WhiteboxDoorbellFrameDecodeError,
    },
    /// The decoded frame body did not match the closed marker vocabulary.
    #[error("white-box marker at icount {marker_icount} carried a malformed marker body: {source}")]
    DoorbellMarkerDecode {
        /// The marker icount.
        marker_icount: u64,
        /// The marker body decode failure.
        source: WhiteboxMarkerPayloadDecodeError,
    },
    /// The observational marker path received an in-band marker kind.
    #[error("white-box marker at icount {marker_icount} carried non-observational kind {kind:?}")]
    NonObservationalMarkerKind {
        /// The marker icount.
        marker_icount: u64,
        /// The non-observational marker kind.
        kind: WhiteboxDoorbellMarkerKind,
    },
    /// Recording the observational marker failed.
    #[error("white-box marker at icount {marker_icount} could not be recorded: {source}")]
    MarkerSink {
        /// The marker icount.
        marker_icount: u64,
        /// The sink failure.
        source: WhiteboxMarkerSinkError,
    },
    /// A host-to-guest white-box input was attempted while disabled.
    #[error("white-box guest input attempted while white-box mode is disabled")]
    InputWhileDisabled,
    /// The host-to-guest input range and payload length disagree.
    #[error("white-box guest input range length {range_len} does not match payload {payload_len}")]
    InputPayloadLengthMismatch {
        /// Guest-memory range length.
        range_len: usize,
        /// Payload byte count.
        payload_len: usize,
    },
    /// A host-to-guest input delivery icount was already passed.
    #[error(
        "white-box guest input delivery icount {delivery_icount} already passed at current icount {current_icount}"
    )]
    InputDeliveryAlreadyPassed {
        /// The missed delivery icount.
        delivery_icount: u64,
        /// The current plugin icount.
        current_icount: u64,
    },
    /// Writing host-to-guest input through QEMU failed.
    #[error("white-box guest input at icount {delivery_icount} write failed: {source}")]
    GuestInputWrite {
        /// The delivery icount being written.
        delivery_icount: u64,
        /// The backend write failure.
        source: WhiteboxGuestInputWriteError,
    },
}
