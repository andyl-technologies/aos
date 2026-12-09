//! Optional white-box doorbell trap callback core.
//!
//! White-box mode is opt-in. When disabled, this module's registration plan
//! installs no trap and leaves black-box operation untouched. When enabled, the
//! safe callback body reads the guest payload only through a guest-memory API
//! adapter at the trap's current icount, records an observational marker, and
//! routes any host-to-guest reply through an explicit delivery-icount gate.

pub use crucible_qemu_protocol::{
    GOLDEN_WHITEBOX_DOORBELL_FRAME_VECTORS, GOLDEN_WHITEBOX_MARKER_PAYLOAD_VECTORS,
    WHITEBOX_DOORBELL_AARCH64_ABI, WHITEBOX_DOORBELL_AARCH64_HINT_BYTES,
    WHITEBOX_DOORBELL_AARCH64_RESERVED_HINT, WHITEBOX_DOORBELL_ABIS,
    WHITEBOX_DOORBELL_FRAME_HEADER_LEN, WHITEBOX_DOORBELL_FRAME_MAGIC,
    WHITEBOX_DOORBELL_FRAME_REGENERATION_RULE, WHITEBOX_DOORBELL_INSTRUCTION_ABI_VERSION,
    WHITEBOX_DOORBELL_KIND_ASSERTION, WHITEBOX_DOORBELL_KIND_COVERAGE,
    WHITEBOX_DOORBELL_KIND_EVENT, WHITEBOX_DOORBELL_KIND_LIFECYCLE,
    WHITEBOX_DOORBELL_KIND_MEASUREMENT_BEGIN, WHITEBOX_DOORBELL_KIND_MEASUREMENT_END,
    WHITEBOX_DOORBELL_KIND_METRIC_SAMPLE, WHITEBOX_DOORBELL_KIND_RANDOM_REQUEST,
    WHITEBOX_DOORBELL_KIND_SEMANTIC_MARKER, WHITEBOX_DOORBELL_LIFECYCLE_SETUP_COMPLETE,
    WHITEBOX_DOORBELL_LIFECYCLE_TEST_DONE, WHITEBOX_DOORBELL_MARKER_KIND_COUNT,
    WHITEBOX_DOORBELL_PROTOCOL_VERSION, WHITEBOX_DOORBELL_RANDOM_REQUEST_MAX_WIDTH_BYTES,
    WHITEBOX_DOORBELL_X86_64_ABI, WHITEBOX_DOORBELL_X86_64_OUT_IMM8_AL_BYTES,
    WHITEBOX_DOORBELL_X86_64_RESERVED_PORT, WHITEBOX_MARKER_BODY_MAX_BYTES,
    WHITEBOX_MEASUREMENT_IDENTIFIER_MAX_BYTES, WHITEBOX_MEASUREMENT_VALUE_KIND_COUNT,
    WHITEBOX_MEASUREMENT_VECTOR_MAX_ELEMENTS, WHITEBOX_SEMANTIC_MARKER_MAX_DETAILS,
    WhiteboxAssertionMarkerBody, WhiteboxAssertionMarkerFlavor, WhiteboxCoverageMarkerBody,
    WhiteboxDoorbellAbi, WhiteboxDoorbellArchitecture, WhiteboxDoorbellFrame,
    WhiteboxDoorbellFrameDecodeError, WhiteboxDoorbellFrameEncodeError,
    WhiteboxDoorbellFrameGoldenVector, WhiteboxDoorbellInstruction, WhiteboxDoorbellMarkerKind,
    WhiteboxDoorbellTrapAbi, WhiteboxEventMarkerBody, WhiteboxLifecycleMarkerEvent,
    WhiteboxMarkerDetail, WhiteboxMarkerPayload, WhiteboxMarkerPayloadDecodeError,
    WhiteboxMarkerPayloadEncodeError, WhiteboxMarkerPayloadGoldenVector,
    WhiteboxMeasurementBoundaryBody, WhiteboxMeasurementValue, WhiteboxMeasurementValueKind,
    WhiteboxMetricSampleBody, WhiteboxRandomRequestBody, WhiteboxReducedRational,
    WhiteboxSemanticMarkerBody, WhiteboxSemanticMarkerDetail, decode_whitebox_marker_payload,
    encode_aarch64_hint_instruction, encode_whitebox_doorbell_frame, encode_whitebox_marker_frame,
    encode_whitebox_marker_payload_body, encode_x86_64_out_imm8_al_instruction,
    whitebox_doorbell_abi_for_architecture,
};
use crucible_qemu_shmem::MAX_FRAME_DATA;
use thiserror::Error;

use crate::{PluginDeviceCallbackKind, PluginSwitch};

mod app_random;
mod memory_and_input;
mod selectable;
mod setup;

pub use app_random::{
    AppRandomDecodeDiagnostic, AppRandomDecodeDiagnosticKind, AppRandomDoorbellRequest,
};
pub(crate) use app_random::{
    AppRandomDoorbellError, AppRandomDoorbellOutcome, BackendRngEvidenceError,
    BackendRngEvidenceRecord, BackendRngEvidenceSource, handle_whitebox_app_random_callback,
};
pub use memory_and_input::{
    GuestMemoryRange, GuestMemoryReadError, GuestMemoryReader, WhiteboxDoorbellDecodeDiagnostic,
    WhiteboxDoorbellDecodeDiagnosticKind, WhiteboxDoorbellError, WhiteboxDoorbellPayloadSource,
    WhiteboxDoorbellTrapEvent, WhiteboxGuestInput, WhiteboxGuestInputCapability,
    WhiteboxGuestInputInjection, WhiteboxGuestInputOutcome, WhiteboxGuestInputWriteError,
    WhiteboxGuestInputWriter, WhiteboxMarker, WhiteboxMarkerSink, WhiteboxMarkerSinkError,
};
pub use selectable::{
    CatalogedSelectableService, SELECTABLE_CATALOG_HARD_MAX_DECLARATIONS,
    SELECTABLE_CATALOG_HARD_MAX_REQUESTS, SelectableCallbackCoordinate, SelectableCatalog,
    SelectableCatalogError, SelectableCatalogExpectation, SelectableCatalogFreeze,
    SelectableCatalogLimits, SelectableCatalogPhase, SelectableDecisionAuthority,
    SelectableDoorbellError, SelectableDoorbellOutcome, SelectableDoorbellService,
    SelectableDoorbellServiceError, SelectableExpectedDeclaration, SelectableExpectedPresence,
    SelectablePendingRequest, SelectableRegistrationService, SelectableReplyDisposition,
    SelectableReplyService, handle_whitebox_selectable_callback,
};
pub use setup::{
    GuestMemoryAddressSpace, WHITEBOX_GUEST_MEMORY_ADDRESSING_UNRESOLVED,
    WHITEBOX_GUEST_MEMORY_VADDR_SPIKE_CHECK, WhiteboxDoorbellCapabilities,
    WhiteboxDoorbellCollision, WhiteboxDoorbellRegistrationPlan, WhiteboxDoorbellSetupOutcome,
    WhiteboxDoorbellSetupResources, WhiteboxDoorbellSetupValidation, WhiteboxDoorbellTrap,
    WhiteboxGuestMemoryAddressingResolution, WhiteboxPayloadAddressingMode,
};

/// QEMU plugin API label for installing callbacks on translated instructions.
pub const QEMU_PLUGIN_DOORBELL_EXEC_CB_SYMBOL: &str = "qemu_plugin_register_vcpu_insn_exec_cb";
/// QEMU capability label for registering the reserved white-box doorbell trap.
pub const QEMU_PLUGIN_REGISTER_DOORBELL_TRAP_SYMBOL: &str = QEMU_PLUGIN_DOORBELL_EXEC_CB_SYMBOL;
/// QEMU capability label for reading guest memory at the trap icount.
pub const QEMU_PLUGIN_GUEST_MEMORY_READ_SYMBOL: &str = "qemu_plugin_read_memory_vaddr";
/// QEMU capability label for writing white-box replies into guest memory.
pub const QEMU_PLUGIN_GUEST_MEMORY_WRITE_SYMBOL: &str = "qemu_plugin_crucible_write_memory_vaddr";
/// Maximum random-request reply width in bytes.
pub const WHITEBOX_APP_RANDOM_MAX_WIDTH_BYTES: u8 =
    WHITEBOX_DOORBELL_RANDOM_REQUEST_MAX_WIDTH_BYTES;

/// Registration-time-fixed white-box doorbell state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PluginWhiteboxDoorbell {
    mode: PluginSwitch,
    trap: WhiteboxDoorbellTrap,
    max_payload_len: usize,
}

impl PluginWhiteboxDoorbell {
    /// Builds doorbell state from the parsed `whitebox` switch and trap config.
    #[must_use]
    const fn new(mode: PluginSwitch, trap: WhiteboxDoorbellTrap, max_payload_len: usize) -> Self {
        Self {
            mode,
            trap,
            max_payload_len,
        }
    }

    /// Builds doorbell state from a single-source architecture ABI entry.
    #[must_use]
    pub const fn from_abi(
        mode: PluginSwitch,
        abi: WhiteboxDoorbellAbi,
        max_payload_len: usize,
    ) -> Self {
        Self::new(
            mode,
            WhiteboxDoorbellTrap::from_abi(abi.trap()),
            max_payload_len,
        )
    }

    /// Returns the launch-time white-box switch.
    #[must_use]
    pub const fn mode(&self) -> PluginSwitch {
        self.mode
    }

    /// Returns the reserved trap selected at registration.
    #[must_use]
    pub const fn trap(&self) -> WhiteboxDoorbellTrap {
        self.trap
    }

    /// Returns the bounded maximum payload length read at one trap.
    #[must_use]
    pub const fn max_payload_len(&self) -> usize {
        self.max_payload_len
    }

    /// Builds the callback registration plan for the current switch state.
    ///
    /// Off-mode returns [`WhiteboxDoorbellRegistrationPlan::Disabled`] without
    /// requiring any white-box QEMU capability, which is the black-box default.
    /// On-mode requires a setup-time non-collision validation for the configured
    /// trap, the upstream memory-callback trap surface, and the guest-memory read
    /// surface before it can install the callback.
    ///
    /// # Errors
    ///
    /// Returns [`WhiteboxDoorbellError::InvalidMaxPayloadLen`] when the payload
    /// bound is zero or larger than the shared-memory frame bound. Returns a
    /// setup validation error when the reserved trap was not checked, collided
    /// with the guest's real device or instruction surface, or was checked for a
    /// different trap. Returns
    /// [`WhiteboxDoorbellError::CapabilityUnavailable`] when white-box mode is
    /// enabled but a required QEMU capability is absent.
    pub fn registration_plan(
        &self,
        capabilities: WhiteboxDoorbellCapabilities,
        setup_validation: WhiteboxDoorbellSetupValidation,
    ) -> Result<WhiteboxDoorbellRegistrationPlan, WhiteboxDoorbellError> {
        if !self.mode.is_on() {
            return Ok(WhiteboxDoorbellRegistrationPlan::Disabled);
        }

        self.validate_max_payload_len()?;
        self.validate_setup_collision(setup_validation)?;

        if !capabilities.register_doorbell_trap() {
            return Err(WhiteboxDoorbellError::CapabilityUnavailable {
                symbol: QEMU_PLUGIN_REGISTER_DOORBELL_TRAP_SYMBOL,
            });
        }
        if !capabilities.guest_memory_read() {
            return Err(WhiteboxDoorbellError::CapabilityUnavailable {
                symbol: QEMU_PLUGIN_GUEST_MEMORY_READ_SYMBOL,
            });
        }

        Ok(WhiteboxDoorbellRegistrationPlan::Install {
            trap: self.trap,
            callback_kind: PluginDeviceCallbackKind::WhiteboxDoorbell,
            max_payload_len: self.max_payload_len,
        })
    }

    /// Services one synchronous doorbell trap.
    ///
    /// The returned marker is stamped with `event.current_icount()`, and the
    /// guest bytes are obtained through [`GuestMemoryReader::read_guest_memory`],
    /// decoded as a [`WhiteboxDoorbellFrame`], and recorded as the decoded
    /// marker kind plus body bytes.
    ///
    /// # Errors
    ///
    /// Returns [`WhiteboxDoorbellError`] when white-box mode is disabled, the
    /// payload range is too large, the guest-memory API fails or returns a
    /// different byte count, the frame is malformed, or the marker sink rejects
    /// the observational entry.
    fn service_trap<R, S>(
        &self,
        reader: &mut R,
        sink: &mut S,
        event: WhiteboxDoorbellTrapEvent,
    ) -> Result<WhiteboxMarker, WhiteboxDoorbellError>
    where
        R: GuestMemoryReader + ?Sized,
        S: WhiteboxMarkerSink + ?Sized,
    {
        if !self.mode.is_on() {
            return Err(WhiteboxDoorbellError::TrapWhileDisabled);
        }
        self.validate_payload_range(event.payload_range())?;

        let payload = read_doorbell_payload(self, reader, event)?;
        let frame = match WhiteboxDoorbellFrame::decode_bounded(&payload, self.max_payload_len()) {
            Ok(frame) => frame,
            Err(source) => {
                record_decode_diagnostic(
                    sink,
                    WhiteboxDoorbellDecodeDiagnostic::frame_decode(event, source.clone()),
                )?;
                return Err(WhiteboxDoorbellError::DoorbellFrameDecode {
                    marker_icount: event.current_icount(),
                    source,
                });
            }
        };
        let decoded_payload = match decode_whitebox_marker_payload(&frame) {
            Ok(decoded_payload) => decoded_payload,
            Err(source) => {
                record_decode_diagnostic(
                    sink,
                    WhiteboxDoorbellDecodeDiagnostic::marker_decode(event, source.clone()),
                )?;
                return Err(WhiteboxDoorbellError::DoorbellMarkerDecode {
                    marker_icount: event.current_icount(),
                    source,
                });
            }
        };
        if !decoded_payload.is_observational() {
            record_decode_diagnostic(
                sink,
                WhiteboxDoorbellDecodeDiagnostic::non_observational_kind(
                    event,
                    decoded_payload.kind(),
                ),
            )?;
            return Err(WhiteboxDoorbellError::NonObservationalMarkerKind {
                marker_icount: event.current_icount(),
                kind: decoded_payload.kind(),
            });
        }

        let marker = WhiteboxMarker {
            marker_icount: event.current_icount(),
            vcpu_index: event.vcpu_index(),
            payload_range: event.payload_range(),
            kind: frame.kind(),
            payload: frame.payload().to_vec(),
            decoded_payload,
        };
        sink.record_whitebox_marker(&marker).map_err(|source| {
            WhiteboxDoorbellError::MarkerSink {
                marker_icount: marker.marker_icount(),
                source,
            }
        })?;
        Ok(marker)
    }

    /// Requires the QEMU guest-memory write capability for host-to-guest inputs.
    ///
    /// The returned proof token is required by [`PluginWhiteboxDoorbell::inject_guest_input`],
    /// preventing reply writes from bypassing registration-time capability checks.
    ///
    /// # Errors
    ///
    /// Returns [`WhiteboxDoorbellError::InputWhileDisabled`] when white-box mode
    /// is off, [`WhiteboxDoorbellError::InvalidMaxPayloadLen`] for an invalid
    /// enabled payload bound, or
    /// [`WhiteboxDoorbellError::CapabilityUnavailable`] when the QEMU
    /// guest-memory write export is absent.
    pub fn require_guest_input_capability(
        &self,
        capabilities: WhiteboxDoorbellCapabilities,
    ) -> Result<WhiteboxGuestInputCapability, WhiteboxDoorbellError> {
        if !self.mode.is_on() {
            return Err(WhiteboxDoorbellError::InputWhileDisabled);
        }
        self.validate_max_payload_len()?;
        if !capabilities.guest_memory_write() {
            return Err(WhiteboxDoorbellError::CapabilityUnavailable {
                symbol: QEMU_PLUGIN_GUEST_MEMORY_WRITE_SYMBOL,
            });
        }
        Ok(WhiteboxGuestInputCapability { _private: () })
    }

    /// Delivers one host-to-guest white-box input at its exact delivery icount.
    ///
    /// This method is the safe core for marker acknowledgments, control writes,
    /// and later app-random replies. It does not write early: if the current
    /// icount is before the input's delivery icount, it returns `NotReady`.
    ///
    /// # Errors
    ///
    /// Returns [`WhiteboxDoorbellError`] when white-box mode is disabled, the
    /// input is late, its target range and payload length disagree, or the
    /// guest-input writer fails loudly.
    pub fn inject_guest_input<W>(
        &self,
        _capability: &WhiteboxGuestInputCapability,
        writer: &mut W,
        current_icount: u64,
        input: &WhiteboxGuestInput,
    ) -> Result<WhiteboxGuestInputOutcome, WhiteboxDoorbellError>
    where
        W: WhiteboxGuestInputWriter + ?Sized,
    {
        if !self.mode.is_on() {
            return Err(WhiteboxDoorbellError::InputWhileDisabled);
        }
        if input.payload_range().len() != input.payload().len() {
            return Err(WhiteboxDoorbellError::InputPayloadLengthMismatch {
                range_len: input.payload_range().len(),
                payload_len: input.payload().len(),
            });
        }
        self.validate_payload_range(input.payload_range())?;
        if current_icount < input.delivery_icount() {
            return Ok(WhiteboxGuestInputOutcome::NotReady {
                delivery_icount: input.delivery_icount(),
            });
        }
        if current_icount > input.delivery_icount() {
            return Err(WhiteboxDoorbellError::InputDeliveryAlreadyPassed {
                delivery_icount: input.delivery_icount(),
                current_icount,
            });
        }

        writer
            .write_whitebox_input(
                input.delivery_icount(),
                input.payload_range(),
                input.payload(),
            )
            .map_err(|source| WhiteboxDoorbellError::GuestInputWrite {
                delivery_icount: input.delivery_icount(),
                source,
            })?;
        Ok(WhiteboxGuestInputOutcome::Delivered(
            WhiteboxGuestInputInjection {
                delivery_icount: input.delivery_icount(),
                payload_range: input.payload_range(),
                payload_len: input.payload().len(),
            },
        ))
    }

    fn validate_max_payload_len(&self) -> Result<(), WhiteboxDoorbellError> {
        if self.max_payload_len == 0 || self.max_payload_len > MAX_FRAME_DATA {
            Err(WhiteboxDoorbellError::InvalidMaxPayloadLen {
                max_payload_len: self.max_payload_len,
                max_frame_data: MAX_FRAME_DATA,
            })
        } else {
            Ok(())
        }
    }

    fn validate_setup_collision(
        &self,
        setup_validation: WhiteboxDoorbellSetupValidation,
    ) -> Result<(), WhiteboxDoorbellError> {
        if setup_validation.trap() != self.trap {
            return Err(WhiteboxDoorbellError::SetupValidationTrapMismatch {
                configured: self.trap,
                validated: setup_validation.trap(),
            });
        }

        match setup_validation.outcome() {
            WhiteboxDoorbellSetupOutcome::Unchecked => {
                Err(WhiteboxDoorbellError::SetupCollisionUnchecked { trap: self.trap })
            }
            WhiteboxDoorbellSetupOutcome::CollisionFree => Ok(()),
            WhiteboxDoorbellSetupOutcome::Collision { collision } => {
                Err(WhiteboxDoorbellError::SetupCollision {
                    trap: self.trap,
                    collision,
                })
            }
        }
    }

    fn validate_payload_range(&self, range: GuestMemoryRange) -> Result<(), WhiteboxDoorbellError> {
        self.validate_max_payload_len()?;
        if range.len() > self.max_payload_len {
            Err(WhiteboxDoorbellError::PayloadTooLarge {
                len: range.len(),
                max_payload_len: self.max_payload_len,
            })
        } else {
            Ok(())
        }
    }
}

fn record_decode_diagnostic<S>(
    sink: &mut S,
    diagnostic: WhiteboxDoorbellDecodeDiagnostic,
) -> Result<(), WhiteboxDoorbellError>
where
    S: WhiteboxMarkerSink + ?Sized,
{
    sink.record_whitebox_decode_diagnostic(&diagnostic)
        .map_err(|source| WhiteboxDoorbellError::MarkerSink {
            marker_icount: diagnostic.marker_icount(),
            source,
        })
}

/// Handles one safe white-box doorbell callback body.
///
/// # Errors
///
/// Returns [`WhiteboxDoorbellError`] when the trap is not enabled, guest-memory
/// reading fails, or marker recording fails.
pub fn handle_whitebox_doorbell_callback<R, S>(
    doorbell: &PluginWhiteboxDoorbell,
    reader: &mut R,
    sink: &mut S,
    event: WhiteboxDoorbellTrapEvent,
) -> Result<WhiteboxMarker, WhiteboxDoorbellError>
where
    R: GuestMemoryReader + ?Sized,
    S: WhiteboxMarkerSink + ?Sized,
{
    doorbell.service_trap(reader, sink, event)
}

/// Handles one safe white-box host-to-guest input callback body.
///
/// # Errors
///
/// Returns [`WhiteboxDoorbellError`] when delivery would violate the explicit
/// delivery-icount contract or when the guest write fails.
pub fn handle_whitebox_guest_input_callback<W>(
    doorbell: &PluginWhiteboxDoorbell,
    capability: &WhiteboxGuestInputCapability,
    writer: &mut W,
    current_icount: u64,
    input: &WhiteboxGuestInput,
) -> Result<WhiteboxGuestInputOutcome, WhiteboxDoorbellError>
where
    W: WhiteboxGuestInputWriter + ?Sized,
{
    doorbell.inject_guest_input(capability, writer, current_icount, input)
}

fn read_doorbell_payload<R>(
    doorbell: &PluginWhiteboxDoorbell,
    reader: &mut R,
    event: WhiteboxDoorbellTrapEvent,
) -> Result<Vec<u8>, WhiteboxDoorbellError>
where
    R: GuestMemoryReader + ?Sized,
{
    if !doorbell.mode.is_on() {
        return Err(WhiteboxDoorbellError::TrapWhileDisabled);
    }
    doorbell.validate_payload_range(event.payload_range())?;
    let payload = reader
        .read_guest_memory(
            event.vcpu_index(),
            event.current_icount(),
            event.payload_range(),
        )
        .map_err(|source| WhiteboxDoorbellError::GuestMemoryRead {
            range: event.payload_range(),
            source,
        })?;
    if payload.len() != event.payload_range().len() {
        return Err(WhiteboxDoorbellError::GuestMemoryReadLengthMismatch {
            requested_len: event.payload_range().len(),
            actual_len: payload.len(),
        });
    }
    Ok(payload)
}

#[cfg(test)]
mod tests;
