//! SPDX-License-Identifier: MIT OR Apache-2.0
//! `crucible-qemu-protocol` implements the public host/plugin process protocol.
//!
//! This dual-licensed L1 crate implements independently implementable framing,
//! versioned codecs, and golden vectors over owned buffers, without QEMU headers,
//! callbacks, native pointers, or private types. Its Unix descriptor handover
//! attaches the shared-memory, wake, and immutable version-matched plugin
//! plan descriptors to the setup frame.
//!
//! Module map: `snapshots` owns plugin-to-host register, cursor, coverage, and
//! fingerprint snapshots; `messages` owns the frame-format constants, closed
//! tag registry, message bodies, error contracts, and control/data split
//! contract; `codec` owns the pure frame codec, stream I/O helpers, handshake
//! negotiation, and setup acknowledgement helpers; `lifecycle` owns the
//! control-socket lifecycle state machine and stream wrapper; `fd_handover`
//! owns Unix `SCM_RIGHTS` setup descriptor passing.
//! `app_random_branch_plan` owns the sealed branch-sequence body;
//! `app_random_transport` owns the app-random observation transport;
//! `choice` owns the portable scalar values and atomic guest group bytes
//! carried by selectable registration and reply bodies;
//! `doorbell_abi` owns the shared white-box doorbell instruction ABI;
//! `doorbell_frame` owns the shared white-box doorbell marker frame ABI; `doorbell_marker`
//! owns the marker-kind vocabulary and body codecs; `selectable` owns the
//! guest choice register/request/reply ABI; `selectable_catalog_plan` owns the
//! sealed catalog and continuation launch body; `selectable_transport` owns the
//! deferred-request plugin-to-host record; `plugin_setup_plan` owns the
//! composite setup descriptor body; `preemption` owns deterministic IPI
//! arithmetic; `golden_vectors` owns the frozen ABI corpus; `codec_fuzz` owns
//! its fuzz target and corpus.
//!
//! Unsafe boundary discipline: raw `sendmsg`/`recvmsg` and ancillary-buffer
//! details stay private in `fd_handover`; public callers use safe setup
//! descriptor handover wrappers. These validate the fixed three-fd order and
//! descriptor count before exposing owned close-on-exec descriptors.
//!
//! Wire-format:
//!
//! ```text
//! offset  size  field
//! 0       4     length: u32 big-endian, counting tag + payload bytes
//! 4       1     tag: u8 from the closed ControlTag registry
//! 5       N     payload bytes, tag-specific and big-endian for integers
//! ```

#![deny(unsafe_op_in_unsafe_fn)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]
pub mod app_random_branch_plan;
pub mod app_random_transport;
mod choice;
mod codec;
mod codec_fuzz;
pub mod debug_gateway;
mod device_group_opportunity;
mod doorbell_abi;
mod doorbell_frame;
mod doorbell_marker;
mod fd_handover;
mod golden_vectors;
pub mod guest_introspection;
pub mod guest_introspection_doorbell;
mod lifecycle;
mod messages;
pub mod plugin_setup_plan;
mod preemption;
mod selectable;
pub mod selectable_catalog_plan;
pub mod selectable_transport;
mod snapshots;

pub use choice::{
    AlternativeId, BooleanDomain, ChoiceCodecError, ChoiceDomain, ChoiceValue, DiscreteAlternative,
    DiscreteDomain, ExactRational, GuestChoiceConstraint, GuestChoiceGroup, IntegerDomain,
    IntegerRepresentation, IntegerValue,
};
pub use codec::{
    control_decode_host_msg, control_decode_plugin_msg, control_encode_host_msg,
    control_encode_plugin_msg, control_frame_tag, host_accept_handshake, host_accept_setup_ack,
    host_negotiate_handshake, host_validate_setup_ack, plugin_send_setup_ack,
    plugin_start_handshake, plugin_validate_handshake_ack, read_control_frame, write_control_frame,
};
pub use codec_fuzz::{
    CODEC_FUZZ_REGRESSION_CORPUS, ControlCodecFuzzCase, ControlCodecFuzzOutcome,
    run_control_codec_fuzz_target,
};
pub use device_group_opportunity::{
    DEVICE_GROUP_OPPORTUNITY_BYTES, DEVICE_GROUP_OPPORTUNITY_MAX_MEMBERS,
    DEVICE_GROUP_OPPORTUNITY_VERSION, DeviceGroupOpportunity, DeviceGroupOpportunityError,
};
pub use doorbell_abi::{
    WHITEBOX_DOORBELL_AARCH64_ABI, WHITEBOX_DOORBELL_AARCH64_HINT_BYTES,
    WHITEBOX_DOORBELL_AARCH64_RESERVED_HINT, WHITEBOX_DOORBELL_ABIS,
    WHITEBOX_DOORBELL_INSTRUCTION_ABI_VERSION, WHITEBOX_DOORBELL_X86_64_ABI,
    WHITEBOX_DOORBELL_X86_64_OUT_IMM8_AL_BYTES, WHITEBOX_DOORBELL_X86_64_RESERVED_PORT,
    WhiteboxDoorbellAbi, WhiteboxDoorbellArchitecture, WhiteboxDoorbellInstruction,
    WhiteboxDoorbellTrapAbi, encode_aarch64_hint_instruction,
    encode_x86_64_out_imm8_al_instruction, whitebox_doorbell_abi_for_architecture,
};
pub use doorbell_frame::{
    GOLDEN_WHITEBOX_DOORBELL_FRAME_VECTORS, WHITEBOX_DOORBELL_FRAME_HEADER_LEN,
    WHITEBOX_DOORBELL_FRAME_MAGIC, WHITEBOX_DOORBELL_FRAME_REGENERATION_RULE,
    WHITEBOX_DOORBELL_PROTOCOL_VERSION, WhiteboxDoorbellFrame, WhiteboxDoorbellFrameDecodeError,
    WhiteboxDoorbellFrameEncodeError, WhiteboxDoorbellFrameGoldenVector,
    encode_whitebox_doorbell_frame,
};
pub use doorbell_marker::{
    GOLDEN_WHITEBOX_MARKER_PAYLOAD_VECTORS, WHITEBOX_DOORBELL_ASSERTION_FLAVOR_COUNT,
    WHITEBOX_DOORBELL_KIND_ASSERTION, WHITEBOX_DOORBELL_KIND_COVERAGE,
    WHITEBOX_DOORBELL_KIND_EVENT, WHITEBOX_DOORBELL_KIND_LIFECYCLE,
    WHITEBOX_DOORBELL_KIND_MEASUREMENT_BEGIN, WHITEBOX_DOORBELL_KIND_MEASUREMENT_END,
    WHITEBOX_DOORBELL_KIND_METRIC_SAMPLE, WHITEBOX_DOORBELL_KIND_RANDOM_REQUEST,
    WHITEBOX_DOORBELL_KIND_SEMANTIC_MARKER, WHITEBOX_DOORBELL_LIFECYCLE_EVENT_COUNT,
    WHITEBOX_DOORBELL_LIFECYCLE_SETUP_COMPLETE, WHITEBOX_DOORBELL_LIFECYCLE_TEST_DONE,
    WHITEBOX_DOORBELL_MARKER_KIND_COUNT, WHITEBOX_DOORBELL_RANDOM_REQUEST_MAX_WIDTH_BYTES,
    WHITEBOX_MARKER_BODY_MAX_BYTES, WHITEBOX_MEASUREMENT_IDENTIFIER_MAX_BYTES,
    WHITEBOX_MEASUREMENT_VALUE_KIND_COUNT, WHITEBOX_MEASUREMENT_VECTOR_MAX_ELEMENTS,
    WHITEBOX_SEMANTIC_MARKER_MAX_DETAILS, WhiteboxAssertionMarkerBody,
    WhiteboxAssertionMarkerFlavor, WhiteboxCoverageMarkerBody, WhiteboxDoorbellMarkerKind,
    WhiteboxEventMarkerBody, WhiteboxLifecycleMarkerEvent, WhiteboxMarkerDetail,
    WhiteboxMarkerPayload, WhiteboxMarkerPayloadDecodeError, WhiteboxMarkerPayloadEncodeError,
    WhiteboxMarkerPayloadGoldenVector, WhiteboxMeasurementBoundaryBody, WhiteboxMeasurementValue,
    WhiteboxMeasurementValueKind, WhiteboxMetricSampleBody, WhiteboxRandomRequestBody,
    WhiteboxReducedRational, WhiteboxSemanticMarkerBody, WhiteboxSemanticMarkerDetail,
    decode_whitebox_marker_payload, encode_whitebox_marker_frame,
    encode_whitebox_marker_payload_body,
};
#[cfg(unix)]
pub use fd_handover::{
    DescriptorHandoverError, ReceivedSetup, ReceivedSetupDescriptors, SETUP_DESCRIPTOR_COUNT,
    SetupDescriptorFds, recv_setup_with_descriptors, send_setup_with_descriptors,
};
pub use golden_vectors::{
    ControlGoldenVector, ControlGoldenVectorMessage, GOLDEN_CONTROL_VECTORS,
    GOLDEN_VECTOR_PROTOCOL_VERSION, GOLDEN_VECTOR_REGENERATION_RULE,
};
pub use lifecycle::{
    ControlLifecycle, ControlLifecycleError, ControlLifecycleEvent, ControlLifecycleIoError,
    ControlLifecycleState, ControlLifecycleStream, NORMAL_CONTROL_LIFECYCLE,
    validate_complete_control_lifecycle, validate_control_lifecycle_trace,
};
pub use messages::{
    ALL_CONTROL_TAGS, CONTROL_PROTOCOL_VERSION, ControlDirection, ControlTag,
    FRAME_INTEGERS_ARE_BIG_ENDIAN, FRAME_LENGTH_INCLUDES_TAG, FRAME_LENGTH_PREFIX_SIZE,
    FRAME_TAG_SIZE, FrameDecodeError, FrameIoError, HandshakeError, HostHandshakeConfig, HostMsg,
    MAX_FRAME_SIZE, MAX_PAYLOAD_SIZE, NegotiatedHandshake, PluginHandshakeConfig, PluginMsg,
    RUNTIME_DATA_PLANE_CONTRACT, RuntimeDataPlane, RuntimeDataPlaneContract,
    SETUP_ACK_STATUS_READY, SETUP_ACK_STATUS_SETUP_FAILED, SchedulableNodeSetup,
    SetupCompletionError, TAG_HELLO, TAG_HELLO_ACK, TAG_QUIT, TAG_SETUP, TAG_SETUP_ACK,
};
pub use preemption::deterministic_ipi_delivery_icount;
pub use selectable::{
    SELECTABLE_DIGEST_BYTES, SELECTABLE_GOLDEN_VECTOR_REGENERATION_RULE,
    SELECTABLE_IDENTIFIER_MAX_BYTES, SELECTABLE_MESSAGE_KIND_REGISTER,
    SELECTABLE_MESSAGE_KIND_REPLY, SELECTABLE_MESSAGE_KIND_REQUEST, SELECTABLE_MESSAGE_MAX_BYTES,
    SELECTABLE_PROTOCOL_VERSION, SELECTABLE_REGISTER_HEADER_BYTES,
    SELECTABLE_SEMANTIC_TAG_MAX_COUNT, SELECTION_REPLY_HEADER_BYTES,
    SELECTION_REQUEST_HEADER_BYTES, SelectableMessageKind, SelectableProtocolError,
    SelectableRegister, SelectionReply, SelectionReplyStatus, SelectionRequest,
    decode_selectable_message_kind, validate_selectable_identifier,
};
pub use snapshots::{
    PLUGIN_NVCPU_REGISTER_DIGEST_BYTES, PluginBasicBlockCoverageObservation,
    PluginBasicBlockCoverageObservationError, PluginNvcpuFingerprintSnapshot,
    PluginNvcpuFingerprintSnapshotError, PluginRoundRobinCursorSnapshot,
    PluginVcpuRegisterSnapshot,
};
