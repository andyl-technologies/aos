//! SPDX-License-Identifier: MIT OR Apache-2.0
//! Control-frame constants, closed tag registry, message types, and error contracts.
//!
//! This module defines the versioned framing parameters, bidirectional control
//! messages, handshake configurations, error enums, and runtime data-plane
//! contract shared across the codec, lifecycle, and descriptor-handover modules.

use std::io::ErrorKind;

use thiserror::Error;

/// Number of bytes in the big-endian frame-length prefix.
pub const FRAME_LENGTH_PREFIX_SIZE: usize = 4;
/// Number of bytes in the frame tag field.
pub const FRAME_TAG_SIZE: usize = 1;
/// Maximum value accepted in the frame-length prefix.
///
/// The length prefix counts the bytes that follow the prefix: one tag byte plus
/// the tag-specific payload bytes.
pub const MAX_FRAME_SIZE: u32 = 64;
/// Maximum payload bytes a single control frame can carry.
pub const MAX_PAYLOAD_SIZE: u32 = MAX_FRAME_SIZE - FRAME_TAG_SIZE as u32;
/// Whether the frame-length prefix counts the tag byte.
pub const FRAME_LENGTH_INCLUDES_TAG: bool = true;
/// Whether all multi-byte integers in frame payloads use big-endian order.
pub const FRAME_INTEGERS_ARE_BIG_ENDIAN: bool = true;
/// Exact control-protocol version this crate accepts.
pub const CONTROL_PROTOCOL_VERSION: u32 = include!("control_protocol_version.in");

/// Direction in which a control-frame tag may appear.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlDirection {
    /// The host sends this tag to the QEMU plugin.
    HostToPlugin,
    /// The QEMU plugin sends this tag to the host.
    PluginToHost,
}

/// Closed registry of host/plugin control-frame tags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ControlTag {
    /// Host-to-plugin setup frame carrying the shared-memory region length.
    Setup = 0x01,
    /// Plugin-to-host setup acknowledgement frame.
    SetupAck = 0x02,
    /// Host-to-plugin graceful shutdown request.
    Quit = 0x12,
    /// Plugin-to-host handshake offer.
    Hello = 0xF0,
    /// Host-to-plugin handshake acknowledgement.
    HelloAck = 0xF1,
}

/// Setup frame tag value.
pub const TAG_SETUP: u8 = ControlTag::Setup.wire_value();
/// SetupAck frame tag value.
pub const TAG_SETUP_ACK: u8 = ControlTag::SetupAck.wire_value();
/// Quit frame tag value.
pub const TAG_QUIT: u8 = ControlTag::Quit.wire_value();
/// Hello frame tag value.
pub const TAG_HELLO: u8 = ControlTag::Hello.wire_value();
/// HelloAck frame tag value.
pub const TAG_HELLO_ACK: u8 = ControlTag::HelloAck.wire_value();
/// All valid control tags in stable registry order.
pub const ALL_CONTROL_TAGS: [ControlTag; 5] = [
    ControlTag::Setup,
    ControlTag::SetupAck,
    ControlTag::Quit,
    ControlTag::Hello,
    ControlTag::HelloAck,
];

impl ControlTag {
    /// Returns the byte value carried in the frame tag field.
    #[must_use]
    pub const fn wire_value(self) -> u8 {
        self as u8
    }

    /// Returns the only valid direction for this tag.
    #[must_use]
    pub const fn direction(self) -> ControlDirection {
        match self {
            Self::Setup | Self::Quit | Self::HelloAck => ControlDirection::HostToPlugin,
            Self::SetupAck | Self::Hello => ControlDirection::PluginToHost,
        }
    }

    /// Returns the fixed payload length for this tag.
    #[must_use]
    pub const fn payload_len(self) -> usize {
        match self {
            Self::Setup => 8,
            Self::SetupAck => 1,
            Self::Quit => 0,
            Self::Hello => 8,
            Self::HelloAck => 16,
        }
    }

    /// Returns the closed-registry tag for `value`.
    #[must_use]
    pub const fn from_wire_value(value: u8) -> Option<Self> {
        match value {
            TAG_SETUP => Some(Self::Setup),
            TAG_SETUP_ACK => Some(Self::SetupAck),
            TAG_QUIT => Some(Self::Quit),
            TAG_HELLO => Some(Self::Hello),
            TAG_HELLO_ACK => Some(Self::HelloAck),
            _ => None,
        }
    }
}

/// Plugin-to-host control messages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PluginMsg {
    /// Handshake offer sent before the plugin touches shared memory.
    Hello {
        /// Exact control-protocol version the plugin requires.
        proto_version: u32,
        /// Shared-memory ABI version the plugin was built against.
        abi_version: u32,
    },
    /// Setup completion acknowledgement.
    SetupAck {
        /// Zero means ready; any nonzero value means setup failed.
        status: u8,
    },
}

/// Host-to-plugin control messages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostMsg {
    /// Handshake acknowledgement carrying the exact accepted versions and slot.
    HelloAck {
        /// Exact accepted control-protocol version.
        proto_version: u32,
        /// Host shared-memory ABI version.
        abi_version: u32,
        /// Zero-based shared-memory node slot assigned to this plugin.
        slot_index: u32,
        /// Number of node slots in the shared-memory region.
        node_count: u32,
    },
    /// Setup frame carrying the region byte length.
    Setup {
        /// Total byte length of the shared-memory region to map.
        region_len: u64,
    },
    /// Graceful shutdown request.
    Quit,
}

/// `SetupAck.status` value meaning the plugin is ready to run via shared memory.
pub const SETUP_ACK_STATUS_READY: u8 = 0;
/// Generic `SetupAck.status` value for setup failures without a narrower code.
pub const SETUP_ACK_STATUS_SETUP_FAILED: u8 = 1;

/// Host-side proof that a node's setup completed before scheduling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchedulableNodeSetup {
    pub(crate) status: u8,
}

impl SchedulableNodeSetup {
    /// Returns the accepted `SetupAck.status` byte.
    #[must_use]
    pub const fn setup_ack_status(self) -> u8 {
        self.status
    }

    /// Returns whether this setup acknowledgement permits scheduling.
    #[must_use]
    pub const fn can_schedule(self) -> bool {
        true
    }
}

/// Host-side inputs used to accept the initial `Hello` handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostHandshakeConfig {
    /// Exact control-protocol version required by the host.
    pub proto_version: u32,
    /// Shared-memory ABI version used to build the region.
    pub abi_version: u32,
    /// Zero-based shared-memory slot assigned to this plugin.
    pub slot_index: u32,
    /// Total number of slots in the shared-memory region.
    pub node_count: u32,
}

/// Plugin-side inputs used to start the initial `Hello` handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PluginHandshakeConfig {
    /// Exact control-protocol version required by the plugin.
    pub proto_version: u32,
    /// Shared-memory ABI version compiled into the plugin.
    pub abi_version: u32,
}

/// A successful exact-version `Hello`/`HelloAck` agreement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NegotiatedHandshake {
    /// Exact control-protocol version both peers must speak.
    pub proto_version: u32,
    /// Shared-memory ABI version both peers agreed on exactly.
    pub abi_version: u32,
    /// Zero-based shared-memory slot assigned to this plugin.
    pub slot_index: u32,
    /// Total number of slots in the shared-memory region.
    pub node_count: u32,
}

/// Typed errors returned by pure control-frame decoding.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum FrameDecodeError {
    /// The byte buffer is empty.
    #[error("control frame is empty")]
    EmptyFrame,
    /// The buffer does not contain the full four-byte length prefix.
    #[error("control frame length prefix is truncated: actual {actual} bytes")]
    TruncatedLengthPrefix {
        /// Number of bytes available for the length prefix.
        actual: usize,
    },
    /// The decoded length exceeds [`MAX_FRAME_SIZE`].
    #[error("control frame length {length} exceeds maximum {max}")]
    LengthExceedsMax {
        /// Decoded frame length, counting tag plus payload bytes.
        length: u32,
        /// Maximum permitted frame length, counting tag plus payload bytes.
        max: u32,
    },
    /// The frame declares more bytes than the supplied buffer contains.
    #[error("control frame payload is truncated: declared {declared} bytes, actual {actual} bytes")]
    TruncatedPayload {
        /// Declared length, counting tag plus payload bytes.
        declared: usize,
        /// Actual bytes after the length prefix.
        actual: usize,
    },
    /// The supplied buffer contains bytes beyond the declared frame.
    #[error("control frame has trailing bytes: declared {declared} bytes, actual {actual} bytes")]
    TrailingBytes {
        /// Declared length, counting tag plus payload bytes.
        declared: usize,
        /// Actual bytes after the length prefix.
        actual: usize,
    },
    /// The frame has a zero length and therefore no tag byte.
    #[error("control frame is missing its tag byte")]
    MissingTag,
    /// The tag byte is not in the closed registry.
    #[error("unknown control frame tag 0x{tag:02x}")]
    UnknownTag {
        /// Unregistered tag byte.
        tag: u8,
    },
    /// The tag is valid but belongs to the other protocol direction.
    #[error("control frame tag {tag:?} has direction {actual:?}, expected {expected:?}")]
    UnexpectedDirection {
        /// Decoded tag.
        tag: ControlTag,
        /// Direction required by the selected decoder.
        expected: ControlDirection,
        /// Direction registered for the decoded tag.
        actual: ControlDirection,
    },
    /// The tag-specific payload is shorter than the registered shape.
    #[error(
        "control frame tag {tag:?} payload is too short: expected {expected} bytes, actual {actual} bytes"
    )]
    PayloadTooShort {
        /// Decoded tag.
        tag: ControlTag,
        /// Required payload byte length.
        expected: usize,
        /// Actual payload byte length.
        actual: usize,
    },
    /// The tag-specific payload is longer than the registered shape.
    #[error(
        "control frame tag {tag:?} payload is too long: expected {expected} bytes, actual {actual} bytes"
    )]
    PayloadTooLong {
        /// Decoded tag.
        tag: ControlTag,
        /// Required payload byte length.
        expected: usize,
        /// Actual payload byte length.
        actual: usize,
    },
}

/// Typed errors returned by frame stream read/write helpers.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum FrameIoError {
    /// The stream ended before a complete four-byte length prefix arrived.
    #[error("control frame stream ended during length prefix")]
    TruncatedLengthPrefix,
    /// The decoded length exceeds [`MAX_FRAME_SIZE`].
    #[error("control frame length {length} exceeds maximum {max}")]
    LengthExceedsMax {
        /// Decoded frame length, counting tag plus payload bytes.
        length: u32,
        /// Maximum permitted frame length, counting tag plus payload bytes.
        max: u32,
    },
    /// The stream ended before the declared frame payload arrived.
    #[error("control frame stream ended during payload of {length} bytes")]
    TruncatedPayload {
        /// Declared length, counting tag plus payload bytes.
        length: u32,
    },
    /// The underlying stream returned a non-EOF I/O error.
    #[error("{operation} failed with {kind:?}")]
    Io {
        /// Operation being attempted.
        operation: &'static str,
        /// Error kind returned by the stream.
        kind: ErrorKind,
    },
}

/// Typed errors returned by the initial protocol handshake.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum HandshakeError {
    /// A control-frame read or write failed.
    #[error("handshake I/O failed")]
    Io {
        /// Underlying frame I/O error.
        source: FrameIoError,
    },
    /// A handshake frame failed byte-level decoding.
    #[error("handshake frame decode failed")]
    Decode {
        /// Underlying frame decode error.
        source: FrameDecodeError,
    },
    /// The decoded frame had the wrong direction or message kind.
    #[error("unexpected handshake message: {message:?}")]
    UnexpectedPluginMessage {
        /// Decoded plugin-to-host message.
        message: PluginMsg,
    },
    /// The decoded frame had the wrong direction or message kind.
    #[error("unexpected handshake message: {message:?}")]
    UnexpectedHostMessage {
        /// Decoded host-to-plugin message.
        message: HostMsg,
    },
    /// A peer or local configuration named a noncurrent protocol version.
    #[error("control-protocol version {actual} does not match required version {required}")]
    ProtocolVersionMismatch {
        /// Rejected protocol version.
        actual: u32,
        /// Exact protocol version required by this build.
        required: u32,
    },
    /// Host and plugin shmem ABI versions differ.
    #[error("shared-memory ABI mismatch: plugin {plugin_abi}, host {host_abi}")]
    AbiMismatch {
        /// ABI version offered by the plugin.
        plugin_abi: u32,
        /// ABI version required by the host.
        host_abi: u32,
    },
    /// The host assigned a slot outside the declared node range.
    #[error("assigned slot {slot_index} is outside node_count {node_count}")]
    InvalidSlot {
        /// Slot index carried in `HelloAck`.
        slot_index: u32,
        /// Node count carried in `HelloAck`.
        node_count: u32,
    },
}

/// Typed errors returned by setup-completion acknowledgement handling.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum SetupCompletionError {
    /// A control-frame read or write failed.
    #[error("setup completion I/O failed")]
    Io {
        /// Underlying frame I/O error.
        source: FrameIoError,
    },
    /// A setup-completion frame failed byte-level decoding.
    #[error("setup completion frame decode failed")]
    Decode {
        /// Underlying frame decode error.
        source: FrameDecodeError,
    },
    /// The decoded frame was not a plugin `SetupAck` message.
    #[error("unexpected setup completion message: {message:?}")]
    UnexpectedPluginMessage {
        /// Decoded plugin-to-host message.
        message: PluginMsg,
    },
    /// The plugin reported a setup failure and must not be scheduled.
    #[error("setup acknowledgement status {status} is non-zero")]
    NonZeroSetupAck {
        /// Nonzero `SetupAck.status` byte.
        status: u8,
    },
}

/// The runtime data plane used after protocol setup completes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimeDataPlane {
    /// Runtime delivery uses the shared-memory region, not control frames.
    SharedMemory,
}

/// The control/data split required for deterministic runtime injection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuntimeDataPlaneContract {
    /// The transport that carries runtime frame and clock data.
    pub runtime_data_plane: RuntimeDataPlane,
    /// Whether the control channel carries runtime frame payloads.
    pub control_channel_carries_runtime_frames: bool,
    /// Whether the control channel carries frame delivery icounts.
    pub control_channel_carries_delivery_icounts: bool,
    /// Whether the control channel is silent between setup completion and quit.
    pub control_channel_silent_between_setup_ack_and_quit: bool,
}

/// The protocol-level Contract B boundary.
pub const RUNTIME_DATA_PLANE_CONTRACT: RuntimeDataPlaneContract = RuntimeDataPlaneContract {
    runtime_data_plane: RuntimeDataPlane::SharedMemory,
    control_channel_carries_runtime_frames: false,
    control_channel_carries_delivery_icounts: false,
    control_channel_silent_between_setup_ack_and_quit: true,
};
