//! SPDX-License-Identifier: MIT OR Apache-2.0
//! Pure control-frame codec, stream I/O, handshake, and setup-ack helpers.
//!
//! Encodes and decodes big-endian length-prefixed frames for [`PluginMsg`] and
//! [`HostMsg`], performs stream reads and writes, and validates the initial
//! exact-version handshake and setup-completion acknowledgement.

use std::io::{ErrorKind, Read, Write};

use crate::messages::{
    CONTROL_PROTOCOL_VERSION, ControlDirection, ControlTag, FRAME_LENGTH_PREFIX_SIZE,
    FRAME_TAG_SIZE, FrameDecodeError, FrameIoError, HandshakeError, HostHandshakeConfig, HostMsg,
    MAX_FRAME_SIZE, NegotiatedHandshake, PluginHandshakeConfig, PluginMsg, SETUP_ACK_STATUS_READY,
    SchedulableNodeSetup, SetupCompletionError,
};

/// Encodes a plugin-to-host control message as a complete frame.
#[must_use]
pub fn control_encode_plugin_msg(message: &PluginMsg) -> Vec<u8> {
    match message {
        PluginMsg::Hello {
            proto_version,
            abi_version,
        } => encode_frame(
            ControlTag::Hello,
            &[
                FieldValue::U32(*proto_version),
                FieldValue::U32(*abi_version),
            ],
        ),
        PluginMsg::SetupAck { status } => {
            encode_frame(ControlTag::SetupAck, &[FieldValue::U8(*status)])
        }
    }
}

/// Decodes a complete plugin-to-host control frame.
///
/// # Errors
///
/// Returns [`FrameDecodeError`] when the frame bytes are empty, truncated,
/// oversized, tagged with an unknown or wrong-direction tag, or carry a payload
/// length that does not match the tag registry.
pub fn control_decode_plugin_msg(frame: &[u8]) -> Result<PluginMsg, FrameDecodeError> {
    let decoded = decode_frame(frame, ControlDirection::PluginToHost)?;
    match decoded.tag {
        ControlTag::Hello => Ok(PluginMsg::Hello {
            proto_version: read_u32_be(decoded.payload, 0),
            abi_version: read_u32_be(decoded.payload, 4),
        }),
        ControlTag::SetupAck => Ok(PluginMsg::SetupAck {
            status: decoded.payload[0],
        }),
        ControlTag::Setup | ControlTag::Quit | ControlTag::HelloAck => {
            Err(FrameDecodeError::UnexpectedDirection {
                tag: decoded.tag,
                expected: ControlDirection::PluginToHost,
                actual: decoded.tag.direction(),
            })
        }
    }
}

/// Encodes a host-to-plugin control message as a complete frame.
#[must_use]
pub fn control_encode_host_msg(message: &HostMsg) -> Vec<u8> {
    match message {
        HostMsg::HelloAck {
            proto_version,
            abi_version,
            slot_index,
            node_count,
        } => encode_frame(
            ControlTag::HelloAck,
            &[
                FieldValue::U32(*proto_version),
                FieldValue::U32(*abi_version),
                FieldValue::U32(*slot_index),
                FieldValue::U32(*node_count),
            ],
        ),
        HostMsg::Setup { region_len } => {
            encode_frame(ControlTag::Setup, &[FieldValue::U64(*region_len)])
        }
        HostMsg::Quit => encode_frame(ControlTag::Quit, &[]),
    }
}

/// Decodes a complete host-to-plugin control frame.
///
/// # Errors
///
/// Returns [`FrameDecodeError`] when the frame bytes are empty, truncated,
/// oversized, tagged with an unknown or wrong-direction tag, or carry a payload
/// length that does not match the tag registry.
pub fn control_decode_host_msg(frame: &[u8]) -> Result<HostMsg, FrameDecodeError> {
    let decoded = decode_frame(frame, ControlDirection::HostToPlugin)?;
    match decoded.tag {
        ControlTag::HelloAck => Ok(HostMsg::HelloAck {
            proto_version: read_u32_be(decoded.payload, 0),
            abi_version: read_u32_be(decoded.payload, 4),
            slot_index: read_u32_be(decoded.payload, 8),
            node_count: read_u32_be(decoded.payload, 12),
        }),
        ControlTag::Setup => Ok(HostMsg::Setup {
            region_len: read_u64_be(decoded.payload, 0),
        }),
        ControlTag::Quit => Ok(HostMsg::Quit),
        ControlTag::SetupAck | ControlTag::Hello => Err(FrameDecodeError::UnexpectedDirection {
            tag: decoded.tag,
            expected: ControlDirection::HostToPlugin,
            actual: decoded.tag.direction(),
        }),
    }
}

/// Returns the tag carried by any complete control frame.
///
/// Unlike the directional message decoders, this accepts either registered
/// direction. It is used by lifecycle-aware run-phase checks to fault on a
/// control frame without treating it as an accepted protocol message.
///
/// # Errors
///
/// Returns [`FrameDecodeError`] when the frame bytes are empty, truncated,
/// oversized, tagged with an unknown tag, or carry a payload length that does
/// not match the tag registry.
pub fn control_frame_tag(frame: &[u8]) -> Result<ControlTag, FrameDecodeError> {
    decode_frame_any_direction(frame).map(|decoded| decoded.tag)
}

/// Reads one complete length-prefixed control frame from `reader`.
///
/// # Errors
///
/// Returns [`FrameIoError::TruncatedLengthPrefix`] or
/// [`FrameIoError::TruncatedPayload`] when the stream ends mid-frame,
/// [`FrameIoError::LengthExceedsMax`] before allocating an oversized payload, or
/// [`FrameIoError::Io`] for other stream errors.
pub fn read_control_frame<R>(reader: &mut R) -> Result<Vec<u8>, FrameIoError>
where
    R: Read,
{
    let mut length_prefix = [0; FRAME_LENGTH_PREFIX_SIZE];
    reader
        .read_exact(&mut length_prefix)
        .map_err(|error| match error.kind() {
            ErrorKind::UnexpectedEof => FrameIoError::TruncatedLengthPrefix,
            kind => FrameIoError::Io {
                operation: "read control-frame length prefix",
                kind,
            },
        })?;
    let length = u32::from_be_bytes(length_prefix);
    if length > MAX_FRAME_SIZE {
        return Err(FrameIoError::LengthExceedsMax {
            length,
            max: MAX_FRAME_SIZE,
        });
    }

    let payload_len = length as usize;
    let mut frame = Vec::with_capacity(FRAME_LENGTH_PREFIX_SIZE + payload_len);
    frame.extend_from_slice(&length_prefix);
    frame.resize(FRAME_LENGTH_PREFIX_SIZE + payload_len, 0);
    reader
        .read_exact(&mut frame[FRAME_LENGTH_PREFIX_SIZE..])
        .map_err(|error| match error.kind() {
            ErrorKind::UnexpectedEof => FrameIoError::TruncatedPayload { length },
            kind => FrameIoError::Io {
                operation: "read control-frame payload",
                kind,
            },
        })?;

    Ok(frame)
}

/// Writes and flushes a complete control frame to `writer`.
///
/// # Errors
///
/// Returns [`FrameIoError::Io`] when the underlying writer rejects the frame or
/// flush.
pub fn write_control_frame<W>(writer: &mut W, frame: &[u8]) -> Result<(), FrameIoError>
where
    W: Write,
{
    writer.write_all(frame).map_err(|error| FrameIoError::Io {
        operation: "write control frame",
        kind: error.kind(),
    })?;
    writer.flush().map_err(|error| FrameIoError::Io {
        operation: "flush control frame",
        kind: error.kind(),
    })
}

/// Runs the host side of the blocking `Hello`/`HelloAck` handshake.
///
/// This reads one plugin `Hello`, checks the protocol and shmem ABI versions
/// exactly, validates the assigned slot, writes `HelloAck`, and returns the
/// matched values.
///
/// # Errors
///
/// Returns [`HandshakeError`] when the frame cannot be read, decoded, or
/// written; when the first plugin message is not `Hello`; when protocol
/// the protocol version differs; when the shmem ABI version differs; or when
/// `slot_index >= node_count`.
pub fn host_accept_handshake<S>(
    stream: &mut S,
    config: HostHandshakeConfig,
) -> Result<NegotiatedHandshake, HandshakeError>
where
    S: Read + Write,
{
    let frame = read_control_frame(stream).map_err(|source| HandshakeError::Io { source })?;
    let message =
        control_decode_plugin_msg(&frame).map_err(|source| HandshakeError::Decode { source })?;
    let negotiated = host_negotiate_handshake(message, config)?;
    let ack = HostMsg::HelloAck {
        proto_version: negotiated.proto_version,
        abi_version: negotiated.abi_version,
        slot_index: negotiated.slot_index,
        node_count: negotiated.node_count,
    };
    let ack = control_encode_host_msg(&ack);
    write_control_frame(stream, &ack).map_err(|source| HandshakeError::Io { source })?;
    Ok(negotiated)
}

/// Runs the plugin side of the blocking `Hello`/`HelloAck` handshake.
///
/// This writes `Hello`, blocks for one host `HelloAck`, checks that the
/// protocol version matches exactly, checks the shmem ABI version exactly,
/// validates `slot_index < node_count`, and returns the matched values.
///
/// # Errors
///
/// Returns [`HandshakeError`] when the frame cannot be written, read, or
/// decoded; when the host reply is not `HelloAck`; when the exact protocol
/// version differs; when the shmem ABI version differs;
/// or when `slot_index >= node_count`.
pub fn plugin_start_handshake<S>(
    stream: &mut S,
    config: PluginHandshakeConfig,
) -> Result<NegotiatedHandshake, HandshakeError>
where
    S: Read + Write,
{
    let hello = PluginMsg::Hello {
        proto_version: config.proto_version,
        abi_version: config.abi_version,
    };
    let hello = control_encode_plugin_msg(&hello);
    write_control_frame(stream, &hello).map_err(|source| HandshakeError::Io { source })?;

    let frame = read_control_frame(stream).map_err(|source| HandshakeError::Io { source })?;
    let message =
        control_decode_host_msg(&frame).map_err(|source| HandshakeError::Decode { source })?;
    plugin_validate_handshake_ack(message, config)
}

/// Validates a host-side exact-version `Hello` message without performing I/O.
///
/// # Errors
///
/// Returns [`HandshakeError`] when `message` is not `Hello`, when the protocol
/// version differs, when the shmem ABI version differs, or when the
/// host slot assignment is outside the declared node range.
pub fn host_negotiate_handshake(
    message: PluginMsg,
    config: HostHandshakeConfig,
) -> Result<NegotiatedHandshake, HandshakeError> {
    let PluginMsg::Hello {
        proto_version: plugin_proto_version,
        abi_version: plugin_abi_version,
    } = message
    else {
        return Err(HandshakeError::UnexpectedPluginMessage { message });
    };

    require_current_control_protocol(config.proto_version)?;
    require_current_control_protocol(plugin_proto_version)?;

    if plugin_abi_version != config.abi_version {
        return Err(HandshakeError::AbiMismatch {
            plugin_abi: plugin_abi_version,
            host_abi: config.abi_version,
        });
    }

    validate_slot_assignment(config.slot_index, config.node_count)?;

    Ok(NegotiatedHandshake {
        proto_version: CONTROL_PROTOCOL_VERSION,
        abi_version: config.abi_version,
        slot_index: config.slot_index,
        node_count: config.node_count,
    })
}

/// Validates a plugin-side `HelloAck` message without performing I/O.
///
/// # Errors
///
/// Returns [`HandshakeError`] when `message` is not `HelloAck`, when the
/// protocol version differs, when the
/// shmem ABI version differs, or when `slot_index >= node_count`.
pub fn plugin_validate_handshake_ack(
    message: HostMsg,
    config: PluginHandshakeConfig,
) -> Result<NegotiatedHandshake, HandshakeError> {
    let HostMsg::HelloAck {
        proto_version,
        abi_version,
        slot_index,
        node_count,
    } = message
    else {
        return Err(HandshakeError::UnexpectedHostMessage { message });
    };

    require_current_control_protocol(config.proto_version)?;
    require_current_control_protocol(proto_version)?;

    if abi_version != config.abi_version {
        return Err(HandshakeError::AbiMismatch {
            plugin_abi: config.abi_version,
            host_abi: abi_version,
        });
    }

    validate_slot_assignment(slot_index, node_count)?;

    Ok(NegotiatedHandshake {
        proto_version,
        abi_version,
        slot_index,
        node_count,
    })
}

fn require_current_control_protocol(actual: u32) -> Result<(), HandshakeError> {
    if actual == CONTROL_PROTOCOL_VERSION {
        Ok(())
    } else {
        Err(HandshakeError::ProtocolVersionMismatch {
            actual,
            required: CONTROL_PROTOCOL_VERSION,
        })
    }
}

/// Sends a plugin setup-completion acknowledgement.
///
/// Callers send `status == 0` only after mapping exactly `Setup.region_len`,
/// validating the shared-memory ABI marker, and arming the wake fd.
///
/// # Errors
///
/// Returns [`SetupCompletionError::Io`] when writing or flushing the control
/// frame fails.
pub fn plugin_send_setup_ack<W>(writer: &mut W, status: u8) -> Result<(), SetupCompletionError>
where
    W: Write,
{
    let ack = control_encode_plugin_msg(&PluginMsg::SetupAck { status });
    write_control_frame(writer, &ack).map_err(|source| SetupCompletionError::Io { source })
}

/// Reads and validates the host-side setup acknowledgement before scheduling.
///
/// A successful return is the host's permission token for including the node in
/// a quantum. Any nonzero `SetupAck.status` is a setup failure.
///
/// # Errors
///
/// Returns [`SetupCompletionError`] when the frame cannot be read or decoded,
/// when the plugin sends a different message, or when `SetupAck.status` is
/// nonzero.
pub fn host_accept_setup_ack<R>(
    reader: &mut R,
) -> Result<SchedulableNodeSetup, SetupCompletionError>
where
    R: Read,
{
    let frame = read_control_frame(reader).map_err(|source| SetupCompletionError::Io { source })?;
    let message = control_decode_plugin_msg(&frame)
        .map_err(|source| SetupCompletionError::Decode { source })?;
    host_validate_setup_ack(message)
}

/// Validates a decoded plugin `SetupAck` without performing I/O.
///
/// # Errors
///
/// Returns [`SetupCompletionError::UnexpectedPluginMessage`] when `message` is
/// not `SetupAck`, or [`SetupCompletionError::NonZeroSetupAck`] when the status
/// byte is not zero.
pub fn host_validate_setup_ack(
    message: PluginMsg,
) -> Result<SchedulableNodeSetup, SetupCompletionError> {
    let PluginMsg::SetupAck { status } = message else {
        return Err(SetupCompletionError::UnexpectedPluginMessage { message });
    };

    if status != SETUP_ACK_STATUS_READY {
        return Err(SetupCompletionError::NonZeroSetupAck { status });
    }

    Ok(SchedulableNodeSetup { status })
}

fn validate_slot_assignment(slot_index: u32, node_count: u32) -> Result<(), HandshakeError> {
    if slot_index < node_count {
        Ok(())
    } else {
        Err(HandshakeError::InvalidSlot {
            slot_index,
            node_count,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DecodedFrame<'a> {
    tag: ControlTag,
    payload: &'a [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FieldValue {
    U8(u8),
    U32(u32),
    U64(u64),
}

fn encode_frame(tag: ControlTag, fields: &[FieldValue]) -> Vec<u8> {
    let payload_len: usize = fields
        .iter()
        .map(|field| match field {
            FieldValue::U8(_) => 1,
            FieldValue::U32(_) => 4,
            FieldValue::U64(_) => 8,
        })
        .sum();
    debug_assert_eq!(payload_len, tag.payload_len());
    debug_assert!(FRAME_TAG_SIZE + payload_len <= MAX_FRAME_SIZE as usize);

    let frame_len = FRAME_TAG_SIZE + payload_len;
    let mut frame = Vec::with_capacity(FRAME_LENGTH_PREFIX_SIZE + frame_len);
    frame.extend_from_slice(&(frame_len as u32).to_be_bytes());
    frame.push(tag.wire_value());
    for field in fields {
        match field {
            FieldValue::U8(value) => frame.push(*value),
            FieldValue::U32(value) => frame.extend_from_slice(&value.to_be_bytes()),
            FieldValue::U64(value) => frame.extend_from_slice(&value.to_be_bytes()),
        }
    }
    frame
}

fn decode_frame(
    frame: &[u8],
    expected_direction: ControlDirection,
) -> Result<DecodedFrame<'_>, FrameDecodeError> {
    let decoded = decode_frame_any_direction(frame)?;
    let actual_direction = decoded.tag.direction();
    if actual_direction != expected_direction {
        return Err(FrameDecodeError::UnexpectedDirection {
            tag: decoded.tag,
            expected: expected_direction,
            actual: actual_direction,
        });
    }

    Ok(decoded)
}

fn decode_frame_any_direction(frame: &[u8]) -> Result<DecodedFrame<'_>, FrameDecodeError> {
    if frame.is_empty() {
        return Err(FrameDecodeError::EmptyFrame);
    }
    if frame.len() < FRAME_LENGTH_PREFIX_SIZE {
        return Err(FrameDecodeError::TruncatedLengthPrefix {
            actual: frame.len(),
        });
    }

    let declared = read_u32_be(frame, 0);
    if declared > MAX_FRAME_SIZE {
        return Err(FrameDecodeError::LengthExceedsMax {
            length: declared,
            max: MAX_FRAME_SIZE,
        });
    }

    let declared = declared as usize;
    let actual = frame.len() - FRAME_LENGTH_PREFIX_SIZE;
    if actual < declared {
        return Err(FrameDecodeError::TruncatedPayload { declared, actual });
    }
    if actual > declared {
        return Err(FrameDecodeError::TrailingBytes { declared, actual });
    }
    if declared == 0 {
        return Err(FrameDecodeError::MissingTag);
    }

    let tag_byte = frame[FRAME_LENGTH_PREFIX_SIZE];
    let tag = ControlTag::from_wire_value(tag_byte)
        .ok_or(FrameDecodeError::UnknownTag { tag: tag_byte })?;

    let payload = &frame[FRAME_LENGTH_PREFIX_SIZE + FRAME_TAG_SIZE..];
    let expected_payload_len = tag.payload_len();
    if payload.len() < expected_payload_len {
        return Err(FrameDecodeError::PayloadTooShort {
            tag,
            expected: expected_payload_len,
            actual: payload.len(),
        });
    }
    if payload.len() > expected_payload_len {
        return Err(FrameDecodeError::PayloadTooLong {
            tag,
            expected: expected_payload_len,
            actual: payload.len(),
        });
    }

    Ok(DecodedFrame { tag, payload })
}

fn read_u32_be(bytes: &[u8], offset: usize) -> u32 {
    let mut out = [0; 4];
    out.copy_from_slice(&bytes[offset..offset + 4]);
    u32::from_be_bytes(out)
}

fn read_u64_be(bytes: &[u8], offset: usize) -> u64 {
    let mut out = [0; 8];
    out.copy_from_slice(&bytes[offset..offset + 8]);
    u64::from_be_bytes(out)
}
