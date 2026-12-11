//! Shared bounded framing and monotonic deadlines for local Unix-stream RPCs.
//!
//! All daemon loopback transports share the same 16-byte fixed header:
//!
//! ```text
//! LoopbackFrame = magic[8] | kind:u8 | reserved[3] |
//!                 body_length:u32be | canonical_body[body_length]
//! ```
//!
//! Absolute monotonic deadlines prevent partial or drip-fed frames from pinning
//! a local component handler. Operational monotonic time bounds only socket
//! blocking and never enters semantic state or deterministic decisions.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use rustix::time::{ClockId, clock_gettime};

pub(crate) const FRAME_HEADER_BYTES: usize = 16;
pub(crate) const DEFAULT_LOOPBACK_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const MAX_LOOPBACK_TIMEOUT: Duration = Duration::from_secs(60 * 60);

/// Wire parameters for one local loopback framing family.
#[derive(Clone, Copy, Debug)]
pub(crate) struct FrameSpec {
    pub(crate) magic: &'static [u8; 8],
    pub(crate) max_body_bytes: usize,
    pub(crate) label: &'static str,
}

/// Low-level framing or bounded socket I/O failure.
#[derive(Debug)]
pub(crate) enum FrameError {
    Io(std::io::Error),
    InvalidTimeout,
    ConnectionClosed,
    InvalidFrame { reason: &'static str },
}

impl From<std::io::Error> for FrameError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

pub(crate) fn validate_timeouts(read: Duration, write: Duration) -> Result<(), FrameError> {
    if read.is_zero()
        || write.is_zero()
        || read > MAX_LOOPBACK_TIMEOUT
        || write > MAX_LOOPBACK_TIMEOUT
    {
        Err(FrameError::InvalidTimeout)
    } else {
        Ok(())
    }
}

pub(crate) fn configure_stream(
    stream: &UnixStream,
    read: Duration,
    write: Duration,
) -> Result<(), FrameError> {
    validate_timeouts(read, write)?;
    stream.set_read_timeout(Some(read))?;
    stream.set_write_timeout(Some(write))?;
    Ok(())
}

pub(crate) fn write_frame(
    stream: &mut UnixStream,
    spec: &FrameSpec,
    kind: u8,
    body: &[u8],
    timeout: Duration,
) -> Result<(), FrameError> {
    if body.len() > spec.max_body_bytes {
        return Err(FrameError::InvalidFrame {
            reason: "component-message-too-large",
        });
    }
    let length = u32::try_from(body.len()).map_err(|_| FrameError::InvalidFrame {
        reason: "component-message-length-overflow",
    })?;
    let mut header = [0_u8; FRAME_HEADER_BYTES];
    header[..spec.magic.len()].copy_from_slice(spec.magic);
    header[8] = kind;
    header[12..].copy_from_slice(&length.to_be_bytes());
    let deadline = operation_deadline(timeout, spec.label)?;
    write_all_until(stream, &header, deadline, spec.label)?;
    write_all_until(stream, body, deadline, spec.label)?;
    Ok(())
}

pub(crate) fn read_frame_any(
    stream: &mut UnixStream,
    spec: &FrameSpec,
    timeout: Duration,
    clean_initial_eof: bool,
) -> Result<(u8, Vec<u8>), FrameError> {
    read_frame_inner(stream, spec, None, timeout, clean_initial_eof)
}

pub(crate) fn read_frame_exact_kind(
    stream: &mut UnixStream,
    spec: &FrameSpec,
    expected_kind: u8,
    timeout: Duration,
    clean_initial_eof: bool,
) -> Result<Vec<u8>, FrameError> {
    let (_, body) = read_frame_inner(
        stream,
        spec,
        Some(expected_kind),
        timeout,
        clean_initial_eof,
    )?;
    Ok(body)
}

fn read_frame_inner(
    stream: &mut UnixStream,
    spec: &FrameSpec,
    expected_kind: Option<u8>,
    timeout: Duration,
    clean_initial_eof: bool,
) -> Result<(u8, Vec<u8>), FrameError> {
    let mut header = [0_u8; FRAME_HEADER_BYTES];
    let deadline = operation_deadline(timeout, spec.label)?;
    read_exact_until(stream, &mut header, deadline, clean_initial_eof, spec.label)?;
    if &header[..spec.magic.len()] != spec.magic {
        return Err(FrameError::InvalidFrame {
            reason: "unsupported-frame-version",
        });
    }
    if let Some(expected) = expected_kind
        && header[8] != expected
    {
        return Err(FrameError::InvalidFrame {
            reason: "unexpected-message-kind",
        });
    }
    if header[9..12] != [0; 3] {
        return Err(FrameError::InvalidFrame {
            reason: "nonzero-reserved-bits",
        });
    }
    let length =
        u32::from_be_bytes(
            header[12..]
                .try_into()
                .map_err(|_| FrameError::InvalidFrame {
                    reason: "invalid-length-field",
                })?,
        ) as usize;
    if length > spec.max_body_bytes {
        return Err(FrameError::InvalidFrame {
            reason: "component-message-too-large",
        });
    }
    let mut body = vec![0; length];
    read_exact_until(stream, &mut body, deadline, false, spec.label)?;
    Ok((header[8], body))
}

fn operation_deadline(timeout: Duration, label: &'static str) -> Result<u64, FrameError> {
    if timeout.is_zero() || timeout > MAX_LOOPBACK_TIMEOUT {
        return Err(FrameError::InvalidTimeout);
    }
    transport_now(label)?
        .checked_add(u64::try_from(timeout.as_nanos()).map_err(|_| FrameError::InvalidTimeout)?)
        .ok_or(FrameError::InvalidTimeout)
}

fn read_exact_until(
    stream: &mut UnixStream,
    buffer: &mut [u8],
    deadline: u64,
    clean_initial_eof: bool,
    label: &'static str,
) -> Result<(), FrameError> {
    let mut offset = 0;
    while offset < buffer.len() {
        let remaining = deadline
            .checked_sub(transport_now(label)?)
            .map(Duration::from_nanos)
            .ok_or_else(|| timeout_io_error(label))?;
        stream.set_read_timeout(Some(remaining))?;
        match stream.read(&mut buffer[offset..]) {
            Ok(0) if clean_initial_eof && offset == 0 => {
                return Err(FrameError::ConnectionClosed);
            }
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    format!("{label} loopback peer closed a partial frame"),
                )
                .into());
            }
            Ok(count) => offset += count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn write_all_until(
    stream: &mut UnixStream,
    buffer: &[u8],
    deadline: u64,
    label: &'static str,
) -> Result<(), FrameError> {
    let mut offset = 0;
    while offset < buffer.len() {
        let remaining = deadline
            .checked_sub(transport_now(label)?)
            .map(Duration::from_nanos)
            .ok_or_else(|| timeout_io_error(label))?;
        stream.set_write_timeout(Some(remaining))?;
        match stream.write(&buffer[offset..]) {
            Ok(0) => return Err(std::io::Error::from(std::io::ErrorKind::WriteZero).into()),
            Ok(count) => offset += count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn timeout_io_error(label: &'static str) -> FrameError {
    std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        format!("{label} loopback absolute operation deadline elapsed"),
    )
    .into()
}

fn transport_now(label: &'static str) -> Result<u64, FrameError> {
    let now = clock_gettime(ClockId::Monotonic);
    let seconds = u64::try_from(now.tv_sec).map_err(|_| timeout_io_error(label))?;
    let nanoseconds = u64::try_from(now.tv_nsec).map_err(|_| timeout_io_error(label))?;
    seconds
        .checked_mul(1_000_000_000)
        .and_then(|total| total.checked_add(nanoseconds))
        .ok_or_else(|| timeout_io_error(label))
}
