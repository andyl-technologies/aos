//! Length-prefixed JSON framing over Unix domain sockets.
//!
//! Enforces [`MAX_FRAME`] before allocating buffers so an unauthenticated peer
//! cannot trigger unbounded memory allocation.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use aos_sandbox_core::wire::MAX_FRAME;
use serde_json::Value;
use thiserror::Error;

/// Default per-frame read/write timeout (`SO_RCVTIMEO` / `SO_SNDTIMEO`) applied
/// to daemon socket connections so stalled peers cannot pin worker threads.
pub const DEFAULT_FRAME_TIMEOUT: Duration = Duration::from_secs(30);

/// Applies bounded `SO_RCVTIMEO` and `SO_SNDTIMEO` timeouts to `stream`.
///
/// # Errors
/// Returns an I/O error if setting either socket timeout fails.
pub fn set_frame_timeouts(stream: &UnixStream, timeout: Duration) -> io::Result<()> {
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    Ok(())
}

/// Error returned when reading or writing a wire frame.
#[derive(Debug, Error)]
pub enum FrameError {
    /// Underlying I/O error.
    #[error("frame I/O error: {0}")]
    Io(#[from] io::Error),
    /// Frame exceeded [`MAX_FRAME`].
    #[error("frame length {0} exceeds maximum {MAX_FRAME}")]
    TooLarge(usize),
    /// Peer disconnected cleanly before a complete frame arrived.
    #[error("unexpected end of stream")]
    Eof,
    /// Payload was not valid JSON.
    #[error("invalid JSON payload: {0}")]
    Json(#[from] serde_json::Error),
}

/// Reads a single length-prefixed JSON frame from `stream`.
///
/// # Errors
/// Returns [`FrameError::TooLarge`] if the length header exceeds [`MAX_FRAME`],
/// [`FrameError::Eof`] on premature EOF, or an I/O / JSON decoding error.
pub fn read_frame(stream: &mut UnixStream) -> Result<Vec<u8>, FrameError> {
    let mut header = [0u8; 4];
    match stream.read_exact(&mut header) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Err(FrameError::Eof),
        Err(err) => return Err(FrameError::Io(err)),
    }

    let length = u32::from_be_bytes(header) as usize;
    if length > MAX_FRAME {
        return Err(FrameError::TooLarge(length));
    }

    let mut payload = vec![0u8; length];
    stream.read_exact(&mut payload)?;
    Ok(payload)
}

/// Reads and parses a single JSON frame from `stream`.
///
/// # Errors
/// Returns [`FrameError`] on I/O, framing, or JSON syntax errors.
pub fn read_json_frame(stream: &mut UnixStream) -> Result<Value, FrameError> {
    let payload = read_frame(stream)?;
    Ok(serde_json::from_slice(&payload)?)
}

/// Reads and parses a single JSON frame from `stream`, enforcing a bounded
/// `SO_RCVTIMEO` of `timeout` before reading.
///
/// # Errors
/// Returns [`FrameError`] on timeout, I/O, framing, or JSON syntax errors.
pub fn read_json_frame_with_timeout(
    stream: &mut UnixStream,
    timeout: Duration,
) -> Result<Value, FrameError> {
    stream.set_read_timeout(Some(timeout))?;
    read_json_frame(stream)
}

/// Writes a length-prefixed byte payload to `stream`.
///
/// Applies [`DEFAULT_FRAME_TIMEOUT`] as `SO_SNDTIMEO` if the stream does not
/// already have a write timeout configured, preventing slow-reader peers from
/// blocking writers indefinitely.
///
/// # Errors
/// Returns [`FrameError::TooLarge`] if `payload` exceeds [`MAX_FRAME`], or an I/O error.
pub fn write_frame(stream: &mut UnixStream, payload: &[u8]) -> Result<(), FrameError> {
    if payload.len() > MAX_FRAME {
        return Err(FrameError::TooLarge(payload.len()));
    }
    if stream.write_timeout().ok().flatten().is_none() {
        stream.set_write_timeout(Some(DEFAULT_FRAME_TIMEOUT))?;
    }
    let len = u32::try_from(payload.len()).map_err(|_| FrameError::TooLarge(payload.len()))?;
    stream.write_all(&len.to_be_bytes())?;
    stream.write_all(payload)?;
    stream.flush()?;
    Ok(())
}

/// Serializes `value` as JSON and writes it as one length-prefixed frame.
///
/// # Errors
/// Returns [`FrameError`] on serialization, size limit, or I/O failure.
pub fn write_json_frame(stream: &mut UnixStream, value: &Value) -> Result<(), FrameError> {
    let bytes = serde_json::to_vec(value)?;
    write_frame(stream, &bytes)
}

/// Serializes `value` as JSON and writes it as one length-prefixed frame,
/// enforcing a bounded `SO_SNDTIMEO` of `timeout` before writing.
///
/// # Errors
/// Returns [`FrameError`] on timeout, serialization, size limit, or I/O failure.
pub fn write_json_frame_with_timeout(
    stream: &mut UnixStream,
    value: &Value,
    timeout: Duration,
) -> Result<(), FrameError> {
    stream.set_write_timeout(Some(timeout))?;
    write_json_frame(stream, value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn frame_timeouts_bound_stalled_peer_and_preserve_roundtrip() {
        let (mut a, mut b) = UnixStream::pair().unwrap();
        set_frame_timeouts(&a, Duration::from_millis(50)).unwrap();
        assert_eq!(a.read_timeout().unwrap(), Some(Duration::from_millis(50)));
        assert_eq!(a.write_timeout().unwrap(), Some(Duration::from_millis(50)));

        // Stalled peer must trigger a timeout error rather than blocking indefinitely.
        let err = read_json_frame(&mut a).unwrap_err();
        assert!(matches!(err, FrameError::Io(_)));

        // Normal roundtrip still succeeds and sets default write timeout on `b`.
        write_json_frame(&mut b, &json!({"ok": true})).unwrap();
        assert_eq!(b.write_timeout().unwrap(), Some(DEFAULT_FRAME_TIMEOUT));
        let val = read_json_frame_with_timeout(&mut a, Duration::from_secs(1)).unwrap();
        assert_eq!(val, json!({"ok": true}));
    }
}
