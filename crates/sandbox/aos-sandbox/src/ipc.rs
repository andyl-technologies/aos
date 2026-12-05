//! Length-prefixed JSON framing over Unix domain sockets.
//!
//! Enforces [`MAX_FRAME`] before allocating buffers so an unauthenticated peer
//! cannot trigger unbounded memory allocation.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;

use aos_sandbox_core::wire::MAX_FRAME;
use serde_json::Value;
use thiserror::Error;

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

/// Writes a length-prefixed byte payload to `stream`.
///
/// # Errors
/// Returns [`FrameError::TooLarge`] if `payload` exceeds [`MAX_FRAME`], or an I/O error.
pub fn write_frame(stream: &mut UnixStream, payload: &[u8]) -> Result<(), FrameError> {
    if payload.len() > MAX_FRAME {
        return Err(FrameError::TooLarge(payload.len()));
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
