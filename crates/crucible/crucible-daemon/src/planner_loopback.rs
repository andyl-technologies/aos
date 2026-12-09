//! Versioned Unix-stream transport for one local pure-planner component.
//!
//! The protocol contains only bounded canonical component messages:
//!
//! ```text
//! PlannerLoopbackFrameV1 = magic[8] | kind:u8 | reserved[3] |
//!                          body_length:u32be | canonical_body[body_length]
//! kind = 1 (PlannerRequestV1) | 2 (PlannerResponseV1)
//! magic = "CRUCPL01"
//! ```
//!
//! Absolute read and write deadlines prevent partial or drip-fed frames from
//! pinning a local component handler. Any protocol, service, or I/O error
//! poisons the connection by shutting down both stream directions.

use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::time::Duration;

use crucible_campaign::{
    CampaignCodecError, MAX_PLANNER_COMPONENT_MESSAGE_BYTES, PlannerRequest, PlannerResponse,
    PlannerService,
};

use crate::loopback_framing::{self, DEFAULT_LOOPBACK_TIMEOUT, FrameError, FrameSpec};

const FRAME_MAGIC: &[u8; 8] = b"CRUCPL01";
const PLANNER_FRAME_SPEC: FrameSpec = FrameSpec {
    magic: FRAME_MAGIC,
    max_body_bytes: MAX_PLANNER_COMPONENT_MESSAGE_BYTES,
    label: "planner",
};
const PLANNER_REQUEST_KIND: u8 = 1;
const PLANNER_SUBMISSION_KIND: u8 = 2;

/// Finite read/write deadlines for one loopback planner exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoopbackPlannerTimeouts {
    read: Duration,
    write: Duration,
}

impl LoopbackPlannerTimeouts {
    /// Builds nonzero finite socket deadlines no greater than one hour.
    ///
    /// # Errors
    ///
    /// Returns [`LoopbackPlannerProtocolError::InvalidTimeout`] when either
    /// duration is zero or exceeds one hour.
    pub fn new(read: Duration, write: Duration) -> Result<Self, LoopbackPlannerProtocolError> {
        loopback_framing::validate_timeouts(read, write)?;
        Ok(Self { read, write })
    }

    /// Returns the finite read deadline.
    #[must_use]
    pub const fn read(self) -> Duration {
        self.read
    }

    /// Returns the finite write deadline.
    #[must_use]
    pub const fn write(self) -> Duration {
        self.write
    }
}

impl Default for LoopbackPlannerTimeouts {
    fn default() -> Self {
        Self {
            read: DEFAULT_LOOPBACK_TIMEOUT,
            write: DEFAULT_LOOPBACK_TIMEOUT,
        }
    }
}

/// Coordinator-side planner service over one connected Unix stream.
pub struct LoopbackPlannerService {
    stream: UnixStream,
    timeouts: LoopbackPlannerTimeouts,
}

impl LoopbackPlannerService {
    /// Wraps a connected stream with default finite operation deadlines.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when socket deadlines cannot be configured.
    pub fn new(stream: UnixStream) -> Result<Self, LoopbackPlannerProtocolError> {
        Self::with_timeouts(stream, LoopbackPlannerTimeouts::default())
    }

    /// Wraps a connected stream with explicit finite operation deadlines.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when socket deadlines cannot be configured.
    pub fn with_timeouts(
        stream: UnixStream,
        timeouts: LoopbackPlannerTimeouts,
    ) -> Result<Self, LoopbackPlannerProtocolError> {
        configure_stream(&stream, timeouts)?;
        Ok(Self { stream, timeouts })
    }

    /// Returns the owned stream after planner client shutdown.
    #[must_use]
    pub fn into_stream(self) -> UnixStream {
        self.stream
    }
}

impl PlannerService for LoopbackPlannerService {
    type Error = LoopbackPlannerProtocolError;

    fn plan(&mut self, request: &PlannerRequest) -> Result<PlannerResponse, Self::Error> {
        let result = (|| {
            write_frame(
                &mut self.stream,
                PLANNER_REQUEST_KIND,
                &request.canonical_bytes(),
                self.timeouts.write,
            )?;
            let response = read_frame(
                &mut self.stream,
                PLANNER_SUBMISSION_KIND,
                self.timeouts.read,
            )?;
            let response = PlannerResponse::from_canonical_bytes(&response)?;
            response.validate_for(request)?;
            Ok(response)
        })();
        if result.is_err() {
            let _ = self.stream.shutdown(Shutdown::Both);
        }
        result
    }
}

/// Serves one strict planner request/response exchange.
///
/// The stream is shut down in both directions before any error is returned.
/// Service failures are not converted into semantic planner output.
///
/// # Errors
///
/// Returns [`LoopbackPlannerServerError::Protocol`] for malformed framing,
/// canonical input, invalid response basis, or bounded socket I/O. Returns
/// [`LoopbackPlannerServerError::Service`] when the planner cannot produce an
/// authenticated submission.
pub fn serve_loopback_planner_once<S: PlannerService>(
    stream: &mut UnixStream,
    service: &mut S,
) -> Result<(), LoopbackPlannerServerError<S::Error>> {
    serve_loopback_planner_once_with_timeouts(stream, service, LoopbackPlannerTimeouts::default())
}

/// Serves one strict exchange with explicit finite operation deadlines.
///
/// # Errors
///
/// Returns the same failures as [`serve_loopback_planner_once`].
pub fn serve_loopback_planner_once_with_timeouts<S: PlannerService>(
    stream: &mut UnixStream,
    service: &mut S,
    timeouts: LoopbackPlannerTimeouts,
) -> Result<(), LoopbackPlannerServerError<S::Error>> {
    let result = serve_loopback_planner_inner(stream, service, timeouts);
    if result.is_err() {
        let _ = stream.shutdown(Shutdown::Both);
    }
    result
}

fn serve_loopback_planner_inner<S: PlannerService>(
    stream: &mut UnixStream,
    service: &mut S,
    timeouts: LoopbackPlannerTimeouts,
) -> Result<(), LoopbackPlannerServerError<S::Error>> {
    configure_stream(stream, timeouts)?;
    let request = read_frame(stream, PLANNER_REQUEST_KIND, timeouts.read)?;
    let request = PlannerRequest::from_canonical_bytes(&request)?;
    let response = service
        .plan(&request)
        .map_err(LoopbackPlannerServerError::Service)?;
    response.validate_for(&request)?;
    write_frame(
        stream,
        PLANNER_SUBMISSION_KIND,
        &response.canonical_bytes(),
        timeouts.write,
    )?;
    Ok(())
}

/// Malformed, oversized, or unavailable planner transport data.
#[derive(Debug, thiserror::Error)]
pub enum LoopbackPlannerProtocolError {
    /// The Unix stream could not complete a bounded frame operation.
    #[error("planner loopback I/O failed")]
    Io(#[from] std::io::Error),
    /// Canonical request or response bytes failed strict validation.
    #[error(transparent)]
    Codec(#[from] CampaignCodecError),
    /// A caller attempted to disable a required finite deadline.
    #[error("planner loopback read/write timeout must be between 1ns and 1h")]
    InvalidTimeout,
    /// The fixed frame header violated the versioned protocol.
    #[error("planner loopback frame is invalid: {reason}")]
    InvalidFrame {
        /// Stable framing failure category.
        reason: &'static str,
    },
}

impl From<FrameError> for LoopbackPlannerProtocolError {
    fn from(error: FrameError) -> Self {
        match error {
            FrameError::Io(error) => Self::Io(error),
            FrameError::InvalidTimeout => Self::InvalidTimeout,
            FrameError::ConnectionClosed => std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "planner loopback peer closed a partial frame",
            )
            .into(),
            FrameError::InvalidFrame { reason } => Self::InvalidFrame { reason },
        }
    }
}

/// Failure while serving one loopback planner exchange.
#[derive(Debug, thiserror::Error)]
pub enum LoopbackPlannerServerError<E> {
    /// Framing, canonical validation, or socket I/O failed.
    #[error(transparent)]
    Protocol(#[from] LoopbackPlannerProtocolError),
    /// The underlying planner failed to produce a submission.
    #[error("planner service failed")]
    Service(E),
}

impl<E> From<CampaignCodecError> for LoopbackPlannerServerError<E> {
    fn from(error: CampaignCodecError) -> Self {
        Self::Protocol(LoopbackPlannerProtocolError::Codec(error))
    }
}

fn configure_stream(
    stream: &UnixStream,
    timeouts: LoopbackPlannerTimeouts,
) -> Result<(), LoopbackPlannerProtocolError> {
    loopback_framing::configure_stream(stream, timeouts.read, timeouts.write).map_err(Into::into)
}

fn write_frame(
    stream: &mut UnixStream,
    kind: u8,
    body: &[u8],
    timeout: Duration,
) -> Result<(), LoopbackPlannerProtocolError> {
    loopback_framing::write_frame(stream, &PLANNER_FRAME_SPEC, kind, body, timeout)
        .map_err(Into::into)
}

fn read_frame(
    stream: &mut UnixStream,
    expected_kind: u8,
    timeout: Duration,
) -> Result<Vec<u8>, LoopbackPlannerProtocolError> {
    loopback_framing::read_frame_exact_kind(
        stream,
        &PLANNER_FRAME_SPEC,
        expected_kind,
        timeout,
        false,
    )
    .map_err(Into::into)
}

#[cfg(test)]
mod tests;
