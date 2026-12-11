//! Framing errors and bounded Unix-stream I/O.

use std::os::unix::net::UnixStream;
use std::time::Duration;

use crucible_campaign::{
    CampaignAuthorizationError, CampaignCodecError, CampaignServiceFailure,
    CampaignServiceFailureSource, MAX_CAMPAIGN_SERVICE_MESSAGE_BYTES,
};

use crate::loopback_framing::{self, FrameError, FrameSpec};
use crate::{CampaignDebugControlCodecError, CampaignRuntimeControlCodecError};

use super::{FRAME_MAGIC, LoopbackCampaignTimeouts};

const CAMPAIGN_FRAME_SPEC: FrameSpec = FrameSpec {
    magic: FRAME_MAGIC,
    max_body_bytes: MAX_CAMPAIGN_SERVICE_MESSAGE_BYTES,
    label: "campaign",
};

/// Failure observed by a loopback campaign-service caller.
#[derive(Debug, thiserror::Error)]
pub enum LoopbackCampaignServiceError {
    /// Framing, canonical validation, connection state, or socket I/O failed.
    #[error(transparent)]
    Protocol(#[from] LoopbackCampaignProtocolError),
    /// The remote service returned one authenticated stable failure.
    #[error(transparent)]
    Remote(CampaignServiceFailure),
}

impl From<CampaignCodecError> for LoopbackCampaignServiceError {
    fn from(error: CampaignCodecError) -> Self {
        Self::Protocol(LoopbackCampaignProtocolError::Codec(error))
    }
}

impl From<CampaignRuntimeControlCodecError> for LoopbackCampaignServiceError {
    fn from(error: CampaignRuntimeControlCodecError) -> Self {
        Self::Protocol(LoopbackCampaignProtocolError::RuntimeControlCodec(error))
    }
}

impl From<CampaignDebugControlCodecError> for LoopbackCampaignServiceError {
    fn from(error: CampaignDebugControlCodecError) -> Self {
        Self::Protocol(LoopbackCampaignProtocolError::DebugControlCodec(error))
    }
}

impl CampaignServiceFailureSource for LoopbackCampaignServiceError {
    fn campaign_service_failure(&self) -> CampaignServiceFailure {
        match self {
            Self::Remote(failure) => *failure,
            Self::Protocol(LoopbackCampaignProtocolError::InvalidTimeout) => {
                CampaignServiceFailure::InvalidRequest
            }
            Self::Protocol(LoopbackCampaignProtocolError::InvalidRequestLimit) => {
                CampaignServiceFailure::InvalidRequest
            }
            Self::Protocol(
                LoopbackCampaignProtocolError::Codec(_)
                | LoopbackCampaignProtocolError::DebugControlCodec(_)
                | LoopbackCampaignProtocolError::RuntimeControlCodec(_)
                | LoopbackCampaignProtocolError::InvalidFrame { .. },
            ) => CampaignServiceFailure::ProtocolViolation,
            Self::Protocol(
                LoopbackCampaignProtocolError::Io(_)
                | LoopbackCampaignProtocolError::ConnectionBusy
                | LoopbackCampaignProtocolError::ConnectionClosed,
            ) => CampaignServiceFailure::Unavailable,
            Self::Protocol(LoopbackCampaignProtocolError::ConnectionPoisoned) => {
                CampaignServiceFailure::ProtocolViolation
            }
        }
    }
}

/// Malformed, oversized, or unavailable campaign loopback transport data.
#[derive(Debug, thiserror::Error)]
pub enum LoopbackCampaignProtocolError {
    /// The Unix stream could not complete one bounded frame operation.
    #[error("campaign loopback I/O failed")]
    Io(#[from] std::io::Error),
    /// Canonical request or response bytes failed strict validation.
    #[error(transparent)]
    Codec(#[from] CampaignCodecError),
    /// Canonical runtime-control bytes failed strict validation.
    #[error(transparent)]
    RuntimeControlCodec(#[from] CampaignRuntimeControlCodecError),
    /// Canonical debug-control bytes failed strict validation.
    #[error(transparent)]
    DebugControlCodec(#[from] CampaignDebugControlCodecError),
    /// A caller attempted to disable the required finite deadlines.
    #[error("campaign loopback read/write timeout must be between 1ns and 1h")]
    InvalidTimeout,
    /// The server-side per-connection request ceiling was invalid.
    #[error("campaign loopback request limit must be between 1 and 65,536")]
    InvalidRequestLimit,
    /// A caller panicked while owning the serialized connection exchange.
    #[error("campaign loopback connection is poisoned")]
    ConnectionPoisoned,
    /// Another complete request/response exchange owns this connection.
    #[error("campaign loopback connection is busy")]
    ConnectionBusy,
    /// The peer closed cleanly between complete frames.
    #[error("campaign loopback peer closed the connection")]
    ConnectionClosed,
    /// The fixed frame header violated the versioned protocol.
    #[error("campaign loopback frame is invalid: {reason}")]
    InvalidFrame {
        /// Stable framing failure category.
        reason: &'static str,
    },
}

impl From<FrameError> for LoopbackCampaignProtocolError {
    fn from(error: FrameError) -> Self {
        match error {
            FrameError::Io(error) => Self::Io(error),
            FrameError::InvalidTimeout => Self::InvalidTimeout,
            FrameError::ConnectionClosed => Self::ConnectionClosed,
            FrameError::InvalidFrame { reason } => Self::InvalidFrame { reason },
        }
    }
}

/// Failure while serving one loopback campaign-service exchange.
#[derive(Debug, thiserror::Error)]
pub enum LoopbackCampaignServerError {
    /// Framing, canonical validation, or bounded socket I/O failed.
    #[error(transparent)]
    Protocol(#[from] LoopbackCampaignProtocolError),
    /// Kernel peer credentials were denied or could not be resolved.
    #[error(transparent)]
    PeerAuthentication(#[from] CampaignAuthorizationError),
}

impl From<CampaignCodecError> for LoopbackCampaignServerError {
    fn from(error: CampaignCodecError) -> Self {
        Self::Protocol(LoopbackCampaignProtocolError::Codec(error))
    }
}

impl From<CampaignRuntimeControlCodecError> for LoopbackCampaignServerError {
    fn from(error: CampaignRuntimeControlCodecError) -> Self {
        Self::Protocol(LoopbackCampaignProtocolError::RuntimeControlCodec(error))
    }
}

impl From<CampaignDebugControlCodecError> for LoopbackCampaignServerError {
    fn from(error: CampaignDebugControlCodecError) -> Self {
        Self::Protocol(LoopbackCampaignProtocolError::DebugControlCodec(error))
    }
}

pub(super) fn configure_stream(
    stream: &UnixStream,
    timeouts: LoopbackCampaignTimeouts,
) -> Result<(), LoopbackCampaignProtocolError> {
    loopback_framing::configure_stream(stream, timeouts.read(), timeouts.write())
        .map_err(Into::into)
}

pub(super) fn validate_timeouts(
    read: Duration,
    write: Duration,
) -> Result<(), LoopbackCampaignProtocolError> {
    loopback_framing::validate_timeouts(read, write).map_err(Into::into)
}

pub(super) fn write_frame(
    stream: &mut UnixStream,
    kind: u8,
    body: &[u8],
    timeout: Duration,
) -> Result<(), LoopbackCampaignProtocolError> {
    loopback_framing::write_frame(stream, &CAMPAIGN_FRAME_SPEC, kind, body, timeout)
        .map_err(Into::into)
}

#[cfg(test)]
pub(super) fn read_frame(
    stream: &mut UnixStream,
    expected_kind: u8,
    timeout: Duration,
) -> Result<Vec<u8>, LoopbackCampaignProtocolError> {
    let (kind, body) = read_frame_any(stream, timeout)?;
    if kind != expected_kind {
        return Err(LoopbackCampaignProtocolError::InvalidFrame {
            reason: "unexpected-message-kind",
        });
    }
    Ok(body)
}

pub(super) fn read_frame_any(
    stream: &mut UnixStream,
    timeout: Duration,
) -> Result<(u8, Vec<u8>), LoopbackCampaignProtocolError> {
    loopback_framing::read_frame_any(stream, &CAMPAIGN_FRAME_SPEC, timeout, true)
        .map_err(Into::into)
}
