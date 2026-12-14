//! Length-prefixed boundary observer framing, state transitions, and marker detail projection.
//!
//! Frames on the protected Unix stream socket use a 4-byte big-endian unsigned
//! length prefix followed by canonical JSON bytes capped at [`FRAME_MAX_BYTES`]:
//!
//! ```text
//! +------------------+----------------------------+
//! | length: u32 (BE) | canonical JSON payload ... |
//! +------------------+----------------------------+
//! ```

use std::io::{ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;

use anyhow::{Context as _, Result, ensure};
use aos_activation::activation::{Action, Boundary as BoundaryName, BoundaryEvent};
use aos_core::Sha256Digest;
use crucible_guest::WhiteboxMarkerDetail;
use serde::Serialize;

pub(crate) const EVENT_SCHEMA: &str = "aos.activation.boundary";
pub(crate) const ACK_SCHEMA: &str = "aos.activation.boundary-ack";
pub(crate) const EVENT_DIGEST_DOMAIN: &str = "aos.activation.boundary";
pub(crate) const FRAME_MAX_BYTES: usize = 16 * 1024;

pub(crate) trait EventDetails {
    fn validate(&self) -> Result<()>;
    fn monitor_key(&self) -> Result<MonitorKey>;
    fn marker_details(&self) -> Result<Vec<WhiteboxMarkerDetail>>;
}

impl EventDetails for BoundaryEvent {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == EVENT_SCHEMA,
            "unsupported boundary event schema"
        );
        ensure!(
            !self.transaction.is_empty() && !self.effect.is_empty() && !self.revision.is_empty(),
            "boundary event identities must be present"
        );
        Ok(())
    }

    fn monitor_key(&self) -> Result<MonitorKey> {
        Ok(MonitorKey {
            transaction: self.transaction.clone(),
            effect: self.effect.clone(),
            revision: self.revision.clone(),
            action: match self.action {
                Action::Apply => "apply",
                Action::Remove => "remove",
            },
            journal_sequence: self.journal_sequence,
            observation: matches!(
                self.boundary,
                BoundaryName::ObservationStarted | BoundaryName::ObservationReturned
            ),
        })
    }

    fn marker_details(&self) -> Result<Vec<WhiteboxMarkerDetail>> {
        let bytes = aos_core::json::to_vec(self)?;
        Ok(vec![
            WhiteboxMarkerDetail::new("transaction", &self.transaction),
            WhiteboxMarkerDetail::new("effect", &self.effect),
            WhiteboxMarkerDetail::new("revision", &self.revision),
            WhiteboxMarkerDetail::new(
                "action",
                match self.action {
                    Action::Apply => "apply",
                    Action::Remove => "remove",
                },
            ),
            WhiteboxMarkerDetail::new("journal_sequence", self.journal_sequence.to_string()),
            WhiteboxMarkerDetail::new("boundary", self.boundary.as_str()),
            WhiteboxMarkerDetail::new(
                "event_digest",
                Sha256Digest::separated(EVENT_DIGEST_DOMAIN, &bytes).to_string(),
            ),
        ])
    }
}

pub(crate) trait BoundaryDetails {
    fn as_str(&self) -> &'static str;
    fn transition(self) -> MonitorTransition;
}

impl BoundaryDetails for BoundaryName {
    fn as_str(&self) -> &'static str {
        match self {
            Self::IntentDurable => "intent-durable",
            Self::DispatchStarted => "dispatch-started",
            Self::DispatchReturned => "dispatch-returned",
            Self::OutcomeDurable => "outcome-durable",
            Self::ObservationStarted => "observation-started",
            Self::ObservationReturned => "observation-returned",
        }
    }

    fn transition(self) -> MonitorTransition {
        match self {
            Self::IntentDurable | Self::ObservationStarted => MonitorTransition {
                expected: None,
                next: MonitorState::Intent,
            },
            Self::DispatchStarted => MonitorTransition {
                expected: Some(MonitorState::Intent),
                next: MonitorState::Dispatching,
            },
            Self::DispatchReturned => MonitorTransition {
                expected: Some(MonitorState::Dispatching),
                next: MonitorState::Returned,
            },
            Self::OutcomeDurable => MonitorTransition {
                expected: Some(MonitorState::Returned),
                next: MonitorState::Terminal,
            },
            Self::ObservationReturned => MonitorTransition {
                expected: Some(MonitorState::Intent),
                next: MonitorState::Terminal,
            },
        }
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct MonitorKey {
    pub(crate) transaction: String,
    pub(crate) effect: String,
    pub(crate) revision: String,
    pub(crate) action: &'static str,
    pub(crate) journal_sequence: u64,
    pub(crate) observation: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum MonitorState {
    Intent,
    Dispatching,
    Returned,
    Terminal,
}

impl MonitorState {
    pub(crate) const fn is_terminal(self) -> bool {
        matches!(self, Self::Terminal)
    }
}

pub(crate) struct MonitorTransition {
    pub(crate) expected: Option<MonitorState>,
    pub(crate) next: MonitorState,
}

#[derive(Serialize)]
pub(crate) struct BoundaryAcknowledgement {
    pub(crate) action: &'static str,
    pub(crate) event_digest: Sha256Digest,
    pub(crate) schema: &'static str,
}

pub(crate) fn read_frame(stream: &mut UnixStream) -> Result<Option<Vec<u8>>> {
    read_frame_from(stream)
}

pub(crate) fn read_frame_from<R: Read>(reader: &mut R) -> Result<Option<Vec<u8>>> {
    let mut encoded_length = [0_u8; 4];
    let first = loop {
        match reader.read(&mut encoded_length[..1]) {
            Ok(count) => break count,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error).context("reading executor frame length"),
        }
    };
    if first == 0 {
        return Ok(None);
    }
    reader
        .read_exact(&mut encoded_length[1..])
        .context("reading complete executor frame length")?;
    let length = usize::try_from(u32::from_be_bytes(encoded_length))
        .context("decoding executor frame length")?;
    ensure!(
        length <= FRAME_MAX_BYTES,
        "executor frame exceeds its byte limit"
    );
    let mut bytes = vec![0_u8; length];
    reader
        .read_exact(&mut bytes)
        .context("reading executor frame payload")?;
    Ok(Some(bytes))
}

pub(crate) fn write_frame(stream: &mut UnixStream, bytes: &[u8]) -> Result<()> {
    let length = u32::try_from(bytes.len()).context("encoding acknowledgement frame length")?;
    stream
        .write_all(&length.to_be_bytes())
        .context("writing acknowledgement frame length")?;
    stream
        .write_all(bytes)
        .context("writing acknowledgement frame payload")
}
