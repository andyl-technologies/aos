//! SPDX-License-Identifier: GPL-2.0-only
//! GPL-side debugger gateway for stable GDB sessions across QEMU replacement.
//!
//! The gateway is a separate process from the Apache-licensed Crucible host.
//! It consumes only the versioned owned-byte protocol from
//! [`crucible_qemu_protocol::debug_gateway`] and connects to QEMU's RSP endpoint;
//! it does not expose QEMU headers, callbacks, or process-private objects.
//!
//! [`DebugGateway`] owns the two-phase active/prepared backend transition.
//! [`classify_rsp_packet`] enforces canonical read-only policy and diverts run
//! control to the scheduler-owning host instead of forwarding it to QEMU.
//!
//! Module map: this crate root owns validated backend identities, transactional
//! replacement state, and bounded RSP packet classification. The binary entry
//! point owns Unix-socket transport, connection supervision, and protocol I/O.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

use std::collections::BTreeSet;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use thiserror::Error;

/// Maximum unframed RSP bytes retained while waiting for one complete unit.
pub const RSP_MAX_BUFFERED_BYTES: usize = 1024 * 1024;

/// A validated private Unix-socket endpoint for one QEMU gdbstub.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct QemuRspEndpoint(String);

impl QemuRspEndpoint {
    /// Builds an absolute Unix-socket path.
    ///
    /// # Errors
    ///
    /// Returns [`DebugGatewayError::InvalidEndpoint`] when `value` is not an
    /// absolute path or contains a NUL or newline byte.
    pub fn new(value: impl Into<String>) -> Result<Self, DebugGatewayError> {
        let value = value.into();
        if !value.starts_with('/') || value.bytes().any(|byte| matches!(byte, 0 | b'\n' | b'\r')) {
            return Err(DebugGatewayError::InvalidEndpoint);
        }
        Ok(Self(value))
    }

    /// Returns the validated Unix-socket path.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Monotonic identity for a prepared backend replacement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BackendGeneration(pub u64);

/// Backend information retained by the gateway after validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedBackend {
    /// Monotonic identity used by commit and abort requests.
    pub generation: BackendGeneration,
    /// Private QEMU RSP Unix-socket endpoint.
    pub endpoint: QemuRspEndpoint,
}

/// Process-local gateway state for atomic backend replacement.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DebugGateway {
    active: Option<PreparedBackend>,
    prepared: Option<PreparedBackend>,
    next_generation: u64,
    rsp_state: RspSessionState,
}

impl DebugGateway {
    /// Builds an empty gateway without a QEMU backend.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the active backend, when attachment has completed.
    #[must_use]
    pub const fn active(&self) -> Option<&PreparedBackend> {
        self.active.as_ref()
    }

    /// Drops the active backend after an unrecoverable relay failure.
    ///
    /// Persistent acknowledged GDB session state is retained for a later
    /// validated replacement backend.
    pub fn deactivate_backend(&mut self) -> Option<PreparedBackend> {
        self.active.take()
    }

    /// Returns the candidate backend awaiting commit, when present.
    #[must_use]
    pub const fn prepared(&self) -> Option<&PreparedBackend> {
        self.prepared.as_ref()
    }

    /// Returns GDB session state that survives backend replacement.
    #[must_use]
    pub const fn rsp_state(&self) -> &RspSessionState {
        &self.rsp_state
    }

    /// Registers a connected and validated candidate QEMU endpoint.
    ///
    /// The caller must complete the Unix connection and initial RSP stop query
    /// before invoking this method.
    ///
    /// # Errors
    ///
    /// Returns [`DebugGatewayError::CandidateAlreadyPrepared`] when another
    /// candidate must first be committed or aborted.
    pub fn prepare_backend(
        &mut self,
        endpoint: QemuRspEndpoint,
    ) -> Result<PreparedBackend, DebugGatewayError> {
        if let Some(prepared) = self.prepared.as_ref() {
            if prepared.endpoint == endpoint {
                return Ok(prepared.clone());
            }
            return Err(DebugGatewayError::CandidateAlreadyPrepared);
        }
        self.next_generation = self.next_generation.saturating_add(1);
        let prepared = PreparedBackend {
            generation: BackendGeneration(self.next_generation),
            endpoint,
        };
        self.prepared = Some(prepared.clone());
        Ok(prepared)
    }

    /// Atomically promotes a prepared backend and returns the replaced backend.
    ///
    /// The downstream GDB transport remains connected; callers replay
    /// [`Self::rsp_state`] into the candidate before sending a synthetic stop.
    ///
    /// # Errors
    ///
    /// Returns [`DebugGatewayError::UnknownPreparedGeneration`] when the token
    /// is stale or foreign.
    pub fn commit_backend(
        &mut self,
        generation: BackendGeneration,
    ) -> Result<Option<PreparedBackend>, DebugGatewayError> {
        if self.active.as_ref().map(|active| active.generation) == Some(generation) {
            return Ok(None);
        }
        let Some(prepared) = self.prepared.take() else {
            return Err(DebugGatewayError::UnknownPreparedGeneration { generation });
        };
        if prepared.generation != generation {
            self.prepared = Some(prepared);
            return Err(DebugGatewayError::UnknownPreparedGeneration { generation });
        }
        Ok(self.active.replace(prepared))
    }

    /// Aborts a candidate without disturbing the active backend or GDB state.
    ///
    /// # Errors
    ///
    /// Returns [`DebugGatewayError::UnknownPreparedGeneration`] when the token
    /// is stale or foreign.
    pub fn abort_backend(
        &mut self,
        generation: BackendGeneration,
    ) -> Result<PreparedBackend, DebugGatewayError> {
        let Some(prepared) = self.prepared.take() else {
            return Err(DebugGatewayError::UnknownPreparedGeneration { generation });
        };
        if prepared.generation != generation {
            self.prepared = Some(prepared);
            return Err(DebugGatewayError::UnknownPreparedGeneration { generation });
        }
        Ok(prepared)
    }

    /// Records persistent RSP state after QEMU acknowledged the packet.
    pub fn observe_acknowledged_rsp(&mut self, packet: &[u8]) {
        self.rsp_state.observe(packet);
    }

    /// Registers a validated candidate QEMU endpoint and notifies an optional
    /// panic-isolated swap observer on success.
    ///
    /// When `observer` is `None`, this delegates directly to [`Self::prepare_backend`]
    /// with zero allocation and zero perturbation.
    ///
    /// # Errors
    ///
    /// Returns [`DebugGatewayError::CandidateAlreadyPrepared`] when another
    /// candidate must first be committed or aborted.
    pub fn prepare_backend_observed(
        &mut self,
        endpoint: QemuRspEndpoint,
        gateway_id: &str,
        observer: Option<&DebugGatewaySwapObserver>,
    ) -> Result<PreparedBackend, DebugGatewayError> {
        let prepared = self.prepare_backend(endpoint)?;
        emit_swap_observation(
            observer,
            gateway_id,
            DebugGatewaySwapPhase::Prepare,
            prepared.generation.0,
            true,
        );
        Ok(prepared)
    }

    /// Atomically promotes a prepared backend and notifies an optional
    /// panic-isolated swap observer on success.
    ///
    /// # Errors
    ///
    /// Returns [`DebugGatewayError::UnknownPreparedGeneration`] when the token
    /// is stale or foreign.
    pub fn commit_backend_observed(
        &mut self,
        generation: BackendGeneration,
        gateway_id: &str,
        observer: Option<&DebugGatewaySwapObserver>,
    ) -> Result<Option<PreparedBackend>, DebugGatewayError> {
        let replaced = self.commit_backend(generation)?;
        emit_swap_observation(
            observer,
            gateway_id,
            DebugGatewaySwapPhase::Commit,
            generation.0,
            true,
        );
        Ok(replaced)
    }

    /// Aborts a prepared candidate without disturbing the active backend and
    /// notifies an optional panic-isolated swap observer on success.
    ///
    /// # Errors
    ///
    /// Returns [`DebugGatewayError::UnknownPreparedGeneration`] when the token
    /// is stale or foreign.
    pub fn abort_backend_observed(
        &mut self,
        generation: BackendGeneration,
        gateway_id: &str,
        observer: Option<&DebugGatewaySwapObserver>,
    ) -> Result<PreparedBackend, DebugGatewayError> {
        let aborted = self.abort_backend(generation)?;
        emit_swap_observation(
            observer,
            gateway_id,
            DebugGatewaySwapPhase::Abort,
            aborted.generation.0,
            true,
        );
        Ok(aborted)
    }

    /// Drops the active backend and notifies an optional panic-isolated swap
    /// observer when an active backend was present.
    pub fn deactivate_backend_observed(
        &mut self,
        gateway_id: &str,
        observer: Option<&DebugGatewaySwapObserver>,
    ) -> Option<PreparedBackend> {
        let deactivated = self.deactivate_backend();
        if let Some(backend) = &deactivated {
            emit_swap_observation(
                observer,
                gateway_id,
                DebugGatewaySwapPhase::ReleaseOld,
                backend.generation.0,
                true,
            );
        }
        deactivated
    }
}

/// Canonical backend-replacement phase observed on a [`DebugGateway`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DebugGatewaySwapPhase {
    /// A candidate backend was prepared for atomic promotion.
    Prepare,
    /// A prepared candidate backend passed validation and hydration.
    Verify,
    /// A prepared backend was atomically promoted to active.
    Commit,
    /// A prepared backend was aborted without disturbing the active backend.
    Abort,
    /// The displaced or inactive backend was released.
    ReleaseOld,
}

impl DebugGatewaySwapPhase {
    /// Returns the canonical `snake_case` formal-trace label for this swap phase.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Prepare => "prepare",
            Self::Verify => "verify",
            Self::Commit => "commit",
            Self::Abort => "abort",
            Self::ReleaseOld => "release_old",
        }
    }
}

/// Observation record emitted when a [`DebugGateway`] crosses a swap phase.
///
/// Serializes to the `crucible.formal-oracle.v1` `"debug_gateway_swap"` JSON
/// wire format via [`Self::to_formal_trace_json`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DebugGatewaySwapObservation {
    /// Stable identifier of the debug gateway instance.
    pub gateway_id: String,
    /// Canonical swap phase label.
    pub phase: DebugGatewaySwapPhase,
    /// Monotonic backend replacement generation number.
    pub generation: u64,
    /// `true` when the transition preserved atomic GDB transport continuity.
    pub atomic: bool,
}

impl DebugGatewaySwapObservation {
    /// Encodes this observation as one `crucible.formal-oracle.v1` JSON object
    /// tagged with `"kind": "debug_gateway_swap"`.
    #[must_use]
    pub fn to_formal_trace_json(&self) -> String {
        let mut out = String::from("{\"kind\":\"debug_gateway_swap\",\"gateway_id\":");
        push_json_escaped_str(&mut out, &self.gateway_id);
        out.push_str(",\"phase\":");
        push_json_escaped_str(&mut out, self.phase.as_str());
        out.push_str(&format!(
            ",\"generation\":{},\"atomic\":{}}}",
            self.generation, self.atomic
        ));
        out
    }
}

/// Optional panic-isolated observer notified on debug-gateway backend swaps.
pub type DebugGatewaySwapObserver = Arc<dyn Fn(DebugGatewaySwapObservation) + Send + Sync>;

fn emit_swap_observation(
    observer: Option<&DebugGatewaySwapObserver>,
    gateway_id: &str,
    phase: DebugGatewaySwapPhase,
    generation: u64,
    atomic: bool,
) {
    let Some(observer) = observer else {
        return;
    };
    let observation = DebugGatewaySwapObservation {
        gateway_id: gateway_id.to_owned(),
        phase,
        generation,
        atomic,
    };
    let _ = catch_unwind(AssertUnwindSafe(|| observer(observation)));
}

fn push_json_escaped_str(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// GDB RSP state replayed after an atomic QEMU backend swap.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RspSessionState {
    /// Last general thread selection packet payload.
    pub general_thread: Option<Vec<u8>>,
    /// Last continue thread selection packet payload.
    pub continue_thread: Option<Vec<u8>>,
    /// Canonical hardware breakpoint packets currently installed.
    pub hardware_breakpoints: BTreeSet<Vec<u8>>,
}

impl RspSessionState {
    fn observe(&mut self, packet: &[u8]) {
        let Ok(packet) = rsp_command_payload(packet) else {
            return;
        };
        if packet.starts_with(b"Hg") {
            self.general_thread = Some(packet.to_vec());
        } else if packet.starts_with(b"Hc") {
            self.continue_thread = Some(packet.to_vec());
        } else if packet.starts_with(b"Z1,") {
            self.hardware_breakpoints.insert(packet.to_vec());
        } else if let Some(remove) = packet.strip_prefix(b"z1,") {
            let mut install = b"Z1,".to_vec();
            install.extend_from_slice(remove);
            self.hardware_breakpoints.remove(&install);
        }
    }
}

/// Policy decision for one checksum-validated RSP packet payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RspDisposition {
    /// Forward the packet to the active QEMU gdbstub.
    ForwardToQemu,
    /// Send the operation to Crucible's scheduler owner.
    SchedulerRunControl,
    /// Reject the packet locally with the RSP error `E22`.
    RejectReadOnly,
    /// Reject an unrecognized mutating/control packet with `E01`.
    RejectUnsupported,
}

/// One complete unit decoded from the GDB Remote Serial Protocol byte stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RspUnit {
    /// Positive acknowledgement byte.
    Ack,
    /// Negative acknowledgement byte.
    Nack,
    /// Asynchronous interrupt byte.
    Interrupt,
    /// One checksum-validated `$payload#checksum` packet.
    Packet(Vec<u8>),
}

/// Incremental, bounded decoder for an RSP byte stream.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RspStreamDecoder {
    buffered: Vec<u8>,
}

impl RspStreamDecoder {
    /// Builds an empty stream decoder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends bytes and returns every complete RSP unit now available.
    ///
    /// Incomplete packets remain buffered for the next call. The decoder
    /// accepts acknowledgement bytes, interrupts, and checksum-framed packets;
    /// every other leading byte fails closed.
    ///
    /// # Errors
    ///
    /// Returns [`RspStreamDecodeError`] for an oversized buffer, an invalid
    /// leading byte, malformed checksum digits, or a checksum mismatch.
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<RspUnit>, RspStreamDecodeError> {
        if self.buffered.len().saturating_add(bytes.len()) > RSP_MAX_BUFFERED_BYTES {
            return Err(RspStreamDecodeError::BufferLimitExceeded);
        }
        self.buffered.extend_from_slice(bytes);
        let mut units = Vec::new();
        let mut consumed = 0;
        while let Some(first) = self.buffered.get(consumed).copied() {
            match first {
                b'+' => {
                    consumed += 1;
                    units.push(RspUnit::Ack);
                }
                b'-' => {
                    consumed += 1;
                    units.push(RspUnit::Nack);
                }
                0x03 => {
                    consumed += 1;
                    units.push(RspUnit::Interrupt);
                }
                b'$' => {
                    let Some(relative_checksum_offset) = self.buffered[consumed..]
                        .iter()
                        .position(|byte| *byte == b'#')
                    else {
                        break;
                    };
                    let packet_len = relative_checksum_offset.saturating_add(3);
                    if self.buffered.len().saturating_sub(consumed) < packet_len {
                        break;
                    }
                    let packet = self.buffered[consumed..consumed + packet_len].to_vec();
                    rsp_command_payload(&packet)
                        .map_err(|()| RspStreamDecodeError::InvalidPacket)?;
                    consumed += packet_len;
                    units.push(RspUnit::Packet(packet));
                }
                byte => {
                    self.buffered.drain(..consumed);
                    return Err(RspStreamDecodeError::UnexpectedByte { byte });
                }
            }
        }
        self.buffered.drain(..consumed);
        Ok(units)
    }

    /// Returns the number of incomplete bytes retained for the next call.
    #[must_use]
    pub fn buffered_len(&self) -> usize {
        self.buffered.len()
    }
}

/// Errors returned by [`RspStreamDecoder`].
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum RspStreamDecodeError {
    /// Buffered input exceeded the fixed defensive limit.
    #[error("RSP buffered input exceeds the defensive limit")]
    BufferLimitExceeded,
    /// A stream unit began with an unsupported byte.
    #[error("RSP stream contains unexpected leading byte {byte:#04x}")]
    UnexpectedByte {
        /// Rejected leading byte.
        byte: u8,
    },
    /// A complete packet had invalid checksum syntax or content.
    #[error("RSP packet checksum is invalid")]
    InvalidPacket,
}

/// Classifies one decoded RSP packet under canonical read-only policy.
///
/// Continue, step, and `vCont` are always routed to the scheduler. The policy is
/// allow-by-exception: only known read-only queries, thread selection, and
/// hardware breakpoints reach QEMU. Every mutating or unknown packet fails
/// closed.
#[must_use]
pub fn classify_rsp_packet(packet: &[u8]) -> RspDisposition {
    if packet == [0x03] {
        return RspDisposition::SchedulerRunControl;
    }
    let Ok(packet) = rsp_command_payload(packet) else {
        return RspDisposition::RejectUnsupported;
    };
    if matches!(packet.first(), Some(b'c' | b'C' | b's' | b'S'))
        || packet == b"vCont"
        || packet.starts_with(b"vCont;")
    {
        return RspDisposition::SchedulerRunControl;
    }
    if matches!(packet.first(), Some(b'G' | b'P' | b'M' | b'X' | b'A'))
        || packet.starts_with(b"qRcmd,")
        || packet.starts_with(b"vFlash")
    {
        return RspDisposition::RejectReadOnly;
    }
    if packet.starts_with(b"Z0,")
        || packet.starts_with(b"z0,")
        || packet.starts_with(b"Z1,")
        || packet.starts_with(b"z1,")
    {
        return RspDisposition::ForwardToQemu;
    }
    if packet == b"?"
        || packet == b"g"
        || matches!(packet.first(), Some(b'p' | b'm' | b'T' | b'H'))
        || packet.starts_with(b"qSupported")
        || packet.starts_with(b"qXfer:features:read:")
        || packet.starts_with(b"qXfer:threads:read:")
        || packet.starts_with(b"qfThreadInfo")
        || packet.starts_with(b"qsThreadInfo")
        || packet.starts_with(b"qC")
        || packet.starts_with(b"qAttached")
        || packet.starts_with(b"qOffsets")
        || packet.starts_with(b"qSymbol")
        || packet.starts_with(b"qThreadExtraInfo,")
        || packet.starts_with(b"qGetTLSAddr:")
        || packet.starts_with(b"qCRC:")
        || packet.starts_with(b"qSearch:memory:")
        || packet == b"vCont?"
        || packet == b"vMustReplyEmpty"
    {
        return RspDisposition::ForwardToQemu;
    }
    RspDisposition::RejectUnsupported
}

fn rsp_command_payload(packet: &[u8]) -> Result<&[u8], ()> {
    if packet.first() != Some(&b'$') {
        return Ok(packet);
    }
    let Some(checksum_offset) = packet.iter().rposition(|byte| *byte == b'#') else {
        return Err(());
    };
    if checksum_offset < 1 || packet.len() != checksum_offset + 3 {
        return Err(());
    }
    let expected = decode_hex_byte(packet[checksum_offset + 1], packet[checksum_offset + 2])?;
    let payload = &packet[1..checksum_offset];
    let actual = payload
        .iter()
        .fold(0_u8, |sum, byte| sum.wrapping_add(*byte));
    if actual != expected {
        return Err(());
    }
    Ok(payload)
}

fn decode_hex_byte(high: u8, low: u8) -> Result<u8, ()> {
    let high = decode_hex_nibble(high)?;
    let low = decode_hex_nibble(low)?;
    Ok((high << 4) | low)
}

fn decode_hex_nibble(value: u8) -> Result<u8, ()> {
    match value {
        b'0'..=b'9' => Ok(value - b'0'),
        b'a'..=b'f' => Ok(value - b'a' + 10),
        b'A'..=b'F' => Ok(value - b'A' + 10),
        _ => Err(()),
    }
}

/// Errors returned by gateway state transitions and endpoint validation.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum DebugGatewayError {
    /// A QEMU endpoint was not a safe absolute Unix-socket path.
    #[error("QEMU RSP endpoint must be an absolute Unix-socket path")]
    InvalidEndpoint,
    /// A second candidate was offered before resolving the first.
    #[error("a debugger backend candidate is already prepared")]
    CandidateAlreadyPrepared,
    /// A commit or abort named a stale or foreign generation.
    #[error("debugger backend generation {generation:?} is not prepared")]
    UnknownPreparedGeneration {
        /// Rejected generation.
        generation: BackendGeneration,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn endpoint(name: &str) -> QemuRspEndpoint {
        QemuRspEndpoint::new(format!("/run/crucible/{name}.sock"))
            .unwrap_or_else(|error| panic!("fixture endpoint should be valid: {error}"))
    }

    #[test]
    fn failed_candidate_does_not_replace_active_backend_or_rsp_state() {
        let mut gateway = DebugGateway::new();
        let first = gateway
            .prepare_backend(endpoint("first"))
            .unwrap_or_else(|error| panic!("first candidate should prepare: {error}"));
        gateway
            .commit_backend(first.generation)
            .unwrap_or_else(|error| panic!("first candidate should commit: {error}"));
        gateway.observe_acknowledged_rsp(b"Hg1");
        gateway.observe_acknowledged_rsp(b"Z1,4000,1");

        let candidate = gateway
            .prepare_backend(endpoint("candidate"))
            .unwrap_or_else(|error| panic!("replacement should prepare: {error}"));
        assert!(matches!(
            gateway.commit_backend(BackendGeneration(candidate.generation.0 + 1)),
            Err(DebugGatewayError::UnknownPreparedGeneration { .. })
        ));
        assert_eq!(
            gateway.active().map(|item| item.endpoint.as_str()),
            Some("/run/crucible/first.sock")
        );
        assert_eq!(gateway.prepared(), Some(&candidate));
        assert_eq!(
            gateway.rsp_state().general_thread.as_deref(),
            Some(b"Hg1".as_slice())
        );
        assert!(
            gateway
                .rsp_state()
                .hardware_breakpoints
                .contains(b"Z1,4000,1".as_slice())
        );
    }

    #[test]
    fn prepare_and_commit_are_idempotent_after_lost_acknowledgements() {
        let mut gateway = DebugGateway::new();
        let first = gateway
            .prepare_backend(endpoint("candidate"))
            .unwrap_or_else(|error| panic!("candidate should prepare: {error}"));
        assert_eq!(
            gateway
                .prepare_backend(endpoint("candidate"))
                .unwrap_or_else(|error| panic!("repeated prepare should succeed: {error}")),
            first
        );

        gateway
            .commit_backend(first.generation)
            .unwrap_or_else(|error| panic!("candidate should commit: {error}"));
        assert_eq!(
            gateway
                .commit_backend(first.generation)
                .unwrap_or_else(|error| panic!("repeated commit should succeed: {error}")),
            None
        );
        assert_eq!(gateway.active(), Some(&first));
    }

    #[test]
    fn canonical_policy_intercepts_run_control_and_mutation() {
        for packet in [b"c".as_slice(), b"s", b"vCont;c:1"] {
            assert_eq!(
                classify_rsp_packet(packet),
                RspDisposition::SchedulerRunControl
            );
        }
        for packet in [b"M1000,1:00".as_slice(), b"P0=00", b"qRcmd,6964"] {
            assert_eq!(classify_rsp_packet(packet), RspDisposition::RejectReadOnly);
        }
        assert_eq!(
            classify_rsp_packet(b"Z0,4000,1"),
            RspDisposition::ForwardToQemu
        );
        assert_eq!(
            classify_rsp_packet(b"Z1,4000,1"),
            RspDisposition::ForwardToQemu
        );
        assert_eq!(
            classify_rsp_packet(b"m1000,10"),
            RspDisposition::ForwardToQemu
        );
        assert_eq!(
            classify_rsp_packet(b"vCont?"),
            RspDisposition::ForwardToQemu
        );
        for packet in [
            b"k".as_slice(),
            b"D",
            b"vKill;1",
            b"!",
            b"QStartNoAckMode",
            b"vFile:unlink:2f746d702f78",
            b"Z2,4000,1",
            b"Z3,4000,1",
            b"Z4,4000,1",
            b"unknown-packet",
        ] {
            assert_eq!(
                classify_rsp_packet(packet),
                RspDisposition::RejectUnsupported
            );
        }
        assert_eq!(
            classify_rsp_packet(b"$c#63"),
            RspDisposition::SchedulerRunControl
        );
        assert_eq!(
            classify_rsp_packet(b"$M1000,1:00#05"),
            RspDisposition::RejectReadOnly
        );
        assert_eq!(
            classify_rsp_packet(b"$c#00"),
            RspDisposition::RejectUnsupported
        );
    }

    #[test]
    fn rsp_stream_decoder_handles_split_and_coalesced_units() {
        let mut decoder = RspStreamDecoder::new();
        assert!(
            decoder
                .push(b"+$m1000")
                .unwrap_or_else(|error| panic!("prefix should decode: {error}"))
                .eq(&[RspUnit::Ack])
        );
        assert!(decoder.buffered_len() > 0);
        let units = decoder
            .push(b",10#bb-$?#3f\x03")
            .unwrap_or_else(|error| panic!("suffix should decode: {error}"));
        assert_eq!(
            units,
            vec![
                RspUnit::Packet(b"$m1000,10#bb".to_vec()),
                RspUnit::Nack,
                RspUnit::Packet(b"$?#3f".to_vec()),
                RspUnit::Interrupt,
            ]
        );
        assert_eq!(decoder.buffered_len(), 0);
    }

    #[test]
    fn rsp_stream_decoder_rejects_invalid_checksum_and_unknown_bytes() {
        let mut decoder = RspStreamDecoder::new();
        assert!(matches!(
            decoder.push(b"$m1000,10#00"),
            Err(RspStreamDecodeError::InvalidPacket)
        ));
        let mut decoder = RspStreamDecoder::new();
        assert!(matches!(
            decoder.push(b"x"),
            Err(RspStreamDecodeError::UnexpectedByte { byte: b'x' })
        ));
    }

    #[test]
    fn rsp_stream_decoder_consumes_maximum_ack_stream_linearly() {
        let mut decoder = RspStreamDecoder::new();
        let bytes = vec![b'+'; RSP_MAX_BUFFERED_BYTES];
        let units = decoder.push(&bytes).unwrap_or_else(|error| {
            panic!("bounded acknowledgement stream should decode: {error}")
        });
        assert_eq!(units.len(), RSP_MAX_BUFFERED_BYTES);
        assert!(units.iter().all(|unit| *unit == RspUnit::Ack));
        assert_eq!(decoder.buffered_len(), 0);
    }

    #[test]
    fn debug_gateway_swap_observer_emits_wire_json_with_zero_perturbation() {
        use std::sync::{Mutex, PoisonError};

        fn run_swap_sequence(observer: Option<&DebugGatewaySwapObserver>) -> DebugGateway {
            let mut gw = DebugGateway::new();
            let ep1 = QemuRspEndpoint::new("/tmp/qemu-1.sock")
                .unwrap_or_else(|error| panic!("valid endpoint: {error}"));
            let ep2 = QemuRspEndpoint::new("/tmp/qemu-2.sock")
                .unwrap_or_else(|error| panic!("valid endpoint: {error}"));
            let ep3 = QemuRspEndpoint::new("/tmp/qemu-3.sock")
                .unwrap_or_else(|error| panic!("valid endpoint: {error}"));

            let first = gw
                .prepare_backend_observed(ep1, "gw-0", observer)
                .unwrap_or_else(|error| panic!("prepare ep1: {error}"));
            assert!(
                gw.commit_backend_observed(first.generation, "gw-0", observer)
                    .unwrap_or_else(|error| panic!("commit ep1: {error}"))
                    .is_none()
            );

            let second = gw
                .prepare_backend_observed(ep2, "gw-0", observer)
                .unwrap_or_else(|error| panic!("prepare ep2: {error}"));
            let aborted = gw
                .abort_backend_observed(second.generation, "gw-0", observer)
                .unwrap_or_else(|error| panic!("abort ep2: {error}"));
            assert_eq!(aborted.generation, second.generation);

            let third = gw
                .prepare_backend_observed(ep3, "gw-0", observer)
                .unwrap_or_else(|error| panic!("prepare ep3: {error}"));
            let replaced = gw
                .commit_backend_observed(third.generation, "gw-0", observer)
                .unwrap_or_else(|error| panic!("commit ep3: {error}"));
            assert_eq!(replaced.map(|b| b.generation), Some(first.generation));

            let dropped = gw.deactivate_backend_observed("gw-0", observer);
            assert_eq!(dropped.map(|b| b.generation), Some(third.generation));
            gw
        }

        let baseline = run_swap_sequence(None);

        let recorded = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&recorded);
        let observer: DebugGatewaySwapObserver = Arc::new(move |obs| {
            sink.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(obs);
        });
        assert_eq!(run_swap_sequence(Some(&observer)), baseline);

        let panicking: DebugGatewaySwapObserver = Arc::new(|_obs| {
            panic!("observer panic must not perturb debug gateway swap");
        });
        assert_eq!(run_swap_sequence(Some(&panicking)), baseline);

        let events = recorded
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        assert_eq!(
            events,
            vec![
                DebugGatewaySwapObservation {
                    gateway_id: String::from("gw-0"),
                    phase: DebugGatewaySwapPhase::Prepare,
                    generation: 1,
                    atomic: true,
                },
                DebugGatewaySwapObservation {
                    gateway_id: String::from("gw-0"),
                    phase: DebugGatewaySwapPhase::Commit,
                    generation: 1,
                    atomic: true,
                },
                DebugGatewaySwapObservation {
                    gateway_id: String::from("gw-0"),
                    phase: DebugGatewaySwapPhase::Prepare,
                    generation: 2,
                    atomic: true,
                },
                DebugGatewaySwapObservation {
                    gateway_id: String::from("gw-0"),
                    phase: DebugGatewaySwapPhase::Abort,
                    generation: 2,
                    atomic: true,
                },
                DebugGatewaySwapObservation {
                    gateway_id: String::from("gw-0"),
                    phase: DebugGatewaySwapPhase::Prepare,
                    generation: 3,
                    atomic: true,
                },
                DebugGatewaySwapObservation {
                    gateway_id: String::from("gw-0"),
                    phase: DebugGatewaySwapPhase::Commit,
                    generation: 3,
                    atomic: true,
                },
                DebugGatewaySwapObservation {
                    gateway_id: String::from("gw-0"),
                    phase: DebugGatewaySwapPhase::ReleaseOld,
                    generation: 3,
                    atomic: true,
                },
            ]
        );

        let expected_first = "{\"kind\":\"debug_gateway_swap\",\"gateway_id\":\"gw-0\",\"phase\":\"prepare\",\"generation\":1,\"atomic\":true}";
        assert_eq!(events[0].to_formal_trace_json(), expected_first);
    }
}
