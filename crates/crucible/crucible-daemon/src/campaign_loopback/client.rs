//! Loopback campaign client, timeouts, and serialized RPC exchange.

use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, TryLockError};
use std::time::Duration;

use crucible_campaign::{
    CampaignCodecError, CampaignFindingOccurrenceService, CampaignHash, CampaignService,
    CampaignServiceErrorResponse, CampaignServiceFailure,
};

use crate::loopback_framing::DEFAULT_LOOPBACK_TIMEOUT;
use crate::{
    AttachCampaignRuntimeRequest, AttachCampaignRuntimeResponse, OpenCampaignDebugSessionRequest,
    OpenCampaignDebugSessionResponse,
};

use super::transport::{configure_stream, read_frame_any, validate_timeouts, write_frame};
use super::*;

/// Finite read/write deadlines for one campaign-service exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoopbackCampaignTimeouts {
    read: Duration,
    write: Duration,
}

impl LoopbackCampaignTimeouts {
    /// Builds nonzero finite operation deadlines no greater than one hour.
    ///
    /// # Errors
    ///
    /// Returns [`LoopbackCampaignProtocolError::InvalidTimeout`] when either
    /// duration is zero or exceeds one hour.
    pub fn new(read: Duration, write: Duration) -> Result<Self, LoopbackCampaignProtocolError> {
        validate_timeouts(read, write)?;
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

impl Default for LoopbackCampaignTimeouts {
    fn default() -> Self {
        Self {
            read: DEFAULT_LOOPBACK_TIMEOUT,
            write: DEFAULT_LOOPBACK_TIMEOUT,
        }
    }
}

/// Checked campaign service over one connected local Unix stream.
pub struct LoopbackCampaignService {
    stream: Mutex<UnixStream>,
    timeouts: LoopbackCampaignTimeouts,
    poisoned: AtomicBool,
}

impl LoopbackCampaignService {
    /// Wraps a connected stream with default finite operation deadlines.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when socket deadlines cannot be configured.
    pub fn new(stream: UnixStream) -> Result<Self, LoopbackCampaignProtocolError> {
        Self::with_timeouts(stream, LoopbackCampaignTimeouts::default())
    }

    /// Wraps a connected stream with explicit finite operation deadlines.
    ///
    /// # Errors
    ///
    /// Returns an invalid-timeout or I/O error when the deadlines cannot be
    /// installed.
    pub fn with_timeouts(
        stream: UnixStream,
        timeouts: LoopbackCampaignTimeouts,
    ) -> Result<Self, LoopbackCampaignProtocolError> {
        configure_stream(&stream, timeouts)?;
        Ok(Self {
            stream: Mutex::new(stream),
            timeouts,
            poisoned: AtomicBool::new(false),
        })
    }

    /// Returns the owned stream after campaign client shutdown.
    ///
    /// # Errors
    ///
    /// Returns [`LoopbackCampaignProtocolError::ConnectionPoisoned`] if a
    /// caller panicked while holding the exchange lock.
    pub fn into_stream(self) -> Result<UnixStream, LoopbackCampaignProtocolError> {
        self.stream
            .into_inner()
            .map_err(|_| LoopbackCampaignProtocolError::ConnectionPoisoned)
    }

    /// Requests one authenticated operational campaign-runtime attachment.
    ///
    /// This operation shares campaign framing, peer authentication, policy,
    /// request binding, deadlines, and connection poisoning, but remains
    /// outside the semantic [`CampaignService`] trait because its executor
    /// path is daemon deployment state.
    ///
    /// # Errors
    ///
    /// Returns [`LoopbackCampaignServiceError`] for a stable remote failure or
    /// any framing, codec, request-binding, deadline, or connection failure.
    pub fn attach_campaign_runtime(
        &self,
        request: &AttachCampaignRuntimeRequest,
    ) -> Result<AttachCampaignRuntimeResponse, LoopbackCampaignServiceError> {
        self.exchange(
            ATTACH_CAMPAIGN_RUNTIME_REQUEST_KIND,
            ATTACH_CAMPAIGN_RUNTIME_RESPONSE_KIND,
            request.request_digest(),
            &request.canonical_bytes(),
            |body| {
                let response = AttachCampaignRuntimeResponse::from_canonical_bytes(body)?;
                response.validate_for(request)?;
                Ok(response)
            },
            CampaignServiceFailure::validate_for_attach_campaign_runtime,
        )
    }

    /// Opens one authenticated exclusive read-only campaign debug session.
    ///
    /// # Errors
    ///
    /// Returns [`LoopbackCampaignServiceError`] for a stable remote failure or
    /// any framing, codec, request-binding, deadline, or connection failure.
    pub fn open_campaign_debug_session(
        &self,
        request: &OpenCampaignDebugSessionRequest,
    ) -> Result<OpenCampaignDebugSessionResponse, LoopbackCampaignServiceError> {
        self.exchange(
            OPEN_CAMPAIGN_DEBUG_SESSION_REQUEST_KIND,
            OPEN_CAMPAIGN_DEBUG_SESSION_RESPONSE_KIND,
            request.request_digest(),
            &request.canonical_bytes(),
            |body| {
                let response = OpenCampaignDebugSessionResponse::from_canonical_bytes(body)?;
                response.validate_for(request)?;
                Ok(response)
            },
            CampaignServiceFailure::validate_for_debug_campaign,
        )
    }

    fn exchange_rpc<R: CampaignLoopbackRpc>(
        &self,
        request: &R::Request,
    ) -> Result<R::Response, LoopbackCampaignServiceError> {
        self.exchange(
            R::REQUEST_KIND,
            R::RESPONSE_KIND,
            R::request_digest(request),
            &R::encode_request(request),
            |body| {
                let response = R::decode_response(body)?;
                R::validate_response(&response, request)?;
                Ok(response)
            },
            |failure| R::validate_failure(failure, request),
        )
    }

    fn exchange<T>(
        &self,
        request_kind: u8,
        response_kind: u8,
        request_digest: CampaignHash,
        request: &[u8],
        decode_response: impl FnOnce(&[u8]) -> Result<T, LoopbackCampaignServiceError>,
        validate_failure: impl FnOnce(CampaignServiceFailure) -> Result<(), CampaignCodecError>,
    ) -> Result<T, LoopbackCampaignServiceError> {
        if self.poisoned.load(Ordering::Acquire) {
            return Err(LoopbackCampaignProtocolError::ConnectionPoisoned.into());
        }
        let mut stream = match self.stream.try_lock() {
            Ok(stream) => stream,
            Err(TryLockError::WouldBlock) => {
                return Err(LoopbackCampaignProtocolError::ConnectionBusy.into());
            }
            Err(TryLockError::Poisoned(poisoned)) => {
                let stream = poisoned.into_inner();
                self.poisoned.store(true, Ordering::Release);
                let _ = stream.shutdown(Shutdown::Both);
                return Err(LoopbackCampaignProtocolError::ConnectionPoisoned.into());
            }
        };
        let result = (|| {
            write_frame(&mut stream, request_kind, request, self.timeouts.write)?;
            let (kind, response) = read_frame_any(&mut stream, self.timeouts.read)?;
            match kind {
                kind if kind == response_kind => decode_response(&response),
                SERVICE_ERROR_RESPONSE_KIND => {
                    let response = CampaignServiceErrorResponse::from_canonical_bytes(&response)?;
                    response.validate_for_digest(request_digest)?;
                    let failure = response.failure();
                    validate_failure(failure)?;
                    Err(LoopbackCampaignServiceError::Remote(failure))
                }
                _ => Err(LoopbackCampaignProtocolError::InvalidFrame {
                    reason: "unexpected-message-kind",
                }
                .into()),
            }
        })();
        if matches!(
            result,
            Err(LoopbackCampaignServiceError::Protocol(_))
                | Err(LoopbackCampaignServiceError::Remote(
                    CampaignServiceFailure::ProtocolViolation
                ))
        ) {
            self.poisoned.store(true, Ordering::Release);
            let _ = stream.shutdown(Shutdown::Both);
        }
        result
    }
}

impl CampaignService for LoopbackCampaignService {
    type Error = LoopbackCampaignServiceError;

    fn campaign_savepoint(
        &self,
        request: &CampaignSavepointRequest,
    ) -> Result<CampaignSavepointResponse, Self::Error> {
        self.exchange_rpc::<CampaignSavepointRpc>(request)
    }

    fn list_campaigns(
        &self,
        request: &ListCampaignsRequest,
    ) -> Result<ListCampaignsResponse, Self::Error> {
        self.exchange_rpc::<ListCampaignsRpc>(request)
    }

    fn create_campaign(
        &self,
        request: &CreateCampaignRequest,
    ) -> Result<CreateCampaignResponse, Self::Error> {
        self.exchange_rpc::<CreateCampaignRpc>(request)
    }

    fn derive_campaign(
        &self,
        request: &DeriveCampaignRequest,
    ) -> Result<DeriveCampaignResponse, Self::Error> {
        self.exchange_rpc::<DeriveCampaignRpc>(request)
    }

    fn get_campaign(
        &self,
        request: &GetCampaignRequest,
    ) -> Result<GetCampaignResponse, Self::Error> {
        self.exchange_rpc::<GetCampaignRpc>(request)
    }

    fn get_campaign_status(
        &self,
        request: &GetCampaignStatusRequest,
    ) -> Result<GetCampaignStatusResponse, Self::Error> {
        self.exchange_rpc::<GetCampaignStatusRpc>(request)
    }

    fn query_campaign_report(
        &self,
        request: &QueryCampaignReportRequest,
    ) -> Result<QueryCampaignReportResponse, Self::Error> {
        self.exchange_rpc::<QueryCampaignReportRpc>(request)
    }

    fn get_campaign_snapshot(
        &self,
        request: &GetCampaignSnapshotRequest,
    ) -> Result<GetCampaignSnapshotResponse, Self::Error> {
        self.exchange_rpc::<GetCampaignSnapshotRpc>(request)
    }

    fn watch_campaign(
        &self,
        request: &WatchCampaignRequest,
    ) -> Result<WatchCampaignResponse, Self::Error> {
        self.exchange_rpc::<WatchCampaignRpc>(request)
    }

    fn query_campaign_graph(
        &self,
        request: &QueryCampaignGraphRequest,
    ) -> Result<QueryCampaignGraphResponse, Self::Error> {
        self.exchange_rpc::<QueryCampaignGraphRpc>(request)
    }

    fn query_campaign_findings(
        &self,
        request: &QueryCampaignFindingsRequest,
    ) -> Result<QueryCampaignFindingsResponse, Self::Error> {
        self.exchange_rpc::<QueryCampaignFindingsRpc>(request)
    }

    fn get_campaign_finding_object(
        &self,
        request: &GetCampaignFindingObjectRequest,
    ) -> Result<GetCampaignFindingObjectResponse, Self::Error> {
        self.exchange_rpc::<GetCampaignFindingObjectRpc>(request)
    }

    fn explain_campaign_attempt(
        &self,
        request: &ExplainCampaignAttemptRequest,
    ) -> Result<ExplainCampaignAttemptResponse, Self::Error> {
        self.exchange_rpc::<ExplainCampaignAttemptRpc>(request)
    }

    fn get_campaign_trace_chunk(
        &self,
        request: &GetCampaignTraceChunkRequest,
    ) -> Result<GetCampaignTraceChunkResponse, Self::Error> {
        self.exchange_rpc::<GetCampaignTraceChunkRpc>(request)
    }

    fn get_campaign_planner_rankings(
        &self,
        request: &GetCampaignPlannerRankingsRequest,
    ) -> Result<GetCampaignPlannerRankingsResponse, Self::Error> {
        self.exchange_rpc::<GetCampaignPlannerRankingsRpc>(request)
    }

    fn get_campaign_graph_object(
        &self,
        request: &GetCampaignGraphObjectRequest,
    ) -> Result<GetCampaignGraphObjectResponse, Self::Error> {
        self.exchange_rpc::<GetCampaignGraphObjectRpc>(request)
    }

    fn query_campaign_choices(
        &self,
        request: &QueryCampaignChoicesRequest,
    ) -> Result<QueryCampaignChoicesResponse, Self::Error> {
        self.exchange_rpc::<QueryCampaignChoicesRpc>(request)
    }

    fn query_campaign_request_attempts(
        &self,
        request: &QueryCampaignRequestAttemptsRequest,
    ) -> Result<QueryCampaignRequestAttemptsResponse, Self::Error> {
        self.exchange_rpc::<QueryCampaignRequestAttemptsRpc>(request)
    }

    fn query_campaign_frontier(
        &self,
        request: &QueryCampaignFrontierRequest,
    ) -> Result<QueryCampaignFrontierResponse, Self::Error> {
        self.exchange_rpc::<QueryCampaignFrontierRpc>(request)
    }

    fn get_campaign_frontier_object(
        &self,
        request: &GetCampaignFrontierObjectRequest,
    ) -> Result<GetCampaignFrontierObjectResponse, Self::Error> {
        self.exchange_rpc::<GetCampaignFrontierObjectRpc>(request)
    }

    fn get_campaign_choice_object(
        &self,
        request: &GetCampaignChoiceObjectRequest,
    ) -> Result<GetCampaignChoiceObjectResponse, Self::Error> {
        self.exchange_rpc::<GetCampaignChoiceObjectRpc>(request)
    }

    fn apply_campaign_command(
        &self,
        request: &ApplyCampaignCommandRequest,
    ) -> Result<ApplyCampaignCommandResponse, Self::Error> {
        self.exchange_rpc::<ApplyCampaignCommandRpc>(request)
    }

    fn pin_campaign(
        &self,
        request: &PinCampaignRequest,
    ) -> Result<PinCampaignResponse, Self::Error> {
        self.exchange_rpc::<PinCampaignRpc>(request)
    }

    fn submit_discovery_request(
        &self,
        request: &SubmitCampaignDiscoveryRequest,
    ) -> Result<SubmitCampaignDiscoveryResponse, Self::Error> {
        self.exchange_rpc::<SubmitDiscoveryRequestRpc>(request)
    }

    fn submit_branch_request(
        &self,
        request: &SubmitCampaignBranchRequest,
    ) -> Result<SubmitCampaignBranchResponse, Self::Error> {
        self.exchange_rpc::<SubmitBranchRequestRpc>(request)
    }
}

impl CampaignFindingOccurrenceService for LoopbackCampaignService {
    fn query_campaign_finding_occurrences(
        &self,
        request: &QueryCampaignFindingOccurrencesRequest,
    ) -> Result<QueryCampaignFindingOccurrencesResponse, Self::Error> {
        self.exchange_rpc::<QueryCampaignFindingOccurrencesRpc>(request)
    }

    fn get_campaign_finding_occurrence_object(
        &self,
        request: &GetCampaignFindingOccurrenceObjectRequest,
    ) -> Result<GetCampaignFindingOccurrenceObjectResponse, Self::Error> {
        self.exchange_rpc::<GetCampaignFindingOccurrenceObjectRpc>(request)
    }

    fn get_campaign_finding_triage_replay_segment(
        &self,
        request: &GetCampaignFindingTriageReplaySegmentRequest,
    ) -> Result<GetCampaignFindingTriageReplaySegmentResponse, Self::Error> {
        self.exchange_rpc::<GetCampaignFindingTriageReplaySegmentRpc>(request)
    }
}
