//! Versioned Unix-stream transport for the user-facing campaign service.
//!
//! The protocol contains only bounded canonical component messages:
//!
//! ```text
//! CampaignLoopbackFrameV21 = magic[8] | kind:u8 | reserved[3] |
//!                           body_length:u32be | canonical_body[body_length]
//! kind = 1 (GetCampaignRequestV1) |
//!        2 (GetCampaignResponseV1) |
//!        3 (ApplyCampaignCommandRequestV1) |
//!        4 (ApplyCampaignCommandResponseV1) |
//!        5 (SubmitCampaignBranchRequestV1) |
//!        6 (SubmitCampaignBranchResponseV1) |
//!        7 (CampaignServiceErrorResponseV1) |
//!        8 (CreateCampaignRequestV1) |
//!        9 (CreateCampaignResponseV1) |
//!       10 (DeriveCampaignRequestV1) |
//!       11 (DeriveCampaignResponseV1) |
//!       12 (WatchCampaignRequestV1) |
//!       13 (WatchCampaignResponseV1) |
//!       14 (QueryCampaignGraphRequestV1) |
//!       15 (QueryCampaignGraphResponseV1) |
//!       16 (GetCampaignSnapshotRequestV1) |
//!       17 (GetCampaignSnapshotResponseV1) |
//!       18 (GetCampaignGraphObjectRequestV1) |
//!       19 (GetCampaignGraphObjectResponseV1) |
//!       20 (QueryCampaignChoicesRequestV1) |
//!       21 (QueryCampaignChoicesResponseV1) |
//!       22 (GetCampaignChoiceObjectRequestV1) |
//!       23 (GetCampaignChoiceObjectResponseV1) |
//!       24 (QueryCampaignFrontierRequestV1) |
//!       25 (QueryCampaignFrontierResponseV1) |
//!       26 (GetCampaignFrontierObjectRequestV1) |
//!       27 (GetCampaignFrontierObjectResponseV1) |
//!       28 (PinCampaignRequestV1) |
//!       29 (PinCampaignResponseV1) |
//!       30 (QueryCampaignFindingsRequestV1) |
//!       31 (QueryCampaignFindingsResponseV1) |
//!       32 (GetCampaignFindingObjectRequestV1) |
//!       33 (GetCampaignFindingObjectResponseV1) |
//!       34 (ExplainCampaignAttemptRequestV1) |
//!       35 (ExplainCampaignAttemptResponseV2) |
//!       36 (GetCampaignPlannerRankingsRequestV1) |
//!       37 (GetCampaignPlannerRankingsResponseV2) |
//!       38 (ListCampaignsRequestV1) |
//!       39 (ListCampaignsResponseV1) |
//!       40 (AttachCampaignRuntimeRequestV1) |
//!       41 (AttachCampaignRuntimeResponseV1) |
//!       42 (GetCampaignStatusRequestV1) |
//!       43 (GetCampaignStatusResponseV1) |
//!       44 (SubmitCampaignDiscoveryRequestV1) |
//!       45 (SubmitCampaignDiscoveryResponseV1) |
//!       46 (QueryCampaignFindingOccurrencesRequestV1) |
//!       47 (QueryCampaignFindingOccurrencesResponseV1) |
//!       48 (GetCampaignFindingOccurrenceObjectRequestV1) |
//!       49 (GetCampaignFindingOccurrenceObjectResponseV1) |
//!       50 (QueryCampaignReportRequestV1) |
//!       51 (QueryCampaignReportResponseV1) |
//!       52 (GetCampaignFindingTriageReplaySegmentRequestV1) |
//!       53 (GetCampaignFindingTriageReplaySegmentResponseV1) |
//!       54 (OpenCampaignDebugSessionRequestV1) |
//!       55 (OpenCampaignDebugSessionResponseV1) |
//!       56 (GetCampaignTraceChunkRequestV1) |
//!       57 (GetCampaignTraceChunkResponseV1) |
//!       58 (QueryCampaignRequestAttemptsRequestV1) |
//!       59 (QueryCampaignRequestAttemptsResponseV1) |
//!       60 (CampaignSavepointRequestV1) |
//!       61 (CampaignSavepointResponseV1)
//! magic = "CRUCCS21"
//! ```
//!
//! One mutex serializes complete request/response exchanges so concurrent
//! local callers cannot interleave frames; a competing caller receives an
//! immediate connection-busy error. Absolute read and write deadlines reject
//! partial or drip-fed frames, and every protocol, I/O, or canonical error
//! poisons the connection by shutting down both stream directions. A valid
//! request-bound service error leaves the connection reusable.
//!
//! Framing alone does not authenticate the connected peer. The authenticated
//! repository adapter in this module reads Linux `SO_PEERCRED`, resolves it to
//! one operational principal, and requires every request on that connection to
//! claim exactly that principal before applying the ordinary service policy.

use crucible_campaign::{
    ApplyCampaignCommandRequest, ApplyCampaignCommandResponse, CampaignCodecError, CampaignHash,
    CampaignSavepointRequest, CampaignSavepointResponse, CampaignServiceFailure,
    CampaignServiceOperation, CreateCampaignRequest, CreateCampaignResponse, DeriveCampaignRequest,
    DeriveCampaignResponse, ExplainCampaignAttemptRequest, ExplainCampaignAttemptResponse,
    GetCampaignChoiceObjectRequest, GetCampaignChoiceObjectResponse,
    GetCampaignFindingObjectRequest, GetCampaignFindingObjectResponse,
    GetCampaignFindingOccurrenceObjectRequest, GetCampaignFindingOccurrenceObjectResponse,
    GetCampaignFindingTriageReplaySegmentRequest, GetCampaignFindingTriageReplaySegmentResponse,
    GetCampaignFrontierObjectRequest, GetCampaignFrontierObjectResponse,
    GetCampaignGraphObjectRequest, GetCampaignGraphObjectResponse,
    GetCampaignPlannerRankingsRequest, GetCampaignPlannerRankingsResponse, GetCampaignRequest,
    GetCampaignResponse, GetCampaignSnapshotRequest, GetCampaignSnapshotResponse,
    GetCampaignStatusRequest, GetCampaignStatusResponse, GetCampaignTraceChunkRequest,
    GetCampaignTraceChunkResponse, ListCampaignsRequest, ListCampaignsResponse, PinCampaignRequest,
    PinCampaignResponse, QueryCampaignChoicesRequest, QueryCampaignChoicesResponse,
    QueryCampaignFindingOccurrencesRequest, QueryCampaignFindingOccurrencesResponse,
    QueryCampaignFindingsRequest, QueryCampaignFindingsResponse, QueryCampaignFrontierRequest,
    QueryCampaignFrontierResponse, QueryCampaignGraphRequest, QueryCampaignGraphResponse,
    QueryCampaignReportRequest, QueryCampaignReportResponse, QueryCampaignRequestAttemptsRequest,
    QueryCampaignRequestAttemptsResponse, SubmitCampaignBranchRequest,
    SubmitCampaignBranchResponse, SubmitCampaignDiscoveryRequest, SubmitCampaignDiscoveryResponse,
    WatchCampaignRequest, WatchCampaignResponse,
};

mod client;
mod dispatch;
mod server;
mod transport;

pub use client::{LoopbackCampaignService, LoopbackCampaignTimeouts};
use dispatch::{
    AuthorizedDebugControlDispatch, AuthorizedRuntimeControlDispatch, PeerBoundCampaignAuthorizer,
    serve_loopback_campaign_inner_with_controls,
};
pub use dispatch::{UnixPeerCampaignCredentials, UnixPeerCampaignPrincipalResolver};
#[cfg(test)]
use dispatch::{serve_loopback_campaign_once, serve_loopback_campaign_once_with_timeouts};
pub(crate) use server::{
    CampaignConnectionControls,
    serve_authenticated_repository_campaign_connection_with_controls_limits,
};
pub use transport::{
    LoopbackCampaignProtocolError, LoopbackCampaignServerError, LoopbackCampaignServiceError,
};
#[cfg(test)]
use transport::{read_frame, write_frame};

const FRAME_MAGIC: &[u8; 8] = b"CRUCCS21";
#[cfg(test)]
const FRAME_HEADER_BYTES: usize = crate::loopback_framing::FRAME_HEADER_BYTES;
const SERVICE_ERROR_RESPONSE_KIND: u8 = 7;
const ATTACH_CAMPAIGN_RUNTIME_REQUEST_KIND: u8 = 40;
const ATTACH_CAMPAIGN_RUNTIME_RESPONSE_KIND: u8 = 41;
const OPEN_CAMPAIGN_DEBUG_SESSION_REQUEST_KIND: u8 = 54;
const OPEN_CAMPAIGN_DEBUG_SESSION_RESPONSE_KIND: u8 = 55;
pub(crate) const DEFAULT_CAMPAIGN_REQUESTS_PER_CONNECTION: usize = 4_096;
/// Maximum complete requests served by one campaign connection incarnation.
pub const MAX_CAMPAIGN_REQUESTS_PER_CONNECTION: usize = 65_536;

/// Wire codec and failure-validation contract shared by client and server RPCs.
trait CampaignLoopbackRpc {
    type Request;
    type Response;

    const REQUEST_KIND: u8;
    const RESPONSE_KIND: u8;

    fn decode_request(body: &[u8]) -> Result<Self::Request, CampaignCodecError>;
    fn encode_request(request: &Self::Request) -> Vec<u8>;
    fn request_digest(request: &Self::Request) -> CampaignHash;
    fn decode_response(body: &[u8]) -> Result<Self::Response, CampaignCodecError>;
    fn encode_response(response: &Self::Response) -> Vec<u8>;
    fn validate_response(
        response: &Self::Response,
        request: &Self::Request,
    ) -> Result<(), CampaignCodecError>;
    fn validate_failure(
        failure: CampaignServiceFailure,
        request: &Self::Request,
    ) -> Result<(), CampaignCodecError>;
}

macro_rules! define_campaign_rpcs {
    ($(
        $rpc:ident ($req_const:ident = $req_id:literal, $resp_const:ident = $resp_id:literal, $op:ident):
            $req:ty => $resp:ty, $validate_failure:expr;
    )*) => {
        $(
            const $req_const: u8 = $req_id;
            const $resp_const: u8 = $resp_id;
            struct $rpc;
            impl CampaignLoopbackRpc for $rpc {
                type Request = $req;
                type Response = $resp;
                const REQUEST_KIND: u8 = $req_const;
                const RESPONSE_KIND: u8 = $resp_const;
                fn decode_request(body: &[u8]) -> Result<$req, CampaignCodecError> {
                    <$req>::from_canonical_bytes(body)
                }
                fn encode_request(request: &$req) -> Vec<u8> {
                    request.canonical_bytes()
                }
                fn request_digest(request: &$req) -> CampaignHash {
                    request.request_digest()
                }
                fn decode_response(body: &[u8]) -> Result<$resp, CampaignCodecError> {
                    <$resp>::from_canonical_bytes(body)
                }
                fn encode_response(response: &$resp) -> Vec<u8> {
                    response.canonical_bytes()
                }
                fn validate_response(response: &$resp, request: &$req) -> Result<(), CampaignCodecError> {
                    response.validate_for(request)
                }
                fn validate_failure(
                    failure: CampaignServiceFailure,
                    request: &$req,
                ) -> Result<(), CampaignCodecError> {
                    let validate: fn(CampaignServiceFailure, &$req) -> Result<(), CampaignCodecError> =
                        $validate_failure;
                    validate(failure, request)
                }
            }
        )*

        fn campaign_operation_for_request_kind(kind: u8) -> Option<CampaignServiceOperation> {
            match kind {
                $($req_id => Some(CampaignServiceOperation::$op),)*
                ATTACH_CAMPAIGN_RUNTIME_REQUEST_KIND => {
                    Some(CampaignServiceOperation::AttachCampaignRuntime)
                }
                OPEN_CAMPAIGN_DEBUG_SESSION_REQUEST_KIND => {
                    Some(CampaignServiceOperation::DebugCampaign)
                }
                _ => None,
            }
        }
    };
}

define_campaign_rpcs! {
    GetCampaignRpc (GET_CAMPAIGN_REQUEST_KIND = 1, GET_CAMPAIGN_RESPONSE_KIND = 2, GetCampaign):
        GetCampaignRequest => GetCampaignResponse, |f, _| f.validate_for_get_campaign();
    ApplyCampaignCommandRpc (APPLY_COMMAND_REQUEST_KIND = 3, APPLY_COMMAND_RESPONSE_KIND = 4, ApplyCampaignCommand):
        ApplyCampaignCommandRequest => ApplyCampaignCommandResponse, |f, r| f.validate_for_apply_campaign_command(r.command().expected_snapshot);
    SubmitBranchRequestRpc (SUBMIT_BRANCH_REQUEST_KIND = 5, SUBMIT_BRANCH_RESPONSE_KIND = 6, SubmitBranchRequest):
        SubmitCampaignBranchRequest => SubmitCampaignBranchResponse, |f, r| f.validate_for_submit_branch_request(r.expected_snapshot());
    CreateCampaignRpc (CREATE_CAMPAIGN_REQUEST_KIND = 8, CREATE_CAMPAIGN_RESPONSE_KIND = 9, CreateCampaign):
        CreateCampaignRequest => CreateCampaignResponse, |f, _| f.validate_for_create_campaign();
    DeriveCampaignRpc (DERIVE_CAMPAIGN_REQUEST_KIND = 10, DERIVE_CAMPAIGN_RESPONSE_KIND = 11, DeriveCampaign):
        DeriveCampaignRequest => DeriveCampaignResponse, |f, _| f.validate_for_derive_campaign();
    WatchCampaignRpc (WATCH_CAMPAIGN_REQUEST_KIND = 12, WATCH_CAMPAIGN_RESPONSE_KIND = 13, WatchCampaign):
        WatchCampaignRequest => WatchCampaignResponse, |f, _| f.validate_for_watch_campaign();
    QueryCampaignGraphRpc (QUERY_CAMPAIGN_GRAPH_REQUEST_KIND = 14, QUERY_CAMPAIGN_GRAPH_RESPONSE_KIND = 15, QueryCampaignGraph):
        QueryCampaignGraphRequest => QueryCampaignGraphResponse, |f, r| f.validate_for_query_campaign_graph(r.snapshot());
    GetCampaignSnapshotRpc (GET_CAMPAIGN_SNAPSHOT_REQUEST_KIND = 16, GET_CAMPAIGN_SNAPSHOT_RESPONSE_KIND = 17, GetCampaignSnapshot):
        GetCampaignSnapshotRequest => GetCampaignSnapshotResponse, |f, _| f.validate_for_get_campaign();
    GetCampaignGraphObjectRpc (GET_CAMPAIGN_GRAPH_OBJECT_REQUEST_KIND = 18, GET_CAMPAIGN_GRAPH_OBJECT_RESPONSE_KIND = 19, GetCampaignGraphObject):
        GetCampaignGraphObjectRequest => GetCampaignGraphObjectResponse, |f, r| f.validate_for_get_campaign_graph_object(r.snapshot());
    QueryCampaignChoicesRpc (QUERY_CAMPAIGN_CHOICES_REQUEST_KIND = 20, QUERY_CAMPAIGN_CHOICES_RESPONSE_KIND = 21, QueryCampaignChoices):
        QueryCampaignChoicesRequest => QueryCampaignChoicesResponse, |f, r| f.validate_for_query_campaign_choices(r.snapshot());
    GetCampaignChoiceObjectRpc (GET_CAMPAIGN_CHOICE_OBJECT_REQUEST_KIND = 22, GET_CAMPAIGN_CHOICE_OBJECT_RESPONSE_KIND = 23, GetCampaignChoiceObject):
        GetCampaignChoiceObjectRequest => GetCampaignChoiceObjectResponse, |f, r| f.validate_for_get_campaign_choice_object(r.snapshot());
    QueryCampaignFrontierRpc (QUERY_CAMPAIGN_FRONTIER_REQUEST_KIND = 24, QUERY_CAMPAIGN_FRONTIER_RESPONSE_KIND = 25, QueryCampaignFrontier):
        QueryCampaignFrontierRequest => QueryCampaignFrontierResponse, |f, r| f.validate_for_query_campaign_frontier(r.snapshot());
    GetCampaignFrontierObjectRpc (GET_CAMPAIGN_FRONTIER_OBJECT_REQUEST_KIND = 26, GET_CAMPAIGN_FRONTIER_OBJECT_RESPONSE_KIND = 27, GetCampaignFrontierObject):
        GetCampaignFrontierObjectRequest => GetCampaignFrontierObjectResponse, |f, r| f.validate_for_get_campaign_frontier_object(r.snapshot());
    PinCampaignRpc (PIN_CAMPAIGN_REQUEST_KIND = 28, PIN_CAMPAIGN_RESPONSE_KIND = 29, PinCampaign):
        PinCampaignRequest => PinCampaignResponse, |f, r| f.validate_for_pin_campaign(r.command().expected_snapshot);
    QueryCampaignFindingsRpc (QUERY_CAMPAIGN_FINDINGS_REQUEST_KIND = 30, QUERY_CAMPAIGN_FINDINGS_RESPONSE_KIND = 31, QueryCampaignFindings):
        QueryCampaignFindingsRequest => QueryCampaignFindingsResponse, |f, r| f.validate_for_query_campaign_findings(r.snapshot());
    GetCampaignFindingObjectRpc (GET_CAMPAIGN_FINDING_OBJECT_REQUEST_KIND = 32, GET_CAMPAIGN_FINDING_OBJECT_RESPONSE_KIND = 33, GetCampaignFindingObject):
        GetCampaignFindingObjectRequest => GetCampaignFindingObjectResponse, |f, r| f.validate_for_get_campaign_finding_object(r.snapshot());
    ExplainCampaignAttemptRpc (EXPLAIN_CAMPAIGN_ATTEMPT_REQUEST_KIND = 34, EXPLAIN_CAMPAIGN_ATTEMPT_RESPONSE_KIND = 35, ExplainCampaignAttempt):
        ExplainCampaignAttemptRequest => ExplainCampaignAttemptResponse, |f, r| f.validate_for_explain_campaign_attempt(r.snapshot());
    GetCampaignPlannerRankingsRpc (GET_CAMPAIGN_PLANNER_RANKINGS_REQUEST_KIND = 36, GET_CAMPAIGN_PLANNER_RANKINGS_RESPONSE_KIND = 37, GetCampaignPlannerRankings):
        GetCampaignPlannerRankingsRequest => GetCampaignPlannerRankingsResponse, |f, r| f.validate_for_get_campaign_planner_rankings(r.snapshot());
    ListCampaignsRpc (LIST_CAMPAIGNS_REQUEST_KIND = 38, LIST_CAMPAIGNS_RESPONSE_KIND = 39, ListCampaigns):
        ListCampaignsRequest => ListCampaignsResponse, |f, _| f.validate_for_list_campaigns();
    GetCampaignStatusRpc (GET_CAMPAIGN_STATUS_REQUEST_KIND = 42, GET_CAMPAIGN_STATUS_RESPONSE_KIND = 43, GetCampaignStatus):
        GetCampaignStatusRequest => GetCampaignStatusResponse, |f, r| f.validate_for_get_campaign_status(r.snapshot());
    SubmitDiscoveryRequestRpc (SUBMIT_DISCOVERY_REQUEST_KIND = 44, SUBMIT_DISCOVERY_RESPONSE_KIND = 45, SubmitDiscoveryRequest):
        SubmitCampaignDiscoveryRequest => SubmitCampaignDiscoveryResponse, |f, r| f.validate_for_submit_discovery_request(r.command().expected_snapshot);
    QueryCampaignFindingOccurrencesRpc (QUERY_CAMPAIGN_FINDING_OCCURRENCES_REQUEST_KIND = 46, QUERY_CAMPAIGN_FINDING_OCCURRENCES_RESPONSE_KIND = 47, QueryCampaignFindingOccurrences):
        QueryCampaignFindingOccurrencesRequest => QueryCampaignFindingOccurrencesResponse, |f, r| f.validate_for_query_campaign_finding_occurrences(r.snapshot());
    GetCampaignFindingOccurrenceObjectRpc (GET_CAMPAIGN_FINDING_OCCURRENCE_OBJECT_REQUEST_KIND = 48, GET_CAMPAIGN_FINDING_OCCURRENCE_OBJECT_RESPONSE_KIND = 49, GetCampaignFindingOccurrenceObject):
        GetCampaignFindingOccurrenceObjectRequest => GetCampaignFindingOccurrenceObjectResponse, |f, r| f.validate_for_get_campaign_finding_occurrence_object(r.snapshot());
    QueryCampaignReportRpc (QUERY_CAMPAIGN_REPORT_REQUEST_KIND = 50, QUERY_CAMPAIGN_REPORT_RESPONSE_KIND = 51, QueryCampaignReport):
        QueryCampaignReportRequest => QueryCampaignReportResponse, |f, r| f.validate_for_query_campaign_report(r.snapshot());
    GetCampaignFindingTriageReplaySegmentRpc (GET_CAMPAIGN_FINDING_TRIAGE_REPLAY_SEGMENT_REQUEST_KIND = 52, GET_CAMPAIGN_FINDING_TRIAGE_REPLAY_SEGMENT_RESPONSE_KIND = 53, GetCampaignFindingTriageReplaySegment):
        GetCampaignFindingTriageReplaySegmentRequest => GetCampaignFindingTriageReplaySegmentResponse, |f, r| f.validate_for_get_campaign_finding_triage_replay_segment(r.snapshot());
    GetCampaignTraceChunkRpc (GET_CAMPAIGN_TRACE_CHUNK_REQUEST_KIND = 56, GET_CAMPAIGN_TRACE_CHUNK_RESPONSE_KIND = 57, GetCampaignTraceChunk):
        GetCampaignTraceChunkRequest => GetCampaignTraceChunkResponse, |f, r| f.validate_for_get_campaign_trace_chunk(r.snapshot());
    QueryCampaignRequestAttemptsRpc (QUERY_CAMPAIGN_REQUEST_ATTEMPTS_REQUEST_KIND = 58, QUERY_CAMPAIGN_REQUEST_ATTEMPTS_RESPONSE_KIND = 59, QueryCampaignRequestAttempts):
        QueryCampaignRequestAttemptsRequest => QueryCampaignRequestAttemptsResponse, |f, r| f.validate_for_query_campaign_request_attempts(r.snapshot());
    CampaignSavepointRpc (CAMPAIGN_SAVEPOINT_REQUEST_KIND = 60, CAMPAIGN_SAVEPOINT_RESPONSE_KIND = 61, CampaignSavepoint):
        CampaignSavepointRequest => CampaignSavepointResponse, |f, r| f.validate_for_query_campaign_graph(r.snapshot());
}

#[cfg(test)]
mod tests;
