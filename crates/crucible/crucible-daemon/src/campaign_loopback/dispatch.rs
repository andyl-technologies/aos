//! Peer authorization adapters and server-side loopback campaign RPC dispatch.

#[cfg(test)]
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::time::Duration;

use crucible_campaign::{
    CampaignAuthorizationError, CampaignCodecError, CampaignFindingOccurrenceService, CampaignHash,
    CampaignName, CampaignPrincipal, CampaignPrincipalAuthorizer, CampaignService,
    CampaignServiceErrorResponse, CampaignServiceFailure, CampaignServiceFailureSource,
    CampaignServiceOperation,
};

use crate::campaign_diagnostics::route_campaign_service_diagnostic;
use crate::{
    AttachCampaignRuntimeRequest, AttachCampaignRuntimeResponse, CampaignDebugControlService,
    CampaignRuntimeControlService, CampaignServiceDiagnostic, CampaignServiceDiagnosticSink,
    OpenCampaignDebugSessionRequest, OpenCampaignDebugSessionResponse,
};

use super::transport::{configure_stream, read_frame_any, write_frame};
use super::*;

/// Authenticated Linux credentials for one connected Unix-stream peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UnixPeerCampaignCredentials {
    pub(super) process_id: i32,
    pub(super) user_id: u32,
    pub(super) group_id: u32,
}

impl UnixPeerCampaignCredentials {
    #[cfg(test)]
    pub(crate) const fn for_test(process_id: i32, user_id: u32, group_id: u32) -> Self {
        Self {
            process_id,
            user_id,
            group_id,
        }
    }

    /// Returns the peer process ID captured by `SO_PEERCRED`.
    #[must_use]
    pub const fn process_id(self) -> i32 {
        self.process_id
    }

    /// Returns the peer effective user ID captured by `SO_PEERCRED`.
    #[must_use]
    pub const fn user_id(self) -> u32 {
        self.user_id
    }

    /// Returns the peer effective group ID captured by `SO_PEERCRED`.
    #[must_use]
    pub const fn group_id(self) -> u32 {
        self.group_id
    }
}

/// Resolves authenticated Unix peer credentials to one campaign principal.
///
/// The resolver is an operational identity-policy seam. Its output never
/// enters immutable campaign state, but every request on the connection must
/// claim the exact resolved principal. Production resolvers must be bounded,
/// nonblocking lookups over immutable local policy; external identity I/O does
/// not belong inside a connection worker.
pub trait UnixPeerCampaignPrincipalResolver {
    /// Resolves one kernel-authenticated peer identity.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignAuthorizationError`] when the peer is denied or the
    /// identity policy cannot make a definitive decision.
    fn resolve_campaign_principal(
        &self,
        credentials: UnixPeerCampaignCredentials,
    ) -> Result<CampaignPrincipal, CampaignAuthorizationError>;
}

impl<F> UnixPeerCampaignPrincipalResolver for F
where
    F: Fn(UnixPeerCampaignCredentials) -> Result<CampaignPrincipal, CampaignAuthorizationError>,
{
    fn resolve_campaign_principal(
        &self,
        credentials: UnixPeerCampaignCredentials,
    ) -> Result<CampaignPrincipal, CampaignAuthorizationError> {
        self(credentials)
    }
}

pub(super) struct PeerBoundCampaignAuthorizer<'a, A: ?Sized> {
    pub(super) principal: CampaignPrincipal,
    pub(super) inner: &'a A,
}

impl<A> CampaignPrincipalAuthorizer for PeerBoundCampaignAuthorizer<'_, A>
where
    A: CampaignPrincipalAuthorizer + ?Sized,
{
    fn authorize_all_campaigns(
        &self,
        principal: &CampaignPrincipal,
        operation: CampaignServiceOperation,
        request_digest: CampaignHash,
    ) -> Result<(), CampaignAuthorizationError> {
        if principal != &self.principal {
            return Err(CampaignAuthorizationError::Unauthorized);
        }
        self.inner
            .authorize_all_campaigns(principal, operation, request_digest)
    }

    fn authorize(
        &self,
        principal: &CampaignPrincipal,
        operation: CampaignServiceOperation,
        campaign: &CampaignName,
        request_digest: CampaignHash,
    ) -> Result<(), CampaignAuthorizationError> {
        if principal != &self.principal {
            return Err(CampaignAuthorizationError::Unauthorized);
        }
        self.inner
            .authorize(principal, operation, campaign, request_digest)
    }
}

pub(super) trait RuntimeControlDispatch {
    fn attach_campaign_runtime(
        &self,
        request: &AttachCampaignRuntimeRequest,
    ) -> Result<AttachCampaignRuntimeResponse, CampaignServiceFailure>;
}

pub(super) trait DebugControlDispatch {
    fn open_campaign_debug_session(
        &self,
        request: &OpenCampaignDebugSessionRequest,
        finding: GetCampaignFindingObjectResponse,
    ) -> Result<OpenCampaignDebugSessionResponse, CampaignServiceFailure>;
}

pub(super) struct AuthorizedDebugControlDispatch<'a, A: ?Sized> {
    pub(super) principal: &'a CampaignPrincipal,
    pub(super) authorizer: &'a A,
    pub(super) service: Option<&'a dyn CampaignDebugControlService>,
}

impl<A> DebugControlDispatch for AuthorizedDebugControlDispatch<'_, A>
where
    A: CampaignPrincipalAuthorizer + ?Sized,
{
    fn open_campaign_debug_session(
        &self,
        request: &OpenCampaignDebugSessionRequest,
        finding: GetCampaignFindingObjectResponse,
    ) -> Result<OpenCampaignDebugSessionResponse, CampaignServiceFailure> {
        if request.principal() != self.principal {
            return Err(CampaignServiceFailure::Unauthorized);
        }
        self.authorizer
            .authorize(
                request.principal(),
                CampaignServiceOperation::DebugCampaign,
                request.campaign(),
                request.request_digest(),
            )
            .map_err(|error| match error {
                CampaignAuthorizationError::Unauthorized => CampaignServiceFailure::Unauthorized,
                CampaignAuthorizationError::Unavailable => {
                    CampaignServiceFailure::AuthorizationUnavailable
                }
            })?;
        self.service
            .ok_or(CampaignServiceFailure::Unavailable)?
            .open_campaign_debug_session(request, finding)
    }
}

pub(super) struct AuthorizedRuntimeControlDispatch<'a, A: ?Sized> {
    pub(super) principal: &'a CampaignPrincipal,
    pub(super) authorizer: &'a A,
    pub(super) service: Option<&'a dyn CampaignRuntimeControlService>,
}

impl<A> RuntimeControlDispatch for AuthorizedRuntimeControlDispatch<'_, A>
where
    A: CampaignPrincipalAuthorizer + ?Sized,
{
    fn attach_campaign_runtime(
        &self,
        request: &AttachCampaignRuntimeRequest,
    ) -> Result<AttachCampaignRuntimeResponse, CampaignServiceFailure> {
        if request.principal() != self.principal {
            return Err(CampaignServiceFailure::Unauthorized);
        }
        self.authorizer
            .authorize(
                request.principal(),
                CampaignServiceOperation::AttachCampaignRuntime,
                request.campaign(),
                request.request_digest(),
            )
            .map_err(|error| match error {
                CampaignAuthorizationError::Unauthorized => CampaignServiceFailure::Unauthorized,
                CampaignAuthorizationError::Unavailable => {
                    CampaignServiceFailure::AuthorizationUnavailable
                }
            })?;
        self.service
            .ok_or(CampaignServiceFailure::Unavailable)?
            .attach_campaign_runtime(request)
    }
}

#[cfg(test)]
pub(super) fn serve_loopback_campaign_once<S>(
    stream: &mut UnixStream,
    service: &S,
) -> Result<(), LoopbackCampaignServerError>
where
    S: CampaignService + CampaignFindingOccurrenceService,
    S::Error: CampaignServiceFailureSource,
{
    serve_loopback_campaign_once_with_timeouts(stream, service, LoopbackCampaignTimeouts::default())
}

#[cfg(test)]
pub(super) fn serve_loopback_campaign_once_with_timeouts<S>(
    stream: &mut UnixStream,
    service: &S,
    timeouts: LoopbackCampaignTimeouts,
) -> Result<(), LoopbackCampaignServerError>
where
    S: CampaignService + CampaignFindingOccurrenceService,
    S::Error: CampaignServiceFailureSource,
{
    let result =
        serve_loopback_campaign_inner_with_controls(stream, service, None, None, None, timeouts);
    if result.is_err() {
        let _ = stream.shutdown(Shutdown::Both);
    }
    result
}

fn dispatch_rpc<R, Err>(
    stream: &mut UnixStream,
    body: &[u8],
    write_timeout: Duration,
    invoke: impl FnOnce(&R::Request) -> Result<R::Response, Err>,
) -> Result<(u8, Vec<u8>), LoopbackCampaignServerError>
where
    R: CampaignLoopbackRpc,
    Err: CampaignServiceFailureSource,
{
    let request = R::decode_request(body)?;
    let digest = R::request_digest(&request);
    match invoke(&request) {
        Ok(response) => {
            if let Err(error) = R::validate_response(&response, &request) {
                return reject_invalid_service_response(stream, digest, error, write_timeout);
            }
            Ok((R::RESPONSE_KIND, R::encode_response(&response)))
        }
        Err(error) => {
            let failure = error.campaign_service_failure();
            if let Err(error) = R::validate_failure(failure, &request) {
                return reject_invalid_service_response(stream, digest, error, write_timeout);
            }
            service_error_response(digest, &failure)
        }
    }
}

pub(super) fn serve_loopback_campaign_inner_with_controls<S>(
    stream: &mut UnixStream,
    service: &S,
    runtime_control: Option<&dyn RuntimeControlDispatch>,
    debug_control: Option<&dyn DebugControlDispatch>,
    diagnostics: Option<&dyn CampaignServiceDiagnosticSink>,
    timeouts: LoopbackCampaignTimeouts,
) -> Result<(), LoopbackCampaignServerError>
where
    S: CampaignService + CampaignFindingOccurrenceService,
    S::Error: CampaignServiceFailureSource,
{
    configure_stream(stream, timeouts)?;
    let (kind, body) = read_frame_any(stream, timeouts.read())?;
    let write_timeout = timeouts.write();

    macro_rules! dispatch {
        ($rpc:ty, $method:ident) => {
            dispatch_rpc::<$rpc, _>(stream, &body, write_timeout, |r| service.$method(r))?
        };
    }

    let (response_kind, response) = match kind {
        OPEN_CAMPAIGN_DEBUG_SESSION_REQUEST_KIND => {
            let request = OpenCampaignDebugSessionRequest::from_canonical_bytes(&body)?;
            let debug_control =
                debug_control.ok_or(LoopbackCampaignProtocolError::InvalidFrame {
                    reason: "debug-control-unavailable",
                })?;
            let finding_request = GetCampaignFindingObjectRequest::new(
                request.principal().clone(),
                request.campaign().clone(),
                request.snapshot(),
                request.finding(),
                crucible_campaign::CampaignFindingObjectKind::Reproduction,
            )?;
            match service.get_campaign_finding_object(&finding_request) {
                Ok(finding) => {
                    finding.validate_for(&finding_request)?;
                    match debug_control.open_campaign_debug_session(&request, finding) {
                        Ok(response) => {
                            response.validate_for(&request)?;
                            (
                                OPEN_CAMPAIGN_DEBUG_SESSION_RESPONSE_KIND,
                                response.canonical_bytes(),
                            )
                        }
                        Err(failure) => {
                            failure.validate_for_debug_campaign()?;
                            service_error_response(request.request_digest(), &failure)?
                        }
                    }
                }
                Err(error) => {
                    let failure = error.campaign_service_failure();
                    failure.validate_for_get_campaign_finding_object(request.snapshot())?;
                    service_error_response(request.request_digest(), &failure)?
                }
            }
        }
        ATTACH_CAMPAIGN_RUNTIME_REQUEST_KIND => {
            let request = AttachCampaignRuntimeRequest::from_canonical_bytes(&body)?;
            let runtime_control =
                runtime_control.ok_or(LoopbackCampaignProtocolError::InvalidFrame {
                    reason: "runtime-control-unavailable",
                })?;
            match runtime_control.attach_campaign_runtime(&request) {
                Ok(response) => {
                    if response.validate_for(&request).is_err() {
                        return reject_invalid_service_response(
                            stream,
                            request.request_digest(),
                            CampaignCodecError::InvalidValue {
                                reason: "runtime attachment response basis mismatch",
                            },
                            write_timeout,
                        );
                    }
                    (
                        ATTACH_CAMPAIGN_RUNTIME_RESPONSE_KIND,
                        response.canonical_bytes(),
                    )
                }
                Err(failure) => {
                    if let Err(error) = failure.validate_for_attach_campaign_runtime() {
                        return reject_invalid_service_response(
                            stream,
                            request.request_digest(),
                            error,
                            write_timeout,
                        );
                    }
                    service_error_response(request.request_digest(), &failure)?
                }
            }
        }
        LIST_CAMPAIGNS_REQUEST_KIND => dispatch!(ListCampaignsRpc, list_campaigns),
        CREATE_CAMPAIGN_REQUEST_KIND => dispatch!(CreateCampaignRpc, create_campaign),
        DERIVE_CAMPAIGN_REQUEST_KIND => dispatch!(DeriveCampaignRpc, derive_campaign),
        GET_CAMPAIGN_REQUEST_KIND => dispatch!(GetCampaignRpc, get_campaign),
        GET_CAMPAIGN_STATUS_REQUEST_KIND => dispatch!(GetCampaignStatusRpc, get_campaign_status),
        QUERY_CAMPAIGN_REPORT_REQUEST_KIND => {
            dispatch!(QueryCampaignReportRpc, query_campaign_report)
        }
        GET_CAMPAIGN_SNAPSHOT_REQUEST_KIND => {
            dispatch!(GetCampaignSnapshotRpc, get_campaign_snapshot)
        }
        WATCH_CAMPAIGN_REQUEST_KIND => dispatch!(WatchCampaignRpc, watch_campaign),
        QUERY_CAMPAIGN_GRAPH_REQUEST_KIND => dispatch!(QueryCampaignGraphRpc, query_campaign_graph),
        QUERY_CAMPAIGN_FINDINGS_REQUEST_KIND => {
            dispatch!(QueryCampaignFindingsRpc, query_campaign_findings)
        }
        QUERY_CAMPAIGN_FINDING_OCCURRENCES_REQUEST_KIND => dispatch!(
            QueryCampaignFindingOccurrencesRpc,
            query_campaign_finding_occurrences
        ),
        GET_CAMPAIGN_FINDING_OCCURRENCE_OBJECT_REQUEST_KIND => dispatch!(
            GetCampaignFindingOccurrenceObjectRpc,
            get_campaign_finding_occurrence_object
        ),
        GET_CAMPAIGN_FINDING_TRIAGE_REPLAY_SEGMENT_REQUEST_KIND => dispatch!(
            GetCampaignFindingTriageReplaySegmentRpc,
            get_campaign_finding_triage_replay_segment
        ),
        GET_CAMPAIGN_FINDING_OBJECT_REQUEST_KIND => {
            dispatch!(GetCampaignFindingObjectRpc, get_campaign_finding_object)
        }
        EXPLAIN_CAMPAIGN_ATTEMPT_REQUEST_KIND => {
            dispatch!(ExplainCampaignAttemptRpc, explain_campaign_attempt)
        }
        CAMPAIGN_SAVEPOINT_REQUEST_KIND => dispatch!(CampaignSavepointRpc, campaign_savepoint),
        GET_CAMPAIGN_TRACE_CHUNK_REQUEST_KIND => {
            dispatch!(GetCampaignTraceChunkRpc, get_campaign_trace_chunk)
        }
        GET_CAMPAIGN_PLANNER_RANKINGS_REQUEST_KIND => {
            dispatch!(GetCampaignPlannerRankingsRpc, get_campaign_planner_rankings)
        }
        GET_CAMPAIGN_GRAPH_OBJECT_REQUEST_KIND => {
            dispatch!(GetCampaignGraphObjectRpc, get_campaign_graph_object)
        }
        QUERY_CAMPAIGN_CHOICES_REQUEST_KIND => {
            dispatch!(QueryCampaignChoicesRpc, query_campaign_choices)
        }
        QUERY_CAMPAIGN_REQUEST_ATTEMPTS_REQUEST_KIND => dispatch!(
            QueryCampaignRequestAttemptsRpc,
            query_campaign_request_attempts
        ),
        QUERY_CAMPAIGN_FRONTIER_REQUEST_KIND => {
            dispatch!(QueryCampaignFrontierRpc, query_campaign_frontier)
        }
        GET_CAMPAIGN_FRONTIER_OBJECT_REQUEST_KIND => {
            dispatch!(GetCampaignFrontierObjectRpc, get_campaign_frontier_object)
        }
        GET_CAMPAIGN_CHOICE_OBJECT_REQUEST_KIND => {
            dispatch!(GetCampaignChoiceObjectRpc, get_campaign_choice_object)
        }
        APPLY_COMMAND_REQUEST_KIND => dispatch!(ApplyCampaignCommandRpc, apply_campaign_command),
        PIN_CAMPAIGN_REQUEST_KIND => dispatch!(PinCampaignRpc, pin_campaign),
        SUBMIT_DISCOVERY_REQUEST_KIND => {
            dispatch!(SubmitDiscoveryRequestRpc, submit_discovery_request)
        }
        SUBMIT_BRANCH_REQUEST_KIND => dispatch!(SubmitBranchRequestRpc, submit_branch_request),
        _ => {
            return Err(LoopbackCampaignProtocolError::InvalidFrame {
                reason: "unknown-campaign-service-request-kind",
            }
            .into());
        }
    };
    if response_kind == SERVICE_ERROR_RESPONSE_KIND {
        let error = CampaignServiceErrorResponse::from_canonical_bytes(&response)?;
        let operation = campaign_operation_for_request_kind(kind).ok_or(
            LoopbackCampaignProtocolError::InvalidFrame {
                reason: "unroutable-campaign-service-error",
            },
        )?;
        if let Some(sink) = diagnostics {
            route_campaign_service_diagnostic(
                Some(sink),
                CampaignServiceDiagnostic::RequestFailure {
                    operation,
                    request_digest: error.request_digest(),
                    failure: error.failure(),
                },
            );
        }
    }
    write_frame(stream, response_kind, &response, write_timeout)?;
    Ok(())
}

fn service_error_response(
    request_digest: CampaignHash,
    error: &impl CampaignServiceFailureSource,
) -> Result<(u8, Vec<u8>), LoopbackCampaignServerError> {
    let response =
        CampaignServiceErrorResponse::new(request_digest, error.campaign_service_failure())?;
    Ok((SERVICE_ERROR_RESPONSE_KIND, response.canonical_bytes()))
}

fn reject_invalid_service_response<T>(
    stream: &mut UnixStream,
    request_digest: CampaignHash,
    source: CampaignCodecError,
    write_timeout: Duration,
) -> Result<T, LoopbackCampaignServerError> {
    let response = CampaignServiceErrorResponse::new(
        request_digest,
        CampaignServiceFailure::ProtocolViolation,
    )?;
    write_frame(
        stream,
        SERVICE_ERROR_RESPONSE_KIND,
        &response.canonical_bytes(),
        write_timeout,
    )?;
    Err(source.into())
}
