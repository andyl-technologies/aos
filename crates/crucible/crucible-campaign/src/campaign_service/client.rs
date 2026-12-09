//! Checked client wrapper over any `CampaignService` transport.

use super::*;

/// Failure from the checked campaign-service client.
#[derive(Debug, Error)]
pub enum CampaignClientError {
    /// The service returned a stable semantic or operational failure.
    #[error(transparent)]
    Service(#[from] CampaignServiceFailure),
}

/// Checked direct/RPC client that enforces exact response binding.
pub struct CampaignClient<S> {
    service: S,
}

impl<S> CampaignClient<S>
where
    S: CampaignService,
    S::Error: CampaignServiceFailureSource,
{
    /// Creates a checked client over one service adapter.
    #[must_use]
    pub const fn new(service: S) -> Self {
        Self { service }
    }

    fn checked_call<Resp>(
        result: Result<Resp, S::Error>,
        validate_failure: impl FnOnce(CampaignServiceFailure) -> Result<(), CampaignCodecError>,
        validate_response: impl FnOnce(&Resp) -> Result<(), CampaignCodecError>,
    ) -> Result<Resp, CampaignClientError> {
        let response = match result {
            Ok(response) => response,
            Err(error) => {
                let failure = error.campaign_service_failure();
                validate_failure(failure).map_err(|_| CampaignServiceFailure::ProtocolViolation)?;
                return Err(failure.into());
            }
        };
        validate_response(&response).map_err(|_| CampaignServiceFailure::ProtocolViolation)?;
        Ok(response)
    }

    /// Lists campaigns and validates exact response, order, cursor, and bounds.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignClientError`] when the service fails or answers a
    /// different or malformed catalog request.
    pub fn list_campaigns(
        &self,
        request: &ListCampaignsRequest,
    ) -> Result<ListCampaignsResponse, CampaignClientError> {
        Self::checked_call(
            self.service.list_campaigns(request),
            CampaignServiceFailure::validate_for_list_campaigns,
            |response| response.validate_for(request),
        )
    }

    /// Creates one campaign and validates exact response binding.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignClientError`] when the service fails or answers a
    /// different request.
    pub fn create_campaign(
        &self,
        request: &CreateCampaignRequest,
    ) -> Result<CreateCampaignResponse, CampaignClientError> {
        Self::checked_call(
            self.service.create_campaign(request),
            CampaignServiceFailure::validate_for_create_campaign,
            |response| response.validate_for(request),
        )
    }

    /// Derives one campaign and validates exact response binding.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignClientError`] when the service fails or answers a
    /// different request.
    pub fn derive_campaign(
        &self,
        request: &DeriveCampaignRequest,
    ) -> Result<DeriveCampaignResponse, CampaignClientError> {
        Self::checked_call(
            self.service.derive_campaign(request),
            CampaignServiceFailure::validate_for_derive_campaign,
            |response| response.validate_for(request),
        )
    }

    /// Gets one campaign and validates exact response binding.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignClientError`] when the service fails or answers a
    /// different request.
    pub fn get_campaign(
        &self,
        request: &GetCampaignRequest,
    ) -> Result<GetCampaignResponse, CampaignClientError> {
        Self::checked_call(
            self.service.get_campaign(request),
            CampaignServiceFailure::validate_for_get_campaign,
            |response| response.validate_for(request),
        )
    }

    /// Gets one exact campaign status projection and validates response binding.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignClientError`] when the service fails or answers a
    /// different request or snapshot.
    pub fn get_campaign_status(
        &self,
        request: &GetCampaignStatusRequest,
    ) -> Result<GetCampaignStatusResponse, CampaignClientError> {
        Self::checked_call(
            self.service.get_campaign_status(request),
            |failure| failure.validate_for_get_campaign_status(request.snapshot()),
            |response| response.validate_for(request),
        )
    }

    /// Gets one exact campaign report page and validates response binding.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignClientError`] when the service fails or answers a
    /// different request, snapshot, endpoint page, or cursor relation.
    pub fn query_campaign_report(
        &self,
        request: &QueryCampaignReportRequest,
    ) -> Result<QueryCampaignReportResponse, CampaignClientError> {
        Self::checked_call(
            self.service.query_campaign_report(request),
            |failure| failure.validate_for_query_campaign_report(request.snapshot()),
            |response| response.validate_for(request),
        )
    }

    /// Loads one exact named-history snapshot and validates response binding.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignClientError`] when the service fails or answers a
    /// different request or snapshot identity.
    pub fn get_campaign_snapshot(
        &self,
        request: &GetCampaignSnapshotRequest,
    ) -> Result<GetCampaignSnapshotResponse, CampaignClientError> {
        Self::checked_call(
            self.service.get_campaign_snapshot(request),
            CampaignServiceFailure::validate_for_get_campaign,
            |response| response.validate_for(request),
        )
    }

    /// Watches one campaign through a coalesced snapshot cursor and validates
    /// exact response binding.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignClientError`] when the service fails or answers a
    /// different request or cursor relation.
    pub fn watch_campaign(
        &self,
        request: &WatchCampaignRequest,
    ) -> Result<WatchCampaignResponse, CampaignClientError> {
        Self::checked_call(
            self.service.watch_campaign(request),
            CampaignServiceFailure::validate_for_watch_campaign,
            |response| response.validate_for(request),
        )
    }

    /// Queries one snapshot-bound graph page and validates exact response binding.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignClientError`] when the service fails or answers a
    /// different request, snapshot, page, or cursor relation.
    pub fn query_campaign_graph(
        &self,
        request: &QueryCampaignGraphRequest,
    ) -> Result<QueryCampaignGraphResponse, CampaignClientError> {
        Self::checked_call(
            self.service.query_campaign_graph(request),
            |failure| failure.validate_for_query_campaign_graph(request.snapshot()),
            |response| response.validate_for(request),
        )
    }

    /// Gets one proof-bearing planner-ranking page and validates exact binding.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignClientError`] when the service fails or answers a
    /// different request, snapshot, planner step, retained request, or proof.
    pub fn get_campaign_planner_rankings(
        &self,
        request: &GetCampaignPlannerRankingsRequest,
    ) -> Result<GetCampaignPlannerRankingsResponse, CampaignClientError> {
        Self::checked_call(
            self.service.get_campaign_planner_rankings(request),
            |failure| failure.validate_for_get_campaign_planner_rankings(request.snapshot()),
            |response| response.validate_for(request),
        )
    }

    /// Gets one snapshot-bound graph object and validates its membership proof.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignClientError`] when the service fails or answers a
    /// different request, snapshot, graph key, object, or proof.
    pub fn get_campaign_graph_object(
        &self,
        request: &GetCampaignGraphObjectRequest,
    ) -> Result<GetCampaignGraphObjectResponse, CampaignClientError> {
        Self::checked_call(
            self.service.get_campaign_graph_object(request),
            |failure| failure.validate_for_get_campaign_graph_object(request.snapshot()),
            |response| response.validate_for(request),
        )
    }

    /// Queries one snapshot-bound choice page and validates both Merkle proofs.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignClientError`] when the service fails or answers a
    /// different request, snapshot, nested index, page, or cursor relation.
    pub fn query_campaign_choices(
        &self,
        request: &QueryCampaignChoicesRequest,
    ) -> Result<QueryCampaignChoicesResponse, CampaignClientError> {
        Self::checked_call(
            self.service.query_campaign_choices(request),
            |failure| failure.validate_for_query_campaign_choices(request.snapshot()),
            |response| response.validate_for(request),
        )
    }

    /// Queries one request-local attempt page and validates both Merkle proofs.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignClientError`] when the service fails or answers a
    /// different request, snapshot, nested index, page, or cursor relation.
    pub fn query_campaign_request_attempts(
        &self,
        request: &QueryCampaignRequestAttemptsRequest,
    ) -> Result<QueryCampaignRequestAttemptsResponse, CampaignClientError> {
        Self::checked_call(
            self.service.query_campaign_request_attempts(request),
            |failure| failure.validate_for_query_campaign_request_attempts(request.snapshot()),
            |response| response.validate_for(request),
        )
    }

    /// Queries one snapshot-bound frontier page and validates both Merkle proofs.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignClientError`] when the service fails or answers a
    /// different request, snapshot, nested index, projection page, or cursor.
    pub fn query_campaign_frontier(
        &self,
        request: &QueryCampaignFrontierRequest,
    ) -> Result<QueryCampaignFrontierResponse, CampaignClientError> {
        Self::checked_call(
            self.service.query_campaign_frontier(request),
            |failure| failure.validate_for_query_campaign_frontier(request.snapshot()),
            |response| response.validate_for(request),
        )
    }

    /// Queries one snapshot-bound finding page and validates its Merkle proof.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignClientError`] when the service fails or answers a
    /// different request, snapshot, finding page, or cursor relation.
    pub fn query_campaign_findings(
        &self,
        request: &QueryCampaignFindingsRequest,
    ) -> Result<QueryCampaignFindingsResponse, CampaignClientError> {
        Self::checked_call(
            self.service.query_campaign_findings(request),
            |failure| failure.validate_for_query_campaign_findings(request.snapshot()),
            |response| response.validate_for(request),
        )
    }

    /// Queries one finding's candidate occurrences and validates both Merkle proofs.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignClientError`] when the service fails or answers a
    /// different request, snapshot, finding, occurrence page, or cursor relation.
    pub fn query_campaign_finding_occurrences(
        &self,
        request: &QueryCampaignFindingOccurrencesRequest,
    ) -> Result<QueryCampaignFindingOccurrencesResponse, CampaignClientError>
    where
        S: CampaignFindingOccurrenceService,
    {
        Self::checked_call(
            self.service.query_campaign_finding_occurrences(request),
            |failure| failure.validate_for_query_campaign_finding_occurrences(request.snapshot()),
            |response| response.validate_for(request),
        )
    }

    /// Reads one retained candidate dependency and validates both Merkle proofs.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignClientError`] when the service fails or answers a
    /// different request, snapshot, finding, bundle, dependency kind, or body.
    pub fn get_campaign_finding_occurrence_object(
        &self,
        request: &GetCampaignFindingOccurrenceObjectRequest,
    ) -> Result<GetCampaignFindingOccurrenceObjectResponse, CampaignClientError>
    where
        S: CampaignFindingOccurrenceService,
    {
        Self::checked_call(
            self.service.get_campaign_finding_occurrence_object(request),
            |failure| {
                failure.validate_for_get_campaign_finding_occurrence_object(request.snapshot())
            },
            |response| response.validate_for(request),
        )
    }

    /// Reads one candidate triage-replay storage segment and validates its basis.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignClientError`] when the service fails or answers a
    /// different snapshot, finding, bundle, role, storage object, or segment.
    pub fn get_campaign_finding_triage_replay_segment(
        &self,
        request: &GetCampaignFindingTriageReplaySegmentRequest,
    ) -> Result<GetCampaignFindingTriageReplaySegmentResponse, CampaignClientError>
    where
        S: CampaignFindingOccurrenceService,
    {
        Self::checked_call(
            self.service
                .get_campaign_finding_triage_replay_segment(request),
            |failure| {
                failure.validate_for_get_campaign_finding_triage_replay_segment(request.snapshot())
            },
            |response| response.validate_for(request),
        )
    }

    /// Reads one finding dependency and validates its exact Merkle membership.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignClientError`] when the service fails or answers a
    /// different request, snapshot, finding, dependency kind, or object body.
    pub fn get_campaign_finding_object(
        &self,
        request: &GetCampaignFindingObjectRequest,
    ) -> Result<GetCampaignFindingObjectResponse, CampaignClientError> {
        Self::checked_call(
            self.service.get_campaign_finding_object(request),
            |failure| failure.validate_for_get_campaign_finding_object(request.snapshot()),
            |response| response.validate_for(request),
        )
    }

    /// Explains one attempt and validates its exact execution provenance.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignClientError`] when the service fails or answers a
    /// different request, snapshot, attempt, execution basis, proposal, path,
    /// selection, or completion state.
    pub fn explain_campaign_attempt(
        &self,
        request: &ExplainCampaignAttemptRequest,
    ) -> Result<ExplainCampaignAttemptResponse, CampaignClientError> {
        Self::checked_call(
            self.service.explain_campaign_attempt(request),
            |failure| failure.validate_for_explain_campaign_attempt(request.snapshot()),
            |response| response.validate_for(request),
        )
    }

    /// Runs one authenticated savepoint action and validates request binding.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignClientError`] for a service failure or mismatched reply.
    pub fn campaign_savepoint(
        &self,
        request: &CampaignSavepointRequest,
    ) -> Result<CampaignSavepointResponse, CampaignClientError> {
        Self::checked_call(
            self.service.campaign_savepoint(request),
            |failure| failure.validate_for_query_campaign_graph(request.snapshot()),
            |response| response.validate_for(request),
        )
    }

    /// Reads one authenticated trace chunk and validates its owner and range.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignClientError`] for a service failure or a response
    /// disagreeing with the request, snapshot, attempt, observation, or leaf.
    pub fn get_campaign_trace_chunk(
        &self,
        request: &GetCampaignTraceChunkRequest,
    ) -> Result<GetCampaignTraceChunkResponse, CampaignClientError> {
        Self::checked_call(
            self.service.get_campaign_trace_chunk(request),
            |failure| failure.validate_for_get_campaign_trace_chunk(request.snapshot()),
            |response| response.validate_for(request),
        )
    }

    /// Reads one branch request and validates its exact frontier membership.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignClientError`] when the service fails or answers a
    /// different request, snapshot, projection, object body, or proof.
    pub fn get_campaign_frontier_object(
        &self,
        request: &GetCampaignFrontierObjectRequest,
    ) -> Result<GetCampaignFrontierObjectResponse, CampaignClientError> {
        Self::checked_call(
            self.service.get_campaign_frontier_object(request),
            |failure| failure.validate_for_get_campaign_frontier_object(request.snapshot()),
            |response| response.validate_for(request),
        )
    }

    /// Reads one choice dependency and validates its exact opportunity binding.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignClientError`] when the service fails or answers a
    /// different request, snapshot, opportunity, dependency, or proof.
    pub fn get_campaign_choice_object(
        &self,
        request: &GetCampaignChoiceObjectRequest,
    ) -> Result<GetCampaignChoiceObjectResponse, CampaignClientError> {
        Self::checked_call(
            self.service.get_campaign_choice_object(request),
            |failure| failure.validate_for_get_campaign_choice_object(request.snapshot()),
            |response| response.validate_for(request),
        )
    }

    /// Applies one command and validates exact response binding.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignClientError`] when the service fails or answers a
    /// different request.
    pub fn apply_campaign_command(
        &self,
        request: &ApplyCampaignCommandRequest,
    ) -> Result<ApplyCampaignCommandResponse, CampaignClientError> {
        Self::checked_call(
            self.service.apply_campaign_command(request),
            |failure| {
                failure.validate_for_apply_campaign_command(request.command().expected_snapshot)
            },
            |response| response.validate_for(request),
        )
    }

    /// Applies one semantic pin command and validates exact response binding.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignClientError`] when the service fails or answers a
    /// different request.
    pub fn pin_campaign(
        &self,
        request: &PinCampaignRequest,
    ) -> Result<PinCampaignResponse, CampaignClientError> {
        Self::checked_call(
            self.service.pin_campaign(request),
            |failure| failure.validate_for_pin_campaign(request.command().expected_snapshot),
            |response| response.validate_for(request),
        )
    }

    /// Submits one explicit discovery request and validates exact response binding.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignClientError`] when the service fails or answers a
    /// different request.
    pub fn submit_discovery_request(
        &self,
        request: &SubmitCampaignDiscoveryRequest,
    ) -> Result<SubmitCampaignDiscoveryResponse, CampaignClientError> {
        Self::checked_call(
            self.service.submit_discovery_request(request),
            |failure| {
                failure.validate_for_submit_discovery_request(request.command().expected_snapshot)
            },
            |response| response.validate_for(request),
        )
    }

    /// Submits one branch request and validates exact response binding.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignClientError`] when the service fails or answers a
    /// different request.
    pub fn submit_branch_request(
        &self,
        request: &SubmitCampaignBranchRequest,
    ) -> Result<SubmitCampaignBranchResponse, CampaignClientError> {
        Self::checked_call(
            self.service.submit_branch_request(request),
            |failure| failure.validate_for_submit_branch_request(request.expected_snapshot()),
            |response| response.validate_for(request),
        )
    }

    /// Returns the wrapped service adapter.
    #[must_use]
    pub const fn service(&self) -> &S {
        &self.service
    }
}
