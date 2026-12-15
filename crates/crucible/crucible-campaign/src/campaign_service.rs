//! Principal-aware user-facing campaign service contracts.
//!
//! This module owns strict canonical messages for the first repository-backed
//! `CampaignService` operations. The service boundary authenticates an
//! operational principal before invoking the existing semantic repository
//! owner. Principal identity and authorization decisions remain operational:
//! neither enters immutable campaign facts or content identities.

use crucible_store::content_store::{RefName, StoreError};
use thiserror::Error;

use crate::codec::{self, Canonical, Decoder, Encoder};
use crate::policy::{MAX_IDENTIFIER_BYTES, validate_identifier};
use crate::{
    BranchRequest, BranchRequestResult, CampaignCodecError, CampaignCommandResult, CampaignFact,
    CampaignHash, CampaignLineageId, CampaignPolicy, CampaignPolicyId, CampaignRecordKind,
    CampaignRepository, CampaignRepositoryError, CampaignSnapshot, CampaignSnapshotId,
    CampaignState, ChoiceOpportunityId, ControlRequest, FindingCandidateBundleId, ObjectEnvelope,
};

macro_rules! impl_canonical_service_message {
    ($ty:ty, $limit:literal) => {
        impl $ty {
            /// Returns strict canonical component-message bytes.
            #[must_use]
            pub fn canonical_bytes(&self) -> Vec<u8> {
                $crate::codec::encode(self)
            }

            /// Decodes one strict bounded message from canonical bytes.
            ///
            /// # Errors
            ///
            /// Returns [`crate::CampaignCodecError`] for malformed, noncanonical,
            /// unsupported, or oversized input.
            pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, $crate::CampaignCodecError> {
                $crate::campaign_service::decode_message(bytes, $limit)
            }
        }
    };
}

macro_rules! impl_service_request_digest {
    ($ty:ty, $domain:literal) => {
        impl $ty {
            /// Returns the domain-separated digest of this exact canonical request.
            #[must_use]
            pub fn request_digest(&self) -> $crate::CampaignHash {
                $crate::campaign_service::service_request_digest($domain, self)
            }
        }
    };
}

mod client;
mod create;
mod derive;
mod discovery;
mod failure;
mod finding_triage;
mod get_snapshot;
mod list;
mod messages;
mod pin;
mod query;
mod ranking;
mod report;
mod repository;
mod request_attempts;
mod savepoint;
mod status;
mod trace;
mod watch;

pub use client::{CampaignClient, CampaignClientError};
pub use create::{
    CreateCampaignRequest, CreateCampaignResponse, MAX_CREATE_CAMPAIGN_GENERATOR_BYTES,
    MAX_CREATE_CAMPAIGN_GENERATORS,
};
pub use derive::{DeriveCampaignRequest, DeriveCampaignResponse};
pub use discovery::{SubmitCampaignDiscoveryRequest, SubmitCampaignDiscoveryResponse};
pub use failure::{
    CampaignAuthorizationError, CampaignServiceErrorResponse, CampaignServiceFailure,
    CampaignServiceFailureSource, CampaignServiceRetryDisposition,
};
pub use finding_triage::{
    CampaignFindingTriageReplayRole, CampaignFindingTriageReplaySegment,
    CampaignFindingTriageReplaySelection, GetCampaignFindingTriageReplaySegmentRequest,
    GetCampaignFindingTriageReplaySegmentResponse,
};
pub use get_snapshot::{GetCampaignSnapshotRequest, GetCampaignSnapshotResponse};
pub use list::{
    CampaignListEntry, ListCampaignsRequest, ListCampaignsResponse, MAX_CAMPAIGN_LIST_PAGE_ITEMS,
};
pub use messages::{
    ApplyCampaignCommandRequest, ApplyCampaignCommandResponse, GetCampaignRequest,
    GetCampaignResponse, SubmitCampaignBranchRequest, SubmitCampaignBranchResponse,
};
pub use pin::{PinCampaignRequest, PinCampaignResponse};
pub use query::{
    CampaignChoiceEntry, CampaignChoiceObject, CampaignChoiceObjectKind, CampaignFindingObject,
    CampaignFindingObjectKind, CampaignFindingOccurrence, CampaignFindingOccurrenceObject,
    CampaignFindingOccurrenceObjectKind, CampaignGraphEntry, CampaignQueryPageLimits,
    ExplainCampaignAttemptRequest, ExplainCampaignAttemptResponse, GetCampaignChoiceObjectRequest,
    GetCampaignChoiceObjectResponse, GetCampaignFindingObjectRequest,
    GetCampaignFindingObjectResponse, GetCampaignFindingOccurrenceObjectRequest,
    GetCampaignFindingOccurrenceObjectResponse, GetCampaignFrontierObjectRequest,
    GetCampaignFrontierObjectResponse, GetCampaignGraphObjectRequest,
    GetCampaignGraphObjectResponse, MAX_CAMPAIGN_CHOICE_QUERY_PAGE_ITEMS,
    MAX_CAMPAIGN_FINDING_OCCURRENCE_QUERY_PAGE_ITEMS, MAX_CAMPAIGN_FINDING_QUERY_PAGE_ITEMS,
    MAX_CAMPAIGN_FRONTIER_QUERY_PAGE_ITEMS, MAX_CAMPAIGN_QUERY_PAGE_ITEMS,
    QueryCampaignChoicesRequest, QueryCampaignChoicesResponse,
    QueryCampaignFindingOccurrencesRequest, QueryCampaignFindingOccurrencesResponse,
    QueryCampaignFindingsRequest, QueryCampaignFindingsResponse, QueryCampaignFrontierRequest,
    QueryCampaignFrontierResponse, QueryCampaignGraphRequest, QueryCampaignGraphResponse,
};
pub use ranking::{GetCampaignPlannerRankingsRequest, GetCampaignPlannerRankingsResponse};
pub use report::{
    CampaignEstimateLabel, CampaignEstimateSummary, CampaignExecutionBasisCounts,
    CampaignOutcomeCounts, CampaignPlannerEvidence, CampaignReportEndpoint, CampaignReportSummary,
    MAX_CAMPAIGN_REPORT_PAGE_ITEMS, QueryCampaignReportRequest, QueryCampaignReportResponse,
};
pub use repository::{RepositoryCampaignService, RepositoryCampaignServiceError};
#[cfg(test)]
use repository::{repository_service_failure, store_service_failure};
pub use request_attempts::{
    CampaignRequestAdmissionEntry, MAX_CAMPAIGN_REQUEST_ATTEMPT_PAGE_ITEMS,
    QueryCampaignRequestAttemptsRequest, QueryCampaignRequestAttemptsResponse,
};
pub use savepoint::{
    CampaignSavepointAction, CampaignSavepointRequest, CampaignSavepointResponse,
    CampaignSavepointResult, PUBLIC_EXACT_CAPTURE_REASON,
};
pub use status::{
    CampaignAttemptOrigin, CampaignAttemptPhase, CampaignAttemptRuntime,
    CampaignContinuationStatus, CampaignOperationalEvidence, CampaignOperationalStatus,
    CampaignOperationalStatusProvider, CampaignSemanticStatus, CampaignStatusSummary,
    CampaignWorldStatus, GetCampaignStatusRequest, GetCampaignStatusResponse,
    MAX_CAMPAIGN_STATUS_CONTINUATION_BYTES, MAX_CAMPAIGN_STATUS_CONTINUATIONS,
};
pub use trace::{
    CampaignTraceKind, GetCampaignTraceChunkRequest, GetCampaignTraceChunkResponse,
    MAX_CAMPAIGN_TRACE_BYTES, MAX_CAMPAIGN_TRACE_CHUNK_BYTES,
};
pub use watch::{WatchCampaignRequest, WatchCampaignResponse};

const CAMPAIGN_SERVICE_SCHEMA_VERSION: u32 = 1;
const GET_CAMPAIGN_RESPONSE_SCHEMA_VERSION: u32 = 2;
const SUBMIT_CAMPAIGN_BRANCH_RESPONSE_SCHEMA_VERSION: u32 = 2;

/// Maximum canonical bytes accepted for one campaign-service message.
pub const MAX_CAMPAIGN_SERVICE_MESSAGE_BYTES: usize = 64 * 1024 * 1024;

/// Authenticated operational principal presented to `CampaignService`.
///
/// The identifier is transport-derived and deliberately absent from campaign
/// semantic objects. It uses the repository's portable identifier alphabet so
/// direct and future RPC adapters compare the same canonical bytes.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CampaignPrincipal(String);

impl CampaignPrincipal {
    /// Creates a bounded canonical principal identifier.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when the identifier is empty, oversized,
    /// or contains a character outside the portable identifier alphabet.
    pub fn new(value: impl Into<String>) -> Result<Self, CampaignCodecError> {
        let value = value.into();
        validate_identifier(&value, "campaign service principal is invalid")?;
        Ok(Self(value))
    }

    /// Returns the canonical principal identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Canonical for CampaignPrincipal {
    fn encode(&self, encoder: &mut Encoder) {
        self.0.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        Self::new(decoder.string_bounded(MAX_IDENTIFIER_BYTES, "campaign-service-principal-bytes")?)
    }
}

/// Canonical user-facing campaign name.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CampaignName(String);

impl CampaignName {
    /// Creates a bounded portable campaign name.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when the name is empty, oversized, or
    /// contains a character outside the portable identifier alphabet.
    pub fn new(value: impl Into<String>) -> Result<Self, CampaignCodecError> {
        let value = value.into();
        if value.len() > MAX_IDENTIFIER_BYTES || RefName::new(format!("campaigns/{value}")).is_err()
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "campaign service name is invalid",
            });
        }
        Ok(Self(value))
    }

    /// Returns the canonical campaign name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Canonical for CampaignName {
    fn encode(&self, encoder: &mut Encoder) {
        self.0.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        Self::new(decoder.string_bounded(MAX_IDENTIFIER_BYTES, "campaign-service-name-bytes")?)
    }
}

/// Closed authorization operation presented to a campaign principal policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CampaignServiceOperation {
    /// Enumerate authenticated current heads across the campaign namespace.
    ListCampaigns,
    /// Create one named campaign at its canonical genesis snapshot.
    CreateCampaign,
    /// Derive a new named campaign from an authenticated source snapshot.
    DeriveCampaign,
    /// Read the authenticated current campaign head and lifecycle state.
    GetCampaign,
    /// Read bounded semantic and operational status at one exact current snapshot.
    GetCampaignStatus,
    /// Read one authenticated snapshot from a named campaign history.
    GetCampaignSnapshot,
    /// Read the latest coalesced campaign head after an optional snapshot cursor.
    WatchCampaign,
    /// Read snapshot metadata and one bounded page from its campaign graph.
    QueryCampaignGraph,
    /// Read one exact object body named by the authenticated campaign graph.
    GetCampaignGraphObject,
    /// Read one bounded page from the authenticated discovered-choice index.
    QueryCampaignChoices,
    /// Read one request's authenticated execution-basis attempt page.
    QueryCampaignRequestAttempts,
    /// Read one bounded page from the authenticated continuation frontier.
    QueryCampaignFrontier,
    /// Read a snapshot-bound outcome summary and estimator endpoint page.
    QueryCampaignReport,
    /// Read complete finding records from the authenticated findings index.
    QueryCampaignFindings,
    /// Read retained candidate bundles from one authenticated finding.
    QueryCampaignFindingOccurrences,
    /// Read one exact dependency named by a retained candidate bundle.
    GetCampaignFindingOccurrenceObject,
    /// Read one bounded stored-envelope segment for candidate triage evidence.
    GetCampaignFindingTriageReplaySegment,
    /// Read one exact dependency named by an authenticated finding.
    GetCampaignFindingObject,
    /// Explain one exact attempt, execution basis, proposal, and completion.
    ExplainCampaignAttempt,
    /// Capture, inspect, or select one authenticated attempt-stop savepoint.
    CampaignSavepoint,
    /// Read a bounded trace range owned by an authenticated attempt observation.
    GetCampaignTraceChunk,
    /// Read one accepted planner step and its proof-bearing PUCT rankings.
    GetCampaignPlannerRankings,
    /// Read one exact branch-request body named by the authenticated frontier.
    GetCampaignFrontierObject,
    /// Read one exact declaration or domain named by an authenticated choice.
    GetCampaignChoiceObject,
    /// Apply one idempotent lifecycle, budget, or policy command.
    ApplyCampaignCommand,
    /// Apply one idempotent semantic configuration-pin command.
    PinCampaign,
    /// Submit one idempotent explicit discovery request.
    SubmitDiscoveryRequest,
    /// Submit one additive operator branch request.
    SubmitBranchRequest,
    /// Attach one daemon runtime to a local executor endpoint.
    AttachCampaignRuntime,
    /// Open one exclusive read-only session from an authenticated finding.
    DebugCampaign,
}

/// Principal policy required by the repository-backed campaign adapter.
pub trait CampaignPrincipalAuthorizer {
    /// Authenticates and authorizes one all-campaign namespace request.
    ///
    /// The default denies access so existing authorizers cannot accidentally
    /// grant catalog discovery through a campaign-specific capability.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignAuthorizationError`] on denial or when authorization
    /// cannot be decided. Both outcomes fail before repository access.
    fn authorize_all_campaigns(
        &self,
        _principal: &CampaignPrincipal,
        _operation: CampaignServiceOperation,
        _request_digest: CampaignHash,
    ) -> Result<(), CampaignAuthorizationError> {
        Err(CampaignAuthorizationError::Unauthorized)
    }

    /// Authenticates and authorizes one exact principal and request digest.
    ///
    /// A direct adapter may close over an already-authenticated caller
    /// capability. A transport adapter may verify a peer credential or keyed
    /// request proof. Checking only the self-asserted principal text is not a
    /// conforming production implementation.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignAuthorizationError`] on denial or when authorization
    /// cannot be decided. Both outcomes fail before repository access.
    fn authorize(
        &self,
        principal: &CampaignPrincipal,
        operation: CampaignServiceOperation,
        campaign: &CampaignName,
        request_digest: CampaignHash,
    ) -> Result<(), CampaignAuthorizationError>;
}

/// Initial user-facing campaign service implemented by direct and RPC adapters.
pub trait CampaignService {
    /// Implementation-specific operational failure.
    type Error;

    /// Returns one ordered page of authenticated current campaign heads.
    ///
    /// # Errors
    ///
    /// Returns the implementation-specific failure when all-campaign
    /// authorization, repository access, or response construction fails.
    fn list_campaigns(
        &self,
        request: &ListCampaignsRequest,
    ) -> Result<ListCampaignsResponse, Self::Error>;

    /// Creates one canonical named campaign or replays its exact genesis.
    ///
    /// The lineage's scenario and genesis artifacts must first be present in
    /// the repository through an execution-model verifier-backed importer.
    ///
    /// # Errors
    ///
    /// Returns the implementation-specific failure when authorization,
    /// required artifact availability, semantic validation, publication, or
    /// response construction fails.
    fn create_campaign(
        &self,
        request: &CreateCampaignRequest,
    ) -> Result<CreateCampaignResponse, Self::Error>;

    /// Derives one new campaign from an authenticated source snapshot.
    ///
    /// # Errors
    ///
    /// Returns the implementation-specific failure when authorization,
    /// source membership, policy validation, publication, or response
    /// construction fails.
    fn derive_campaign(
        &self,
        request: &DeriveCampaignRequest,
    ) -> Result<DeriveCampaignResponse, Self::Error>;

    /// Returns the authenticated current campaign description.
    ///
    /// # Errors
    ///
    /// Returns the implementation-specific failure when authorization,
    /// repository access, or response construction fails.
    fn get_campaign(
        &self,
        request: &GetCampaignRequest,
    ) -> Result<GetCampaignResponse, Self::Error>;

    /// Returns bounded status at one exact current campaign snapshot.
    ///
    /// # Errors
    ///
    /// Returns the implementation-specific failure when authorization,
    /// snapshot precondition, repository projection, operational inventory,
    /// or response construction fails.
    fn get_campaign_status(
        &self,
        request: &GetCampaignStatusRequest,
    ) -> Result<GetCampaignStatusResponse, Self::Error>;

    /// Returns a snapshot-bound outcome summary and estimator endpoint page.
    ///
    /// # Errors
    ///
    /// Returns the implementation-specific failure when authorization,
    /// snapshot precondition, bounded projection, estimator verification, or
    /// response construction fails.
    fn query_campaign_report(
        &self,
        request: &QueryCampaignReportRequest,
    ) -> Result<QueryCampaignReportResponse, Self::Error>;

    /// Returns one exact snapshot from the named campaign's authenticated history.
    ///
    /// # Errors
    ///
    /// Returns the implementation-specific failure when authorization,
    /// campaign-history membership, repository access, or response
    /// construction fails.
    fn get_campaign_snapshot(
        &self,
        request: &GetCampaignSnapshotRequest,
    ) -> Result<GetCampaignSnapshotResponse, Self::Error>;

    /// Returns the latest coalesced campaign head after an optional cursor.
    ///
    /// # Errors
    ///
    /// Returns the implementation-specific failure when authorization,
    /// repository access, or response construction fails.
    fn watch_campaign(
        &self,
        request: &WatchCampaignRequest,
    ) -> Result<WatchCampaignResponse, Self::Error>;

    /// Returns complete snapshot metadata and one bounded graph page.
    ///
    /// # Errors
    ///
    /// Returns the implementation-specific failure when authorization,
    /// snapshot precondition, cursor validation, repository access, or
    /// response construction fails.
    fn query_campaign_graph(
        &self,
        request: &QueryCampaignGraphRequest,
    ) -> Result<QueryCampaignGraphResponse, Self::Error>;

    /// Returns one exact object named by the authenticated current graph.
    ///
    /// # Errors
    ///
    /// Returns the implementation-specific failure when authorization,
    /// snapshot precondition, graph membership, repository access, or response
    /// construction fails.
    fn get_campaign_graph_object(
        &self,
        request: &GetCampaignGraphObjectRequest,
    ) -> Result<GetCampaignGraphObjectResponse, Self::Error>;

    /// Returns one bounded page from the authenticated discovered-choice index.
    ///
    /// # Errors
    ///
    /// Returns the implementation-specific failure when authorization,
    /// snapshot precondition, cursor validation, repository access, or
    /// response construction fails.
    fn query_campaign_choices(
        &self,
        request: &QueryCampaignChoicesRequest,
    ) -> Result<QueryCampaignChoicesResponse, Self::Error>;

    /// Returns one authenticated page of attempts admitted for a branch request.
    ///
    /// # Errors
    ///
    /// Returns the implementation-specific failure when authorization,
    /// snapshot precondition, cursor validation, repository access, or
    /// response construction fails.
    fn query_campaign_request_attempts(
        &self,
        request: &QueryCampaignRequestAttemptsRequest,
    ) -> Result<QueryCampaignRequestAttemptsResponse, Self::Error>;

    /// Returns one bounded page from the authenticated continuation frontier.
    ///
    /// # Errors
    ///
    /// Returns the implementation-specific failure when authorization,
    /// snapshot precondition, cursor validation, repository access, or
    /// response construction fails.
    fn query_campaign_frontier(
        &self,
        request: &QueryCampaignFrontierRequest,
    ) -> Result<QueryCampaignFrontierResponse, Self::Error>;

    /// Returns one bounded page from the authenticated findings index.
    ///
    /// # Errors
    ///
    /// Returns the implementation-specific failure when authorization,
    /// snapshot precondition, cursor validation, repository access, or
    /// response construction fails.
    fn query_campaign_findings(
        &self,
        request: &QueryCampaignFindingsRequest,
    ) -> Result<QueryCampaignFindingsResponse, Self::Error>;

    /// Returns one exact dependency named by an authenticated finding.
    ///
    /// # Errors
    ///
    /// Returns the implementation-specific failure when authorization,
    /// snapshot precondition, finding membership, dependency validation,
    /// repository access, or response construction fails.
    fn get_campaign_finding_object(
        &self,
        request: &GetCampaignFindingObjectRequest,
    ) -> Result<GetCampaignFindingObjectResponse, Self::Error>;

    /// Returns one authenticated attempt with its execution provenance.
    ///
    /// # Errors
    ///
    /// Returns the implementation-specific failure when authorization,
    /// snapshot precondition, attempt membership, provenance validation,
    /// repository access, or response construction fails.
    fn explain_campaign_attempt(
        &self,
        request: &ExplainCampaignAttemptRequest,
    ) -> Result<ExplainCampaignAttemptResponse, Self::Error>;

    /// Captures, inspects, or selects one exact attempt-stop savepoint.
    ///
    /// # Errors
    ///
    /// Returns the implementation-specific failure for authorization, stale
    /// snapshots, missing or corrupt capture evidence, or a rejected mutation.
    fn campaign_savepoint(
        &self,
        request: &CampaignSavepointRequest,
    ) -> Result<CampaignSavepointResponse, Self::Error>;

    /// Returns one authenticated, bounded observation-linked trace range.
    ///
    /// # Errors
    ///
    /// Returns the implementation-specific failure on authorization, stale
    /// snapshot, missing attempt or trace, corrupt evidence, or invalid range.
    fn get_campaign_trace_chunk(
        &self,
        request: &GetCampaignTraceChunkRequest,
    ) -> Result<GetCampaignTraceChunkResponse, Self::Error>;

    /// Returns one owner-authenticated planner step and its retained ranking basis.
    ///
    /// # Errors
    ///
    /// Returns the implementation-specific failure when authorization,
    /// snapshot precondition, planner-step membership, retained-request
    /// validation, repository access, or response construction fails.
    fn get_campaign_planner_rankings(
        &self,
        request: &GetCampaignPlannerRankingsRequest,
    ) -> Result<GetCampaignPlannerRankingsResponse, Self::Error>;

    /// Returns one exact branch-request body authenticated by the frontier.
    ///
    /// # Errors
    ///
    /// Returns the implementation-specific failure when authorization,
    /// snapshot precondition, frontier membership, repository access, or
    /// response construction fails.
    fn get_campaign_frontier_object(
        &self,
        request: &GetCampaignFrontierObjectRequest,
    ) -> Result<GetCampaignFrontierObjectResponse, Self::Error>;

    /// Returns one exact declaration or domain named by a discovered choice.
    ///
    /// # Errors
    ///
    /// Returns the implementation-specific failure when authorization,
    /// snapshot precondition, opportunity membership, repository access, or
    /// response construction fails.
    fn get_campaign_choice_object(
        &self,
        request: &GetCampaignChoiceObjectRequest,
    ) -> Result<GetCampaignChoiceObjectResponse, Self::Error>;

    /// Applies one exact idempotent campaign command.
    ///
    /// # Errors
    ///
    /// Returns the implementation-specific failure when authorization,
    /// semantic validation, publication, or response construction fails.
    fn apply_campaign_command(
        &self,
        request: &ApplyCampaignCommandRequest,
    ) -> Result<ApplyCampaignCommandResponse, Self::Error>;

    /// Applies one exact idempotent semantic pin command.
    ///
    /// # Errors
    ///
    /// Returns the implementation-specific failure when authorization,
    /// graph membership, publication, or response construction fails.
    fn pin_campaign(
        &self,
        request: &PinCampaignRequest,
    ) -> Result<PinCampaignResponse, Self::Error>;

    /// Submits one explicit discovery request.
    ///
    /// # Errors
    ///
    /// Returns the implementation-specific failure when authorization,
    /// campaign-state, configuration, stop-policy, budget, publication, or
    /// response construction fails.
    fn submit_discovery_request(
        &self,
        request: &SubmitCampaignDiscoveryRequest,
    ) -> Result<SubmitCampaignDiscoveryResponse, Self::Error>;

    /// Submits one exact additive operator or exhaustive-policy branch request.
    ///
    /// # Errors
    ///
    /// Returns the implementation-specific failure when authorization,
    /// semantic validation, publication, or response construction fails.
    fn submit_branch_request(
        &self,
        request: &SubmitCampaignBranchRequest,
    ) -> Result<SubmitCampaignBranchResponse, Self::Error>;
}

/// Optional campaign-service surface for proof-bearing finding occurrences.
pub trait CampaignFindingOccurrenceService: CampaignService {
    /// Returns one bounded page of owner-validated candidate occurrences.
    ///
    /// # Errors
    ///
    /// Returns the implementation-specific failure when authorization,
    /// snapshot precondition, finding membership, occurrence proof generation,
    /// or candidate validation fails.
    fn query_campaign_finding_occurrences(
        &self,
        request: &QueryCampaignFindingOccurrencesRequest,
    ) -> Result<QueryCampaignFindingOccurrencesResponse, Self::Error>;

    /// Returns one exact dependency named by a retained candidate bundle.
    ///
    /// # Errors
    ///
    /// Returns the implementation-specific failure when authorization,
    /// snapshot precondition, finding or bundle membership, repository access,
    /// dependency validation, or response construction fails.
    fn get_campaign_finding_occurrence_object(
        &self,
        request: &GetCampaignFindingOccurrenceObjectRequest,
    ) -> Result<GetCampaignFindingOccurrenceObjectResponse, Self::Error>;

    /// Returns one canonical segment of a triage replay's stored envelope.
    ///
    /// # Errors
    ///
    /// Returns the implementation-specific failure when authorization,
    /// snapshot precondition, finding or bundle membership, replay-role or
    /// storage-object binding, repository access, or response construction
    /// fails.
    fn get_campaign_finding_triage_replay_segment(
        &self,
        request: &GetCampaignFindingTriageReplaySegmentRequest,
    ) -> Result<GetCampaignFindingTriageReplaySegmentResponse, Self::Error>;
}

fn service_request_digest(domain: &str, value: &impl Canonical) -> CampaignHash {
    CampaignHash::derive(
        &format!("crucible.campaign-service.{domain}.v1"),
        &codec::encode(value),
    )
}

fn validate_request_digest(
    actual: CampaignHash,
    expected: CampaignHash,
) -> Result<(), CampaignCodecError> {
    if actual == expected {
        Ok(())
    } else {
        Err(CampaignCodecError::InvalidValue {
            reason: "campaign service response request digest mismatch",
        })
    }
}

fn ensure_message_size(
    value: &impl Canonical,
    limit: &'static str,
) -> Result<(), CampaignCodecError> {
    codec::ensure_encoded_size(value, MAX_CAMPAIGN_SERVICE_MESSAGE_BYTES, limit)
}

fn decode_message<T: Canonical>(
    bytes: &[u8],
    limit: &'static str,
) -> Result<T, CampaignCodecError> {
    if bytes.len() > MAX_CAMPAIGN_SERVICE_MESSAGE_BYTES {
        return Err(CampaignCodecError::LimitExceeded { limit });
    }
    codec::decode(bytes)
}

const fn require_service_version(version: u32) -> Result<(), CampaignCodecError> {
    if version == CAMPAIGN_SERVICE_SCHEMA_VERSION {
        Ok(())
    } else {
        Err(CampaignCodecError::InvalidValue {
            reason: "unsupported campaign service schema version",
        })
    }
}

#[cfg(test)]
mod tests;
