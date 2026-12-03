//! Strict snapshot-bound campaign graph, frontier, object, and choice queries.

use crucible_store::content_store::ContentId;

use super::*;
use crate::{
    Attempt, AttemptAdmission, AttemptAdmissionRole, AttemptId, AttemptStart, BranchPath,
    BranchRequestId, ChoiceDomain, ChoiceOpportunity, ContinuationProjection, Finding,
    FindingCandidateBundle, FindingId, FindingTriageReplayEvidence, Observation, PlannerStep,
    Proposal, ReproductionArtifact, SelectableDeclaration, Selection, SelectionOrigin,
};

/// Maximum entries returned by one campaign graph page.
pub const MAX_CAMPAIGN_QUERY_PAGE_ITEMS: u32 = 256;

/// Maximum choices returned by one campaign choice-index page.
pub const MAX_CAMPAIGN_CHOICE_QUERY_PAGE_ITEMS: u32 = 8;

/// Maximum continuations returned by one campaign frontier page.
pub const MAX_CAMPAIGN_FRONTIER_QUERY_PAGE_ITEMS: u32 = 8;

/// Maximum complete finding records returned by one campaign findings page.
pub const MAX_CAMPAIGN_FINDING_QUERY_PAGE_ITEMS: u32 = 4;

/// Maximum candidate bundles returned by one finding-occurrence page.
pub const MAX_CAMPAIGN_FINDING_OCCURRENCE_QUERY_PAGE_ITEMS: u32 = 1;

mod choices;
mod explain;
mod finding_occurrences;
mod findings;
mod frontier;
mod graph;

pub use choices::{
    CampaignChoiceEntry, CampaignChoiceObject, CampaignChoiceObjectKind,
    GetCampaignChoiceObjectRequest, GetCampaignChoiceObjectResponse, QueryCampaignChoicesRequest,
    QueryCampaignChoicesResponse,
};
pub use explain::{ExplainCampaignAttemptRequest, ExplainCampaignAttemptResponse};
pub use finding_occurrences::*;
pub use findings::{
    CampaignFindingObject, CampaignFindingObjectKind, GetCampaignFindingObjectRequest,
    GetCampaignFindingObjectResponse, QueryCampaignFindingsRequest, QueryCampaignFindingsResponse,
};
pub use frontier::{
    GetCampaignFrontierObjectRequest, GetCampaignFrontierObjectResponse,
    QueryCampaignFrontierRequest, QueryCampaignFrontierResponse,
};
pub use graph::{
    CampaignGraphEntry, GetCampaignGraphObjectRequest, GetCampaignGraphObjectResponse,
    QueryCampaignGraphRequest, QueryCampaignGraphResponse,
};

#[cfg(test)]
mod tests;
