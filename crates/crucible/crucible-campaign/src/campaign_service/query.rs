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

/// Configurable per-page item limits for snapshot-bound campaign queries.
///
/// [`Default::default`] preserves the conservative protocol page bounds
/// ([`MAX_CAMPAIGN_QUERY_PAGE_ITEMS`], [`MAX_CAMPAIGN_CHOICE_QUERY_PAGE_ITEMS`],
/// [`MAX_CAMPAIGN_FRONTIER_QUERY_PAGE_ITEMS`],
/// [`MAX_CAMPAIGN_FINDING_QUERY_PAGE_ITEMS`],
/// [`MAX_CAMPAIGN_FINDING_OCCURRENCE_QUERY_PAGE_ITEMS`], and
/// [`MAX_CAMPAIGN_REQUEST_ATTEMPT_PAGE_ITEMS`]). Services and callers that need
/// higher in-process page sizes can supply an explicit
/// [`CampaignQueryPageLimits`] without breaking default pagination semantics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CampaignQueryPageLimits {
    /// Maximum entries returned by one campaign graph page.
    pub graph_page_items: u32,
    /// Maximum choices returned by one campaign choice-index page.
    pub choice_page_items: u32,
    /// Maximum continuations returned by one campaign frontier page.
    pub frontier_page_items: u32,
    /// Maximum complete finding records returned by one campaign findings page.
    pub finding_page_items: u32,
    /// Maximum candidate bundles returned by one finding-occurrence page.
    pub finding_occurrence_page_items: u32,
    /// Maximum admission records returned by one request-attempt page.
    pub request_attempt_page_items: u32,
}

impl CampaignQueryPageLimits {
    /// Returns these limits with a different campaign graph page ceiling.
    #[must_use]
    pub const fn with_graph_page_items(mut self, limit: u32) -> Self {
        self.graph_page_items = limit;
        self
    }

    /// Returns these limits with a different campaign choice-index page ceiling.
    #[must_use]
    pub const fn with_choice_page_items(mut self, limit: u32) -> Self {
        self.choice_page_items = limit;
        self
    }

    /// Returns these limits with a different campaign frontier page ceiling.
    #[must_use]
    pub const fn with_frontier_page_items(mut self, limit: u32) -> Self {
        self.frontier_page_items = limit;
        self
    }

    /// Returns these limits with a different campaign findings page ceiling.
    #[must_use]
    pub const fn with_finding_page_items(mut self, limit: u32) -> Self {
        self.finding_page_items = limit;
        self
    }

    /// Returns these limits with a different finding-occurrence page ceiling.
    #[must_use]
    pub const fn with_finding_occurrence_page_items(mut self, limit: u32) -> Self {
        self.finding_occurrence_page_items = limit;
        self
    }

    /// Returns these limits with a different request-attempt page ceiling.
    #[must_use]
    pub const fn with_request_attempt_page_items(mut self, limit: u32) -> Self {
        self.request_attempt_page_items = limit;
        self
    }

    /// Validates that every configured page limit is nonzero.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError::LimitExceeded`] when any page limit is zero.
    pub fn validate(self) -> Result<(), CampaignCodecError> {
        if self.graph_page_items == 0 {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "campaign-query-page-items",
            });
        }
        if self.choice_page_items == 0 {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "campaign-choice-query-page-items",
            });
        }
        if self.frontier_page_items == 0 {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "campaign-frontier-query-page-items",
            });
        }
        if self.finding_page_items == 0 {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "campaign-finding-query-page-items",
            });
        }
        if self.finding_occurrence_page_items == 0 {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "campaign-finding-occurrence-query-page-items",
            });
        }
        if self.request_attempt_page_items == 0 {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "campaign-request-attempt-page-items",
            });
        }
        Ok(())
    }
}

impl Default for CampaignQueryPageLimits {
    fn default() -> Self {
        Self {
            graph_page_items: MAX_CAMPAIGN_QUERY_PAGE_ITEMS,
            choice_page_items: MAX_CAMPAIGN_CHOICE_QUERY_PAGE_ITEMS,
            frontier_page_items: MAX_CAMPAIGN_FRONTIER_QUERY_PAGE_ITEMS,
            finding_page_items: MAX_CAMPAIGN_FINDING_QUERY_PAGE_ITEMS,
            finding_occurrence_page_items: MAX_CAMPAIGN_FINDING_OCCURRENCE_QUERY_PAGE_ITEMS,
            request_attempt_page_items: MAX_CAMPAIGN_REQUEST_ATTEMPT_PAGE_ITEMS,
        }
    }
}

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
