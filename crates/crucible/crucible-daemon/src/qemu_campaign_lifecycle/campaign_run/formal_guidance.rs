//! Per-attempt formal oracle evaluation and shared guided-planner adapters for
//! guarded local campaign search.
//!
//! When a caller attaches a [`GuardedCampaignFormalOracleEvaluator`] to a
//! [`crate::qemu_campaign_lifecycle::GuardedDefaultCampaignRunRequest`], the
//! campaign owner clears buffered trace events before each main attempt,
//! evaluates every accepted observation against cleanly reset formal oracles,
//! captures the latest [`crucible_campaign::OracleGuidance`] snapshot and any
//! [`crucible_session::FormalOracleViolation`] findings, and feeds semantic
//! coverage, margin urgency, fork interest, and soft/hard abstract-state
//! deduplication into the campaign's local planner.
//!
//! When no formal oracle is attached, none of these adapters are instantiated
//! and exploration remains bit-identical to unguided search.

use std::sync::{Arc, Mutex, PoisonError};

use crucible_campaign::{
    AbstractDedupMode, AdversarialSeed, BranchPointGuidance, BranchPointId, CampaignCodecError,
    FormalGuidedPuctPlanner, FormalGuidedSearchPlanner, FormalOracleLineagePin, OracleGuidance,
    PlannerEngineOutput, PlannerRequest, PurePlannerEngine, SemanticDedupDecision,
};
use crucible_engine::Configuration;
use crucible_session::{FormalOracleMode, FormalOracleViolation};
use thiserror::Error;

/// Fail-closed infrastructure, reset, or protocol failure returned by an
/// attached formal oracle evaluator during guarded campaign exploration.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
#[error("{message}")]
pub struct GuardedCampaignFormalOracleError {
    message: String,
}

impl GuardedCampaignFormalOracleError {
    /// Builds a formal-oracle evaluator error from stable diagnostic text.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// Deterministic outcome of evaluating one completed attempt's formal trace
/// events across all attached formal oracles.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GuardedCampaignFormalOracleOutcome {
    /// Total formal trace events drained and evaluated for this attempt.
    pub evaluated_events: usize,
    /// Latest search guidance snapshot emitted by any guidance-capable oracle
    /// during this attempt, if any.
    pub guidance: Option<OracleGuidance>,
    /// Structured safety invariant violations reported by attached oracles.
    pub violations: Vec<FormalOracleViolation>,
}

/// Deterministic per-attempt formal oracle evaluator attached to a guarded
/// campaign run.
///
/// Implementations must reset all oracle state cleanly for every evaluated
/// attempt so captured [`OracleGuidance`] snapshots and
/// [`FormalOracleViolation`] records depend only on that attempt's execution.
pub trait GuardedCampaignFormalOracleEvaluator: Send + Sync {
    /// Returns the immutable formal-oracle lineage pin committed into
    /// [`crucible_campaign::CampaignLineage`], when available.
    fn lineage_pin(&self) -> Option<FormalOracleLineagePin> {
        None
    }

    /// Returns the active violation enforcement mode (`Observe`, `Break`, or
    /// `FailClosed`).
    fn mode(&self) -> FormalOracleMode;

    /// Returns the active semantic abstract-state deduplication mode (`Soft`
    /// default or `Hard` opt-in).
    fn dedup_mode(&self) -> AbstractDedupMode;

    /// Returns any oracle-exported adversarial seed traces queried before
    /// exploration began.
    fn adversarial_seeds(&self) -> &[AdversarialSeed] {
        &[]
    }

    /// Discards any buffered formal trace events before a new main attempt
    /// begins so attempts cannot leak events across boundaries.
    fn clear_trace_sink(&self) {}

    /// Resets attached formal oracles cleanly, drains the completed attempt's
    /// trace events, and evaluates them at `quantum_index`.
    ///
    /// # Errors
    ///
    /// Returns [`GuardedCampaignFormalOracleError`] on any fail-closed oracle
    /// transport, crash, timeout, reset, or protocol error.
    fn evaluate_attempt(
        &self,
        configuration: &Configuration,
        quantum_index: u64,
    ) -> Result<GuardedCampaignFormalOracleOutcome, GuardedCampaignFormalOracleError>;

    /// Evaluates the completed attempt's delta trace events while preserving
    /// any hot-fork `parent_anchor_id` prefix via `AnchorFormalTraceCache`
    /// (`v2` checkpoint/restore or `v1` ancestor rope replay) and caching
    /// `child_anchor_id` when promoted.
    ///
    /// # Errors
    ///
    /// Returns [`GuardedCampaignFormalOracleError`] on any fail-closed oracle
    /// transport, crash, timeout, reset, restore, or protocol error.
    fn evaluate_attempt_with_anchor(
        &self,
        configuration: &Configuration,
        quantum_index: u64,
        parent_anchor_id: Option<&str>,
        child_anchor_id: Option<&str>,
    ) -> Result<GuardedCampaignFormalOracleOutcome, GuardedCampaignFormalOracleError> {
        let _ = (parent_anchor_id, child_anchor_id);
        self.evaluate_attempt(configuration, quantum_index)
    }

    /// Drops the retained oracle checkpoint/rope entry for an evicted hot-fork
    /// `anchor_id` (issuing `drop_checkpoint` on `v2` oracles).
    fn drop_anchor_checkpoint(&self, anchor_id: &str) {
        let _ = anchor_id;
    }

    /// Queries attached `v2` choice-scoring oracles (`score_choices`) for
    /// action-conditioned priors over `choices`.
    ///
    /// Returns an empty vector when no attached oracle advertises
    /// `supports_score_choices`.
    ///
    /// # Errors
    ///
    /// Returns [`GuardedCampaignFormalOracleError`] on fail-closed transport,
    /// timeout, or protocol failure.
    fn score_choices(
        &self,
        _choices: &[crucible_campaign::ChoiceCandidate],
    ) -> Result<Vec<crucible_campaign::SuggestedChoice>, GuardedCampaignFormalOracleError> {
        Ok(Vec::new())
    }
}

/// Shared handle to a [`FormalGuidedPuctPlanner`] synchronized between the
/// local campaign driver loop and the authorized planner service.
#[derive(Clone)]
pub(super) struct SharedFormalGuidedPuctEngine {
    inner: Arc<Mutex<FormalGuidedPuctPlanner>>,
}

impl SharedFormalGuidedPuctEngine {
    pub(super) fn new(
        planner: FormalGuidedPuctPlanner,
    ) -> (Self, Arc<Mutex<FormalGuidedPuctPlanner>>) {
        let shared = Arc::new(Mutex::new(planner));
        (
            Self {
                inner: Arc::clone(&shared),
            },
            shared,
        )
    }
}

impl PurePlannerEngine for SharedFormalGuidedPuctEngine {
    type Error = CampaignCodecError;

    fn plan(&mut self, request: &PlannerRequest) -> Result<PlannerEngineOutput, Self::Error> {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.plan(request)
    }
}

/// Shared handle to a [`FormalGuidedSearchPlanner`] synchronized between the
/// local campaign driver loop and the authorized planner service.
#[derive(Clone)]
pub(super) struct SharedFormalGuidedSearchEngine {
    inner: Arc<Mutex<FormalGuidedSearchPlanner>>,
}

impl SharedFormalGuidedSearchEngine {
    pub(super) fn new(
        planner: FormalGuidedSearchPlanner,
    ) -> (Self, Arc<Mutex<FormalGuidedSearchPlanner>>) {
        let shared = Arc::new(Mutex::new(planner));
        (
            Self {
                inner: Arc::clone(&shared),
            },
            shared,
        )
    }
}

impl PurePlannerEngine for SharedFormalGuidedSearchEngine {
    type Error = CampaignCodecError;

    fn plan(&mut self, request: &PlannerRequest) -> Result<PlannerEngineOutput, Self::Error> {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.plan(request)
    }
}

/// Driver-side handle for feeding accepted observation guidance into the active
/// formal-guided planner without breaking campaign-repository ownership.
#[derive(Clone)]
pub(super) enum SharedFormalGuidedPlanner {
    Puct(Arc<Mutex<FormalGuidedPuctPlanner>>),
    Search(Arc<Mutex<FormalGuidedSearchPlanner>>),
}

impl SharedFormalGuidedPlanner {
    /// Records one completed observation's [`OracleGuidance`] into semantic
    /// coverage tracking and returns both its frozen [`BranchPointGuidance`]
    /// and its [`SemanticDedupDecision`].
    pub(super) fn record_observation_guidance(
        &self,
        guidance: &OracleGuidance,
    ) -> (BranchPointGuidance, SemanticDedupDecision) {
        match self {
            Self::Puct(planner) => {
                let mut guard = planner.lock().unwrap_or_else(PoisonError::into_inner);
                guard.record_observation_guidance(guidance)
            }
            Self::Search(planner) => {
                let mut guard = planner.lock().unwrap_or_else(PoisonError::into_inner);
                guard.record_observation_guidance(guidance)
            }
        }
    }

    /// Associates parent-observation [`BranchPointGuidance`] with `branch_point`
    /// so every candidate offered from that branch point inherits its guidance.
    pub(super) fn register_branch_point_guidance(
        &self,
        branch_point: BranchPointId,
        guidance: BranchPointGuidance,
    ) {
        match self {
            Self::Puct(planner) => {
                let mut guard = planner.lock().unwrap_or_else(PoisonError::into_inner);
                guard.register_branch_point_guidance(branch_point, guidance);
            }
            Self::Search(planner) => {
                let mut guard = planner.lock().unwrap_or_else(PoisonError::into_inner);
                guard.register_branch_point_guidance(branch_point, guidance);
            }
        }
    }

    /// Associates action-conditioned [`crucible_campaign::SuggestedChoice`]
    /// scores (from `v2` `score_choices`) with `branch_point`.
    pub(super) fn register_scored_choices(
        &self,
        branch_point: BranchPointId,
        choices: Vec<crucible_campaign::SuggestedChoice>,
    ) {
        if choices.is_empty() {
            return;
        }
        match self {
            Self::Puct(planner) => {
                let mut guard = planner.lock().unwrap_or_else(PoisonError::into_inner);
                guard.register_scored_choices(branch_point, choices);
            }
            Self::Search(planner) => {
                let mut guard = planner.lock().unwrap_or_else(PoisonError::into_inner);
                guard.register_scored_choices(branch_point, choices);
            }
        }
    }
}
