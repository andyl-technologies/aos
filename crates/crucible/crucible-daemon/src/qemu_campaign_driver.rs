//! Concrete modeled driving and observation projection for campaign QEMU attempts.
//!
//! The shared semantic core advances only through [`QemuModeledAttemptLifecycle`],
//! stops on the attempt's exact semantic boundary or a modeled terminal verdict,
//! and retains a bounded dense event log. Fresh and exact execution seal after
//! runner-owned shutdown contributes its final observational suffix. Both paths
//! reconstruct the exact child artifact, evaluate scenario properties offline,
//! derive grow-only coverage identities, and produce one self-contained
//! campaign observation candidate.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use crucible_campaign::{
    AssertionViolationWitness, AttemptStartMode, BoundedStopProof, CampaignCodecError,
    CampaignHash, ChoiceDiscovery, ChoiceDomainId, ChoiceOpportunityId, ConfigurationArtifact,
    ConfigurationId, CoverageProjection, MAX_OBSERVATION_CHOICE_DISCOVERIES,
    MAX_OBSERVATION_CHOICE_DISCOVERY_BYTES, Observation, ObservationCandidate,
    ObservationCondition, ObservationEventLogProof, ObservationQuantumBoundary,
    ObservationStopProof, ObservationStopSatisfaction, PolicyTimeoutKind, PropertyEvidence,
    PropertyVerdict, PropertyVerdictSet, SelectableId, Selection, SelectionOrigin, StopCondition,
    StopOutcome,
};
use crucible_engine::model::MeasurementTerminalState;
use crucible_engine::{
    AssertionPhase, Configuration, ContentHash, Decision, EngineError, EventLogCoverageObservation,
    EventLogOffset, FailureClusterReportDivergence, FailureClusterReportFailure,
    FailureGuestCrashRecord, FailurePropertyViolationRecord, FailureTimeoutBudgetKind,
    FailureTimeoutRecord, FingerprintSample, HostAssertionOutcomeKind, KernelConsoleCrashDetector,
    NetworkFaultPhase, NodeId, ObservableEventPayload, OfflineAssertionCheckError,
    OfflineAssertionChecker, QuantumOutcome, QuantumRequest, QuantumTerminalVerdict,
    SchedulerError, SchedulerEventLogEntry, SchedulerEventLogPayload,
    SchedulerOperationalFailureClass, SchedulerQuiescence, SelectionDecision, VirtualTime,
    VirtualTimeHangDetector, compare_event_log_determinism, coverage_fingerprint_from_event_log,
    try_step,
};
use crucible_qemu_host::{QemuNodeSelectablePendingRequest, QemuParkedCampaignMarker};
use crucible_qemu_protocol::SelectionReply;
use crucible_store::content_store::ContentId;
use thiserror::Error;

use crate::CrucibleResolvedAttemptStart;
use crate::guest_selectable::{
    GuestSelectableBoundaryDiagnosticStage, GuestSelectableError,
    record_guest_selectable_boundary_diagnostic, resolve_guest_selectable, selected_guest_reply,
};
use crate::qemu_campaign_lifecycle::{
    GuardedCampaignFindingOracle, GuardedCampaignFindingOracleError,
    GuardedCampaignFindingOracleEvaluation, QemuCheckpointChoiceProvenance,
    QemuExactCheckpointRefusal,
};
use crate::{
    AttemptExecutionContext, AttemptExecutionProduct, AttemptWorkerFailure, CrucibleArtifactError,
    CrucibleAttemptExecution, CrucibleFindingReplayEvidence, CrucibleMeasurementError,
    CrucibleMeasurementReplayEvidence, CrucibleObservationBoundaryEvidence,
    PreparedSemanticAttemptResult, PreparedSemanticResultCodecError, QemuFreshAttemptDriver,
    QemuFreshAttemptLifecycle, QemuFreshDriveOutcome, QemuFreshStartMaterialization,
    encode_crucible_configuration_artifact, encode_crucible_scenario_artifact,
    evaluate_crucible_measurement_publication,
    evaluate_crucible_observation_measurement_publication,
};

mod boundary_helpers;
mod drive_loop;
mod envoy_boot;
mod event_log_retention;
mod lifecycle_trait;
pub(crate) mod network_fault_boundary;
#[path = "qemu_campaign_driver/observation_candidate.rs"]
mod observation_candidate;
mod resume_progress;
mod selection_projection;
mod stop_boundary;
mod types;

pub(crate) use boundary_helpers::build_finding_candidate_boundary_evidence;
use boundary_helpers::*;
pub(crate) use drive_loop::{drive_modeled_attempt, replay_modeled_attempt_to_boundary};
use envoy_boot::EnvoyParallelBoot;
use event_log_retention::{RetainedChoiceDiscoveries, append_event_entries, append_quantum};
pub use lifecycle_trait::QemuModeledAttemptLifecycle;
use lifecycle_trait::{savepoint_event_prefix_digest, savepoint_event_prefix_digest_iter};
use network_fault_boundary::{
    InitialNetworkFaultBoundary, NetworkFaultMarkerTracker, QuantumNetworkFaultBoundary,
    discover_or_resolve_initial_network_fault_choice, discover_quantum_network_fault_choice,
    resolve_default_network_fault_choice,
};
#[cfg(test)]
use network_fault_boundary::{NetworkFaultBoundaryCheck, validate_network_fault_boundary};
use observation_candidate::{
    build_observation_candidate, build_observation_candidate_with_supplemental, project_boundary,
};
use resume_progress::report_first_restored_guest_marker;
use selection_projection::{
    has_unselected_discovery, is_next_choice_stop, produced_selections_after_start,
    validate_live_network_preselection,
};
use stop_boundary::{policy_timeout_at, reached_requested_stop, requested_attempt_stop_frontier};
use types::ModeledStop;
pub use types::{
    QemuAttemptStartReplayProof, QemuFreshModeledDriver, QemuFreshModeledDriverError,
    QemuFreshPendingObservation, QemuSavepointReplayProof, QemuSelectedResumeBoundary,
};
pub(crate) use types::{
    QemuFindingCandidateBoundaryEvidence, QemuFindingCandidateTriageInputs,
    QemuFindingReplayDriver, QemuFreshSupplementalModeledDriver, QemuSavepointReplayProbe,
};

/// Maximum scheduler entries retained by one in-memory fresh-attempt projection.
pub const MAX_QEMU_CAMPAIGN_EVENT_LOG_ENTRIES: usize = 1_000_000;

/// Maximum aggregate canonical event material retained by one fresh attempt.
pub const MAX_QEMU_CAMPAIGN_EVENT_LOG_BYTES: usize = 512 * 1024 * 1024;

/// Maximum property-by-event evaluations admitted by one fresh-attempt seal.
pub const MAX_QEMU_CAMPAIGN_ASSERTION_EVENT_VISITS: usize = 1_000_000;

/// Configurable operational bounds for modeled QEMU campaign attempt projection.
///
/// [`Default::default`] preserves [`MAX_QEMU_CAMPAIGN_EVENT_LOG_ENTRIES`],
/// [`MAX_QEMU_CAMPAIGN_EVENT_LOG_BYTES`], and
/// [`MAX_QEMU_CAMPAIGN_ASSERTION_EVENT_VISITS`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QemuCampaignDriverLimits {
    /// Maximum scheduler entries retained by one in-memory attempt projection.
    pub max_event_log_entries: usize,
    /// Maximum aggregate canonical event material retained by one attempt.
    pub max_event_log_bytes: usize,
    /// Maximum property-by-event evaluations admitted when sealing one attempt.
    pub max_assertion_event_visits: usize,
}

impl QemuCampaignDriverLimits {
    /// Returns these limits with a different retained event-log entry ceiling.
    #[must_use]
    pub const fn with_max_event_log_entries(mut self, max_event_log_entries: usize) -> Self {
        self.max_event_log_entries = max_event_log_entries;
        self
    }

    /// Returns these limits with a different retained event-log byte ceiling.
    #[must_use]
    pub const fn with_max_event_log_bytes(mut self, max_event_log_bytes: usize) -> Self {
        self.max_event_log_bytes = max_event_log_bytes;
        self
    }

    /// Returns these limits with a different assertion-event visit ceiling.
    #[must_use]
    pub const fn with_max_assertion_event_visits(
        mut self,
        max_assertion_event_visits: usize,
    ) -> Self {
        self.max_assertion_event_visits = max_assertion_event_visits;
        self
    }

    /// Validates that every configured driver bound is nonzero.
    ///
    /// # Errors
    ///
    /// Returns [`QemuFreshModeledDriverError::LimitExceeded`] when any bound is zero.
    pub fn validate(self) -> Result<(), QemuFreshModeledDriverError> {
        if self.max_event_log_entries == 0 {
            return Err(QemuFreshModeledDriverError::LimitExceeded {
                limit: "fresh-campaign-event-log-entry-count",
            });
        }
        if self.max_event_log_bytes == 0 {
            return Err(QemuFreshModeledDriverError::LimitExceeded {
                limit: "fresh-campaign-event-log-bytes",
            });
        }
        if self.max_assertion_event_visits == 0 {
            return Err(QemuFreshModeledDriverError::LimitExceeded {
                limit: "fresh-campaign-assertion-event-visits",
            });
        }
        Ok(())
    }
}

impl Default for QemuCampaignDriverLimits {
    fn default() -> Self {
        Self {
            max_event_log_entries: MAX_QEMU_CAMPAIGN_EVENT_LOG_ENTRIES,
            max_event_log_bytes: MAX_QEMU_CAMPAIGN_EVENT_LOG_BYTES,
            max_assertion_event_visits: MAX_QEMU_CAMPAIGN_ASSERTION_EVENT_VISITS,
        }
    }
}

#[cfg(test)]
mod tests;
