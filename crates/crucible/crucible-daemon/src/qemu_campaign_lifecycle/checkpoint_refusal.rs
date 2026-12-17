//! Why a lifecycle boundary refuses an exact checkpoint, as diagnostics name it.
//!
//! The production lifecycle names the first blocking condition through
//! [`ProductionExactCheckpointNotReady`]. Lifecycle facades that can only
//! answer readiness as a boolean report an unnamed refusal instead, so a
//! diagnostic never invents a reason the lifecycle did not give.

use std::fmt;

use crucible_engine::NodeId;

use crate::ProductionExactCheckpointNotReady;

/// Names why the current boundary cannot enter an exact checkpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QemuExactCheckpointRefusal {
    /// The production lifecycle named the first blocking condition.
    Named(ProductionExactCheckpointNotReady),
    /// The lifecycle reported only that the boundary is not ready.
    Unnamed,
}

impl QemuExactCheckpointRefusal {
    /// Maps a boolean readiness response into an unnamed refusal when not ready.
    #[must_use]
    pub const fn from_ready(ready: bool) -> Option<Self> {
        if ready { None } else { Some(Self::Unnamed) }
    }

    /// Wraps a named production lifecycle readiness refusal.
    #[must_use]
    pub fn from_production(refusal: Option<ProductionExactCheckpointNotReady>) -> Option<Self> {
        refusal.map(Self::Named)
    }

    /// Returns the stable kebab-case token naming this refusal in diagnostics.
    #[must_use]
    pub const fn token(&self) -> &'static str {
        match self {
            Self::Named(reason) => reason.token(),
            Self::Unnamed => "unnamed",
        }
    }

    /// Returns the node named by a node-scoped refusal, if any.
    #[must_use]
    pub const fn node(&self) -> Option<&NodeId> {
        match self {
            Self::Named(reason) => reason.node(),
            Self::Unnamed => None,
        }
    }
}

impl fmt::Display for QemuExactCheckpointRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Named(reason) => reason.fmt(formatter),
            Self::Unnamed => formatter.write_str("the lifecycle named no readiness reason"),
        }
    }
}

/// Forwards read-only status, exact-checkpoint readiness, marker, and diagnostic
/// [`crate::QemuFreshAttemptLifecycleOwner`] methods to an inner field.
///
/// Wrapper facades that only intercept a subset of mutating transitions (such as
/// quantum driving, selectable replies, terminal fingerprints, or shutdown)
/// invoke this macro to avoid duplicating pass-through delegation boilerplate.
macro_rules! forward_qemu_lifecycle_status_methods {
    ($field:ident) => {
        fn enable_signal_fault_campaign_promotion(&mut self) {
            crate::QemuFreshAttemptLifecycleOwner::enable_signal_fault_campaign_promotion(
                &mut self.$field,
            );
        }

        fn set_attempt_stop_frontier(
            &mut self,
            frontier: Option<crucible_engine::VirtualTime>,
        ) -> Result<(), crucible_engine::SchedulerError> {
            crate::QemuFreshAttemptLifecycleOwner::set_attempt_stop_frontier(
                &mut self.$field,
                frontier,
            )
        }

        fn set_live_network_choice_pause(&mut self, enabled: bool) {
            crate::QemuFreshAttemptLifecycleOwner::set_live_network_choice_pause(
                &mut self.$field,
                enabled,
            );
        }

        fn set_live_storage_choice_pause(&mut self, enabled: bool) {
            crate::QemuFreshAttemptLifecycleOwner::set_live_storage_choice_pause(
                &mut self.$field,
                enabled,
            );
        }

        fn set_choice_free_parallel_boot(&mut self, enabled: bool) {
            crate::QemuFreshAttemptLifecycleOwner::set_choice_free_parallel_boot(
                &mut self.$field,
                enabled,
            );
        }

        fn live_network_preselection(&self) -> Option<crucible_engine::LiveNetworkPreselection> {
            crate::QemuFreshAttemptLifecycleOwner::live_network_preselection(&self.$field)
        }

        fn live_storage_preselection(&self) -> Option<crucible_engine::LiveStoragePreselection> {
            crate::QemuFreshAttemptLifecycleOwner::live_storage_preselection(&self.$field)
        }

        fn handoff_live_network_preselection(
            &mut self,
            expected: &crucible_engine::LiveNetworkPreselection,
        ) -> Result<(), crucible_engine::SchedulerError> {
            crate::QemuFreshAttemptLifecycleOwner::handoff_live_network_preselection(
                &mut self.$field,
                expected,
            )
        }

        fn handoff_live_storage_preselection(
            &mut self,
            expected: &crucible_engine::LiveStoragePreselection,
        ) -> Result<(), crucible_engine::SchedulerError> {
            crate::QemuFreshAttemptLifecycleOwner::handoff_live_storage_preselection(
                &mut self.$field,
                expected,
            )
        }

        fn completed_quanta(&self) -> u64 {
            crate::QemuFreshAttemptLifecycleOwner::completed_quanta(&self.$field)
        }

        fn event_log_offset(
            &self,
        ) -> Result<crucible_engine::EventLogOffset, crucible_engine::SchedulerError> {
            crate::QemuFreshAttemptLifecycleOwner::event_log_offset(&self.$field)
        }

        fn terminal_verdict_for_stop(&mut self) -> Option<crucible_engine::QuantumTerminalVerdict> {
            crate::QemuFreshAttemptLifecycleOwner::terminal_verdict_for_stop(&mut self.$field)
        }

        fn prepare_terminal_checkpoint(
            &mut self,
            cause: crucible_engine::CheckpointTerminalCause,
        ) -> Result<(), crucible_engine::SchedulerError> {
            crate::QemuFreshAttemptLifecycleOwner::prepare_terminal_checkpoint(
                &mut self.$field,
                cause,
            )
        }

        fn exact_checkpoint_ready(&mut self) -> Result<bool, crucible_engine::SchedulerError> {
            crate::QemuFreshAttemptLifecycleOwner::exact_checkpoint_ready(&mut self.$field)
        }

        fn exact_checkpoint_refusal(
            &mut self,
        ) -> Result<Option<crate::QemuExactCheckpointRefusal>, crucible_engine::SchedulerError> {
            crate::QemuFreshAttemptLifecycleOwner::exact_checkpoint_refusal(&mut self.$field)
        }

        fn parked_campaign_marker(
            &mut self,
            node: &crucible_engine::NodeId,
        ) -> Result<Option<crucible_qemu_host::QemuParkedCampaignMarker>, crucible_engine::SchedulerError> {
            crate::QemuFreshAttemptLifecycleOwner::parked_campaign_marker(&mut self.$field, node)
        }

        fn release_parked_campaign_marker(
            &mut self,
            node: &crucible_engine::NodeId,
            marker: &str,
            selected: crucible_engine::ContentHash,
        ) -> Result<(), crucible_engine::SchedulerError> {
            crate::QemuFreshAttemptLifecycleOwner::release_parked_campaign_marker(
                &mut self.$field,
                node,
                marker,
                selected,
            )
        }

        fn campaign_marker_release_committed(
            &self,
            node: &crucible_engine::NodeId,
            marker: &str,
            selected: crucible_engine::ContentHash,
        ) -> Result<bool, crucible_engine::SchedulerError> {
            crate::QemuFreshAttemptLifecycleOwner::campaign_marker_release_committed(
                &self.$field,
                node,
                marker,
                selected,
            )
        }

        fn campaign_network_queues_empty(&self) -> Result<bool, crucible_engine::SchedulerError> {
            crate::QemuFreshAttemptLifecycleOwner::campaign_network_queues_empty(&self.$field)
        }

        fn drain_pending_selectable_requests(
            &mut self,
        ) -> Result<
            Vec<crucible_qemu_host::QemuNodeSelectablePendingRequest>,
            crucible_engine::SchedulerError,
        > {
            crate::QemuFreshAttemptLifecycleOwner::drain_pending_selectable_requests(
                &mut self.$field,
            )
        }

        fn has_held_host_stop(&self) -> bool {
            crate::QemuFreshAttemptLifecycleOwner::has_held_host_stop(&self.$field)
        }

        fn pending_selectable_request_time(
            &self,
            pending: &crucible_qemu_host::QemuNodeSelectablePendingRequest,
        ) -> Result<crucible_engine::VirtualTime, crucible_engine::SchedulerError> {
            crate::QemuFreshAttemptLifecycleOwner::pending_selectable_request_time(
                &self.$field,
                pending,
            )
        }

        fn capture_attempt_checkpoint(
            &mut self,
            context: &crate::AttemptExecutionContext,
        ) -> Result<crate::CapturedAttemptCheckpoint, crucible_engine::SchedulerError> {
            crate::QemuFreshAttemptLifecycleOwner::capture_attempt_checkpoint(
                &mut self.$field,
                context,
            )
        }

        fn replay_launch_profiles(
            &self,
        ) -> Result<Vec<crate::ProductionVmNodeReplayLaunchProfile>, crucible_engine::SchedulerError>
        {
            crate::QemuFreshAttemptLifecycleOwner::replay_launch_profiles(&self.$field)
        }

        fn fault_evidence_snapshot(
            &self,
        ) -> Result<crate::ProductionFaultEvidenceSnapshot, crucible_engine::SchedulerError> {
            crate::QemuFreshAttemptLifecycleOwner::fault_evidence_snapshot(&self.$field)
        }

        fn pending_network_output_count(&self) -> usize {
            crate::QemuFreshAttemptLifecycleOwner::pending_network_output_count(&self.$field)
        }

        fn unadmitted_pending_network_output_count(&self) -> usize {
            crate::QemuFreshAttemptLifecycleOwner::unadmitted_pending_network_output_count(
                &self.$field,
            )
        }

        fn reached_time_limit(&self) -> Result<bool, crucible_engine::SchedulerError> {
            crate::QemuFreshAttemptLifecycleOwner::reached_time_limit(&self.$field)
        }

        fn sample_fingerprint(
            &mut self,
            node: crucible_engine::NodeId,
        ) -> Result<crucible_engine::FingerprintSample, crucible_engine::SchedulerError> {
            crate::QemuFreshAttemptLifecycleOwner::sample_fingerprint(&mut self.$field, node)
        }

        fn resolved_effect_trace(&self) -> Result<Option<Vec<u8>>, crucible_engine::SchedulerError> {
            crate::QemuFreshAttemptLifecycleOwner::resolved_effect_trace(&self.$field)
        }
    };
}

pub(crate) use forward_qemu_lifecycle_status_methods;
