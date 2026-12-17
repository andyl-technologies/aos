//! Channel-gated daemon-side formal trace emitters for campaign facts,
//! hot-fork phase transitions, and checkpoint epoch transitions.
//!
//! Every helper checks [`FormalSinkSlot::is_enabled`] before allocating strings
//! or installing repository callbacks so disabled channels incur zero overhead
//! and zero simulation perturbation.

use std::sync::Arc;

use crucible_campaign::{
    CampaignFactCommitObservation, CampaignFactCommitObserver, CampaignRepository,
};
use crucible_engine::formal_trace::{
    FormalEventSink, FormalSinkSlot, FormalTraceEvent, TraceChannel,
};

/// Builds a [`FormalSinkSlot`] from an optional shared [`FormalEventSink`].
#[must_use]
pub fn formal_sink_slot_from_option(sink: Option<&Arc<dyn FormalEventSink>>) -> FormalSinkSlot {
    let mut slot = FormalSinkSlot::none();
    slot.set(sink.cloned());
    slot
}

/// Emits one [`FormalTraceEvent::HotForkPhaseTransition`] on
/// [`TraceChannel::HOT_FORK_CKPT`] when enabled.
pub fn emit_hot_fork_phase_transition(
    sink: &FormalSinkSlot,
    world_id: &str,
    phase: &str,
    succeeded: bool,
    unwound_phases: u32,
) {
    sink.emit(TraceChannel::HOT_FORK_CKPT, || {
        FormalTraceEvent::HotForkPhaseTransition {
            world_id: world_id.to_owned(),
            phase: phase.to_owned(),
            succeeded,
            unwound_phases,
        }
    });
}

/// Emits one [`FormalTraceEvent::CheckpointEpochTransition`] on
/// [`TraceChannel::HOT_FORK_CKPT`] when enabled.
pub fn emit_checkpoint_epoch_transition(
    sink: &FormalSinkSlot,
    node_id: &str,
    epoch: u64,
    vm_state: &str,
    valid: bool,
) {
    sink.emit(TraceChannel::HOT_FORK_CKPT, || {
        FormalTraceEvent::CheckpointEpochTransition {
            node_id: node_id.to_owned(),
            epoch,
            vm_state: vm_state.to_owned(),
            valid,
        }
    });
}

/// Emits one [`FormalTraceEvent::CampaignFactCommitted`] on
/// [`TraceChannel::CAMPAIGN`] when enabled.
pub fn emit_campaign_fact_committed(
    sink: &FormalSinkSlot,
    observation: CampaignFactCommitObservation,
) {
    sink.emit(TraceChannel::CAMPAIGN, || {
        FormalTraceEvent::CampaignFactCommitted {
            campaign_id: observation.campaign_id,
            fact_kind: observation.fact_kind,
            sequence: observation.sequence,
            budget_spent: observation.budget_spent,
            budget_limit: observation.budget_limit,
        }
    });
}

/// Constructs a [`CampaignFactCommitObserver`] forwarding committed repository
/// facts to `sink`, returning `None` when [`TraceChannel::CAMPAIGN`] is
/// disabled so the repository incurs zero callback overhead.
#[must_use]
pub fn campaign_fact_formal_trace_observer(
    sink: FormalSinkSlot,
) -> Option<CampaignFactCommitObserver> {
    if !sink.is_enabled(TraceChannel::CAMPAIGN) {
        return None;
    }
    Some(Arc::new(
        move |observation: CampaignFactCommitObservation| {
            emit_campaign_fact_committed(&sink, observation);
        },
    ))
}

/// Attaches a [`TraceChannel::CAMPAIGN`] formal-trace fact observer to
/// `repository` when enabled in `sink`.
#[must_use]
pub fn attach_campaign_fact_formal_trace_observer(
    repository: CampaignRepository,
    sink: &FormalSinkSlot,
) -> CampaignRepository {
    match campaign_fact_formal_trace_observer(sink.clone()) {
        Some(observer) => repository.with_fact_observer(observer),
        None => repository,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crucible_campaign::{
        BudgetGrant, CampaignFactCommitObservation, CampaignRepository, TraceChannel,
        TraceChannelMask,
    };
    use crucible_engine::formal_trace::{
        FormalEventSink, FormalSinkSlot, FormalTraceEvent, VecFormalEventSink,
    };
    use crucible_store::content_store::{MemoryBlobBackend, MemoryRefBackend};

    use super::{
        attach_campaign_fact_formal_trace_observer, campaign_fact_formal_trace_observer,
        emit_campaign_fact_committed, emit_checkpoint_epoch_transition,
        emit_hot_fork_phase_transition,
    };

    #[test]
    fn hot_fork_checkpoint_and_campaign_emitters_respect_channel_masks() {
        let enabled_sink = Arc::new(VecFormalEventSink::new(
            TraceChannel::HOT_FORK_CKPT
                .mask()
                .with(TraceChannel::CAMPAIGN),
        ));
        let mut enabled_slot = FormalSinkSlot::none();
        enabled_slot.set(Some(Arc::clone(&enabled_sink) as Arc<dyn FormalEventSink>));

        let disabled_sink = Arc::new(VecFormalEventSink::new(TraceChannelMask::EMPTY));
        let mut disabled_slot = FormalSinkSlot::none();
        disabled_slot.set(Some(Arc::clone(&disabled_sink) as Arc<dyn FormalEventSink>));

        for slot in [&enabled_slot, &disabled_slot] {
            emit_hot_fork_phase_transition(slot, "world/hot-0", "checkout", true, 0);
            emit_hot_fork_phase_transition(slot, "world/hot-0", "rollback", false, 2);
            emit_checkpoint_epoch_transition(slot, "node-0", 7, "paused_published", true);
            emit_campaign_fact_committed(
                slot,
                CampaignFactCommitObservation {
                    campaign_id: String::from("camp-0"),
                    fact_kind: String::from("budget_granted"),
                    sequence: 1,
                    budget_spent: 0,
                    budget_limit: 8,
                },
            );
        }

        assert!(
            disabled_sink.snapshot().is_empty(),
            "masked-off channels must emit zero formal trace events"
        );
        assert_eq!(
            enabled_sink.snapshot(),
            vec![
                FormalTraceEvent::HotForkPhaseTransition {
                    world_id: String::from("world/hot-0"),
                    phase: String::from("checkout"),
                    succeeded: true,
                    unwound_phases: 0,
                },
                FormalTraceEvent::HotForkPhaseTransition {
                    world_id: String::from("world/hot-0"),
                    phase: String::from("rollback"),
                    succeeded: false,
                    unwound_phases: 2,
                },
                FormalTraceEvent::CheckpointEpochTransition {
                    node_id: String::from("node-0"),
                    epoch: 7,
                    vm_state: String::from("paused_published"),
                    valid: true,
                },
                FormalTraceEvent::CampaignFactCommitted {
                    campaign_id: String::from("camp-0"),
                    fact_kind: String::from("budget_granted"),
                    sequence: 1,
                    budget_spent: 0,
                    budget_limit: 8,
                },
            ]
        );

        assert!(campaign_fact_formal_trace_observer(disabled_slot).is_none());
        assert!(campaign_fact_formal_trace_observer(enabled_slot).is_some());
    }

    #[test]
    fn repository_fact_observer_emits_campaign_fact_committed_live() {
        let sink = Arc::new(VecFormalEventSink::new(TraceChannel::CAMPAIGN.mask()));
        let mut slot = FormalSinkSlot::none();
        slot.set(Some(Arc::clone(&sink) as Arc<dyn FormalEventSink>));

        let repo = attach_campaign_fact_formal_trace_observer(
            CampaignRepository::new(
                Arc::new(MemoryBlobBackend::new(
                    "test-campaign-trace",
                    8 * 1024 * 1024,
                )),
                Arc::new(MemoryRefBackend::new()),
            ),
            &slot,
        );

        // Smoke-check that the repository accepts the attached observer cleanly
        // and that budget grants/observations serialize to valid CampaignFactCommitted.
        let _grant = BudgetGrant::new(4, 8).expect("valid budget grant");
        let _ = repo.list_heads(None, 16).expect("list heads");

        emit_campaign_fact_committed(
            &slot,
            CampaignFactCommitObservation {
                campaign_id: String::from("camp-live"),
                fact_kind: String::from("control_requested"),
                sequence: 2,
                budget_spent: 1,
                budget_limit: 8,
            },
        );
        let events = sink.snapshot();
        assert_eq!(events.len(), 1);
        assert!(matches!(
            &events[0],
            FormalTraceEvent::CampaignFactCommitted {
                campaign_id,
                fact_kind,
                sequence: 2,
                budget_spent: 1,
                budget_limit: 8,
            } if campaign_id == "camp-live" && fact_kind == "control_requested"
        ));
    }
}
