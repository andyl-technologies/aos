//! Shared-memory frame entries and per-node slot state.

use super::*;

#[path = "frame_node/frame_entry.rs"]
mod frame_entry;
#[path = "frame_node/futex.rs"]
mod futex;
#[path = "frame_node/preemption_mailbox.rs"]
mod preemption_mailbox;

pub use frame_entry::{
    FRAME_DELIVERY_PENDING, FRAME_DELIVERY_RETAINED, FRAME_DELIVERY_RETRY_INTERVAL_ICOUNT,
    FRAME_ENTRY_ALIGN, FRAME_ENTRY_DATA_OFFSET, FRAME_ENTRY_DELIVERY_ATTEMPTS_OFFSET,
    FRAME_ENTRY_DELIVERY_ICOUNT_OFFSET, FRAME_ENTRY_DELIVERY_STATE_OFFSET,
    FRAME_ENTRY_LAST_DELIVERY_ATTEMPT_ICOUNT_OFFSET, FRAME_ENTRY_LEN_OFFSET,
    FRAME_ENTRY_PAD_OFFSET, FRAME_ENTRY_SEQ_OFFSET, FRAME_ENTRY_SIZE, FRAME_ENTRY_SRC_NODE_OFFSET,
    FrameDeliveryAttemptError, FrameDeliveryState, FrameEntry, MAX_FRAME_DELIVERY_ATTEMPTS,
};
pub use futex::{
    FutexError, FutexWait, FutexWaitOutcome, FutexWakeResult, HostPublicationWaitOutcome,
    RegionControlError, WakeAction,
};
pub use preemption_mailbox::{
    PreemptionMailboxError, PublishedPreemptionCommand, SchedulerPreemptionCommand,
    SchedulerPreemptionKind,
};

#[path = "frame_node/layout.rs"]
mod layout;
#[path = "frame_node/runtime.rs"]
mod runtime;
#[path = "frame_node/snapshot.rs"]
mod snapshot;

pub use layout::*;
pub use snapshot::*;

#[cfg(test)]
mod control_boundary_tests {
    use super::*;

    #[test]
    fn repeated_request_and_acknowledgement_are_idempotent() {
        let slot = NodeSlot::new(KIND_VM);
        let request = slot
            .request_control_boundary(0, None)
            .unwrap_or_else(|error| panic!("first request should publish: {error}"));
        let repeated = slot
            .request_control_boundary(0, None)
            .unwrap_or_else(|error| panic!("repeated request should publish: {error}"));

        assert_eq!(request, 2);
        assert_eq!(repeated, request);
        assert_eq!(slot.acknowledge_control_boundary(), 3);
        assert_eq!(slot.acknowledge_control_boundary(), 3);
    }

    #[test]
    fn request_and_acknowledgement_wrap_through_zero() {
        let slot = NodeSlot::new(KIND_VM);
        slot.control_boundary_ack.store(u32::MAX, Ordering::Release);

        let request = slot
            .request_control_boundary(0, None)
            .unwrap_or_else(|error| panic!("wrapped request should publish: {error}"));

        assert_eq!(request, 0);
        assert_eq!(slot.acknowledge_control_boundary(), 1);
    }

    #[test]
    fn outstanding_control_request_rejects_a_changed_frontier_or_capture() {
        let slot = NodeSlot::new(KIND_VM);
        let request = slot
            .request_control_boundary(7, Some(3))
            .unwrap_or_else(|error| panic!("bound request should publish: {error}"));

        assert_eq!(request, 2);
        assert_eq!(slot.control_boundary_fault_command_frontier(), 7);
        assert_eq!(slot.control_boundary_capture_request(), Some(3));
        assert!(matches!(
            slot.request_control_boundary(8, Some(3)),
            Err(NodeSlotError::ControlBoundaryRequestChanged { .. })
        ));
        assert!(matches!(
            slot.request_control_boundary(7, Some(5)),
            Err(NodeSlotError::ControlBoundaryRequestChanged { .. })
        ));
        assert_eq!(slot.snapshot().control_boundary_ack, request);
    }
}

#[cfg(test)]
mod virtual_timer_witness_tests {
    use super::*;

    #[test]
    fn completed_virtual_timer_witness_round_trips_in_one_slot_snapshot() {
        let slot = NodeSlot::new(KIND_VM);
        assert_eq!(slot.snapshot().virtual_timer_witness, None);

        let witness = VirtualTimerFireWitness {
            generation: 7,
            deadline_ps: 500,
            deadline_tick: 63,
            armed_raw_icount: 41,
            fired_expire_ps: 500,
            fired_virtual_ps: 504,
            fired_raw_icount: 41,
            completed: 1,
            reserved: 0,
        };
        slot.publish_virtual_timer_witness(witness);

        let snapshot = slot.snapshot();
        assert_eq!(snapshot.virtual_timer_witness, Some(witness));
        assert!(snapshot.publish_gen.is_multiple_of(2));
    }
}

#[cfg(test)]
mod advance_publication_tests {
    use super::*;
    use std::sync::Arc;

    fn ceiling(max_advance_icount: u64) -> AdvanceCeiling {
        authorize_advance_ceiling(0, max_advance_icount, None)
            .unwrap_or_else(|error| panic!("test ceiling should authorize: {error}"))
    }

    #[test]
    fn full_mode_aba_changes_the_publication_sequence() {
        let slot = NodeSlot::new(KIND_VM);
        let before = slot.snapshot();

        slot.publish_scheduler_advance(ceiling(100), AdvanceStopCondition::NextAuthenticatedIdle)
            .unwrap_or_else(|error| panic!("next-idle publication should succeed: {error}"));
        slot.publish_scheduler_advance(ceiling(7), AdvanceStopCondition::Ceiling)
            .unwrap_or_else(|error| panic!("ceiling publication should succeed: {error}"));

        let after = slot.snapshot();
        assert_eq!(before.advance_stop_condition, after.advance_stop_condition);
        assert_ne!(
            before.advance_publication_sequence,
            after.advance_publication_sequence
        );
        assert_eq!(after.max_advance_icount, 7);
        assert!(after.advance_publication_sequence.is_multiple_of(2));
    }

    #[test]
    fn concurrent_publication_never_exposes_a_mixed_scheduler_tuple() {
        const ITERATIONS: usize = 10_000;

        let slot = Arc::new(NodeSlot::new(KIND_VM));
        let next_idle_slot = Arc::clone(&slot);
        let next_idle_writer = std::thread::spawn(move || {
            for _ in 0..ITERATIONS {
                next_idle_slot
                    .publish_scheduler_advance(
                        ceiling(100),
                        AdvanceStopCondition::NextAuthenticatedIdle,
                    )
                    .unwrap_or_else(|error| panic!("next-idle publication failed: {error}"));
            }
        });
        let ceiling_slot = Arc::clone(&slot);
        let ceiling_writer = std::thread::spawn(move || {
            for _ in 0..ITERATIONS {
                ceiling_slot
                    .publish_scheduler_advance(ceiling(7), AdvanceStopCondition::Ceiling)
                    .unwrap_or_else(|error| panic!("ceiling publication failed: {error}"));
            }
        });

        for _ in 0..ITERATIONS {
            let observed = slot
                .load_scheduler_advance()
                .unwrap_or_else(|error| panic!("published tuple should decode: {error}"));
            assert!(matches!(
                observed,
                (0 | 7, AdvanceStopCondition::Ceiling)
                    | (100, AdvanceStopCondition::NextAuthenticatedIdle)
            ));
        }
        next_idle_writer
            .join()
            .unwrap_or_else(|_| panic!("next-idle publication writer panicked"));
        ceiling_writer
            .join()
            .unwrap_or_else(|_| panic!("ceiling publication writer panicked"));
    }

    #[test]
    fn clone_captures_one_even_coherent_scheduler_tuple() {
        let slot = NodeSlot::new(KIND_VM);
        slot.publish_scheduler_advance(ceiling(100), AdvanceStopCondition::NextAuthenticatedIdle)
            .unwrap_or_else(|error| panic!("next-idle publication should succeed: {error}"));

        let cloned = slot.clone().snapshot();
        assert_eq!(cloned.max_advance_icount, 100);
        assert_eq!(
            cloned.advance_stop_condition,
            AdvanceStopCondition::NextAuthenticatedIdle.encode()
        );
        assert!(cloned.advance_publication_sequence.is_multiple_of(2));
    }

    #[test]
    fn unknown_stop_condition_fails_closed() {
        let slot = NodeSlot::new(KIND_VM);
        slot.advance_stop_condition.store(0xff, Ordering::Release);

        assert_eq!(
            slot.load_scheduler_advance(),
            Err(NodeSlotError::InvalidAdvanceStopCondition { encoded: 0xff })
        );
        assert!(!slot.is_runnable_after_idle_publish());
    }

    #[test]
    fn settled_advance_and_host_publication_signal_round_trip() {
        let slot = NodeSlot::new(KIND_VM);
        assert_eq!(slot.settled_ceiling_tick(), 0);
        assert_eq!(slot.settled_publication_sequence(), 0);
        assert_eq!(slot.answered_advance_sequence(), 0);
        assert_eq!(slot.host_publication_signal(), 0);
        assert_eq!(slot.host_publication_waiters(), 0);

        let seq = slot
            .publish_settled_advance(512, 4)
            .unwrap_or_else(|error| panic!("settled advance should publish: {error}"));
        assert_eq!(seq, 1);
        assert_eq!(slot.settled_ceiling_tick(), 512);
        assert_eq!(slot.settled_publication_sequence(), 1);
        assert_eq!(slot.answered_advance_sequence(), 4);
        assert_eq!(slot.host_publication_signal(), 1);

        assert_eq!(slot.register_host_publication_waiter(), 1);
        let wake = slot
            .signal_host_publication()
            .unwrap_or_else(|error| panic!("signal with waiter should succeed: {error}"));
        assert!(matches!(
            wake,
            Some(WakeAction::Wake {
                previous: 1,
                new: 2,
                ..
            })
        ));
        assert_eq!(slot.unregister_host_publication_waiter(), 0);

        let snapshot = slot.snapshot();
        assert_eq!(snapshot.settled_ceiling_tick, 512);
        assert_eq!(snapshot.settled_publication_sequence, 1);
        assert_eq!(snapshot.answered_advance_sequence, 4);
        assert_eq!(snapshot.host_publication_signal, 2);
        assert_eq!(snapshot.host_publication_waiters, 0);
        assert!(slot.reserved_bytes_are_zero());
    }

    #[test]
    fn publish_settled_icount_records_only_for_live_ceiling_advance() {
        let slot = NodeSlot::new(KIND_VM);
        slot.publish_scheduler_advance(ceiling(99), AdvanceStopCondition::Ceiling)
            .unwrap_or_else(|error| panic!("ceiling publication should succeed: {error}"));
        let (_, _, first_sequence) = slot
            .load_scheduler_advance_publication()
            .unwrap_or_else(|error| panic!("advance publication should decode: {error}"));

        // Stale ceiling publishes the reached clock without recording settlement.
        let stale = slot
            .publish_settled_icount(50, 98)
            .unwrap_or_else(|error| panic!("stale settlement should still publish clock: {error}"));
        assert!(!stale);
        assert_eq!(slot.snapshot().current_icount, 50);
        assert!(!slot.snapshot().settles_current_advance());

        // Matching ceiling records settlement tied to `first_sequence`.
        let settled = slot
            .publish_settled_icount(50, 99)
            .unwrap_or_else(|error| panic!("matching settlement should publish: {error}"));
        assert!(settled);
        let snapshot = slot.snapshot();
        assert_eq!(snapshot.current_icount, 50);
        assert_eq!(snapshot.settled_ceiling_tick, 99);
        assert_eq!(snapshot.answered_advance_sequence, first_sequence as u32);
        assert!(snapshot.settles(99, first_sequence));
        assert!(snapshot.settles_current_advance());

        // A later advance invalidates the old settlement record.
        slot.publish_scheduler_advance(ceiling(150), AdvanceStopCondition::Ceiling)
            .unwrap_or_else(|error| panic!("second ceiling should publish: {error}"));
        assert!(!slot.snapshot().settles_current_advance());
        assert!(slot.snapshot().settles(99, first_sequence));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn wait_host_publication_wakes_on_node_publication_and_times_out_when_quiet() {
        use std::time::Duration;

        let slot = Arc::new(NodeSlot::new(KIND_VM));
        let initial = slot.host_publication_signal();
        assert_eq!(
            slot.wait_host_publication(initial, Duration::from_millis(1)),
            Ok(HostPublicationWaitOutcome::TimedOut)
        );

        let observed = slot.host_publication_signal();
        let waiter = {
            let slot = Arc::clone(&slot);
            std::thread::spawn(move || slot.wait_host_publication(observed, Duration::from_secs(5)))
        };
        while slot.host_publication_waiters() == 0 {
            core::hint::spin_loop();
        }
        slot.mark_running();
        let outcome = waiter
            .join()
            .unwrap_or_else(|_| panic!("waiter thread panicked"))
            .unwrap_or_else(|error| panic!("wait_host_publication failed: {error}"));
        assert!(matches!(
            outcome,
            HostPublicationWaitOutcome::Woken | HostPublicationWaitOutcome::AlreadyPublished
        ));
        assert_eq!(slot.host_publication_waiters(), 0);
    }
}
