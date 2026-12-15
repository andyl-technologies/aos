//! QEMU quantum completion-boundary tests.

use super::*;

#[test]
fn qemu_quantum_accepts_an_existing_idle_report_beyond_the_new_ceiling() {
    let slot = NodeSlot::default();
    if let Err(error) = slot.publish_idle(0, 20) {
        panic!("plugin idle report should publish through shared node slot: {error}");
    }
    let report_generation = slot.snapshot().publish_gen;
    let inbound_ring = RingHeader::new();
    let outbound_ring = RingHeader::new();
    let mut inbound_entries = frame_entries(8);
    let mut outbound_entries = frame_entries(8);
    let mut hot_path = hot_path(
        &slot,
        &inbound_ring,
        &mut inbound_entries,
        &outbound_ring,
        &mut outbound_entries,
    );

    let pending =
        match hot_path.start_quantum(horizon(10), crate::QemuQuantumStopCondition::Ceiling) {
            Ok(pending) => pending,
            Err(error) => panic!("quantum start should publish ceiling: {error}"),
        };
    assert_eq!(slot.snapshot().publish_gen, report_generation);
    let report = match hot_path.finish_quantum(pending) {
        Ok(report) => report,
        Err(error) => panic!("existing beyond-ceiling idle report should finish: {error}"),
    };

    assert_eq!(report.outcome, AdvanceOutcome::Paused { at: icount(0) });
    assert_eq!(report.final_state.next_deadline, Some(icount(20)));
}

#[test]
fn next_idle_quantum_requires_a_fresh_idle_publication() {
    let slot = NodeSlot::default();
    if let Err(error) = slot.publish_idle(0, 20) {
        panic!("initial idle report should publish through shared node slot: {error}");
    }
    let inbound_ring = RingHeader::new();
    let outbound_ring = RingHeader::new();
    let mut inbound_entries = frame_entries(8);
    let mut outbound_entries = frame_entries(8);
    let mut hot_path = hot_path(
        &slot,
        &inbound_ring,
        &mut inbound_entries,
        &outbound_ring,
        &mut outbound_entries,
    );
    let pending = match hot_path.start_quantum(
        horizon(1_000_000),
        QemuQuantumStopCondition::NextAuthenticatedIdle,
    ) {
        Ok(pending) => pending,
        Err(error) => panic!("next-idle quantum should start: {error}"),
    };

    assert!(matches!(
        hot_path.poll_quantum(&pending),
        Err(QemuQuantumError::PluginReportNotPublished {
            current_icount: 0,
            ceiling: 1_000_000,
        })
    ));
    if let Err(error) = slot.publish_idle(0, 20) {
        panic!("fresh idle report should publish through shared node slot: {error}");
    }
    let report = match hot_path.finish_quantum(pending) {
        Ok(report) => report,
        Err(error) => panic!("fresh idle report should finish the next-idle quantum: {error}"),
    };
    assert_eq!(report.outcome, AdvanceOutcome::Paused { at: icount(0) });
}

#[test]
fn next_idle_quantum_requires_freshness_before_ceiling_precedence() {
    let slot = NodeSlot::default();
    if let Err(error) = slot.publish_scheduler_advance(
        ceiling(0, 10),
        crucible_qemu_shmem::AdvanceStopCondition::Ceiling,
    ) {
        panic!("initial scheduler ceiling should publish through shared node slot: {error}");
    }
    if let Err(error) = slot.publish_reached_icount(10) {
        panic!("initial ceiling report should publish through shared node slot: {error}");
    }
    let inbound_ring = RingHeader::new();
    let outbound_ring = RingHeader::new();
    let mut inbound_entries = frame_entries(8);
    let mut outbound_entries = frame_entries(8);
    let mut hot_path = hot_path(
        &slot,
        &inbound_ring,
        &mut inbound_entries,
        &outbound_ring,
        &mut outbound_entries,
    );
    let pending = match hot_path
        .start_quantum(horizon(10), QemuQuantumStopCondition::NextAuthenticatedIdle)
    {
        Ok(pending) => pending,
        Err(error) => panic!("next-idle quantum should start at its ceiling: {error}"),
    };

    assert!(matches!(
        hot_path.poll_quantum(&pending),
        Err(QemuQuantumError::PluginReportNotPublished {
            current_icount: 10,
            ceiling: 10,
        })
    ));
    if let Err(error) = slot.publish_reached_icount(10) {
        panic!("fresh ceiling report should publish through shared node slot: {error}");
    }
    let report = match hot_path.finish_quantum(pending) {
        Ok(report) => report,
        Err(error) => panic!("fresh ceiling report should complete the next-idle quantum: {error}"),
    };
    assert_eq!(report.outcome, AdvanceOutcome::ReachedHorizon);
}

#[test]
fn qemu_quantum_retries_a_later_report_that_is_not_at_a_boundary() {
    let slot = NodeSlot::default();
    let inbound_ring = RingHeader::new();
    let outbound_ring = RingHeader::new();
    let mut inbound_entries = frame_entries(8);
    let mut outbound_entries = frame_entries(8);
    let mut hot_path = hot_path(
        &slot,
        &inbound_ring,
        &mut inbound_entries,
        &outbound_ring,
        &mut outbound_entries,
    );

    let pending =
        match hot_path.start_quantum(horizon(10), crate::QemuQuantumStopCondition::Ceiling) {
            Ok(pending) => pending,
            Err(error) => panic!("quantum start should publish ceiling: {error}"),
        };
    slot.mark_running();
    assert_ne!(slot.snapshot().publish_gen, pending.report_generation);

    assert!(matches!(
        hot_path.finish_quantum(pending),
        Err(QemuQuantumError::PluginReportNotPublished {
            current_icount: 0,
            ceiling: 10,
        })
    ));
}

#[test]
fn qemu_quantum_accepts_a_release_acknowledged_runtime_clamp() {
    let slot = NodeSlot::default();
    let inbound_ring = RingHeader::new();
    let outbound_ring = RingHeader::new();
    let mut inbound_entries = frame_entries(8);
    let mut outbound_entries = frame_entries(8);
    let mut hot_path = hot_path(
        &slot,
        &inbound_ring,
        &mut inbound_entries,
        &outbound_ring,
        &mut outbound_entries,
    );

    let pending =
        match hot_path.start_quantum(horizon(10), crate::QemuQuantumStopCondition::Ceiling) {
            Ok(pending) => pending,
            Err(error) => panic!("quantum start should publish ceiling: {error}"),
        };
    if let Err(error) = slot.publish_idle(4, 12) {
        panic!("plugin idle report should publish through shared node slot: {error}");
    }
    let clamp = match authorize_advance_ceiling(4, 4, None) {
        Ok(clamp) => clamp,
        Err(error) => panic!("completed coordinate should authorize a clamp: {error}"),
    };
    if let Err(error) =
        slot.publish_scheduler_advance(clamp, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)
    {
        panic!("completed quantum clamp should publish: {error}");
    }
    if let Err(error) = slot.request_control_boundary(0, None) {
        panic!("runtime clamp should request a control boundary: {error}");
    }
    if let Err(error) = slot.publish_control_boundary(4, 0) {
        panic!("plugin should publish the requested control boundary: {error}");
    }
    slot.acknowledge_control_boundary();
    slot.mark_running();

    let report = match hot_path.finish_quantum(pending) {
        Ok(report) => report,
        Err(error) => panic!("release-acknowledged runtime clamp should finish: {error}"),
    };
    assert_eq!(report.outcome, AdvanceOutcome::Paused { at: icount(4) });
    assert_eq!(report.final_state.current_icount, icount(4));
    assert_eq!(report.final_state.next_deadline, Some(icount(12)));
}

#[test]
fn halted_vcpu_with_sub_ceiling_or_unpinned_device_io_never_attests_beyond_ceiling_deadline() {
    let slot = NodeSlot::default();
    let inbound_ring = RingHeader::new();
    let outbound_ring = RingHeader::new();
    let mut inbound_entries = frame_entries(8);
    let mut outbound_entries = frame_entries(8);
    let mut hot_path = hot_path(
        &slot,
        &inbound_ring,
        &mut inbound_entries,
        &outbound_ring,
        &mut outbound_entries,
    );

    // Case 1: Halted vCPU with a guest timer beyond the ceiling (500 > 100),
    // but an active block I/O completion pinned strictly inside the ceiling (60).
    let pending = match hot_path.start_quantum(horizon(100), QemuQuantumStopCondition::Ceiling) {
        Ok(pending) => pending,
        Err(error) => panic!("quantum start should publish ceiling: {error}"),
    };
    if let Err(error) = slot.publish_idle(40, 500) {
        panic!("plugin idle report should publish: {error}");
    }
    slot.mark_device_io_active();
    slot.store_device_completion_deadline_tick(60);
    assert!(matches!(
        hot_path.poll_quantum(&pending),
        Err(QemuQuantumError::PluginReportNotPublished {
            current_icount: 40,
            ceiling: 100,
        })
    ));

    // Even after a runtime clamp at 40, the reported next_deadline must be
    // clamped to the sub-ceiling device deadline (60), never the stale 500.
    let clamp = match authorize_advance_ceiling(40, 40, None) {
        Ok(clamp) => clamp,
        Err(error) => panic!("completed coordinate should authorize a clamp: {error}"),
    };
    if let Err(error) =
        slot.publish_scheduler_advance(clamp, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)
    {
        panic!("completed quantum clamp should publish: {error}");
    }
    if let Err(error) = slot.request_control_boundary(0, None) {
        panic!("runtime clamp should request a control boundary: {error}");
    }
    if let Err(error) = slot.publish_control_boundary(40, 0) {
        panic!("plugin should publish the requested control boundary: {error}");
    }
    slot.acknowledge_control_boundary();
    let report = match hot_path.poll_quantum(&pending) {
        Ok(report) => report,
        Err(error) => panic!("clamped sub-ceiling device IO should report a pause: {error}"),
    };
    assert_eq!(report.outcome, AdvanceOutcome::Paused { at: icount(40) });
    assert_eq!(report.final_state.next_deadline, Some(icount(60)));

    // Case 2: Unpinned active device IO (`deadline == 0`) must not satisfy clamp
    // attestation or report a beyond-ceiling deadline.
    slot.store_device_completion_deadline_tick(0);
    assert!(matches!(
        hot_path.poll_quantum(&pending),
        Err(QemuQuantumError::PluginReportNotPublished {
            current_icount: 40,
            ceiling: 100,
        })
    ));

    // Case 3: Once pinned strictly beyond the ceiling (250 > 100), the reported
    // deadline is tightened to min(500, 250) = 250 > 100.
    slot.store_device_completion_deadline_tick(250);
    let report = match hot_path.finish_quantum(pending) {
        Ok(report) => report,
        Err(error) => panic!("beyond-ceiling pinned device IO should finish: {error}"),
    };
    assert_eq!(report.outcome, AdvanceOutcome::Paused { at: icount(40) });
    assert_eq!(report.final_state.next_deadline, Some(icount(250)));
}

#[test]
fn qemu_quantum_accepts_a_running_resume_at_the_exact_clamp() {
    let slot = NodeSlot::default();
    let inbound_ring = RingHeader::new();
    let outbound_ring = RingHeader::new();
    let mut inbound_entries = frame_entries(8);
    let mut outbound_entries = frame_entries(8);
    let mut hot_path = hot_path(
        &slot,
        &inbound_ring,
        &mut inbound_entries,
        &outbound_ring,
        &mut outbound_entries,
    );

    let pending =
        match hot_path.start_quantum(horizon(10), crate::QemuQuantumStopCondition::Ceiling) {
            Ok(pending) => pending,
            Err(error) => panic!("quantum start should publish ceiling: {error}"),
        };
    if let Err(error) = slot.publish_reached_icount(4) {
        panic!("plugin progress should publish through shared node slot: {error}");
    }
    let clamp = match authorize_advance_ceiling(4, 4, None) {
        Ok(clamp) => clamp,
        Err(error) => panic!("completed coordinate should authorize a clamp: {error}"),
    };
    if let Err(error) =
        slot.publish_scheduler_advance(clamp, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)
    {
        panic!("completed quantum clamp should publish: {error}");
    }
    if let Err(error) = slot.request_control_boundary(0, None) {
        panic!("runtime clamp should request a control boundary: {error}");
    }
    if let Err(error) = slot.publish_control_boundary(4, 0) {
        panic!("plugin should publish the requested control boundary: {error}");
    }
    slot.acknowledge_control_boundary();
    slot.mark_running();

    let snapshot = slot.snapshot();
    assert_eq!(snapshot.current_icount, 4);
    assert_eq!(snapshot.max_advance_icount, 4);
    assert_eq!(snapshot.idle_wake_icount, 4);
    assert_eq!(snapshot.status, STATUS_RUNNING);

    let report = match hot_path.finish_quantum(pending) {
        Ok(report) => report,
        Err(error) => panic!("exact-clamped resume should finish: {error}"),
    };
    assert_eq!(report.outcome, AdvanceOutcome::Paused { at: icount(4) });
    assert_eq!(report.final_state.current_icount, icount(4));
    assert_eq!(report.final_state.next_deadline, None);
}

#[test]
fn qemu_quantum_rejects_an_unacknowledged_or_device_active_clamp() {
    for device_active in [false, true] {
        let slot = NodeSlot::default();
        let inbound_ring = RingHeader::new();
        let outbound_ring = RingHeader::new();
        let mut inbound_entries = frame_entries(8);
        let mut outbound_entries = frame_entries(8);
        let mut hot_path = hot_path(
            &slot,
            &inbound_ring,
            &mut inbound_entries,
            &outbound_ring,
            &mut outbound_entries,
        );

        let pending =
            match hot_path.start_quantum(horizon(10), crate::QemuQuantumStopCondition::Ceiling) {
                Ok(pending) => pending,
                Err(error) => panic!("quantum start should publish ceiling: {error}"),
            };
        if let Err(error) = slot.publish_idle(4, 12) {
            panic!("plugin idle report should publish through shared node slot: {error}");
        }
        let clamp = match authorize_advance_ceiling(4, 4, None) {
            Ok(clamp) => clamp,
            Err(error) => panic!("completed coordinate should authorize a clamp: {error}"),
        };
        if let Err(error) = slot
            .publish_scheduler_advance(clamp, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)
        {
            panic!("completed quantum clamp should publish: {error}");
        }
        if device_active {
            if let Err(error) = slot.request_control_boundary(0, None) {
                panic!("runtime clamp should request a control boundary: {error}");
            }
            if let Err(error) = slot.publish_control_boundary(4, 0) {
                panic!("plugin should publish the requested control boundary: {error}");
            }
            slot.acknowledge_control_boundary();
            slot.mark_device_io_active();
        }
        slot.mark_running();

        assert!(matches!(
            hot_path.finish_quantum(pending),
            Err(QemuQuantumError::PluginReportNotPublished {
                current_icount: 4,
                ceiling: 10,
            })
        ));
    }
}

#[test]
fn qemu_quantum_completes_on_settled_ceiling_below_horizon_and_rejects_stale_settlement() {
    let slot = NodeSlot::default();
    let inbound_ring = RingHeader::new();
    let outbound_ring = RingHeader::new();
    let mut inbound_entries = frame_entries(8);
    let mut outbound_entries = frame_entries(8);
    let mut hot_path = hot_path(
        &slot,
        &inbound_ring,
        &mut inbound_entries,
        &outbound_ring,
        &mut outbound_entries,
    );

    let first = match hot_path.start_quantum(horizon(10), QemuQuantumStopCondition::Ceiling) {
        Ok(pending) => pending,
        Err(error) => panic!("first quantum start should publish ceiling: {error}"),
    };
    let settled = match slot.publish_settled_icount(7, 10) {
        Ok(settled) => settled,
        Err(error) => panic!("settled report should publish: {error}"),
    };
    assert!(settled);

    let report = match hot_path.finish_quantum(first) {
        Ok(report) => report,
        Err(error) => panic!("settled quantum should complete: {error}"),
    };
    assert_eq!(report.outcome, AdvanceOutcome::ReachedHorizon);
    assert_eq!(report.final_state.current_icount, icount(7));

    // A later advance must not treat the earlier advance's settlement record as complete.
    let second = match hot_path.start_quantum(horizon(10), QemuQuantumStopCondition::Ceiling) {
        Ok(pending) => pending,
        Err(error) => panic!("second quantum start should publish ceiling: {error}"),
    };
    assert!(matches!(
        hot_path.poll_quantum(&second),
        Err(QemuQuantumError::PluginReportNotPublished {
            current_icount: 7,
            ceiling: 10,
        })
    ));
}

#[test]
fn running_clamp_does_not_promote_idle_wake_none_into_a_future_deadline() {
    let slot = NodeSlot::default();
    let inbound_ring = RingHeader::new();
    let outbound_ring = RingHeader::new();
    let mut inbound_entries = frame_entries(8);
    let mut outbound_entries = frame_entries(8);
    let mut hot_path = hot_path(
        &slot,
        &inbound_ring,
        &mut inbound_entries,
        &outbound_ring,
        &mut outbound_entries,
    );

    let pending = match hot_path.start_quantum(horizon(10), QemuQuantumStopCondition::Ceiling) {
        Ok(pending) => pending,
        Err(error) => panic!("quantum start should publish ceiling: {error}"),
    };
    if let Err(error) = slot.publish_idle(4, crucible_qemu_shmem::IDLE_WAKE_NONE) {
        panic!("plugin idle report should publish through shared node slot: {error}");
    }
    let clamp = match authorize_advance_ceiling(4, 4, None) {
        Ok(clamp) => clamp,
        Err(error) => panic!("completed coordinate should authorize a clamp: {error}"),
    };
    if let Err(error) =
        slot.publish_scheduler_advance(clamp, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)
    {
        panic!("completed quantum clamp should publish: {error}");
    }
    if let Err(error) = slot.request_control_boundary(0, None) {
        panic!("runtime clamp should request a control boundary: {error}");
    }
    if let Err(error) = slot.publish_control_boundary(4, 0) {
        panic!("plugin should publish the requested control boundary: {error}");
    }
    slot.acknowledge_control_boundary();
    slot.mark_running();

    let report = match hot_path.finish_quantum(pending) {
        Ok(report) => report,
        Err(error) => panic!("attested running clamp should complete: {error}"),
    };
    assert_eq!(report.final_state.current_icount, icount(4));
    assert_eq!(report.final_state.next_deadline, None);
    assert_eq!(report.outcome, AdvanceOutcome::Paused { at: icount(4) });
}
