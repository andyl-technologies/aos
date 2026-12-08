//! Unit tests for [`QemuNodeSet`] stepping, selectable retention, and hot-fork templates.

// crucible-lint: allow panic-shortcut -- fixture setup uses panic shortcuts for failure localization.
#![allow(clippy::expect_used)]

use crucible_engine::{AdvanceOutcome, Icount};
use crucible_qemu_protocol::selectable_catalog_plan::SelectablePlanPendingRequest;
use crucible_qemu_protocol::{SelectionReply, SelectionReplyStatus, SelectionRequest};

#[cfg(target_os = "linux")]
use super::hot_fork::{validate_prepared_hot_fork_token, validate_retained_hot_fork_token};
use super::simulation_backend::parked_selectable_step;
use super::*;

#[cfg(target_os = "linux")]
#[test]
fn shutdown_closes_node_owned_unlinked_file_before_quota_release()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::fd::AsRawFd;

    let directory = tempfile::tempdir()?;
    let path = directory.path().join("vmstate.qcow2");
    let file = std::fs::File::create(&path)?;
    let descriptor_path = format!("/proc/self/fd/{}", file.as_raw_fd());
    std::fs::remove_file(&path)?;
    let retained_identity = std::fs::read_link(&descriptor_path)?;

    let node_id = NodeId {
        name: String::from("node-a"),
    };
    let mut nodes = QemuNodeSet::new();
    nodes.insert(
        node_id,
        crate::node::tests::node_set_source_with_retained_file(file)?,
    );
    SimulationBackend::shutdown(&mut nodes)?;

    assert!(nodes.nodes.is_empty());
    assert_ne!(
        std::fs::read_link(descriptor_path).ok(),
        Some(retained_identity),
        "the shutdown node still pins an unlinked attempt inode"
    );
    Ok(())
}

#[test]
fn current_coordinate_input_consumption_is_reissuable_boundary_progress() {
    let previous = VirtualTime { ticks: 41 };
    let paused = StepObservation::from_advance_outcome(
        VirtualTime { ticks: 100 },
        AdvanceOutcome::Paused {
            at: Icount { retired: 41 },
        },
    );

    assert!(consumed_input_without_retiring(&paused, previous, 1));
    assert!(!consumed_input_without_retiring(&paused, previous, 0));

    let regressed = StepObservation::from_advance_outcome(
        VirtualTime { ticks: 100 },
        AdvanceOutcome::Paused {
            at: Icount { retired: 40 },
        },
    );
    assert!(!consumed_input_without_retiring(&regressed, previous, 1));
}

#[test]
fn fresh_stagnant_pause_is_progress_but_an_identical_repeat_is_not() {
    let previous = VirtualTime { ticks: 41 };
    let paused = StepObservation::from_advance_outcome(
        VirtualTime { ticks: 100 },
        AdvanceOutcome::Paused {
            at: Icount { retired: 41 },
        },
    );
    let first = stagnant_pause_boundary(
        &paused,
        previous,
        Some(QemuNodeIdleState {
            current_icount: Icount { retired: 41 },
            next_deadline: Some(Icount { retired: 60 }),
        }),
    );
    assert_eq!(first, Some((previous, Some(Icount { retired: 60 }))));

    let repeated = stagnant_pause_boundary(
        &paused,
        previous,
        Some(QemuNodeIdleState {
            current_icount: Icount { retired: 41 },
            next_deadline: Some(Icount { retired: 60 }),
        }),
    );
    assert_eq!(repeated, first);

    let advanced_boundary = stagnant_pause_boundary(
        &paused,
        previous,
        Some(QemuNodeIdleState {
            current_icount: Icount { retired: 41 },
            next_deadline: Some(Icount { retired: 61 }),
        }),
    );
    assert_ne!(advanced_boundary, first);

    let regressed = StepObservation::from_advance_outcome(
        VirtualTime { ticks: 100 },
        AdvanceOutcome::Paused {
            at: Icount { retired: 40 },
        },
    );
    assert_eq!(stagnant_pause_boundary(&regressed, previous, None), None);
}

#[test]
fn drained_selectable_request_remains_owned_after_delivery_failure() {
    let node = NodeId {
        name: String::from("node-a"),
    };
    let request = SelectionRequest::new(7, "product.test.selectable", "instance-a", None, 128)
        .expect("selection request");
    let pending = SelectablePlanPendingRequest::new(request, 41, 2_050, 0, 0x1000);
    let mut nodes = QemuNodeSet::new();
    nodes
        .pending_selectable_requests
        .insert(node.clone(), pending.clone());

    let first = nodes
        .drain_pending_selectable_requests()
        .expect("retained request");
    let second = nodes
        .drain_pending_selectable_requests()
        .expect("retry retained request");
    assert_eq!(first, second);
    assert_eq!(first[0].node(), &node);
    assert_eq!(first[0].pending(), &pending);

    let reply = SelectionReply::rejected(7, SelectionReplyStatus::Unavailable, [0; 32], [0; 32])
        .expect("unavailable reply");
    assert!(nodes.enqueue_selectable_reply(&first[0], &reply).is_err());
    assert_eq!(
        nodes
            .drain_pending_selectable_requests()
            .expect("request survives failed delivery"),
        first
    );
}

#[test]
fn retained_selectable_preserves_physical_pause_before_later_scheduler_ceiling() {
    let node = NodeId {
        name: String::from("choice-node"),
    };
    let request = SelectionRequest::new(7, "product.test.selectable", "instance-a", None, 128)
        .expect("selection request");
    let pending = SelectablePlanPendingRequest::new(request, 41, 2_050, 0, 0x1000);
    let mut nodes = QemuNodeSet::new();
    nodes
        .pending_selectable_requests
        .insert(node.clone(), pending);
    let retained = nodes
        .pending_selectable_requests
        .get(&node)
        .expect("retained selectable");

    let ceiling = VirtualTime { ticks: 2_250 };
    let stepped = parked_selectable_step(&node, retained, ceiling).expect("parked step");
    assert_eq!(stepped.requested_ceiling, ceiling);
    assert_eq!(stepped.reached, VirtualTime { ticks: 2_100 });
    assert_eq!(stepped.physical_stop, BackendPhysicalStop::GuestSelectable);
    assert!(stepped.applied_preemptions.is_empty());
    assert_eq!(
        stepped.outcome,
        crucible_engine::AdvanceOutcome::Paused {
            at: Icount { retired: 2_100 },
        }
    );
    assert_eq!(nodes.pending_selectable_requests.len(), 1);

    let earlier = parked_selectable_step(&node, retained, VirtualTime { ticks: 2_099 });
    assert!(matches!(earlier, Err(BackendError::Rejected { .. })));
}

#[cfg(target_os = "linux")]
#[test]
fn stale_preparation_token_cannot_authorize_a_new_qmp_transaction() {
    let process = QemuProcessIdentity {
        process_id: 41,
        start_time_ticks: 73,
        executable: std::path::PathBuf::from("qemu-system-test"),
    };
    let token = QemuNodeSetPreparedHotForkTemplate {
        node: NodeId {
            name: String::from("node-a"),
        },
        source_process: process.clone(),
        template_generation: 1,
        maximum_ring_image_bytes: usize::MAX,
        identity: QemuHotForkTemplateIdentity::new_prepared(
            ContentHash::from_bytes(b"configuration-a"),
            EventLog::new(),
            QemuLaunchResourceRequirements::from_vm_shape(128, 1, true),
        ),
    };
    let replacement = crate::QmpHotForkTemplateState::one_prepared(
        crate::QmpHotForkRequest::for_test(2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2),
    );

    let error = validate_prepared_hot_fork_token(&token, &process, &replacement)
        .expect_err("a token from the prior transaction must be stale");

    assert!(
        error
            .to_string()
            .contains("exact prepared hot-fork transaction")
    );
}

#[cfg(target_os = "linux")]
#[test]
fn reconciliation_token_accepts_only_the_same_active_transaction() {
    let process = QemuProcessIdentity {
        process_id: 41,
        start_time_ticks: 73,
        executable: std::path::PathBuf::from("qemu-system-test"),
    };
    let token = QemuNodeSetPreparedHotForkTemplate {
        node: NodeId {
            name: String::from("node-a"),
        },
        source_process: process.clone(),
        template_generation: 1,
        maximum_ring_image_bytes: usize::MAX,
        identity: QemuHotForkTemplateIdentity::new_prepared(
            ContentHash::from_bytes(b"configuration-a"),
            EventLog::new(),
            QemuLaunchResourceRequirements::from_vm_shape(128, 1, true),
        ),
    };
    let request = crate::QmpHotForkRequest::for_test(1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1);
    let draining = crate::QmpHotForkTemplateState::one_draining_without_resources(request);

    assert!(validate_retained_hot_fork_token(&token, &process, &draining).is_ok());
    assert!(validate_prepared_hot_fork_token(&token, &process, &draining).is_err());

    let reused_process = QemuProcessIdentity {
        start_time_ticks: 74,
        ..process.clone()
    };
    assert!(validate_retained_hot_fork_token(&token, &reused_process, &draining).is_err());

    let next_generation = crate::QmpHotForkTemplateState::one_draining_without_resources(
        crate::QmpHotForkRequest::for_test(2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2),
    );
    assert!(validate_retained_hot_fork_token(&token, &process, &next_generation).is_err());

    let rolled_back = crate::QmpHotForkTemplateState::one_aborted(request);
    assert!(validate_retained_hot_fork_token(&token, &process, &rolled_back).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn preparation_token_cannot_move_to_a_reused_process_id() {
    let source_process = QemuProcessIdentity {
        process_id: 41,
        start_time_ticks: 73,
        executable: std::path::PathBuf::from("qemu-system-test"),
    };
    let replacement_process = QemuProcessIdentity {
        process_id: 41,
        start_time_ticks: 74,
        executable: std::path::PathBuf::from("qemu-system-test"),
    };
    let token = QemuNodeSetPreparedHotForkTemplate {
        node: NodeId {
            name: String::from("node-a"),
        },
        source_process,
        template_generation: 1,
        maximum_ring_image_bytes: usize::MAX,
        identity: QemuHotForkTemplateIdentity::new_prepared(
            ContentHash::from_bytes(b"configuration-a"),
            EventLog::new(),
            QemuLaunchResourceRequirements::from_vm_shape(128, 1, true),
        ),
    };
    let prepared = crate::QmpHotForkTemplateState::one_prepared(
        crate::QmpHotForkRequest::for_test(1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1),
    );

    let error = validate_prepared_hot_fork_token(&token, &replacement_process, &prepared)
        .expect_err("PID reuse must not preserve a source token");

    assert!(error.to_string().contains("changed incarnation"));
}

#[cfg(target_os = "linux")]
#[test]
fn prepared_source_loan_rejects_a_stale_transaction_generation() {
    let mut nodes = QemuNodeSet::new();
    let node = NodeId {
        name: String::from("node-a"),
    };
    nodes.insert(
        node.clone(),
        crate::node::tests::node_set_hot_fork_source(false).expect("scripted QEMU source"),
    );
    let mut token = nodes
        .prepare_retained_hot_fork_template(
            &node,
            ContentHash::from_bytes(b"loan-generation"),
            EventLog::new(),
            QemuLaunchResourceRequirements::from_vm_shape(128, 1, true),
            &[],
            64 * 1024 * 1024,
        )
        .expect("prepare source");

    token.template_generation = token.template_generation.saturating_add(1);
    let error = nodes
        .prepared_hot_fork_source(&token)
        .err()
        .unwrap_or_else(|| panic!("stale generation must not mint a source loan"));

    assert!(
        error
            .to_string()
            .contains("exact prepared hot-fork transaction")
    );
}

#[cfg(target_os = "linux")]
#[test]
fn recovered_source_reprepares_without_waiting_for_a_stopped_plugin() {
    let mut nodes = QemuNodeSet::new();
    let node = NodeId {
        name: String::from("node-a"),
    };
    nodes.insert(
        node.clone(),
        crate::node::tests::node_set_hot_fork_source(false).expect("scripted QEMU source"),
    );
    let configuration = ContentHash::from_bytes(b"reusable-source");
    let resources = QemuLaunchResourceRequirements::from_vm_shape(128, 1, true);

    let first = nodes
        .prepare_retained_hot_fork_template(
            &node,
            configuration,
            EventLog::new(),
            resources,
            &[],
            64 * 1024 * 1024,
        )
        .expect("prepare running source");
    assert!(
        nodes
            .abort_retained_hot_fork_template(&node, Some(first.template_generation()))
            .expect("roll back first template")
    );

    let second = nodes
        .prepare_retained_hot_fork_template(
            &node,
            configuration,
            EventLog::new(),
            resources,
            &[],
            64 * 1024 * 1024,
        )
        .expect("reprepare the same stopped source");
    nodes
        .validate_retained_hot_fork_template(&second)
        .expect("reprepared token remains current");
    assert!(
        nodes
            .abort_retained_hot_fork_template(&node, Some(second.template_generation()))
            .expect("roll back second template")
    );
}

#[cfg(target_os = "linux")]
#[test]
fn prepared_source_loan_rejects_a_changed_process_incarnation() {
    let mut nodes = QemuNodeSet::new();
    let node = NodeId {
        name: String::from("node-a"),
    };
    nodes.insert(
        node.clone(),
        crate::node::tests::node_set_hot_fork_source(false).expect("scripted QEMU source"),
    );
    let mut token = nodes
        .prepare_retained_hot_fork_template(
            &node,
            ContentHash::from_bytes(b"loan-incarnation"),
            EventLog::new(),
            QemuLaunchResourceRequirements::from_vm_shape(128, 1, true),
            &[],
            64 * 1024 * 1024,
        )
        .expect("prepare source");

    token.source_process.start_time_ticks = token.source_process.start_time_ticks.saturating_add(1);
    let error = nodes
        .prepared_hot_fork_source(&token)
        .err()
        .unwrap_or_else(|| panic!("changed incarnation must not mint a source loan"));

    assert!(error.to_string().contains("changed incarnation"));
}

#[cfg(target_os = "linux")]
#[test]
fn authoritative_node_set_prepares_and_rolls_back_two_real_source_owners() {
    let mut nodes = QemuNodeSet::new();
    let first = NodeId {
        name: String::from("node-a"),
    };
    let second = NodeId {
        name: String::from("node-b"),
    };
    nodes.insert(
        first.clone(),
        crate::node::tests::node_set_hot_fork_source(false).expect("first scripted QEMU source"),
    );
    nodes.insert(
        second.clone(),
        crate::node::tests::node_set_hot_fork_source(false).expect("second scripted QEMU source"),
    );
    let configuration = ContentHash::from_bytes(b"two-node-source-world");
    let resources = QemuLaunchResourceRequirements::from_vm_shape(128, 1, true);

    let first_token = nodes
        .prepare_retained_hot_fork_template(
            &first,
            configuration,
            EventLog::new(),
            resources,
            &[],
            64 * 1024 * 1024,
        )
        .expect("prepare first source");
    let second_token = nodes
        .prepare_retained_hot_fork_template(
            &second,
            configuration,
            EventLog::new(),
            resources,
            &[],
            64 * 1024 * 1024,
        )
        .expect("prepare second source");

    nodes
        .validate_retained_hot_fork_template(&first_token)
        .expect("first token remains exact");
    nodes
        .validate_retained_hot_fork_template(&second_token)
        .expect("second token remains exact");
    assert!(
        nodes
            .abort_retained_hot_fork_template(&second, Some(second_token.template_generation()),)
            .expect("rollback second source")
    );
    assert!(
        nodes
            .abort_retained_hot_fork_template(&first, Some(first_token.template_generation()),)
            .expect("rollback first source")
    );
    for node in [&first, &second] {
        let source = nodes.nodes.get(node).expect("source remains installed");
        assert!(source.hot_fork_private_ring_stage().is_none());
        assert!(source.hot_fork_child_diagnostic_stage().is_none());
        assert!(source.hot_fork_child_qmp_stage().is_none());
        assert!(source.hot_fork_child_console_stage().is_none());
        assert!(source.hot_fork_plugin_endpoint_stage().is_none());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn second_source_failure_preserves_both_owners_through_rollback() {
    let mut nodes = QemuNodeSet::new();
    let first = NodeId {
        name: String::from("node-a"),
    };
    let second = NodeId {
        name: String::from("node-b"),
    };
    nodes.insert(
        first.clone(),
        crate::node::tests::node_set_hot_fork_source(false).expect("first scripted QEMU source"),
    );
    nodes.insert(
        second.clone(),
        crate::node::tests::node_set_hot_fork_source(true).expect("second scripted QEMU source"),
    );
    let configuration = ContentHash::from_bytes(b"partial-two-node-source-world");
    let resources = QemuLaunchResourceRequirements::from_vm_shape(128, 1, true);

    let first_token = nodes
        .prepare_retained_hot_fork_template(
            &first,
            configuration,
            EventLog::new(),
            resources,
            &[],
            64 * 1024 * 1024,
        )
        .expect("prepare first source");
    nodes
        .prepare_retained_hot_fork_template(
            &second,
            configuration,
            EventLog::new(),
            resources,
            &[],
            64 * 1024 * 1024,
        )
        .expect_err("second source descriptor installation must fail");

    assert!(
        nodes
            .abort_retained_hot_fork_template(&second, None)
            .expect("roll back partially prepared second source")
    );
    assert!(
        nodes
            .abort_retained_hot_fork_template(&first, Some(first_token.template_generation()))
            .expect("roll back prepared first source")
    );
    for node in [&first, &second] {
        let source = nodes.nodes.get(node).expect("source remains installed");
        assert!(source.hot_fork_private_ring_stage().is_none());
        assert!(source.hot_fork_child_diagnostic_stage().is_none());
        assert!(source.hot_fork_child_qmp_stage().is_none());
        assert!(source.hot_fork_child_console_stage().is_none());
        assert!(source.hot_fork_plugin_endpoint_stage().is_none());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn partial_source_preparation_failure_releases_transferred_host_resources() {
    let mut nodes = QemuNodeSet::new();
    let node = NodeId {
        name: String::from("node-a"),
    };
    nodes.insert(
        node.clone(),
        crate::node::tests::node_set_hot_fork_source(true).expect("scripted failing QEMU source"),
    );

    let error = nodes
        .prepare_retained_hot_fork_template(
            &node,
            ContentHash::from_bytes(b"partial-source-world"),
            EventLog::new(),
            QemuLaunchResourceRequirements::from_vm_shape(128, 1, true),
            &[],
            64 * 1024 * 1024,
        )
        .expect_err("descriptor installation should fail");
    assert!(
        error
            .to_string()
            .contains("prepare retained hot-fork template")
    );

    assert!(
        nodes
            .abort_retained_hot_fork_template(&node, None)
            .expect("rollback partially prepared source")
    );
    let source = nodes.nodes.get(&node).expect("source remains installed");
    assert!(source.hot_fork_private_ring_stage().is_none());
    assert!(source.hot_fork_child_diagnostic_stage().is_none());
    assert!(source.hot_fork_child_qmp_stage().is_none());
    assert!(source.hot_fork_child_console_stage().is_none());
    assert!(source.hot_fork_plugin_endpoint_stage().is_none());
}

#[cfg(target_os = "linux")]
#[test]
fn qmp_abort_cannot_hide_retained_host_side_template_resources() {
    let mut nodes = QemuNodeSet::new();
    let node = NodeId {
        name: String::from("node-a"),
    };
    nodes.insert(
        node.clone(),
        crate::node::tests::node_set_hot_fork_source(false).expect("scripted QEMU source"),
    );
    let token = nodes
        .prepare_retained_hot_fork_template(
            &node,
            ContentHash::from_bytes(b"externally-aborted-source"),
            EventLog::new(),
            QemuLaunchResourceRequirements::from_vm_shape(128, 1, true),
            &[],
            64 * 1024 * 1024,
        )
        .expect("prepare source");
    nodes
        .nodes
        .get_mut(&node)
        .expect("source remains installed")
        .abort_hot_fork_template()
        .expect("simulate an external QMP abort");

    let error = nodes
        .abort_retained_hot_fork_template(&node, Some(token.template_generation()))
        .expect_err("host-side stages must prevent a false reusable result");

    assert!(error.to_string().contains("host-side hot-fork resources"));
    let source = nodes.nodes.get(&node).expect("source remains installed");
    assert!(source.hot_fork_private_ring_stage().is_some());
    assert!(source.hot_fork_child_diagnostic_stage().is_some());
    assert!(source.hot_fork_child_qmp_stage().is_some());
    assert!(source.hot_fork_child_console_stage().is_some());
    assert!(source.hot_fork_plugin_endpoint_stage().is_some());
}

mod campaign_marker_parking_tests {
    use super::super::*;
    use crate::QemuLogicalTimeCalibration;
    use crucible_engine::MarkerId;

    #[test]
    fn only_exact_campaign_marker_stop_is_retained() {
        let node = NodeId {
            name: "west".to_owned(),
        };
        let marker_at = Icount { retired: 2_050 };
        let event = ObservableEvent::guest_marker(
            marker_at,
            node.clone(),
            MarkerId::from_name("fault.transport.ready"),
        );
        let stopped_at = Icount { retired: 2_100 };
        let calibration = QemuLogicalTimeCalibration {
            logical_icount: 2_100,
            raw_icount: 42,
        };

        assert_eq!(
            campaign_marker_parked_at(&node, stopped_at, calibration, std::slice::from_ref(&event)),
            Ok(Some(QemuParkedCampaignMarker {
                marker: "fault.transport.ready".to_owned(),
                marker_icount: marker_at,
                physical_raw_icount: Icount { retired: 42 },
                physical_icount: stopped_at,
            }))
        );

        let projected_marker_at = Icount { retired: 2_108 };
        let projected_event = ObservableEvent::guest_marker(
            projected_marker_at,
            node.clone(),
            MarkerId::from_name("fault.transport.ready"),
        );
        let projected_stop = Icount { retired: 2_158 };
        let projected_calibration = QemuLogicalTimeCalibration {
            logical_icount: 2_158,
            raw_icount: 42,
        };
        assert_eq!(
            campaign_marker_parked_at(
                &node,
                projected_stop,
                projected_calibration,
                std::slice::from_ref(&projected_event),
            ),
            Ok(Some(QemuParkedCampaignMarker {
                marker: "fault.transport.ready".to_owned(),
                marker_icount: projected_marker_at,
                physical_raw_icount: Icount { retired: 42 },
                physical_icount: projected_stop,
            }))
        );

        let mismatched_calibration = QemuLogicalTimeCalibration {
            logical_icount: 2_158,
            raw_icount: 43,
        };
        let mismatched_raw_event = ObservableEvent::guest_marker(
            Icount { retired: 2_058 },
            node.clone(),
            MarkerId::from_name("fault.transport.ready"),
        );
        let error = match campaign_marker_parked_at(
            &node,
            projected_stop,
            mismatched_calibration,
            std::slice::from_ref(&mismatched_raw_event),
        ) {
            Err(error) => error,
            Ok(marker) => {
                panic!("the stopped raw count must be exactly one beyond the marker: {marker:?}")
            }
        };
        assert!(error.to_string().contains(
            "CRUCIBLE-QEMU-CAMPAIGN-MARKER-BOUNDARY-V2 node=west marker=fault.transport.ready pre_raw=41 post_raw=42 observed_tick=2108 logical_offset_picoseconds=8 marker_event_raw=41 physical_stop_raw=43 physical_stop_tick=2158"
        ));

        let mismatched_logical_calibration = QemuLogicalTimeCalibration {
            logical_icount: 2_159,
            raw_icount: 42,
        };
        assert!(
            campaign_marker_parked_at(
                &node,
                projected_stop,
                mismatched_logical_calibration,
                std::slice::from_ref(&projected_event),
            )
            .is_err()
        );
        assert!(
            campaign_marker_parked_at(
                &node,
                projected_stop,
                projected_calibration,
                &[projected_event.clone(), projected_event],
            )
            .is_err()
        );

        let unrelated = ObservableEvent::guest_marker(
            marker_at,
            node.clone(),
            MarkerId::from_name("setup.complete"),
        );
        assert_eq!(
            campaign_marker_parked_at(&node, stopped_at, calibration, &[unrelated]),
            Ok(None)
        );
    }

    #[test]
    fn nonzero_logical_offset_campaign_marker_stop_validates_exact_boundary() {
        let node = NodeId {
            name: "envoy".to_owned(),
        };
        let logical_offset_picoseconds = 1_611_636_883_627_u64;
        let physical_stop_raw = 1_835_394_713_u64;
        let physical_stop_tick = 1_703_406_619_277_u64;
        let marker_tick = 1_703_406_619_227_u64;
        let calibration = QemuLogicalTimeCalibration {
            logical_icount: physical_stop_tick,
            raw_icount: physical_stop_raw,
        };
        assert_eq!(calibration.offset(), Ok(logical_offset_picoseconds));

        let exact_event = ObservableEvent::guest_marker(
            Icount {
                retired: marker_tick,
            },
            node.clone(),
            MarkerId::from_name("fault.transport.ready"),
        );
        assert_eq!(
            campaign_marker_parked_at(
                &node,
                Icount {
                    retired: physical_stop_tick,
                },
                calibration,
                std::slice::from_ref(&exact_event),
            ),
            Ok(Some(QemuParkedCampaignMarker {
                marker: "fault.transport.ready".to_owned(),
                marker_icount: Icount {
                    retired: marker_tick,
                },
                physical_raw_icount: Icount {
                    retired: physical_stop_raw,
                },
                physical_icount: Icount {
                    retired: physical_stop_tick,
                },
            }))
        );

        // Off-by-1 physical stop tick must be rejected.
        assert!(
            campaign_marker_parked_at(
                &node,
                Icount {
                    retired: physical_stop_tick + 1,
                },
                calibration,
                std::slice::from_ref(&exact_event),
            )
            .is_err()
        );

        // Non-multiple-of-50 marker above the logical offset must be rejected.
        let unaligned_event = ObservableEvent::guest_marker(
            Icount {
                retired: marker_tick + 1,
            },
            node.clone(),
            MarkerId::from_name("fault.transport.ready"),
        );
        assert!(
            campaign_marker_parked_at(
                &node,
                Icount {
                    retired: physical_stop_tick,
                },
                calibration,
                std::slice::from_ref(&unaligned_event),
            )
            .is_err()
        );

        // Marker timestamp below the calibrated logical offset must be rejected.
        let below_offset_event = ObservableEvent::guest_marker(
            Icount {
                retired: logical_offset_picoseconds - 1,
            },
            node.clone(),
            MarkerId::from_name("fault.transport.ready"),
        );
        assert!(
            campaign_marker_parked_at(
                &node,
                Icount {
                    retired: physical_stop_tick,
                },
                calibration,
                std::slice::from_ref(&below_offset_event),
            )
            .is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parked_campaign_marker_reports_ceiling_and_sends_zero_runs_while_parked() {
        use std::collections::VecDeque;

        use crate::node::test_support::hot_fork::{
            QemuTestHotForkOutcome, QemuTestQuantumBoundary,
            scripted_hot_fork_source_with_script_for_test,
        };

        let node = NodeId {
            name: String::from("router-a"),
        };
        let backend = scripted_hot_fork_source_with_script_for_test(
            QemuTestHotForkOutcome::Forked,
            vec![ObservableEvent::guest_marker(
                Icount { retired: 0 },
                node.clone(),
                MarkerId::from_name("fault.transport.ready"),
            )],
            None,
            VecDeque::new(),
            VecDeque::from([QemuTestQuantumBoundary::Paused {
                at: 50,
                next_deadline: None,
            }]),
        )
        .expect("scripted backend");
        let mut nodes = QemuNodeSet::new();
        nodes.insert(node.clone(), backend);

        // First step hits the campaign marker at physical tick 50 under
        // ceiling 5_000 and projects reached = ceiling so peers advance.
        let first = nodes
            .step_node_to(&node, VirtualTime { ticks: 5_000 })
            .expect("newly parked campaign marker");
        assert_eq!(first.requested_ceiling, VirtualTime { ticks: 5_000 });
        assert_eq!(first.reached, VirtualTime { ticks: 5_000 });
        assert_eq!(
            first.outcome,
            crucible_engine::AdvanceOutcome::Paused {
                at: Icount { retired: 50 },
            }
        );
        assert_eq!(first.physical_stop, BackendPhysicalStop::CampaignMarker);
        assert!(
            nodes
                .parked_campaign_marker(&node)
                .expect("parked")
                .is_some()
        );

        // Subsequent steps while parked send zero RUNs to QEMU (the scripted
        // boundary queue is already empty) and still project reached = ceiling.
        let second = nodes
            .step_node_to(&node, VirtualTime { ticks: 10_000 })
            .expect("already parked campaign marker");
        assert_eq!(second.requested_ceiling, VirtualTime { ticks: 10_000 });
        assert_eq!(second.reached, VirtualTime { ticks: 10_000 });
        assert_eq!(
            second.outcome,
            crucible_engine::AdvanceOutcome::Paused {
                at: Icount { retired: 50 },
            }
        );
        assert_eq!(second.physical_stop, BackendPhysicalStop::CampaignMarker);

        // A ceiling behind the physical park point must still fail closed.
        assert!(
            nodes
                .step_node_to(&node, VirtualTime { ticks: 49 })
                .is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parked_campaign_marker_clamps_inbound_delivery_coordinates_for_post_release_order() {
        use std::collections::VecDeque;

        use crate::node::test_support::hot_fork::{
            QemuTestHotForkOutcome, QemuTestQuantumBoundary,
            scripted_hot_fork_source_with_script_for_test,
        };

        let node = NodeId {
            name: String::from("router-c"),
        };
        let backend = scripted_hot_fork_source_with_script_for_test(
            QemuTestHotForkOutcome::Forked,
            vec![ObservableEvent::guest_marker(
                Icount { retired: 0 },
                node.clone(),
                MarkerId::from_name("fault.transport.ready"),
            )],
            None,
            VecDeque::new(),
            VecDeque::from([QemuTestQuantumBoundary::Paused {
                at: 50,
                next_deadline: None,
            }]),
        )
        .expect("scripted backend");
        let mut nodes = QemuNodeSet::new();
        nodes.insert(node.clone(), backend);

        // Park at physical tick 50 while scheduler ceiling advances to 5_000.
        let parked_step = nodes
            .step_node_to(&node, VirtualTime { ticks: 5_000 })
            .expect("park at campaign marker");
        assert_eq!(
            parked_step.physical_stop,
            BackendPhysicalStop::CampaignMarker
        );

        // Deliver a frame while parked at un-rebased scheduler time 4_000 (> 50);
        // it must be clamped to physical park tick 50 so post-release deliveries
        // remain non-decreasing.
        nodes
            .apply_to_node(
                &node,
                &BackendEffect::DeliverInput(crucible_engine::BackendInput {
                    node: node.clone(),
                    payload: b"while-parked".to_vec(),
                }),
                VirtualTime { ticks: 4_000 },
            )
            .expect("deliver input while parked");

        // Release the marker, then deliver a post-release frame at rebased tick 100 (< 4_000).
        nodes
            .release_parked_campaign_marker(&node, "fault.transport.ready")
            .expect("release parked marker");
        nodes
            .apply_to_node(
                &node,
                &BackendEffect::DeliverInput(crucible_engine::BackendInput {
                    node: node.clone(),
                    payload: b"post-release".to_vec(),
                }),
                VirtualTime { ticks: 100 },
            )
            .expect("deliver post-release input");

        let checkpoint = nodes
            .node_mut(&node)
            .expect("node exists")
            .replay_network_transport_checkpoint()
            .expect("checkpoint network transport");
        let delivery_ticks: Vec<u64> = checkpoint
            .inbound
            .frames
            .iter()
            .map(|frame| frame.delivery_icount)
            .collect();
        assert_eq!(delivery_ticks, vec![50, 100]);
    }
}
