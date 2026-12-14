//! Exact authored resource admission for live production network ownership.

use super::*;

fn queue_action() -> ResolvedBindingAction {
    action_with_network_effect(NetworkEffectSpecification::QueuePolicy {
        capacity_bytes: positive(64),
        capacity_frames: crucible_engine::model::BoundedCount::new(CountLimit::QueueEntries, 4)
            .unwrap_or_else(|error| panic!("test queue frame capacity: {error}")),
        discipline: crucible_engine::model::NetworkQueueDiscipline::Fifo,
        discipline_parameters: None,
        overflow: crucible_engine::model::NetworkQueueOverflow::TailDrop,
        typed_error: None,
    })
}

fn assert_resource_limit(
    result: Result<NetworkFrameApplication, SchedulerError>,
    expected_field: &'static str,
    expected_current: u64,
    expected_requested: u64,
    expected_configured: u64,
) {
    assert!(matches!(
        result,
        Err(SchedulerError::ResourceLimit {
            field,
            current,
            requested,
            configured,
            hard,
        }) if field == expected_field
            && current == expected_current
            && requested == expected_requested
            && configured == expected_configured
            && hard == FaultResourceLimits::compiled_maximum()
                .configured(expected_field)
                .unwrap_or(0)
    ));
}

fn scheduler_error<T>(result: Result<T, SchedulerError>, message: &str) -> SchedulerError {
    match result {
        Ok(_value) => panic!("{message}"),
        Err(error) => error,
    }
}

#[test]
fn pending_network_output_admission_uses_frame_and_pending_limits() {
    let opportunity = opportunity(1);
    let output = pending_medium_frame(
        &opportunity,
        10,
        crucible_engine::ResolvedNetworkFrameEffects::default(),
        vec![1, 2],
    );
    let frame_limits = FaultResourceLimits {
        network_frame_bytes: 1,
        ..FaultResourceLimits::default()
    };
    assert!(matches!(
        stage_pending_network_output(&mut Vec::new(), output.clone(), frame_limits),
        Err(SchedulerError::ResourceLimit {
            field: "network_frame_bytes",
            current: 0,
            requested: 2,
            configured: 1,
            hard,
        }) if hard == FaultResourceLimits::compiled_maximum().network_frame_bytes
    ));

    let pending_limits = FaultResourceLimits {
        network_pending_frames: 1,
        ..FaultResourceLimits::default()
    };
    let mut pending = vec![output.clone()];
    assert!(matches!(
        stage_pending_network_output(&mut pending, output, pending_limits),
        Err(SchedulerError::ResourceLimit {
            field: "network_pending_frames",
            current: 1,
            requested: 1,
            configured: 1,
            hard,
        }) if hard == FaultResourceLimits::compiled_maximum().network_pending_frames
    ));

    let mut looped = pending_medium_frame(
        &opportunity,
        10,
        crucible_engine::ResolvedNetworkFrameEffects::default(),
        vec![1],
    );
    for sequence in 0..2 {
        looped.fault_continuation = looped
            .fault_continuation
            .forwarding_mutation(
                ContentHash::from_bytes(&[sequence]),
                crucible_engine::NodeId {
                    name: String::from("receiver"),
                },
            )
            .unwrap_or_else(|| panic!("test forwarding ancestry should fit the hard bound"));
    }
    let limits = FaultResourceLimits {
        network_loop_hops: 1,
        ..FaultResourceLimits::default()
    };
    assert!(matches!(
        validate_pending_network_outputs(&[looped], limits),
        Err(SchedulerError::ResourceLimit {
            field: "network_loop_hops",
            current: 0,
            requested: 2,
            configured: 1,
            hard,
        }) if hard == FaultResourceLimits::compiled_maximum().network_loop_hops
    ));

    let duplicate = action_with_network_effect(NetworkEffectSpecification::Duplicate {
        probability: crucible_engine::model::ProbabilityMillionths::new(1_000_000)
            .unwrap_or_else(|error| panic!("duplicate probability: {error}")),
        gap_nanos: 1,
        copies: crucible_engine::model::BoundedCount::new(
            CountLimit::DuplicatesOrInstructionReplay,
            2,
        )
        .unwrap_or_else(|error| panic!("duplicate copies: {error}")),
    });
    let mut effects = crucible_engine::ResolvedNetworkFrameEffects::default();
    let mut payload = vec![1];
    let mut state = NetworkEffectRuntimeState::default();
    let limits = FaultResourceLimits {
        network_duplicates_per_frame_per_hop: 3,
        ..FaultResourceLimits::default()
    };
    apply_network_frame_action_with_limits(
        &mut payload,
        &mut effects,
        &mut state,
        FrameActionContext {
            action: &duplicate,
            opportunity: &opportunity,
            scenario_seed: ContentHash::from_bytes(b"duplicate-resource-limit"),
            topology: &crucible_engine::model::WorldFaultTopology::default(),
            resource_limits: limits,
        },
    )
    .unwrap_or_else(|error| panic!("first duplicate contribution should fit: {error}"));
    assert!(matches!(
        apply_network_frame_action_with_limits(
            &mut payload,
            &mut effects,
            &mut state,
            FrameActionContext {
                action: &duplicate,
                opportunity: &opportunity,
                scenario_seed: ContentHash::from_bytes(b"duplicate-resource-limit"),
                topology: &crucible_engine::model::WorldFaultTopology::default(),
                resource_limits: limits,
            },
        ),
        Err(SchedulerError::ResourceLimit {
            field: "network_duplicates_per_frame_per_hop",
            current: 2,
            requested: 2,
            configured: 3,
            hard,
        }) if hard == FaultResourceLimits::compiled_maximum()
            .network_duplicates_per_frame_per_hop
    ));

    let retry = action_with_network_effect(NetworkEffectSpecification::DetectedFrameError {
        kind: crucible_engine::model::DetectedFrameErrorKind::Crc,
        receiver_action: crucible_engine::model::DetectedFrameErrorAction::Retry,
        retry_delay_nanos: Some(positive(1)),
        retry_limit: Some(
            crucible_engine::model::BoundedCount::new(CountLimit::DuplicatesOrInstructionReplay, 2)
                .unwrap_or_else(|error| panic!("retry limit: {error}")),
        ),
        retry_attempts: Some(
            crucible_engine::model::BoundedCount::new(CountLimit::DuplicatesOrInstructionReplay, 2)
                .unwrap_or_else(|error| panic!("retry attempts: {error}")),
        ),
        retry_succeeds: Some(false),
        reset_nanos: None,
    });
    let limits = FaultResourceLimits {
        network_retries_per_frame_per_hop: 1,
        ..FaultResourceLimits::default()
    };
    assert!(matches!(
        apply_network_frame_action_with_limits(
            &mut payload,
            &mut crucible_engine::ResolvedNetworkFrameEffects::default(),
            &mut state,
            FrameActionContext {
                action: &retry,
                opportunity: &opportunity,
                scenario_seed: ContentHash::from_bytes(b"retry-resource-limit"),
                topology: &crucible_engine::model::WorldFaultTopology::default(),
                resource_limits: limits,
            },
        ),
        Err(SchedulerError::ResourceLimit {
            field: "network_retries_per_frame_per_hop",
            current: 0,
            requested: 2,
            configured: 1,
            hard,
        }) if hard == FaultResourceLimits::compiled_maximum()
            .network_retries_per_frame_per_hop
    ));
}

#[test]
fn queue_admission_uses_aggregate_frame_and_byte_limits() {
    for (field, limits) in [
        (
            "network_queue_frames",
            FaultResourceLimits {
                network_queue_frames: 1,
                ..FaultResourceLimits::default()
            },
        ),
        (
            "network_queue_bytes",
            FaultResourceLimits {
                network_queue_frames: 4,
                network_queue_bytes: 1,
                ..FaultResourceLimits::default()
            },
        ),
    ] {
        let action = queue_action();
        let mut state = NetworkEffectRuntimeState::default();
        let mut pending = Vec::new();
        let mut first_payload = vec![0x42];
        let mut first_effects = crucible_engine::ResolvedNetworkFrameEffects::default();
        apply_network_frame_actions_with_limits(
            &mut first_payload,
            &mut first_effects,
            std::slice::from_ref(&action),
            &opportunity(10),
            ContentHash::from_bytes(b"network-resource-limit"),
            &crucible_engine::model::WorldFaultTopology::default(),
            &mut state,
            &mut pending,
            Some(8),
            None,
            limits,
        )
        .unwrap_or_else(|error| panic!("first queue reservation should fit: {error}"));

        let mut second_payload = vec![0x43];
        let mut second_effects = crucible_engine::ResolvedNetworkFrameEffects::default();
        let result = apply_network_frame_actions_with_limits(
            &mut second_payload,
            &mut second_effects,
            &[action],
            &opportunity(11),
            ContentHash::from_bytes(b"network-resource-limit"),
            &crucible_engine::model::WorldFaultTopology::default(),
            &mut state,
            &mut pending,
            Some(8),
            None,
            limits,
        );
        assert_resource_limit(result, field, 1, 1, 1);
    }
}

#[test]
fn shared_medium_and_custody_admission_share_the_authored_queue_budget() {
    let resources = crucible_engine::model::ObjectIdSet::new(vec![id("sender-a"), id("sender-b")])
        .unwrap_or_else(|error| panic!("test medium resources: {error}"));
    let policy = id("resource-medium-policy");
    let topology = medium_topology(
        policy.clone(),
        medium_policy(
            crucible_engine::model::NetworkPolicyArbitration::Fifo,
            crucible_engine::model::NetworkPolicyCollision::DropAll,
        ),
        Vec::new(),
    );
    let action = medium_action(resources.clone(), policy.clone(), 1);
    let limits = FaultResourceLimits {
        network_queue_frames: 1,
        ..FaultResourceLimits::default()
    };
    let mut state = NetworkEffectRuntimeState::default();
    let mut first = [1_u8];
    let first_opportunity = medium_opportunity("sender-a", 1, &first);
    apply_network_shared_medium_with_limits(
        NetworkSharedMediumRuntime {
            payload: &mut first,
            effects: &mut crucible_engine::ResolvedNetworkFrameEffects::default(),
            state: &mut state,
            pending_outputs: &mut [],
        },
        FrameActionContext {
            action: &action,
            opportunity: &first_opportunity,
            scenario_seed: ContentHash::from_bytes(b"resource-medium"),
            topology: &topology,
            resource_limits: limits,
        },
        NetworkSharedMediumPolicy {
            resources: &resources,
            policy_id: &policy,
            transmit_power_femtowatts: 1,
            service_rate_bps: Some(1_000_000_000),
        },
    )
    .unwrap_or_else(|error| panic!("first medium reservation should fit: {error}"));
    let mut second = [2_u8];
    let second_opportunity = medium_opportunity("sender-b", 2, &second);
    let error = scheduler_error(
        apply_network_shared_medium_with_limits(
            NetworkSharedMediumRuntime {
                payload: &mut second,
                effects: &mut crucible_engine::ResolvedNetworkFrameEffects::default(),
                state: &mut state,
                pending_outputs: &mut [],
            },
            FrameActionContext {
                action: &action,
                opportunity: &second_opportunity,
                scenario_seed: ContentHash::from_bytes(b"resource-medium"),
                topology: &topology,
                resource_limits: limits,
            },
            NetworkSharedMediumPolicy {
                resources: &resources,
                policy_id: &policy,
                transmit_power_femtowatts: 1,
                service_rate_bps: Some(1_000_000_000),
            },
        ),
        "the second medium reservation must exceed the aggregate queue budget",
    );
    assert!(matches!(
        error,
        SchedulerError::ResourceLimit {
            field: "network_queue_frames",
            current: 1,
            requested: 1,
            configured: 1,
            hard,
        } if hard == FaultResourceLimits::compiled_maximum().network_queue_frames
    ));

    let topology = custody_topology(
        crucible_engine::model::NetworkPolicyOverflow::DropNewest,
        100,
    );
    let action = custody_action();
    let limits = FaultResourceLimits {
        network_custody_bundles: 1,
        ..FaultResourceLimits::default()
    };
    let mut state = NetworkEffectRuntimeState::default();
    let mut pending = Vec::new();
    let mut typed_response = None;
    let custody_policy = id("custody-policy");
    let contact_plan = id("contact-plan");
    apply_network_custody_queue_with_limits(
        &[1],
        CustodyQueueRuntime {
            effects: &mut crucible_engine::ResolvedNetworkFrameEffects::default(),
            state: &mut state,
            pending_outputs: &mut pending,
            typed_response: &mut typed_response,
        },
        &topology,
        &action,
        &opportunity_at(1, 0),
        CustodyQueuePolicy {
            capacity_bytes: 2,
            capacity_bundles: 2,
            expiry_duration: 8_000,
            custody_policy: &custody_policy,
            route_contact_plan: &contact_plan,
            priority: crucible_engine::model::NetworkBundlePriority::Normal,
            max_visited_hops: 8,
        },
        limits,
    )
    .unwrap_or_else(|error| panic!("first custody reservation should fit: {error}"));
    let error = scheduler_error(
        apply_network_custody_queue_with_limits(
            &[2],
            CustodyQueueRuntime {
                effects: &mut crucible_engine::ResolvedNetworkFrameEffects::default(),
                state: &mut state,
                pending_outputs: &mut pending,
                typed_response: &mut typed_response,
            },
            &topology,
            &action,
            &opportunity_at(2, 0),
            CustodyQueuePolicy {
                capacity_bytes: 2,
                capacity_bundles: 2,
                expiry_duration: 8_000,
                custody_policy: &custody_policy,
                route_contact_plan: &contact_plan,
                priority: crucible_engine::model::NetworkBundlePriority::Normal,
                max_visited_hops: 8,
            },
            limits,
        ),
        "the second custody owner must exceed its authored bundle budget",
    );
    assert!(matches!(
        error,
        SchedulerError::ResourceLimit {
            field: "network_custody_bundles",
            current: 1,
            requested: 1,
            configured: 1,
            hard,
        } if hard == FaultResourceLimits::compiled_maximum().network_custody_bundles
    ));
}

#[test]
fn contact_and_restore_admission_use_authored_aggregate_coordinates() {
    let topology = custody_topology(
        crucible_engine::model::NetworkPolicyOverflow::DropNewest,
        100,
    );
    let plan = topology
        .network_policy_artifact(&id("contact-plan"))
        .unwrap_or_else(|| panic!("contact plan"));
    let crucible_engine::model::NetworkPolicyArtifactKind::ContactPlan { intervals } =
        &plan.artifact
    else {
        panic!("contact plan type")
    };
    let mut state = NetworkEffectRuntimeState::default();
    let limits = FaultResourceLimits {
        network_contact_entries: 1,
        ..FaultResourceLimits::default()
    };
    let contact_plan = id("contact-plan");
    let sender = id("sender");
    let receiver = id("receiver");
    let error = scheduler_error(
        reserve_network_contact_service(
            &mut state,
            &topology,
            ContactServiceRequest {
                plan: &contact_plan,
                interval: &intervals[0],
                producer: &sender,
                destination: &receiver,
                now: 110_000,
                payload_bytes: 1,
                opportunity: ContentHash::from_bytes(b"resource-contact"),
            },
            &custody_action(),
            limits,
        ),
        "one new contact state plus its reservation needs two entries",
    );
    assert!(matches!(
        error,
        SchedulerError::ResourceLimit {
            field: "network_contact_entries",
            current: 0,
            requested: 2,
            configured: 1,
            hard,
        } if hard == FaultResourceLimits::compiled_maximum().network_contact_entries
    ));

    let action = action_with_network_effect(NetworkEffectSpecification::ConnectionState {
        kind: crucible_engine::model::NetworkConnectionKind::Conntrack,
        table_bound: crucible_engine::model::BoundedCount::new(CountLimit::LargeStateEntries, 2)
            .unwrap_or_else(|error| panic!("connection table bound: {error}")),
        flow_key: id("flow-key"),
        state_machine: id("flow-machine"),
        transition_event: id("flow-event"),
        overflow: crucible_engine::model::NetworkConnectionOverflow::DropNewest,
    });
    let owner = NetworkEffectStateKey::from_action(&action);
    let first_flow = ContentHash::from_bytes(b"first-flow");
    let second_flow = ContentHash::from_bytes(b"second-flow");
    let entry = NetworkConnectionEntry {
        machine: NetworkStateMachineRuntime {
            current: id("cold"),
            pending: Vec::new(),
            transition_sequence: 0,
        },
        created_by: ContentHash::from_bytes(b"connection-opportunity"),
        last_used_ticks: 0,
    };
    let mut state = NetworkEffectRuntimeState::default();
    state
        .connection_tables
        .insert(owner.clone(), BTreeMap::from([(first_flow, entry.clone())]));
    let limits = FaultResourceLimits {
        network_connection_entries: 1,
        ..FaultResourceLimits::default()
    };
    let error = scheduler_error(
        admit_network_connection_entry(&state, &owner, &second_flow, 2, limits),
        "a second aggregate connection entry must honor the authored ceiling",
    );
    assert!(matches!(
        error,
        SchedulerError::ResourceLimit {
            field: "network_connection_entries",
            current: 1,
            requested: 1,
            configured: 1,
            hard,
        } if hard == FaultResourceLimits::compiled_maximum().network_connection_entries
    ));

    state
        .connection_tables
        .get_mut(&owner)
        .unwrap_or_else(|| panic!("connection table"))
        .insert(second_flow, entry);
    let checkpoint = NetworkAdapterCheckpoint {
        semantic_version: NETWORK_ADAPTER_CHECKPOINT_VERSION,
        coordinate: None,
        coordinate_sequence: 0,
        per_coordinate_sequence: BTreeMap::new(),
        journal_sequence: 0,
        observations:
            super::super::super::storage_faults::ProductionFaultObservationJournal::default(),
        effect_state: state,
        campaign_records: Vec::new(),
        campaign_replay_identity: None,
        campaign_marker_releases: Vec::new(),
    };
    let error = scheduler_error(
        validate_network_adapter_checkpoint(&checkpoint, limits),
        "restored connection ownership must honor the authored ceiling",
    );
    assert!(matches!(
        error,
        SchedulerError::ResourceLimit {
            field: "network_connection_entries",
            current: 0,
            requested: 2,
            configured: 1,
            hard,
        } if hard == FaultResourceLimits::compiled_maximum().network_connection_entries
    ));

    let action = queue_action();
    let mut state = NetworkEffectRuntimeState::default();
    let mut pending = Vec::new();
    for sequence in [10, 11] {
        let mut payload = vec![u8::try_from(sequence).unwrap_or(0)];
        apply_network_frame_actions_with_limits(
            &mut payload,
            &mut crucible_engine::ResolvedNetworkFrameEffects::default(),
            std::slice::from_ref(&action),
            &opportunity(sequence),
            ContentHash::from_bytes(b"network-restore-limit"),
            &crucible_engine::model::WorldFaultTopology::default(),
            &mut state,
            &mut pending,
            Some(8),
            None,
            FaultResourceLimits::default(),
        )
        .unwrap_or_else(|error| panic!("checkpoint queue reservation should fit: {error}"));
    }
    let checkpoint = NetworkAdapterCheckpoint {
        semantic_version: NETWORK_ADAPTER_CHECKPOINT_VERSION,
        coordinate: Some(11),
        coordinate_sequence: 1,
        per_coordinate_sequence: BTreeMap::from([(11, 1)]),
        journal_sequence: 2,
        observations:
            super::super::super::storage_faults::ProductionFaultObservationJournal::default(),
        effect_state: state,
        campaign_records: Vec::new(),
        campaign_replay_identity: None,
        campaign_marker_releases: Vec::new(),
    };
    let limits = FaultResourceLimits {
        network_queue_frames: 1,
        ..FaultResourceLimits::default()
    };
    let error = scheduler_error(
        validate_network_adapter_checkpoint(&checkpoint, limits),
        "restored aggregate queue usage must honor the authored frame ceiling",
    );
    assert!(matches!(
        error,
        SchedulerError::ResourceLimit {
            field: "network_queue_frames",
            current: 0,
            requested: 2,
            configured: 1,
            hard,
        } if hard == FaultResourceLimits::compiled_maximum().network_queue_frames
    ));
}
