//! Request identity, keyed choice, and volatile cache boundary regressions.

use super::*;

#[test]
fn opportunity_binds_wire_digest_range_phase_and_monotone_sequence() {
    let request = BlockRequest::read(7, 512, 1024);
    let coordinate = FaultCoordinate {
        virtual_ticks: 40,
        retired_instructions: Some(20),
    };
    let first = block_request_fault_opportunity(
        target(),
        &request,
        [3; 32],
        FaultPhase::Resolve,
        coordinate,
        11,
    )
    .unwrap_or_else(|error| panic!("opportunity should be valid: {error}"));
    let next = block_request_fault_opportunity(
        target(),
        &request,
        [3; 32],
        FaultPhase::Resolve,
        coordinate,
        12,
    )
    .unwrap_or_else(|error| panic!("opportunity should be valid: {error}"));
    let changed_wire = block_request_fault_opportunity(
        target(),
        &request,
        [4; 32],
        FaultPhase::Resolve,
        coordinate,
        11,
    )
    .unwrap_or_else(|error| panic!("opportunity should be valid: {error}"));

    assert_eq!(first.operation(), FaultOperation::StorageRead);
    assert_eq!(first.phase(), FaultPhase::Resolve);
    assert_ne!(first.id(), next.id());
    assert_ne!(first.id(), changed_wire.id());
}

#[test]
fn delivery_opportunity_binds_the_computed_response() {
    let request = BlockRequest::read(7, 512, 4);
    let directive = ResolvedBlockFaultDirective::fault_free(&request, 4096);
    let delivery = BlockDeliveryOpportunity {
        request_sequence: 11,
        request: request.clone(),
        request_icount: 20,
        ready_ticks: 40,
        wire_digest: [3; 32],
        response: BlockResponse::ok(request.request_id, b"good".to_vec()),
        resolved: directive,
        required_durable_frontier: None,
    };
    let coordinate = FaultCoordinate {
        virtual_ticks: 40,
        retired_instructions: Some(20),
    };
    let first = block_delivery_fault_opportunity(target(), &delivery, coordinate)
        .unwrap_or_else(|error| panic!("delivery opportunity should be valid: {error}"));
    let mut changed = delivery;
    changed.response = BlockResponse::ok(request.request_id, b"evil".to_vec());
    let changed = block_delivery_fault_opportunity(target(), &changed, coordinate)
        .unwrap_or_else(|error| panic!("changed delivery should be valid: {error}"));

    assert_eq!(first.phase(), FaultPhase::Deliver);
    assert_ne!(first.id(), changed.id());
    assert!(matches!(
        first.payload(),
        OpportunityPayload::StorageCompletion {
            response_status: 0,
            ..
        }
    ));
}

#[test]
fn delivery_completion_payload_authenticates_the_original_request() {
    let request = BlockRequest::read(7, 512, 4);
    let wire = request
        .encode()
        .unwrap_or_else(|error| panic!("test request should encode: {error}"));
    let delivery = BlockDeliveryOpportunity {
        request_sequence: 11,
        request: request.clone(),
        request_icount: 20,
        ready_ticks: 40,
        wire_digest: *blake3::hash(&wire).as_bytes(),
        response: BlockResponse::ok(request.request_id, b"good".to_vec()),
        resolved: ResolvedBlockFaultDirective::fault_free(&request, 4096),
        required_durable_frontier: None,
    };
    let opportunity = block_delivery_fault_opportunity(
        target(),
        &delivery,
        FaultCoordinate {
            virtual_ticks: 40,
            retired_instructions: Some(20),
        },
    )
    .unwrap_or_else(|error| panic!("delivery opportunity should be valid: {error}"));

    let resolved = resolve_block_fault_directive_with_capacity(
        &opaque_world(),
        &target(),
        &request,
        delivery.request_sequence,
        &opportunity,
        4096,
        context(),
        &mut unexpected_read_source,
        [],
    )
    .unwrap_or_else(|error| panic!("delivery request identity should validate: {error}"));
    assert_eq!(resolved.request_sequence, delivery.request_sequence);
}

#[test]
fn keyed_choices_are_reproducible_and_scenario_owned() {
    let latency = action(
        "keyed-choice",
        EffectLifetime::Opportunity,
        FaultPhase::Resolve,
        StorageEffectSpecification::Latency {
            operations: OperationSet::new(vec![FaultOperation::StorageRead])
                .unwrap_or_else(|error| panic!("operation set should be valid: {error}")),
            extra_nanos: 0,
            jitter_nanos: 99,
        },
        ResolvedMappingOutput::Hazard {
            probability_millionths: 1_000_000,
            fired: true,
        },
    );
    let request = BlockRequest::read(5, 512, 512);
    let first = keyed_inclusive(context(), &latency, &request, b"test-choice", u64::MAX);
    let repeated = keyed_inclusive(context(), &latency, &request, b"test-choice", u64::MAX);
    let different_seed = keyed_inclusive(
        StorageFaultResolutionContext::new(ContentHash::from_bytes(b"different-seed")),
        &latency,
        &request,
        b"test-choice",
        u64::MAX,
    );

    assert_eq!(first, repeated);
    assert_ne!(first, different_seed);
}

#[test]
fn parameter_probability_uses_the_request_keyed_draw_and_hazard_honors_authoritative_fired() {
    let parameter_latency = action(
        "small-parameter-probability",
        EffectLifetime::Opportunity,
        FaultPhase::Resolve,
        StorageEffectSpecification::Latency {
            operations: OperationSet::new(vec![FaultOperation::StorageRead])
                .unwrap_or_else(|error| panic!("operation set should be valid: {error}")),
            extra_nanos: 1,
            jitter_nanos: 0,
        },
        ResolvedMappingOutput::Parameter {
            parameter: MappedEffectParameter::Probability,
            value: SignalValue::ProbabilityMillionths(1),
        },
    );
    let request = BlockRequest::read(5, 512, 512);
    let expected = keyed_inclusive(
        context(),
        &parameter_latency,
        &request,
        b"storage.effect-probability.v1",
        999_999,
    ) < 1;

    assert_eq!(
        probability_applies(context(), &parameter_latency, &request, 1_000_000)
            .unwrap_or_else(|error| panic!("parameter probability should resolve: {error}")),
        expected
    );

    let fired_hazard = action(
        "small-hazard-fired",
        EffectLifetime::Opportunity,
        FaultPhase::Resolve,
        StorageEffectSpecification::Latency {
            operations: OperationSet::new(vec![FaultOperation::StorageRead])
                .unwrap_or_else(|error| panic!("operation set should be valid: {error}")),
            extra_nanos: 1,
            jitter_nanos: 0,
        },
        ResolvedMappingOutput::Hazard {
            probability_millionths: 1,
            fired: true,
        },
    );
    let suppressed_hazard = action(
        "large-hazard-not-fired",
        EffectLifetime::Opportunity,
        FaultPhase::Resolve,
        StorageEffectSpecification::Latency {
            operations: OperationSet::new(vec![FaultOperation::StorageRead])
                .unwrap_or_else(|error| panic!("operation set should be valid: {error}")),
            extra_nanos: 1,
            jitter_nanos: 0,
        },
        ResolvedMappingOutput::Hazard {
            probability_millionths: 999_999,
            fired: false,
        },
    );

    assert!(
        probability_applies(context(), &fired_hazard, &request, 0)
            .unwrap_or_else(|error| panic!("fired hazard should resolve: {error}"))
    );
    assert!(
        !probability_applies(context(), &suppressed_hazard, &request, 1_000_000)
            .unwrap_or_else(|error| panic!("suppressed hazard should resolve: {error}"))
    );
}

#[test]
fn opportunity_action_requires_exact_opportunity_identity() {
    let request = BlockRequest::read(9, 0, 512);
    let opportunity = opportunity(&request, FaultPhase::Resolve);
    let latency = action(
        "unbound-latency",
        EffectLifetime::Opportunity,
        FaultPhase::Resolve,
        StorageEffectSpecification::Latency {
            operations: OperationSet::new(vec![FaultOperation::StorageRead])
                .unwrap_or_else(|error| panic!("operation set should be valid: {error}")),
            extra_nanos: 1,
            jitter_nanos: 0,
        },
        ResolvedMappingOutput::Hazard {
            probability_millionths: 1_000_000,
            fired: true,
        },
    );

    assert!(matches!(
        resolve_block_fault_directive_with_capacity(
            &opaque_world(),
            &target(),
            &request,
            1,
            &opportunity,
            4096,
            context(),
            &mut unexpected_read_source,
            [&latency],
        ),
        Err(StorageFaultResolutionError::ActionIdentity { .. })
    ));
}

#[test]
fn opportunity_payload_cannot_alias_another_same_operation_request() {
    let first_request = BlockRequest::read(9, 0, 512);
    let second_request = BlockRequest::read(10, 512, 512);
    let first_opportunity = opportunity(&first_request, FaultPhase::Resolve);

    assert_eq!(
        resolve_block_fault_directive_with_capacity(
            &opaque_world(),
            &target(),
            &second_request,
            1,
            &first_opportunity,
            4096,
            context(),
            &mut unexpected_read_source,
            [],
        ),
        Err(StorageFaultResolutionError::OpportunityMismatch)
    );
}

#[test]
fn write_fragments_follow_physical_atomic_boundaries() {
    let request = BlockRequest::write(1, 6, vec![0; 12]);
    assert_eq!(
        atomic_fragments(&request, 8, &id("atomic-test"))
            .unwrap_or_else(|error| panic!("fragments should resolve: {error}")),
        vec![
            BlockFaultByteSpan {
                start: 0,
                length: 2,
            },
            BlockFaultByteSpan {
                start: 2,
                length: 8,
            },
            BlockFaultByteSpan {
                start: 10,
                length: 2,
            },
        ]
    );
}

#[test]
fn volatile_cache_loss_selection_is_exact_and_reproducible() {
    let all = action(
        "cache-loss-all",
        EffectLifetime::Impulse,
        FaultPhase::Boundary,
        StorageEffectSpecification::VolatileCacheLoss {
            selector: StorageVolatileCacheLossSelector::All,
            loss: StorageVolatileCacheLossKind::ProtectionFailure,
        },
        ResolvedMappingOutput::Impulse {
            event: SignalValue::Bytes(vec![1]),
        },
    );
    let state = BlockFaultState::write_through(4096);
    let eligible = [2, 5, 9];
    assert_eq!(
        select_volatile_cache_loss(
            context(),
            &all,
            &StorageVolatileCacheLossSelector::All,
            &state,
            &eligible,
        )
        .unwrap_or_else(|error| panic!("all selection should resolve: {error}")),
        vec![2, 5, 9]
    );
    assert_eq!(
        select_volatile_cache_loss(
            context(),
            &all,
            &StorageVolatileCacheLossSelector::AfterSequence { sequence: 2 },
            &state,
            &eligible,
        )
        .unwrap_or_else(|error| panic!("sequence selection should resolve: {error}")),
        vec![5, 9]
    );
    let subset = StorageVolatileCacheLossSelector::KeyedSubset {
        count: BoundedCount::new(CountLimit::LargeStateEntries, 2)
            .unwrap_or_else(|error| panic!("subset count should be valid: {error}")),
    };
    let first = select_volatile_cache_loss(context(), &all, &subset, &state, &eligible)
        .unwrap_or_else(|error| panic!("keyed selection should resolve: {error}"));
    let repeated = select_volatile_cache_loss(context(), &all, &subset, &state, &eligible)
        .unwrap_or_else(|error| panic!("keyed selection should repeat: {error}"));
    assert_eq!(first, repeated);
    assert_eq!(first.len(), 2);
    assert!(first.iter().all(|sequence| eligible.contains(sequence)));
}

#[test]
fn volatile_cache_loss_requires_a_boundary_event_payload() {
    let bytes = action(
        "cache-loss-bytes",
        EffectLifetime::Impulse,
        FaultPhase::Boundary,
        StorageEffectSpecification::VolatileCacheLoss {
            selector: StorageVolatileCacheLossSelector::All,
            loss: StorageVolatileCacheLossKind::PowerLoss,
        },
        ResolvedMappingOutput::Impulse {
            event: SignalValue::Bytes(vec![1]),
        },
    );
    assert!(matches!(
        resolve_volatile_cache_loss(
            &target(),
            &BlockFaultState::write_through(4096),
            context(),
            &bytes,
            VolatileCacheLossReplay::Record,
        ),
        Err(StorageFaultResolutionError::ActionIdentity { .. })
    ));

    let event = action(
        "cache-loss-event",
        EffectLifetime::Impulse,
        FaultPhase::Boundary,
        StorageEffectSpecification::VolatileCacheLoss {
            selector: StorageVolatileCacheLossSelector::All,
            loss: StorageVolatileCacheLossKind::PowerLoss,
        },
        ResolvedMappingOutput::Impulse {
            event: SignalValue::Event {
                schema: SignalId::parse("loss-event")
                    .unwrap_or_else(|error| panic!("test signal ID should be valid: {error}")),
                payload: vec![7],
            },
        },
    );
    let state = BlockFaultState::write_through(4096);
    let resolved = resolve_volatile_cache_loss(
        &target(),
        &state,
        context(),
        &event,
        VolatileCacheLossReplay::Record,
    )
    .unwrap_or_else(|error| panic!("event loss should resolve: {error}"));
    assert_eq!(resolved.entry_set_digest, state.volatile_entries_digest());
    assert!(resolved.eligible_sequences.is_empty());
    assert!(resolved.protected_sequences.is_empty());
    assert!(resolved.selected_sequences.is_empty());
    assert_eq!(resolved.durable_frontier_before, 0);
    assert_eq!(resolved.durable_frontier_after, 0);
    assert!(matches!(
        resolve_volatile_cache_loss(
            &target(),
            &state,
            context(),
            &event,
            VolatileCacheLossReplay::Locked {
                expected_entry_set_digest: [9; 32],
            },
        ),
        Err(StorageFaultResolutionError::ReplayEntrySetMismatch { .. })
    ));
    record_production_effect_rows(
        &[crucible_engine::model::EffectKind::StorageVolatileCacheLoss],
        "volatile-cache-loss-authenticates-entry-set",
        "entry-set-digest+selected-sequences+durable-frontier",
    );
}

#[test]
fn independently_sampled_storage_phases_merge_without_erasing_prior_fields() {
    let request = BlockRequest::write(77, 8, vec![1; 4]);
    let mut accumulated = ResolvedBlockFaultDirective::fault_free(&request, 4096);
    accumulated.request_sequence = 1_001;

    let mut admit = accumulated.clone();
    admit.availability = BlockFaultAvailability::Degraded;
    admit.reported_capacity_bytes = 2048;
    merge_block_fault_phase_directive(&mut accumulated, FaultPhase::Admit, admit)
        .unwrap_or_else(|error| panic!("admit phase should merge: {error}"));

    let mut resolve = ResolvedBlockFaultDirective::fault_free(&request, 4096);
    resolve.request_sequence = 1_001;
    resolve.execution_ticks = 31;
    resolve.additional_latency_nanos = 7;
    resolve.error_result = Some(BlockFaultResult::IoError);
    merge_block_fault_phase_directive(&mut accumulated, FaultPhase::Resolve, resolve)
        .unwrap_or_else(|error| panic!("resolve phase should merge: {error}"));

    let mut deliver = ResolvedBlockFaultDirective::fault_free(&request, 4096);
    deliver.request_sequence = 1_001;
    deliver.additional_latency_nanos = 11;
    merge_block_fault_phase_directive(&mut accumulated, FaultPhase::Deliver, deliver)
        .unwrap_or_else(|error| panic!("deliver phase should merge: {error}"));

    assert_eq!(accumulated.availability, BlockFaultAvailability::Degraded);
    assert_eq!(accumulated.reported_capacity_bytes, 2048);
    assert_eq!(accumulated.execution_ticks, 31);
    assert_eq!(accumulated.additional_latency_nanos, 18);
    assert_eq!(accumulated.error_result, Some(BlockFaultResult::IoError));
}

#[derive(Default)]
struct AcceptStorageSink {
    prepared: Option<crucible_engine::model::PreparedActionBatch>,
}

impl crucible_engine::model::FaultActionSink for AcceptStorageSink {
    fn prepare_batch(
        &mut self,
        actions: &[ResolvedBindingAction],
    ) -> Result<
        crucible_engine::model::PreparedActionBatch,
        Box<crucible_engine::model::RejectedActionBatch>,
    > {
        let batch = crucible_engine::model::PreparedActionBatch {
            transaction: ContentHash::from_bytes(b"storage-hazard-test-tx"),
            results: actions
                .iter()
                .map(|action| crucible_engine::model::PreparedActionResult {
                    action: action.id(),
                    precondition: None,
                    observation: crucible_engine::model::FaultObservation {
                        semantic_version: crucible_engine::model::FAULT_RUNTIME_STATE_VERSION,
                        kind: crucible_engine::model::FaultObservationKind::EffectCommitted,
                        coordinate: action.coordinate,
                        binding: Some(action.binding.clone()),
                        target: Some(action.target.clone()),
                        opportunity: action.opportunity,
                        evidence: ContentHash::from_bytes(b"storage-hazard-evidence"),
                    },
                })
                .collect(),
        };
        self.prepared = Some(batch.clone());
        Ok(batch)
    }

    fn commit_batch(
        &mut self,
        transaction: ContentHash,
    ) -> Result<
        crucible_engine::model::PreparedActionBatch,
        crucible_engine::model::FaultActionCommitError,
    > {
        self.prepared
            .take()
            .filter(|batch| batch.transaction == transaction)
            .ok_or(crucible_engine::model::FaultActionCommitError::Fatal(
                crucible_engine::model::FaultRuntimeError::UnknownAdapterTransaction,
            ))
    }

    fn abort_batch(
        &mut self,
        _transaction: ContentHash,
    ) -> Result<(), crucible_engine::model::FaultRuntimeError> {
        Ok(())
    }
}

struct EmptySignalArtifacts;

impl crucible_engine::model::SignalArtifactProvider for EmptySignalArtifacts {
    fn inverse_cdf_table(
        &self,
        _content: &ContentHash,
    ) -> Result<
        crucible_engine::model::InverseCdfTable,
        crucible_engine::model::SignalEvaluationError,
    > {
        Err(
            crucible_engine::model::SignalEvaluationError::ArtifactContentMismatch(
                ContentHash::default(),
            ),
        )
    }

    fn evaluate_artifact_source(
        &self,
        _node: &crucible_engine::model::SignalNode,
        _source: &crucible_engine::model::SignalSourceSpecification,
        _coordinate: &crucible_engine::model::SignalCoordinate,
        _same_coordinate_sequence: u64,
        _choice: &crucible_engine::model::SignalChoiceContext,
        _inputs: &[crucible_engine::model::EvaluatedSignal],
        _resource_limits: crucible_engine::model::FaultResourceLimits,
    ) -> Result<
        crucible_engine::model::EvaluatedSignal,
        crucible_engine::model::SignalEvaluationError,
    > {
        Err(
            crucible_engine::model::SignalEvaluationError::ArtifactContentMismatch(
                ContentHash::default(),
            ),
        )
    }
}

fn storage_hazard_program_and_binding(
    probability_millionths: u32,
    search: crucible_engine::model::BindingSearchPolicy,
) -> (
    crucible_engine::model::SignalProgram,
    crucible_engine::model::FaultBinding,
) {
    let signal = SignalId::parse("storage-hazard-prob")
        .unwrap_or_else(|error| panic!("signal ID should be valid: {error}"));
    let shape = crucible_engine::model::SignalShape::new(
        crucible_engine::model::SignalValueType::ProbabilityMillionths,
        crucible_engine::model::SignalUnit::ProbabilityMillionths,
        0,
    )
    .unwrap_or_else(|error| panic!("probability shape should be valid: {error}"));
    let program = crucible_engine::model::SignalProgram::new(
        vec![crucible_engine::model::SignalNode {
            id: signal.clone(),
            domain: crucible_engine::model::SignalDomain::Operation,
            output: shape,
            inputs: Vec::new(),
            kind: crucible_engine::model::SignalNodeKind::Constant {
                value: SignalValue::ProbabilityMillionths(probability_millionths),
            },
        }],
        vec![signal.clone()],
        crucible_engine::model::SignalResourceLimits::default(),
    )
    .unwrap_or_else(|error| panic!("signal program should be valid: {error}"));
    let effect = EffectRequest::new(
        EFFECT_SEMANTIC_VERSION,
        EffectLifetime::Opportunity,
        EffectSpecification::Storage(StorageEffectSpecification::OperationFailure {
            operations: OperationSet::new(vec![FaultOperation::StorageRead])
                .unwrap_or_else(|error| panic!("operation set should be valid: {error}")),
            probability: crucible_engine::model::ProbabilityMillionths::new(probability_millionths)
                .unwrap_or_else(|error| panic!("probability should be valid: {error}")),
            status: id("io-error"),
        }),
    )
    .unwrap_or_else(|error| panic!("storage effect should be valid: {error}"));
    let binding = crucible_engine::model::FaultBinding::new(
        id("storage-op-failure-hazard"),
        vec![signal],
        crucible_engine::model::BindingSampling::AtOpportunity,
        crucible_engine::model::BindingMapping::Hazard,
        crucible_engine::model::TargetSelector::Exact(
            crucible_engine::model::ResolvedTargetSet::new(vec![target()], false)
                .unwrap_or_else(|error| panic!("target set should be valid: {error}")),
        ),
        std::collections::BTreeSet::from([FaultPhase::Resolve]),
        effect,
        Some(crucible_engine::model::OpportunityFilter {
            adapter: crucible_engine::model::FaultAdapter::Storage,
            operations: OperationSet::new(vec![FaultOperation::StorageRead])
                .unwrap_or_else(|error| panic!("operation set should be valid: {error}")),
            phases: std::collections::BTreeSet::from([FaultPhase::Resolve]),
            target_kinds: std::collections::BTreeSet::from([
                crucible_engine::model::FaultTargetKind::BlockDevice,
            ]),
        }),
        search,
        crucible_engine::model::BindingObservabilityPolicy::default(),
        &program,
    )
    .unwrap_or_else(|error| panic!("storage hazard binding should be valid: {error}"));
    (program, binding)
}

#[test]
fn branch_outcome_apply_on_storage_hazard_fires_all_100_opportunities() {
    let probability = 50_000_u32;
    let (program, binding) = storage_hazard_program_and_binding(
        probability,
        crucible_engine::model::BindingSearchPolicy::BranchOutcome {
            maximum_branches: PositiveU64::new("maximum_branches", 128)
                .unwrap_or_else(|error| panic!("branch bound should be valid: {error}")),
            max_fires_per_path: None,
        },
    );
    let world = world_with_block_result("io-error", StoragePolicyResult::IoError);
    let seed = ContentHash::from_bytes(b"storage-branch-outcome-seed");
    let resolution_context = StorageFaultResolutionContext::new(seed);

    let pairs: Vec<(BlockRequest, u64, FaultOpportunity)> = (1_u64..=100)
        .map(|sequence| {
            let request = BlockRequest::read(
                u32::try_from(sequence).unwrap_or(u32::MAX),
                sequence * 512,
                512,
            );
            let wire = request
                .encode()
                .unwrap_or_else(|error| panic!("request should encode: {error}"));
            let wire_digest = *blake3::hash(&wire).as_bytes();
            let opportunity = block_request_fault_opportunity(
                target(),
                &request,
                wire_digest,
                FaultPhase::Resolve,
                FaultCoordinate {
                    virtual_ticks: sequence * 10,
                    retired_instructions: Some(sequence),
                },
                sequence,
            )
            .unwrap_or_else(|error| panic!("storage opportunity should be valid: {error}"));
            (request, sequence, opportunity)
        })
        .collect();

    let mut fired_count = 0_usize;
    for (request, sequence, opportunity) in &pairs {
        let mut discovery = crucible_engine::model::FaultBindingRuntime::new(
            &program,
            vec![binding.clone()],
            &EmptySignalArtifacts,
            crucible_engine::model::SignalBoundarySnapshot::default(),
            seed,
            crucible_engine::model::FaultResourceLimits::default(),
        )
        .unwrap_or_else(|error| panic!("discovery runtime should initialize: {error}"));
        discovery
            .evaluate_boundary(
                FaultCoordinate {
                    virtual_ticks: 0,
                    retired_instructions: Some(0),
                },
                0,
                &mut AcceptStorageSink::default(),
            )
            .unwrap_or_else(|error| panic!("discovery boundary should succeed: {error}"));
        let discovered = discovery
            .evaluate_opportunity(opportunity, 0, &mut AcceptStorageSink::default())
            .unwrap_or_else(|error| panic!("discovery evaluation should succeed: {error}"));
        let choice = &discovered.search_choices[0];
        let apply_overrides = std::collections::BTreeMap::from([(
            choice.id,
            crucible_engine::model::SearchOverride {
                candidate_index: 1,
                candidates_digest: choice.candidates_digest,
                candidate: crucible_engine::model::BindingSearchCandidate::Outcome(true),
                parent_branch: None,
            },
        )]);

        let mut runtime = crucible_engine::model::FaultBindingRuntime::new_with_search_overrides(
            &program,
            vec![binding.clone()],
            &EmptySignalArtifacts,
            crucible_engine::model::SignalBoundarySnapshot::default(),
            seed,
            crucible_engine::model::FaultResourceLimits::default(),
            apply_overrides,
        )
        .unwrap_or_else(|error| panic!("overridden runtime should initialize: {error}"));
        runtime
            .evaluate_boundary(
                FaultCoordinate {
                    virtual_ticks: 0,
                    retired_instructions: Some(0),
                },
                0,
                &mut AcceptStorageSink::default(),
            )
            .unwrap_or_else(|error| panic!("overridden boundary should succeed: {error}"));
        let evaluation = runtime
            .evaluate_opportunity(opportunity, 0, &mut AcceptStorageSink::default())
            .unwrap_or_else(|error| panic!("forced evaluation should succeed: {error}"));
        assert_eq!(evaluation.actions.len(), 1);
        assert_eq!(
            evaluation.actions[0].mapping_output.as_ref(),
            &ResolvedMappingOutput::Hazard {
                probability_millionths: probability,
                fired: true,
            }
        );
        let directive = resolve_block_fault_directive_with_capacity(
            &world,
            &target(),
            request,
            *sequence,
            opportunity,
            1_048_576,
            resolution_context,
            &mut unexpected_read_source,
            evaluation.actions.iter(),
        )
        .unwrap_or_else(|error| panic!("storage directive should resolve: {error}"));
        if directive.error_result == Some(BlockFaultResult::IoError) {
            fired_count += 1;
        }
    }
    assert_eq!(fired_count, 100);
}

#[test]
fn fixed_storage_hazard_matches_single_primary_draw_without_p_squared_attenuation() {
    let probability = 200_000_u32;
    let (program, binding) = storage_hazard_program_and_binding(
        probability,
        crucible_engine::model::BindingSearchPolicy::Fixed,
    );
    let world = world_with_block_result("io-error", StoragePolicyResult::IoError);
    let seed = ContentHash::from_bytes(b"storage-fixed-single-draw-seed");
    let resolution_context = StorageFaultResolutionContext::new(seed);

    let mut runtime = crucible_engine::model::FaultBindingRuntime::new(
        &program,
        vec![binding],
        &EmptySignalArtifacts,
        crucible_engine::model::SignalBoundarySnapshot::default(),
        seed,
        crucible_engine::model::FaultResourceLimits::default(),
    )
    .unwrap_or_else(|error| panic!("fixed runtime should initialize: {error}"));
    runtime
        .evaluate_boundary(
            FaultCoordinate {
                virtual_ticks: 0,
                retired_instructions: Some(0),
            },
            0,
            &mut AcceptStorageSink::default(),
        )
        .unwrap_or_else(|error| panic!("fixed boundary should succeed: {error}"));

    let mut primary_fires = 0_usize;
    let mut storage_fires = 0_usize;
    for sequence in 1_u64..=200 {
        let request = BlockRequest::read(
            u32::try_from(sequence).unwrap_or(u32::MAX),
            sequence * 512,
            512,
        );
        let wire = request
            .encode()
            .unwrap_or_else(|error| panic!("request should encode: {error}"));
        let wire_digest = *blake3::hash(&wire).as_bytes();
        let opportunity = block_request_fault_opportunity(
            target(),
            &request,
            wire_digest,
            FaultPhase::Resolve,
            FaultCoordinate {
                virtual_ticks: sequence * 10,
                retired_instructions: Some(sequence),
            },
            sequence,
        )
        .unwrap_or_else(|error| panic!("storage opportunity should be valid: {error}"));
        let evaluation = runtime
            .evaluate_opportunity(&opportunity, 0, &mut AcceptStorageSink::default())
            .unwrap_or_else(|error| panic!("fixed evaluation should succeed: {error}"));
        if !evaluation.actions.is_empty() {
            primary_fires += 1;
        }
        let directive = resolve_block_fault_directive_with_capacity(
            &world,
            &target(),
            &request,
            sequence,
            &opportunity,
            1_048_576,
            resolution_context,
            &mut unexpected_read_source,
            evaluation.actions.iter(),
        )
        .unwrap_or_else(|error| panic!("storage directive should resolve: {error}"));
        if directive.error_result == Some(BlockFaultResult::IoError) {
            storage_fires += 1;
        }
    }

    assert_eq!(
        storage_fires, primary_fires,
        "every primary hazard draw must fire in storage without a second adapter RNG draw"
    );
    assert!(
        (25..=60).contains(&primary_fires),
        "single-draw 20% hazard over 200 opportunities should fire ~40 times (not p^2 ~= 8), got {primary_fires}"
    );
}
