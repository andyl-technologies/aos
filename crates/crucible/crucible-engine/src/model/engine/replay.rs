//! Thin and materialized checkpoint replay reconstruction helpers.

use super::*;

pub(in crate::model) fn load_snapshot(
    configuration: &Configuration,
    checkpoint: &Checkpoint,
) -> Result<RuntimeState, EngineError> {
    validate_loadable_checkpoint(checkpoint, configuration)?;
    let scheduler = checkpoint
        .state
        .as_ref()
        .map(|state| state.scheduler.clone())
        .unwrap_or_else(|| scheduler_state_for_configuration(configuration));
    let event_log = checkpoint
        .state
        .as_ref()
        .map(|state| state.event_log)
        .unwrap_or_default();
    runtime_for_configuration_with_scheduler(
        configuration,
        checkpoint.node_blobs.clone(),
        checkpoint.node_icounts.clone(),
        scheduler,
        event_log,
    )
}

pub(in crate::model) fn runtime_for_configuration_with_scheduler(
    configuration: &Configuration,
    node_blobs: BTreeMap<NodeId, NodeBlobRef>,
    node_icounts: BTreeMap<NodeId, Icount>,
    scheduler: SchedulerState,
    event_log: EventLogOffset,
) -> Result<RuntimeState, EngineError> {
    Ok(RuntimeState {
        id: reduce(&configuration.def, &configuration.schedule)?.id,
        configuration: configuration.id(),
        node_blobs,
        node_icounts,
        scheduler,
        event_log,
    })
}

pub(in crate::model) fn replay_suffix(
    runtime: RuntimeState,
    start: &Configuration,
    suffix: &Schedule,
    target: &Configuration,
) -> Result<RuntimeState, EngineError> {
    if runtime.configuration != start.id() {
        return Err(EngineError::RuntimeConfigurationMismatch {
            runtime: runtime.id,
            expected: start.id(),
            actual: runtime.configuration,
        });
    }

    let matches_target = start.def == target.def
        && start.schedule.len().saturating_add(suffix.len()) == target.schedule.len()
        && start
            .schedule
            .iter()
            .chain(suffix.iter())
            .eq(target.schedule.iter());
    let replayed = if matches_target {
        validate_app_random_draw_cap(&target.def, &target.schedule)?;
        target.clone()
    } else {
        let mut replayed = start.clone();
        for decision in suffix.iter() {
            replayed = try_step(&replayed, decision.clone())?;
        }
        if replayed.id() != target.id() {
            return Err(EngineError::ReplayTargetMismatch {
                expected: target.id(),
                actual: replayed.id(),
            });
        }
        replayed
    };

    if !suffix.is_empty()
        && (runtime.event_log.events != 0
            || runtime.event_log.bytes != 0
            || runtime.event_log.appended_segment.is_some())
    {
        return Err(EngineError::EventLogReplayUnsupported {
            start: start.id(),
            target: target.id(),
            events: runtime.event_log.events,
        });
    }

    let node_blobs = replayed_node_blobs(&runtime.node_blobs, start, suffix, target);
    let node_icounts = replayed_node_icounts(&runtime.node_icounts, suffix);
    let mut scheduler = runtime.scheduler;
    if !suffix.is_empty() {
        scheduler.search_frontier = SearchFrontierChoices::empty();
    }
    let event_log = runtime.event_log;
    for decision in suffix.iter() {
        scheduler.apply_decision(decision);
    }
    runtime_for_configuration_with_scheduler(
        &replayed,
        node_blobs,
        node_icounts,
        scheduler,
        event_log,
    )
}

pub(in crate::model) fn scheduler_state_for_configuration(
    configuration: &Configuration,
) -> SchedulerState {
    SchedulerState::from_schedule(&configuration.schedule)
}

pub(in crate::model) fn configuration_virtual_time(configuration: &Configuration) -> VirtualTime {
    configuration
        .schedule
        .recorded_virtual_time()
        .unwrap_or(VirtualTime {
            ticks: u64::try_from(configuration.schedule.len()).unwrap_or(u64::MAX),
        })
}

pub(in crate::model) fn instantiate_thin_replay(
    graph: &TemporalGraph,
    config: &Configuration,
) -> Result<RuntimeState, EngineError> {
    if config.is_genesis() {
        let genesis =
            graph
                .genesis_snapshot(&config.def)
                .ok_or(EngineError::MissingBakedGenesis {
                    scenario: config.def.id,
                })?;
        return load_snapshot(config, &genesis.checkpoint);
    }

    if let Some(ancestor) = graph.nearest_cached_ancestor(config)? {
        let ancestor_runtime = instantiate(graph, &ancestor)?;
        let suffix = config
            .schedule
            .suffix_from(ancestor.schedule.len())
            .map_err(EngineError::SchedulePrefix)?;
        return replay_suffix(ancestor_runtime, &ancestor, &suffix, config);
    }

    let genesis = Configuration::genesis(config.def.clone());
    let genesis_runtime = instantiate(graph, &genesis)?;
    let suffix = config
        .schedule
        .suffix_from(genesis.schedule.len())
        .map_err(EngineError::SchedulePrefix)?;
    replay_suffix(genesis_runtime, &genesis, &suffix, config)
}

pub(in crate::model) fn materialized_checkpoint_for_runtime(
    configuration: &Configuration,
    runtime: RuntimeState,
) -> Result<Checkpoint, EngineError> {
    if runtime.configuration != configuration.id() {
        return Err(EngineError::RuntimeConfigurationMismatch {
            runtime: runtime.id,
            expected: configuration.id(),
            actual: runtime.configuration,
        });
    }
    let parent = immediate_parent_configuration(configuration)?;
    let state = MaterializedState::from_components(
        materialized_vm_snapshots(&runtime.node_icounts, &runtime.node_blobs),
        BTreeMap::new(),
        runtime.scheduler.clone(),
        DecisionRngState::empty(),
        runtime.event_log,
    );
    let mut checkpoint = Checkpoint::from_recorded_configuration(
        configuration,
        parent.as_ref(),
        configuration_virtual_time(configuration),
        runtime.node_icounts,
        CheckpointKind::Fat,
        runtime.node_blobs,
    )?;
    checkpoint.state = Some(state);
    Ok(checkpoint)
}

pub(in crate::model) fn validate_loadable_checkpoint(
    checkpoint: &Checkpoint,
    configuration: &Configuration,
) -> Result<(), EngineError> {
    if checkpoint.kind != CheckpointKind::Fat {
        return Err(EngineError::CheckpointNotLoadable {
            checkpoint: checkpoint.id,
            kind: checkpoint.kind,
        });
    }
    if checkpoint.configuration != configuration.id() {
        return Err(EngineError::CheckpointConfigurationMismatch {
            checkpoint: checkpoint.id,
            expected: configuration.id(),
            actual: checkpoint.configuration,
        });
    }
    if checkpoint.id != configuration.id() {
        return Err(EngineError::CheckpointIdentityMismatch {
            checkpoint: checkpoint.id,
            expected: configuration.id(),
            actual: checkpoint.id,
        });
    }
    if checkpoint.scenario_ref != configuration.def.id {
        return Err(EngineError::CheckpointTopologyMismatch {
            checkpoint: checkpoint.id,
            reason: "scenario-ref-mismatch",
        });
    }

    let expected_parent_config = immediate_parent_configuration(configuration)?;
    let (expected_parent, expected_delta) =
        checkpoint_edge(configuration, expected_parent_config.as_ref())?;
    if checkpoint.parent != expected_parent {
        return Err(EngineError::CheckpointTopologyMismatch {
            checkpoint: checkpoint.id,
            reason: "parent-mismatch",
        });
    }
    if checkpoint.schedule_delta != expected_delta {
        return Err(EngineError::CheckpointTopologyMismatch {
            checkpoint: checkpoint.id,
            reason: "schedule-delta-mismatch",
        });
    }
    validate_materialized_state(checkpoint)?;

    Ok(())
}

pub(in crate::model) fn replay_oracle_failure_rejects_cache(error: &EngineError) -> bool {
    !matches!(error, EngineError::MissingBakedGenesis { .. })
}

pub(in crate::model) fn sample_search_replay_oracle_checkpoint(
    graph: &TemporalGraph,
    configuration: &Configuration,
    checkpoint: &Checkpoint,
    sequence: u64,
    config: &SearchReplayOracleSamplingConfig,
    report: &mut SearchReplayOracleSamplingReport,
) -> Result<(), EngineError> {
    if checkpoint.kind != CheckpointKind::Fat {
        return Ok(());
    }

    report.considered += 1;
    if !config.samples(sequence, checkpoint.id) {
        report.skipped += 1;
        return Ok(());
    }

    report.sampled += 1;
    report.sampled_checkpoints.push(checkpoint.id);
    graph
        .replay_checkpoint(configuration, checkpoint)
        .map(|_| ())
        .map_err(|error| search_replay_oracle_error(sequence, error))
}

pub(in crate::model) fn merge_search_replay_oracle_sampling_report(
    total: &mut SearchReplayOracleSamplingReport,
    frontier: &SearchReplayOracleSamplingReport,
) {
    total.considered += frontier.considered;
    total.sampled += frontier.sampled;
    total.skipped += frontier.skipped;
    total
        .sampled_checkpoints
        .extend(frontier.sampled_checkpoints.iter().copied());
}

pub(in crate::model) fn search_replay_oracle_error(
    sequence: u64,
    error: EngineError,
) -> EngineError {
    match error {
        EngineError::ReplayOracleMismatch {
            checkpoint,
            expected,
            actual,
        } => EngineError::SearchReplayOracleMismatch {
            bisection: Box::new(SearchReplayOracleBisectionRequest {
                sequence,
                checkpoint,
                reason: "sampled fat checkpoint differs from thin reconstruction",
            }),
            checkpoint,
            expected,
            actual,
        },
        other => other,
    }
}

pub(in crate::model) fn sampled_search_replay_oracle_error(
    sequence: u64,
    config: &SearchReplayOracleSamplingConfig,
    error: EngineError,
) -> EngineError {
    match error {
        EngineError::ReplayOracleMismatch {
            checkpoint,
            expected,
            actual,
        } if config.samples(sequence, checkpoint) => EngineError::SearchReplayOracleMismatch {
            bisection: Box::new(SearchReplayOracleBisectionRequest {
                sequence,
                checkpoint,
                reason: "sampled fat checkpoint differs from thin reconstruction",
            }),
            checkpoint,
            expected,
            actual,
        },
        EngineError::ReplayOracleMismatch {
            checkpoint,
            expected,
            actual,
        } => EngineError::ReplayOracleMismatch {
            checkpoint,
            expected,
            actual,
        },
        other => other,
    }
}

pub(in crate::model) fn validate_materialized_state(
    checkpoint: &Checkpoint,
) -> Result<(), EngineError> {
    let state =
        checkpoint
            .state
            .as_ref()
            .ok_or(EngineError::CheckpointMaterializedStateIncomplete {
                checkpoint: checkpoint.id,
                reason: "missing-state",
            })?;
    let expected_state_id = canonical::materialized_state_hash(
        &state.vm_snapshots,
        &state.device_overlays,
        &state.scheduler,
        &state.decision_rng,
        state.event_log,
    );
    if state.id != expected_state_id {
        return Err(EngineError::CheckpointMaterializedStateIncomplete {
            checkpoint: checkpoint.id,
            reason: "materialized-state-id-mismatch",
        });
    }

    for (node, blob) in &checkpoint.node_blobs {
        let snapshot = state.vm_snapshots.get(node).ok_or(
            EngineError::CheckpointMaterializedStateIncomplete {
                checkpoint: checkpoint.id,
                reason: "missing-vm-snapshot",
            },
        )?;
        if &snapshot.blob != blob {
            return Err(EngineError::CheckpointMaterializedStateIncomplete {
                checkpoint: checkpoint.id,
                reason: "vm-snapshot-blob-mismatch",
            });
        }
        let expected_icount = checkpoint
            .node_icounts
            .get(node)
            .copied()
            .unwrap_or_default();
        if snapshot.icount != expected_icount {
            return Err(EngineError::CheckpointMaterializedStateIncomplete {
                checkpoint: checkpoint.id,
                reason: "vm-snapshot-icount-mismatch",
            });
        }
    }

    for node in checkpoint.node_icounts.keys() {
        if !state.vm_snapshots.contains_key(node) {
            return Err(EngineError::CheckpointMaterializedStateIncomplete {
                checkpoint: checkpoint.id,
                reason: "missing-icount-vm-snapshot",
            });
        }
    }
    for node in state.vm_snapshots.keys() {
        if !checkpoint.node_blobs.contains_key(node) {
            return Err(EngineError::CheckpointMaterializedStateIncomplete {
                checkpoint: checkpoint.id,
                reason: "extra-vm-snapshot",
            });
        }
    }

    Ok(())
}

pub(in crate::model) fn checkpoint_kind_label(kind: CheckpointKind) -> &'static str {
    match kind {
        CheckpointKind::Fat => "fat",
        CheckpointKind::Thin => "thin",
    }
}

pub(in crate::model) fn materialized_state_for_kind(
    kind: CheckpointKind,
    node_icounts: &BTreeMap<NodeId, Icount>,
    node_blobs: &BTreeMap<NodeId, NodeBlobRef>,
) -> Option<MaterializedState> {
    materialized_state_for_kind_with_scheduler(
        kind,
        node_icounts,
        node_blobs,
        SchedulerState::empty(),
    )
}

pub(in crate::model) fn materialized_state_for_kind_with_scheduler(
    kind: CheckpointKind,
    node_icounts: &BTreeMap<NodeId, Icount>,
    node_blobs: &BTreeMap<NodeId, NodeBlobRef>,
    scheduler: SchedulerState,
) -> Option<MaterializedState> {
    match kind {
        CheckpointKind::Fat => Some(MaterializedState::from_components(
            materialized_vm_snapshots(node_icounts, node_blobs),
            BTreeMap::new(),
            scheduler,
            DecisionRngState::empty(),
            EventLogOffset::default(),
        )),
        CheckpointKind::Thin => None,
    }
}

pub(in crate::model) fn materialized_vm_snapshots(
    node_icounts: &BTreeMap<NodeId, Icount>,
    node_blobs: &BTreeMap<NodeId, NodeBlobRef>,
) -> BTreeMap<NodeId, VmSnapshotRef> {
    node_blobs
        .iter()
        .map(|(node, blob)| {
            let icount = node_icounts.get(node).copied().unwrap_or_default();
            (node.clone(), VmSnapshotRef::new(blob.clone(), icount))
        })
        .collect()
}

pub(in crate::model) fn replayed_node_blobs(
    ancestor_blobs: &BTreeMap<NodeId, NodeBlobRef>,
    start: &Configuration,
    suffix: &Schedule,
    target: &Configuration,
) -> BTreeMap<NodeId, NodeBlobRef> {
    ancestor_blobs
        .iter()
        .map(|(node, blob)| {
            let parent = blob.content_hash();
            let delta = ContentHash::from_canonical_material(
                "crucible.model.replayed-node-blob.delta.v1",
                &format!(
                    "node={}\nstart={}\ntarget={}\nsuffix={}",
                    node.name,
                    content_hash_hex(start.id()),
                    content_hash_hex(target.id()),
                    content_hash_hex(suffix.content_hash())
                ),
            );
            let resolved = ContentHash::from_canonical_material(
                "crucible.model.replayed-node-blob.resolved.v1",
                &format!(
                    "node={}\nparent={}\ndelta={}",
                    node.name,
                    content_hash_hex(parent),
                    content_hash_hex(delta)
                ),
            );
            (
                node.clone(),
                NodeBlobRef::cow_delta(parent, delta, resolved),
            )
        })
        .collect()
}

pub(in crate::model) fn replayed_node_icounts(
    ancestor_icounts: &BTreeMap<NodeId, Icount>,
    suffix: &Schedule,
) -> BTreeMap<NodeId, Icount> {
    let delta = suffix.len() as u64;
    ancestor_icounts
        .iter()
        .map(|(node, icount)| {
            (
                node.clone(),
                Icount {
                    retired: icount.retired.saturating_add(delta),
                },
            )
        })
        .collect()
}
