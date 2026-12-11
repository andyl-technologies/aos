//! Canonical binary codecs for scenario forms, schedules, checkpoints, and materialized state.

use super::*;

pub(in crate::model) fn write_scenario_form_binary(
    form: &ScenarioDefForm,
    writer: &mut ScenarioBinaryWriter,
) {
    writer.write_hash(form.id());
    write_world_binary(&form.world, writer);
    write_plan_binary(&form.plan, writer);
    write_properties_binary(&form.properties, writer);
    writer.write_binary_blob(form.measurements.canonical_bytes());
    writer.write_binary_blob(&form.selectables.canonical_bytes());
    writer.write_seed(form.seed);
    writer.write_u64(form.app_random_draw_cap);
}

pub(in crate::model) fn read_scenario_form_binary(
    reader: &mut ScenarioBinaryReader<'_>,
) -> Result<ScenarioDefForm, EngineError> {
    let expected = reader.read_hash()?;
    let world = read_world_binary(reader)?;
    let plan = read_plan_binary_for_scenario(&world, reader)?;
    let properties = read_properties_binary(&world, reader)?;
    let bytes = reader
        .read_binary_blob_bounded("measurement definitions", MAX_MEASUREMENT_DEFINITION_BYTES)?;
    let definitions =
        serde_json::from_slice::<Vec<MeasurementDefinition>>(bytes).map_err(|error| {
            scenario_serialization_error(format!(
                "decode canonical measurement definitions: {error}"
            ))
        })?;
    let measurements =
        MeasurementDefinitions::from_decoded_definitions(&world, &plan, &properties, definitions)?;
    if measurements.canonical_bytes() != bytes {
        return Err(scenario_serialization_error(
            "measurement definitions are not canonically encoded",
        ));
    }
    let bytes = reader.read_binary_blob_bounded(
        "scenario selectable declarations",
        MAX_SCENARIO_SELECTABLE_BYTES,
    )?;
    let selectables = ScenarioSelectables::from_canonical_bytes(&world, bytes)?;
    let seed = reader.read_seed()?;
    let app_random_draw_cap = reader.read_u64()?;
    let form = ScenarioDefForm::from_components_with_measurements_and_app_random_draw_cap(
        &world,
        &plan,
        &properties,
        &measurements,
        seed,
        app_random_draw_cap,
    )?
    .with_selectables(selectables)?;
    validate_serialized_id("scenario", expected, form.id())?;
    Ok(form)
}

pub(in crate::model) fn write_schedule_binary(
    schedule: &Schedule,
    writer: &mut ScenarioBinaryWriter,
) {
    writer.write_hash(schedule.content_hash());
    writer.write_count(schedule.len());
    for decision in schedule.iter() {
        write_decision_binary(decision, writer);
    }
}

pub(in crate::model) fn read_schedule_binary(
    reader: &mut ScenarioBinaryReader<'_>,
) -> Result<Schedule, EngineError> {
    let expected = reader.read_hash()?;
    let count = reader.read_collection_count("schedule.decision")?;
    let mut decisions = Vec::with_capacity(count);
    for _ in 0..count {
        decisions.push(read_decision_binary(reader)?);
    }
    let schedule = Schedule::from_vec(decisions);
    validate_serialized_id("schedule", expected, schedule.content_hash())?;
    Ok(schedule)
}

pub(in crate::model) fn write_checkpoint_binary(
    checkpoint: &Checkpoint,
    writer: &mut ScenarioBinaryWriter,
) {
    writer.write_hash(checkpoint.id);
    writer.write_hash(checkpoint.configuration);
    writer.write_hash(checkpoint.scenario_ref);
    write_optional_hash_binary(checkpoint.parent, writer);
    write_schedule_binary(&checkpoint.schedule_delta, writer);
    write_checkpoint_kind_binary(checkpoint.kind, writer);
    writer.write_u64(checkpoint.virtual_time.ticks);
    write_node_icounts_binary(&checkpoint.node_icounts, writer);
    write_optional_materialized_state_binary(checkpoint.state.as_ref(), writer);
    writer.write_hash(checkpoint.coverage_fingerprint);
    writer.write_hash(checkpoint.assertion_proximity_fingerprint);
    write_checkpoint_metadata_binary(&checkpoint.metadata, writer);
    write_optional_hash_binary(checkpoint.execution_closure, writer);
    write_node_blobs_binary(&checkpoint.node_blobs, writer);
}

pub(in crate::model) fn read_checkpoint_binary(
    reader: &mut ScenarioBinaryReader<'_>,
) -> Result<Checkpoint, EngineError> {
    let id = reader.read_hash()?;
    let configuration = reader.read_hash()?;
    let scenario_ref = reader.read_hash()?;
    let parent = read_optional_hash_binary(reader)?;
    let schedule_delta = read_schedule_binary(reader)?;
    let kind = read_checkpoint_kind_binary(reader)?;
    let virtual_time = VirtualTime {
        ticks: reader.read_u64()?,
    };
    let node_icounts = read_node_icounts_binary(reader)?;
    let state = read_optional_materialized_state_binary(reader)?;
    let coverage_fingerprint = reader.read_hash()?;
    let assertion_proximity_fingerprint = reader.read_hash()?;
    let metadata = read_checkpoint_metadata_binary(reader)?;
    let execution_closure = read_optional_hash_binary(reader)?;
    let node_blobs = read_node_blobs_binary(reader)?;
    Ok(Checkpoint {
        id,
        configuration,
        scenario_ref,
        parent,
        schedule_delta,
        virtual_time,
        node_icounts,
        state,
        coverage_fingerprint,
        assertion_proximity_fingerprint,
        metadata,
        execution_closure,
        node_blobs,
        kind,
    })
}

pub(in crate::model) fn validate_checkpoint_binary_shape(
    checkpoint: &Checkpoint,
) -> Result<(), EngineError> {
    match (checkpoint.kind, checkpoint.state.is_some()) {
        (CheckpointKind::Fat, false) => {
            return Err(scenario_serialization_error(
                "fat checkpoint is missing materialized state",
            ));
        }
        (CheckpointKind::Thin, true) => {
            return Err(scenario_serialization_error(
                "thin checkpoint carries materialized state",
            ));
        }
        (CheckpointKind::Fat, true) | (CheckpointKind::Thin, false) => {}
    }
    if checkpoint.id != checkpoint.configuration {
        return Err(scenario_serialization_error(
            "checkpoint id does not match configuration id",
        ));
    }
    Ok(())
}

pub(in crate::model) fn write_checkpoint_kind_binary(
    kind: CheckpointKind,
    writer: &mut ScenarioBinaryWriter,
) {
    writer.write_u8(match kind {
        CheckpointKind::Fat => 0,
        CheckpointKind::Thin => 1,
    });
}

pub(in crate::model) fn read_checkpoint_kind_binary(
    reader: &mut ScenarioBinaryReader<'_>,
) -> Result<CheckpointKind, EngineError> {
    match reader.read_u8()? {
        0 => Ok(CheckpointKind::Fat),
        1 => Ok(CheckpointKind::Thin),
        _ => Err(scenario_serialization_error("invalid checkpoint-kind tag")),
    }
}

pub(in crate::model) fn write_optional_hash_binary(
    hash: Option<ContentHash>,
    writer: &mut ScenarioBinaryWriter,
) {
    match hash {
        Some(hash) => {
            writer.write_u8(1);
            writer.write_hash(hash);
        }
        None => writer.write_u8(0),
    }
}

pub(in crate::model) fn read_optional_hash_binary(
    reader: &mut ScenarioBinaryReader<'_>,
) -> Result<Option<ContentHash>, EngineError> {
    match reader.read_u8()? {
        0 => Ok(None),
        1 => Ok(Some(reader.read_hash()?)),
        _ => Err(scenario_serialization_error("invalid optional hash tag")),
    }
}

pub(in crate::model) fn write_node_icounts_binary(
    node_icounts: &BTreeMap<NodeId, Icount>,
    writer: &mut ScenarioBinaryWriter,
) {
    writer.write_count(node_icounts.len());
    for (node, icount) in node_icounts {
        writer.write_string(&node.name);
        writer.write_u64(icount.retired);
    }
}

pub(in crate::model) fn read_node_icounts_binary(
    reader: &mut ScenarioBinaryReader<'_>,
) -> Result<BTreeMap<NodeId, Icount>, EngineError> {
    let count = reader.read_collection_count("checkpoint.node-icount")?;
    let mut node_icounts = BTreeMap::new();
    for _ in 0..count {
        node_icounts.insert(
            NodeId {
                name: reader.read_string()?,
            },
            Icount {
                retired: reader.read_u64()?,
            },
        );
    }
    Ok(node_icounts)
}

pub(in crate::model) fn write_optional_materialized_state_binary(
    state: Option<&MaterializedState>,
    writer: &mut ScenarioBinaryWriter,
) {
    match state {
        Some(state) => {
            writer.write_u8(1);
            write_materialized_state_binary(state, writer);
        }
        None => writer.write_u8(0),
    }
}

pub(in crate::model) fn read_optional_materialized_state_binary(
    reader: &mut ScenarioBinaryReader<'_>,
) -> Result<Option<MaterializedState>, EngineError> {
    match reader.read_u8()? {
        0 => Ok(None),
        1 => read_materialized_state_binary(reader).map(Some),
        _ => Err(scenario_serialization_error(
            "invalid optional materialized-state tag",
        )),
    }
}

pub(in crate::model) fn write_materialized_state_binary(
    state: &MaterializedState,
    writer: &mut ScenarioBinaryWriter,
) {
    writer.write_hash(state.id);
    write_vm_snapshots_binary(&state.vm_snapshots, writer);
    write_device_overlays_binary(&state.device_overlays, writer);
    write_scheduler_state_binary(&state.scheduler, writer);
    write_decision_rng_state_binary(&state.decision_rng, writer);
    write_event_log_offset_binary(state.event_log, writer);
    writer.write_count(state.event_log_segments.len());
    for segment in &state.event_log_segments {
        writer.write_hash(*segment);
    }
}

pub(in crate::model) fn read_materialized_state_binary(
    reader: &mut ScenarioBinaryReader<'_>,
) -> Result<MaterializedState, EngineError> {
    let expected = reader.read_hash()?;
    let vm_snapshots = read_vm_snapshots_binary(reader)?;
    let device_overlays = read_device_overlays_binary(reader)?;
    let scheduler = read_scheduler_state_binary(reader)?;
    let decision_rng = read_decision_rng_state_binary(reader)?;
    let event_log = read_event_log_offset_binary(reader)?;
    let segment_count = reader.read_collection_count("materialized-state.event-log-segment")?;
    let mut event_log_segments = Vec::with_capacity(segment_count);
    for _ in 0..segment_count {
        event_log_segments.push(reader.read_hash()?);
    }
    let state = MaterializedState::from_components_with_event_log_segments(
        vm_snapshots,
        device_overlays,
        scheduler,
        decision_rng,
        event_log,
        event_log_segments,
    );
    validate_serialized_id("materialized-state", expected, state.id)?;
    Ok(state)
}

pub(in crate::model) fn write_vm_snapshots_binary(
    snapshots: &BTreeMap<NodeId, VmSnapshotRef>,
    writer: &mut ScenarioBinaryWriter,
) {
    writer.write_count(snapshots.len());
    for (node, snapshot) in snapshots {
        writer.write_string(&node.name);
        write_node_blob_ref_binary(&snapshot.blob, writer);
        writer.write_u64(snapshot.icount.retired);
    }
}

pub(in crate::model) fn read_vm_snapshots_binary(
    reader: &mut ScenarioBinaryReader<'_>,
) -> Result<BTreeMap<NodeId, VmSnapshotRef>, EngineError> {
    let count = reader.read_collection_count("materialized-state.vm-snapshot")?;
    let mut snapshots = BTreeMap::new();
    for _ in 0..count {
        let node = NodeId {
            name: reader.read_string()?,
        };
        let blob = read_node_blob_ref_binary(reader)?;
        let icount = Icount {
            retired: reader.read_u64()?,
        };
        snapshots.insert(node, VmSnapshotRef { blob, icount });
    }
    Ok(snapshots)
}

pub(in crate::model) fn write_device_overlays_binary(
    overlays: &BTreeMap<DeviceId, DeviceOverlayDelta>,
    writer: &mut ScenarioBinaryWriter,
) {
    writer.write_count(overlays.len());
    for (device, overlay) in overlays {
        writer.write_string(&device.name);
        writer.write_hash(overlay.parent);
        writer.write_hash(overlay.delta);
        writer.write_hash(overlay.resolved);
        write_device_rng_state_binary(&overlay.rng, writer);
    }
}

pub(in crate::model) fn read_device_overlays_binary(
    reader: &mut ScenarioBinaryReader<'_>,
) -> Result<BTreeMap<DeviceId, DeviceOverlayDelta>, EngineError> {
    let count = reader.read_collection_count("materialized-state.device-overlay")?;
    let mut overlays = BTreeMap::new();
    for _ in 0..count {
        let device = DeviceId {
            name: reader.read_string()?,
        };
        let parent = reader.read_hash()?;
        let delta = reader.read_hash()?;
        let resolved = reader.read_hash()?;
        let rng = read_device_rng_state_binary(reader)?;
        overlays.insert(
            device,
            DeviceOverlayDelta {
                parent,
                delta,
                resolved,
                rng,
            },
        );
    }
    Ok(overlays)
}

pub(in crate::model) fn write_node_blobs_binary(
    node_blobs: &BTreeMap<NodeId, NodeBlobRef>,
    writer: &mut ScenarioBinaryWriter,
) {
    writer.write_count(node_blobs.len());
    for (node, blob) in node_blobs {
        writer.write_string(&node.name);
        write_node_blob_ref_binary(blob, writer);
    }
}

pub(in crate::model) fn read_node_blobs_binary(
    reader: &mut ScenarioBinaryReader<'_>,
) -> Result<BTreeMap<NodeId, NodeBlobRef>, EngineError> {
    let count = reader.read_collection_count("checkpoint.node-blob")?;
    let mut node_blobs = BTreeMap::new();
    for _ in 0..count {
        node_blobs.insert(
            NodeId {
                name: reader.read_string()?,
            },
            read_node_blob_ref_binary(reader)?,
        );
    }
    Ok(node_blobs)
}

pub(in crate::model) fn write_node_blob_ref_binary(
    blob: &NodeBlobRef,
    writer: &mut ScenarioBinaryWriter,
) {
    match blob {
        NodeBlobRef::Baked(hash) => {
            writer.write_u8(0);
            writer.write_hash(*hash);
        }
        NodeBlobRef::CowDelta {
            parent,
            delta,
            resolved,
        } => {
            writer.write_u8(1);
            writer.write_hash(*parent);
            writer.write_hash(*delta);
            writer.write_hash(*resolved);
        }
    }
}

pub(in crate::model) fn read_node_blob_ref_binary(
    reader: &mut ScenarioBinaryReader<'_>,
) -> Result<NodeBlobRef, EngineError> {
    match reader.read_u8()? {
        0 => Ok(NodeBlobRef::Baked(reader.read_hash()?)),
        1 => Ok(NodeBlobRef::CowDelta {
            parent: reader.read_hash()?,
            delta: reader.read_hash()?,
            resolved: reader.read_hash()?,
        }),
        _ => Err(scenario_serialization_error("invalid node-blob-ref tag")),
    }
}

pub(in crate::model) fn write_device_rng_state_binary(
    state: &DeviceRngState,
    writer: &mut ScenarioBinaryWriter,
) {
    writer.write_count(state.streams.len());
    for (stream, position) in &state.streams {
        write_rng_stream_binary(stream, writer);
        writer.write_u64(position.draws);
    }
}

pub(in crate::model) fn read_device_rng_state_binary(
    reader: &mut ScenarioBinaryReader<'_>,
) -> Result<DeviceRngState, EngineError> {
    let count = reader.read_collection_count("device-rng-state.stream")?;
    let mut streams = BTreeMap::new();
    for _ in 0..count {
        streams.insert(
            read_rng_stream_binary(reader)?,
            RngStreamPosition {
                draws: reader.read_u64()?,
            },
        );
    }
    Ok(DeviceRngState { streams })
}

pub(in crate::model) fn write_decision_rng_state_binary(
    state: &DecisionRngState,
    writer: &mut ScenarioBinaryWriter,
) {
    writer.write_count(state.positions.len());
    for (stream, position) in &state.positions {
        write_rng_stream_binary(stream, writer);
        writer.write_u64(position.draws);
    }
}

pub(in crate::model) fn read_decision_rng_state_binary(
    reader: &mut ScenarioBinaryReader<'_>,
) -> Result<DecisionRngState, EngineError> {
    let count = reader.read_collection_count("decision-rng-state.stream")?;
    let mut positions = BTreeMap::new();
    for _ in 0..count {
        positions.insert(
            read_rng_stream_binary(reader)?,
            RngStreamPosition {
                draws: reader.read_u64()?,
            },
        );
    }
    Ok(DecisionRngState { positions })
}

pub(in crate::model) fn write_event_log_offset_binary(
    offset: EventLogOffset,
    writer: &mut ScenarioBinaryWriter,
) {
    writer.write_hash(offset.prefix);
    write_optional_hash_binary(offset.appended_segment, writer);
    writer.write_u64(offset.bytes);
    writer.write_u64(offset.events);
}

pub(in crate::model) fn read_event_log_offset_binary(
    reader: &mut ScenarioBinaryReader<'_>,
) -> Result<EventLogOffset, EngineError> {
    Ok(EventLogOffset {
        prefix: reader.read_hash()?,
        appended_segment: read_optional_hash_binary(reader)?,
        bytes: reader.read_u64()?,
        events: reader.read_u64()?,
    })
}
