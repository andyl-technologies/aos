//! Checkpoint set validation, persistence limits, and object publication helpers.

use super::*;

pub(super) fn validate_checkpoint_set(
    scenario: ContentHash,
    checkpoint: &ProductionVmExactCheckpointSet,
) -> Result<(), SchedulerError> {
    let fault_checkpoint = checkpoint
        .fault_checkpoint
        .as_ref()
        .ok_or_else(|| store_error("exact checkpoint set has no production fault continuation"))?;
    let fault_manifest_identity = exact_checkpoint_fault_object_identity(
        fault_checkpoint,
        FaultResourceLimits::compiled_maximum(),
    )
    .map_err(|error| store_error(error.to_string()))?;
    if checkpoint.configuration.def.id() != scenario
        || checkpoint
            .scheduler
            .configuration_for(&checkpoint.configuration.def)
            .map_err(|error| {
                store_error(format!("authenticate scheduler configuration: {error}"))
            })?
            != checkpoint.configuration
    {
        return Err(store_error(
            "exact checkpoint scheduler configuration does not match its scenario",
        ));
    }
    if !terminal_cause_matches_verdict(
        checkpoint.terminal_cause.as_ref(),
        checkpoint.terminal_verdict.as_ref(),
    ) {
        return Err(store_error(
            "exact checkpoint terminal cause disagrees with its trigger verdict",
        ));
    }
    if checkpoint.scheduler.event_log_segment_dependencies().len()
        != checkpoint.event_log_objects.len()
        || checkpoint
            .scheduler
            .event_log_segment_dependencies()
            .iter()
            .any(|identity| !checkpoint.event_log_objects.contains_key(identity))
    {
        return Err(store_error(
            "exact checkpoint event-log closure is incomplete or out of order",
        ));
    }
    for (identity, bytes) in checkpoint.event_log_objects.iter() {
        if ContentHash::from_bytes(bytes) != *identity {
            return Err(store_error(
                "exact checkpoint event-log object failed content authentication",
            ));
        }
    }
    for (identity, bytes) in checkpoint.signal_artifact_objects.iter() {
        if ContentHash::from_bytes(bytes) != *identity {
            return Err(store_error(
                "exact checkpoint signal artifact failed content authentication",
            ));
        }
    }
    match (
        checkpoint.scheduler.branch_frontier_cap(),
        checkpoint.branch.as_ref(),
    ) {
        (None, None) => {}
        (Some(cap), Some(branch))
            if cap == branch.frontier
                && branch.base.def.id() == scenario
                && branch.base == checkpoint.configuration => {}
        _ => {
            return Err(store_error(
                "exact checkpoint active branch disagrees with scheduler continuation",
            ));
        }
    }
    if checkpoint
        .node_generations
        .keys()
        .ne(checkpoint.node_service_states.keys())
        || checkpoint
            .node_generations
            .values()
            .any(|generation| *generation == 0)
        || checkpoint
            .targets
            .keys()
            .any(|node| !checkpoint.node_service_states.contains_key(node))
    {
        return Err(store_error(
            "exact checkpoint node generations and service states are incomplete",
        ));
    }
    let failed_nodes = checkpoint
        .node_service_states
        .iter()
        .filter_map(|(node, state)| {
            (*state == ProductionNodeServiceState::PermanentlyFailed).then_some(node)
        })
        .collect::<BTreeSet<_>>();
    if checkpoint.failed_host_io.keys().collect::<BTreeSet<_>>() != failed_nodes {
        return Err(store_error(
            "exact checkpoint failed-node host-I/O owner partition is incomplete",
        ));
    }
    if checkpoint
        .failed_host_io
        .iter()
        .any(|(node, failed)| failed.fingerprint.node != *node)
    {
        return Err(store_error(
            "exact checkpoint failed-node fingerprint owner is inconsistent",
        ));
    }
    if checkpoint
        .selectable_catalog_plans
        .iter()
        .any(|(node, plan)| {
            !checkpoint.targets.contains_key(node)
                || plan.declarations().is_empty()
                || !selectable_catalog_checkpoint_ready(
                    &checkpoint.configuration,
                    checkpoint.initial_lifecycle_observations_pending,
                    checkpoint.scheduler.event_log_offset().events,
                    plan,
                )
        })
    {
        return Err(store_error(
            "exact checkpoint selectable catalogs are neither frozen nor pristine pre-execution cold-genesis continuations",
        ));
    }
    for (node, state) in &checkpoint.node_service_states {
        let target = checkpoint.targets.get(node);
        if matches!(state, ProductionNodeServiceState::PermanentlyFailed) != target.is_none() {
            return Err(store_error(format!(
                "exact checkpoint target disagrees with service state for `{}`",
                node.name
            )));
        }
        if let Some(target) = target {
            if target.configuration.as_ref() != &checkpoint.configuration {
                return Err(store_error(format!(
                    "exact checkpoint target state disagrees for `{}`",
                    node.name
                )));
            }
            if fault_checkpoint.qemu_fingerprint(node).is_none() {
                return Err(store_error(format!(
                    "exact checkpoint target for `{}` has no paired fault-runtime fingerprint",
                    node.name
                )));
            }
            let snapshot_identity = exact_checkpoint_snapshot_object_identity(
                &target.snapshot,
                FaultResourceLimits::compiled_maximum(),
            )
            .map_err(|error| store_error(error.to_string()))?;
            validate_exact_checkpoint_target(
                node,
                target,
                fault_manifest_identity,
                snapshot_identity,
            )
            .map_err(|error| store_error(error.to_string()))?;
            validate_exact_ram_checkpoint_qmp_identity(
                node,
                target,
                fault_checkpoint.id(),
                &checkpoint.scheduler,
            )?;
        } else if fault_checkpoint.qemu_fingerprint(node).is_some() {
            return Err(store_error(format!(
                "permanently failed exact-checkpoint node `{}` retains a live fault-runtime fingerprint",
                node.name
            )));
        }
    }
    validate_recorded_controls(checkpoint)?;
    Ok(())
}

pub(super) fn validate_recorded_controls(
    checkpoint: &ProductionVmExactCheckpointSet,
) -> Result<(), SchedulerError> {
    let current = checkpoint.configuration.schedule.decisions();
    let mut prior_schedule_len = 0_usize;
    let mut prior_sequence = None;
    for record in &checkpoint.recorded_controls {
        let recorded = record.configuration.schedule.decisions();
        if record.configuration.def.id() != checkpoint.configuration.def.id()
            || recorded.len() < prior_schedule_len
            || !current.starts_with(recorded)
            || record.control.is_empty()
            || record
                .node_times
                .keys()
                .any(|node| !checkpoint.node_service_states.contains_key(node))
            || record
                .node_times
                .values()
                .any(|time| *time > checkpoint.scheduler.frontier())
        {
            return Err(store_error(
                "exact checkpoint recorded-control history is inconsistent with its frontier",
            ));
        }
        for control in &record.control {
            if prior_sequence.is_some_and(|sequence| control.sequence <= sequence) {
                return Err(store_error(
                    "exact checkpoint control sequences are not strictly increasing",
                ));
            }
            prior_sequence = Some(control.sequence);
        }
        prior_schedule_len = recorded.len();
    }
    Ok(())
}

pub(super) fn validate_restored_node_sets(
    source: &ScenarioDefForm,
    targets: &BTreeMap<NodeId, ProductionVmExactCheckpointTarget>,
    generations: &BTreeMap<NodeId, u64>,
    service_states: &BTreeMap<NodeId, ProductionNodeServiceState>,
) -> Result<(), LifecycleApiError> {
    let expected = source
        .world()
        .vm_nodes()
        .iter()
        .map(|node| node.id.clone())
        .collect::<std::collections::BTreeSet<_>>();
    let generation_nodes = generations
        .keys()
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    let service_nodes = service_states
        .keys()
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    let expected_targets = expected
        .iter()
        .filter(|node| {
            service_states.get(*node) != Some(&ProductionNodeServiceState::PermanentlyFailed)
        })
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    let target_nodes = targets
        .keys()
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    if generation_nodes != expected
        || service_nodes != expected
        || target_nodes != expected_targets
        || generations.values().any(|generation| *generation == 0)
    {
        return Err(loop_factory_error(
            "exact checkpoint closure has an incomplete World node set",
        ));
    }
    Ok(())
}

pub(super) fn enforce_persist_limits(
    run_state_root: &Path,
    scenario: ContentHash,
    limits: FaultResourceLimits,
    manifest: &ClosureManifest,
    objects: &ClosureObjects,
    checkpoint: &ProductionVmExactCheckpointSet,
    manifest_bytes: usize,
    replacing: Option<ContentHash>,
) -> Result<(), SchedulerError> {
    let parent = closure_parent(run_state_root, scenario);
    let destination = parent.join(manifest.identity.to_hex());
    if !destination.exists() {
        let replaces_existing = replacing
            .filter(|previous| *previous != manifest.identity)
            .is_some_and(|previous| parent.join(previous.to_hex()).exists());
        if replaces_existing {
            enforce_published_checkpoint_count(&parent, limits)?;
        } else {
            admit_new_checkpoint_publication(&parent, limits)?;
        }
    }

    let mut identities = BTreeSet::new();
    let mut bytes = u64::try_from(manifest_bytes)
        .map_err(|_| store_error("checkpoint manifest size is not representable"))?;
    for (identity, size) in [
        (manifest.schedule, objects.schedule.len()),
        (manifest.scheduler, objects.scheduler.len()),
        (manifest.trigger_state, objects.trigger_state.len()),
        (manifest.assertion_state, objects.assertion_state.len()),
        (manifest.lifecycle_state, objects.lifecycle_state.len()),
        (manifest.fault_checkpoint, objects.fault_checkpoint.len()),
    ] {
        if identities.insert(identity) {
            bytes = add_checkpoint_bytes(
                bytes,
                u64::try_from(size)
                    .map_err(|_| store_error("checkpoint object size is not representable"))?,
            )?;
        }
    }
    for (identity, object) in objects.event_log_segments.iter() {
        if identities.insert(*identity) {
            bytes = add_checkpoint_bytes(
                bytes,
                u64::try_from(object.len()).map_err(|_| {
                    store_error("event-log checkpoint object size is not representable")
                })?,
            )?;
        }
    }
    for (identity, object) in objects.signal_artifacts.iter() {
        if identities.insert(*identity) {
            bytes = add_checkpoint_bytes(
                bytes,
                u64::try_from(object.len()).map_err(|_| {
                    store_error("signal checkpoint object size is not representable")
                })?,
            )?;
        }
    }
    for failed in &manifest.failed_host_io {
        let node = NodeId {
            name: failed.node.to_string(),
        };
        let object = objects
            .failed_host_io
            .get(&node)
            .ok_or_else(|| store_error("failed-node host-I/O object disappeared"))?;
        if identities.insert(failed.checkpoint) {
            bytes = add_checkpoint_bytes(
                bytes,
                u64::try_from(object.len())
                    .map_err(|_| store_error("failed-node host-I/O size is not representable"))?,
            )?;
        }
    }
    for target in &manifest.targets {
        let node = NodeId {
            name: target.node.to_string(),
        };
        let snapshot = objects
            .snapshots
            .get(&node)
            .ok_or_else(|| store_error("closure snapshot object disappeared"))?;
        if identities.insert(target.snapshot) {
            bytes = add_checkpoint_bytes(
                bytes,
                u64::try_from(snapshot.len())
                    .map_err(|_| store_error("checkpoint snapshot size is not representable"))?,
            )?;
        }
        let source = checkpoint
            .targets
            .get(&node)
            .ok_or_else(|| store_error("closure target disappeared"))?;
        let Some((overlay_artifact, _, _)) = source.native_materialization() else {
            return Err(store_error(
                "repository checkpoint target cannot be republished as native",
            ));
        };
        for (identity, size) in std::iter::once((target.overlay.identity, overlay_artifact.length))
            .chain(
                target_machine_state_manifest_artifacts(target)
                    .map(|artifact| (artifact.identity, artifact.length)),
            )
        {
            if identities.insert(identity) {
                bytes = add_checkpoint_bytes(bytes, size)?;
            }
        }
    }
    limits
        .reserve("fat_checkpoint_bytes", 0, bytes)
        .map_err(scheduler_resource_limit)
}

pub(super) fn add_checkpoint_bytes(current: u64, requested: u64) -> Result<u64, SchedulerError> {
    current
        .checked_add(requested)
        .ok_or_else(|| store_error("checkpoint byte accounting overflow"))
}

pub(super) fn persist_target_machine_state_with_boundary(
    object_directory: &Path,
    manifest: &TargetManifest,
    source: &ProductionVmExactCheckpointTarget,
    boundary: &mut dyn FnMut() -> Result<(), SchedulerError>,
) -> Result<(), SchedulerError> {
    let Some((_, exact_ram, _)) = source.native_materialization() else {
        return Err(store_error(
            "repository checkpoint target cannot be republished as native",
        ));
    };
    persist_chunked_artifact_with_boundary(
        object_directory,
        &manifest.exact_ram.device,
        &exact_ram.device_artifact,
        boundary,
    )?;
    for (manifest, source) in manifest.exact_ram.layers.iter().zip(&exact_ram.layers) {
        persist_chunked_artifact_with_boundary(
            object_directory,
            &manifest.artifact,
            &source.artifact,
            boundary,
        )?;
    }
    Ok(())
}

pub(super) fn authenticate_existing_publication_with_boundary(
    destination: &Path,
    object_directory: &Path,
    expected: &ClosureManifest,
    expected_bytes: &[u8],
    objects: &ClosureObjects,
    checkpoint: &ProductionVmExactCheckpointSet,
    boundary: &mut dyn FnMut() -> Result<(), SchedulerError>,
) -> Result<(), SchedulerError> {
    boundary()?;
    let expected_length = u64::try_from(expected_bytes.len())
        .map_err(|_| store_error("expected checkpoint manifest size is not representable"))?;
    let observed_bytes = read_bounded_file_with_scheduler_boundary(
        &destination.join(MANIFEST_FILE),
        expected_length,
        boundary,
    )?;
    boundary()?;
    if observed_bytes != expected_bytes {
        return Err(store_error(
            "existing exact checkpoint publication has different authenticated content",
        ));
    }
    for (identity, bytes) in [
        (expected.schedule, objects.schedule.as_slice()),
        (expected.scheduler, objects.scheduler.as_slice()),
        (expected.trigger_state, objects.trigger_state.as_slice()),
        (expected.assertion_state, objects.assertion_state.as_slice()),
        (expected.lifecycle_state, objects.lifecycle_state.as_slice()),
        (
            expected.fault_checkpoint,
            objects.fault_checkpoint.as_slice(),
        ),
    ] {
        if hash_bytes_with_boundary(bytes, boundary)? != identity {
            return Err(store_error("checkpoint object changed before retry"));
        }
        validate_file_hash_with_boundary(
            &object_path(object_directory, identity),
            identity,
            boundary,
        )?;
    }
    for identity in &expected.event_log_segments {
        let bytes = objects
            .event_log_segments
            .get(identity)
            .ok_or_else(|| store_error("event-log closure object disappeared"))?;
        if hash_bytes_with_boundary(bytes, boundary)? != *identity {
            return Err(store_error(
                "event-log checkpoint object changed before retry",
            ));
        }
        validate_file_hash_with_boundary(
            &object_path(object_directory, *identity),
            *identity,
            boundary,
        )?;
    }
    for identity in &expected.signal_artifacts {
        let bytes = objects
            .signal_artifacts
            .get(identity)
            .ok_or_else(|| store_error("signal-artifact closure object disappeared"))?;
        if hash_bytes_with_boundary(bytes, boundary)? != *identity {
            return Err(store_error(
                "signal-artifact checkpoint object changed before retry",
            ));
        }
        validate_file_hash_with_boundary(
            &object_path(object_directory, *identity),
            *identity,
            boundary,
        )?;
    }
    for failed in &expected.failed_host_io {
        boundary()?;
        let node = NodeId {
            name: failed.node.to_string(),
        };
        let checkpoint = objects
            .failed_host_io
            .get(&node)
            .ok_or_else(|| store_error("failed-node host-I/O object disappeared"))?;
        if hash_bytes_with_boundary(checkpoint, boundary)? != failed.checkpoint {
            return Err(store_error(
                "failed-node host-I/O checkpoint changed before retry",
            ));
        }
        validate_file_hash_with_boundary(
            &object_path(object_directory, failed.checkpoint),
            failed.checkpoint,
            boundary,
        )?;
    }
    for target in &expected.targets {
        boundary()?;
        let node = NodeId {
            name: target.node.to_string(),
        };
        let snapshot = objects
            .snapshots
            .get(&node)
            .ok_or_else(|| store_error("closure snapshot object disappeared"))?;
        if hash_bytes_with_boundary(snapshot, boundary)? != target.snapshot {
            return Err(store_error("checkpoint snapshot changed before retry"));
        }
        validate_file_hash_with_boundary(
            &object_path(object_directory, target.snapshot),
            target.snapshot,
            boundary,
        )?;
        validate_artifact_manifest_with_scheduler_boundary(
            object_directory,
            &target.overlay,
            boundary,
        )?;
        for artifact in target_machine_state_manifest_artifacts(target) {
            validate_artifact_manifest_with_scheduler_boundary(
                object_directory,
                artifact,
                boundary,
            )?;
        }
        let source = checkpoint
            .targets
            .get(&node)
            .ok_or_else(|| store_error("closure target disappeared"))?;
        let Some((overlay_artifact, _, _)) = source.native_materialization() else {
            return Err(store_error(
                "repository checkpoint target cannot be republished as native",
            ));
        };
        validate_exact_checkpoint_artifact_with_boundary(overlay_artifact, boundary)?;
        for artifact in source.machine_state_artifacts() {
            validate_exact_checkpoint_artifact_with_boundary(artifact, boundary)?;
        }
    }
    Ok(())
}

pub(super) fn validate_exact_checkpoint_artifact_with_boundary(
    artifact: &ProductionCheckpointArtifact,
    boundary: &mut dyn FnMut() -> Result<(), SchedulerError>,
) -> Result<(), SchedulerError> {
    match &artifact.source {
        #[cfg(any(test, feature = "test-support"))]
        ProductionCheckpointArtifactSource::File(path) => {
            validate_file_hash_with_boundary(path, artifact.identity, boundary)?;
        }
        ProductionCheckpointArtifactSource::ChunkStore(directory) => {
            let manifest = ArtifactManifest {
                identity: artifact.identity,
                length: artifact.length,
                chunks: artifact.chunks.clone(),
                sparse: artifact.sparse,
                extents: artifact.extents.clone(),
            };
            validate_artifact_manifest_with_scheduler_boundary(directory, &manifest, boundary)?;
        }
        ProductionCheckpointArtifactSource::RetainedChunkStore(lease) => {
            let manifest = ArtifactManifest {
                identity: artifact.identity,
                length: artifact.length,
                chunks: artifact.chunks.clone(),
                sparse: artifact.sparse,
                extents: artifact.extents.clone(),
            };
            validate_artifact_manifest_with_scheduler_boundary(
                &lease.directory,
                &manifest,
                boundary,
            )?;
        }
    }
    boundary()?;
    Ok(())
}

pub(super) struct RetainedTargetArtifacts {
    pub(super) overlay: ProductionCheckpointArtifact,
    pub(super) exact_ram: ProductionExactRamCheckpoint,
}

pub(super) fn install_persisted_artifact_paths(
    object_directory: &Path,
    manifest: &ClosureManifest,
    checkpoint: &mut ProductionVmExactCheckpointSet,
    boundary: &mut dyn FnMut() -> Result<(), SchedulerError>,
) -> Result<(), SchedulerError> {
    let mut retained_targets = Vec::new();
    retained_targets
        .try_reserve_exact(checkpoint.targets.len())
        .map_err(|error| store_error(format!("reserve retained checkpoint targets: {error}")))?;

    for (node, target) in &checkpoint.targets {
        let (overlay_artifact, exact_ram, _) =
            target.native_materialization().ok_or_else(|| {
                store_error("repository-backed restore target cannot enter native publication")
            })?;
        let manifest_target = manifest
            .targets
            .iter()
            .find(|candidate| candidate.node.as_str() == node.name)
            .ok_or_else(|| store_error("published closure target disappeared"))?;
        let overlay = install_retained_artifact_from_manifest(
            overlay_artifact,
            object_directory,
            &manifest_target.overlay,
            boundary,
        )?;
        let exact_ram = retained_exact_ram_from_manifest(
            &manifest_target.exact_ram,
            object_directory,
            exact_ram,
            boundary,
        )?;
        retained_targets.push(RetainedTargetArtifacts { overlay, exact_ram });
    }
    boundary()?;

    for (target, retained) in checkpoint.targets.values_mut().zip(retained_targets) {
        let ProductionVmExactCheckpointMaterialization::Native {
            overlay_artifact,
            exact_ram,
            ..
        } = &mut target.materialization
        else {
            return Err(store_error(
                "repository-backed restore target cannot retain native publication paths",
            ));
        };
        *overlay_artifact = retained.overlay;
        **exact_ram = retained.exact_ram;
    }
    Ok(())
}

pub(super) fn manifest_and_objects_with_boundary(
    scenario: ContentHash,
    resource_limits: FaultResourceLimits,
    checkpoint: &ProductionVmExactCheckpointSet,
    boundary: &mut dyn FnMut() -> Result<(), SchedulerError>,
) -> Result<(ClosureManifest, ClosureObjects), SchedulerError> {
    boundary()?;
    let schedule = checkpoint.configuration.schedule.to_compact_binary();
    boundary()?;
    let scheduler = checkpoint
        .scheduler
        .canonical_bytes()
        .map_err(|error| store_error(format!("encode scheduler continuation: {error}")))?;
    boundary()?;
    let trigger_state = checkpoint.trigger_state.to_compact_binary();
    let assertion_state = checkpoint
        .assertion_state
        .canonical_bytes()
        .map_err(|error| store_error(format!("encode assertion continuation: {error}")))?;
    let lifecycle_state = encode_lifecycle(checkpoint)?;
    let fault_checkpoint = checkpoint
        .fault_checkpoint
        .as_ref()
        .ok_or_else(|| store_error("exact checkpoint set has no production fault continuation"))?
        .to_canonical_bytes_with_limit(resource_limits.fat_checkpoint_bytes)
        .map_err(|error| store_error(format!("encode fault continuation: {error}")))?;
    boundary()?;
    let mut snapshots = BTreeMap::new();
    let mut failed_host_io_objects = BTreeMap::new();
    let mut failed_host_io = Vec::new();
    failed_host_io
        .try_reserve_exact(checkpoint.failed_host_io.len())
        .map_err(|error| store_error(format!("reserve failed-node host-I/O manifest: {error}")))?;
    for (node, failed) in &checkpoint.failed_host_io {
        boundary()?;
        let bytes = failed
            .host_io
            .to_canonical_bytes_with_limit(resource_limits.fat_checkpoint_bytes)
            .map_err(|error| {
                store_error(format!(
                    "encode failed-node host I/O for `{}`: {error}",
                    node.name
                ))
            })?;
        let identity = hash_bytes_with_boundary(&bytes, boundary)?;
        failed_host_io_objects.insert(node.clone(), bytes);
        failed_host_io.push(FailedHostIoManifest {
            node: decode::FallibleString::new(node.name.clone()),
            execution_binding: failed.host_io.execution_binding(),
            checkpoint: identity,
            fingerprint_at: failed.fingerprint.at.ticks,
            fingerprint: failed.fingerprint.fingerprint.hash,
        });
    }
    let mut targets = Vec::new();
    targets
        .try_reserve_exact(checkpoint.targets.len())
        .map_err(|error| store_error(format!("reserve checkpoint target manifest: {error}")))?;
    for (node, target) in &checkpoint.targets {
        let (overlay_artifact, exact_ram, manifest_identity) =
            target.native_materialization().ok_or_else(|| {
                store_error("repository-backed restore target cannot be republished as native")
            })?;
        boundary()?;
        let bytes = target
            .snapshot
            .to_canonical_bytes_with_limit(resource_limits.fat_checkpoint_bytes)
            .map_err(|error| {
                store_error(format!("encode QEMU snapshot for `{}`: {error}", node.name))
            })?;
        boundary()?;
        let snapshot = hash_bytes_with_boundary(&bytes, boundary)?;
        snapshots.insert(node.clone(), bytes);
        targets.push(TargetManifest {
            node: decode::FallibleString::new(node.name.clone()),
            immutable_backing: target.immutable_backing,
            counter: target.counter,
            scheduler_time: target.scheduler_time.ticks,
            snapshot,
            overlay: artifact_manifest_with_boundary(overlay_artifact, boundary)?,
            exact_ram: exact_ram_manifest_with_boundary(exact_ram, boundary)?,
            manifest_identity,
        });
    }
    let manifest = ClosureManifest {
        format_version: MANIFEST_VERSION,
        scenario,
        configuration: checkpoint.configuration.id(),
        schedule: hash_bytes_with_boundary(&schedule, boundary)?,
        frontier: checkpoint.scheduler.frontier().ticks,
        scheduler: hash_bytes_with_boundary(&scheduler, boundary)?,
        event_log_segments: checkpoint
            .scheduler
            .event_log_segment_dependencies()
            .to_vec(),
        signal_artifacts: checkpoint.signal_artifact_objects.keys().copied().collect(),
        trigger_state: hash_bytes_with_boundary(&trigger_state, boundary)?,
        assertion_state: hash_bytes_with_boundary(&assertion_state, boundary)?,
        lifecycle_state: hash_bytes_with_boundary(&lifecycle_state, boundary)?,
        fault_checkpoint: hash_bytes_with_boundary(&fault_checkpoint, boundary)?,
        targets,
        failed_host_io,
        node_generations: checkpoint
            .node_generations
            .iter()
            .map(|(node, generation)| (decode::FallibleString::new(node.name.clone()), *generation))
            .collect(),
        node_service_states: checkpoint
            .node_service_states
            .iter()
            .map(|(node, state)| {
                (
                    decode::FallibleString::new(node.name.clone()),
                    service_state_tag(*state),
                )
            })
            .collect(),
        identity: ContentHash::default(),
    };
    Ok((
        manifest,
        ClosureObjects {
            schedule,
            scheduler,
            event_log_segments: Arc::clone(&checkpoint.event_log_objects),
            signal_artifacts: Arc::clone(&checkpoint.signal_artifact_objects),
            trigger_state,
            assertion_state,
            lifecycle_state,
            fault_checkpoint,
            snapshots,
            failed_host_io: failed_host_io_objects,
        },
    ))
}

pub(super) fn exact_ram_manifest_with_boundary(
    checkpoint: &ProductionExactRamCheckpoint,
    boundary: &mut dyn FnMut() -> Result<(), SchedulerError>,
) -> Result<ExactRamManifest, SchedulerError> {
    let mut layers = Vec::new();
    layers
        .try_reserve_exact(checkpoint.layers.len())
        .map_err(|error| store_error(format!("reserve exact RAM layer manifest: {error}")))?;
    for layer in &checkpoint.layers {
        boundary()?;
        layers.push(ExactRamLayerManifest {
            kind: layer.kind,
            identity: layer.identity,
            parent: layer.parent,
            topology: layer.topology,
            ram_regions: layer.ram_regions,
            ram_records: layer.ram_records,
            content_sha256: layer.content_sha256,
            artifact: artifact_manifest_with_boundary(&layer.artifact, boundary)?,
        });
    }

    Ok(ExactRamManifest {
        parent_closure: checkpoint.parent_closure,
        device_content_sha256: checkpoint.device_content_sha256,
        device: artifact_manifest_with_boundary(&checkpoint.device_artifact, boundary)?,
        layers,
    })
}
