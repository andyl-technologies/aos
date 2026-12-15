//! Preparing, staging, loading, and opening authenticated exact-checkpoint sets.

use super::*;

#[cfg(test)]
pub(in crate::vm_lifecycle) fn prepare_exact_checkpoint_set(
    run_state_root: &Path,
    scenario: ContentHash,
    resource_limits: FaultResourceLimits,
    checkpoint: &mut ProductionVmExactCheckpointSet,
) -> Result<PreparedExactCheckpointPublication, PersistExactCheckpointError> {
    prepare_exact_checkpoint_set_with_boundary(
        run_state_root,
        scenario,
        resource_limits,
        checkpoint,
        &mut || Ok(()),
    )
}

#[cfg(any(test, feature = "test-support"))]
pub(in crate::vm_lifecycle) fn prepare_exact_checkpoint_set_with_boundary(
    run_state_root: &Path,
    scenario: ContentHash,
    resource_limits: FaultResourceLimits,
    checkpoint: &mut ProductionVmExactCheckpointSet,
    boundary: &mut dyn FnMut() -> Result<(), SchedulerError>,
) -> Result<PreparedExactCheckpointPublication, PersistExactCheckpointError> {
    prepare_exact_checkpoint_set_replacing_with_boundary(
        run_state_root,
        scenario,
        resource_limits,
        checkpoint,
        None,
        boundary,
    )
}

pub(in crate::vm_lifecycle) fn prepare_exact_checkpoint_set_replacing_with_boundary(
    run_state_root: &Path,
    scenario: ContentHash,
    resource_limits: FaultResourceLimits,
    checkpoint: &mut ProductionVmExactCheckpointSet,
    replacing: Option<ContentHash>,
    boundary: &mut dyn FnMut() -> Result<(), SchedulerError>,
) -> Result<PreparedExactCheckpointPublication, PersistExactCheckpointError> {
    boundary()?;
    validate_checkpoint_set(scenario, checkpoint)?;
    boundary()?;
    let (mut manifest, objects) =
        manifest_and_objects_with_boundary(scenario, resource_limits, checkpoint, boundary)?;
    boundary()?;
    manifest.identity = closure_identity(&manifest)?;
    checkpoint.identity = manifest.identity;
    let replacing = replacing.filter(|previous| *previous != manifest.identity);
    let manifest_bytes = encode_manifest(&manifest)?;
    enforce_persist_limits(
        run_state_root,
        scenario,
        resource_limits,
        &manifest,
        &objects,
        checkpoint,
        manifest_bytes.len(),
        replacing,
    )?;
    boundary()?;

    let scenario_directory = run_state_root.join(scenario.to_hex());
    fs::create_dir_all(&scenario_directory).map_err(|error| {
        store_error(format!(
            "create exact checkpoint scenario directory {}: {error}",
            scenario_directory.display()
        ))
    })?;
    sync_directory(run_state_root)?;
    let closure_parent = scenario_directory.join("checkpoint-closures");
    let object_directory = scenario_directory.join("checkpoint-objects");
    fs::create_dir_all(&closure_parent).map_err(|error| {
        store_error(format!(
            "create exact checkpoint closure directory {}: {error}",
            closure_parent.display()
        ))
    })?;
    fs::create_dir_all(&object_directory).map_err(|error| {
        store_error(format!(
            "create exact checkpoint object directory {}: {error}",
            object_directory.display()
        ))
    })?;
    sync_directory(&scenario_directory)?;
    let destination = closure_parent.join(manifest.identity.to_hex());
    if destination.exists() {
        if let Some(previous) = replacing
            && closure_parent.join(previous.to_hex()).exists()
        {
            return Err(PersistExactCheckpointError::Unpublished(store_error(
                format!(
                    "multiple exact checkpoint closures already own configuration {}",
                    manifest.configuration.to_hex()
                ),
            )));
        }
        boundary()?;
        authenticate_existing_publication_with_boundary(
            &destination,
            &object_directory,
            &manifest,
            &manifest_bytes,
            &objects,
            checkpoint,
            boundary,
        )
        .map_err(|source| PersistExactCheckpointError::Indeterminate {
            identity: manifest.identity,
            source,
        })?;
        enforce_published_checkpoint_count(&closure_parent, resource_limits).map_err(|source| {
            PersistExactCheckpointError::Indeterminate {
                identity: manifest.identity,
                source,
            }
        })?;
        install_persisted_artifact_paths(&object_directory, &manifest, checkpoint, boundary)
            .map_err(|source| PersistExactCheckpointError::Indeterminate {
                identity: manifest.identity,
                source,
            })?;
        boundary()?;
        return Ok(PreparedExactCheckpointPublication::Existing {
            identity: manifest.identity,
            closure_parent,
        });
    }
    let staging = tempfile::Builder::new()
        .prefix(".closure-")
        .tempdir_in(&closure_parent)
        .map_err(|error| {
            store_error(format!(
                "create exact checkpoint closure staging directory: {error}"
            ))
        })?;
    // Batch all content-addressed object writes with deferred per-file sync and
    // flush the object filesystem once via `sync_object_filesystem` before the
    // closure manifest is written. `checkpoint_dag_store` uses the exact same
    // `object_directory` and `object_path` layout, so persisting each event-log
    // segment and signal artifact once populates the DAG store directly without
    // per-segment fsync storms on long runs.
    persist_object_deferred_sync_with_boundary(
        &object_directory,
        manifest.schedule,
        &objects.schedule,
        boundary,
    )?;
    persist_object_deferred_sync_with_boundary(
        &object_directory,
        manifest.scheduler,
        &objects.scheduler,
        boundary,
    )?;
    for (identity, bytes) in objects
        .event_log_segments
        .iter()
        .chain(objects.signal_artifacts.iter())
    {
        boundary()?;
        persist_object_deferred_sync_with_boundary(&object_directory, *identity, bytes, boundary)?;
    }
    persist_object_deferred_sync_with_boundary(
        &object_directory,
        manifest.trigger_state,
        &objects.trigger_state,
        boundary,
    )?;
    persist_object_deferred_sync_with_boundary(
        &object_directory,
        manifest.assertion_state,
        &objects.assertion_state,
        boundary,
    )?;
    persist_object_deferred_sync_with_boundary(
        &object_directory,
        manifest.lifecycle_state,
        &objects.lifecycle_state,
        boundary,
    )?;
    persist_object_deferred_sync_with_boundary(
        &object_directory,
        manifest.fault_checkpoint,
        &objects.fault_checkpoint,
        boundary,
    )?;
    for failed in &manifest.failed_host_io {
        boundary()?;
        let node = NodeId {
            name: failed.node.to_string(),
        };
        let checkpoint = objects
            .failed_host_io
            .get(&node)
            .ok_or_else(|| store_error("failed-node host-I/O object disappeared"))?;
        persist_object_deferred_sync_with_boundary(
            &object_directory,
            failed.checkpoint,
            checkpoint,
            boundary,
        )?;
    }
    for target in &manifest.targets {
        boundary()?;
        let node = NodeId {
            name: target.node.to_string(),
        };
        let snapshot = objects
            .snapshots
            .get(&node)
            .ok_or_else(|| store_error("closure snapshot object disappeared"))?;
        persist_object_deferred_sync_with_boundary(
            &object_directory,
            target.snapshot,
            snapshot,
            boundary,
        )?;
        let source = checkpoint
            .targets
            .get(&node)
            .ok_or_else(|| store_error("closure target disappeared"))?;
        let Some((overlay_artifact, _, _)) = source.native_materialization() else {
            return Err(PersistExactCheckpointError::Unpublished(store_error(
                "repository checkpoint target cannot be republished as native",
            )));
        };
        persist_chunked_artifact_with_boundary(
            &object_directory,
            &target.overlay,
            overlay_artifact,
            boundary,
        )?;
        persist_target_machine_state_with_boundary(&object_directory, target, source, boundary)?;
    }
    boundary()?;
    sync_object_filesystem(&object_directory)?;

    persist_file_bytes_with_boundary(
        &staging.path().join(MANIFEST_FILE),
        &manifest_bytes,
        boundary,
    )?;
    sync_directory(staging.path())?;
    install_persisted_artifact_paths(&object_directory, &manifest, checkpoint, boundary)?;
    Ok(PreparedExactCheckpointPublication::Staged {
        identity: manifest.identity,
        replacing,
        staging,
        destination,
        closure_parent,
        resource_limits: Box::new(resource_limits),
    })
}

/// Streams one paused checkpoint artifact into a private content-addressed
/// chunk directory without first duplicating the complete file.
///
/// The returned artifact owns only the directory path and compact chunk
/// sequence. The caller must keep that directory alive until durable closure
/// publication has copied or reused every chunk. Source length is admitted
/// before the private object directory is created.
#[cfg(any(test, feature = "test-support"))]
pub(in crate::vm_lifecycle) fn stage_checkpoint_artifact_chunks_with_boundary(
    source: &Path,
    object_directory: &Path,
    role: &str,
    current_artifact_bytes: u64,
    resource_limits: FaultResourceLimits,
    boundary: &mut dyn FnMut() -> Result<(), SchedulerError>,
) -> Result<ProductionCheckpointArtifact, SchedulerError> {
    boundary()?;
    let mut source_file = File::open(source).map_err(|error| {
        store_error(format!(
            "open stopped exact-checkpoint {role} {}: {error}",
            source.display()
        ))
    })?;
    stage_open_checkpoint_artifact_chunks_with_boundary(
        &mut source_file,
        source,
        object_directory,
        role,
        current_artifact_bytes,
        resource_limits,
        boundary,
    )
}

#[cfg(any(test, feature = "test-support"))]
pub(in crate::vm_lifecycle) fn stage_open_checkpoint_artifact_chunks_with_boundary(
    source_file: &mut File,
    diagnostic_path: &Path,
    object_directory: &Path,
    role: &str,
    current_artifact_bytes: u64,
    resource_limits: FaultResourceLimits,
    boundary: &mut dyn FnMut() -> Result<(), SchedulerError>,
) -> Result<ProductionCheckpointArtifact, SchedulerError> {
    stage_open_checkpoint_artifact_chunks_with_sha256_and_boundary(
        source_file,
        diagnostic_path,
        object_directory,
        role,
        current_artifact_bytes,
        resource_limits,
        boundary,
    )
    .map(|(artifact, _)| artifact)
}

/// Streams one already-open exact-checkpoint artifact into content-addressed
/// chunks while computing both its BLAKE3 artifact identity and SHA-256 content
/// digest in a single sequential pass.
pub(in crate::vm_lifecycle) fn stage_open_checkpoint_artifact_chunks_with_sha256_and_boundary(
    source_file: &mut File,
    diagnostic_path: &Path,
    object_directory: &Path,
    role: &str,
    current_artifact_bytes: u64,
    resource_limits: FaultResourceLimits,
    boundary: &mut dyn FnMut() -> Result<(), SchedulerError>,
) -> Result<(ProductionCheckpointArtifact, ContentHash), SchedulerError> {
    boundary()?;
    source_file.seek(SeekFrom::Start(0)).map_err(|error| {
        store_error(format!(
            "seek stopped exact-checkpoint {role} {}: {error}",
            diagnostic_path.display()
        ))
    })?;
    let source_length = source_file
        .metadata()
        .map_err(|error| {
            store_error(format!(
                "inspect stopped exact-checkpoint {role} {}: {error}",
                diagnostic_path.display()
            ))
        })?
        .len();
    resource_limits
        .reserve(
            "fat_checkpoint_bytes",
            current_artifact_bytes,
            source_length,
        )
        .map_err(scheduler_resource_limit)?;
    boundary()?;
    fs::create_dir_all(object_directory).map_err(|error| {
        store_error(format!(
            "create staged exact-checkpoint {role} chunk directory {}: {error}",
            object_directory.display()
        ))
    })?;
    let mut buffer = vec![0_u8; ARTIFACT_CHUNK_BYTES];
    let mut hasher = blake3::Hasher::new();
    let mut sha256_hasher = Sha256::new();
    let mut chunks = Vec::new();
    let mut length = 0_u64;

    loop {
        let mut filled = 0;
        while filled < buffer.len() {
            boundary()?;
            let read = source_file.read(&mut buffer[filled..]).map_err(|error| {
                store_error(format!(
                    "read stopped exact-checkpoint {role} {}: {error}",
                    diagnostic_path.display()
                ))
            })?;
            if read == 0 {
                break;
            }
            filled += read;
        }
        if filled == 0 {
            break;
        }

        boundary()?;
        let bytes = &buffer[..filled];
        let identity = hash_bytes_with_boundary(bytes, boundary)?;
        persist_object_deferred_sync_with_boundary(object_directory, identity, bytes, boundary)?;
        chunks.push(identity);
        hasher.update(bytes);
        sha256_hasher.update(bytes);
        length = length
            .checked_add(u64::try_from(filled).map_err(|error| {
                store_error(format!(
                    "convert staged exact-checkpoint {role} length: {error}"
                ))
            })?)
            .ok_or_else(|| {
                store_error(format!("staged exact-checkpoint {role} length overflow"))
            })?;

        if filled < buffer.len() {
            break;
        }
    }

    boundary()?;
    let mut trailing = [0_u8; 1];
    if source_file.read(&mut trailing).map_err(|error| {
        store_error(format!(
            "finish stopped exact-checkpoint {role} {}: {error}",
            diagnostic_path.display()
        ))
    })? != 0
    {
        return Err(store_error(format!(
            "stopped exact-checkpoint {role} grew while it was staged"
        )));
    }
    if length != source_length {
        return Err(store_error(format!(
            "stopped exact-checkpoint {role} changed length while it was staged"
        )));
    }
    sync_object_filesystem(object_directory)?;

    let mut sha256_bytes = [0_u8; 32];
    sha256_bytes.copy_from_slice(&sha256_hasher.finalize());
    let artifact = ProductionCheckpointArtifact {
        source: ProductionCheckpointArtifactSource::ChunkStore(object_directory.to_path_buf()),
        identity: ContentHash {
            bytes: *hasher.finalize().as_bytes(),
        },
        length,
        chunks,
        sparse: false,
        extents: Vec::new(),
    };
    let manifest = artifact_manifest_with_boundary(&artifact, boundary)?;
    let retained =
        install_retained_artifact_from_manifest(&artifact, object_directory, &manifest, boundary)?;
    Ok((
        retained,
        ContentHash {
            bytes: sha256_bytes,
        },
    ))
}

pub(in crate::vm_lifecycle) fn load_exact_checkpoint_set(
    run_state_root: &Path,
    scenario: &ScenarioDef,
    source: &ScenarioDefForm,
    identity: ContentHash,
) -> Result<ProductionVmExactCheckpointSet, LifecycleApiError> {
    load_exact_checkpoint_set_with_boundary(run_state_root, scenario, source, identity, &mut || {
        Ok(())
    })
}

pub(super) fn load_exact_checkpoint_set_with_boundary(
    run_state_root: &Path,
    scenario: &ScenarioDef,
    source: &ScenarioDefForm,
    identity: ContentHash,
    boundary: &mut dyn FnMut() -> Result<(), LifecycleApiError>,
) -> Result<ProductionVmExactCheckpointSet, LifecycleApiError> {
    boundary()?;
    let root = closure_parent(run_state_root, scenario.id()).join(identity.to_hex());
    let object_directory = object_parent(run_state_root, scenario.id());
    let limits = source.plan().fault_signals().resource_limits();
    let mut budget = CheckpointReadBudget::new(limits.fat_checkpoint_bytes);
    let manifest_path = root.join(MANIFEST_FILE);
    let manifest_length = fs::metadata(&manifest_path)
        .map_err(|error| {
            loop_factory_error(format!(
                "inspect exact checkpoint closure {}: {error}",
                identity.to_hex()
            ))
        })?
        .len();
    if manifest_length > MAX_MANIFEST_BYTES_U64 {
        return Err(loop_factory_error(format!(
            "exact checkpoint manifest exceeds its role-specific byte limit {MAX_MANIFEST_BYTES_U64}"
        )));
    }
    let manifest_bytes = budget.read_admitted(manifest_length, || {
        read_bounded_file_with_boundary(&manifest_path, manifest_length, boundary)
    })?;
    boundary()?;
    let manifest = decode::decode_manifest_with_limits(&manifest_bytes, limits)?;
    if manifest.identity != identity
        || manifest.identity
            != closure_identity(&manifest).map_err(|error| loop_factory_error(error.to_string()))?
        || manifest.scenario != scenario.id()
    {
        return Err(loop_factory_error(
            "exact checkpoint closure failed identity authentication",
        ));
    }

    let schedule = Schedule::from_compact_binary(&read_object(
        &object_directory,
        manifest.schedule,
        &mut budget,
        SMALL_CONTINUATION_MAX_BYTES,
        boundary,
    )?)
    .map_err(|error| loop_factory_error(format!("decode checkpoint schedule: {error}")))?;
    let configuration = Configuration {
        def: scenario.clone(),
        schedule,
    };
    if configuration.id() != manifest.configuration {
        return Err(loop_factory_error(
            "exact checkpoint closure configuration does not authenticate",
        ));
    }
    boundary()?;
    let scheduler = SingleSchedulerCheckpoint::from_canonical_bytes(&read_object(
        &object_directory,
        manifest.scheduler,
        &mut budget,
        LARGE_CONTINUATION_MAX_BYTES,
        boundary,
    )?)
    .map_err(|error| loop_factory_error(format!("decode scheduler continuation: {error}")))?;
    if scheduler.configuration_for(scenario).map_err(|error| {
        loop_factory_error(format!("authenticate scheduler configuration: {error}"))
    })? != configuration
        || scheduler.frontier().ticks != manifest.frontier
    {
        return Err(loop_factory_error(
            "exact checkpoint scheduler continuation does not match its manifest",
        ));
    }
    if scheduler.event_log_segment_dependencies() != manifest.event_log_segments {
        return Err(loop_factory_error(
            "exact checkpoint event-log dependencies do not match the scheduler continuation",
        ));
    }
    let mut event_log_objects = BTreeMap::new();
    for identity in &manifest.event_log_segments {
        boundary()?;
        let bytes = read_object(
            &object_directory,
            *identity,
            &mut budget,
            LARGE_CONTINUATION_MAX_BYTES,
            boundary,
        )?;
        if event_log_objects.insert(*identity, bytes).is_some() {
            return Err(loop_factory_error(
                "exact checkpoint contains duplicate event-log segment identities",
            ));
        }
    }
    let mut signal_artifact_objects = BTreeMap::new();
    for identity in &manifest.signal_artifacts {
        boundary()?;
        let bytes = read_object(
            &object_directory,
            *identity,
            &mut budget,
            LARGE_CONTINUATION_MAX_BYTES,
            boundary,
        )?;
        if signal_artifact_objects.insert(*identity, bytes).is_some() {
            return Err(loop_factory_error(
                "exact checkpoint contains duplicate signal artifact identities",
            ));
        }
    }
    let checkpoint_dag = checkpoint_dag_store(run_state_root, scenario.id());
    for (identity, bytes) in event_log_objects
        .iter()
        .chain(signal_artifact_objects.iter())
    {
        boundary()?;
        let stored = checkpoint_dag.put(bytes).map_err(|error| {
            loop_factory_error(format!("reconstruct checkpoint DAG object: {error}"))
        })?;
        if stored != *identity {
            return Err(loop_factory_error(
                "checkpoint DAG reconstructed a different content identity",
            ));
        }
    }
    let trigger_state = EventGraphState::from_compact_binary(&read_object(
        &object_directory,
        manifest.trigger_state,
        &mut budget,
        SMALL_CONTINUATION_MAX_BYTES,
        boundary,
    )?)
    .map_err(|error| loop_factory_error(format!("decode trigger continuation: {error}")))?;
    let assertion_state = HostAssertionEvaluatorCheckpoint::from_canonical_bytes(&read_object(
        &object_directory,
        manifest.assertion_state,
        &mut budget,
        SMALL_CONTINUATION_MAX_BYTES,
        boundary,
    )?)
    .map_err(|error| loop_factory_error(format!("decode assertion continuation: {error}")))?;
    let lifecycle = decode_lifecycle(
        &read_object(
            &object_directory,
            manifest.lifecycle_state,
            &mut budget,
            SMALL_CONTINUATION_MAX_BYTES,
            boundary,
        )?,
        scenario,
        limits,
    )?;
    let signal_plan = source.plan().fault_signals();
    let expected_signal_artifacts =
        collect_signal_artifact_objects(signal_plan, checkpoint_dag.as_ref())?;
    if expected_signal_artifacts != signal_artifact_objects {
        return Err(loop_factory_error(
            "exact checkpoint signal-artifact closure is incomplete or contains unreferenced objects",
        ));
    }
    let fault_checkpoint = ProductionFaultRuntimeCheckpoint::from_canonical_bytes(
        &read_object(
            &object_directory,
            manifest.fault_checkpoint,
            &mut budget,
            limits.fat_checkpoint_bytes,
            boundary,
        )?,
        signal_plan,
        scenario.id(),
    )
    .map_err(|error| loop_factory_error(format!("decode fault continuation: {error}")))?;
    let fault_manifest_identity = manifest.fault_checkpoint;

    let mut targets = BTreeMap::new();
    for target in manifest.targets {
        boundary()?;
        let snapshot_identity = target.snapshot;
        let node = NodeId {
            name: target.node.into_string(),
        };
        let snapshot = ExactSnapshotHandle::from_canonical_bytes_with_limit(
            &read_object(
                &object_directory,
                target.snapshot,
                &mut budget,
                limits.fat_checkpoint_bytes,
                boundary,
            )?,
            limits.fat_checkpoint_bytes,
        )
        .map_err(|error| {
            loop_factory_error(format!("decode QEMU snapshot for `{}`: {error}", node.name))
        })?;
        let mut overlay_artifact =
            production_artifact_from_manifest(target.overlay, object_directory.clone());
        let mut exact_ram =
            production_exact_ram_from_manifest(target.exact_ram, object_directory.clone())
                .map_err(|error| loop_factory_error(error.to_string()))?;
        authenticate_loaded_artifact_with_boundary(&mut overlay_artifact, boundary)?;
        budget.reserve_identity_once(overlay_artifact.identity, overlay_artifact.length)?;
        validate_exact_ram_content_sha256_with_boundary(&mut exact_ram, boundary)?;

        let restored = ProductionVmExactCheckpointTarget {
            configuration: Arc::new(configuration.clone()),
            immutable_backing: target.immutable_backing,
            counter: target.counter,
            scheduler_time: VirtualTime {
                ticks: target.scheduler_time,
            },
            snapshot,
            materialization: ProductionVmExactCheckpointMaterialization::Native {
                overlay_artifact,
                exact_ram: Box::new(exact_ram),
                manifest_identity: target.manifest_identity,
            },
        };
        for artifact in restored.machine_state_artifacts() {
            budget.reserve_identity_once(artifact.identity, artifact.length)?;
        }
        validate_exact_checkpoint_target(
            &node,
            &restored,
            fault_manifest_identity,
            snapshot_identity,
        )?;
        if targets.insert(node, restored).is_some() {
            return Err(loop_factory_error(
                "exact checkpoint closure contains duplicate node targets",
            ));
        }
    }
    let mut failed_host_io = BTreeMap::new();
    for failed in manifest.failed_host_io {
        boundary()?;
        let node = NodeId {
            name: failed.node.into_string(),
        };
        let bytes = read_object(
            &object_directory,
            failed.checkpoint,
            &mut budget,
            limits.fat_checkpoint_bytes,
            boundary,
        )?;
        let host_io = QemuHostIoCheckpoint::from_canonical_bytes_with_limit(
            &bytes,
            failed.execution_binding,
            limits.fat_checkpoint_bytes,
        )
        .map_err(|error| {
            loop_factory_error(format!(
                "decode failed-node host I/O for `{}`: {error}",
                node.name
            ))
        })?;
        let fingerprint = FingerprintSample {
            node: node.clone(),
            at: VirtualTime {
                ticks: failed.fingerprint_at,
            },
            fingerprint: ExecutionFingerprint {
                hash: failed.fingerprint,
            },
        };
        let failed_state = ProductionFailedNodeState::new(&node, host_io, fingerprint)
            .map_err(|error| loop_factory_error(error.to_string()))?;
        if failed_host_io.insert(node, failed_state).is_some() {
            return Err(loop_factory_error(
                "exact checkpoint closure contains duplicate failed-node host I/O",
            ));
        }
    }
    let node_generations = decode_generations(manifest.node_generations)?;
    boundary()?;
    let node_service_states = decode_service_states(manifest.node_service_states)?;
    validate_restored_node_sets(source, &targets, &node_generations, &node_service_states)?;
    validate_failed_host_io_topology(source, &node_service_states, &failed_host_io)?;
    let expected_selectable_nodes = source
        .world()
        .vm_nodes()
        .iter()
        .filter(|node| {
            node_service_states.get(&node.id)
                != Some(&ProductionNodeServiceState::PermanentlyFailed)
                && source
                    .selectables()
                    .guest_declarations(&node.id)
                    .next()
                    .is_some()
        })
        .map(|node| node.id.clone())
        .collect::<BTreeSet<_>>();
    if lifecycle
        .selectable_catalog_plans
        .keys()
        .cloned()
        .collect::<BTreeSet<_>>()
        != expected_selectable_nodes
    {
        return Err(loop_factory_error(
            "exact checkpoint selectable catalog node set differs from the live scenario",
        ));
    }
    let restored = ProductionVmExactCheckpointSet {
        identity,
        configuration,
        scheduler: Arc::new(scheduler),
        event_log_objects: Arc::new(event_log_objects),
        signal_artifact_objects: Arc::new(signal_artifact_objects),
        trigger_state,
        assertion_state,
        terminal_verdict: lifecycle.terminal,
        terminal_cause: lifecycle.terminal_cause,
        initial_lifecycle_observations_pending: lifecycle.initial_lifecycle_observations_pending,
        branch: lifecycle.branch,
        recorded_controls: lifecycle.recorded_controls,
        selectable_catalog_plans: lifecycle.selectable_catalog_plans,
        fault_checkpoint: Some(fault_checkpoint),
        targets,
        failed_host_io,
        node_generations,
        node_service_states,
        repository_restore: None,
    };
    validate_checkpoint_set(scenario.id(), &restored)
        .map_err(|error| loop_factory_error(error.to_string()))?;
    boundary()?;
    Ok(restored)
}

/// Opens one published production checkpoint as a portable read-only closure.
///
/// This operation authenticates the canonical manifest, its closure identity,
/// scenario binding, exact object names, object types, and aggregate retained
/// bytes without loading large objects into memory. Publication consumers use
/// length-pinned object descriptors and authenticate every complete stream;
/// baked replay consumers use the boundary-aware modeled snapshot catalog.
///
/// # Errors
///
/// Returns [`LifecycleApiError`] when the closure manifest is unavailable,
/// malformed, noncanonical, over its scenario-authored bounds, names another
/// scenario or identity, or any required object is absent or not a regular
/// file.
pub fn open_exact_checkpoint_closure(
    run_state_root: &Path,
    source: &ScenarioDefForm,
    identity: ContentHash,
) -> Result<ProductionExactCheckpointClosure, LifecycleApiError> {
    open_exact_checkpoint_closure_with_boundary(run_state_root, source, identity, &mut || Ok(()))
}

/// Opens one portable closure while observing an operational boundary.
///
/// # Errors
///
/// Returns the same errors as [`open_exact_checkpoint_closure`], including the
/// exact [`LifecycleApiError`] returned by `boundary`.
pub(in crate::vm_lifecycle) fn open_exact_checkpoint_closure_with_boundary(
    run_state_root: &Path,
    source: &ScenarioDefForm,
    identity: ContentHash,
    boundary: &mut dyn FnMut() -> Result<(), LifecycleApiError>,
) -> Result<ProductionExactCheckpointClosure, LifecycleApiError> {
    boundary()?;
    let scenario = source.scenario_def().id();
    let limits = source.plan().fault_signals().resource_limits();
    let root = closure_parent(run_state_root, scenario).join(identity.to_hex());
    let manifest_path = root.join(MANIFEST_FILE);
    let manifest =
        read_bounded_file_with_boundary(&manifest_path, MAX_MANIFEST_BYTES_U64, boundary).map_err(
            |error| match error {
                BoundedReadError::Boundary(error) => *error,
                error => loop_factory_error(format!(
                    "read portable exact checkpoint manifest {}: {error}",
                    identity.to_hex()
                )),
            },
        )?;
    boundary()?;
    let decoded = decode::decode_manifest_with_limits(&manifest, limits)?;
    if decoded.identity != identity
        || closure_identity(&decoded).map_err(|error| loop_factory_error(error.to_string()))?
            != identity
        || decoded.scenario != scenario
    {
        return Err(loop_factory_error(
            "portable exact checkpoint manifest failed identity or scenario authentication",
        ));
    }

    let object_directory = object_parent(run_state_root, scenario);
    let identities = manifest_object_identities(&decoded);
    let mut total = u64::try_from(manifest.len())
        .map_err(|_| loop_factory_error("checkpoint manifest length is not representable"))?;
    let mut objects = Vec::new();
    objects
        .try_reserve_exact(identities.len())
        .map_err(|_| loop_factory_error("reserve portable checkpoint object inventory"))?;
    for object_identity in identities {
        boundary()?;
        let path = object_path(&object_directory, object_identity);
        let metadata = fs::symlink_metadata(&path).map_err(|error| {
            loop_factory_error(format!(
                "inspect portable checkpoint object {}: {error}",
                object_identity.to_hex()
            ))
        })?;
        if !metadata.file_type().is_file() {
            return Err(loop_factory_error(format!(
                "portable checkpoint object {} is not a regular file",
                object_identity.to_hex()
            )));
        }
        let length = metadata.len();
        total = add_checkpoint_bytes(total, length)
            .map_err(|error| loop_factory_error(error.to_string()))?;
        objects.push(ProductionExactCheckpointObject {
            identity: object_identity,
            length,
        });
    }
    limits
        .reserve("fat_checkpoint_bytes", 0, total)
        .map_err(|error| match error {
            crucible_engine::model::FaultResourceLimitError::Exceeded {
                field,
                current,
                requested,
                configured,
                hard,
            }
            | crucible_engine::model::FaultResourceLimitError::UsageOverflow {
                field,
                current,
                requested,
                configured,
                hard,
            } => LifecycleApiError::ResourceLimit(crucible_control_api::LifecycleResourceLimit {
                field,
                current,
                requested,
                configured,
                hard,
            }),
            error => loop_factory_error(error.to_string()),
        })?;
    boundary()?;

    Ok(ProductionExactCheckpointClosure {
        identity,
        scenario,
        configuration: decoded.configuration,
        manifest,
        run_state_root: run_state_root.to_path_buf(),
        source: source.clone(),
        object_directory,
        objects,
    })
}

pub(super) fn manifest_object_identities(manifest: &ClosureManifest) -> BTreeSet<ContentHash> {
    let mut identities = BTreeSet::from([
        manifest.schedule,
        manifest.scheduler,
        manifest.trigger_state,
        manifest.assertion_state,
        manifest.lifecycle_state,
        manifest.fault_checkpoint,
    ]);
    identities.extend(manifest.event_log_segments.iter().copied());
    identities.extend(manifest.signal_artifacts.iter().copied());
    identities.extend(
        manifest
            .failed_host_io
            .iter()
            .map(|failed| failed.checkpoint),
    );
    for target in &manifest.targets {
        identities.insert(target.snapshot);
        identities.extend(artifact_object_identities(&target.overlay));
        for artifact in target_machine_state_manifest_artifacts(target) {
            identities.extend(artifact_object_identities(artifact));
        }
    }
    identities
}

pub(super) fn target_machine_state_manifest_artifacts(
    target: &TargetManifest,
) -> impl Iterator<Item = &ArtifactManifest> {
    std::iter::once(&target.exact_ram.device)
        .chain(target.exact_ram.layers.iter().map(|layer| &layer.artifact))
}

pub(super) fn artifact_object_identities(
    artifact: &ArtifactManifest,
) -> impl Iterator<Item = ContentHash> + '_ {
    artifact.chunks.iter().copied().chain(
        artifact
            .extents
            .iter()
            .flat_map(|extent| extent.chunks.iter().copied()),
    )
}
