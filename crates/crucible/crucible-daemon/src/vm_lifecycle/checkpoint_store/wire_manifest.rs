//! CBOR closure manifest schema, lifecycle wire encoding, and manifest shape validation.

use super::*;

#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ClosureManifest {
    #[serde(skip)]
    pub(super) format_version: u8,
    pub(super) scenario: ContentHash,
    pub(super) configuration: ContentHash,
    pub(super) schedule: ContentHash,
    pub(super) frontier: u64,
    pub(super) scheduler: ContentHash,
    #[serde(deserialize_with = "decode::deserialize_vec")]
    pub(super) event_log_segments: Vec<ContentHash>,
    #[serde(deserialize_with = "decode::deserialize_vec")]
    pub(super) signal_artifacts: Vec<ContentHash>,
    pub(super) trigger_state: ContentHash,
    pub(super) assertion_state: ContentHash,
    pub(super) lifecycle_state: ContentHash,
    pub(super) fault_checkpoint: ContentHash,
    #[serde(deserialize_with = "decode::deserialize_vec")]
    pub(super) targets: Vec<TargetManifest>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "decode::deserialize_vec"
    )]
    pub(super) failed_host_io: Vec<FailedHostIoManifest>,
    #[serde(deserialize_with = "decode::deserialize_vec")]
    pub(super) node_generations: Vec<(decode::FallibleString, u64)>,
    #[serde(deserialize_with = "decode::deserialize_vec")]
    pub(super) node_service_states: Vec<(decode::FallibleString, u8)>,
    pub(super) identity: ContentHash,
}

#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FailedHostIoManifest {
    pub(super) node: decode::FallibleString,
    pub(super) execution_binding: ContentHash,
    pub(super) checkpoint: ContentHash,
    pub(super) fingerprint_at: u64,
    pub(super) fingerprint: ContentHash,
}

#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TargetManifest {
    pub(super) node: decode::FallibleString,
    pub(super) immutable_backing: ContentHash,
    pub(super) counter: u64,
    pub(super) scheduler_time: u64,
    pub(super) snapshot: ContentHash,
    pub(super) overlay: ArtifactManifest,
    pub(super) exact_ram: ExactRamManifest,
    pub(super) manifest_identity: ContentHash,
}

#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ExactRamManifest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) parent_closure: Option<ContentHash>,
    pub(super) device_content_sha256: ContentHash,
    pub(super) device: ArtifactManifest,
    #[serde(deserialize_with = "decode::deserialize_vec")]
    pub(super) layers: Vec<ExactRamLayerManifest>,
}

#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ExactRamLayerManifest {
    pub(super) kind: ProductionExactRamKind,
    pub(super) identity: ProductionExactCheckpointIdentity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) parent: Option<ProductionExactCheckpointIdentity>,
    pub(super) topology: ContentHash,
    pub(super) ram_regions: u64,
    pub(super) ram_records: u64,
    pub(super) content_sha256: ContentHash,
    pub(super) artifact: ArtifactManifest,
}

#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ArtifactManifest {
    pub(super) identity: ContentHash,
    pub(super) length: u64,
    #[serde(deserialize_with = "decode::deserialize_vec")]
    pub(super) chunks: Vec<ContentHash>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub(super) sparse: bool,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "decode::deserialize_vec"
    )]
    pub(super) extents: Vec<ArtifactExtent>,
}

pub(super) fn production_artifact_from_manifest(
    artifact: ArtifactManifest,
    object_directory: PathBuf,
) -> ProductionCheckpointArtifact {
    ProductionCheckpointArtifact {
        source: ProductionCheckpointArtifactSource::ChunkStore(object_directory),
        identity: artifact.identity,
        length: artifact.length,
        chunks: artifact.chunks,
        sparse: artifact.sparse,
        extents: artifact.extents,
    }
}

pub(super) fn production_exact_ram_from_manifest(
    manifest: ExactRamManifest,
    object_directory: PathBuf,
) -> Result<ProductionExactRamCheckpoint, SchedulerError> {
    let layers = manifest
        .layers
        .into_iter()
        .map(|layer| ProductionExactRamLayer {
            kind: layer.kind,
            identity: layer.identity,
            parent: layer.parent,
            topology: layer.topology,
            ram_regions: layer.ram_regions,
            ram_records: layer.ram_records,
            content_sha256: layer.content_sha256,
            artifact: production_artifact_from_manifest(layer.artifact, object_directory.clone()),
        })
        .collect();
    ProductionExactRamCheckpoint::new(
        manifest.parent_closure,
        manifest.device_content_sha256,
        production_artifact_from_manifest(manifest.device, object_directory),
        layers,
    )
}

pub(super) const fn is_false(value: &bool) -> bool {
    !*value
}

pub(super) struct ClosureObjects {
    pub(super) schedule: Vec<u8>,
    pub(super) scheduler: Vec<u8>,
    pub(super) event_log_segments: Arc<BTreeMap<ContentHash, Vec<u8>>>,
    pub(super) signal_artifacts: Arc<BTreeMap<ContentHash, Vec<u8>>>,
    pub(super) trigger_state: Vec<u8>,
    pub(super) assertion_state: Vec<u8>,
    pub(super) lifecycle_state: Vec<u8>,
    pub(super) fault_checkpoint: Vec<u8>,
    pub(super) snapshots: BTreeMap<NodeId, Vec<u8>>,
    pub(super) failed_host_io: BTreeMap<NodeId, Vec<u8>>,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LifecycleWire {
    pub(super) terminal: Option<TerminalWire>,
    pub(super) terminal_cause: Option<TerminalCauseWire>,
    pub(super) initial_lifecycle_observations_pending: bool,
    pub(super) branch: Option<BranchWire>,
    #[serde(deserialize_with = "decode::deserialize_vec")]
    pub(super) recorded_controls: Vec<RecordedControlWire>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "decode::deserialize_vec"
    )]
    pub(super) selectable_catalog_plans: Vec<SelectableCatalogWire>,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum TerminalWire {
    Passed,
    Failed(#[serde(deserialize_with = "decode::deserialize_vec")] Vec<decode::FallibleString>),
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum TerminalCauseWire {
    Passed,
    Failed(#[serde(deserialize_with = "decode::deserialize_vec")] Vec<decode::FallibleString>),
    BudgetExhausted,
    BackendCrash(decode::FallibleString),
    OperatorStop,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BranchWire {
    #[serde(deserialize_with = "decode::deserialize_vec")]
    pub(super) base_schedule: Vec<u8>,
    pub(super) frontier: u64,
    pub(super) seed: Option<[u8; 32]>,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RecordedControlWire {
    #[serde(deserialize_with = "decode::deserialize_vec")]
    pub(super) configuration_schedule: Vec<u8>,
    #[serde(deserialize_with = "decode::deserialize_vec")]
    pub(super) node_times: Vec<(decode::FallibleString, u64)>,
    #[serde(deserialize_with = "decode::deserialize_vec")]
    pub(super) control: Vec<ControlOperation>,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SelectableCatalogWire {
    pub(super) node: decode::FallibleString,
    #[serde(deserialize_with = "decode::deserialize_selectable_catalog_plan")]
    pub(super) plan: Vec<u8>,
}

pub(super) fn encode_lifecycle(
    checkpoint: &ProductionVmExactCheckpointSet,
) -> Result<Vec<u8>, SchedulerError> {
    let wire = LifecycleWire {
        terminal: checkpoint
            .terminal_verdict
            .as_ref()
            .map(|terminal| match terminal {
                QuantumTerminalVerdict::Passed => TerminalWire::Passed,
                QuantumTerminalVerdict::Failed(failures) => TerminalWire::Failed(
                    failures
                        .iter()
                        .cloned()
                        .map(decode::FallibleString::new)
                        .collect(),
                ),
            }),
        terminal_cause: checkpoint.terminal_cause.as_ref().map(|cause| match cause {
            CheckpointTerminalCause::Passed => TerminalCauseWire::Passed,
            CheckpointTerminalCause::Failed(failures) => TerminalCauseWire::Failed(
                failures
                    .iter()
                    .cloned()
                    .map(decode::FallibleString::new)
                    .collect(),
            ),
            CheckpointTerminalCause::BudgetExhausted => TerminalCauseWire::BudgetExhausted,
            CheckpointTerminalCause::BackendCrash(detail) => {
                TerminalCauseWire::BackendCrash(decode::FallibleString::new(detail.clone()))
            }
            CheckpointTerminalCause::OperatorStop => TerminalCauseWire::OperatorStop,
        }),
        initial_lifecycle_observations_pending: checkpoint.initial_lifecycle_observations_pending,
        branch: checkpoint.branch.as_ref().map(|branch| BranchWire {
            base_schedule: branch.base.schedule.to_compact_binary(),
            frontier: branch.frontier.ticks,
            seed: branch.seed.map(Seed::bytes),
        }),
        recorded_controls: checkpoint
            .recorded_controls
            .iter()
            .map(|record| RecordedControlWire {
                configuration_schedule: record.configuration.schedule.to_compact_binary(),
                node_times: record
                    .node_times
                    .iter()
                    .map(|(node, time)| {
                        (decode::FallibleString::new(node.name.clone()), time.ticks)
                    })
                    .collect(),
                control: record.control.clone(),
            })
            .collect(),
        selectable_catalog_plans: checkpoint
            .selectable_catalog_plans
            .iter()
            .map(|(node, plan)| {
                plan.encode()
                    .map(|bytes| SelectableCatalogWire {
                        node: decode::FallibleString::new(node.name.clone()),
                        plan: bytes,
                    })
                    .map_err(|error| {
                        store_error(format!(
                            "encode selectable catalog continuation for `{}`: {error}",
                            node.name
                        ))
                    })
            })
            .collect::<Result<Vec<_>, _>>()?,
    };
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(&wire, &mut bytes)
        .map_err(|_| store_error("encode exact lifecycle continuation"))?;
    Ok(bytes)
}

pub(super) struct DecodedLifecycle {
    pub(super) terminal: Option<QuantumTerminalVerdict>,
    pub(super) terminal_cause: Option<CheckpointTerminalCause>,
    pub(super) initial_lifecycle_observations_pending: bool,
    pub(super) branch: Option<ProductionVmBranchConfig>,
    pub(super) recorded_controls: Vec<ProductionVmRecordedControl>,
    pub(super) selectable_catalog_plans:
        BTreeMap<NodeId, crucible_qemu_protocol::selectable_catalog_plan::SelectableCatalogPlan>,
}

pub(super) fn decode_lifecycle(
    bytes: &[u8],
    scenario: &ScenarioDef,
    limits: FaultResourceLimits,
) -> Result<DecodedLifecycle, LifecycleApiError> {
    let wire: LifecycleWire =
        decode::decode_cbor_with_limits(bytes, limits, "decode exact lifecycle continuation")?;
    let canonical = {
        let mut encoded = Vec::new();
        ciborium::ser::into_writer(&wire, &mut encoded)
            .map_err(|_| loop_factory_error("re-encode exact lifecycle continuation"))?;
        encoded
    };
    if canonical != bytes {
        return Err(loop_factory_error(
            "exact lifecycle continuation is not canonical",
        ));
    }
    let terminal = wire.terminal.map(|terminal| match terminal {
        TerminalWire::Passed => QuantumTerminalVerdict::Passed,
        TerminalWire::Failed(failures) => QuantumTerminalVerdict::Failed(
            failures
                .into_iter()
                .map(decode::FallibleString::into_string)
                .collect(),
        ),
    });
    let terminal_cause = wire.terminal_cause.map(|cause| match cause {
        TerminalCauseWire::Passed => CheckpointTerminalCause::Passed,
        TerminalCauseWire::Failed(failures) => CheckpointTerminalCause::Failed(
            failures
                .into_iter()
                .map(decode::FallibleString::into_string)
                .collect(),
        ),
        TerminalCauseWire::BudgetExhausted => CheckpointTerminalCause::BudgetExhausted,
        TerminalCauseWire::BackendCrash(detail) => {
            CheckpointTerminalCause::BackendCrash(detail.into_string())
        }
        TerminalCauseWire::OperatorStop => CheckpointTerminalCause::OperatorStop,
    });
    if !terminal_cause_matches_verdict(terminal_cause.as_ref(), terminal.as_ref()) {
        return Err(loop_factory_error(
            "exact lifecycle terminal cause disagrees with its trigger verdict",
        ));
    }
    let branch = wire
        .branch
        .map(
            |branch| -> Result<ProductionVmBranchConfig, LifecycleApiError> {
                let schedule =
                    Schedule::from_compact_binary(&branch.base_schedule).map_err(|error| {
                        loop_factory_error(format!("decode checkpoint branch schedule: {error}"))
                    })?;
                Ok(ProductionVmBranchConfig {
                    base: Configuration {
                        def: scenario.clone(),
                        schedule,
                    },
                    frontier: VirtualTime {
                        ticks: branch.frontier,
                    },
                    seed: branch.seed.map(Seed::from_bytes),
                })
            },
        )
        .transpose()?;
    let mut recorded_controls = Vec::with_capacity(wire.recorded_controls.len());
    for record in wire.recorded_controls {
        if !record
            .node_times
            .windows(2)
            .all(|pair| pair[0].0 < pair[1].0)
        {
            return Err(loop_factory_error(
                "checkpoint recorded-control nodes are not strictly sorted",
            ));
        }
        let schedule =
            Schedule::from_compact_binary(&record.configuration_schedule).map_err(|error| {
                loop_factory_error(format!("decode recorded control schedule: {error}"))
            })?;
        recorded_controls.push(ProductionVmRecordedControl {
            configuration: Configuration {
                def: scenario.clone(),
                schedule,
            },
            node_times: record
                .node_times
                .into_iter()
                .map(|(name, ticks)| {
                    (
                        NodeId {
                            name: name.into_string(),
                        },
                        VirtualTime { ticks },
                    )
                })
                .collect(),
            control: record.control,
        });
    }
    if !wire
        .selectable_catalog_plans
        .windows(2)
        .all(|pair| pair[0].node < pair[1].node)
    {
        return Err(loop_factory_error(
            "checkpoint selectable catalog nodes are not strictly sorted",
        ));
    }
    let mut selectable_catalog_plans = BTreeMap::new();
    for entry in wire.selectable_catalog_plans {
        let name = entry.node.into_string();
        let plan = crucible_qemu_protocol::selectable_catalog_plan::SelectableCatalogPlan::decode(
            &entry.plan,
        )
        .map_err(|error| {
            loop_factory_error(format!(
                "decode selectable catalog continuation for `{name}`: {error}"
            ))
        })?;
        selectable_catalog_plans.insert(NodeId { name }, plan);
    }
    Ok(DecodedLifecycle {
        terminal,
        terminal_cause,
        initial_lifecycle_observations_pending: wire.initial_lifecycle_observations_pending,
        branch,
        recorded_controls,
        selectable_catalog_plans,
    })
}

pub(super) fn terminal_cause_matches_verdict(
    cause: Option<&CheckpointTerminalCause>,
    verdict: Option<&QuantumTerminalVerdict>,
) -> bool {
    match (cause, verdict) {
        (Some(CheckpointTerminalCause::Passed), Some(QuantumTerminalVerdict::Passed)) => true,
        (
            Some(CheckpointTerminalCause::Failed(cause)),
            Some(QuantumTerminalVerdict::Failed(verdict)),
        ) => cause == verdict,
        (Some(CheckpointTerminalCause::BudgetExhausted), None)
        | (Some(CheckpointTerminalCause::BackendCrash(_)), None)
        | (Some(CheckpointTerminalCause::OperatorStop), None)
        | (None, None) => true,
        _ => false,
    }
}

pub(super) fn closure_identity(manifest: &ClosureManifest) -> Result<ContentHash, SchedulerError> {
    let material = ClosureManifest {
        format_version: manifest.format_version,
        scenario: manifest.scenario,
        configuration: manifest.configuration,
        schedule: manifest.schedule,
        frontier: manifest.frontier,
        scheduler: manifest.scheduler,
        event_log_segments: manifest.event_log_segments.clone(),
        signal_artifacts: manifest.signal_artifacts.clone(),
        trigger_state: manifest.trigger_state,
        assertion_state: manifest.assertion_state,
        lifecycle_state: manifest.lifecycle_state,
        fault_checkpoint: manifest.fault_checkpoint,
        targets: manifest
            .targets
            .iter()
            .map(|target| TargetManifest {
                node: target.node.clone(),
                immutable_backing: target.immutable_backing,
                counter: target.counter,
                scheduler_time: target.scheduler_time,
                snapshot: target.snapshot,
                overlay: target.overlay.clone(),
                exact_ram: target.exact_ram.clone(),
                manifest_identity: target.manifest_identity,
            })
            .collect(),
        failed_host_io: manifest.failed_host_io.clone(),
        node_generations: manifest.node_generations.clone(),
        node_service_states: manifest.node_service_states.clone(),
        identity: ContentHash::default(),
    };
    let bytes = encode_manifest(&material)?;
    if manifest.format_version != MANIFEST_VERSION {
        return Err(store_error("unsupported exact checkpoint manifest version"));
    }
    let domain = "crucible.production-exact-closure.v9";
    Ok(ContentHash::from_canonical_material(
        domain,
        &hex_bytes(&bytes),
    ))
}

pub(super) fn encode_manifest(manifest: &ClosureManifest) -> Result<Vec<u8>, SchedulerError> {
    let mut payload = Vec::new();
    ciborium::ser::into_writer(manifest, &mut payload)
        .map_err(|_| store_error("encode exact checkpoint closure manifest"))?;
    if payload.len() > MAX_MANIFEST_BYTES {
        return Err(store_error(
            "exact checkpoint closure manifest exceeds its size limit",
        ));
    }
    if manifest.format_version != MANIFEST_VERSION {
        return Err(store_error("unsupported exact checkpoint manifest version"));
    }
    let magic = MANIFEST_MAGIC;
    let mut bytes = Vec::with_capacity(magic.len() + payload.len());
    bytes.extend_from_slice(magic);
    bytes.extend_from_slice(&payload);
    Ok(bytes)
}

// crucible-lint: allow stringly-error -- the private shape validator returns bounded diagnostics that the typed checkpoint-store boundary immediately wraps.
pub(super) fn validate_dense_artifact_shape(artifact: &ArtifactManifest) -> Result<(), String> {
    if artifact.sparse || !artifact.extents.is_empty() {
        return Err(String::from(
            "dense checkpoint artifact contains sparse extent metadata",
        ));
    }
    let chunk_count = u64::try_from(artifact.chunks.len())
        .map_err(|_| String::from("artifact chunk count is not representable"))?;
    let minimum = chunk_count
        .saturating_sub(1)
        .checked_mul(ARTIFACT_CHUNK_BYTES_U64)
        .and_then(|bytes| bytes.checked_add(u64::from(chunk_count != 0)))
        .ok_or_else(|| String::from("artifact chunk geometry overflows"))?;
    let maximum = chunk_count
        .checked_mul(ARTIFACT_CHUNK_BYTES_U64)
        .ok_or_else(|| String::from("artifact chunk geometry overflows"))?;
    if artifact.length < minimum || artifact.length > maximum {
        return Err(String::from(
            "closure manifest contains invalid artifact chunk geometry",
        ));
    }
    Ok(())
}

// crucible-lint: allow stringly-error -- the private shape validator returns bounded diagnostics that the store boundary immediately wraps in CheckpointStoreError.
pub(super) fn validate_manifest_shape(manifest: &ClosureManifest) -> Result<(), String> {
    if manifest.format_version != MANIFEST_VERSION
        || !manifest
            .signal_artifacts
            .windows(2)
            .all(|pair| pair[0] < pair[1])
        || manifest
            .event_log_segments
            .iter()
            .collect::<BTreeSet<_>>()
            .len()
            != manifest.event_log_segments.len()
        || !manifest
            .targets
            .windows(2)
            .all(|pair| pair[0].node < pair[1].node)
        || !manifest
            .failed_host_io
            .windows(2)
            .all(|pair| pair[0].node < pair[1].node)
        || !manifest
            .node_generations
            .windows(2)
            .all(|pair| pair[0].0 < pair[1].0)
        || !manifest
            .node_service_states
            .windows(2)
            .all(|pair| pair[0].0 < pair[1].0)
    {
        return Err(String::from(
            "closure manifest node collections are not strictly sorted",
        ));
    }
    if manifest.targets.iter().any(|target| target.node.is_empty())
        || manifest
            .node_generations
            .iter()
            .any(|(node, generation)| node.is_empty() || *generation == 0)
        || manifest
            .node_service_states
            .iter()
            .any(|(node, state)| node.is_empty() || !matches!(state, 1..=3))
    {
        return Err(String::from(
            "closure manifest contains an invalid node record",
        ));
    }
    // Snapshot objects are immutable content, so distinct nodes may legitimately
    // reference identical bytes. Node ownership is authenticated separately by
    // each target's manifest identity, including its node, artifacts, counters,
    // and fault continuation; snapshot-content uniqueness is not that boundary.
    for target in &manifest.targets {
        if !target.overlay.sparse {
            return Err(String::from(
                "v9 closure manifest has an invalid overlay layout",
            ));
        }
        validate_sparse_artifact_shape(&target.overlay)?;
        validate_exact_ram_manifest(&target.exact_ram)?;
    }
    if manifest
        .failed_host_io
        .iter()
        .any(|failed| failed.node.is_empty())
    {
        return Err(String::from(
            "closure manifest contains an invalid failed-node host-I/O record",
        ));
    }
    Ok(())
}

pub(super) fn validate_exact_ram_manifest(checkpoint: &ExactRamManifest) -> Result<(), String> {
    if checkpoint.layers.is_empty()
        || checkpoint.layers.len()
            > crucible_engine::exact_checkpoint::MAX_EXACT_CHECKPOINT_RAM_LAYERS
        || checkpoint.layers[0].kind != ProductionExactRamKind::Direct
        || checkpoint.layers[0].parent.is_some()
        || (checkpoint.layers.len() > 1) != checkpoint.parent_closure.is_some()
    {
        return Err(String::from(
            "v9 exact RAM chain has an invalid base or depth",
        ));
    }
    validate_dense_artifact_shape(&checkpoint.device)?;
    let topology = checkpoint.layers[0].topology;
    for (index, layer) in checkpoint.layers.iter().enumerate() {
        validate_dense_artifact_shape(&layer.artifact)?;
        if layer.ram_regions == 0 || layer.artifact.length == 0 || layer.topology != topology {
            return Err(String::from("v9 exact RAM layer has invalid QEMU metadata"));
        }
        if index > 0 {
            let parent = &checkpoint.layers[index - 1];
            if layer.kind != ProductionExactRamKind::Delta || layer.parent != Some(parent.identity)
            {
                return Err(String::from("v9 exact RAM delta chain is not contiguous"));
            }
        }
    }
    Ok(())
}

pub(super) fn decode_generations(
    values: Vec<(decode::FallibleString, u64)>,
) -> Result<BTreeMap<NodeId, u64>, LifecycleApiError> {
    let mut decoded = BTreeMap::new();
    for (node, generation) in values {
        if decoded
            .insert(
                NodeId {
                    name: node.into_string(),
                },
                generation,
            )
            .is_some()
        {
            return Err(loop_factory_error("duplicate checkpoint node generation"));
        }
    }
    Ok(decoded)
}

pub(super) fn decode_service_states(
    values: Vec<(decode::FallibleString, u8)>,
) -> Result<BTreeMap<NodeId, ProductionNodeServiceState>, LifecycleApiError> {
    let mut decoded = BTreeMap::new();
    for (node, state) in values {
        let state = match state {
            1 => ProductionNodeServiceState::Running,
            2 => ProductionNodeServiceState::PoweredOff,
            3 => ProductionNodeServiceState::PermanentlyFailed,
            _ => return Err(loop_factory_error("invalid checkpoint node service state")),
        };
        if decoded
            .insert(
                NodeId {
                    name: node.into_string(),
                },
                state,
            )
            .is_some()
        {
            return Err(loop_factory_error(
                "duplicate checkpoint node service state",
            ));
        }
    }
    Ok(decoded)
}

pub(super) const fn service_state_tag(state: ProductionNodeServiceState) -> u8 {
    match state {
        ProductionNodeServiceState::Running => 1,
        ProductionNodeServiceState::PoweredOff => 2,
        ProductionNodeServiceState::PermanentlyFailed => 3,
    }
}
