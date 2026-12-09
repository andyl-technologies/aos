//! Machine-independent reproduction verification and canonical digest helpers.

use super::*;

/// Returns the stable content address for bytes.
#[must_use]
pub fn content_address_bytes(bytes: &[u8]) -> String {
    format!("crucible-hash:{}", hex_bytes(&stable_digest(bytes)))
}

/// Builds the representative mock e2e reproduction artifact in the versioned format.
///
/// # Errors
///
/// Returns [`ReproductionArtifactError`] if the source mock artifact cannot be
/// reproduced or cannot be represented by the versioned format.
pub fn mock_e2e_reproduction_artifact() -> Result<ReproductionArtifact, ReproductionArtifactError> {
    reproduction_artifact_from_mock_e2e(&representative_mock_e2e_artifact())
}

/// Returns the pinned identity expected by the mock reproduction verifier.
#[must_use]
pub fn mock_reproduction_build_identity() -> PinnedBuildIdentity {
    pinned_identity_from_e2e(&canonical_mock_build_identity())
}

/// Verifies that a versioned mock artifact reproduces identically across hosts.
///
/// # Errors
///
/// Returns [`ReproductionArtifactError`] when the artifact is malformed, the
/// pinned identity does not match `expected_build_identity`, the profile matrix
/// has no different-machine profile, the host fixture fails, or the reproduced
/// bytes diverge across profiles.
pub fn verify_mock_machine_independent_reproduction(
    artifact: &ReproductionArtifact,
    profiles: &[HostAdversaryProfile],
    expected_build_identity: &PinnedBuildIdentity,
) -> Result<MachineReproductionReport, ReproductionArtifactError> {
    if profiles.is_empty() {
        return Err(ReproductionArtifactError::EmptyProfileMatrix);
    }

    let producer_canonical_log = producer_evidence_payload(
        artifact,
        PRODUCER_CANONICAL_LOG_COMPONENT_NAME,
        PRODUCER_CANONICAL_LOG_MEDIA_TYPE,
    )?;
    let producer_final_fingerprint = producer_evidence_payload(
        artifact,
        PRODUCER_FINAL_FINGERPRINT_COMPONENT_NAME,
        PRODUCER_FINAL_FINGERPRINT_MEDIA_TYPE,
    )?;

    let baseline = reproduce_mock_reproduction_artifact_on_profile(
        artifact,
        profiles[0],
        expected_build_identity,
    )?;
    compare_run_to_producer_evidence(
        &baseline,
        &producer_canonical_log,
        &producer_final_fingerprint,
    )?;
    let mut reproduced_on_different_machine_profiles = Vec::new();
    for profile in profiles
        .iter()
        .copied()
        .filter(|profile| is_different_machine_profile(profiles[0], *profile))
    {
        let reproduced = reproduce_mock_reproduction_artifact_on_profile(
            artifact,
            profile,
            expected_build_identity,
        )?;
        compare_run_to_producer_evidence(
            &reproduced,
            &producer_canonical_log,
            &producer_final_fingerprint,
        )?;
        reproduced_on_different_machine_profiles.push(reproduced);
    }
    if reproduced_on_different_machine_profiles.is_empty() {
        return Err(ReproductionArtifactError::MissingDifferentMachineProfile);
    }

    Ok(MachineReproductionReport {
        artifact_digest: baseline.artifact_digest.clone(),
        baseline,
        reproduced_on_different_machine_profiles,
    })
}

/// Decodes and verifies a versioned mock artifact across host profiles.
///
/// # Errors
///
/// Returns [`ReproductionArtifactError`] when decoding fails or machine
/// reproduction verification fails.
pub fn verify_mock_machine_independent_reproduction_bytes(
    bytes: &[u8],
    profiles: &[HostAdversaryProfile],
    expected_build_identity: &PinnedBuildIdentity,
) -> Result<MachineReproductionReport, ReproductionArtifactError> {
    let artifact = ReproductionArtifact::decode(bytes)?;
    verify_mock_machine_independent_reproduction(&artifact, profiles, expected_build_identity)
}

/// Replays a versioned mock artifact under one host profile.
///
/// # Errors
///
/// Returns [`ReproductionArtifactError`] when the artifact is malformed, the
/// pinned identity does not match `expected_build_identity`, or the host fixture
/// cannot execute the profile.
pub fn reproduce_mock_reproduction_artifact_on_profile(
    artifact: &ReproductionArtifact,
    profile: HostAdversaryProfile,
    expected_build_identity: &PinnedBuildIdentity,
) -> Result<MachineReproductionRun, ReproductionArtifactError> {
    artifact.validate()?;
    verify_pinned_build_identity(&artifact.build_identity, expected_build_identity)?;
    let task_pairs = run_profiled_producer_consumer_tasks(
        profile,
        artifact.schedule.decisions.len(),
        |task| format!("producer:{}", task.index),
        |task| format!("consumer:{}", task.index),
    )
    .map_err(|error| ReproductionArtifactError::HostAdversary {
        reason: error.to_string(),
    })?;
    let canonical_log = machine_canonical_log_material(artifact, &task_pairs)?.into_bytes();
    let producer_artifact_digest = producer_evidence_payload(
        artifact,
        PRODUCER_ARTIFACT_DIGEST_COMPONENT_NAME,
        PRODUCER_ARTIFACT_DIGEST_MEDIA_TYPE,
    )?;
    let recomputed_artifact_digest = reconstructed_e2e_artifact_digest(artifact)?;
    if producer_artifact_digest != recomputed_artifact_digest {
        return Err(ReproductionArtifactError::ProducerArtifactDigestMismatch {
            expected: recomputed_artifact_digest,
            actual: producer_artifact_digest,
        });
    }
    let fingerprint_material = format!(
        "artifact={}\nlog={}\n",
        e2e_hex_bytes(&recomputed_artifact_digest),
        String::from_utf8_lossy(&canonical_log)
    );
    let final_fingerprint = e2e_stable_digest("crucible.e2e.fingerprint.v1", &fingerprint_material);

    Ok(MachineReproductionRun {
        profile: profile.name.to_string(),
        canonical_log,
        final_fingerprint,
        artifact_digest: artifact.digest()?,
    })
}

/// Converts a mock e2e source artifact into the versioned reproduction format.
///
/// # Errors
///
/// Returns [`ReproductionArtifactError`] if the source mock artifact cannot be
/// reproduced or if the converted artifact violates the format invariants.
pub fn reproduction_artifact_from_mock_e2e(
    source: &E2eReproductionArtifact,
) -> Result<ReproductionArtifact, ReproductionArtifactError> {
    let scenario_material = e2e_scenario_material(source).into_bytes();
    let scenario = ContentAddressedComponent::from_bytes(
        ComponentKind::ScenarioDef,
        source.scenario.name.clone(),
        "application/vnd.crucible.mock-scenario+text",
        &scenario_material,
    )?;
    let build_identity = pinned_identity_from_e2e(&source.build_identity);
    let decision_parts = source
        .schedule
        .decisions
        .iter()
        .enumerate()
        .map(|(sequence, decision)| recorded_decision_parts_from_e2e(sequence as u64, decision))
        .collect::<Vec<_>>();
    let decisions = decision_parts
        .iter()
        .map(|(decision, _payload)| decision.clone())
        .collect::<Vec<_>>();
    let source_run = reproduce_mock_e2e_artifact(source, &canonical_mock_build_identity())
        .map_err(|error| ReproductionArtifactError::SourceReplay {
            reason: error.to_string(),
        })?;
    let mut components = vec![scenario.clone()];
    let mut component_payloads = vec![ComponentPayload::from_bytes(&scenario_material)];
    for (decision, payload) in &decision_parts {
        let name = format!("decision-{}-payload", decision.sequence);
        let component = ContentAddressedComponent::from_bytes(
            ComponentKind::Other,
            name,
            RECORDED_DECISION_PAYLOAD_MEDIA_TYPE,
            payload.as_bytes(),
        )?;
        components.push(component);
        component_payloads.push(ComponentPayload::from_bytes(payload.as_bytes()));
    }
    let producer_artifact_digest_component = ContentAddressedComponent::from_bytes(
        ComponentKind::Other,
        PRODUCER_ARTIFACT_DIGEST_COMPONENT_NAME,
        PRODUCER_ARTIFACT_DIGEST_MEDIA_TYPE,
        &source_run.artifact_digest,
    )?;
    let producer_backend_build_id_component = ContentAddressedComponent::from_bytes(
        ComponentKind::Other,
        PRODUCER_BACKEND_BUILD_ID_COMPONENT_NAME,
        PRODUCER_BACKEND_BUILD_ID_MEDIA_TYPE,
        source.build_identity.backend_build_id.as_bytes(),
    )?;
    let producer_log_component = ContentAddressedComponent::from_bytes(
        ComponentKind::Other,
        PRODUCER_CANONICAL_LOG_COMPONENT_NAME,
        PRODUCER_CANONICAL_LOG_MEDIA_TYPE,
        &source_run.canonical_log,
    )?;
    let producer_fingerprint_component = ContentAddressedComponent::from_bytes(
        ComponentKind::Other,
        PRODUCER_FINAL_FINGERPRINT_COMPONENT_NAME,
        PRODUCER_FINAL_FINGERPRINT_MEDIA_TYPE,
        &source_run.final_fingerprint,
    )?;
    components.extend([
        producer_artifact_digest_component,
        producer_backend_build_id_component,
        producer_log_component,
        producer_fingerprint_component,
    ]);
    component_payloads.extend([
        ComponentPayload::from_bytes(&source_run.artifact_digest),
        ComponentPayload::from_bytes(source.build_identity.backend_build_id.as_bytes()),
        ComponentPayload::from_bytes(&source_run.canonical_log),
        ComponentPayload::from_bytes(&source_run.final_fingerprint),
    ]);
    let fingerprint_tail = vec![FingerprintTailSample {
        index: source.schedule.len() as u64,
        instruction: source.schedule.len() as u64,
        node: String::from("mock-node-a"),
        digest: content_address_bytes(&source_run.final_fingerprint),
    }];

    ReproductionArtifact::from_parts(ReproductionArtifactParts {
        seed: source.seed,
        build_identity,
        scenario: scenario.clone(),
        decisions,
        components,
        component_payloads,
        fingerprint_tail,
        sampling_config: FingerprintSamplingConfig::mock_defaults(),
    })
}

pub(super) fn pinned_identity_from_e2e(source: &E2eBuildIdentity) -> PinnedBuildIdentity {
    PinnedBuildIdentity {
        engine_version: source.crucible_version.clone(),
        engine_abi: source.harness_abi.clone(),
        artifact_abi: REPRODUCTION_ARTIFACT_SCHEMA.to_string(),
        qemu_build_id: content_address_bytes(source.backend_build_id.as_bytes()),
        qemu_atomic_patch_hash: source.qemu_atomic_patch_hash.clone(),
        shmem_abi_version: source.shmem_abi_version.clone(),
        guest_host_protocol_version: source.guest_host_protocol_version.clone(),
        rpc_abi_version: source.rpc_abi_version.clone(),
        rpc_abi_build: source.rpc_abi_build.clone(),
        plugin_abi: source.plugin_abi.clone(),
    }
}

pub(super) fn campaign_provenance_material(identity: &PinnedBuildIdentity) -> String {
    let mut material = String::new();
    record(&mut material, "schema", &[CAMPAIGN_PROVENANCE_SCHEMA]);
    record(
        &mut material,
        "identity",
        &[
            &identity.engine_version,
            &identity.engine_abi,
            &identity.artifact_abi,
            &identity.qemu_build_id,
            &identity.qemu_atomic_patch_hash,
            &identity.shmem_abi_version,
            &identity.guest_host_protocol_version,
            &identity.rpc_abi_version,
            &identity.rpc_abi_build,
            &identity.plugin_abi,
        ],
    );
    material
}

pub(super) fn fresh_campaign_lineage_id(
    prior: &CampaignCorpusSeed,
    previous_provenance_key: &str,
    run_provenance_key: &str,
) -> String {
    let mut material = String::new();
    record(
        &mut material,
        "schema",
        &[CAMPAIGN_FRESH_LINEAGE_BASELINE_EVENT_SCHEMA],
    );
    record(
        &mut material,
        "fresh-lineage",
        &[
            CAMPAIGN_CROSS_PROVENANCE_REFUSAL_REASON,
            &prior.corpus_root,
            &prior.lineage_id,
            previous_provenance_key,
            run_provenance_key,
        ],
    );
    content_address_bytes(material.as_bytes())
}

pub(super) fn verify_pinned_build_identity(
    actual: &PinnedBuildIdentity,
    expected: &PinnedBuildIdentity,
) -> Result<(), ReproductionArtifactError> {
    expected.validate()?;
    if actual != expected {
        return Err(ReproductionArtifactError::BuildIdentityMismatch {
            expected: Box::new(expected.clone()),
            actual: Box::new(actual.clone()),
        });
    }
    Ok(())
}

pub(super) fn producer_evidence_payload(
    artifact: &ReproductionArtifact,
    component_name: &str,
    media_type: &str,
) -> Result<Vec<u8>, ReproductionArtifactError> {
    let component = artifact
        .components
        .iter()
        .find(|component| {
            component.kind == ComponentKind::Other
                && component.name == component_name
                && component.media_type == media_type
        })
        .ok_or_else(|| ReproductionArtifactError::MissingProducerEvidence {
            component: component_name.to_string(),
        })?;
    let payload = artifact
        .component_payloads
        .iter()
        .find(|payload| payload.digest == component.digest)
        .ok_or_else(|| ReproductionArtifactError::MissingProducerEvidence {
            component: component_name.to_string(),
        })?;
    Ok(payload.bytes.clone())
}

pub(super) fn producer_evidence_text(
    artifact: &ReproductionArtifact,
    component_name: &str,
    media_type: &str,
) -> Result<String, ReproductionArtifactError> {
    let bytes = producer_evidence_payload(artifact, component_name, media_type)?;
    String::from_utf8(bytes).map_err(|error| ReproductionArtifactError::Decode {
        reason: format!("producer evidence `{component_name}` is not UTF-8: {error}"),
    })
}

pub(super) fn compare_run_to_producer_evidence(
    run: &MachineReproductionRun,
    producer_canonical_log: &[u8],
    producer_final_fingerprint: &[u8],
) -> Result<(), ReproductionArtifactError> {
    if run.canonical_log != producer_canonical_log {
        return Err(ReproductionArtifactError::MachineReproductionMismatch {
            baseline_profile: String::from("producer-artifact"),
            divergent_profile: run.profile.clone(),
            kind: MachineReproductionMismatchKind::CanonicalLog,
            baseline: producer_canonical_log.to_vec(),
            reproduced: run.canonical_log.clone(),
        });
    }
    if run.final_fingerprint != producer_final_fingerprint {
        return Err(ReproductionArtifactError::MachineReproductionMismatch {
            baseline_profile: String::from("producer-artifact"),
            divergent_profile: run.profile.clone(),
            kind: MachineReproductionMismatchKind::FinalFingerprint,
            baseline: producer_final_fingerprint.to_vec(),
            reproduced: run.final_fingerprint.clone(),
        });
    }
    Ok(())
}

pub(super) fn reconstructed_e2e_artifact_digest(
    artifact: &ReproductionArtifact,
) -> Result<Vec<u8>, ReproductionArtifactError> {
    let scenario_material = scenario_payload(artifact)?;
    let backend_build_id = producer_evidence_text(
        artifact,
        PRODUCER_BACKEND_BUILD_ID_COMPONENT_NAME,
        PRODUCER_BACKEND_BUILD_ID_MEDIA_TYPE,
    )?;
    let qemu_build_id = content_address_bytes(backend_build_id.as_bytes());
    if qemu_build_id != artifact.build_identity.qemu_build_id {
        let mut actual = artifact.build_identity.clone();
        actual.qemu_build_id = qemu_build_id;
        return Err(ReproductionArtifactError::BuildIdentityMismatch {
            expected: Box::new(artifact.build_identity.clone()),
            actual: Box::new(actual),
        });
    }
    let backend = artifact
        .build_identity
        .plugin_abi
        .strip_suffix("-plugin-abi")
        .unwrap_or(&artifact.build_identity.plugin_abi);
    let mut material = E2eCanonicalMaterial::new();
    material.record("seed", &[E2eCanonicalField::U64(artifact.seed)]);
    material.record(
        "build",
        &[
            E2eCanonicalField::Str(&artifact.build_identity.engine_version),
            E2eCanonicalField::Str(&artifact.build_identity.engine_abi),
            E2eCanonicalField::Str(backend),
            E2eCanonicalField::Str(&backend_build_id),
            E2eCanonicalField::Str(&artifact.build_identity.qemu_atomic_patch_hash),
            E2eCanonicalField::Str(&artifact.build_identity.shmem_abi_version),
            E2eCanonicalField::Str(&artifact.build_identity.guest_host_protocol_version),
            E2eCanonicalField::Str(&artifact.build_identity.rpc_abi_version),
            E2eCanonicalField::Str(&artifact.build_identity.rpc_abi_build),
            E2eCanonicalField::Str(&artifact.build_identity.plugin_abi),
        ],
    );
    push_scenario_material(&mut material, &scenario_material)?;
    for decision in &artifact.schedule.decisions {
        let payload = decision_payload_for_digest(artifact, &decision.payload_digest)?;
        push_recorded_decision_record(&mut material, decision, &payload)?;
    }
    Ok(e2e_stable_digest(
        "crucible.e2e.artifact.v1",
        &material.finish(),
    ))
}

pub(super) fn scenario_payload(
    artifact: &ReproductionArtifact,
) -> Result<String, ReproductionArtifactError> {
    let payload = artifact
        .component_payloads
        .iter()
        .find(|payload| payload.digest == artifact.scenario.digest)
        .ok_or_else(|| ReproductionArtifactError::MissingProducerEvidence {
            component: String::from("scenario payload"),
        })?;
    String::from_utf8(payload.bytes.clone()).map_err(|error| ReproductionArtifactError::Decode {
        reason: format!(
            "scenario payload `{}` is not UTF-8: {error}",
            artifact.scenario.digest
        ),
    })
}

pub(super) fn push_scenario_material(
    material: &mut E2eCanonicalMaterial,
    scenario_material: &str,
) -> Result<(), ReproductionArtifactError> {
    for (line_index, line_text) in scenario_material.lines().enumerate() {
        let fields = parse_fields(line_text)?;
        let Some(tag) = fields.first().map(String::as_str) else {
            continue;
        };
        match tag {
            "scenario" => {
                require_field_count(line_index, tag, &fields, 2)?;
                material.record("scenario", &[E2eCanonicalField::Str(&fields[1])]);
            }
            "node" => {
                require_field_count(line_index, tag, &fields, 3)?;
                material.record(
                    "node",
                    &[
                        E2eCanonicalField::Str(&fields[1]),
                        E2eCanonicalField::Str(&fields[2]),
                    ],
                );
            }
            "io-subnode" => {
                require_field_count(line_index, tag, &fields, 4)?;
                material.record(
                    "io-subnode",
                    &[
                        E2eCanonicalField::Str(&fields[1]),
                        E2eCanonicalField::Str(&fields[2]),
                        E2eCanonicalField::Str(&fields[3]),
                    ],
                );
            }
            "link" => {
                require_field_count(line_index, tag, &fields, 5)?;
                material.record(
                    "link",
                    &[
                        E2eCanonicalField::Str(&fields[1]),
                        E2eCanonicalField::Str(&fields[2]),
                        E2eCanonicalField::Str(&fields[3]),
                        E2eCanonicalField::U64(parse_u64(line_index, tag, &fields[4])?),
                    ],
                );
            }
            "fault" => {
                require_field_count(line_index, tag, &fields, 6)?;
                material.record(
                    "fault",
                    &[
                        E2eCanonicalField::Str(&fields[1]),
                        E2eCanonicalField::Str(&fields[2]),
                        E2eCanonicalField::Str(&fields[3]),
                        E2eCanonicalField::U64(parse_u64(line_index, tag, &fields[4])?),
                        E2eCanonicalField::Str(&fields[5]),
                    ],
                );
            }
            "property" => {
                require_field_count(line_index, tag, &fields, 4)?;
                material.record(
                    "property",
                    &[
                        E2eCanonicalField::Str(&fields[1]),
                        E2eCanonicalField::Str(&fields[2]),
                        E2eCanonicalField::Str(&fields[3]),
                    ],
                );
            }
            _ => {
                return Err(decode_line_error(
                    line_index,
                    tag,
                    "unknown scenario line tag",
                ));
            }
        }
    }
    Ok(())
}

pub(super) fn is_different_machine_profile(
    baseline: HostAdversaryProfile,
    candidate: HostAdversaryProfile,
) -> bool {
    candidate.worker_count != baseline.worker_count
        || candidate.task_order != baseline.task_order
        || candidate.affinity != baseline.affinity
        || candidate.load != baseline.load
        || candidate.producer_consumer_skew != baseline.producer_consumer_skew
}

pub(super) fn machine_canonical_log_material(
    artifact: &ReproductionArtifact,
    task_pairs: &[ProducerConsumerPair<String, String>],
) -> Result<String, ReproductionArtifactError> {
    let mut material = E2eCanonicalMaterial::new();
    material.record("log", &[E2eCanonicalField::Str("crucible.e2e.mock.v1")]);
    material.record(
        "scenario",
        &[E2eCanonicalField::Str(&artifact.scenario.name)],
    );
    material.record("seed", &[E2eCanonicalField::U64(artifact.seed)]);
    for pair in task_pairs {
        let decision = &artifact.schedule.decisions[pair.task.index];
        let payload = decision_payload_for_digest(artifact, &decision.payload_digest)?;
        material.record(
            "event",
            &[
                E2eCanonicalField::U64(pair.task.index as u64),
                E2eCanonicalField::Str(&pair.producer),
                E2eCanonicalField::Str(&pair.consumer),
            ],
        );
        push_recorded_decision_record(&mut material, decision, &payload)?;
    }
    Ok(material.finish())
}

pub(super) fn decision_payload_for_digest(
    artifact: &ReproductionArtifact,
    digest: &str,
) -> Result<String, ReproductionArtifactError> {
    if !artifact.components.iter().any(|component| {
        component.kind == ComponentKind::Other
            && component.media_type == RECORDED_DECISION_PAYLOAD_MEDIA_TYPE
            && component.digest == digest
    }) {
        return Err(ReproductionArtifactError::MissingProducerEvidence {
            component: format!("decision payload {digest}"),
        });
    }
    let payload = artifact
        .component_payloads
        .iter()
        .find(|payload| payload.digest == digest)
        .ok_or_else(|| ReproductionArtifactError::MissingProducerEvidence {
            component: format!("decision payload {digest}"),
        })?;
    String::from_utf8(payload.bytes.clone()).map_err(|error| ReproductionArtifactError::Decode {
        reason: format!("decision payload `{digest}` is not UTF-8: {error}"),
    })
}

pub(super) fn push_recorded_decision_record(
    material: &mut E2eCanonicalMaterial,
    decision: &RecordedDecision,
    payload: &str,
) -> Result<(), ReproductionArtifactError> {
    let fields = parse_recorded_payload(decision.sequence, payload)?;
    match decision.kind.as_str() {
        "deliver" => material.record(
            "decision.deliver",
            &[
                E2eCanonicalField::U64(decision.virtual_time_ticks),
                E2eCanonicalField::Str(required_payload(decision.sequence, &fields, "from")?),
                E2eCanonicalField::Str(required_payload(decision.sequence, &fields, "to")?),
                E2eCanonicalField::U64(parse_payload_u64(
                    decision.sequence,
                    "sequence",
                    required_payload(decision.sequence, &fields, "sequence")?,
                )?),
            ],
        ),
        "fault" => material.record(
            "decision.fault",
            &[
                E2eCanonicalField::U64(decision.virtual_time_ticks),
                E2eCanonicalField::Str(required_payload(decision.sequence, &fields, "fault")?),
                E2eCanonicalField::Bool(parse_payload_bool(
                    decision.sequence,
                    "fired",
                    required_payload(decision.sequence, &fields, "fired")?,
                )?),
            ],
        ),
        "app_random" => material.record(
            "decision.app-random",
            &[
                E2eCanonicalField::Str(&decision.node),
                E2eCanonicalField::Str(required_payload(decision.sequence, &fields, "stream")?),
                E2eCanonicalField::U64(parse_payload_u64(
                    decision.sequence,
                    "request_id",
                    required_payload(decision.sequence, &fields, "request_id")?,
                )?),
                E2eCanonicalField::U64(parse_payload_u64(
                    decision.sequence,
                    "value",
                    required_payload(decision.sequence, &fields, "value")?,
                )?),
            ],
        ),
        "io_completion" => material.record(
            "decision.io-completion",
            &[
                E2eCanonicalField::U64(decision.virtual_time_ticks),
                E2eCanonicalField::Str(required_payload(decision.sequence, &fields, "subnode")?),
                E2eCanonicalField::U64(parse_payload_u64(
                    decision.sequence,
                    "request_id",
                    required_payload(decision.sequence, &fields, "request_id")?,
                )?),
                E2eCanonicalField::U64(parse_payload_u64(
                    decision.sequence,
                    "bytes",
                    required_payload(decision.sequence, &fields, "bytes")?,
                )?),
            ],
        ),
        "property_observation" => material.record(
            "decision.property",
            &[
                E2eCanonicalField::U64(decision.virtual_time_ticks),
                E2eCanonicalField::Str(required_payload(decision.sequence, &fields, "property")?),
                E2eCanonicalField::Bool(parse_payload_bool(
                    decision.sequence,
                    "satisfied",
                    required_payload(decision.sequence, &fields, "satisfied")?,
                )?),
            ],
        ),
        kind => {
            return Err(ReproductionArtifactError::Decode {
                reason: format!("decision {} has unknown kind `{kind}`", decision.sequence),
            });
        }
    }
    Ok(())
}

pub(super) fn parse_recorded_payload(
    sequence: u64,
    payload: &str,
) -> Result<BTreeMap<String, String>, ReproductionArtifactError> {
    let mut fields = BTreeMap::new();
    for field in payload.split(';') {
        let Some((name, value)) = field.split_once('=') else {
            return Err(ReproductionArtifactError::Decode {
                reason: format!("decision {sequence} payload field `{field}` is malformed"),
            });
        };
        if fields.insert(name.to_string(), value.to_string()).is_some() {
            return Err(ReproductionArtifactError::Decode {
                reason: format!("decision {sequence} payload field `{name}` is duplicated"),
            });
        }
    }
    Ok(fields)
}

pub(super) fn required_payload<'a>(
    sequence: u64,
    fields: &'a BTreeMap<String, String>,
    name: &str,
) -> Result<&'a str, ReproductionArtifactError> {
    fields
        .get(name)
        .map(String::as_str)
        .ok_or_else(|| ReproductionArtifactError::Decode {
            reason: format!("decision {sequence} payload is missing `{name}`"),
        })
}

pub(super) fn parse_payload_u64(
    sequence: u64,
    field: &str,
    value: &str,
) -> Result<u64, ReproductionArtifactError> {
    value
        .parse::<u64>()
        .map_err(|error| ReproductionArtifactError::Decode {
            reason: format!("decision {sequence} payload `{field}` is not a u64: {error}"),
        })
}

pub(super) fn parse_payload_bool(
    sequence: u64,
    field: &str,
    value: &str,
) -> Result<bool, ReproductionArtifactError> {
    value
        .parse::<bool>()
        .map_err(|error| ReproductionArtifactError::Decode {
            reason: format!("decision {sequence} payload `{field}` is not a bool: {error}"),
        })
}

pub(super) struct E2eCanonicalMaterial {
    output: String,
}

impl E2eCanonicalMaterial {
    fn new() -> Self {
        Self {
            output: String::new(),
        }
    }

    fn record(&mut self, tag: &str, fields: &[E2eCanonicalField<'_>]) {
        self.length_prefixed(tag);
        self.output.push(' ');
        self.output.push_str(&fields.len().to_string());
        for field in fields {
            self.output.push(' ');
            match field {
                E2eCanonicalField::Str(value) => self.length_prefixed(value),
                E2eCanonicalField::U64(value) => self.length_prefixed(&value.to_string()),
                E2eCanonicalField::Bool(value) => {
                    self.length_prefixed(if *value { "true" } else { "false" });
                }
            }
        }
        self.output.push('\n');
    }

    fn finish(self) -> String {
        self.output
    }

    fn length_prefixed(&mut self, value: &str) {
        self.output.push_str(&value.len().to_string());
        self.output.push(':');
        self.output.push_str(value);
    }
}

pub(super) enum E2eCanonicalField<'a> {
    Str(&'a str),
    U64(u64),
    Bool(bool),
}

pub(super) fn e2e_stable_digest(domain: &str, material: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(32);
    for lane in 0..4 {
        let mut state = 0xcbf2_9ce4_8422_2325u64 ^ lane;
        for byte in domain.bytes().chain([0xff]).chain(material.bytes()) {
            state ^= u64::from(byte);
            state = state.wrapping_mul(0x0000_0100_0000_01b3);
            state ^= state.rotate_left(17);
        }
        bytes.extend_from_slice(&state.to_be_bytes());
    }
    bytes
}

pub(super) fn e2e_hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    encoded
}

pub(super) fn recorded_decision_parts_from_e2e(
    sequence: u64,
    decision: &E2eDecision,
) -> (RecordedDecision, String) {
    let (virtual_time_ticks, node, kind, payload) = match decision {
        E2eDecision::Deliver {
            at_tick,
            from,
            to,
            sequence,
        } => (
            *at_tick,
            to.clone(),
            String::from("deliver"),
            format!("from={from};to={to};sequence={sequence}"),
        ),
        E2eDecision::Fault {
            at_tick,
            fault,
            fired,
        } => (
            *at_tick,
            fault.clone(),
            String::from("fault"),
            format!("fault={fault};fired={fired}"),
        ),
        E2eDecision::AppRandom {
            node,
            stream,
            request_id,
            value,
        } => (
            0,
            node.clone(),
            String::from("app_random"),
            format!("stream={stream};request_id={request_id};value={value}"),
        ),
        E2eDecision::IoCompletion {
            at_tick,
            subnode,
            request_id,
            bytes,
        } => (
            *at_tick,
            subnode.clone(),
            String::from("io_completion"),
            format!("subnode={subnode};request_id={request_id};bytes={bytes}"),
        ),
        E2eDecision::PropertyObservation {
            at_tick,
            property,
            satisfied,
        } => (
            *at_tick,
            property.clone(),
            String::from("property_observation"),
            format!("property={property};satisfied={satisfied}"),
        ),
    };

    (
        RecordedDecision {
            sequence,
            virtual_time_ticks,
            node,
            kind,
            payload_digest: content_address_bytes(payload.as_bytes()),
        },
        payload,
    )
}

pub(super) fn e2e_scenario_material(source: &E2eReproductionArtifact) -> String {
    let mut material = String::new();
    record(&mut material, "scenario", &[&source.scenario.name]);
    for node in &source.scenario.nodes {
        record(&mut material, "node", &[&node.name, &node.role]);
    }
    for io_subnode in &source.scenario.io_subnodes {
        record(
            &mut material,
            "io-subnode",
            &[&io_subnode.name, &io_subnode.attached_to, &io_subnode.kind],
        );
    }
    for link in &source.scenario.links {
        let latency = link.latency_ticks.to_string();
        record(
            &mut material,
            "link",
            &[&link.name, &link.from, &link.to, &latency],
        );
    }
    for fault in &source.scenario.faults {
        let tick = fault.at_tick.to_string();
        record(
            &mut material,
            "fault",
            &[
                &fault.name,
                e2e_fault_kind(fault.kind),
                &fault.target,
                &tick,
                &fault.action,
            ],
        );
    }
    for property in &source.scenario.properties {
        record(
            &mut material,
            "property",
            &[
                &property.name,
                e2e_property_kind(property.kind),
                &property.subject,
            ],
        );
    }
    material
}

pub(super) fn e2e_fault_kind(kind: E2eFaultKind) -> &'static str {
    match kind {
        E2eFaultKind::Partition => "partition",
        E2eFaultKind::Loss => "loss",
        E2eFaultKind::Latency => "latency",
        E2eFaultKind::Crash => "crash",
    }
}

pub(super) fn e2e_property_kind(kind: E2ePropertyKind) -> &'static str {
    match kind {
        E2ePropertyKind::Always => "always",
        E2ePropertyKind::Eventually => "eventually",
        E2ePropertyKind::Sometimes => "sometimes",
    }
}

pub(super) fn schedule_digest(decisions: &[RecordedDecision]) -> String {
    let mut material = String::new();
    for decision in decisions {
        line(
            &mut material,
            &[
                "decision",
                &decision.sequence.to_string(),
                &decision.virtual_time_ticks.to_string(),
                &decision.node,
                &decision.kind,
                &decision.payload_digest,
            ],
        );
    }
    content_address_bytes(material.as_bytes())
}

pub(super) fn validate_decision_order(
    decisions: &[RecordedDecision],
) -> Result<(), ReproductionArtifactError> {
    if decisions.is_empty() {
        return Err(ReproductionArtifactError::EmptySchedule);
    }
    for (expected, decision) in decisions.iter().enumerate() {
        if decision.sequence != expected as u64 {
            return Err(ReproductionArtifactError::DecisionOutOfOrder {
                expected: expected as u64,
                actual: decision.sequence,
            });
        }
        require_non_empty("schedule.decisions.node", &decision.node)?;
        require_non_empty("schedule.decisions.kind", &decision.kind)?;
        validate_digest(
            "schedule.decisions.payload_digest",
            &decision.payload_digest,
        )?;
    }
    Ok(())
}

pub(super) fn validate_digest(
    field: &'static str,
    digest: &str,
) -> Result<(), ReproductionArtifactError> {
    let Some(hex) = digest.strip_prefix("crucible-hash:") else {
        return Err(ReproductionArtifactError::InvalidDigest {
            field,
            digest: digest.to_string(),
        });
    };
    if hex.len() != 64 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(ReproductionArtifactError::InvalidDigest {
            field,
            digest: digest.to_string(),
        });
    }
    Ok(())
}

pub(super) fn require_non_empty(
    field: &'static str,
    value: &str,
) -> Result<(), ReproductionArtifactError> {
    if value.is_empty() {
        return Err(ReproductionArtifactError::EmptyField { field });
    }
    Ok(())
}
