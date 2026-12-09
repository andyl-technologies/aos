//! Core reproduction artifact, provenance, schedule, and component types.

use super::*;

/// Current reproduction artifact schema identifier.
pub const REPRODUCTION_ARTIFACT_SCHEMA: &str = "crucible.reproduction-artifact.v4";

/// Media type for the canonical artifact encoding.
pub const REPRODUCTION_ARTIFACT_MEDIA_TYPE: &str = "application/vnd.crucible.reproduction+text";

/// Component name for recorded producer canonical-log evidence.
pub const PRODUCER_CANONICAL_LOG_COMPONENT_NAME: &str = "producer-canonical-log";

/// Component name for recorded producer final-fingerprint evidence.
pub const PRODUCER_FINAL_FINGERPRINT_COMPONENT_NAME: &str = "producer-final-fingerprint";

/// Component name for the source producer artifact digest.
pub const PRODUCER_ARTIFACT_DIGEST_COMPONENT_NAME: &str = "producer-artifact-digest";

/// Component name for the source producer backend build id.
pub const PRODUCER_BACKEND_BUILD_ID_COMPONENT_NAME: &str = "producer-backend-build-id";

/// Media type for recorded producer canonical-log evidence.
pub const PRODUCER_CANONICAL_LOG_MEDIA_TYPE: &str =
    "application/vnd.crucible.producer-canonical-log+bytes";

/// Media type for recorded producer final-fingerprint evidence.
pub const PRODUCER_FINAL_FINGERPRINT_MEDIA_TYPE: &str =
    "application/vnd.crucible.producer-final-fingerprint+bytes";

/// Media type for the source producer artifact digest.
pub const PRODUCER_ARTIFACT_DIGEST_MEDIA_TYPE: &str =
    "application/vnd.crucible.producer-artifact-digest+bytes";

/// Media type for the source producer backend build id.
pub const PRODUCER_BACKEND_BUILD_ID_MEDIA_TYPE: &str =
    "application/vnd.crucible.producer-backend-build-id+text";

/// Media type for recorded decision payload evidence.
pub const RECORDED_DECISION_PAYLOAD_MEDIA_TYPE: &str =
    "application/vnd.crucible.recorded-decision-payload+text";

/// Schema for campaign provenance keys derived from pinned producer identities.
pub const CAMPAIGN_PROVENANCE_SCHEMA: &str = "crucible.campaign.provenance.v1";

/// Schema for a recorded fresh-lineage baseline event.
pub const CAMPAIGN_FRESH_LINEAGE_BASELINE_EVENT_SCHEMA: &str =
    "crucible.campaign.fresh-lineage-baseline.v1";

/// Reason recorded when a prior corpus is refused across provenance boundaries.
pub const CAMPAIGN_CROSS_PROVENANCE_REFUSAL_REASON: &str = "cross-provenance-corpus-reuse-refused";

/// A versioned reproduction artifact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReproductionArtifact {
    /// Schema identifier for this artifact.
    pub schema_version: String,
    /// Deterministic root seed used by the run.
    pub seed: u64,
    /// Pinned engine, QEMU, ABI, and plugin identities for the producer.
    pub build_identity: PinnedBuildIdentity,
    /// Content-addressed scenario definition reference.
    pub scenario: ContentAddressedComponent,
    /// Totally ordered schedule of replay decisions.
    pub schedule: ReproductionSchedule,
    /// Additional content-addressed components needed to resolve the scenario.
    pub components: Vec<ContentAddressedComponent>,
    /// Inline payloads for small components that travel with the artifact.
    pub component_payloads: Vec<ComponentPayload>,
    /// Tail of the fingerprint stream recorded for quick triage.
    pub fingerprint_tail: Vec<FingerprintTailSample>,
    /// Fingerprint sampling configuration used by the producer.
    pub sampling_config: FingerprintSamplingConfig,
}

/// Inputs used to construct a validated reproduction artifact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReproductionArtifactParts {
    /// Deterministic root seed used by the run.
    pub seed: u64,
    /// Pinned engine, QEMU, ABI, and plugin identities for the producer.
    pub build_identity: PinnedBuildIdentity,
    /// Content-addressed scenario definition reference.
    pub scenario: ContentAddressedComponent,
    /// Replay decisions to store as a totally ordered schedule.
    pub decisions: Vec<RecordedDecision>,
    /// Additional content-addressed components needed to resolve the scenario.
    pub components: Vec<ContentAddressedComponent>,
    /// Inline payloads for small components that travel with the artifact.
    pub component_payloads: Vec<ComponentPayload>,
    /// Tail of the fingerprint stream recorded for quick triage.
    pub fingerprint_tail: Vec<FingerprintTailSample>,
    /// Fingerprint sampling configuration used by the producer.
    pub sampling_config: FingerprintSamplingConfig,
}

/// A successful machine-independent reproduction verification report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MachineReproductionReport {
    /// Content address of the validated artifact bytes.
    pub artifact_digest: String,
    /// Baseline reproduction run used for byte comparison.
    pub baseline: MachineReproductionRun,
    /// Reproduction runs from host profiles that differ from the baseline.
    pub reproduced_on_different_machine_profiles: Vec<MachineReproductionRun>,
}

/// One reproduction run derived from a versioned artifact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MachineReproductionRun {
    /// Host profile used to execute the reproduction.
    pub profile: String,
    /// Canonical log bytes produced by the replay.
    pub canonical_log: Vec<u8>,
    /// Final execution fingerprint bytes produced by the replay.
    pub final_fingerprint: Vec<u8>,
    /// Content address of the artifact replayed by this run.
    pub artifact_digest: String,
}

/// The reproduction output field that diverged across host profiles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MachineReproductionMismatchKind {
    /// The canonical log bytes differed.
    CanonicalLog,
    /// The final fingerprint bytes differed.
    FinalFingerprint,
}

impl ReproductionArtifact {
    /// Builds a validated reproduction artifact and computes its schedule digest.
    ///
    /// # Errors
    ///
    /// Returns [`ReproductionArtifactError`] when the artifact fields are
    /// malformed, the scenario is not a scenario definition reference, a digest
    /// is invalid, or the schedule is empty or not totally ordered.
    pub fn from_parts(parts: ReproductionArtifactParts) -> Result<Self, ReproductionArtifactError> {
        let ReproductionArtifactParts {
            seed,
            build_identity,
            scenario,
            decisions,
            components,
            component_payloads,
            fingerprint_tail,
            sampling_config,
        } = parts;
        let schedule = ReproductionSchedule::from_decisions(decisions)?;
        let artifact = Self {
            schema_version: REPRODUCTION_ARTIFACT_SCHEMA.to_string(),
            seed,
            build_identity,
            scenario,
            schedule,
            components,
            component_payloads,
            fingerprint_tail,
            sampling_config,
        };
        artifact.validate()?;
        Ok(artifact)
    }

    /// Encodes the artifact as canonical bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ReproductionArtifactError`] when validation fails.
    pub fn encode(&self) -> Result<Vec<u8>, ReproductionArtifactError> {
        self.validate()?;
        Ok(self.encode_unchecked().into_bytes())
    }

    /// Decodes and validates canonical artifact bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ReproductionArtifactError`] when the bytes are not valid UTF-8,
    /// the line format is malformed, or the decoded artifact violates the schema.
    pub fn decode(bytes: &[u8]) -> Result<Self, ReproductionArtifactError> {
        let text =
            std::str::from_utf8(bytes).map_err(|error| ReproductionArtifactError::Decode {
                reason: error.to_string(),
            })?;
        let artifact = decode_artifact(text)?;
        artifact.validate()?;
        if artifact.encode_unchecked() != text {
            return Err(ReproductionArtifactError::Decode {
                reason: String::from("non-canonical artifact encoding"),
            });
        }
        Ok(artifact)
    }

    /// Returns the content address of the encoded artifact.
    ///
    /// # Errors
    ///
    /// Returns [`ReproductionArtifactError`] when validation fails.
    pub fn digest(&self) -> Result<String, ReproductionArtifactError> {
        Ok(content_address_bytes(&self.encode()?))
    }

    /// Validates all artifact invariants.
    ///
    /// # Errors
    ///
    /// Returns [`ReproductionArtifactError`] when a required identity is empty, a
    /// digest is malformed, the scenario reference has the wrong kind, or the
    /// schedule digest does not match its decisions.
    pub fn validate(&self) -> Result<(), ReproductionArtifactError> {
        if self.schema_version != REPRODUCTION_ARTIFACT_SCHEMA {
            return Err(ReproductionArtifactError::UnsupportedSchema {
                schema_version: self.schema_version.clone(),
            });
        }
        self.build_identity.validate()?;
        if self.scenario.kind != ComponentKind::ScenarioDef {
            return Err(ReproductionArtifactError::ScenarioReferenceWrongKind {
                kind: self.scenario.kind,
            });
        }
        self.scenario.validate("scenario")?;
        self.schedule.validate()?;
        for component in &self.components {
            component.validate("component")?;
        }
        for payload in &self.component_payloads {
            payload.validate()?;
        }
        if !self.components.iter().any(|component| {
            component.kind == ComponentKind::ScenarioDef
                && component.digest == self.scenario.digest
                && component.store_uri == self.scenario.store_uri
        }) {
            return Err(ReproductionArtifactError::ScenarioComponentMissing {
                digest: self.scenario.digest.clone(),
            });
        }
        for payload in &self.component_payloads {
            if !self
                .components
                .iter()
                .any(|component| component.digest == payload.digest)
                && self.scenario.digest != payload.digest
            {
                return Err(ReproductionArtifactError::PayloadComponentMissing {
                    digest: payload.digest.clone(),
                });
            }
        }
        for sample in &self.fingerprint_tail {
            validate_digest("fingerprint_tail.digest", &sample.digest)?;
        }
        self.sampling_config.validate()?;
        Ok(())
    }

    fn encode_unchecked(&self) -> String {
        let mut text = String::new();
        line(&mut text, &["schema", &self.schema_version]);
        line(&mut text, &["seed", &self.seed.to_string()]);
        line(
            &mut text,
            &[
                "identity",
                &self.build_identity.engine_version,
                &self.build_identity.engine_abi,
                &self.build_identity.artifact_abi,
                &self.build_identity.qemu_build_id,
                &self.build_identity.qemu_atomic_patch_hash,
                &self.build_identity.shmem_abi_version,
                &self.build_identity.guest_host_protocol_version,
                &self.build_identity.rpc_abi_version,
                &self.build_identity.rpc_abi_build,
                &self.build_identity.plugin_abi,
            ],
        );
        component_line(&mut text, "scenario", &self.scenario);
        for component in &self.components {
            component_line(&mut text, "component", component);
        }
        for payload in &self.component_payloads {
            line(
                &mut text,
                &["payload", &payload.digest, &hex_bytes(&payload.bytes)],
            );
        }
        line(
            &mut text,
            &[
                "schedule",
                &self.schedule.digest,
                &self.schedule.decisions.len().to_string(),
            ],
        );
        for decision in &self.schedule.decisions {
            line(
                &mut text,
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
        for sample in &self.fingerprint_tail {
            line(
                &mut text,
                &[
                    "fingerprint",
                    &sample.index.to_string(),
                    &sample.instruction.to_string(),
                    &sample.node,
                    &sample.digest,
                ],
            );
        }
        let mut sampling_fields = vec![
            "sampling".to_string(),
            self.sampling_config.fine.clone(),
            self.sampling_config.coarse.clone(),
            self.sampling_config.regions.len().to_string(),
        ];
        sampling_fields.extend(self.sampling_config.regions.iter().cloned());
        line(
            &mut text,
            &sampling_fields
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
        );
        text
    }
}

/// Pinned producer identities embedded in a reproduction artifact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinnedBuildIdentity {
    /// Crucible engine version that produced the artifact.
    pub engine_version: String,
    /// Engine ABI version that produced the artifact.
    pub engine_abi: String,
    /// Reproduction artifact ABI version.
    pub artifact_abi: String,
    /// Content address of the QEMU build identity used by the producer.
    pub qemu_build_id: String,
    /// Hash of the ordered QEMU atomic patch applied to the producer QEMU.
    pub qemu_atomic_patch_hash: String,
    /// Shared-memory ABI version used by the producer.
    pub shmem_abi_version: String,
    /// Guest-host channel protocol version used by the producer.
    pub guest_host_protocol_version: String,
    /// Control-plane RPC ABI semantic version used by the producer.
    pub rpc_abi_version: String,
    /// Control-plane RPC ABI build tag used by the producer.
    pub rpc_abi_build: String,
    /// Plugin ABI version used by the producer.
    pub plugin_abi: String,
}

impl PinnedBuildIdentity {
    /// Validates the pinned identity fields.
    ///
    /// # Errors
    ///
    /// Returns [`ReproductionArtifactError`] when an identity field is empty or
    /// the QEMU build identity is not a content address.
    pub fn validate(&self) -> Result<(), ReproductionArtifactError> {
        require_non_empty("build_identity.engine_version", &self.engine_version)?;
        require_non_empty("build_identity.engine_abi", &self.engine_abi)?;
        require_non_empty("build_identity.artifact_abi", &self.artifact_abi)?;
        require_non_empty(
            "build_identity.qemu_atomic_patch_hash",
            &self.qemu_atomic_patch_hash,
        )?;
        require_non_empty("build_identity.shmem_abi_version", &self.shmem_abi_version)?;
        require_non_empty(
            "build_identity.guest_host_protocol_version",
            &self.guest_host_protocol_version,
        )?;
        require_non_empty("build_identity.rpc_abi_version", &self.rpc_abi_version)?;
        require_non_empty("build_identity.rpc_abi_build", &self.rpc_abi_build)?;
        require_non_empty("build_identity.plugin_abi", &self.plugin_abi)?;
        validate_digest("build_identity.qemu_build_id", &self.qemu_build_id)?;
        Ok(())
    }
}

/// Previously persisted campaign corpus and the provenance that produced it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CampaignCorpusSeed {
    /// Content-addressed corpus root proposed as a seed.
    pub corpus_root: String,
    /// Content-addressed lineage identifier that owns the corpus.
    pub lineage_id: String,
    /// Pinned build identity that produced the corpus.
    pub provenance: PinnedBuildIdentity,
}

impl CampaignCorpusSeed {
    /// Builds a validated prior campaign corpus seed.
    ///
    /// # Errors
    ///
    /// Returns [`ReproductionArtifactError`] when the corpus root, lineage id,
    /// or pinned provenance is invalid.
    pub fn new(
        corpus_root: impl Into<String>,
        lineage_id: impl Into<String>,
        provenance: PinnedBuildIdentity,
    ) -> Result<Self, ReproductionArtifactError> {
        let seed = Self {
            corpus_root: corpus_root.into(),
            lineage_id: lineage_id.into(),
            provenance,
        };
        seed.validate()?;
        Ok(seed)
    }

    fn validate(&self) -> Result<(), ReproductionArtifactError> {
        validate_digest("campaign.corpus_root", &self.corpus_root)?;
        validate_digest("campaign.lineage_id", &self.lineage_id)?;
        self.provenance.validate()
    }
}

/// Baseline event recorded when a new campaign lineage is forked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CampaignFreshLineageBaselineEvent {
    /// Event schema identifier.
    pub schema_version: String,
    /// Loud refusal reason for operators and CI logs.
    pub reason: String,
    /// Prior corpus root that was refused as a seed.
    pub refused_corpus_root: String,
    /// Lineage id that owns the refused corpus.
    pub previous_lineage_id: String,
    /// Deterministic id for the newly forked lineage.
    pub fresh_lineage_id: String,
    /// Provenance key of the refused prior corpus.
    pub previous_provenance_key: String,
    /// Provenance key of the current run.
    pub run_provenance_key: String,
}

/// Result of deciding whether a prior campaign corpus may seed this run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CampaignCorpusReuseDecision {
    /// The prior corpus has identical provenance and may be seeded.
    SeedPriorCorpus {
        /// Content-addressed corpus root to seed from.
        corpus_root: String,
        /// Existing lineage id reused by this campaign.
        lineage_id: String,
        /// Provenance key shared by the corpus and current run.
        provenance_key: String,
    },
    /// The prior corpus was loudly refused and a fresh lineage was recorded.
    RefuseCrossProvenanceReuse {
        /// Fresh-lineage baseline event that must be recorded by callers.
        baseline_event: CampaignFreshLineageBaselineEvent,
    },
}

/// Computes the deterministic campaign provenance key for a pinned identity.
///
/// The key is derived from the full pinned build identity used by reproduction
/// artifacts: Crucible version and ABI, QEMU build id and atomic-patch hash,
/// shmem ABI, guest-host protocol, RPC ABI/build tag, and plugin ABI.
///
/// # Errors
///
/// Returns [`ReproductionArtifactError`] when `identity` is not a valid pinned
/// build identity.
pub fn campaign_provenance_key(
    identity: &PinnedBuildIdentity,
) -> Result<String, ReproductionArtifactError> {
    identity.validate()?;
    Ok(content_address_bytes(
        campaign_provenance_material(identity).as_bytes(),
    ))
}

/// Decides whether `prior` can seed a campaign under `run_provenance`.
///
/// # Errors
///
/// Returns [`ReproductionArtifactError`] when either provenance identity or the
/// prior corpus seed is invalid.
pub fn evaluate_campaign_corpus_reuse(
    prior: &CampaignCorpusSeed,
    run_provenance: &PinnedBuildIdentity,
) -> Result<CampaignCorpusReuseDecision, ReproductionArtifactError> {
    prior.validate()?;
    run_provenance.validate()?;
    let previous_provenance_key = campaign_provenance_key(&prior.provenance)?;
    let run_provenance_key = campaign_provenance_key(run_provenance)?;
    if prior.provenance == *run_provenance {
        return Ok(CampaignCorpusReuseDecision::SeedPriorCorpus {
            corpus_root: prior.corpus_root.clone(),
            lineage_id: prior.lineage_id.clone(),
            provenance_key: run_provenance_key,
        });
    }

    let fresh_lineage_id =
        fresh_campaign_lineage_id(prior, &previous_provenance_key, &run_provenance_key);
    Ok(CampaignCorpusReuseDecision::RefuseCrossProvenanceReuse {
        baseline_event: CampaignFreshLineageBaselineEvent {
            schema_version: CAMPAIGN_FRESH_LINEAGE_BASELINE_EVENT_SCHEMA.to_string(),
            reason: CAMPAIGN_CROSS_PROVENANCE_REFUSAL_REASON.to_string(),
            refused_corpus_root: prior.corpus_root.clone(),
            previous_lineage_id: prior.lineage_id.clone(),
            fresh_lineage_id,
            previous_provenance_key,
            run_provenance_key,
        },
    })
}

/// A content-addressed artifact component reference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContentAddressedComponent {
    /// Component kind.
    pub kind: ComponentKind,
    /// Stable logical component name.
    pub name: String,
    /// Stable content address of the component.
    pub digest: String,
    /// Hermetic CAS URI used to resolve the component.
    pub store_uri: String,
    /// Media type of the component payload.
    pub media_type: String,
    /// Size of the component payload in bytes.
    pub size_bytes: u64,
}

impl ContentAddressedComponent {
    /// Builds a component reference from canonical component bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ReproductionArtifactError`] when the component name or media
    /// type is empty.
    pub fn from_bytes(
        kind: ComponentKind,
        name: impl Into<String>,
        media_type: impl Into<String>,
        bytes: &[u8],
    ) -> Result<Self, ReproductionArtifactError> {
        let name = name.into();
        let media_type = media_type.into();
        require_non_empty("component.name", &name)?;
        require_non_empty("component.media_type", &media_type)?;
        let digest = content_address_bytes(bytes);
        Ok(Self {
            kind,
            name,
            store_uri: format!("cas:{digest}"),
            digest,
            media_type,
            size_bytes: bytes.len() as u64,
        })
    }

    fn validate(&self, field: &'static str) -> Result<(), ReproductionArtifactError> {
        require_non_empty("component.name", &self.name)?;
        require_non_empty("component.media_type", &self.media_type)?;
        validate_digest(field, &self.digest)?;
        if self.store_uri != format!("cas:{}", self.digest) {
            return Err(ReproductionArtifactError::InvalidStoreUri {
                field,
                store_uri: self.store_uri.clone(),
                digest: self.digest.clone(),
            });
        }
        Ok(())
    }
}

/// Inline payload bytes for a small content-addressed component.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComponentPayload {
    /// Stable content address of the payload bytes.
    pub digest: String,
    /// Canonical component bytes carried by the artifact.
    pub bytes: Vec<u8>,
}

impl ComponentPayload {
    /// Builds an inline payload and computes its content address.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self {
            digest: content_address_bytes(bytes),
            bytes: bytes.to_vec(),
        }
    }

    fn validate(&self) -> Result<(), ReproductionArtifactError> {
        validate_digest("component_payload.digest", &self.digest)?;
        let actual = content_address_bytes(&self.bytes);
        if self.digest != actual {
            return Err(ReproductionArtifactError::PayloadDigestMismatch {
                expected: actual,
                actual: self.digest.clone(),
            });
        }
        Ok(())
    }
}

/// A content-addressed component kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ComponentKind {
    /// A canonical `ScenarioDef`.
    ScenarioDef,
    /// A checkpoint component referenced by the scenario.
    Checkpoint,
    /// A disk-image component referenced by the scenario.
    DiskImage,
    /// A guest kernel component referenced by the scenario.
    Kernel,
    /// A workload component referenced by the scenario.
    Workload,
    /// Another content-addressed component.
    Other,
}

impl ComponentKind {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::ScenarioDef => "scenario_def",
            Self::Checkpoint => "checkpoint",
            Self::DiskImage => "disk_image",
            Self::Kernel => "kernel",
            Self::Workload => "workload",
            Self::Other => "other",
        }
    }

    pub(super) fn parse(value: &str) -> Result<Self, ReproductionArtifactError> {
        match value {
            "scenario_def" => Ok(Self::ScenarioDef),
            "checkpoint" => Ok(Self::Checkpoint),
            "disk_image" => Ok(Self::DiskImage),
            "kernel" => Ok(Self::Kernel),
            "workload" => Ok(Self::Workload),
            "other" => Ok(Self::Other),
            _ => Err(ReproductionArtifactError::Decode {
                reason: format!("unknown component kind `{value}`"),
            }),
        }
    }
}

/// A totally ordered replay schedule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReproductionSchedule {
    /// Content address of the encoded decisions.
    pub digest: String,
    /// Decisions in canonical replay order.
    pub decisions: Vec<RecordedDecision>,
}

impl ReproductionSchedule {
    /// Builds a schedule and computes the digest over its decisions.
    ///
    /// # Errors
    ///
    /// Returns [`ReproductionArtifactError`] when the schedule is empty or
    /// decisions are not ordered by sequence.
    pub fn from_decisions(
        decisions: Vec<RecordedDecision>,
    ) -> Result<Self, ReproductionArtifactError> {
        validate_decision_order(&decisions)?;
        let digest = schedule_digest(&decisions);
        Ok(Self { digest, decisions })
    }

    fn validate(&self) -> Result<(), ReproductionArtifactError> {
        validate_decision_order(&self.decisions)?;
        let expected = schedule_digest(&self.decisions);
        if self.digest != expected {
            return Err(ReproductionArtifactError::ScheduleDigestMismatch {
                expected,
                actual: self.digest.clone(),
            });
        }
        Ok(())
    }
}

/// One recorded replay decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedDecision {
    /// Monotonic decision sequence number.
    pub sequence: u64,
    /// Virtual-time tick at which the decision is applied.
    pub virtual_time_ticks: u64,
    /// Logical node or sub-node named by the decision.
    pub node: String,
    /// Stable decision kind.
    pub kind: String,
    /// Content address of the decision payload.
    pub payload_digest: String,
}

/// One fingerprint sample retained at the tail of the run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FingerprintTailSample {
    /// Fingerprint sample index.
    pub index: u64,
    /// Guest instruction coordinate associated with the sample.
    pub instruction: u64,
    /// Canonical World node name sampled at the coordinate.
    pub node: String,
    /// Content address of the sample payload.
    pub digest: String,
}

/// Fingerprint sampling configuration pinned into an artifact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FingerprintSamplingConfig {
    /// Fine-grained sampling policy name.
    pub fine: String,
    /// Coarse-grained sampling policy name.
    pub coarse: String,
    /// Named regions sampled by the producer.
    pub regions: Vec<String>,
}

impl FingerprintSamplingConfig {
    /// Builds the default sampling configuration used by the mock e2e producer.
    #[must_use]
    pub fn mock_defaults() -> Self {
        Self {
            fine: String::from("every-decision"),
            coarse: String::from("final"),
            regions: vec![String::from("canonical-log-tail")],
        }
    }

    fn validate(&self) -> Result<(), ReproductionArtifactError> {
        require_non_empty("sampling_config.fine", &self.fine)?;
        require_non_empty("sampling_config.coarse", &self.coarse)?;
        if self.regions.is_empty() {
            return Err(ReproductionArtifactError::EmptySamplingRegions);
        }
        for region in &self.regions {
            require_non_empty("sampling_config.regions", region)?;
        }
        Ok(())
    }
}
