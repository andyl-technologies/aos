//! Canonical scenario ownership for signal-driven fault programs and bindings.
//!
//! A [`FaultSignalPlan`] is the sole scenario-level container for executable
//! fault causes. It admits already-validated signal programs and bindings,
//! rejects cross-program or duplicate identities, and derives one content
//! address over the complete executable contracts.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::io;

use crate::model::{
    NetworkPolicyArtifactClass, StoragePolicyArtifactClass, World, WorldFaultTopology,
    WorldNetworkPolicyArtifact, WorldStoragePolicyArtifact,
};

use super::*;

mod network_validation;
mod storage_validation;
#[cfg(test)]
use network_validation::require_overflow_typed_error;

#[path = "plan_world_resource_limits.rs"]
mod world_resource_limits;
use world_resource_limits::{
    reserve_usize, validate_network_effect_resource_limits, validate_world_resource_limits,
};

/// Exact maximum signal graphs in one scenario plan.
///
/// Public v2 authoring owns one flat `plan.signal` graph. Independent physical
/// causes are disconnected components in that graph rather than separately
/// addressable program containers.
pub const HARD_FAULT_SIGNAL_PROGRAM_LIMIT: usize = 1;
/// Maximum deterministic persistence bytes for one admitted fault layer.
pub const HARD_FAULT_SIGNAL_PLAN_WIRE_BYTES: usize = 256 * 1024 * 1024;

/// Canonical, immutable signal-driven fault layer for one scenario.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FaultSignalPlan {
    programs: Vec<SignalProgram>,
    bindings: Vec<FaultBinding>,
    resource_limits: FaultResourceLimits,
    max_total_fault_fires_per_path: Option<PositiveU64>,
    id: ContentHash,
    wire_bytes: Vec<u8>,
}

impl Default for FaultSignalPlan {
    fn default() -> Self {
        Self::empty()
    }
}

impl FaultSignalPlan {
    /// Builds the empty fault layer.
    #[must_use]
    pub fn empty() -> Self {
        let resource_limits = FaultResourceLimits::default();
        let material = format!(
            "{}programs=0\nbindings=0",
            resource_limits.canonical_material()
        );
        let wire_bytes = format!(
            "{{\"semantic_version\":2,\"resource_limits\":{},\"signal_program\":[],\"fault_binding\":[]}}",
            resource_limits.canonical_json_object()
        )
        .into_bytes();
        Self {
            programs: Vec::new(),
            bindings: Vec::new(),
            resource_limits,
            max_total_fault_fires_per_path: None,
            id: ContentHash::from_canonical_material("crucible.fault-signal-plan.v2", &material),
            wire_bytes,
        }
    }

    /// Validates, canonicalizes, and addresses complete executable contracts.
    ///
    /// # Errors
    ///
    /// Returns [`FaultSignalPlanError`] for excessive or duplicate programs or
    /// bindings, a binding admitted against an absent program, or canonical
    /// binding encoding failure.
    pub fn new(
        programs: Vec<SignalProgram>,
        bindings: Vec<FaultBinding>,
        resource_limits: FaultResourceLimits,
    ) -> Result<Self, FaultSignalPlanError> {
        Self::new_with_fire_budget(programs, bindings, resource_limits, None)
    }

    /// Validates, canonicalizes, and addresses complete executable contracts
    /// with an optional plan-wide per-path fault-fire budget.
    ///
    /// # Errors
    ///
    /// Returns [`FaultSignalPlanError`] under the same conditions as
    /// [`Self::new`].
    pub fn new_with_fire_budget(
        mut programs: Vec<SignalProgram>,
        mut bindings: Vec<FaultBinding>,
        resource_limits: FaultResourceLimits,
        max_total_fault_fires_per_path: Option<PositiveU64>,
    ) -> Result<Self, FaultSignalPlanError> {
        resource_limits
            .validate()
            .map_err(FaultSignalPlanError::ResourceLimit)?;
        let signal_limits = resource_limits
            .signal_limits()
            .map_err(FaultSignalPlanError::ResourceLimit)?;
        programs.sort_by_key(SignalProgram::id);
        if programs.windows(2).any(|pair| pair[0].id() == pair[1].id()) {
            return Err(FaultSignalPlanError::DuplicateProgram);
        }
        if programs.len() > HARD_FAULT_SIGNAL_PROGRAM_LIMIT {
            return Err(FaultSignalPlanError::TooManyPrograms {
                actual: programs.len(),
                hard: HARD_FAULT_SIGNAL_PROGRAM_LIMIT,
            });
        }
        if bindings.len() > HARD_FAULT_BINDING_LIMIT {
            return Err(FaultSignalPlanError::TooManyBindings {
                actual: bindings.len(),
                hard: HARD_FAULT_BINDING_LIMIT,
            });
        }
        let binding_count = u64::try_from(bindings.len()).map_err(|_| {
            FaultSignalPlanError::ResourceLimit(FaultResourceLimitError::UsageOverflow {
                field: "bindings",
                current: 0,
                requested: u64::MAX,
                configured: resource_limits.bindings,
                hard: u64::try_from(HARD_FAULT_BINDING_LIMIT).unwrap_or(u64::MAX),
            })
        })?;
        resource_limits
            .reserve("bindings", 0, binding_count)
            .map_err(FaultSignalPlanError::ResourceLimit)?;
        if let Some(program) = programs
            .iter()
            .find(|program| program.limits() != signal_limits)
        {
            return Err(FaultSignalPlanError::ProgramLimitsMismatch {
                program: program.id(),
            });
        }
        bindings.sort_by(|left, right| left.id().cmp(right.id()));
        if bindings.windows(2).any(|pair| pair[0].id() == pair[1].id()) {
            return Err(FaultSignalPlanError::DuplicateBinding);
        }
        let mut active_by_target = BTreeMap::<ResolvedFaultTarget, u64>::new();
        let mut trace_windows = 0_u64;
        let mut mapping_points = 0_u64;
        for binding in &bindings {
            reserve_usize(
                resource_limits,
                "signals_per_binding",
                0,
                binding.signals().len(),
            )?;
            reserve_usize(
                resource_limits,
                "resolved_targets_per_binding",
                0,
                binding.selector().resolved().targets().len(),
            )?;
            reserve_usize(
                resource_limits,
                "search_candidates_per_choice",
                0,
                binding.search().candidate_count(),
            )?;
            resource_limits
                .reserve(
                    "trace_mutation_windows",
                    trace_windows,
                    binding.search().trace_mutation_windows(),
                )
                .map_err(FaultSignalPlanError::ResourceLimit)?;
            trace_windows = trace_windows
                .checked_add(binding.search().trace_mutation_windows())
                .ok_or_else(|| {
                    FaultSignalPlanError::ResourceLimit(FaultResourceLimitError::UsageOverflow {
                        field: "trace_mutation_windows",
                        current: trace_windows,
                        requested: binding.search().trace_mutation_windows(),
                        configured: resource_limits.trace_mutation_windows,
                        hard: 262_144,
                    })
                })?;
            resource_limits
                .reserve(
                    "mapping_mutation_points",
                    mapping_points,
                    binding.search().mapping_mutation_points(),
                )
                .map_err(FaultSignalPlanError::ResourceLimit)?;
            mapping_points = mapping_points
                .checked_add(binding.search().mapping_mutation_points())
                .ok_or_else(|| {
                    FaultSignalPlanError::ResourceLimit(FaultResourceLimitError::UsageOverflow {
                        field: "mapping_mutation_points",
                        current: mapping_points,
                        requested: binding.search().mapping_mutation_points(),
                        configured: resource_limits.mapping_mutation_points,
                        hard: 262_144,
                    })
                })?;
            if matches!(
                binding.effect().lifetime(),
                EffectLifetime::Persistent | EffectLifetime::StateMachine
            ) {
                for target in binding.selector().resolved().targets() {
                    let current = active_by_target.get(target).copied().unwrap_or(0);
                    resource_limits
                        .reserve("active_contributions_per_target", current, 1)
                        .map_err(FaultSignalPlanError::ResourceLimit)?;
                    active_by_target.insert(target.clone(), current + 1);
                }
            }
        }
        let program_ids = programs
            .iter()
            .map(SignalProgram::id)
            .collect::<BTreeSet<_>>();
        if let Some(binding) = bindings
            .iter()
            .find(|binding| !program_ids.contains(&binding.program()))
        {
            return Err(FaultSignalPlanError::MissingProgram {
                binding: binding.id().clone(),
                program: binding.program(),
            });
        }
        let mut material = resource_limits.canonical_material();
        material.push_str(&format!(
            "programs={}\nbindings={}",
            programs.len(),
            bindings.len()
        ));
        for program in &programs {
            material.push_str("\nprogram=");
            material.push_str(&program.id().to_hex());
        }
        for binding in &bindings {
            let digest = binding
                .contract_digest()
                .map_err(FaultSignalPlanError::BindingCodec)?;
            material.push_str("\nbinding=");
            material.push_str(binding.id().as_str());
            material.push(':');
            material.push_str(&digest.to_hex());
        }
        if let Some(budget) = max_total_fault_fires_per_path {
            material.push_str(&format!(
                "\nmax_total_fault_fires_per_path={}",
                budget.get()
            ));
        }
        let mut plan = Self {
            programs,
            bindings,
            resource_limits,
            max_total_fault_fires_per_path,
            id: ContentHash::from_canonical_material("crucible.fault-signal-plan.v2", &material),
            wire_bytes: Vec::new(),
        };
        plan.wire_bytes = encode_wire_bounded(
            &FaultSignalPlanWire::from_plan(&plan),
            HARD_FAULT_SIGNAL_PLAN_WIRE_BYTES,
        )
        .map_err(FaultSignalPlanError::WireCodec)?;
        Ok(plan)
    }

    /// Re-admits this plan with an updated plan-wide per-path fault-fire cap.
    ///
    /// # Errors
    ///
    /// Returns [`FaultSignalPlanError`] if plan re-admission or wire encoding fails.
    pub fn with_max_total_fault_fires_per_path(
        self,
        max_total_fault_fires_per_path: Option<PositiveU64>,
    ) -> Result<Self, FaultSignalPlanError> {
        Self::new_with_fire_budget(
            self.programs,
            self.bindings,
            self.resource_limits,
            max_total_fault_fires_per_path,
        )
    }

    /// Returns the optional plan-wide per-path fault-fire budget.
    #[must_use]
    pub const fn max_total_fault_fires_per_path(&self) -> Option<PositiveU64> {
        self.max_total_fault_fires_per_path
    }

    /// Returns the fault-layer content identity.
    #[must_use]
    pub const fn id(&self) -> ContentHash {
        self.id
    }

    /// Returns signal programs in canonical content-identity order.
    #[must_use]
    pub fn programs(&self) -> &[SignalProgram] {
        &self.programs
    }

    /// Returns bindings in canonical authored-identity order.
    #[must_use]
    pub fn bindings(&self) -> &[FaultBinding] {
        &self.bindings
    }

    /// Returns the complete scenario-owned resource contract.
    #[must_use]
    pub const fn resource_limits(&self) -> FaultResourceLimits {
        self.resource_limits
    }

    /// Returns the versioned deterministic persistence bytes.
    #[must_use]
    pub(crate) fn wire_bytes(&self) -> &[u8] {
        &self.wire_bytes
    }

    /// Decodes and re-admits versioned deterministic persistence bytes.
    ///
    /// # Errors
    ///
    /// Returns [`FaultSignalPlanDecodeError`] for malformed JSON or any wire
    /// contract that fails semantic admission.
    pub(crate) fn from_wire_bytes(bytes: &[u8]) -> Result<Self, FaultSignalPlanDecodeError> {
        if bytes.len() > HARD_FAULT_SIGNAL_PLAN_WIRE_BYTES {
            return Err(FaultSignalPlanDecodeError::WireLimit {
                actual: bytes.len(),
                hard: HARD_FAULT_SIGNAL_PLAN_WIRE_BYTES,
            });
        }
        serde_json::from_slice::<FaultSignalPlanWire>(bytes)
            .map_err(FaultSignalPlanDecodeError::Json)?
            .admit()
            .map_err(FaultSignalPlanDecodeError::Admission)
    }

    /// Re-resolves every persisted selector against the supplied world.
    ///
    /// # Errors
    ///
    /// Returns a strict authoring error when a persisted target, fault domain,
    /// or dynamic path is absent or resolves differently in `world`.
    pub(crate) fn validate_for_world(
        &self,
        world: &World,
    ) -> Result<(), FaultSignalAuthoringError> {
        validate_world_resource_limits(self.resource_limits, world)?;
        for binding in &self.bindings {
            validate_selector_for_world(binding.selector(), world)?;
            validate_network_effect_resource_limits(self.resource_limits, binding)?;
            let validator = PolicyRefValidator { binding, world };
            validator.validate_network_effect_policy_references()?;
            validator.validate_storage_effect_policy_references(&self.programs)?;
            let intervals = [
                match binding.sampling() {
                    BindingSampling::CadenceNanos(cadence) => Some(cadence.get()),
                    _ => None,
                },
                match binding.mapping() {
                    BindingMapping::Threshold {
                        residence_nanos, ..
                    } if *residence_nanos > 0 => Some(*residence_nanos),
                    _ => None,
                },
            ];
            for nanos in intervals.into_iter().flatten() {
                if nanos.checked_mul(SIM_TICKS_PER_NS).is_none() {
                    return Err(FaultSignalAuthoringError::RuntimeWakeupOverflow {
                        binding: binding.id().as_str().to_owned(),
                        nanos,
                    });
                }
            }
        }
        let expected_trajectory_shape = SignalShape {
            value_type: SignalValueType::Vector3(SignalVectorElementType::I64),
            unit: SignalUnit::Millimetres,
            scale_decimal_exponent: 0,
        };
        for endpoint in &world.fault_topology().mobile_endpoints {
            let node = self
                .programs
                .iter()
                .find_map(|program| program.exported_node(&endpoint.truth_trajectory))
                .ok_or_else(|| FaultSignalAuthoringError::MissingTrajectorySignal {
                    endpoint: endpoint.id.as_str().to_owned(),
                    signal: endpoint.truth_trajectory.as_str().to_owned(),
                })?;
            if node.domain != SignalDomain::VirtualTime || node.output != expected_trajectory_shape
            {
                return Err(FaultSignalAuthoringError::InvalidTrajectorySignal {
                    endpoint: endpoint.id.as_str().to_owned(),
                    signal: endpoint.truth_trajectory.as_str().to_owned(),
                });
            }
        }
        Ok(())
    }

    /// Returns bindings grouped by their exact admitted program identity.
    #[must_use]
    pub fn bindings_by_program(&self) -> BTreeMap<ContentHash, Vec<&FaultBinding>> {
        let mut grouped = BTreeMap::<_, Vec<_>>::new();
        for binding in &self.bindings {
            grouped.entry(binding.program()).or_default().push(binding);
        }
        grouped
    }

    /// Returns every fine-grained production capability required at admission.
    ///
    /// # Errors
    ///
    /// Returns [`FaultSignalPlanError::Capability`] if a registry capability
    /// constant violates the canonical capability-ID grammar.
    pub fn required_capabilities(
        &self,
    ) -> Result<BTreeSet<FaultCapabilityId>, FaultSignalPlanError> {
        self.bindings
            .iter()
            .map(|binding| {
                FaultCapabilityId::parse(binding.effect().capability())
                    .map_err(FaultSignalPlanError::Capability)
            })
            .collect()
    }
}

struct PolicyRefValidator<'a> {
    binding: &'a FaultBinding,
    world: &'a World,
}

impl<'a> PolicyRefValidator<'a> {
    fn topology(&self) -> &'a WorldFaultTopology {
        self.world.fault_topology()
    }

    fn storage_err(
        &self,
        reference: impl Into<String>,
        field: &'static str,
        expected: impl Into<String>,
        actual: Option<&'static str>,
    ) -> FaultSignalAuthoringError {
        FaultSignalAuthoringError::InvalidStoragePolicyReference {
            binding: self.binding.id().as_str().to_owned(),
            reference: reference.into(),
            field,
            expected: expected.into(),
            actual,
        }
    }

    fn network_err(
        &self,
        reference: impl Into<String>,
        field: &'static str,
        expected: impl Into<String>,
        actual: Option<&'static str>,
    ) -> FaultSignalAuthoringError {
        FaultSignalAuthoringError::InvalidNetworkPolicyReference {
            binding: self.binding.id().as_str().to_owned(),
            reference: reference.into(),
            field,
            expected: expected.into(),
            actual,
        }
    }

    fn require_storage(
        &self,
        reference: &FaultObjectId,
        expected: StoragePolicyArtifactClass,
        field: &'static str,
    ) -> Result<&'a WorldStoragePolicyArtifact, FaultSignalAuthoringError> {
        let declaration = self.topology().storage_policy_artifact(reference);
        if let Some(declaration) = declaration
            && declaration.artifact.class() == expected
        {
            return Ok(declaration);
        }
        Err(self.storage_err(
            reference.as_str(),
            field,
            expected.as_str(),
            declaration.map(|declaration| declaration.artifact.class().as_str()),
        ))
    }

    fn require_network(
        &self,
        reference: &FaultObjectId,
        expected: NetworkPolicyArtifactClass,
        field: &'static str,
    ) -> Result<&'a WorldNetworkPolicyArtifact, FaultSignalAuthoringError> {
        let declaration = self.topology().network_policy_artifact(reference);
        if let Some(declaration) = declaration
            && declaration.artifact.class() == expected
        {
            return Ok(declaration);
        }
        Err(self.network_err(
            reference.as_str(),
            field,
            expected.as_str(),
            declaration.map(|declaration| declaration.artifact.class().as_str()),
        ))
    }
}

impl Hash for FaultSignalPlan {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.id.hash(state);
    }
}

/// Failure to admit a scenario's complete signal-driven fault layer.
#[derive(Debug)]
pub enum FaultSignalPlanError {
    /// The complete plan resource contract is invalid or exceeded.
    ResourceLimit(FaultResourceLimitError),
    /// A signal graph was admitted with limits different from its owning plan.
    ProgramLimitsMismatch {
        /// Mismatched graph identity.
        program: ContentHash,
    },
    /// Program count exceeds the implementation-owned hard ceiling.
    TooManyPrograms {
        /// Submitted count.
        actual: usize,
        /// Compiled ceiling.
        hard: usize,
    },
    /// Binding count exceeds the implementation-owned hard ceiling.
    TooManyBindings {
        /// Submitted count.
        actual: usize,
        /// Compiled ceiling.
        hard: usize,
    },
    /// Two submitted programs have the same content identity.
    DuplicateProgram,
    /// Two submitted bindings reuse one authored binding identity.
    DuplicateBinding,
    /// A binding was admitted against a program absent from this plan.
    MissingProgram {
        /// Authored binding identity.
        binding: FaultObjectId,
        /// Missing content-addressed program identity.
        program: ContentHash,
    },
    /// Canonical binding encoding failed.
    BindingCodec(serde_json::Error),
    /// Complete plan persistence encoding failed.
    WireCodec(serde_json::Error),
    /// A compiled registry capability ID was malformed.
    Capability(FaultContractError),
}

impl fmt::Display for FaultSignalPlanError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "fault signal plan admission failed: {self:?}")
    }
}

impl Error for FaultSignalPlanError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ResourceLimit(error) => Some(error),
            Self::BindingCodec(error) => Some(error),
            Self::WireCodec(error) => Some(error),
            Self::Capability(error) => Some(error),
            _ => None,
        }
    }
}

/// Failure to parse or semantically admit persisted fault-signal bytes.
#[derive(Debug)]
pub(crate) enum FaultSignalPlanDecodeError {
    /// The encoded plan exceeds the compiled persistence bound.
    WireLimit {
        /// Submitted byte count.
        actual: usize,
        /// Compiled byte ceiling.
        hard: usize,
    },
    /// JSON syntax or structural decoding failed.
    Json(serde_json::Error),
    /// The decoded contract failed semantic admission.
    Admission(FaultSignalWireError),
}

impl fmt::Display for FaultSignalPlanDecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WireLimit { actual, hard } => write!(
                formatter,
                "fault signal plan wire bytes {actual} exceed hard limit {hard}"
            ),
            Self::Json(error) => write!(formatter, "decode fault signal plan JSON: {error}"),
            Self::Admission(error) => error.fmt(formatter),
        }
    }
}

impl Error for FaultSignalPlanDecodeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::WireLimit { .. } => None,
            Self::Json(error) => Some(error),
            Self::Admission(error) => Some(error),
        }
    }
}

struct BoundedWireWriter {
    bytes: Vec<u8>,
    hard: usize,
}

impl io::Write for BoundedWireWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let next = self
            .bytes
            .len()
            .checked_add(bytes.len())
            .ok_or_else(|| io::Error::other("fault signal wire length overflow"))?;
        if next > self.hard {
            return Err(io::Error::other(
                "fault signal wire exceeds compiled byte limit",
            ));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn encode_wire_bounded<T: serde::Serialize>(
    value: &T,
    hard: usize,
) -> Result<Vec<u8>, serde_json::Error> {
    let mut writer = BoundedWireWriter {
        bytes: Vec::new(),
        hard,
    };
    serde_json::to_writer(&mut writer, value)?;
    Ok(writer.bytes)
}

#[cfg(test)]
mod tests;
