//! Objective rejection diagnostics and single-observation policy evaluation.

use super::*;

/// One stable reason an observation cannot enter objective ranking.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ObjectiveRejection {
    /// A policy objective had no verified numeric aggregate.
    MissingMeasurement(String),
    /// A declared property failed.
    PropertyFailed(String),
    /// A declared property was inconclusive.
    PropertyInconclusive(String),
    /// The guest reached a modeled crash class.
    GuestCrash(String),
    /// The observation stopped at an assertion failure.
    AssertionFailure(String),
    /// Scenario actions declared failure, bound to the ordered reason vector.
    ScenarioFailure(crate::CampaignHash),
}

impl Canonical for ObjectiveRejection {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::MissingMeasurement(value) => {
                encoder.u8(0);
                value.encode(encoder);
            }
            Self::PropertyFailed(value) => {
                encoder.u8(1);
                value.encode(encoder);
            }
            Self::PropertyInconclusive(value) => {
                encoder.u8(2);
                value.encode(encoder);
            }
            Self::GuestCrash(value) => {
                encoder.u8(3);
                value.encode(encoder);
            }
            Self::AssertionFailure(value) => {
                encoder.u8(4);
                value.encode(encoder);
            }
            Self::ScenarioFailure(reasons) => {
                encoder.u8(5);
                reasons.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        let tag = decoder.u8()?;
        if tag == 5 {
            return Ok(Self::ScenarioFailure(crate::CampaignHash::decode(decoder)?));
        }
        let value =
            decoder.string_bounded(MAX_IDENTIFIER_BYTES, "objective-rejection-identifier-bytes")?;
        validate_identifier(&value, "objective rejection identifier is invalid")?;
        match tag {
            0 => Ok(Self::MissingMeasurement(value)),
            1 => Ok(Self::PropertyFailed(value)),
            2 => Ok(Self::PropertyInconclusive(value)),
            3 => Ok(Self::GuestCrash(value)),
            4 => Ok(Self::AssertionFailure(value)),
            tag => Err(CampaignCodecError::UnknownTag {
                kind: "objective-rejection",
                tag,
            }),
        }
    }
}

/// Exact policy evaluation of one canonical observation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectiveEvaluation {
    pub(super) observation: ObservationId,
    pub(super) configuration: ConfigurationId,
    pub(super) policy: CampaignPolicyId,
    pub(super) rejections: BTreeSet<ObjectiveRejection>,
    pub(super) components: BTreeMap<String, ObjectiveComponent>,
    pub(super) scalar_reward: Option<FixedReward>,
}

impl ObjectiveEvaluation {
    fn from_parts(
        observation: ObservationId,
        configuration: ConfigurationId,
        policy: CampaignPolicyId,
        rejections: BTreeSet<ObjectiveRejection>,
        components: BTreeMap<String, ObjectiveComponent>,
        scalar_reward: Option<FixedReward>,
    ) -> Result<Self, CampaignCodecError> {
        Self::from_validated_parts(
            observation,
            configuration,
            policy,
            rejections,
            components,
            scalar_reward,
        )
    }

    fn from_validated_parts(
        observation: ObservationId,
        configuration: ConfigurationId,
        policy: CampaignPolicyId,
        rejections: BTreeSet<ObjectiveRejection>,
        components: BTreeMap<String, ObjectiveComponent>,
        scalar_reward: Option<FixedReward>,
    ) -> Result<Self, CampaignCodecError> {
        for (name, component) in &components {
            if name != component.measurement() {
                return Err(CampaignCodecError::InvalidValue {
                    reason: "objective component map key disagrees with component",
                });
            }
            let missing =
                rejections.contains(&ObjectiveRejection::MissingMeasurement(name.clone()));
            if missing != component.value().is_none() {
                return Err(CampaignCodecError::InvalidValue {
                    reason: "objective missing-value evidence is inconsistent",
                });
            }
        }
        let computed = if rejections.is_empty() && !components.is_empty() {
            Some(compute_scalar_reward(components.values())?)
        } else {
            None
        };
        if computed != scalar_reward {
            return Err(CampaignCodecError::InvalidValue {
                reason: "objective scalar reward disagrees with metric vector",
            });
        }
        let value = Self {
            observation,
            configuration,
            policy,
            rejections,
            components,
            scalar_reward,
        };
        codec::ensure_encoded_size(
            &value,
            MAX_OBJECTIVE_RECORD_BYTES,
            "objective-evaluation-encoded-bytes",
        )?;
        Ok(value)
    }

    /// Returns the evaluated observation.
    #[must_use]
    pub const fn observation(&self) -> ObservationId {
        self.observation
    }

    /// Returns the ranked child configuration.
    #[must_use]
    pub const fn configuration(&self) -> ConfigurationId {
        self.configuration
    }

    /// Returns the exact policy revision.
    #[must_use]
    pub const fn policy(&self) -> CampaignPolicyId {
        self.policy
    }

    /// Returns whether the observation is eligible for ranking.
    #[must_use]
    pub fn is_admissible(&self) -> bool {
        self.rejections.is_empty()
    }

    /// Returns every canonical filtering reason.
    #[must_use]
    pub const fn rejections(&self) -> &BTreeSet<ObjectiveRejection> {
        &self.rejections
    }

    /// Returns objective components in canonical measurement-name order.
    #[must_use]
    pub const fn components(&self) -> &BTreeMap<String, ObjectiveComponent> {
        &self.components
    }

    /// Returns the exact weighted scalar reward for an admissible nonempty vector.
    #[must_use]
    pub const fn scalar_reward(&self) -> Option<&FixedReward> {
        self.scalar_reward.as_ref()
    }

    /// Validates this retained vector against its exact policy revision.
    ///
    /// # Errors
    ///
    /// Returns an error when the policy identity, component set, direction, or
    /// weight differs from the retained evaluation.
    pub fn validate_policy(&self, policy: &CampaignPolicy) -> Result<(), CampaignCodecError> {
        if policy.id()? != self.policy {
            return Err(CampaignCodecError::InvalidValue {
                reason: "objective evaluation policy identity mismatch",
            });
        }
        if self.components.len() != policy.objectives().len() {
            return Err(CampaignCodecError::InvalidValue {
                reason: "objective evaluation component set differs from policy",
            });
        }
        for (name, objective) in policy.objectives() {
            match self.components.get(name) {
                Some(component)
                    if component.goal() == objective.goal()
                        && component.weight_micros() == objective.weight_micros() => {}
                Some(_) | None => {
                    return Err(CampaignCodecError::InvalidValue {
                        reason: "objective evaluation component policy mismatch",
                    });
                }
            }
        }
        if self.objective_contract_hash() != policy.objective_contract_hash() {
            return Err(CampaignCodecError::InvalidValue {
                reason: "objective evaluation policy contract mismatch",
            });
        }
        Ok(())
    }

    /// Validates observation, property, and policy ownership of this evaluation.
    ///
    /// This check recomputes admissibility and the scalar reward from the exact
    /// retained vector. Execution-model adapters must additionally prove that
    /// each vector value came from the observation's verified measurement payload.
    ///
    /// # Errors
    ///
    /// Returns an error when any retained identity, filtering reason, component,
    /// or scalar differs from exact recomputation.
    pub fn validate_basis(
        &self,
        policy: &CampaignPolicy,
        observation: &Observation,
        properties: &PropertyVerdictSet,
    ) -> Result<(), CampaignCodecError> {
        if observation.id()? != self.observation
            || observation.child() != self.configuration
            || observation.properties() != properties.id()?
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "objective evaluation observation basis mismatch",
            });
        }
        self.validate_policy(policy)?;
        let values = self
            .components
            .iter()
            .filter_map(|(name, component)| {
                component.value().map(|value| (name.clone(), value.clone()))
            })
            .collect();
        let recomputed = evaluate_objectives(policy, observation, properties, values)?;
        if &recomputed != self {
            return Err(CampaignCodecError::InvalidValue {
                reason: "objective evaluation differs from exact basis recomputation",
            });
        }
        Ok(())
    }

    pub(crate) fn validate_compact_basis(
        &self,
        policy: CampaignPolicyId,
        objective_contract: crate::CampaignHash,
        observation: &Observation,
        properties: &PropertyVerdictSet,
    ) -> Result<(), CampaignCodecError> {
        if self.policy != policy || self.objective_contract_hash() != objective_contract {
            return Err(CampaignCodecError::InvalidValue {
                reason: "objective evaluation compact policy contract mismatch",
            });
        }
        if observation.id()? != self.observation
            || observation.child() != self.configuration
            || observation.properties() != properties.id()?
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "objective evaluation observation basis mismatch",
            });
        }
        let retained_nonmissing = self
            .rejections
            .iter()
            .filter(|rejection| !matches!(rejection, ObjectiveRejection::MissingMeasurement(_)))
            .cloned()
            .collect::<BTreeSet<_>>();
        if retained_nonmissing != observation_rejections(observation, properties) {
            return Err(CampaignCodecError::InvalidValue {
                reason: "objective evaluation filtering evidence mismatch",
            });
        }
        Ok(())
    }

    pub(crate) fn objective_contract_hash(&self) -> crate::CampaignHash {
        objective_contract_hash(self.components.values().map(|component| {
            (
                component.measurement(),
                component.goal(),
                component.weight_micros(),
            )
        }))
    }

    /// Returns strict canonical bytes.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        codec::encode(self)
    }

    /// Decodes strict canonical bytes.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed, noncanonical, inconsistent, or oversized input.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CampaignCodecError> {
        if bytes.len() > MAX_OBJECTIVE_RECORD_BYTES {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "objective-evaluation-encoded-bytes",
            });
        }
        codec::decode(bytes)
    }

    /// Returns the content-addressed evaluation identity.
    ///
    /// # Errors
    ///
    /// Returns an error if envelope construction fails.
    pub fn id(&self) -> Result<ObjectiveEvaluationId, CampaignCodecError> {
        ObjectiveEvaluationId::from_content_id(
            crate::ObjectEnvelope::for_record_versioned(
                crate::CampaignRecordKind::ObjectiveEvaluation,
                OBJECTIVE_SCHEMA_VERSION,
                crate::object::content_children(self.content_children())?,
                self.canonical_bytes(),
            )?
            .content_id(),
        )
    }

    pub(crate) fn content_children(&self) -> Vec<(String, ContentId)> {
        vec![
            ("observation".to_owned(), self.observation.content_id()),
            ("policy".to_owned(), self.policy.content_id()),
        ]
    }

    pub(crate) const fn schema_version(&self) -> u32 {
        OBJECTIVE_SCHEMA_VERSION
    }
}

impl Canonical for ObjectiveEvaluation {
    fn encode(&self, encoder: &mut Encoder) {
        OBJECTIVE_SCHEMA_VERSION.encode(encoder);
        self.observation.encode(encoder);
        self.configuration.encode(encoder);
        self.policy.encode(encoder);
        self.rejections.encode(encoder);
        self.components.encode(encoder);
        self.scalar_reward.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        if u32::decode(decoder)? != OBJECTIVE_SCHEMA_VERSION {
            return Err(CampaignCodecError::InvalidValue {
                reason: "unsupported objective-evaluation schema version",
            });
        }
        Self::from_validated_parts(
            ObservationId::decode(decoder)?,
            ConfigurationId::decode(decoder)?,
            CampaignPolicyId::decode(decoder)?,
            decoder.set_bounded_by(
                crate::policy::MAX_POLICY_ENTRIES,
                "objective-rejection-count",
                ObjectiveRejection::decode,
            )?,
            decoder.map_bounded_by(
                crate::policy::MAX_POLICY_ENTRIES,
                "objective-component-count",
                |decoder| {
                    decoder
                        .string_bounded(MAX_IDENTIFIER_BYTES, "objective-component-map-key-bytes")
                },
                ObjectiveComponent::decode,
            )?,
            Option::decode(decoder)?,
        )
    }
}

/// Evaluates one observation against exact already-verified objective values.
///
/// The input map must contain only policy objective names. Missing values are
/// retained as explicit filtering evidence. Failed or inconclusive properties,
/// guest crashes, assertion failures, and scenario failures also make the
/// result inadmissible.
///
/// # Errors
///
/// Returns an error when record identities disagree, the value map contains an
/// undeclared objective, exact scalar work exceeds its bound, or record encoding
/// exceeds its bound.
pub fn evaluate_objectives(
    policy: &CampaignPolicy,
    observation: &Observation,
    properties: &PropertyVerdictSet,
    values: BTreeMap<String, ObjectiveValue>,
) -> Result<ObjectiveEvaluation, CampaignCodecError> {
    if properties.id()? != observation.properties() {
        return Err(CampaignCodecError::InvalidValue {
            reason: "objective property set disagrees with observation",
        });
    }
    if values
        .keys()
        .any(|name| !policy.objectives().contains_key(name))
    {
        return Err(CampaignCodecError::InvalidValue {
            reason: "objective values contain an undeclared measurement",
        });
    }

    let mut rejections = observation_rejections(observation, properties);

    let mut components = BTreeMap::new();
    for (name, objective) in policy.objectives() {
        let value = values.get(name).cloned();
        if value.is_none() {
            rejections.insert(ObjectiveRejection::MissingMeasurement(name.clone()));
        }
        components.insert(
            name.clone(),
            ObjectiveComponent::new(name.clone(), objective, value)?,
        );
    }
    let scalar_reward = if rejections.is_empty() && !components.is_empty() {
        Some(compute_scalar_reward(components.values())?)
    } else {
        None
    };
    ObjectiveEvaluation::from_parts(
        observation.id()?,
        observation.child(),
        policy.id()?,
        rejections,
        components,
        scalar_reward,
    )
}

fn observation_rejections(
    observation: &Observation,
    properties: &PropertyVerdictSet,
) -> BTreeSet<ObjectiveRejection> {
    let mut rejections = BTreeSet::new();
    for (name, evidence) in properties.properties() {
        match evidence.verdict() {
            PropertyVerdict::Passed => {}
            PropertyVerdict::Failed => {
                rejections.insert(ObjectiveRejection::PropertyFailed(name.clone()));
            }
            PropertyVerdict::Inconclusive => {
                rejections.insert(ObjectiveRejection::PropertyInconclusive(name.clone()));
            }
        }
    }
    match observation.stop() {
        crate::StopOutcome::GuestCrash(class) => {
            rejections.insert(ObjectiveRejection::GuestCrash(class.clone()));
        }
        crate::StopOutcome::AssertionFailure(property) => {
            rejections.insert(ObjectiveRejection::AssertionFailure(property.clone()));
        }
        crate::StopOutcome::ScenarioFailure(reasons) => {
            rejections.insert(ObjectiveRejection::ScenarioFailure(
                crate::observation::scenario_failure_hash(reasons),
            ));
        }
        crate::StopOutcome::Reached(_)
        | crate::StopOutcome::BoundedPrimaryReached { .. }
        | crate::StopOutcome::BoundedPrimaryTimeout { .. }
        | crate::StopOutcome::ObservationReached(_)
        | crate::StopOutcome::TerminalSuccess
        | crate::StopOutcome::ModeledTimeout(_)
        | crate::StopOutcome::PolicyTimeout { .. } => {}
    }
    rejections
}
