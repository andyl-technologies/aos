//! Scenario forms, configurations, decisions, and schedules.

use super::*;

/// A fully materialized scenario definition form for storage and exchange.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ScenarioDefForm {
    pub(super) world: World,
    pub(super) plan: Plan,
    pub(super) properties: Properties,
    pub(super) measurements: MeasurementDefinitions,
    pub(super) selectables: ScenarioSelectables,
    pub(super) seed: Seed,
    pub(super) app_random_draw_cap: u64,
}

impl ScenarioDefForm {
    /// Builds a serialized-form scenario from independently addressed components.
    ///
    /// The constructor validates that the plan and properties layer over `world`
    /// before the form can be serialized.
    ///
    /// # Errors
    ///
    /// Returns a world identity error when `world` carries non-canonical identity,
    /// a plan validation error when `plan` cannot layer over the static world, or a
    /// properties validation error when `properties` references undeclared nodes.
    pub fn from_components(
        world: &World,
        plan: &Plan,
        properties: &Properties,
        seed: Seed,
    ) -> Result<Self, EngineError> {
        Self::from_components_with_app_random_draw_cap(
            world,
            plan,
            properties,
            seed,
            DEFAULT_APP_RANDOM_DRAW_CAP,
        )
    }

    /// Builds a serialized-form scenario from independently addressed
    /// components and an app-random draw cap.
    ///
    /// The constructor validates that the plan and properties layer over `world`
    /// before the form can be serialized. The cap is part of the reconstructed
    /// scenario definition identity.
    ///
    /// # Errors
    ///
    /// Returns a world identity error when `world` carries non-canonical identity,
    /// a plan validation error when `plan` cannot layer over the static world, or a
    /// properties validation error when `properties` references undeclared nodes.
    pub fn from_components_with_app_random_draw_cap(
        world: &World,
        plan: &Plan,
        properties: &Properties,
        seed: Seed,
        app_random_draw_cap: u64,
    ) -> Result<Self, EngineError> {
        Self::from_components_with_measurements_and_app_random_draw_cap(
            world,
            plan,
            properties,
            &MeasurementDefinitions::empty(),
            seed,
            app_random_draw_cap,
        )
    }

    /// Builds a serialized-form scenario with measurement definitions and the
    /// default app-random draw cap.
    ///
    /// # Errors
    ///
    /// Returns the same world, plan, property, and measurement validation
    /// errors as [`Self::from_components_with_measurements_and_app_random_draw_cap`].
    pub fn from_components_with_measurements(
        world: &World,
        plan: &Plan,
        properties: &Properties,
        measurements: &MeasurementDefinitions,
        seed: Seed,
    ) -> Result<Self, EngineError> {
        Self::from_components_with_measurements_and_app_random_draw_cap(
            world,
            plan,
            properties,
            measurements,
            seed,
            DEFAULT_APP_RANDOM_DRAW_CAP,
        )
    }

    /// Builds a serialized-form scenario with measurement definitions and an
    /// app-random draw cap.
    ///
    /// # Errors
    ///
    /// Returns the same world, plan, and property validation errors as
    /// [`Self::from_components_with_app_random_draw_cap`]. Returns
    /// [`EngineError::ScenarioSerialization`] when `measurements` are not the
    /// canonical definitions for these exact scenario components.
    pub fn from_components_with_measurements_and_app_random_draw_cap(
        world: &World,
        plan: &Plan,
        properties: &Properties,
        measurements: &MeasurementDefinitions,
        seed: Seed,
        app_random_draw_cap: u64,
    ) -> Result<Self, EngineError> {
        validate_world_serialized_identity(world)?;
        let properties = resolve_properties_dsl_for_context(world, plan, properties)?;
        properties.validate_for_world(world)?;
        plan.validate_for_world_with_properties(world, &properties)?;
        let measurements = MeasurementDefinitions::from_decoded_definitions(
            world,
            plan,
            &properties,
            measurements.definitions().to_vec(),
        )?;
        Ok(Self {
            world: world.clone(),
            plan: plan.clone(),
            properties: properties.clone(),
            measurements,
            selectables: ScenarioSelectables::empty(),
            seed,
            app_random_draw_cap,
        })
    }

    /// Returns the serialized world component.
    #[must_use]
    pub fn world(&self) -> &World {
        &self.world
    }

    /// Returns the serialized plan component.
    #[must_use]
    pub fn plan(&self) -> &Plan {
        &self.plan
    }

    /// Returns the serialized properties component.
    #[must_use]
    pub fn properties(&self) -> &Properties {
        &self.properties
    }

    /// Returns the serialized measurement-definition component.
    #[must_use]
    pub fn measurements(&self) -> &MeasurementDefinitions {
        &self.measurements
    }

    /// Returns the immutable scenario selectable declarations and ceilings.
    #[must_use]
    pub const fn selectables(&self) -> &ScenarioSelectables {
        &self.selectables
    }

    /// Returns the serialized scenario seed component.
    #[must_use]
    pub fn seed(&self) -> Seed {
        self.seed
    }

    /// Returns the serialized app-random draw cap component.
    #[must_use]
    pub fn app_random_draw_cap(&self) -> u64 {
        self.app_random_draw_cap
    }

    /// Reconstructs the immutable scenario definition handle.
    #[must_use]
    pub fn scenario_def(&self) -> ScenarioDef {
        self.world
            .scenario_def_from_components_with_measurements_selectables_and_app_random_draw_cap(
                &self.plan,
                &self.properties,
                &self.measurements,
                &self.selectables,
                self.seed,
                self.app_random_draw_cap,
            )
    }

    /// Returns the content address of the reconstructed scenario definition.
    #[must_use]
    pub fn id(&self) -> ContentHash {
        self.scenario_def().id()
    }

    /// Rebuilds this scenario around a replacement validated plan.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError`] when `plan` does not layer over the retained
    /// world and properties.
    pub fn with_plan(&self, plan: Plan) -> Result<Self, EngineError> {
        let mut rebuilt = Self::from_components_with_measurements_and_app_random_draw_cap(
            &self.world,
            &plan,
            &self.properties,
            &self.measurements,
            self.seed,
            self.app_random_draw_cap,
        )?;
        rebuilt.selectables = self.selectables.clone();
        Ok(rebuilt)
    }

    /// Rebuilds this scenario around an exact validated selectable catalog.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError::ScenarioSerialization`] when the catalog does not
    /// decode canonically for this World or names an absent guest node.
    pub fn with_selectables(&self, selectables: ScenarioSelectables) -> Result<Self, EngineError> {
        let canonical = selectables.canonical_bytes();
        let selectables = ScenarioSelectables::from_canonical_bytes(&self.world, &canonical)?;
        let mut rebuilt = self.clone();
        rebuilt.selectables = selectables;
        Ok(rebuilt)
    }

    /// Serializes this form as deterministic TOML.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError::ScenarioSerialization`] if the TOML renderer rejects
    /// the internal DTO shape.
    pub fn to_canonical_toml(&self) -> Result<String, EngineError> {
        toml::to_string(&scenario_form_to_toml(self)?).map_err(|source| {
            scenario_serialization_error(format!("serialize scenario TOML: {source}"))
        })
    }

    /// Parses and validates a deterministic TOML scenario form.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError::ScenarioSerialization`] for malformed TOML or id
    /// mismatches, or the same validation errors as the component constructors
    /// when the parsed world, plan, or properties are invalid.
    pub fn from_canonical_toml(input: &str) -> Result<Self, EngineError> {
        Self::parse_toml_with_policy(input, TomlIdPolicy::VerifyExact)
    }

    /// Parses and validates a human-authored `v9` scenario TOML form and
    /// recomputes its canonical BLAKE3 content-hash identifiers.
    ///
    /// Unlike [`Self::from_canonical_toml`], this constructor accepts omitted,
    /// empty, or stale `scenario.id`, `world.id`, `plan.id`, and
    /// `properties.id` fields, defaults omitted `selectable_*` ceilings to
    /// [`ScenarioSelectableLimits::default`], defaults an omitted
    /// `scenario.app_random_draw_cap` to `0`, and compiles human-readable
    /// `[[selectable]]` tables (`bool`, `u64`, `i64`, and `discrete`) into
    /// canonical declarations alongside `canonical_hex` entries. Every typed
    /// domain invariant for [`World`], [`Plan`], [`Properties`],
    /// [`MeasurementDefinitions`], [`ScenarioSelectables`], and
    /// [`WorldFaultTopology`] is still enforced fail-closed before returning
    /// the canonically hashed form.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError::ScenarioSerialization`] for malformed TOML,
    /// unknown fields, unsupported schema versions, host-path image references,
    /// or invalid fault-signal/selectable declarations, or the same validation
    /// errors as the component constructors when the parsed world, plan, or
    /// properties are invalid.
    pub fn from_unsealed_toml(input: &str) -> Result<Self, EngineError> {
        Self::parse_toml_with_policy(input, TomlIdPolicy::Recompute)
    }

    fn parse_toml_with_policy(input: &str, policy: TomlIdPolicy) -> Result<Self, EngineError> {
        validate_scenario_toml_size(input)?;
        validate_no_host_path_image_refs_in_toml(input)?;
        require_current_fault_schema(input)?;
        let toml = toml::from_str::<ScenarioDefToml>(input).map_err(|source| {
            scenario_serialization_error(format!("parse scenario TOML: {source}"))
        })?;
        scenario_form_from_toml_with_policy(toml, policy)
    }

    /// Serializes this form as the compact canonical binary representation.
    #[must_use]
    pub fn to_compact_binary(&self) -> Vec<u8> {
        let mut writer = ScenarioBinaryWriter::new(SCENARIO_FORM_BINARY_MAGIC_V9);
        write_scenario_form_binary(self, &mut writer);
        writer.finish()
    }

    /// Parses and validates a compact binary scenario form.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError::ScenarioSerialization`] for malformed binary input or
    /// id mismatches, or the same validation errors as the component constructors
    /// when the parsed world, plan, or properties are invalid.
    pub fn from_compact_binary(bytes: &[u8]) -> Result<Self, EngineError> {
        let mut reader = ScenarioBinaryReader::new(bytes, SCENARIO_FORM_BINARY_MAGIC_V9)?;
        let form = read_scenario_form_binary(&mut reader)?;
        reader.finish()?;
        Ok(form)
    }

    /// Returns the canonical bytes used to compute this scenario definition's id.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        scenario_world_plan_properties_measurements_selectables_seed_app_random_cap_material(
            &self.world,
            &self.plan,
            &self.properties,
            &self.measurements,
            &self.selectables,
            self.seed,
            self.app_random_draw_cap,
        )
        .into_bytes()
    }
}

/// The only identity-bearing execution configuration.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Configuration {
    /// The immutable definition of the run.
    pub def: ScenarioDef,
    /// The ordered decisions already taken for this definition.
    pub schedule: Schedule,
}

impl Configuration {
    /// Builds the genesis configuration for `def`.
    #[must_use]
    pub fn genesis(def: ScenarioDef) -> Self {
        Self {
            def,
            schedule: Schedule::empty(),
        }
    }

    /// Returns whether this configuration has an empty schedule.
    #[must_use]
    pub fn is_genesis(&self) -> bool {
        self.schedule.is_empty()
    }

    /// Computes the canonical identity of this configuration.
    ///
    /// The configuration identity is a pure function of the immutable scenario
    /// definition and the recorded schedule prefix. Runtime caches and
    /// materialized checkpoints do not contribute to this identity.
    #[must_use]
    pub fn content_hash(&self) -> ContentHash {
        self.schedule
            .memoized_configuration_hash(&self.def, || canonical::configuration_hash(self))
    }

    /// Computes the content-addressed configuration id.
    ///
    /// This is an alias for [`Configuration::content_hash`]. It exists so the
    /// execution model exposes the `Configuration::id()` API.
    #[must_use]
    pub fn id(&self) -> ContentHash {
        self.content_hash()
    }
}

/// Structurally validated campaign selection embedded in one schedule decision.
///
/// The wrapper retains the strict language-neutral selection bytes rather than
/// process-private consumer state. A replaying producer reconstructs the exact
/// opportunity and domain, decodes [`Self::selection`], and applies the value
/// only after the campaign replay validator succeeds.
/// Scheduler preemption branches also retain their bounded producer domain so
/// partial-order reduction can regenerate parent-bound selections after a swap.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SelectionDecision {
    canonical_selection: Vec<u8>,
    app_random_model_sample: bool,
    campaign_branch: bool,
    preemption_config: Option<Box<PreemptionBranchConfig>>,
}

impl SelectionDecision {
    /// Builds one schedule decision from a constructed campaign selection.
    #[must_use]
    pub fn new(selection: &crucible_campaign::Selection) -> Self {
        Self {
            canonical_selection: selection.canonical_bytes(),
            app_random_model_sample: crate::decision::is_app_random_model_selection(selection),
            campaign_branch: matches!(
                selection.origin(),
                crucible_campaign::SelectionOrigin::CampaignBranch { .. }
            ),
            preemption_config: None,
        }
    }

    /// Retains the bounded producer domain required to commute a preemption branch.
    ///
    /// # Errors
    ///
    /// Returns an error when `selection` is not a campaign branch.
    pub(crate) fn new_preemption_branch(
        selection: &crucible_campaign::Selection,
        config: &PreemptionBranchConfig,
    ) -> Result<Self, crucible_campaign::CampaignCodecError> {
        let mut decision = Self::new(selection);
        if !decision.campaign_branch || !config.has_bounded_domain() {
            return Err(crucible_campaign::CampaignCodecError::InvalidValue {
                reason: "preemption producer evidence requires a bounded campaign branch",
            });
        }
        decision.preemption_config = Some(Box::new(config.clone()));
        Ok(decision)
    }

    /// Decodes one strict canonical selection decision.
    ///
    /// # Errors
    ///
    /// Returns [`crucible_campaign::CampaignCodecError`] for malformed,
    /// noncanonical, invalid, or oversized selection bytes.
    pub fn from_canonical_bytes(
        bytes: &[u8],
    ) -> Result<Self, crucible_campaign::CampaignCodecError> {
        let selection = crucible_campaign::Selection::from_canonical_bytes(bytes)?;
        Ok(Self::new(&selection))
    }

    /// Returns the strict language-neutral selection bytes.
    #[must_use]
    pub fn canonical_bytes(&self) -> &[u8] {
        &self.canonical_selection
    }

    /// Returns whether this decision uses the standardized app-random model.
    ///
    /// The flag is derived from the canonical selection bytes and is not a
    /// separate serialized field.
    #[must_use]
    pub const fn is_app_random_model_sample(&self) -> bool {
        self.app_random_model_sample
    }

    /// Returns whether this decision was produced by a campaign branch.
    ///
    /// The flag is derived from the canonical selection bytes and is not a
    /// separate serialized field.
    #[must_use]
    pub const fn is_campaign_branch(&self) -> bool {
        self.campaign_branch
    }

    /// Returns the retained bounded preemption producer domain, if present.
    #[must_use]
    pub fn preemption_config(&self) -> Option<&PreemptionBranchConfig> {
        self.preemption_config.as_deref()
    }

    /// Decodes the retained campaign selection.
    ///
    /// Construction guarantees these bytes already passed strict structural
    /// decoding. Opportunity, domain, and origin-specific replay validation is
    /// still required before execution.
    ///
    /// # Errors
    ///
    /// Returns [`crucible_campaign::CampaignCodecError`] if in-memory bytes no
    /// longer form the canonical validated selection.
    pub fn selection(
        &self,
    ) -> Result<crucible_campaign::Selection, crucible_campaign::CampaignCodecError> {
        crucible_campaign::Selection::from_canonical_bytes(&self.canonical_selection)
    }
}

impl serde::Serialize for SelectionDecision {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        SelectionDecisionWire {
            canonical_selection: self.canonical_selection.clone(),
            preemption_config: self.preemption_config.as_deref().cloned(),
        }
        .serialize(serializer)
    }
}

impl<'de> serde::Deserialize<'de> for SelectionDecision {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = SelectionDecisionWire::deserialize(deserializer)?;
        let mut decision = Self::from_canonical_bytes(&wire.canonical_selection)
            .map_err(serde::de::Error::custom)?;
        if wire
            .preemption_config
            .as_ref()
            .is_some_and(|config| !decision.campaign_branch || !config.has_bounded_domain())
        {
            return Err(serde::de::Error::custom(
                "preemption producer evidence requires a bounded campaign branch",
            ));
        }
        decision.preemption_config = wire.preemption_config.map(Box::new);
        Ok(decision)
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SelectionDecisionWire {
    canonical_selection: Vec<u8>,
    preemption_config: Option<PreemptionBranchConfig>,
}

/// One resolved nondeterministic choice at a scheduling point.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum Decision {
    /// A deterministic or recorded ordering of events at one virtual time.
    DeliveryOrder(DeliveryOrderDecision),
    /// A raw draw from a named deterministic decision stream.
    RngDraw(RngDecision),
    /// A search or fuzzing override at a scheduling point.
    Override(OverrideDecision),
    /// A vCPU switch or interrupt-preemption decision.
    Preemption(PreemptionDecision),
    /// An unresolved typed campaign selection requiring producer validation.
    Selection(SelectionDecision),
}

impl Decision {
    /// Returns whether `policy` proves this decision independent from `other`.
    ///
    /// Independence requires an explicit unordered-pair proof, known disjoint
    /// node sets, and no shared ordered decision resource. Unknown/global
    /// decision kinds are treated as dependent.
    #[must_use]
    pub fn is_independent_from(&self, other: &Self, policy: &PartialOrderReductionPolicy) -> bool {
        decisions_are_independent(self, other, policy)
    }

    /// Returns the deterministic ordering key used by partial-order reduction.
    ///
    /// Search uses this key only to pick one representative interleaving for
    /// decisions already proven independent; it is not part of configuration
    /// identity.
    #[must_use]
    pub fn reduction_order_key(&self) -> ContentHash {
        decision_reduction_order_key(self)
    }
}

#[derive(Debug)]
struct ScheduleInner {
    decisions: crate::chunked_vec::ChunkedVec<Decision, 128>,
    app_random_count: u64,
    selections: crate::chunked_vec::ChunkedVec<SelectionDecision, 32>,
    rolling_digest: ContentHash,
    cached_hash: std::sync::OnceLock<ContentHash>,
    cached_configuration_hash: std::sync::OnceLock<(ContentHash, Seed, ContentHash)>,
}

static EMPTY_SCHEDULE_INNER: std::sync::LazyLock<std::sync::Arc<ScheduleInner>> =
    std::sync::LazyLock::new(|| {
        std::sync::Arc::new(ScheduleInner {
            decisions: crate::chunked_vec::ChunkedVec::new(),
            app_random_count: 0,
            selections: crate::chunked_vec::ChunkedVec::new(),
            rolling_digest: canonical::empty_schedule_rolling_digest(),
            cached_hash: std::sync::OnceLock::new(),
            cached_configuration_hash: std::sync::OnceLock::new(),
        })
    });

/// A totally ordered sequence of [`Decision`] values with memoized identity caches.
///
/// The memoized caches are derived purely from `decisions` (plus the scenario
/// identity and seed when computing a configuration ID) and are excluded from
/// equality, hashing, and serialization.
#[derive(Clone, Debug)]
pub struct Schedule {
    inner: std::sync::Arc<ScheduleInner>,
}

impl Default for Schedule {
    fn default() -> Self {
        Self::empty()
    }
}

impl PartialEq for Schedule {
    fn eq(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.inner, &other.inner)
            || self.inner.decisions == other.inner.decisions
    }
}

impl Eq for Schedule {}

impl std::hash::Hash for Schedule {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.inner.decisions.hash(state);
    }
}

impl Schedule {
    pub(super) fn from_vec(decisions: Vec<Decision>) -> Self {
        if decisions.is_empty() {
            return Self::empty();
        }
        Self::from_chunked(crate::chunked_vec::ChunkedVec::from_vec(decisions))
    }

    fn from_chunked(decisions: crate::chunked_vec::ChunkedVec<Decision, 128>) -> Self {
        if decisions.is_empty() {
            return Self::empty();
        }
        let mut app_random_count = 0_u64;
        let mut selections = crate::chunked_vec::ChunkedVec::new();
        let mut rolling_digest = canonical::empty_schedule_rolling_digest();
        let mut previous: Option<&Decision> = None;
        for (index, decision) in decisions.iter().enumerate() {
            if crate::decision::is_app_random_schedule_decision_with_prev(previous, decision) {
                app_random_count = app_random_count.saturating_add(1);
            }
            if let Decision::Selection(selection) = decision {
                selections.push(selection.clone());
            }
            rolling_digest =
                canonical::advance_schedule_rolling_digest(rolling_digest, index + 1, decision);
            previous = Some(decision);
        }
        Self {
            inner: std::sync::Arc::new(ScheduleInner {
                decisions,
                app_random_count,
                selections,
                rolling_digest,
                cached_hash: std::sync::OnceLock::new(),
                cached_configuration_hash: std::sync::OnceLock::new(),
            }),
        }
    }

    /// Builds an empty schedule.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            inner: std::sync::Arc::clone(&EMPTY_SCHEDULE_INNER),
        }
    }

    /// Builds a schedule from decisions in recorded order.
    ///
    /// The caller owns semantic validity of the sequence; validation happens when
    /// the schedule is reduced against a [`ScenarioDef`].
    #[must_use]
    pub fn from_decisions<I>(decisions: I) -> Self
    where
        I: IntoIterator<Item = Decision>,
    {
        Self::from_vec(decisions.into_iter().collect())
    }

    /// Returns whether the schedule has no decisions.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.decisions.is_empty()
    }

    /// Returns the number of decisions in this schedule.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.decisions.len()
    }

    /// Returns the decisions in their canonical order.
    #[must_use]
    pub fn decisions(&self) -> &[Decision] {
        self.inner.decisions.as_slice()
    }

    /// Iterates over the decisions in canonical order without materializing a flat slice.
    pub fn iter(
        &self,
    ) -> impl Iterator<Item = &Decision> + DoubleEndedIterator + ExactSizeIterator + '_ {
        self.inner.decisions.iter()
    }

    /// Returns the decision at `index`, if in bounds.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&Decision> {
        self.inner.decisions.get(index)
    }

    /// Returns the latest virtual-time coordinate carried by recorded decisions.
    ///
    /// Decisions without a time coordinate inherit the most recent recorded
    /// boundary. A schedule containing only timeless decisions returns `None`.
    #[must_use]
    pub fn recorded_virtual_time(&self) -> Option<VirtualTime> {
        self.inner
            .decisions
            .iter()
            .fold(None, |recorded, decision| {
                let at = match decision {
                    Decision::DeliveryOrder(decision) => Some(decision.at),
                    Decision::RngDraw(_)
                    | Decision::Override(_)
                    | Decision::Preemption(_)
                    | Decision::Selection(_) => None,
                };
                match (recorded, at) {
                    (Some(current), Some(at)) => Some(current.max(at)),
                    (None, Some(at)) => Some(at),
                    (recorded, None) => recorded,
                }
            })
    }

    /// Returns a schedule containing the first `len` decisions.
    ///
    /// # Errors
    ///
    /// Returns [`ScheduleError::PrefixTooLong`] when `len` is greater than the
    /// number of decisions in this schedule.
    pub fn prefix(&self, len: usize) -> Result<Self, ScheduleError> {
        if len > self.inner.decisions.len() {
            return Err(ScheduleError::PrefixTooLong {
                requested: len,
                available: self.inner.decisions.len(),
            });
        }
        if len == self.inner.decisions.len() {
            return Ok(self.clone());
        }

        Ok(Self::from_chunked(self.inner.decisions.prefix(len)))
    }

    /// Returns the suffix after the first `len` decisions.
    ///
    /// # Errors
    ///
    /// Returns [`ScheduleError::PrefixTooLong`] when `len` is greater than the
    /// number of decisions in this schedule.
    pub fn suffix_from(&self, len: usize) -> Result<Self, ScheduleError> {
        if len > self.inner.decisions.len() {
            return Err(ScheduleError::PrefixTooLong {
                requested: len,
                available: self.inner.decisions.len(),
            });
        }
        if len == 0 {
            return Ok(self.clone());
        }

        Ok(Self::from_vec(
            self.inner.decisions.iter().skip(len).cloned().collect(),
        ))
    }

    /// Returns the number of standardized app-random selection decisions in this schedule.
    #[must_use]
    pub fn app_random_count(&self) -> u64 {
        self.inner.app_random_count
    }

    /// Returns the number of [`Decision::Selection`] entries in this schedule.
    #[must_use]
    pub fn selection_count(&self) -> usize {
        self.inner.selections.len()
    }

    /// Iterates over the [`SelectionDecision`] entries in canonical order without
    /// scanning non-selection decisions or materializing a flat slice.
    pub fn selections_iter(
        &self,
    ) -> impl Iterator<Item = &SelectionDecision> + DoubleEndedIterator + ExactSizeIterator + '_
    {
        self.inner.selections.iter()
    }

    /// Returns the incrementally maintained canonical rolling digest of this schedule.
    #[must_use]
    pub(crate) fn rolling_digest(&self) -> ContentHash {
        self.inner.rolling_digest
    }

    /// Returns a new schedule with `decision` appended.
    #[must_use]
    pub fn appended(&self, decision: Decision) -> Self {
        let app_random_count = self.inner.app_random_count.saturating_add(u64::from(
            crate::decision::is_app_random_schedule_decision_with_prev(
                self.inner.decisions.last(),
                &decision,
            ),
        ));
        let mut selections = self.inner.selections.clone();
        if let Decision::Selection(selection) = &decision {
            selections.push(selection.clone());
        }
        let rolling_digest = canonical::advance_schedule_rolling_digest(
            self.inner.rolling_digest,
            self.inner.decisions.len() + 1,
            &decision,
        );
        let mut decisions = self.inner.decisions.clone();
        decisions.push(decision);
        Self {
            inner: std::sync::Arc::new(ScheduleInner {
                decisions,
                app_random_count,
                selections,
                rolling_digest,
                cached_hash: std::sync::OnceLock::new(),
                cached_configuration_hash: std::sync::OnceLock::new(),
            }),
        }
    }

    /// Computes and memoizes the canonical identity of this schedule.
    ///
    /// The hash includes every decision in order and changes when a decision is
    /// reordered, inserted, or modified.
    #[must_use]
    pub fn content_hash(&self) -> ContentHash {
        *self
            .inner
            .cached_hash
            .get_or_init(|| canonical::schedule_hash(self))
    }

    pub(super) fn memoized_configuration_hash<F>(
        &self,
        def: &ScenarioDef,
        compute: F,
    ) -> ContentHash
    where
        F: FnOnce() -> ContentHash,
    {
        let def_id = def.id();
        let seed = def.seed();
        if let Some(&(cached_def_id, cached_seed, cached_config_id)) =
            self.inner.cached_configuration_hash.get()
            && cached_def_id == def_id
            && cached_seed == seed
        {
            return cached_config_id;
        }
        let computed = compute();
        let _ = self
            .inner
            .cached_configuration_hash
            .set((def_id, seed, computed));
        computed
    }

    /// Serializes this schedule as compact canonical bytes.
    #[must_use]
    pub fn to_compact_binary(&self) -> Vec<u8> {
        let mut writer = ScenarioBinaryWriter::new(SCHEDULE_BINARY_MAGIC_V5);
        write_schedule_binary(self, &mut writer);
        writer.finish()
    }

    /// Parses and validates a compact binary schedule.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError::ScenarioSerialization`] for malformed input, a
    /// schedule identity mismatch, or any schema other than current version 5.
    pub fn from_compact_binary(bytes: &[u8]) -> Result<Self, EngineError> {
        let mut reader = ScenarioBinaryReader::new(bytes, SCHEDULE_BINARY_MAGIC_V5)?;
        let schedule = read_schedule_binary(&mut reader)?;
        reader.finish()?;
        Ok(schedule)
    }
}

/// An error produced by schedule shape helpers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScheduleError {
    /// The requested prefix is longer than the schedule.
    PrefixTooLong {
        /// The requested prefix length.
        requested: usize,
        /// The number of available decisions.
        available: usize,
    },
}

impl fmt::Display for ScheduleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PrefixTooLong {
                requested,
                available,
            } => write!(
                f,
                "schedule prefix length {requested} exceeds available length {available}"
            ),
        }
    }
}

impl Error for ScheduleError {}
