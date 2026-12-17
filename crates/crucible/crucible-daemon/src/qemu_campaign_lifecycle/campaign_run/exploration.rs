//! Bounded local exploration policy and branch-request construction.
//!
//! The guarded campaign owner uses these types to translate one local search
//! into ordinary campaign policy, planner, branch-request, and
//! observation transitions. The CLI never owns a second frontier or expands a
//! choice outside the authenticated campaign repository.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use crucible_campaign::{
    AuthorizedPlannerService, AuthorizedPlannerServiceError, BranchBudget, BranchRequest,
    BranchRequestCause, CampaignCodecError, CampaignCommandId, CampaignHash, CampaignLineage,
    CampaignMode, CampaignPlannerDriver, CampaignPolicy, CampaignRepository,
    CampaignRepositoryError, CampaignSeed, CampaignSnapshotId, CandidateGeneratorAlgorithm,
    CandidateGeneratorSpec, CandidateSource, ExplorerPolicy, FairnessPolicy,
    GUIDANCE_SIGNAL_ASSERTION_PROXIMITY, GUIDANCE_SIGNAL_FINDING_DIVERGENCE,
    GUIDANCE_SIGNAL_FINDING_GUEST_CRASH, GUIDANCE_SIGNAL_FINDING_PROPERTY_VIOLATION,
    GUIDANCE_SIGNAL_FINDING_TIMEOUT, GuidanceWeight, Observation, ObservationId, PlannerClient,
    PlannerRequest, PlannerResponse, PlannerService, PlanningBudget, PropertyVerdict, PuctPolicy,
    RetentionPolicy, StopCondition, SubmitCampaignBranchResponse,
};
use crucible_engine::Seed;

use super::GuardedDefaultCampaignRunError;
use super::executor::{LocalPlannerMeter, LocalPlannerMeterError};
use super::formal_guidance::{
    GuardedCampaignFormalOracleEvaluator, SharedFormalGuidedPlanner, SharedFormalGuidedPuctEngine,
    SharedFormalGuidedSearchEngine,
};

type AuthorizedSearchPlanner =
    AuthorizedPlannerService<crucible_campaign::CanonicalSearchPlanner, LocalPlannerMeter>;
type AuthorizedPuctPlanner =
    AuthorizedPlannerService<crucible_campaign::CanonicalPuctPlanner, LocalPlannerMeter>;
type AuthorizedBeamPlanner =
    AuthorizedPlannerService<crucible_campaign::CanonicalBeamPlanner, LocalPlannerMeter>;
type AuthorizedFormalGuidedSearchPlanner =
    AuthorizedPlannerService<SharedFormalGuidedSearchEngine, LocalPlannerMeter>;
type AuthorizedFormalGuidedPuctPlanner =
    AuthorizedPlannerService<SharedFormalGuidedPuctEngine, LocalPlannerMeter>;

pub(super) type LocalCampaignPlannerServiceError =
    AuthorizedPlannerServiceError<CampaignCodecError, LocalPlannerMeterError>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LocalCampaignPlannerKind {
    Search(crucible_campaign::CanonicalSearchStrategy),
    Puct,
    Beam,
}

impl From<Option<GuardedCampaignExplorationStrategy>> for LocalCampaignPlannerKind {
    fn from(strategy: Option<GuardedCampaignExplorationStrategy>) -> Self {
        match strategy {
            Some(GuardedCampaignExplorationStrategy::BreadthFirst) => {
                Self::Search(crucible_campaign::CanonicalSearchStrategy::BreadthFirst)
            }
            Some(GuardedCampaignExplorationStrategy::DepthFirst) => {
                Self::Search(crucible_campaign::CanonicalSearchStrategy::DepthFirst)
            }
            Some(GuardedCampaignExplorationStrategy::Priority { seed }) => {
                Self::Search(crucible_campaign::CanonicalSearchStrategy::Priority {
                    seed: seed.bytes(),
                })
            }
            Some(GuardedCampaignExplorationStrategy::CoverageGuided) => Self::Puct,
            None => Self::Beam,
        }
    }
}

/// Search order implemented by the local campaign's canonical planner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardedCampaignExplorationStrategy {
    /// Expands the shallowest pending path first.
    BreadthFirst,
    /// Expands the deepest pending path first.
    DepthFirst,
    /// Expands by the deterministic depth score under an exact seed.
    Priority {
        /// Strategy-local seed used only to order the frontier.
        seed: Seed,
    },
    /// Ranks candidates with accepted campaign coverage guidance.
    CoverageGuided,
}

/// Bounded exploration contract for one guarded local campaign.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuardedCampaignExploration {
    maximum_attempts: u64,
    maximum_depth: Option<u64>,
    stop_on_finding: bool,
    strategy: GuardedCampaignExplorationStrategy,
    execution_quanta_timeout: Option<u64>,
    guided_best_first: bool,
}

impl GuardedCampaignExploration {
    /// Builds a local exploration contract with an inclusive admission budget.
    ///
    /// The budget counts distinct semantic attempts admitted by the campaign,
    /// including initial discovery. Deduplicated proposals do not spend it.
    /// `maximum_depth` counts authenticated branch-path edges from discovery.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when the attempt budget is zero.
    pub fn new(
        maximum_attempts: u64,
        maximum_depth: Option<u64>,
        stop_on_finding: bool,
        strategy: GuardedCampaignExplorationStrategy,
    ) -> Result<Self, CampaignCodecError> {
        if maximum_attempts == 0 {
            return Err(CampaignCodecError::InvalidValue {
                reason: "guarded campaign exploration attempt budget is zero",
            });
        }
        Ok(Self {
            maximum_attempts,
            maximum_depth,
            stop_on_finding,
            strategy,
            execution_quanta_timeout: None,
            guided_best_first: false,
        })
    }

    /// Enables or disables guidance-primary `"best-first"` ordering when a
    /// formal-guided search planner is active (`false` by default).
    #[must_use]
    pub const fn with_guided_best_first(mut self, enabled: bool) -> Self {
        self.guided_best_first = enabled;
        self
    }

    /// Reports whether guidance-primary `"best-first"` ordering is enabled for
    /// formal-guided search planners.
    #[must_use]
    pub const fn guided_best_first(self) -> bool {
        self.guided_best_first
    }

    /// Returns the maximum distinct semantic attempts admitted by the campaign.
    #[must_use]
    pub const fn maximum_attempts(self) -> u64 {
        self.maximum_attempts
    }

    /// Returns whether the owner completes after its first accepted finding.
    #[must_use]
    pub const fn stop_on_finding(self) -> bool {
        self.stop_on_finding
    }

    /// Returns the canonical planner strategy for the campaign.
    #[must_use]
    pub const fn strategy(self) -> GuardedCampaignExplorationStrategy {
        self.strategy
    }

    /// Adds an absolute scheduler-quantum timeout to every explored attempt.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when `execution_quanta` is zero.
    pub fn with_execution_quanta_timeout(
        mut self,
        execution_quanta: u64,
    ) -> Result<Self, CampaignCodecError> {
        if execution_quanta == 0 {
            return Err(CampaignCodecError::InvalidValue {
                reason: "guarded campaign exploration timeout is zero",
            });
        }
        self.execution_quanta_timeout = Some(execution_quanta);
        Ok(self)
    }

    pub(super) fn attempt_stop(self) -> StopCondition {
        match self.execution_quanta_timeout {
            Some(execution_quanta) => {
                StopCondition::NextChoiceOrExecutionQuanta { execution_quanta }
            }
            None => StopCondition::NextChoice,
        }
    }
}

/// One exact branch request accepted while exploring an observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuardedCampaignBranchAcceptance {
    observation: ObservationId,
    request: crucible_campaign::BranchRequestId,
    snapshot: CampaignSnapshotId,
    maximum_attempts: u64,
    exhausts_domain: bool,
}

impl GuardedCampaignBranchAcceptance {
    pub(super) fn from_response(
        observation: ObservationId,
        response: &SubmitCampaignBranchResponse,
        exhausts_domain: bool,
    ) -> Self {
        Self {
            observation,
            request: response.request(),
            snapshot: response.new_snapshot(),
            maximum_attempts: response.summary().maximum_attempts(),
            exhausts_domain,
        }
    }

    /// Returns the accepted observation that exposed the branch point.
    #[must_use]
    pub const fn observation(self) -> ObservationId {
        self.observation
    }

    /// Returns the exact immutable branch-request identity.
    #[must_use]
    pub const fn request(self) -> crucible_campaign::BranchRequestId {
        self.request
    }

    /// Returns the snapshot that accepted the request.
    #[must_use]
    pub const fn snapshot(self) -> CampaignSnapshotId {
        self.snapshot
    }

    /// Returns the request-local attempt allowance accepted by the repository.
    #[must_use]
    pub const fn maximum_attempts(self) -> u64 {
        self.maximum_attempts
    }

    /// Returns whether the accepted proposal window covers the entire domain.
    #[must_use]
    pub const fn exhausts_domain(self) -> bool {
        self.exhausts_domain
    }
}

/// Why a bounded exploration campaign stopped producing work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardedCampaignExplorationCompletion {
    /// Every admitted candidate was executed and no frontier work remains.
    Exhausted,
    /// The inclusive campaign attempt budget was consumed.
    AttemptBudget,
    /// At least one discovered branch point was pruned by the depth bound.
    DepthBound,
    /// The owner stopped after accepting a finding observation.
    Finding,
}

pub(super) enum LocalCampaignPlannerService {
    Search(AuthorizedSearchPlanner),
    Puct(AuthorizedPuctPlanner),
    Beam(AuthorizedBeamPlanner),
    FormalGuidedSearch(AuthorizedFormalGuidedSearchPlanner),
    FormalGuidedPuct(AuthorizedFormalGuidedPuctPlanner),
}

impl PlannerService for LocalCampaignPlannerService {
    type Error = LocalCampaignPlannerServiceError;

    fn plan(&mut self, request: &PlannerRequest) -> Result<PlannerResponse, Self::Error> {
        match (self, request.policy().explorer()) {
            (Self::Search(service), ExplorerPolicy::Exhaustive { .. }) => service.plan(request),
            (Self::Puct(service), ExplorerPolicy::TreeSearch { .. }) => service.plan(request),
            (Self::Beam(service), ExplorerPolicy::Beam { .. }) => service.plan(request),
            (Self::FormalGuidedSearch(service), ExplorerPolicy::Exhaustive { .. }) => {
                service.plan(request)
            }
            (Self::FormalGuidedPuct(service), ExplorerPolicy::TreeSearch { .. }) => {
                service.plan(request)
            }
            _ => Err(AuthorizedPlannerServiceError::InvalidOutput(
                CampaignCodecError::InvalidValue {
                    reason: "local campaign explorer policy changed after planner attachment",
                },
            )),
        }
    }
}

pub(super) enum ExplorationBranchDecision {
    Request {
        request: Box<BranchRequest>,
        exhausts_domain: bool,
    },
    DepthBound,
}

pub(super) fn local_campaign_policy<E>(
    lineage: &CampaignLineage,
    seed: Seed,
    discovery_stop: &StopCondition,
    exploration: Option<GuardedCampaignExploration>,
    supplemental_finding_source: Option<CampaignHash>,
) -> Result<CampaignPolicy, GuardedDefaultCampaignRunError<E>>
where
    E: Error + 'static,
{
    let mut stop_conditions = match discovery_stop.primary() {
        StopCondition::NamedBoundary(name) => BTreeSet::from([name.clone()]),
        StopCondition::NextChoice
        | StopCondition::VirtualTimePicoseconds(_)
        | StopCondition::EventCount(_)
        | StopCondition::Terminal
        | StopCondition::ExecutionQuanta(_)
        | StopCondition::VirtualTimeOrExecutionQuanta { .. }
        | StopCondition::Observation(_)
        | StopCondition::NextChoiceOrExecutionQuanta { .. }
        | StopCondition::Bounded { .. } => BTreeSet::new(),
    };
    if let Some(source) = supplemental_finding_source {
        stop_conditions.insert(format!("supplemental-{}", source.to_hex()));
    }
    let explorer = match exploration.map(GuardedCampaignExploration::strategy) {
        Some(
            GuardedCampaignExplorationStrategy::BreadthFirst
            | GuardedCampaignExplorationStrategy::DepthFirst
            | GuardedCampaignExplorationStrategy::Priority { .. },
        ) => ExplorerPolicy::Exhaustive {
            maximum_cardinality: u64::MAX,
        },
        Some(GuardedCampaignExplorationStrategy::CoverageGuided) => ExplorerPolicy::TreeSearch {
            puct: PuctPolicy::with_novelty_and_rarity(
                1_000_000, 500_000, 250_000, 3_000_000, 500_000, 2_000_000,
            ),
            widening: None,
        },
        None => ExplorerPolicy::Beam {
            width: 1,
            novelty_reserve: 0,
        },
    };
    let mut guidance = BTreeMap::new();
    for (signal, weight_micros) in [
        (GUIDANCE_SIGNAL_FINDING_PROPERTY_VIOLATION, 5_000_000),
        (GUIDANCE_SIGNAL_FINDING_GUEST_CRASH, 5_000_000),
        (GUIDANCE_SIGNAL_FINDING_DIVERGENCE, 4_000_000),
        (GUIDANCE_SIGNAL_FINDING_TIMEOUT, 2_000_000),
        (GUIDANCE_SIGNAL_ASSERTION_PROXIMITY, 1_000_000),
    ] {
        let weight = GuidanceWeight::new(signal, weight_micros)
            .map_err(GuardedDefaultCampaignRunError::Codec)?;
        guidance.insert(signal.to_owned(), weight);
    }
    CampaignPolicy::new(
        CampaignPolicy::identity(
            lineage.scenario(),
            CampaignSeed::from_bytes(seed.bytes()),
            CampaignMode::Strict,
            explorer,
        ),
        CampaignPolicy::rules(
            BTreeMap::new(),
            BTreeMap::new(),
            guidance,
            stop_conditions,
            FairnessPolicy::new(0, 0).map_err(GuardedDefaultCampaignRunError::Codec)?,
            RetentionPolicy::new(true, 1, true, true),
            true,
        ),
    )
    .and_then(|policy| {
        policy.with_intervention_learning_policy(
            crucible_campaign::InterventionLearningPolicy::IncludeInGuidance,
        )
    })
    .map_err(GuardedDefaultCampaignRunError::Codec)
}

fn compile_oracle_seed_chains(
    seeds: &[crucible_campaign::AdversarialSeed],
) -> Vec<crucible_campaign::SeedChoiceChain> {
    let mut chains = Vec::new();
    for seed in seeds {
        if let Ok(compiled) = crucible_engine::compile_adversarial_seed(seed)
            && !compiled.choice_chain.steps.is_empty()
        {
            chains.push(compiled.choice_chain);
        }
    }
    chains
}

pub(super) fn local_campaign_planner<E>(
    repository: &std::sync::Arc<CampaignRepository>,
    exploration: Option<GuardedCampaignExploration>,
    formal_oracle: Option<&dyn GuardedCampaignFormalOracleEvaluator>,
    planner_scan_limit: u32,
) -> Result<
    (
        CampaignPlannerDriver<LocalCampaignPlannerService>,
        Option<SharedFormalGuidedPlanner>,
    ),
    GuardedDefaultCampaignRunError<E>,
>
where
    E: Error + 'static,
{
    let planning_budget = PlanningBudget::new(1, 1, 16_384, 32 * 1024 * 1024, 4096)
        .map_err(GuardedDefaultCampaignRunError::Codec)?;
    let planner_kind =
        LocalCampaignPlannerKind::from(exploration.map(GuardedCampaignExploration::strategy));
    let (engine, artifact, initial_state, service, shared_guided) =
        match (planner_kind, formal_oracle) {
            (LocalCampaignPlannerKind::Search(strategy), None) => {
                let basis = repository
                    .publish_canonical_search_planner_basis(strategy)
                    .map_err(GuardedDefaultCampaignRunError::Repository)?;
                (
                    basis.engine().clone(),
                    basis.artifact().clone(),
                    basis.initial_state().clone(),
                    LocalCampaignPlannerService::Search(AuthorizedPlannerService::new(
                        crucible_campaign::CanonicalSearchPlanner::new(strategy),
                        LocalPlannerMeter,
                    )),
                    None,
                )
            }
            (LocalCampaignPlannerKind::Search(strategy), Some(oracle)) => {
                let basis = repository
                    .publish_formal_guided_search_planner_basis(strategy)
                    .map_err(GuardedDefaultCampaignRunError::Repository)?;
                let config =
                    crucible_campaign::GuidedRankingConfig::for_dedup_mode(oracle.dedup_mode());
                let compiled_chains = compile_oracle_seed_chains(oracle.adversarial_seeds());
                let mut guided =
                    crucible_campaign::FormalGuidedSearchPlanner::new(strategy, config)
                        .with_adversarial_seeds(oracle.adversarial_seeds().to_vec())
                        .with_seed_choice_chains(compiled_chains);
                if exploration.is_some_and(GuardedCampaignExploration::guided_best_first) {
                    guided = guided.with_best_first();
                }
                let (shared_engine, handle) = SharedFormalGuidedSearchEngine::new(guided);
                (
                    basis.engine().clone(),
                    basis.artifact().clone(),
                    basis.initial_state().clone(),
                    LocalCampaignPlannerService::FormalGuidedSearch(AuthorizedPlannerService::new(
                        shared_engine,
                        LocalPlannerMeter,
                    )),
                    Some(SharedFormalGuidedPlanner::Search(handle)),
                )
            }
            (LocalCampaignPlannerKind::Puct, None) => {
                let basis = repository
                    .publish_canonical_puct_planner_basis()
                    .map_err(GuardedDefaultCampaignRunError::Repository)?;
                (
                    basis.engine().clone(),
                    basis.artifact().clone(),
                    basis.initial_state().clone(),
                    LocalCampaignPlannerService::Puct(AuthorizedPlannerService::new(
                        crucible_campaign::CanonicalPuctPlanner,
                        LocalPlannerMeter,
                    )),
                    None,
                )
            }
            (LocalCampaignPlannerKind::Puct, Some(oracle)) => {
                let basis = repository
                    .publish_formal_guided_puct_planner_basis()
                    .map_err(GuardedDefaultCampaignRunError::Repository)?;
                let config =
                    crucible_campaign::GuidedRankingConfig::for_dedup_mode(oracle.dedup_mode());
                let compiled_chains = compile_oracle_seed_chains(oracle.adversarial_seeds());
                let guided = crucible_campaign::FormalGuidedPuctPlanner::new(config)
                    .with_adversarial_seeds(oracle.adversarial_seeds().to_vec())
                    .with_seed_choice_chains(compiled_chains);
                let (shared_engine, handle) = SharedFormalGuidedPuctEngine::new(guided);
                (
                    basis.engine().clone(),
                    basis.artifact().clone(),
                    basis.initial_state().clone(),
                    LocalCampaignPlannerService::FormalGuidedPuct(AuthorizedPlannerService::new(
                        shared_engine,
                        LocalPlannerMeter,
                    )),
                    Some(SharedFormalGuidedPlanner::Puct(handle)),
                )
            }
            (LocalCampaignPlannerKind::Beam, _) => {
                let basis = repository
                    .publish_canonical_beam_planner_basis()
                    .map_err(GuardedDefaultCampaignRunError::Repository)?;
                (
                    basis.engine().clone(),
                    basis.artifact().clone(),
                    basis.initial_state().clone(),
                    LocalCampaignPlannerService::Beam(AuthorizedPlannerService::new(
                        crucible_campaign::CanonicalBeamPlanner,
                        LocalPlannerMeter,
                    )),
                    None,
                )
            }
        };
    let planner = CampaignPlannerDriver::new(
        std::sync::Arc::clone(repository),
        PlannerClient::new(service),
        engine,
        artifact,
        initial_state,
        planner_scan_limit,
        planning_budget,
    )
    .map_err(GuardedDefaultCampaignRunError::PlannerConfiguration)?;
    let planner = match planner_kind {
        LocalCampaignPlannerKind::Search(_) => planner.require_exhaustive_policy(),
        LocalCampaignPlannerKind::Puct => planner.require_tree_search_policy(),
        LocalCampaignPlannerKind::Beam => planner.require_beam_policy(),
    };
    Ok((planner, shared_guided))
}

pub(super) fn publish_all_candidates_generator(
    repository: &CampaignRepository,
) -> Result<crucible_campaign::CandidateGeneratorSpecId, CampaignRepositoryError> {
    let generator = CandidateGeneratorSpec::new(
        crucible_campaign::STATIC_ALL_GENERATOR_IMPLEMENTATION_VERSION,
        CandidateGeneratorAlgorithm::All,
    )?;
    repository.publish_generator(&generator)
}

pub(super) fn exploration_branch_request<E>(
    repository: &CampaignRepository,
    exploration: GuardedCampaignExploration,
    all_candidates: crucible_campaign::CandidateGeneratorSpecId,
    observation_id: ObservationId,
    observation: &Observation,
    opportunity_id: crucible_campaign::ChoiceOpportunityId,
) -> Result<ExplorationBranchDecision, GuardedDefaultCampaignRunError<E>>
where
    E: Error + 'static,
{
    let path = repository
        .load_branch_path(observation.path())
        .map_err(GuardedDefaultCampaignRunError::Repository)?;
    let path_depth = u64::try_from(path.edges().len()).unwrap_or(u64::MAX);
    if exploration
        .maximum_depth
        .is_some_and(|maximum| path_depth >= maximum)
    {
        return Ok(ExplorationBranchDecision::DepthBound);
    }
    let opportunity = repository
        .load_choice_opportunity(opportunity_id)
        .map_err(GuardedDefaultCampaignRunError::Repository)?;
    let domain = repository
        .load_choice_domain(opportunity.domain())
        .map_err(GuardedDefaultCampaignRunError::Repository)?;
    // The campaign ledger, rather than the observation count, is authoritative
    // for unique attempt admission. This request-local cap may therefore exceed
    // the remaining global allowance: the planner charges only newly admitted
    // attempts and reports budget exhaustion after deduplicating proposals.
    let maximum_attempts = u64::try_from(
        domain
            .cardinality()
            .min(u128::from(exploration.maximum_attempts())),
    )
    .map_err(|_| CampaignCodecError::LimitExceeded {
        limit: "guarded-campaign-branch-cardinality",
    })
    .map_err(GuardedDefaultCampaignRunError::Codec)?;
    let mut command_basis = observation_id.content_id().encode().into_bytes();
    command_basis.extend_from_slice(opportunity_id.content_id().encode().as_bytes());
    let command = CampaignCommandId::from_hash(CampaignHash::derive(
        "crucible.daemon.local-exploration-branch.v1",
        &command_basis,
    ));
    let request = BranchRequest::new(
        BranchRequest::identity(
            opportunity.branch_point_id(observation.child()),
            observation.child_content(),
            opportunity_id,
            opportunity.domain(),
        ),
        CandidateSource::generated(all_candidates),
        BranchRequestCause::Operator(command),
        BranchBudget::new(maximum_attempts, maximum_attempts)
            .map_err(GuardedDefaultCampaignRunError::Codec)?,
        exploration.attempt_stop(),
    )
    .map_err(GuardedDefaultCampaignRunError::Codec)?;
    Ok(ExplorationBranchDecision::Request {
        request: Box::new(request),
        exhausts_domain: domain.cardinality() <= u128::from(maximum_attempts),
    })
}

pub(super) fn observation_has_finding<E>(
    repository: &CampaignRepository,
    observation: &Observation,
) -> Result<bool, GuardedDefaultCampaignRunError<E>>
where
    E: Error + 'static,
{
    let properties = repository
        .load_property_verdict_set(observation.properties())
        .map_err(GuardedDefaultCampaignRunError::Repository)?;
    Ok(properties
        .properties()
        .values()
        .any(|evidence| evidence.verdict() == PropertyVerdict::Failed)
        || matches!(
            observation.stop(),
            crucible_campaign::StopOutcome::AssertionFailure(_)
                | crucible_campaign::StopOutcome::ScenarioFailure(_)
                | crucible_campaign::StopOutcome::ModeledTimeout(_)
                | crucible_campaign::StopOutcome::GuestCrash(_)
        ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_planner_kind_is_total_for_every_exploration_strategy() {
        assert_eq!(
            LocalCampaignPlannerKind::from(Some(GuardedCampaignExplorationStrategy::BreadthFirst,)),
            LocalCampaignPlannerKind::Search(
                crucible_campaign::CanonicalSearchStrategy::BreadthFirst,
            )
        );
        assert_eq!(
            LocalCampaignPlannerKind::from(Some(GuardedCampaignExplorationStrategy::DepthFirst,)),
            LocalCampaignPlannerKind::Search(
                crucible_campaign::CanonicalSearchStrategy::DepthFirst,
            )
        );
        let seed = Seed::from_u64(37);
        assert_eq!(
            LocalCampaignPlannerKind::from(Some(GuardedCampaignExplorationStrategy::Priority {
                seed
            },)),
            LocalCampaignPlannerKind::Search(
                crucible_campaign::CanonicalSearchStrategy::Priority { seed: seed.bytes() },
            )
        );
        assert_eq!(
            LocalCampaignPlannerKind::from(Some(
                GuardedCampaignExplorationStrategy::CoverageGuided,
            )),
            LocalCampaignPlannerKind::Puct
        );
        assert_eq!(
            LocalCampaignPlannerKind::from(None),
            LocalCampaignPlannerKind::Beam
        );
    }

    #[test]
    fn observation_has_finding_treats_guest_crash_as_a_finding() {
        let repository = CampaignRepository::new(
            std::sync::Arc::new(crucible_store::content_store::MemoryBlobBackend::new(
                "exploration-guest-crash-test",
                1024 * 1024,
            )),
            std::sync::Arc::new(crucible_store::content_store::MemoryRefBackend::new()),
        );
        let properties = crucible_campaign::PropertyVerdictSet::new(BTreeMap::new())
            .expect("empty property verdicts");
        let properties_id = repository
            .publish_property_verdict_set(&properties)
            .expect("publish empty property verdicts");
        let scenario_id = crucible_campaign::ScenarioDefId::from_hash(CampaignHash::derive(
            "crucible.test.exploration-scenario.v1",
            b"scenario",
        ));
        let scenario_content =
            crucible_campaign::ScenarioArtifact::new(scenario_id, 1, b"scenario".to_vec())
                .expect("scenario artifact")
                .id()
                .expect("scenario artifact id");
        let configuration_id = crucible_campaign::ConfigurationId::from_hash(CampaignHash::derive(
            "crucible.test.exploration-config.v1",
            b"config",
        ));
        let child_id = crucible_campaign::ConfigurationArtifact::new(
            scenario_id,
            scenario_content,
            configuration_id,
            1,
            b"config".to_vec(),
        )
        .expect("configuration artifact")
        .id()
        .expect("configuration artifact id");
        let path_id = crucible_campaign::BranchPath::new(Vec::new())
            .expect("branch path")
            .id()
            .expect("branch path id");
        let attempt_id = crucible_campaign::Attempt::new(
            crucible_campaign::AttemptStart::Discover {
                configuration: child_id,
            },
            path_id,
            StopCondition::NextChoice,
        )
        .expect("attempt")
        .id()
        .expect("attempt id");
        let measurements_id = crucible_campaign::MeasurementSet::from_evaluation(
            CampaignHash::derive("crucible.test.exploration-measurement-defs.v1", b"defs"),
            1,
            CampaignHash::derive("crucible.test.exploration-measurement-eval.v1", b"eval"),
            b"eval".to_vec(),
            BTreeSet::new(),
        )
        .expect("measurement set")
        .id()
        .expect("measurement set id");
        let coverage_id =
            crucible_campaign::CoverageProjection::new(BTreeSet::new(), BTreeSet::new())
                .expect("coverage projection")
                .id()
                .expect("coverage projection id");

        let make_observation = |stop: crucible_campaign::StopOutcome| {
            Observation::new(
                attempt_id,
                Observation::outcome(
                    configuration_id,
                    child_id,
                    path_id,
                    stop,
                    measurements_id,
                    properties_id,
                    coverage_id,
                ),
                BTreeSet::new(),
            )
            .expect("build observation")
        };

        let crash_obs = make_observation(crucible_campaign::StopOutcome::GuestCrash(String::from(
            "kernel-panic",
        )));
        let success_obs = make_observation(crucible_campaign::StopOutcome::TerminalSuccess);

        assert!(
            observation_has_finding::<std::io::Error>(&repository, &crash_obs)
                .expect("evaluate guest crash observation")
        );
        assert!(
            !observation_has_finding::<std::io::Error>(&repository, &success_obs)
                .expect("evaluate terminal success observation")
        );
    }

    #[test]
    fn local_campaign_policy_populates_nonzero_puct_novelty_rarity_and_finding_weights() {
        let scenario = crucible_campaign::ScenarioDefId::from_hash(CampaignHash::derive(
            "crucible.test.local-policy",
            b"scenario",
        ));
        let scenario_content =
            crucible_campaign::ScenarioArtifact::new(scenario, 1, b"scenario-bytes".to_vec())
                .expect("scenario artifact")
                .id()
                .expect("scenario artifact id");
        let genesis = crucible_campaign::ConfigurationId::from_hash(CampaignHash::derive(
            "crucible.test.local-policy",
            b"genesis",
        ));
        let genesis_content = crucible_campaign::ConfigurationArtifact::new(
            scenario,
            scenario_content,
            genesis,
            1,
            b"genesis-bytes".to_vec(),
        )
        .expect("configuration artifact")
        .id()
        .expect("genesis artifact id");
        let lineage = CampaignLineage::new(
            scenario,
            scenario_content,
            genesis,
            genesis_content,
            "crucible-test",
            "qemu-test",
            BTreeMap::from([(String::from("control"), 1)]),
            1,
            1,
        )
        .expect("lineage");
        let exploration = GuardedCampaignExploration::new(
            8,
            None,
            false,
            GuardedCampaignExplorationStrategy::CoverageGuided,
        )
        .expect("exploration config");
        let policy = local_campaign_policy::<std::io::Error>(
            &lineage,
            Seed::from_u64(7),
            &StopCondition::Terminal,
            Some(exploration),
            None,
        )
        .expect("local campaign policy");

        policy.validate().expect("policy must validate");
        let ExplorerPolicy::TreeSearch { puct, .. } = policy.explorer() else {
            panic!("CoverageGuided must select TreeSearch");
        };
        assert!(puct.novelty_cap_micros() > puct.novelty_bonus_micros());
        assert!(puct.rarity_weight_micros() > 0);
        assert!(puct.rarity_cap_micros() > 0);
        assert!(
            policy
                .guidance()
                .get(GUIDANCE_SIGNAL_FINDING_PROPERTY_VIOLATION)
                .is_some_and(|w| w.weight_micros() > 0)
        );
        assert!(
            policy
                .guidance()
                .get(GUIDANCE_SIGNAL_FINDING_GUEST_CRASH)
                .is_some_and(|w| w.weight_micros() > 0)
        );
        assert!(
            policy
                .guidance()
                .get(GUIDANCE_SIGNAL_FINDING_DIVERGENCE)
                .is_some_and(|w| w.weight_micros() > 0)
        );
        assert!(
            policy
                .guidance()
                .get(GUIDANCE_SIGNAL_FINDING_TIMEOUT)
                .is_some_and(|w| w.weight_micros() > 0)
        );
        assert!(
            policy
                .guidance()
                .get(GUIDANCE_SIGNAL_ASSERTION_PROXIMITY)
                .is_some_and(|w| w.weight_micros() > 0)
        );
    }
}
