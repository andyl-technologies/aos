//! Repository-backed attempt input resolution and continuation ancestry accounting.

use crucible_campaign::{
    Attempt, AttemptContinuationInput, AttemptResourceLimits, AttemptStart, BranchPath,
    CampaignExecutorStore, CampaignLineage, CampaignRepositoryError, ConfigurationArtifact,
    ExecutionId, ResolvedSelection, ScenarioArtifact, StopOutcome,
};

const MAX_SELECTED_ORIGIN_ARTIFACT_BYTES: u64 = 256 * 1024 * 1024;
const MAX_CONFIGURATION_ARTIFACT_LOAD_BYTES: u64 = 32 * 1024 * 1024 + 1024;
const SELECTED_ORIGIN_STRUCTURAL_BYTES: u64 = 4096;

/// Fully authenticated discovery or branch start supplied to an execution model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolvedAttemptStart {
    /// Executes an existing configuration until its declared stop boundary.
    Discover {
        /// Exact starting configuration artifact.
        configuration: ConfigurationArtifact,
    },
    /// Applies one exact campaign selection at an authenticated parent.
    Branch {
        /// Exact parent configuration artifact.
        parent: ConfigurationArtifact,
        /// Selection, opportunity, and effective domain authenticated together.
        selection: Box<ResolvedSelection>,
    },
    /// Replays an authenticated attempt ancestry to one selected boundary.
    AfterAttempt {
        /// Oldest discovery or branch start from which replay begins.
        base: Box<ResolvedAttemptStart>,
        /// Origin attempts and their claimed reached boundaries, oldest first.
        origins: Box<ResolvedAttemptOrigins>,
    },
}

impl ResolvedAttemptStart {
    /// Returns the exact artifact at the semantic execution boundary.
    #[must_use]
    pub fn configuration(&self) -> &ConfigurationArtifact {
        match self {
            Self::Discover { configuration } => configuration,
            Self::Branch { parent, .. } => parent,
            Self::AfterAttempt { origins, .. } => origins.last().reached(),
        }
    }
}

/// Nonempty oldest-first selected continuation ancestry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedAttemptOrigins {
    first: ResolvedAttemptOrigin,
    rest: Vec<ResolvedAttemptOrigin>,
}

impl ResolvedAttemptOrigins {
    /// Binds one required origin and any later descendants.
    #[must_use]
    pub fn new(first: ResolvedAttemptOrigin, rest: Vec<ResolvedAttemptOrigin>) -> Self {
        Self { first, rest }
    }

    /// Returns the final origin that establishes the semantic start boundary.
    #[must_use]
    pub fn last(&self) -> &ResolvedAttemptOrigin {
        self.rest.last().unwrap_or(&self.first)
    }

    /// Iterates through origins from the authenticated base toward the boundary.
    pub fn iter(&self) -> impl Iterator<Item = &ResolvedAttemptOrigin> {
        std::iter::once(&self.first).chain(self.rest.iter())
    }

    /// Returns the number of retained origin attempts.
    #[must_use]
    pub fn len(&self) -> usize {
        1 + self.rest.len()
    }

    /// Returns false because a selected continuation always has an origin.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        false
    }
}

/// One origin attempt paired with the boundary it claims to have reached.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedAttemptOrigin {
    attempt: Attempt,
    reached: ConfigurationArtifact,
    source_stop: Option<StopOutcome>,
    source_stop_bytes: u64,
}

impl ResolvedAttemptOrigin {
    /// Returns the immutable origin attempt whose stop must be replayed.
    #[must_use]
    pub const fn attempt(&self) -> &Attempt {
        &self.attempt
    }

    /// Returns the exact claimed configuration at the origin stop.
    #[must_use]
    pub const fn reached(&self) -> &ConfigurationArtifact {
        &self.reached
    }

    /// Returns the authenticated source outcome for controlled continuation.
    #[must_use]
    pub const fn source_stop(&self) -> Option<&StopOutcome> {
        self.source_stop.as_ref()
    }

    /// Returns the retained canonical source-proof charge in bytes.
    #[must_use]
    pub const fn source_stop_bytes(&self) -> u64 {
        self.source_stop_bytes
    }
}

/// Immutable repository-resolved input for one local guest execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttemptExecutionInput {
    lineage: CampaignLineage,
    scenario: ScenarioArtifact,
    attempt: Attempt,
    path: BranchPath,
    start: ResolvedAttemptStart,
}

/// Exact process-local reservation basis for one operational execution.
///
/// This value is never part of modeled input or canonical evidence. It lets a
/// process owner bind cleanup and publication reconciliation to the same
/// lineage-qualified attempt and execution incarnation retained by the local
/// supervisor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttemptExecutionRuntimeBasis {
    key: crate::AttemptExecutionKey,
    execution: ExecutionId,
}

impl AttemptExecutionRuntimeBasis {
    /// Binds one semantic attempt to its process-local execution incarnation.
    #[must_use]
    pub const fn new(key: crate::AttemptExecutionKey, execution: ExecutionId) -> Self {
        Self { key, execution }
    }

    /// Returns the exact lineage-qualified semantic attempt.
    #[must_use]
    pub const fn key(self) -> crate::AttemptExecutionKey {
        self.key
    }

    /// Returns the supervisor's process-local execution incarnation.
    #[must_use]
    pub const fn execution(self) -> ExecutionId {
        self.execution
    }
}

impl AttemptExecutionInput {
    /// Returns the authenticated campaign compatibility lineage.
    #[must_use]
    pub const fn lineage(&self) -> &CampaignLineage {
        &self.lineage
    }

    /// Returns the exact canonical execution-model scenario payload.
    #[must_use]
    pub const fn scenario(&self) -> &ScenarioArtifact {
        &self.scenario
    }

    /// Returns the immutable semantic attempt.
    #[must_use]
    pub const fn attempt(&self) -> &Attempt {
        &self.attempt
    }

    /// Returns the authenticated semantic edge path.
    #[must_use]
    pub const fn path(&self) -> &BranchPath {
        &self.path
    }

    /// Returns the resolved discovery or one-selection branch start.
    #[must_use]
    pub const fn start(&self) -> &ResolvedAttemptStart {
        &self.start
    }
}

/// Resolves one lineage-qualified attempt into complete immutable model input.
///
/// The function authenticates the lineage, scenario, attempt, path,
/// configuration, and any branch selection through the executor's narrow
/// repository facade. It performs no writes and is shared by ordinary worker
/// dispatch and paused-checkpoint restart recovery.
///
/// # Errors
///
/// Returns [`CampaignRepositoryError`] when any record is unavailable,
/// malformed, semantically inconsistent, or belongs to another lineage.
pub fn resolve_attempt_execution_input(
    store: &CampaignExecutorStore,
    key: crate::AttemptExecutionKey,
) -> Result<AttemptExecutionInput, CampaignRepositoryError> {
    resolve_attempt_execution_input_with_origin_limit(
        store,
        key,
        MAX_SELECTED_ORIGIN_ARTIFACT_BYTES,
    )
}

/// Resolves one attempt while charging retained origin artifacts to its memory ceiling.
///
/// # Errors
///
/// Returns the same errors as [`resolve_attempt_execution_input`] and rejects
/// continuation ancestry whose aggregate payload exceeds the admitted resident
/// byte limit.
pub fn resolve_attempt_execution_input_with_resources(
    store: &CampaignExecutorStore,
    key: crate::AttemptExecutionKey,
    resources: AttemptResourceLimits,
) -> Result<AttemptExecutionInput, CampaignRepositoryError> {
    resolve_attempt_execution_input_with_origin_limit(
        store,
        key,
        resources.maximum_resident_bytes(),
    )
}

fn resolve_attempt_execution_input_with_origin_limit(
    store: &CampaignExecutorStore,
    key: crate::AttemptExecutionKey,
    maximum_resident_bytes: u64,
) -> Result<AttemptExecutionInput, CampaignRepositoryError> {
    let lineage = store.load_lineage(key.lineage())?;
    let scenario = store.load_scenario_artifact(lineage.scenario_content())?;
    let mut attempt_chain = store.load_attempt_origin_chain(key.attempt())?;
    let attempt = attempt_chain
        .first()
        .cloned()
        .ok_or(CampaignRepositoryError::Integrity {
            reason: "attempt-origin-chain-is-empty",
        })?;
    let path = store.load_branch_path(attempt.path())?;
    let mut origin_bytes = 0_u64;
    let start = match attempt.start() {
        AttemptStart::Discover { configuration } => {
            let configuration = store.load_configuration_artifact(configuration)?;
            ResolvedAttemptStart::Discover { configuration }
        }
        AttemptStart::Branch {
            parent, selection, ..
        } => {
            let parent = store.load_configuration_artifact(parent)?;
            ResolvedAttemptStart::Branch {
                parent,
                selection: Box::new(store.resolve_selection(selection)?),
            }
        }
        AttemptStart::AfterAttempt { .. } => {
            let maximum_origin_bytes = maximum_resident_bytes
                .min(MAX_SELECTED_ORIGIN_ARTIFACT_BYTES)
                .checked_sub(MAX_CONFIGURATION_ARTIFACT_LOAD_BYTES)
                .ok_or(CampaignRepositoryError::InvalidRequest {
                    reason: "selected-origin-resident-limit-cannot-load-one-artifact",
                })?;
            let base_attempt = attempt_chain
                .pop()
                .ok_or(CampaignRepositoryError::Integrity {
                    reason: "attempt-origin-chain-is-empty",
                })?;
            let base = match base_attempt.start() {
                AttemptStart::Discover { configuration } => {
                    let configuration = store.load_configuration_artifact(configuration)?;
                    account_origin_artifact(
                        &configuration,
                        &mut origin_bytes,
                        maximum_origin_bytes,
                    )?;
                    ResolvedAttemptStart::Discover { configuration }
                }
                AttemptStart::Branch {
                    parent, selection, ..
                } => {
                    let parent = store.load_configuration_artifact(parent)?;
                    account_origin_artifact(&parent, &mut origin_bytes, maximum_origin_bytes)?;
                    ResolvedAttemptStart::Branch {
                        parent,
                        selection: Box::new(store.resolve_selection(selection)?),
                    }
                }
                AttemptStart::AfterAttempt { .. } => {
                    return Err(CampaignRepositoryError::Integrity {
                        reason: "attempt-origin-chain-has-no-base",
                    });
                }
            };
            let mut origins = Vec::with_capacity(attempt_chain.len());
            let mut origin_attempt = base_attempt;
            for descendant in attempt_chain.into_iter().rev() {
                let AttemptStart::AfterAttempt { origin, reached } = descendant.start() else {
                    return Err(CampaignRepositoryError::Integrity {
                        reason: "attempt-origin-chain-has-interior-base",
                    });
                };
                if origin_attempt.id()? != origin {
                    return Err(CampaignRepositoryError::Integrity {
                        reason: "attempt-origin-chain-link-mismatch",
                    });
                }
                let reached = store.load_configuration_artifact(reached)?;
                account_origin_artifact(&reached, &mut origin_bytes, maximum_origin_bytes)?;
                let (source_stop, source_stop_bytes) = match descendant.continuation_input() {
                    Some(continuation_input) => {
                        let (stop, bytes) = resolve_continuation_source_stop(
                            store,
                            continuation_input,
                            &origin_attempt,
                            &reached,
                        )?;
                        account_origin_bytes(bytes, &mut origin_bytes, maximum_origin_bytes)?;
                        let bytes = u64::try_from(bytes).map_err(|_| {
                            CampaignRepositoryError::Integrity {
                                reason: "attempt-origin-artifact-byte-count-overflow",
                            }
                        })?;
                        (Some(stop), bytes)
                    }
                    None => (None, 0),
                };
                origins.push(ResolvedAttemptOrigin {
                    attempt: origin_attempt,
                    reached,
                    source_stop,
                    source_stop_bytes,
                });
                origin_attempt = descendant;
            }
            let mut origins = origins.into_iter();
            let first = origins.next().ok_or(CampaignRepositoryError::Integrity {
                reason: "attempt-origin-chain-has-no-boundary",
            })?;
            ResolvedAttemptStart::AfterAttempt {
                base: Box::new(base),
                origins: Box::new(ResolvedAttemptOrigins::new(first, origins.collect())),
            }
        }
    };

    let starting_configuration = match &start {
        ResolvedAttemptStart::Discover { configuration } => configuration,
        ResolvedAttemptStart::Branch { parent, .. } => parent,
        ResolvedAttemptStart::AfterAttempt { origins, .. } => origins.last().reached(),
    };
    if starting_configuration.scenario() != lineage.scenario()
        || starting_configuration.scenario_artifact() != lineage.scenario_content()
    {
        return Err(CampaignRepositoryError::Integrity {
            reason: "attempt-start-lineage-mismatch",
        });
    }
    if let ResolvedAttemptStart::Branch { selection, .. } = &start
        && selection.opportunity().scenario() != lineage.scenario()
    {
        return Err(CampaignRepositoryError::Integrity {
            reason: "attempt-opportunity-lineage-mismatch",
        });
    }
    if let ResolvedAttemptStart::AfterAttempt { base, origins } = &start {
        let base_selection = match base.as_ref() {
            ResolvedAttemptStart::Branch { selection, .. } => Some(selection),
            ResolvedAttemptStart::Discover { .. } => None,
            ResolvedAttemptStart::AfterAttempt { .. } => {
                return Err(CampaignRepositoryError::Integrity {
                    reason: "attempt-origin-chain-has-nested-base",
                });
            }
        };
        if base_selection
            .is_some_and(|selection| selection.opportunity().scenario() != lineage.scenario())
            || origins.iter().any(|origin| {
                origin.reached().scenario() != lineage.scenario()
                    || origin.reached().scenario_artifact() != lineage.scenario_content()
                    || origin.attempt().path() != attempt.path()
            })
        {
            return Err(CampaignRepositoryError::Integrity {
                reason: "attempt-origin-chain-lineage-mismatch",
            });
        }
    }

    Ok(AttemptExecutionInput {
        lineage,
        scenario,
        attempt,
        path,
        start,
    })
}

fn account_origin_artifact(
    artifact: &ConfigurationArtifact,
    total: &mut u64,
    limit: u64,
) -> Result<(), CampaignRepositoryError> {
    let payload_bytes = u64::try_from(artifact.payload().len()).map_err(|_| {
        CampaignRepositoryError::Integrity {
            reason: "attempt-origin-artifact-byte-count-overflow",
        }
    })?;
    // Decoded schedules and replay-plan prefixes are charged by the typed
    // Crucible adapter. This phase retains only canonical envelopes and keeps
    // headroom for one subsequent bounded artifact load.
    let bytes = payload_bytes
        .checked_add(SELECTED_ORIGIN_STRUCTURAL_BYTES)
        .ok_or(CampaignRepositoryError::Integrity {
            reason: "attempt-origin-artifact-byte-count-overflow",
        })?;
    *total = total
        .checked_add(bytes)
        .ok_or(CampaignRepositoryError::Integrity {
            reason: "attempt-origin-artifact-byte-count-overflow",
        })?;
    if *total > limit {
        return Err(CampaignRepositoryError::InvalidRequest {
            reason: "attempt-origin-artifacts-exceed-resource-limit",
        });
    }
    Ok(())
}

fn resolve_continuation_source_stop(
    store: &CampaignExecutorStore,
    continuation_input: &AttemptContinuationInput,
    source_attempt: &Attempt,
    reached: &ConfigurationArtifact,
) -> Result<(StopOutcome, usize), CampaignRepositoryError> {
    let observation = store.load_observation(continuation_input.source_observation())?;
    if observation.attempt() != source_attempt.id()? {
        return Err(CampaignRepositoryError::Integrity {
            reason: "attempt-continuation-source-observation-origin-mismatch",
        });
    }
    if observation.child_content() != reached.id()?
        || observation.child() != reached.configuration()
    {
        return Err(CampaignRepositoryError::Integrity {
            reason: "attempt-continuation-source-observation-reached-mismatch",
        });
    }
    if !observation.stop().reaches(source_attempt.stop()) {
        return Err(CampaignRepositoryError::Integrity {
            reason: "attempt-continuation-source-observation-stop-mismatch",
        });
    }

    let bytes = observation.canonical_bytes().len();
    Ok((observation.stop().clone(), bytes))
}

fn account_origin_bytes(
    encoded_bytes: usize,
    total: &mut u64,
    limit: u64,
) -> Result<(), CampaignRepositoryError> {
    let bytes = u64::try_from(encoded_bytes)
        .ok()
        .and_then(|bytes| bytes.checked_add(SELECTED_ORIGIN_STRUCTURAL_BYTES))
        .ok_or(CampaignRepositoryError::Integrity {
            reason: "attempt-origin-artifact-byte-count-overflow",
        })?;
    *total = total
        .checked_add(bytes)
        .ok_or(CampaignRepositoryError::Integrity {
            reason: "attempt-origin-artifact-byte-count-overflow",
        })?;
    if *total > limit {
        return Err(CampaignRepositoryError::InvalidRequest {
            reason: "attempt-origin-artifacts-exceed-resource-limit",
        });
    }
    Ok(())
}
