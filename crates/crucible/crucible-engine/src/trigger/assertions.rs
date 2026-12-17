//! Assertion outcomes, replay, offline checking, evaluation, and lifecycle state.

use super::*;

mod evaluator;
mod offline;
mod state_machine;

pub use evaluator::*;
pub use offline::*;
pub(in crate::trigger) use state_machine::*;

/// Terminal kind for one host-side assertion outcome.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub enum HostAssertionOutcomeKind {
    /// The assertion completed with its safety-style obligation intact.
    Passed,
    /// The assertion discharged an existential or liveness obligation.
    Satisfied,
    /// The assertion failed and contributes to the run verdict.
    Violated,
    /// The assertion produced a non-failing diagnostic outcome.
    Warning,
    /// The assertion had no evaluation point in its declared scope.
    NeverEvaluated,
    /// The assertion's trigger never fired during the run.
    NeverTriggered,
    /// A warn-disposition reachability marker was never reached.
    NeverReachedWarn,
    /// A fail-disposition reachability marker was never reached.
    NeverReachedFail,
}

/// Assertion quantifier or marker flavor attached to outcomes and violations.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub enum AssertionQuantifierKind {
    /// Host-side invariant over every evaluated point.
    Always,
    /// Host-side existential over the whole run.
    Sometimes,
    /// Host-side deadline-bound liveness assertion.
    Eventually,
    /// Host-side terminal quiescence assertion.
    AfterQuiescence,
    /// Host-side reachability or unreachability assertion.
    Reachable,
    /// Guest-side invariant marker.
    GuestAlways,
    /// Guest-side existential marker.
    GuestSometimes,
    /// Guest-side reachability marker.
    GuestReachable,
    /// Guest-side unreachability marker.
    GuestUnreachable,
}

/// Lifecycle state of one declared property during deterministic evaluation.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub enum PropertyLifecycleState {
    /// The property is registered but has not yet been evaluated.
    Declared,
    /// The property has been evaluated without a broken obligation.
    Passing,
    /// The property discharged an existential or liveness obligation.
    Satisfied,
    /// The property has an open failing-in-progress obligation.
    Failing,
    /// The property reached a terminal failing state.
    Violated,
}

/// Current lifecycle state for one assertion in the unified outcome engine.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct HostAssertionLifecycle {
    /// Assertion whose lifecycle state is reported.
    pub assertion: AssertionId,
    /// Current deterministic lifecycle state.
    pub state: PropertyLifecycleState,
}

/// Terminal result for one host-side assertion.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct HostAssertionOutcome {
    /// Assertion that produced the outcome.
    pub assertion: AssertionId,
    /// Assertion quantifier or guest marker flavor that produced the outcome.
    pub quantifier: AssertionQuantifierKind,
    /// Deterministic virtual time where the outcome was recorded.
    pub at: VirtualTime,
    /// Terminal outcome kind.
    pub kind: HostAssertionOutcomeKind,
    /// Terminal lifecycle state.
    pub lifecycle: PropertyLifecycleState,
    /// Human-readable assertion message from the properties bundle.
    pub message: String,
    /// Stable assertion-layer reason.
    pub reason: String,
    evidence: Option<HostAssertionViolationEvidence>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub(super) struct HostAssertionViolationEvidence {
    pub(super) at_icount: Option<Icount>,
    pub(super) node: Option<NodeId>,
    pub(super) observed: String,
}

/// Deterministic violation record derived from the retained event log.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct HostAssertionViolation {
    /// Assertion that failed.
    pub assertion: AssertionId,
    /// Author-facing assertion message.
    pub message: String,
    /// Assertion quantifier or guest marker flavor that failed.
    pub quantifier: AssertionQuantifierKind,
    /// Catalog event kind for the event-log site that produced the violation.
    pub event_kind: String,
    /// Exact guest instruction count when the site is icount-stamped.
    pub at_icount: Option<Icount>,
    /// Exact virtual-time site where the violation was attributed.
    pub at_virtual_time: VirtualTime,
    /// Node-local site owner when the deterministic log identifies one.
    pub node: Option<NodeId>,
    /// Expected-vs-observed detail drawn from assertion outcome and observed state.
    pub detail: String,
    /// Content-addressed reproduction artifact for this run.
    pub reproduction_artifact: ContentHash,
}

/// Assertion event log produced while replaying one reproduction artifact.
///
/// This value binds the retained assertion log to the reduction-oracle replay of
/// the same self-contained `(seed, scenario, schedule)` artifact. Callers cannot
/// construct it from raw fields; they must reduce a [`ReproductionArtifact`] and
/// supply the assertion log emitted by that replay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssertionViolationArtifactReplay {
    replay: ReproductionReplay,
    assertion_log: RecordedAssertionLog,
}

impl AssertionViolationArtifactReplay {
    /// Binds `assertion_log` to a replay of `artifact`.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError`] if the artifact's embedded scenario and schedule
    /// cannot be reduced by the replay oracle.
    pub fn from_artifact(
        artifact: &ReproductionArtifact,
        assertion_log: RecordedAssertionLog,
    ) -> Result<Self, EngineError> {
        Ok(Self {
            replay: artifact.replay()?,
            assertion_log,
        })
    }

    /// Returns the reduction-oracle replay that produced this assertion log.
    #[must_use]
    pub fn replay(&self) -> &ReproductionReplay {
        &self.replay
    }

    /// Returns the retained assertion log emitted by the artifact replay.
    #[must_use]
    pub fn assertion_log(&self) -> &RecordedAssertionLog {
        &self.assertion_log
    }
}

/// Bisection handoff requested for a non-reproduced assertion violation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssertionViolationBisectionRequest {
    /// Self-contained reproduction artifact whose replay diverged.
    pub artifact: ContentHash,
    /// Last event-log prefix length known to be identical.
    pub last_matching_event_prefix_len: usize,
    /// First event-log prefix length known to differ, or the terminal prefix for
    /// report-only divergences where event logs match but assertion reports do not.
    pub first_different_event_prefix_len: usize,
    /// Number of decisions in the replayed artifact schedule.
    pub schedule_decision_count: usize,
    /// First differing schedule-decision prefix length, when the logs expose one.
    pub first_different_decision_prefix_len: Option<usize>,
    /// First differing causal event-log entry reported to `gate:divergence-bisect`.
    pub first_different_causal_entry: Option<EventLogCausalDivergencePoint>,
    /// Stable reason for invoking `gate:divergence-bisect`.
    pub reason: &'static str,
}

/// Successful replay check for a violation-bearing assertion report.
///
/// The `expected` and `reproduced` reports have all violation artifact links
/// rebound to [`Self::artifact`], not to the retained-log trace hash used while
/// a live run is still being folded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssertionViolationReplayReport {
    /// Self-contained `(seed, scenario, schedule)` artifact that was replayed.
    pub artifact: ContentHash,
    /// Result of replaying the artifact through the reduction oracle.
    pub replay: ReproductionReplay,
    /// Assertion report produced from the originally recorded deterministic log.
    pub expected: HostAssertionReport,
    /// Assertion report produced from the replayed deterministic log.
    pub reproduced: HostAssertionReport,
}

/// Localized mismatch between a recorded assertion violation and its replay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssertionViolationDivergence {
    /// Self-contained reproduction artifact whose replay diverged.
    pub artifact: ContentHash,
    /// First deterministic event-log prefix length whose replay no longer matches.
    pub first_different_prefix_len: usize,
    /// Icount associated with the first differing event or violation, when known.
    pub first_different_icount: Option<Icount>,
    /// First differing causal event-log entry, when the event log differs.
    pub first_different_causal_entry: Option<EventLogCausalDivergencePoint>,
    /// Recorded event-log entry at the first differing prefix position.
    pub expected_event: Option<SchedulerEventLogEntry>,
    /// Replayed event-log entry at the first differing prefix position.
    pub reproduced_event: Option<SchedulerEventLogEntry>,
    /// Recorded violation at the first differing violation slot.
    pub expected_violation: Option<HostAssertionViolation>,
    /// Replayed violation at the first differing violation slot.
    pub reproduced_violation: Option<HostAssertionViolation>,
    /// Required `gate:divergence-bisect` handoff for this non-reproduction.
    pub bisection: AssertionViolationBisectionRequest,
}

/// Error returned when assertion violation reproduction fails.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AssertionViolationReplayError {
    /// The artifact's embedded scenario and schedule could not be reduced.
    ArtifactReplay {
        /// Artifact whose reduction failed.
        artifact: ContentHash,
        /// Stable error text from the reduction oracle.
        reason: String,
    },
    /// Replay evidence was reduced from a different artifact tuple.
    ReplayArtifactMismatch {
        /// Artifact replay expected from the checked reproduction artifact.
        expected: Box<ReproductionReplay>,
        /// Artifact replay supplied with the reproduced assertion log.
        reproduced: Box<ReproductionReplay>,
    },
    /// The original retained log did not contain an assertion violation.
    MissingRecordedViolation {
        /// Artifact checked for a violation reproduction.
        artifact: ContentHash,
    },
    /// The original retained log could not be assertion-checked.
    RecordedAssertionCheck(OfflineAssertionCheckError),
    /// The replayed retained log could not be assertion-checked.
    ReproducedAssertionCheck(OfflineAssertionCheckError),
    /// The replay completed but did not reproduce the same violation report.
    Divergence {
        /// Localized assertion-replay divergence.
        divergence: Box<AssertionViolationDivergence>,
    },
}

impl fmt::Display for AssertionViolationReplayError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ArtifactReplay { reason, .. } => {
                write!(
                    formatter,
                    "assertion violation artifact replay failed: {reason}"
                )
            }
            Self::ReplayArtifactMismatch {
                expected,
                reproduced,
            } => write!(
                formatter,
                "assertion violation replay artifact mismatch: expected state {} reproduced state {}",
                expected.state.to_hex(),
                reproduced.state.to_hex()
            ),
            Self::MissingRecordedViolation { .. } => {
                write!(
                    formatter,
                    "recorded assertion log did not contain a violation"
                )
            }
            Self::RecordedAssertionCheck(error) => {
                write!(
                    formatter,
                    "recorded assertion log could not be checked: {error}"
                )
            }
            Self::ReproducedAssertionCheck(error) => {
                write!(
                    formatter,
                    "reproduced assertion log could not be checked: {error}"
                )
            }
            Self::Divergence { divergence } => write!(
                formatter,
                "assertion violation replay diverged at prefix {}",
                divergence.first_different_prefix_len
            ),
        }
    }
}

impl Error for AssertionViolationReplayError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::RecordedAssertionCheck(error) | Self::ReproducedAssertionCheck(error) => {
                Some(error)
            }
            Self::ArtifactReplay { .. }
            | Self::ReplayArtifactMismatch { .. }
            | Self::MissingRecordedViolation { .. }
            | Self::Divergence { .. } => None,
        }
    }
}

/// Final host-side assertion report for one run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostAssertionReport {
    outcomes: Vec<HostAssertionOutcome>,
    violations: Vec<HostAssertionViolation>,
    proximities: Vec<HostAssertionProximity>,
    verdict: AssertionRunVerdict,
}

impl HostAssertionReport {
    /// Returns terminal assertion outcomes in canonical assertion order.
    #[must_use]
    pub fn outcomes(&self) -> &[HostAssertionOutcome] {
        &self.outcomes
    }

    /// Returns deterministic violation records in canonical assertion order.
    #[must_use]
    pub fn violations(&self) -> &[HostAssertionViolation] {
        &self.violations
    }

    /// Returns steering-only assertion proximity projections in canonical order.
    ///
    /// These distances are pure projections of the retained event log. They do
    /// not contribute to assertion outcomes, run verdicts, or reproduction
    /// fingerprints.
    #[must_use]
    pub fn proximities(&self) -> &[HostAssertionProximity] {
        &self.proximities
    }

    /// Converts every steering proximity entry into its canonical observational
    /// [`ObservableEvent`] payload for event-log retention.
    #[must_use]
    pub fn proximity_observable_events(&self) -> Vec<ObservableEvent> {
        self.proximities
            .iter()
            .map(|proximity| {
                ObservableEvent::assertion_proximity(
                    proximity.at,
                    proximity.assertion.clone(),
                    proximity.quantifier,
                    proximity.distance,
                    None,
                )
            })
            .collect()
    }

    /// Returns the assertion-layer pass/fail verdict.
    #[must_use]
    pub fn verdict(&self) -> &AssertionRunVerdict {
        &self.verdict
    }
}

/// Steering-only distance-to-satisfaction for one unsatisfied assertion.
///
/// A proximity record is produced only for unsatisfied liveness/existential
/// properties whose predicates have a useful guidance signal: unsatisfied
/// `Sometimes`, armed-but-undischarged `Eventually`, and expected-reachable
/// properties that were never reached. The distance is the minimum value observed
/// along the checked event-log trajectory.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct HostAssertionProximity {
    /// Assertion whose predicate produced this distance.
    pub assertion: AssertionId,
    /// Assertion quantifier that owns the steering obligation.
    pub quantifier: AssertionQuantifierKind,
    /// Non-negative structural distance; zero means the predicate was satisfied.
    pub distance: u128,
    /// Evaluation time where the minimum distance was observed.
    pub at: VirtualTime,
    /// Event-log prefix that produced the minimum distance.
    pub event_log_offset: EventLogOffset,
}

/// Replays an assertion violation artifact and verifies bit-identical violations.
///
/// `reproduced` is the execution-layer bridge: it carries the deterministic
/// assertion event log emitted by replaying `artifact`, plus the reduction-oracle
/// replay that proves the same embedded scenario and schedule were reduced. This
/// function verifies the artifact with the reduction oracle, re-grades the
/// original and reproduced logs against the scenario's embedded properties, and
/// treats any event-log or assertion-report mismatch as a localized divergence.
///
/// # Errors
///
/// Returns [`AssertionViolationReplayError`] when artifact reduction fails, the
/// reproduced log was not reduced from the same artifact tuple, the recorded log
/// contains no violation, either retained assertion log is invalid, or the replay
/// does not reproduce the same assertion report.
pub fn check_assertion_violation_reproduction(
    artifact: &ReproductionArtifact,
    recorded_log: &RecordedAssertionLog,
    reproduced: &AssertionViolationArtifactReplay,
) -> Result<AssertionViolationReplayReport, AssertionViolationReplayError> {
    let mut expected_oracle = BlackBoxHostOracle;
    let mut reproduced_oracle = BlackBoxHostOracle;
    check_assertion_violation_reproduction_with_oracles(
        artifact,
        recorded_log,
        reproduced,
        &mut expected_oracle,
        &mut reproduced_oracle,
    )
}

/// Replays an assertion violation artifact with caller-supplied host oracles.
///
/// This is the offset-preserving variant for linted named host predicates. The
/// supplied oracles grade the recorded and reproduced retained logs respectively;
/// both logs must carry exact segment offsets for every observed prefix the
/// oracle can inspect.
///
/// # Errors
///
/// Returns [`AssertionViolationReplayError`] when artifact reduction fails, the
/// reproduced log was not reduced from the same artifact tuple, the recorded log
/// contains no violation, either retained assertion log is invalid for its oracle,
/// or the replay does not reproduce the same assertion report.
pub fn check_assertion_violation_reproduction_with_oracles<ExpectedOracle, ReproducedOracle>(
    artifact: &ReproductionArtifact,
    recorded_log: &RecordedAssertionLog,
    reproduced: &AssertionViolationArtifactReplay,
    expected_oracle: &mut ExpectedOracle,
    reproduced_oracle: &mut ReproducedOracle,
) -> Result<AssertionViolationReplayReport, AssertionViolationReplayError>
where
    ExpectedOracle: HostAssertionOracle + ?Sized,
    ReproducedOracle: HostAssertionOracle + ?Sized,
{
    let artifact_id = artifact.id();
    let replay =
        artifact
            .replay()
            .map_err(|source| AssertionViolationReplayError::ArtifactReplay {
                artifact: artifact_id,
                reason: engine_error_message(&source),
            })?;
    if reproduced.replay() != &replay {
        return Err(AssertionViolationReplayError::ReplayArtifactMismatch {
            expected: Box::new(replay),
            reproduced: Box::new(reproduced.replay().clone()),
        });
    }
    let properties = artifact.scenario_form().properties();
    let world = artifact.scenario_form().world();
    let expected = assertion_replay_report_for_log_with_oracle(
        artifact_id,
        properties,
        world,
        recorded_log,
        expected_oracle,
    )
    .map_err(AssertionViolationReplayError::RecordedAssertionCheck)?;
    if expected.violations().is_empty() {
        return Err(AssertionViolationReplayError::MissingRecordedViolation {
            artifact: artifact_id,
        });
    }

    let reproduced_log = reproduced.assertion_log();
    let reproduced = assertion_replay_report_for_log_with_oracle(
        artifact_id,
        properties,
        world,
        reproduced_log,
        reproduced_oracle,
    )
    .map_err(AssertionViolationReplayError::ReproducedAssertionCheck)?;

    let event_logs_differ =
        !event_log_causal_projections_match(recorded_log.entries(), reproduced_log.entries());
    if event_logs_differ || expected != reproduced {
        return Err(AssertionViolationReplayError::Divergence {
            divergence: Box::new(assertion_violation_replay_divergence(
                ReplayDivergenceInput {
                    artifact: artifact_id,
                    schedule: artifact.schedule(),
                    properties,
                    world,
                    expected_log: recorded_log,
                    reproduced_log,
                    expected_report: &expected,
                    reproduced_report: &reproduced,
                },
            )),
        });
    }

    Ok(AssertionViolationReplayReport {
        artifact: artifact_id,
        replay,
        expected,
        reproduced,
    })
}

pub(super) fn property_quantifier_kind(property: &Property) -> AssertionQuantifierKind {
    match property {
        Property::Always { .. } => AssertionQuantifierKind::Always,
        Property::Sometimes { .. } => AssertionQuantifierKind::Sometimes,
        Property::Eventually { .. } => AssertionQuantifierKind::Eventually,
        Property::AfterQuiescence { .. } => AssertionQuantifierKind::AfterQuiescence,
        Property::Reachable { .. } => AssertionQuantifierKind::Reachable,
    }
}

pub(super) fn guest_assertion_quantifier_kind(kind: GuestAssertionKind) -> AssertionQuantifierKind {
    match kind {
        GuestAssertionKind::Always => AssertionQuantifierKind::GuestAlways,
        GuestAssertionKind::Sometimes => AssertionQuantifierKind::GuestSometimes,
        GuestAssertionKind::Reachable => AssertionQuantifierKind::GuestReachable,
        GuestAssertionKind::Unreachable => AssertionQuantifierKind::GuestUnreachable,
    }
}

pub(super) fn host_assertion_violations_from_outcomes(
    outcomes: &[HostAssertionOutcome],
    prefix: &ConditionEventLogPrefix,
    reproduction_artifact: ContentHash,
) -> Vec<HostAssertionViolation> {
    let mut violations = outcomes
        .iter()
        .filter(|outcome| host_assertion_outcome_fails_run(outcome.kind))
        .map(|outcome| {
            let evidence = outcome
                .evidence
                .clone()
                .unwrap_or_else(|| outcome_point_evidence(prefix, outcome));
            HostAssertionViolation {
                assertion: outcome.assertion.clone(),
                message: outcome.message.clone(),
                quantifier: outcome.quantifier,
                event_kind: String::from("assertion_state_changed"),
                at_icount: evidence.at_icount,
                at_virtual_time: outcome.at,
                node: evidence.node.clone(),
                detail: violation_detail(outcome, &evidence),
                reproduction_artifact,
            }
        })
        .collect::<Vec<_>>();
    violations.sort_by(|left, right| {
        left.assertion
            .cmp(&right.assertion)
            .then_with(|| left.quantifier.cmp(&right.quantifier))
            .then_with(|| left.event_kind.cmp(&right.event_kind))
            .then_with(|| left.at_virtual_time.cmp(&right.at_virtual_time))
            .then_with(|| left.node.cmp(&right.node))
            .then_with(|| left.detail.cmp(&right.detail))
            .then_with(|| left.reproduction_artifact.cmp(&right.reproduction_artifact))
    });
    violations
}

pub(super) fn assertion_replay_report_for_log_with_oracle<O>(
    artifact: ContentHash,
    properties: &Properties,
    world: &World,
    recorded_log: &RecordedAssertionLog,
    oracle: &mut O,
) -> Result<HostAssertionReport, OfflineAssertionCheckError>
where
    O: HostAssertionOracle + ?Sized,
{
    let report = OfflineAssertionChecker::new()
        .with_world_white_box_policies(world)
        .check_run_with_oracle(properties, recorded_log, oracle)?;
    Ok(host_assertion_report_with_reproduction_artifact(
        report, artifact,
    ))
}

pub(super) fn host_assertion_report_with_reproduction_artifact(
    mut report: HostAssertionReport,
    artifact: ContentHash,
) -> HostAssertionReport {
    for violation in &mut report.violations {
        violation.reproduction_artifact = artifact;
    }
    report
}

pub(super) struct ReplayDivergenceInput<'a> {
    pub(super) artifact: ContentHash,
    pub(super) schedule: &'a Schedule,
    pub(super) properties: &'a Properties,
    pub(super) world: &'a World,
    pub(super) expected_log: &'a RecordedAssertionLog,
    pub(super) reproduced_log: &'a RecordedAssertionLog,
    pub(super) expected_report: &'a HostAssertionReport,
    pub(super) reproduced_report: &'a HostAssertionReport,
}

pub(super) fn assertion_violation_replay_divergence(
    input: ReplayDivergenceInput<'_>,
) -> AssertionViolationDivergence {
    let ReplayDivergenceInput {
        artifact,
        schedule,
        properties,
        world,
        expected_log,
        reproduced_log,
        expected_report,
        reproduced_report,
    } = input;
    let event_log_comparison =
        compare_event_log_determinism(expected_log.entries(), reproduced_log.entries());
    let event_logs_differ = !event_log_comparison.passes();
    let event_mismatch = event_log_comparison.mismatch().cloned();
    let first_different_causal_entry = event_mismatch
        .as_ref()
        .and_then(|mismatch| mismatch.first_location().cloned());
    let event_prefix = if event_logs_differ {
        first_different_assertion_replay_prefix(expected_log, reproduced_log)
    } else {
        CausalEventLogPrefixDivergence::terminal(expected_log, reproduced_log)
    };
    let bisection = AssertionViolationBisectionRequest {
        artifact,
        last_matching_event_prefix_len: event_prefix.expected_last_matching_event_prefix_len,
        first_different_event_prefix_len: event_prefix.expected_first_different_event_prefix_len,
        schedule_decision_count: schedule.len(),
        first_different_decision_prefix_len: first_different_decision_prefix_len(
            expected_log,
            reproduced_log,
        ),
        first_different_causal_entry: first_different_causal_entry.clone(),
        reason: "assertion violation did not reproduce bit-identically",
    };
    let expected_prefix_report = assertion_replay_report_for_prefix(
        artifact,
        properties,
        world,
        expected_log,
        event_prefix.expected_first_different_event_prefix_len,
    )
    .unwrap_or_else(|_| expected_report.clone());
    let reproduced_prefix_report = assertion_replay_report_for_prefix(
        artifact,
        properties,
        world,
        reproduced_log,
        event_prefix.reproduced_first_different_event_prefix_len,
    )
    .unwrap_or_else(|_| reproduced_report.clone());
    let (expected_violation, reproduced_violation) = first_differing_violation(
        expected_prefix_report.violations(),
        reproduced_prefix_report.violations(),
    )
    .unwrap_or_else(|| {
        first_differing_violation(expected_report.violations(), reproduced_report.violations())
            .unwrap_or((None, None))
    });
    let expected_event = event_mismatch
        .as_ref()
        .and_then(|mismatch| mismatch.expected_raw_index)
        .and_then(|raw_index| expected_log.entries().get(raw_index))
        .cloned();
    let reproduced_event = event_mismatch
        .as_ref()
        .and_then(|mismatch| mismatch.reproduced_raw_index)
        .and_then(|raw_index| reproduced_log.entries().get(raw_index))
        .cloned();
    let first_different_icount = first_different_causal_entry
        .as_ref()
        .and_then(|entry| entry.at.retired)
        .or_else(|| {
            expected_violation
                .as_ref()
                .and_then(|violation| violation.at_icount)
        })
        .or_else(|| {
            reproduced_violation
                .as_ref()
                .and_then(|violation| violation.at_icount)
        });

    AssertionViolationDivergence {
        artifact,
        first_different_prefix_len: event_prefix.expected_first_different_event_prefix_len,
        first_different_icount,
        first_different_causal_entry,
        expected_event,
        reproduced_event,
        expected_violation,
        reproduced_violation,
        bisection,
    }
}
