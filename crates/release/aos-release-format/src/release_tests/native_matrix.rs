//! Native adapter qualification matrix schemas and data types.
//!
//! Defines the immutable matrix specification, cohort custody records,
//! execution environment identity, per-cell observations, and production
//! postcondition probes evaluated for the `ability-native-adapter-matrix`
//! qualification requirement.

use std::collections::BTreeMap;

use aos_module_format::OptionType;
use aos_module_format::graph::Lifetime;
use serde::{Deserialize, Serialize};

use crate::digest::Sha256Digest;
use crate::platform::Platform;

use super::CheckResult;

/// Stable requirement identity for the closed native adapter matrix.
pub const NATIVE_ADAPTER_MATRIX_REQUIREMENT: &str = "ability-native-adapter-matrix";

/// Canonical schema for an immutable native adapter matrix specification.
pub const NATIVE_ADAPTER_MATRIX_SPEC: &str = "aos.qualification.native-operation-matrix-spec";

/// Canonical schema for the exact production applicability partition.
pub const NATIVE_ADAPTER_MATRIX_APPLICABILITY: &str =
    "aos.qualification.native-operation-matrix-applicability";

/// Canonical schema for observed native adapter matrix results.
pub const NATIVE_ADAPTER_MATRIX_OBSERVATION_V1: &str =
    "aos.release.native-adapter-matrix-observation/v1";

pub(super) const NATIVE_ADAPTER_MATRIX_SCHEMA: &str = "aos.qualification.native-operation-matrix";
pub(super) const NATIVE_ADAPTER_SURFACE: &str =
    "aos.qualification.native-operation-matrix-surface";
pub(super) const NATIVE_ADAPTER_POSTCONDITION_PROBE_V1: &str =
    "aos.release.native-adapter-postcondition-probe/v1";
pub(super) const NATIVE_ADAPTER_CELL_COHORT_SUBJECT_V1: &str =
    "aos.release.native-adapter-cell-cohort-subject/v1";

/// Canonical schema for a typed native adapter matrix execution environment.
pub const NATIVE_ADAPTER_MATRIX_ENVIRONMENT_V1: &str =
    "aos.release.native-adapter-matrix-environment/v1";

/// Stable acceptance-check name for the native adapter matrix case.
pub const NATIVE_ADAPTER_MATRIX_CHECK: &str = "native-adapter-matrix";

pub(super) const NATIVE_ADAPTER_MATRIX_MAX_ADAPTERS: usize = 128;
pub(super) const NATIVE_ADAPTER_MATRIX_MAX_SCENARIOS: usize = 256;
pub(super) const NATIVE_ADAPTER_MATRIX_MAX_CELLS: usize = 1_048_576;
pub(super) const NATIVE_ADAPTER_MAX_PROBE_FACTS: usize = 32;
pub(super) const NATIVE_ADAPTER_MAX_PROBE_BYTES: usize = 64 * 1024;

/// Identifies one operation in the merged native ability declarations.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeOperationIdentity {
    /// Names the ability owning the operation.
    pub ability: String,
    /// Names the operation within that ability.
    pub name: String,
}

/// Retains the actual native input and result option types.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeOperationDeclaration {
    /// Names the ability owning the operation.
    pub ability: String,
    /// Names the operation within that ability.
    pub name: String,
    /// Projects the operation's merged argument options.
    pub input_type: OptionType,
    /// Projects the operation's merged result options.
    pub result_type: OptionType,
}

/// Selects one terminal native handler protocol command.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum NativeOperationAction {
    /// Establishes or updates the exact requested state.
    Apply,
    /// Releases state owned by the exact retained invocation.
    Remove,
}

impl NativeOperationAction {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Apply => "apply",
            Self::Remove => "remove",
        }
    }
}

/// Retains the exact executable selected by native handler evaluation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum NativeOperationHandler {
    /// Dispatches a source-built executable in one retained artifact.
    Process {
        /// Names the immutable artifact containing the executable.
        artifact: String,
        /// Names the exact executable inside that artifact.
        executable: String,
    },
}

/// Records one configured native effect without exposing its argument values.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeOperationEffect {
    /// Contains the logical identity hash used by the checked graph.
    pub id: String,
    /// Retains the installation scope, owner, and operation instance identity.
    pub identity: Vec<String>,
    /// Binds the checked desired value and handler interpretation.
    pub revision: String,
    /// Preserves the configured reuse and teardown lifetime.
    pub lifetime: Lifetime,
    /// Names the checked prerequisites of the configured effect.
    pub dependencies: Vec<String>,
}

/// Records concrete effect lifetimes and explicit backend state-format evidence.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeOperationStateContract {
    /// Lists the configured effect lifetimes in canonical order.
    pub resource_lifetimes: Vec<Lifetime>,
    /// Names an authenticated backend state format when one is explicitly known.
    pub state_format: Option<Sha256Digest>,
}

/// Binds a merged operation to its selected native handler and configured effects.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeAdapterSurfaceAdapter {
    /// Names this exact operation and selected handler group.
    pub adapter: String,
    /// Records scenario families that this subject must qualify.
    pub conformance_families: Vec<String>,
    /// Retains the merged native operation declaration.
    pub operation: NativeOperationDeclaration,
    /// Retains the selected executable artifact and path.
    pub handler: NativeOperationHandler,
    /// Lists configured effects in logical identity hash order.
    pub effects: Vec<NativeOperationEffect>,
    /// Lists the native handler commands covered by this subject.
    pub actions: Vec<NativeOperationAction>,
    /// Retains the native installation scope containing these effects.
    pub scope: Vec<String>,
    /// Records concrete lifetimes and explicit backend state-format evidence.
    pub state_contract: NativeOperationStateContract,
}

/// One failure, recovery, or lifecycle scenario expanded across native actions.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeAdapterSurfaceScenario {
    /// Configured lifetime and state-format predicates that select applicable cells.
    pub applicability: NativeAdapterScenarioApplicability,
    /// Failure, recovery, or lifecycle boundary exercised by the scenario.
    pub boundary: String,
    /// Required candidate state.
    pub candidate: String,
    /// Declares how the executor derives the expected terminal disposition.
    pub disposition: NativeAdapterDispositionPolicy,
    /// Injected or naturally observed failure classification.
    pub failure: String,
    /// Conformance family that selects this scenario for an implementation.
    pub family: String,
    /// Stable scenario identity used as the final cell-id component.
    pub id: String,
    /// Ordered acceptance conditions and their evidence record kinds.
    pub postconditions: Vec<NativeAdapterPostconditionPolicy>,
    /// Required predecessor state.
    pub predecessor: String,
}

/// Declares the configured lifetimes and state-format evidence required by a scenario.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeAdapterScenarioApplicability {
    /// Native actions supported by this scenario; an empty list permits both.
    pub required_actions: Vec<NativeOperationAction>,
    /// Effect lifetimes that must occur in the selected native operation group.
    pub required_resource_lifetimes: Vec<Lifetime>,
    /// Whether the implementation must authenticate a state-format descriptor.
    pub requires_state_format: bool,
}

/// Selects how a scenario's expected terminal disposition is obtained.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum NativeAdapterDispositionPolicy {
    /// Requires one exact policy-authored disposition.
    Exact {
        /// Names the exact terminal disposition.
        value: String,
    },
    /// Selects one of two policy-authored results from the checked cancel route.
    CancellationRoute {
        /// Required disposition when the checked operation supports cancellation.
        supported: String,
        /// Required disposition when the checked operation has no cancel route.
        unsupported: String,
    },
}

/// One implementation-independent acceptance condition selected by scenario policy.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeAdapterPostconditionPolicy {
    /// Evidence record kind expected from an executable qualification cohort.
    pub evidence_kind: String,
    /// Stable acceptance-condition name exposed in matrix observations.
    pub name: String,
}

/// Complete typed preimage from which a native adapter matrix is expanded.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeAdapterSurfaceSpec {
    /// Sorted exact adapters covered by the matrix.
    pub adapters: Vec<NativeAdapterSurfaceAdapter>,
    /// Closed registry of conformance families used by the scenario policy.
    pub families: Vec<String>,
    /// Exact identity dimensions that invalidate retained observations.
    pub invalidation_dimensions: Vec<String>,
    /// Matrix semantics used to expand this surface.
    pub matrix_schema: String,
    /// Ordered exact scenarios expanded across every native action.
    pub scenarios: Vec<NativeAdapterSurfaceScenario>,
    /// Exact native adapter surface schema.
    pub schema: String,
}

/// Selects one scenario without conflating identical names in different families.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeOperationScenarioIdentity {
    /// Names the policy family containing this scenario.
    pub family: String,
    /// Names the exact scenario within that family.
    pub id: String,
}

/// Immutable semantics of one native adapter qualification cell.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeAdapterCellSpec {
    /// Globally unique cell identity.
    pub id: String,
    /// Matrix semantics used to construct the cell.
    pub matrix_schema: String,
    /// Native adapter implementation identity.
    pub adapter: String,
    /// Identifies the merged native operation selected for this cell.
    pub operation: NativeOperationIdentity,
    /// Selects the actual native handler command exercised by the cell.
    pub action: NativeOperationAction,
    /// Selects the exact policy scenario and its conformance family.
    pub scenario: NativeOperationScenarioIdentity,
    /// Native execution scope containing the effect.
    pub scope: Vec<String>,
    /// Failure, recovery, or lifecycle boundary exercised by the cell.
    pub boundary: String,
    /// Injected or naturally observed failure classification.
    pub failure: String,
    /// Required predecessor state.
    pub predecessor: String,
    /// Required candidate state.
    pub candidate: String,
    /// Declares how the executor derives the expected terminal disposition.
    pub disposition: NativeAdapterDispositionPolicy,
    /// Lifetime and state-format predicates copied from the selected scenario.
    pub applicability: NativeAdapterScenarioApplicability,
    /// Ordered acceptance conditions that determine the cell result.
    pub postconditions: Vec<String>,
    /// Maps each acceptance condition to its policy-selected evidence kind.
    pub postcondition_kinds: BTreeMap<String, String>,
    /// Exact identity changes that invalidate this observation.
    pub invalidated_by: Vec<String>,
}

/// One matrix cell excluded by its configured lifetime or state-format constraints.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeAdapterInapplicableCell {
    /// Exact cell identity from the complete Cartesian matrix.
    pub cell_id: String,
    /// Stable lifetime or state-format reason for the exclusion.
    pub reason: String,
}

/// Fail-closed partition of complete matrix cells by production applicability.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeAdapterMatrixApplicability {
    /// Exact applicability schema.
    pub schema: String,
    /// Ordered exact cells that require production VM evidence.
    pub applicable_cell_ids: Vec<String>,
    /// Ordered exact cells whose native operation facts make the scenario inapplicable.
    pub inapplicable_cells: Vec<NativeAdapterInapplicableCell>,
}

/// Complete immutable native adapter matrix committed by release policy.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeAdapterMatrixSpec {
    /// Ordered semantic operations selected from the authenticated candidate graph.
    ///
    /// Composition operations select their terminal descendants. Graph custody
    /// validators check that expansion; this document retains its exact policy.
    pub required_operations: Vec<NativeOperationIdentity>,
    /// Exact matrix specification schema.
    pub schema: String,
    /// Full closed surface preimage selected by the Nix policy evaluator.
    pub surface: NativeAdapterSurfaceSpec,
    /// Ordered complete cell specifications.
    pub cells: Vec<NativeAdapterCellSpec>,
    /// Exact partition that identifies production-applicable cells.
    pub applicability: NativeAdapterMatrixApplicability,
}

/// Source role of a case-selected immutable evaluation.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum NativeEvaluationRole {
    /// The evaluation captured from the signed candidate image baseline.
    CandidateBaseline,
    /// A locked evaluation derived from the baseline and case-owned sources.
    Scenario,
}

/// Exact immutable evaluation and ordered scenario source custody.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeSelectedEvaluation {
    /// Distinguishes boot baseline custody from a case-authored scenario.
    pub role: NativeEvaluationRole,
    /// Names the retained immutable deployment bundle.
    pub locator: String,
    /// Retains ordered immutable scenario module locators, excluding baseline sources.
    pub scenario_sources: Vec<String>,
}

/// Closed independently evaluated operation cohort selected by release policy.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeOperationCohortSpec {
    /// Names the cohort independently of its cell identities.
    pub id: String,
    /// Retains the complete candidate-specific operation matrix.
    pub matrix_spec: NativeAdapterMatrixSpec,
    /// Commits the exact baseline or scenario source evaluation.
    pub selected_evaluation: NativeSelectedEvaluation,
    /// Commits the admitted fixture baseline applied before the selected flight.
    pub adoption_evaluation: NativeSelectedEvaluation,
}

/// Authored semantic coverage over independently admitted native cohorts.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeOperationQualificationSpec {
    /// Identifies the native operation qualification specification.
    pub schema: String,
    /// Lists the semantic operations that must be covered by checked cohorts.
    pub required_operations: Vec<NativeOperationIdentity>,
    /// Lists independently checked closed matrices in cohort identity order.
    pub cohorts: Vec<NativeOperationCohortSpec>,
}

/// Checked evidence for one exact authored cohort.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeOperationCohortObservation {
    /// Names the authored cohort whose cells were exercised.
    pub id: String,
    /// Retains the exact authored matrix, without a cross-cohort graph union.
    pub matrix_spec: NativeAdapterMatrixSpec,
    /// Retains the exact authored source selection.
    pub selected_evaluation: NativeSelectedEvaluation,
    /// Commits the admitted fixture baseline applied before the selected flight.
    pub adoption_evaluation: NativeSelectedEvaluation,
    /// Commits canonical bytes of the independently checked matrix.
    pub spec_digest: Sha256Digest,
    /// Commits candidate bytes authenticated against case-selected artifact evidence.
    ///
    /// The executor checks captured bytes and source admissions before reporting;
    /// this digest does not by itself authorize a self-claimed candidate.
    pub candidate_digest: Sha256Digest,
    /// Commits independently authenticated baseline bundle bytes before adoption.
    pub adoption_digest: Sha256Digest,
    /// Contains exactly one observation per applicable cell in this cohort.
    pub cells: Vec<NativeAdapterCellObservation>,
}

/// Qualification state represented by a native adapter matrix environment.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum NativeAdapterMatrixEnvironmentStatus {
    /// The adapter retained explicit failure evidence without a production VM run.
    Unqualified,
    /// A production VM cohort supplied complete runtime identities.
    Production,
}

/// Immutable identity of one production matrix runtime component.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeAdapterMatrixComponentIdentity {
    /// Stable component name.
    pub name: String,
    /// Observed component version or release identity.
    pub version: String,
    /// Digest of the exact artifact or closure used by the cohort.
    pub digest: Sha256Digest,
}

/// Exact execution environment shared by every observed matrix cell.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeAdapterMatrixEnvironment {
    /// Exact environment schema.
    pub schema_version: String,
    /// Whether this is an explicit unqualified result or a production VM run.
    pub status: NativeAdapterMatrixEnvironmentStatus,
    /// Platform that ran the matrix scenario.
    pub platform: Platform,
    /// Canonical scenario-registry identity that selected the harness closure.
    pub scenario_registry_digest: Sha256Digest,
    /// Candidate artifact-set identity copied from the qualification case.
    pub candidate_subjects_digest: Sha256Digest,
    /// Frozen predecessor manifest exercised by the scenario.
    pub predecessor_manifest_digest: Sha256Digest,
    /// Reason production evidence is unavailable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unqualified_reason: Option<String>,
    /// Stable production cohort identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cohort: Option<String>,
    /// Exact QEMU closure used to host the cohort.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qemu: Option<NativeAdapterMatrixComponentIdentity>,
    /// Exact VM firmware artifact used to boot each guest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firmware: Option<NativeAdapterMatrixComponentIdentity>,
    /// Exact guest kernel artifact exercised by the cohort.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_kernel: Option<NativeAdapterMatrixComponentIdentity>,
    /// Exact fault-injection tool closure used for boundaries and interruptions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fault_injection_tool: Option<NativeAdapterMatrixComponentIdentity>,
    /// Exact scenario harness closure selected by the executor registry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<NativeAdapterMatrixComponentIdentity>,
}

/// Observed postconditions for one exact native adapter matrix cell.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeAdapterCellObservation {
    /// Cell identity copied from the immutable specification.
    pub id: String,
    /// Digest of the complete matching cell specification.
    pub cell_digest: Sha256Digest,
    /// Digest of the actual production execution environment.
    pub environment_digest: Sha256Digest,
    /// Canonical dynamic execution subject exercised by this cell.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cohort_subject: Option<serde_json::Value>,
    /// Exact postcondition results; their conjunction determines cell success.
    pub postconditions: BTreeMap<String, CheckResult>,
    /// Exact production probes for every passing postcondition.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub probes: BTreeMap<String, NativeAdapterPostconditionProbe>,
}

/// Retained production observation supporting one passing matrix postcondition.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeAdapterPostconditionProbe {
    /// Exact postcondition probe schema.
    pub schema_version: String,
    /// Probe class required by the named postcondition.
    pub kind: String,
    /// Exact matrix cell identity exercised by this probe.
    pub cell_id: String,
    /// Digest of the immutable matrix cell exercised by this probe.
    pub cell_digest: Sha256Digest,
    /// Scenario-specific terminal or retained-state disposition.
    pub disposition: String,
    /// Candidate artifact population exercised by the probe.
    pub subject_digest: Sha256Digest,
    /// Canonical identity of the cell's retained dynamic cohort subject.
    pub cohort_subject_digest: Sha256Digest,
    /// Canonical identity of the retained observation preimage.
    pub observation_digest: Sha256Digest,
    /// Bounded structured facts observed independently of the adapter result.
    pub observations: BTreeMap<String, serde_json::Value>,
}

/// Exact cell binding around one cohort's dynamic production subject.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NativeAdapterCellCohortSubject {
    pub(super) schema: String,
    pub(super) cell_id: String,
    pub(super) cell_digest: Sha256Digest,
    pub(super) boundary: String,
    pub(super) failure: String,
    pub(super) candidate: String,
    pub(super) predecessor: String,
    pub(super) subject: serde_json::Value,
}

/// Complete observed results for an immutable native adapter matrix.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeAdapterMatrixObservation {
    /// Exact observation schema.
    pub schema_version: String,
    /// Typed execution environment whose digest appears in every cell.
    pub environment: NativeAdapterMatrixEnvironment,
    /// Ordered one-to-one observations for every production-applicable cell.
    pub cohorts: Vec<NativeOperationCohortObservation>,
}
