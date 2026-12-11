//! Immutable scenario registry parsing and executable selection.
//!
//! Resolves the Nix-built executable closure for a qualification request by
//! checking exact-case overrides before requirement-wide entries and verifying
//! that store paths and fixture identities are immutable.

use std::collections::BTreeMap;

use anyhow::{Context as _, Result, bail};
use aos_release_format::Sha256Digest;
use aos_release_format::evidence::QualificationExecutorRequest;
use aos_release_format::platform::Platform;
use serde::{Deserialize, Serialize};

/// Schema of the immutable scenario registry written by `mkQualificationExecutor`.
pub(super) const SCENARIO_REGISTRY: &str = "aos.release.qualification-scenarios/v1";

/// Immutable executable selection, produced by `mkQualificationExecutor`.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ScenarioRegistry {
    pub(super) schema_version: String,
    pub(super) platform: Platform,
    pub(super) scenarios: BTreeMap<String, String>,
    /// Exact-case overrides keyed by case id; they win over the
    /// requirement-wide scenario for that case only.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) case_scenarios: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) fixture_inputs: BTreeMap<String, ScenarioFixtureInputs>,
}

/// Build-produced immutable fixture bytes selected by the trusted executor registry.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ScenarioFixtureInputs {
    pub(super) archive: ScenarioFixtureFile,
    pub(super) inventory: ScenarioFixtureFile,
    pub(super) evaluations: ScenarioFixtureFile,
}

/// Original file identity committed before scenario execution begins.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ScenarioFixtureFile {
    pub(super) path: String,
    pub(super) sha256: Sha256Digest,
    pub(super) size_bytes: u64,
}

pub(super) fn select<'a>(
    registry: &'a ScenarioRegistry,
    request: &QualificationExecutorRequest,
) -> Result<&'a str> {
    if registry.schema_version != SCENARIO_REGISTRY || registry.platform != request.platform {
        bail!("scenario registry does not cover this request schema/platform");
    }
    let executable = registry
        .case_scenarios
        .get(&request.qualification_case.id)
        .or_else(|| registry.scenarios.get(&request.policy_id))
        .context("required scenario is not implemented in this executor")?;
    if !executable.starts_with("/nix/store/") || executable.contains("/../") {
        bail!("scenario executable must belong to an immutable Nix closure");
    }
    if let Some(inputs) = registry.fixture_inputs.get(executable) {
        for file in [&inputs.archive, &inputs.inventory, &inputs.evaluations] {
            if !file.path.starts_with("/nix/store/")
                || file.path.len() > 4096
                || file.path.contains('\0')
                || file
                    .path
                    .split('/')
                    .any(|component| matches!(component, "." | ".."))
                || file.size_bytes == 0
            {
                bail!("scenario fixture identity is malformed or mutable");
            }
        }
    } else if request
        .qualification_case
        .native_operation_spec
        .as_ref()
        .is_some_and(|spec| {
            spec.cohorts.iter().any(|cohort| {
                cohort.selected_evaluation.role
                    == aos_release_format::release_tests::NativeEvaluationRole::Scenario
                    || cohort.adoption_evaluation.role
                        == aos_release_format::release_tests::NativeEvaluationRole::Scenario
            })
        })
    {
        bail!("native scenario lacks its original executor-bound fixture inputs");
    }
    Ok(executable)
}
