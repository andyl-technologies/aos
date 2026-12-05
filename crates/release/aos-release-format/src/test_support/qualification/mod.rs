//! Synthetic qualification records for protocol and rejection tests only.
//!
//! These fixtures are not measurements of an AOS image or a support claim.

use std::collections::BTreeMap;

use anyhow::{Context as _, Result, bail};
use aos_release_format::digest::Sha256Digest;
use aos_release_format::qualification::capabilities::{
    CapabilityEvidence, ImageCapabilities, StageCapabilities,
};
use aos_release_format::qualification::claims::{AssessmentReference, CompatibilityAssessment};
use aos_release_format::qualification::environment::{
    Backend, CpuIdentity, DeviceInventory, EnvironmentInventory, LayerInventory,
};
use aos_release_format::release_tests::{
    CheckResult, NATIVE_ADAPTER_MATRIX_ENVIRONMENT_V1, NATIVE_ADAPTER_MATRIX_OBSERVATION_V1,
    NativeAdapterCellObservation, NativeAdapterMatrixComponentIdentity,
    NativeAdapterMatrixEnvironment, NativeAdapterMatrixEnvironmentStatus,
    NativeAdapterMatrixObservation, NativeAdapterMatrixSpec, NativeAdapterPostconditionProbe,
    NativeOperationCohortObservation, NativeOperationCohortSpec, NativeOperationQualificationSpec,
    ReleaseTest, native_adapter_applicable_cells, native_adapter_expected_disposition,
};
use serde_json::{Value, json};

mod contract;

pub use contract::contract;

/// Synthetic native-adapter matrix environment and observation for one test case.
pub struct SyntheticNativeAdapterMatrix {
    /// Canonical digest of `observation.environment`.
    pub environment_digest: Sha256Digest,
    /// Passing observation covering every authored cohort and applicable cell.
    pub observation: NativeAdapterMatrixObservation,
    /// Total applicable cells reported across all cohorts.
    pub cell_count: u64,
    /// Total postconditions reported across all applicable cells.
    pub postcondition_count: u64,
}

/// Maps a native-adapter matrix postcondition identifier to its required probe kind.
///
/// # Errors
///
/// Returns an error if `postcondition` is not in the closed native-adapter probe table.
pub fn native_adapter_matrix_probe_kind(postcondition: &str) -> Result<&'static str> {
    Ok(match postcondition {
        "durable-attempt-state-classified" => "journal-timeline",
        "at-most-one-resource-owner" => "ownership-inventory",
        "foreign-resources-unchanged" => "foreign-resource-snapshot",
        "dependent-effects-not-executed" => "dependency-barrier",
        "fresh-receiving-authority" => "authority-incarnation",
        "compatible-state-adopted" => "state-adoption",
        "exactly-one-resource-owner" => "exact-ownership-inventory",
        "transfer-rejected-before-candidate-effect" => "transfer-rejection",
        "predecessor-remains-sole-owner" => "predecessor-ownership",
        "current-grants-reauthorized" => "authority-grants",
        "retained-target-identity-preserved" => "target-identity",
        "prerequisite-failure-recorded" => "prerequisite-failure",
        "foreign-attempt-rejected-before-mutation" => "foreign-attempt-rejection",
        _ => bail!("matrix fixture has an unknown postcondition: {postcondition}"),
    })
}

/// Builds the smallest matrix fixture that exercises cross-adapter references.
///
/// Two adapters make ordering, duplicate-reference, and cross-cell replay tests
/// meaningful. The qualification contract and focused matrix tests share this
/// constructor so the synthetic matrix is authored only once.
///
/// # Errors
///
/// Returns an error if the synthetic specification cannot be serialized or decoded.
pub fn native_adapter_matrix_spec() -> Result<NativeAdapterMatrixSpec> {
    let applicability = json!({
        "required_actions": [],
        "required_resource_lifetimes": [],
        "requires_state_format": false,
    });
    let disposition = json!({
        "kind": "exact",
        "value": "rejected-before-acquisition",
    });
    let postcondition_names = [
        "durable-attempt-state-classified",
        "at-most-one-resource-owner",
        "foreign-resources-unchanged",
        "dependent-effects-not-executed",
    ];
    let postcondition_kinds = BTreeMap::from([
        ("at-most-one-resource-owner", "ownership-inventory"),
        ("dependent-effects-not-executed", "dependency-barrier"),
        ("durable-attempt-state-classified", "journal-timeline"),
        ("foreign-resources-unchanged", "foreign-resource-snapshot"),
    ]);
    let postconditions = postcondition_names
        .iter()
        .map(|name| {
            json!({
                "evidence_kind": postcondition_kinds[name],
                "name": name,
            })
        })
        .collect::<Vec<_>>();
    let mut adapters = Vec::with_capacity(2);
    for name in ["fixture-a", "fixture-z"] {
        let identity = vec!["fixture", "host", name, "fixture", name, "subject"];
        let identity_digest =
            Sha256Digest::of_bytes(aos_release_format::canonical::to_vec(&identity)?).to_string();
        let effect_id = identity_digest
            .strip_prefix("sha256:")
            .context("canonical digest lacks sha256 prefix")?;
        let artifact = format!("/nix/store/0123456789abcdfghijklmnpqrsvwxyz-{name}-handler");
        adapters.push(json!({
            "adapter": name,
            "conformance_families": ["durability-recovery"],
            "operation": {
                "ability": "fixture",
                "name": name,
                "input_type": {"kind":"submodule","fields":{},"open":false},
                "result_type": {"kind":"submodule","fields":{},"open":false},
            },
            "handler": {"kind":"process","artifact":artifact,"executable":format!("{artifact}/bin/handler")},
            "effects": [{"id":effect_id,"identity":identity,"revision":"d".repeat(64),"lifetime":"persistent","dependencies":[]}],
            "actions": ["apply"],
            "state_contract": {
                "resource_lifetimes": ["persistent"],
                "state_format": format!("sha256:{}", "b".repeat(64)),
            },
            "scope": ["fixture","host"],
        }));
    }
    let cells = adapters
        .iter()
        .map(|adapter| {
            let name = adapter["adapter"]
                .as_str()
                .context("synthetic adapter name is not a string")?;
            Ok(json!({
                "id": format!(
                    "{name}/fixture/{name}/apply/durability-recovery/interrupt-before-acquisition"
                ),
                "matrix_schema": "aos.qualification.native-operation-matrix",
                "adapter": name,
                "operation": {"ability":"fixture","name":name},
                "action": "apply",
                "scenario": {"family":"durability-recovery","id":"interrupt-before-acquisition"},
                "scope": ["fixture","host"],
                "boundary": "before-acquisition",
                "failure": "injected-interruption",
                "predecessor": "same",
                "candidate": "same",
                "disposition": disposition,
                "applicability": applicability,
                "postconditions": postcondition_names,
                "postcondition_kinds": postcondition_kinds,
                "invalidated_by": ["subject", "policy", "executor", "environment"],
            }))
        })
        .collect::<Result<Vec<_>>>()?;
    let applicable_cell_ids = cells
        .iter()
        .map(|cell| cell["id"].clone())
        .collect::<Vec<_>>();
    let scenario = json!({
        "applicability": applicability,
        "boundary": "before-acquisition",
        "candidate": "same",
        "disposition": disposition,
        "failure": "injected-interruption",
        "family": "durability-recovery",
        "id": "interrupt-before-acquisition",
        "postconditions": postconditions,
        "predecessor": "same",
    });
    let value = json!({
        "schema": "aos.qualification.native-operation-matrix-spec",
        "required_operations": [
            {"ability":"fixture","name":"fixture-a"},
            {"ability":"fixture","name":"fixture-z"},
        ],
        "surface": {
            "adapters": adapters,
            "families": ["durability-recovery"],
            "invalidation_dimensions": ["subject", "policy", "executor", "environment"],
            "matrix_schema": "aos.qualification.native-operation-matrix",
            "scenarios": [scenario],
            "schema": "aos.qualification.native-operation-matrix-surface",
        },
        "cells": cells,
        "applicability": {
            "schema": "aos.qualification.native-operation-matrix-applicability",
            "applicable_cell_ids": applicable_cell_ids,
            "inapplicable_cells": [],
        },
    });

    serde_json::from_value(value).context("decoding synthetic native adapter matrix spec")
}

/// Builds synthetic `aos.image.metadata/v2` JSON with minimal capabilities for tests.
///
/// # Errors
///
/// Returns an error if the synthetic metadata cannot be constructed.
pub fn metadata() -> Result<Value> {
    let capabilities = ImageCapabilities {
        configuration: Vec::new(),
        schema_version: "aos.image.capabilities/v1".into(),
        kernel_release: "synthetic-kernel".into(),
        kernel_config_digest: Sha256Digest::of_bytes("synthetic-kernel-config"),
        kernel_options: BTreeMap::from([("CONFIG_EFI".into(), "y".into())]),
        builtin_drivers: vec!["virtio_blk".into(), "virtio_net".into()],
        stages: ["runtime", "initrd", "recovery-a", "recovery-b"]
            .into_iter()
            .map(|name| {
                (
                    name.into(),
                    StageCapabilities {
                        modules: BTreeMap::new(),
                        firmware: BTreeMap::new(),
                    },
                )
            })
            .collect(),
    };
    Ok(
        json!({"schema_version":"aos.image.metadata/v2", "synthetic_protocol_fixture":true, "capabilities":capabilities}),
    )
}

/// Builds synthetic image capability evidence when `case` targets an image.
///
/// # Errors
///
/// Returns an error if synthetic metadata construction fails.
pub fn capabilities(case: &ReleaseTest) -> Result<Option<CapabilityEvidence>> {
    if !case
        .target
        .as_ref()
        .is_some_and(|target| target.kind == aos_release_format::qualification::TargetKind::Image)
    {
        return Ok(None);
    }
    let artifact = case.subjects.iter().find(|id| id.ends_with("/metadata"));
    artifact
        .map(|artifact| {
            Ok(CapabilityEvidence {
                metadata_artifact: artifact.clone(),
                metadata: metadata()?,
            })
        })
        .transpose()
}

/// Builds a synthetic [`EnvironmentInventory`] matching the test case target scope.
///
/// # Errors
///
/// Returns an error if capability metadata decoding or digesting fails.
pub fn environment(case: &ReleaseTest) -> Result<Option<EnvironmentInventory>> {
    let Some(scope) = case.target.as_ref().map(|target| &target.environment) else {
        return Ok(None);
    };
    let mut layers = Vec::new();
    for profile in &scope.layers {
        let mut backend = profile.backend.clone();
        let fields = match &mut backend {
            Backend::Physical { board, chipset } => vec![board, chipset],
            Backend::Qemu {
                machine_version,
                version,
                cpu_model,
                ..
            } => vec![machine_version, version, cpu_model],
            Backend::Cloud { region, .. } => vec![region],
            Backend::Container {
                version,
                cgroup,
                network,
                volume,
                ..
            } => vec![version, cgroup, network, volume],
        };
        for field in fields {
            field.get_or_insert_with(|| "synthetic".into());
        }
        layers.push(LayerInventory {
            platform: profile
                .platform
                .unwrap_or(aos_release_format::platform::Platform::X86_64Linux),
            backend,
            cpu: CpuIdentity {
                vendor: "synthetic-vendor".into(),
                model: "synthetic-model".into(),
                sku: Some("synthetic-sku".into()),
                revision: Some("synthetic-revision".into()),
                microcode: Some("synthetic-microcode".into()),
                features: Vec::new(),
            },
            kernel_release: Some("synthetic-kernel".into()),
        });
    }
    let capability_digest =
        if case.target.as_ref().is_some_and(|target| {
            target.kind == aos_release_format::qualification::TargetKind::Image
        }) {
            let capabilities: ImageCapabilities =
                serde_json::from_value(metadata()?["capabilities"].clone())?;
            Some(capabilities.digest()?)
        } else {
            None
        };
    Ok(Some(EnvironmentInventory {
        schema_version: "aos.release.environment-inventory/v1".into(),
        layers,
        boot: scope.boot,
        firmware: Some("synthetic-firmware".into()),
        security: scope.security.clone(),
        resources: aos_release_format::qualification::environment::Resources {
            cpus: scope.resources.cpus.max(2),
            memory_mib: scope.resources.memory_mib.max(8192),
            disk_mib: scope.resources.disk_mib.max(32768),
        },
        devices: scope
            .devices
            .iter()
            .enumerate()
            .map(|(index, device)| DeviceInventory {
                address: format!("synthetic/{index}"),
                bus: device.bus.clone().unwrap_or("synthetic-bus".into()),
                vendor: device.vendor.clone(),
                product: device.product.clone(),
                revision: device.revision.clone(),
                driver: device.driver.clone(),
                firmware_revision: Some("synthetic-firmware".into()),
            })
            .collect(),
        image_capabilities_digest: capability_digest,
    }))
}

/// Returns baseline synthetic measurement counters satisfying contract floors.
pub fn measurements() -> BTreeMap<String, u64> {
    [
        ("reboot_cycles", 10),
        ("cold_boot_cycles", 3),
        ("update_rollback_cycles", 3),
        ("lifecycle_cycles", 10),
        ("workload_operations", 100),
        ("data_integrity_failures", 0),
    ]
    .into_iter()
    .map(|(key, value)| (key.into(), value))
    .collect()
}

/// Builds a synthetic [`CompatibilityAssessment`] bound to the target environment profile.
///
/// # Errors
///
/// Returns an error if canonical digest computation for the environment profile fails.
pub fn assessment(case: &ReleaseTest) -> Result<Option<CompatibilityAssessment>> {
    case.target
        .as_ref()
        .map(|target| &target.environment)
        .map(|scope| {
            Ok(CompatibilityAssessment {
                scope_digest: Sha256Digest::of_canonical(
                    "aos.release.environment-profile/v1",
                    scope,
                )?,
                rationale: "Synthetic protocol fixture; no compatibility assessment was performed"
                    .into(),
                reviewer: "synthetic-fixture".into(),
                references: vec![AssessmentReference {
                    digest: Sha256Digest::of_bytes("synthetic-reference"),
                    location: "synthetic-reference".into(),
                }],
            })
        })
        .transpose()
}

/// Builds an authored one-cohort qualification specification for protocol tests.
///
/// # Errors
///
/// Returns an error if the underlying synthetic matrix specification cannot be built.
pub fn native_operation_spec() -> Result<NativeOperationQualificationSpec> {
    let matrix_spec = native_adapter_matrix_spec()?;
    Ok(NativeOperationQualificationSpec {
        schema: "aos.qualification.native-operation-spec".into(),
        required_operations: matrix_spec.required_operations.clone(),
        cohorts: vec![NativeOperationCohortSpec {
            id: "synthetic-cohort".into(),
            matrix_spec,
            selected_evaluation: aos_release_format::release_tests::NativeSelectedEvaluation {
                role: aos_release_format::release_tests::NativeEvaluationRole::CandidateBaseline,
                locator: "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-synthetic-evaluation".into(),
                scenario_sources: Vec::new(),
            },
            adoption_evaluation: aos_release_format::release_tests::NativeSelectedEvaluation {
                role: aos_release_format::release_tests::NativeEvaluationRole::CandidateBaseline,
                locator: "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-synthetic-evaluation".into(),
                scenario_sources: Vec::new(),
            },
        }],
    })
}

/// Retains an observation in its exact synthetic authored cohort context.
///
/// # Errors
///
/// Returns an error if the authored matrix specification fails canonical serialization.
pub fn native_cohort_observation(
    authored: &NativeOperationCohortSpec,
    cells: Vec<NativeAdapterCellObservation>,
) -> Result<NativeOperationCohortObservation> {
    Ok(NativeOperationCohortObservation {
        id: authored.id.clone(),
        matrix_spec: authored.matrix_spec.clone(),
        selected_evaluation: authored.selected_evaluation.clone(),
        adoption_evaluation: authored.adoption_evaluation.clone(),
        spec_digest: Sha256Digest::of_bytes(aos_release_format::canonical::to_vec(
            &authored.matrix_spec,
        )?),
        adoption_digest: aos_core::Sha256Digest::of_bytes("synthetic adopted baseline"),
        candidate_digest: aos_core::Sha256Digest::of_bytes("synthetic candidate bytes"),
        cells,
    })
}

/// Builds a complete passing synthetic [`NativeAdapterMatrixObservation`] for `case`.
///
/// Shared by `aos-release-format` verifier/matrix tests and the `aos-cli` fleet
/// fixture so synthetic native-adapter matrix observations stay aligned with
/// `validate_native_adapter_matrix_observation`.
///
/// # Errors
///
/// Returns an error if `case` omits its `native_operation_spec` or `predecessor`,
/// contains an unrecognized scenario or postcondition, or fails canonical serialization.
pub fn synthetic_native_adapter_matrix(
    case: &ReleaseTest,
    executor_digest: Sha256Digest,
    cohort_label: &str,
    postcondition_detail: &str,
) -> Result<SyntheticNativeAdapterMatrix> {
    let qualification = case
        .native_operation_spec
        .as_ref()
        .context("matrix fixture case lacks its exact specification")?;
    let predecessor = case
        .predecessor
        .as_ref()
        .context("matrix fixture case lacks its frozen predecessor")?;
    let component = |name: &str, label: &str| NativeAdapterMatrixComponentIdentity {
        name: name.into(),
        version: "fixture-v1".into(),
        digest: Sha256Digest::of_bytes(label),
    };
    let environment = NativeAdapterMatrixEnvironment {
        schema_version: NATIVE_ADAPTER_MATRIX_ENVIRONMENT_V1.into(),
        status: NativeAdapterMatrixEnvironmentStatus::Production,
        platform: aos_release_format::platform::Platform::X86_64Linux,
        scenario_registry_digest: executor_digest,
        candidate_subjects_digest: case.subjects_digest,
        predecessor_manifest_digest: predecessor.manifest_digest,
        unqualified_reason: None,
        cohort: Some(cohort_label.into()),
        qemu: Some(component("qemu", "fixture-matrix-qemu")),
        firmware: Some(component("firmware", "fixture-matrix-firmware")),
        guest_kernel: Some(component("guest-kernel", "fixture-matrix-kernel")),
        fault_injection_tool: Some(component("fault-injection-tool", "fixture-matrix-fault-tool")),
        harness: Some(component("matrix-harness", "fixture-matrix-harness")),
    };
    let environment_digest =
        Sha256Digest::of_bytes(aos_release_format::canonical::to_vec(&environment)?);

    let cohorts = qualification
        .cohorts
        .iter()
        .map(|authored| {
            let cells = native_adapter_applicable_cells(&authored.matrix_spec)
                .into_iter()
                .map(|cell| {
                    let cell_digest =
                        Sha256Digest::of_bytes(aos_release_format::canonical::to_vec(cell)?);
                    let disposition = native_adapter_expected_disposition(cell)
                        .context("matrix fixture has an unknown scenario")?;
                    let cohort_subject = json!({
                        "schema": "aos.release.native-adapter-cell-cohort-subject/v1",
                        "cell_id": cell.id,
                        "cell_digest": cell_digest,
                        "boundary": cell.boundary,
                        "failure": cell.failure,
                        "candidate": cell.candidate,
                        "predecessor": cell.predecessor,
                        "subject": {
                            "schema": "aos.test.native-adapter-cohort-subject/v1",
                            "cohort": authored.id,
                            "operation": cell.id,
                        },
                    });
                    let cohort_subject_digest = Sha256Digest::of_bytes(
                        aos_release_format::canonical::to_vec(&cohort_subject)?,
                    );
                    let probes = cell
                        .postconditions
                        .iter()
                        .map(|postcondition| {
                            let observations = BTreeMap::from([(
                                "fixture-observation".into(),
                                json!(format!("{}:{}:{postcondition}", authored.id, cell.id)),
                            )]);
                            let observation_digest = Sha256Digest::of_bytes(
                                aos_release_format::canonical::to_vec(&observations)?,
                            );
                            let kind = match cell.postcondition_kinds.get(postcondition) {
                                Some(authored_kind) => authored_kind.clone(),
                                None => native_adapter_matrix_probe_kind(postcondition)?.into(),
                            };
                            Ok((
                                postcondition.clone(),
                                NativeAdapterPostconditionProbe {
                                    schema_version:
                                        "aos.release.native-adapter-postcondition-probe/v1".into(),
                                    kind,
                                    cell_id: cell.id.clone(),
                                    cell_digest,
                                    disposition: disposition.into(),
                                    subject_digest: case.subjects_digest,
                                    cohort_subject_digest,
                                    observation_digest,
                                    observations,
                                },
                            ))
                        })
                        .collect::<Result<BTreeMap<_, _>>>()?;
                    Ok(NativeAdapterCellObservation {
                        id: cell.id.clone(),
                        cell_digest,
                        environment_digest,
                        cohort_subject: Some(cohort_subject),
                        postconditions: cell
                            .postconditions
                            .iter()
                            .map(|postcondition| {
                                (
                                    postcondition.clone(),
                                    CheckResult {
                                        passed: true,
                                        detail: postcondition_detail.into(),
                                    },
                                )
                            })
                            .collect(),
                        probes,
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            native_cohort_observation(authored, cells)
        })
        .collect::<Result<Vec<_>>>()?;

    let cell_count = u64::try_from(
        cohorts
            .iter()
            .map(|cohort| cohort.cells.len())
            .sum::<usize>(),
    )?;
    let postcondition_count = cohorts
        .iter()
        .flat_map(|cohort| &cohort.cells)
        .try_fold(0_u64, |count, cell| {
            Ok::<_, std::num::TryFromIntError>(count + u64::try_from(cell.postconditions.len())?)
        })?;

    Ok(SyntheticNativeAdapterMatrix {
        environment_digest,
        observation: NativeAdapterMatrixObservation {
            schema_version: NATIVE_ADAPTER_MATRIX_OBSERVATION_V1.into(),
            environment,
            cohorts,
        },
        cell_count,
        postcondition_count,
    })
}
